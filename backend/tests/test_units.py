"""Unit tests: verdict rule, reliability math, patch applier, sandbox,
secret scrubbing, path confinement, JSON paths, benchmark, samples."""
import pytest

from app.benchmark import fixtures, run_benchmark
from app.patch_apply import PatchError, apply_diff_to_files, diff_paths, parse_diff
from app.reliability import agent_stats, leaderboard, pass_at_k, pass_pow_k, trial_stats
from app.sandbox import materialize_workspace, run_command, scrubbed_env
from app.utils import (
    UnsafePathError, path_matches_allowed, scrub_obj, scrub_secrets,
    validate_relative_path,
)
from app.verdict import compute_score, decide_verdict
from app.verifiers import json_path_get, parse_json_path, ssrf_block_reason


def check(passed, required=True, contradiction=False, inconclusive=False):
    return {"kind": "file_exists", "passed": passed, "required": required,
            "contradiction": contradiction,
            "details": {"inconclusive": True} if inconclusive else {}}


# -- verdict rule ------------------------------------------------------------

@pytest.mark.parametrize("checks,expected", [
    ([], "inconclusive"),
    ([check(False, inconclusive=True)], "inconclusive"),
    ([check(True)], "verified"),
    ([check(True), check(False, required=False)], "verified"),
    ([check(False, contradiction=True), check(True)], "refuted"),
    ([check(False)], "refuted"),
    ([check(False), check(False), check(True)], "refuted"),        # score 1/3 < .5
    ([check(True), check(False)], "partially_verified"),           # score .5
    ([check(True), check(True), check(False)], "partially_verified"),
    ([check(True), check(False, inconclusive=True)], "inconclusive"),
    ([check(False), check(False, inconclusive=True)], "refuted"),
    ([check(True, required=False), check(False, required=False)],
     "partially_verified"),
    ([check(False, required=False)], "refuted"),
])
def test_verdict_rule(checks, expected):
    verdict, _score, reason = decide_verdict(checks)
    assert verdict == expected
    assert reason


def test_score_weighting():
    # required pass (2) + optional fail (1) = 2/3
    assert compute_score([check(True), check(False, required=False)]) == round(2 / 3, 4)
    assert compute_score([]) == 0.0
    assert compute_score([check(False, inconclusive=True)]) == 0.0


# -- reliability -------------------------------------------------------------

@pytest.mark.parametrize("n,c,k,expected", [
    (0, 0, 1, 0.0), (5, 0, 1, 0.0), (5, 5, 3, 1.0), (3, 1, 3, 1.0),
    (3, 1, 1, 1 / 3), (10, 5, 1, 0.5),
])
def test_pass_at_k(n, c, k, expected):
    assert pass_at_k(n, c, k) == pytest.approx(expected)


@pytest.mark.parametrize("n,c,k,expected", [
    (0, 0, 1, 0.0), (5, 5, 3, 1.0), (3, 2, 3, 0.0), (3, 3, 3, 1.0),
    (4, 2, 2, 1 / 6), (10, 5, 1, 0.5),
])
def test_pass_pow_k(n, c, k, expected):
    assert pass_pow_k(n, c, k) == pytest.approx(expected)


def test_pass_k_clamps_k():
    assert pass_at_k(2, 1, 99) == 1.0
    assert pass_pow_k(2, 2, 99) == 1.0


def test_trial_stats():
    stats = trial_stats([True, True, False, True], k=2)
    assert stats["trials"] == 4 and stats["successes"] == 3
    assert stats["reliability"] == 0.75
    assert stats["pass_at_k"] == pytest.approx(1 - 0, abs=0.001) or stats["pass_at_k"] > 0.8
    assert trial_stats([])["reliability"] == 0.0


def test_agent_stats_aggregation():
    stats = agent_stats(total_claims=2, verifications=[
        {"status": "completed", "verdict": "verified", "score": 1.0,
         "repeat_results": [True, True, False]},
        {"status": "completed", "verdict": "refuted", "score": 0.0,
         "repeat_results": [False]},
        {"status": "running", "verdict": None, "score": 0.0,
         "repeat_results": []},
    ])
    assert stats["verified"] == 1 and stats["failed"] == 1
    assert stats["trials"] == 4 and stats["successes"] == 2
    assert stats["reliability"] == 0.5
    assert stats["average_score"] == 0.5


def test_leaderboard_order():
    entries = [
        {"name": "b", "reliability": 0.5, "pass_pow_k": 0.1,
         "pass_at_k": 0.9, "verified": 5},
        {"name": "a", "reliability": 0.5, "pass_pow_k": 0.4,
         "pass_at_k": 0.8, "verified": 2},
        {"name": "c", "reliability": 1.0, "pass_pow_k": 1.0,
         "pass_at_k": 1.0, "verified": 1},
    ]
    ranked = leaderboard(entries)
    assert [e["name"] for e in ranked] == ["c", "a", "b"]
    assert [e["rank"] for e in ranked] == [1, 2, 3]


# -- patch applier -----------------------------------------------------------

def test_patch_modify():
    diff = ("--- a/f.txt\n+++ b/f.txt\n@@ -1,3 +1,3 @@\n"
            " one\n-two\n+TWO\n three\n")
    assert apply_diff_to_files({"f.txt": "one\ntwo\nthree\n"}, diff) == \
        {"f.txt": "one\nTWO\nthree\n"}


def test_patch_create_and_delete():
    create = "--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1 @@\n+hello\n"
    assert apply_diff_to_files({}, create) == {"new.txt": "hello\n"}
    delete = "--- a/old.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-bye\n"
    assert apply_diff_to_files({"old.txt": "bye\n"}, delete) == {}


def test_patch_multi_hunk():
    original = "\n".join(f"line{i}" for i in range(1, 11)) + "\n"
    diff = ("--- a/f.txt\n+++ b/f.txt\n"
            "@@ -1,3 +1,3 @@\n-line1\n+LINE1\n line2\n line3\n"
            "@@ -8,3 +8,3 @@\n line8\n line9\n-line10\n+LINE10\n")
    out = apply_diff_to_files({"f.txt": original}, diff)["f.txt"]
    assert out.startswith("LINE1\n")
    assert out.rstrip().endswith("LINE10")


def test_patch_no_newline_marker():
    diff = ("--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n"
            "-old\n\\ No newline at end of file\n"
            "+new\n\\ No newline at end of file\n")
    assert apply_diff_to_files({"f.txt": "old"}, diff) == {"f.txt": "new"}


def test_patch_context_mismatch_raises():
    diff = "--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n-expected\n+new\n"
    with pytest.raises(PatchError):
        apply_diff_to_files({"f.txt": "different\n"}, diff)


def test_patch_escape_path_raises():
    diff = "--- a/../evil\n+++ b/../evil\n@@ -1 +1 @@\n-a\n+b\n"
    with pytest.raises(PatchError):
        parse_diff(diff)


def test_diff_paths():
    diff = ("diff --git a/src/x.py b/src/x.py\n"
            "--- a/src/x.py\n+++ b/src/x.py\n@@ -1 +1 @@\n-a\n+b\n"
            "--- /dev/null\n+++ b/src/y.py\n@@ -0,0 +1 @@\n+c\n")
    assert diff_paths(diff) == ["src/x.py", "src/y.py"]


def test_patch_git_style_with_index_lines():
    diff = ("diff --git a/f.txt b/f.txt\nindex 1234567..89abcde 100644\n"
            "--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n-old\n+new\n")
    assert apply_diff_to_files({"f.txt": "old\n"}, diff) == {"f.txt": "new\n"}


# -- sandbox -----------------------------------------------------------------

def test_workspace_writes_and_cleans_up():
    with materialize_workspace({"a/b.txt": "hi"}) as ws:
        root = ws.root
        assert ws.read("a/b.txt") == "hi"
        assert ws.exists("a/b.txt")
        assert ws.read("missing.txt") is None
    assert not root.exists()


def test_workspace_rejects_escape():
    with pytest.raises(ValueError):
        with materialize_workspace({"../evil.txt": "x"}):
            pass


def test_workspace_diff_error_recorded_not_raised():
    diff = "--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n-nope\n+new\n"
    with materialize_workspace({"f.txt": "orig\n"}, diff) as ws:
        assert ws.diff_applied is False
        assert ws.diff_error
        assert ws.read("f.txt") == "orig\n"


def test_run_command_exit_and_output(tmp_path):
    result = run_command("python -c \"print('hi')\"", tmp_path, timeout=10)
    assert result.exit_code == 0
    assert "hi" in result.stdout
    assert result.mode == "local"


def test_run_command_timeout_kills(tmp_path):
    result = run_command("python -c \"import time; time.sleep(30)\"",
                         tmp_path, timeout=1)
    assert result.timed_out is True
    assert result.exit_code is None


def test_scrubbed_env_has_no_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("MY_API_KEY", "shhh")
    env = scrubbed_env(tmp_path)
    assert "MY_API_KEY" not in env
    assert env["HOME"] == str(tmp_path)


# -- utils -------------------------------------------------------------------

@pytest.mark.parametrize("path", ["a.txt", "src/app.py", "./a.txt",
                                  "a/./b.txt"])
def test_validate_relative_path_ok(path):
    assert validate_relative_path(path)


@pytest.mark.parametrize("path", ["", "../x", "/x", "a/../../x", "~/.ssh",
                                  "C:/x", "a\x00b"])
def test_validate_relative_path_bad(path):
    with pytest.raises(UnsafePathError):
        validate_relative_path(path)


@pytest.mark.parametrize("path,allowed,expected", [
    ("src/app.py", ["src"], True),
    ("src/app.py", ["src/"], True),
    ("src/app.py", ["src/**"], True),
    ("src/app.py", ["docs"], False),
    ("README.md", ["*.md"], True),
    ("src/app.py", ["src/app.py"], True),
    ("src2/app.py", ["src"], False),
])
def test_path_matches_allowed(path, allowed, expected):
    assert path_matches_allowed(path, allowed) is expected


@pytest.mark.parametrize("text", [
    "api_key=abc123secret",
    "Authorization: Bearer abcdefghijklmnopqrstuvwxyz",
    "token: ghp_1234567890abcdefghijklmnopqrstuv",
    "key is sk-1234567890abcdefghij",
    "aws AKIAIOSFODNN7EXAMPLE here",
    "postgres://user:hunter2@db.example.com/app",
    "password = 'correct horse battery staple'",
])
def test_scrub_secrets(text):
    scrubbed = scrub_secrets(text)
    assert "REDACTED" in scrubbed
    for secret in ("abc123secret", "hunter2", "sk-1234567890",
                   "AKIAIOSFODNN7EXAMPLE", "correct horse"):
        assert secret not in scrubbed


def test_scrub_obj_nested():
    out = scrub_obj({"a": ["api_key=xyzsecret"], "b": {"c": "plain"}})
    assert "xyzsecret" not in str(out)
    assert out["b"]["c"] == "plain"


def test_json_path_parsing():
    data = {"a": {"b": [{"c": 42}]}, "x": 1}
    assert json_path_get(data, "$.a.b[0].c") == (True, 42)
    assert json_path_get(data, "a.b.0.c") == (True, 42)
    assert json_path_get(data, "x") == (True, 1)
    assert json_path_get(data, "a.missing") == (False, None)
    assert json_path_get(data, "a.b[9]") == (False, None)
    assert parse_json_path("$.a[0]") == ["a", 0]


def test_ssrf_block_reason():
    assert ssrf_block_reason("http://127.0.0.1/") is not None
    assert ssrf_block_reason("http://localhost/") is not None
    assert ssrf_block_reason("ftp://example.com/") is not None
    assert ssrf_block_reason("http://93.184.216.34/") is None


# -- benchmark + samples -----------------------------------------------------

def test_benchmark_fixture_count_and_categories():
    all_fixtures = fixtures()
    assert len(all_fixtures) >= 20
    categories = {f["category"] for f in all_fixtures}
    assert {"code", "file", "state", "api", "network", "lying"} <= categories
    ids = [f["id"] for f in all_fixtures]
    assert len(ids) == len(set(ids))


def test_benchmark_agreement():
    result = run_benchmark()
    assert result["total"] >= 20
    assert result["agreement_percent"] == 100.0, [
        r for r in result["results"] if not r["agree"]]


def test_benchmark_endpoints(client):
    before = client.get("/benchmark/results").json()
    assert before["status"] == "not_run"
    assert before["fixtures_available"] >= 20
    run = client.post("/benchmark/run", json={}).json()
    assert run["agreement_percent"] == 100.0
    assert run["matched"] == run["total"]
    after = client.get("/benchmark/results").json()
    assert after["status"] == "completed"
    assert after["agreement_percent"] == 100.0
    assert len(after["results"]) == run["total"]


def test_samples_seed_idempotent_and_verdicts(client):
    from conftest import verify_and_wait
    first = client.post("/samples/seed", json={}).json()
    assert first["created_agents"] == 4
    assert first["created_claims"] == 4
    second = client.post("/samples/seed", json={}).json()
    assert second["created_agents"] == 0
    assert second["created_claims"] == 0
    assert len(client.get("/agents").json()) == 4

    claims = {c["id"]: c for c in client.get("/claims").json()}
    verdicts = {}
    for claim_id in first["claim_ids"]:
        v = verify_and_wait(client, claim_id)
        verdicts[claims[claim_id]["title"]] = v["verdict"]
    assert verdicts["Fix add() and make the tests pass"] == "verified"
    assert verdicts["Fix add() and make the tests pass (lying claim)"] == "refuted"
    assert verdicts["Migrate user records to schema v2"] == "verified"
    from app import network_adapter
    network_verdict = verdicts[
        "Open direct internet access to the database for debugging"]
    if network_adapter.network_available():
        assert network_verdict == "refuted"
    else:
        assert network_verdict == "inconclusive"

"""Agent Verification Engine backend.

The engine never trusts an agent's claimed outcome: every claim is checked
by deterministic verifiers (tests, files, HTTP, state, network policy, ...)
and only the checks decide the verdict.

Verdict rule (exact, also in ``app.verdict``):
  * no check could run (all inconclusive / no criteria) -> ``inconclusive``
  * every required check passes -> ``verified`` (optional failures only
    lower the score)
  * a required check marked ``contradiction`` fails -> ``refuted``
  * weighted score < 0.5 while a required check fails -> ``refuted``
    (the lying-claim case: success was asserted, evidence says otherwise)
  * otherwise, at least one check passes -> ``partially_verified``
  * everything runnable fails -> ``refuted``
Score is weighted: required checks weigh 2, optional checks weigh 1,
inconclusive checks are excluded from the denominator.
"""

__version__ = "1.0.0"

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
All-optional claims (no required checks) are not vacuously verified:
``verified`` only when every check passes; ``partially_verified`` when
at least one passes and the score is >= 0.5; ``refuted`` when the score
is < 0.5 or everything runnable fails; ``inconclusive`` when any check
could not run and the rest pass (or there are no criteria).
Score is weighted: required checks weigh 2, optional checks weigh 1,
inconclusive checks are excluded from the denominator.

Docker sandbox execution fails closed: when Docker is requested but
unavailable, the check is ``inconclusive`` — it is never silently
downgraded to local execution.
"""

__version__ = "1.0.0"

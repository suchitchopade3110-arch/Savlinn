## What and why

<!-- One or two sentences. -->

Task: <!-- e.g. M1.2 (docs/peakskill/TASKS.md) -->

## Checklist

- [ ] `make check` passes locally
- [ ] Each acceptance criterion touched has a test, and I've seen that test fail without the change
- [ ] Security controls added or changed have a regression test **and** a meta-test that fails with the control removed
- [ ] No new runtime dependency, or it's added to the allow-list in `tests/test_policy.py` with a reason
- [ ] Nothing ends in a pass on error: failures, caps and timeouts give `INCOMPLETE`
- [ ] No secrets, real API keys or real customer data in code, fixtures or logs
- [ ] `docs/peakskill/` updated (TASKS status, DECISIONS) and `CHANGELOG.md` if user-visible

# Security policy

Svalinn is a security tool that reads untrusted repositories and untrusted model responses, so bugs in it can be security bugs.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting ("Report a vulnerability" on the Security tab) for this repository.

## Scope

In scope: anything that lets a scanned repository, a model response or a pull request make Svalinn leak data, run code, follow a symlink out of the repo, pass when it should fail, or post content into CI logs and SARIF. The design-stage threat model (T1–T26) is in [`docs/peakskill/SECURITY-REVIEW.md`](docs/peakskill/SECURITY-REVIEW.md); each in-scope threat gets a regression test plus a meta-test that fails when the control is removed.

## Using svalinn-probe safely

The `svalinn-probe` adapter is for development, test and CI environments only. It stays inert unless every safety gate passes, and Svalinn's rule SX flags test mode left on in a production config.

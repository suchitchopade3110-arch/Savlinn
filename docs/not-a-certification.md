# Not a certification

A Svalinn report is evidence about specific checks on a specific commit. It is not a certificate,
an audit, a compliance attestation, or a statement that an application is secure.

* No score, no grade, no `PASS`. The words are chosen to say what was observed.
* It assesses a small part of the risk landscape (11 of 37 risks), with checks that are still
  being evaluated. See [limits](limits.md).
* It does not cover legal, regulatory or contractual requirements; the crosswalk to frameworks in
  the risk register is a convenience for reading, not a conformity claim.
* A report that has no failure in it can be wrong in both directions: a rule can miss a pattern
  and a probe can miss a leak.
* Reports are not signed in v0.1, so they prove nothing about who produced them.

Use it as one regression check among others: it tells you when something you had under control
stops being so.

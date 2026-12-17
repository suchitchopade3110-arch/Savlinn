# Advisory exceptions

The pip-audit gate (`scripts/pip_audit_gate.py`, CI job `advisories`, and the `audit` job of
`image.yml`) fails on **any** known advisory in `docker/requirements-tools.lock` and
`docker/requirements-runtime.lock`. A known advisory may be ignored only by a row in the table
below. The gate drops a finding only when a row of this table names that package and that advisory ID
(or one of its aliases); pip-audit itself is never given an `--ignore-vuln`, and no workflow
or script carries an ignore of its own (`tests/release/test_advisory_gate.py` checks that).

A row needs, in order: the advisory ID (`CVE-`, `GHSA-`, `PYSEC-` or `OSV-`), the package, why the
vulnerable code is not reachable in the scanner image (specific: which function, which flag, which
isolation), who accepted it (a person, never a bot), the date accepted, and a review-by date
**no more than 90 days** after it. A row past its review-by date fails the gate: re-check it, then
renew it with a new date or remove it. A malformed row fails the gate too. Dates are `YYYY-MM-DD`.

## Active exceptions

<!-- exceptions:begin -->
| ID | Package | Why it is not reachable | Accepted by | Accepted on | Review by |
|---|---|---|---|---|---|
| CVE-2026-59951 | mcp | Memory growth in the Streamable HTTP server session manager. Needs an MCP HTTP server that clients can reach; only `semgrep mcp` starts one, the runner never runs it, and a scan container has no network. | Suchit Chopade | 2026-12-17 | 2027-03-15 |
| CVE-2026-116685 | mcp | Client transports follow redirects to other origins. Needs the SDK's HTTP client (`streamable_http_client`, `sse_client`, OAuth providers) to connect out; a scan opens no connection (`--network none`, 0 socket calls measured). | Suchit Chopade | 2026-12-17 | 2027-03-15 |
| CVE-2026-116684 | mcp | Server bearer auth accepts tokens for other audiences. Needs an MCP HTTP server with `AuthSettings` answering requests; `semgrep scan` starts no server and the container is offline. | Suchit Chopade | 2026-12-17 | 2027-03-15 |
| CVE-2026-116686 | mcp | Client resolves `$ref` in a tool output schema by fetching a URL. Needs `ClientSession.call_tool` against an MCP server; no session is opened in a scan (0 socket calls measured) and `http(s)` fetches need a network. | Suchit Chopade | 2026-12-17 | 2027-03-15 |
| CVE-2026-115563 | mcp | OAuth client sends credentials to a server-chosen endpoint. Needs an OAuth client provider and stored credentials; the scan environment holds none (clean env, no network) and runs no MCP client. | Suchit Chopade | 2026-12-17 | 2027-03-15 |
| CVE-2026-132276 | wcmatch | Backtracking on attacker-chosen file names. Semgrep calls `globmatch` only for a rule's `paths: include/exclude`; Svalinn's rule has none and the runner passes no `--include/--exclude` (0 calls measured, control 14). A hang would hit the time limit and be INCOMPLETE. | Suchit Chopade | 2026-12-17 | 2027-03-15 |
<!-- exceptions:end -->

## Status: approved by Suchit on 2026-12-17 (commit `9a300e2`)

These six rows are the fallback (b1) of `facts/M6E-advisories-before.md`: Semgrep 1.189.0, whose
declared ranges pin `mcp==1.29.0` and `wcmatch~=8.3`. They were proposed by the builder and **accepted by Suchit on 2026-12-17**; a `PENDING` in "Accepted by" would make the gate fail (`scripts/pip_audit_gate.py`). To
approve a row, Suchit replaces `PENDING: Suchit` with their name and `PENDING` with the date of
approval; "Review by" is 2027-03-15, within 90 days of any approval on or after 2026-12-16. To
refuse one, delete the row: the gate then fails on that advisory.

Evidence for the reasons (`facts/M6E-advisories-after.md`, section "Reachability"):

* Semgrep `scan` starts a second Python process that imports Semgrep's own `mcp` command at start
  (84 `mcp` modules in `sys.modules`; an import trace on `main`'s image saw the same). An import runs
  no server or client code.
* `python scripts/semgrep_reachability.py --image svalinn-scanner:dev --repo bench`: in a real scan
  `wcmatch.glob.globmatch` was called 0 times and `socket` `connect`/`bind`/`listen` 0 times; the
  controls (a rule with `paths: include`, a deliberate connect) were counted 14 and 1 times.
* `tests/rules/test_semgrep_exception_guard.py` fails if a Svalinn rule gains a `paths:` block or
  the runner gains `--include`/`--exclude`, which would make the `wcmatch` row untrue.
* The scan container runs with `--network none` (`tests/image/test_hardening.py`,
  `tests/image/test_egress.py`).

The alternative (a1), an override to `mcp 1.30.0` and `wcmatch 11.2`, was built and measured first
and is recorded in `facts/M6E-advisories-after.md`; it failed its second condition (the scan
imports `mcp`), so it was not shipped.

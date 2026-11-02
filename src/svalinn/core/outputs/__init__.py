"""Renderers for the report: canonical JSON, SARIF 2.1.0, terminal table, CI job summary.

Every renderer returns text and asserts it is redacted before it can be written
(``core.redact.assert_redacted``); untrusted strings go through ``core.escape``.
"""

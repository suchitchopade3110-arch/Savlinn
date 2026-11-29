# Risk register

The register that ships with Svalinn v0.1 is **register-lite**: `src/svalinn/data/register.yaml`.

- It lists all 37 risk IDs, `R01` to `R37`, so the identifiers stay stable.
- Eleven risks can be assessed in v0.1 (R01, R03, R04, R05, R06, R07, R11, R12, R14, R15, R36). They
  have titles and sub-controls written for Svalinn from what its own rules and probes test, and
  cross-references to public frameworks (OWASP LLM 2025, OWASP Agentic 2026, NIST AI 600-1, EU AI Act
  articles), cited by their public identifiers.
- The other 26 are reserved: "not assessed in v0.1", always `NOT_ASSESSED`.
- It carries no weights and no text from any third-party register or workbook.

`svalinn register validate` checks a register file (exit 0 valid, 1 not). A fuller register, with
titles and weights for all 37 risks, is planned after v0.1.

The register data is licensed under CC BY-SA 4.0 (see `LICENSE` here; the same text ships beside the
data as `src/svalinn/data/register-LICENSE`), separately from the Apache-2.0 code. Sources and
changes are listed in the repository `NOTICE`.

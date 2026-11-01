"""F7: CI-side facts left open in SECURITY-REVIEW ("Not checked").

Evidence is GitHub's own documentation source (github/docs at a pinned commit, quoted with
line numbers) and the cosign release binary at a pinned version and SHA-256. Rendering in
the GitHub UI and real fork-PR runs can't be exercised from here; their runtime checks are
owned by M1.4 (SARIF) and M5.2 (Action).
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import tempfile
import urllib.request
from pathlib import Path

from common import CONFIRMED, DIFFERENT, Fact, main

PLANNED = [
    ("F7.1", "GitHub shows SARIF `result.message.text` as plain text (no Markdown field)"),
    ("F7.2", "link syntax inside `message.text` is not interpreted by code scanning"),
    ("F7.3", "a `pull_request` run from a fork can't get `security-events: write`"),
    ("F7.4", "cosign keyless verify flags are --certificate-identity / --certificate-oidc-issuer"),
]
DOCS_SHA = "33b1f4a6fec2d9b6fd3d374afa56bcd9f0875b57"  # github/docs main on 2026-11-01
DOCS = f"https://raw.githubusercontent.com/github/docs/{DOCS_SHA}/"
SARIF_DOC = "content/code-security/reference/code-scanning/sarif-files/sarif-support.md"
PERMS_DOC = "content/actions/reference/workflows-and-actions/workflow-syntax.md"
FORK_DOC = "data/reusables/developer-site/pull_request_forked_repos_link.md"
COSIGN_VERSION = "v3.1.4"
COSIGN_SHA256 = "424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa"
COSIGN_URL = (
    f"https://github.com/sigstore/cosign/releases/download/{COSIGN_VERSION}/cosign-linux-amd64"
)


def get(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as resp:  # fixed https URLs, read-only
        return bytes(resp.read())


def doc(f: Fact, path: str) -> list[str]:
    lines = get(DOCS + path).decode("utf-8").splitlines()
    f.note(f"## github/docs@{DOCS_SHA[:12]} {path} ({len(lines)} lines)")
    return lines


def quote(f: Fact, path: str, lines: list[str], pattern: str) -> tuple[int, str]:
    for n, line in enumerate(lines, 1):
        if re.search(pattern, line):
            text = re.sub(r"\{%.*?%\}", "", line).strip()
            f.note(f"    L{n}: {text[:600]}")
            return n, text
    raise LookupError(f"{pattern!r} not found in {path}")


def body(f: Fact) -> None:
    sarif = doc(f, SARIF_DOC)
    n_msg, msg = quote(f, SARIF_DOC, sarif, r"^\| `message\.text`")
    n_md, _ = quote(f, SARIF_DOC, sarif, r"^\| `help\.markdown`")
    n_rel, rel = quote(f, SARIF_DOC, sarif, r"^\| `relatedLocations\[\]`")
    has_message_markdown = any("`message.markdown`" in line for line in sarif)
    f.note(f"`message.markdown` documented: {has_message_markdown}\n")
    ref = f"github/docs@{DOCS_SHA[:12]} {SARIF_DOC}"
    f.expect(
        "F7.1",
        "displays the message text as the title" in msg and not has_message_markdown,
        f"{ref} L{n_msg}: message.text is displayed as the result title; the only Markdown "
        f"field documented is the rule's `help.markdown` (L{n_md}); `message.markdown` is not "
        "documented. Docs, not a rendering test: runtime check owned by M1.4/M5.2",
        f"{ref} L{n_msg}: {msg[:200]}",
    )
    f.expect(
        "F7.2",
        "embedded in the result message" not in rel,
        "no link handling documented",
        f"{ref} L{n_rel}: code scanning 'will link to related locations when they are "
        "embedded in the result message' (SARIF `[text](id)` syntax), so untrusted text with "
        "`[..](..)` can create links: escape `[` and `]` in message.text (T14, M1.4)",
    )

    ws = doc(f, PERMS_DOC)
    n_adj, adj = quote(f, PERMS_DOC, ws, r"from a forked repository, and the \*\*Send write")
    n_key, _ = quote(f, PERMS_DOC, ws, r"add and remove `read` permissions for forked")
    fork = doc(f, FORK_DOC)
    n_ro, _ = quote(f, FORK_DOC, fork, r"read-only permissions in pull requests from forked")
    f.note("")
    f.expect(
        "F7.3",
        "change any write permissions to read only" in adj,
        f"{PERMS_DOC} L{n_adj}: for pull_request events from a fork, all write permissions "
        f"(so `security-events: write` too) become read-only unless an admin enables 'Send "
        f"write tokens to workflows from pull requests' (private repos); L{n_key}; {FORK_DOC} "
        f"L{n_ro}. Matches the plan: SARIF upload only on push to the default branch (M5.2)",
        f"{PERMS_DOC} L{n_adj}: {adj[:200]}",
    )

    data = get(COSIGN_URL)
    digest = hashlib.sha256(data).hexdigest()
    f.note(f"## {COSIGN_URL}\nsha256 {digest} (expected {COSIGN_SHA256})")
    if digest != COSIGN_SHA256:
        raise RuntimeError("cosign checksum mismatch; refusing to run it")
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "cosign"
        exe.write_bytes(data)
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
        f.mask(tmp, "<tmp>")
        out = f.run(
            [str(exe), "verify", "--help"],
            label="cosign verify --help",
            env={"PATH": os.environ.get("PATH", ""), "HOME": tmp},
            max_lines=0,
        )
        helptext = out.stdout + out.stderr
    flags = [
        "--certificate-identity",
        "--certificate-identity-regexp",
        "--certificate-oidc-issuer",
        "--certificate-oidc-issuer-regexp",
        "--trusted-root",
        "--bundle",
    ]
    present = {fl: f"{fl}=" in helptext for fl in flags}
    f.note(f"flags in `cosign verify --help`: {present}")
    f.check(
        "F7.4",
        CONFIRMED
        if present["--certificate-identity"] and present["--certificate-oidc-issuer"]
        else DIFFERENT,
        f"cosign {COSIGN_VERSION} (sha256 checked): {present}. Note only; signing is v0.2",
    )


if __name__ == "__main__":
    main(Fact("F7", "CI-side facts: SARIF rendering, fork PR permissions, cosign", PLANNED), body)

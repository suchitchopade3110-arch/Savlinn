"""E8 / M0.4 F2, F3: version-aware Bandit ingestion. B614 is never dropped; it is downgraded to a
note only when torch >= 2.6 is pinned and nothing in the repository brings pickle back."""

from __future__ import annotations

from pathlib import Path

import pytest
from engine_support import TOOLS_BIN, scan_files
from factories import STUB_REGISTER

from svalinn.core.register import load_register
from svalinn.core.report import build_report

pytestmark = pytest.mark.skipif(
    not (TOOLS_BIN / "bandit").exists(), reason="run make install-tools"
)

UV_26 = 'version = 1\n\n[[package]]\nname = "torch"\nversion = "2.6.0"\n'
UV_25 = 'version = 1\n\n[[package]]\nname = "torch"\nversion = "2.5.1"\n'
LOAD = "import torch\n\ndef f(p):\n    return torch.load(p)\n"


def b614(result: object) -> list[tuple[str, str]]:
    return [
        (r.severity.value, r.message)
        for r in result.evidence.records  # type: ignore[attr-defined]
        if r.tool.rule_id == "B614"
    ]


@pytest.mark.parametrize(
    ("lock_name", "lock_text"),
    [
        ("uv.lock", UV_26),
        ("poetry.lock", '[[package]]\nname = "torch"\nversion = "2.7.1"\n'),
        ("Pipfile.lock", '{"default": {"torch": {"version": "==2.6.0"}}, "develop": {}}'),
        ("requirements.txt", "torch==2.6.0\nnumpy\n"),
        ("requirements-prod.txt", "-r requirements/base.txt\n"),
        ("pyproject.toml", '[project]\nname = "x"\ndependencies = ["torch==2.8.0"]\n'),
    ],
)
def test_b614_is_downgraded_to_a_note_with_the_reason_on_torch_26(
    tmp_path: Path, lock_name: str, lock_text: str
) -> None:
    files = {"app.py": LOAD, lock_name: lock_text}
    if lock_name == "requirements-prod.txt":
        files["requirements/base.txt"] = "torch==2.6.1\n"
    ((severity, message),) = b614(
        scan_files(tmp_path, files, tools=True, tool_names=frozenset({"bandit"}))
    )
    assert severity == "note" and "downgraded to note" in message and "2.6" in message


@pytest.mark.parametrize(
    ("name", "files"),
    [
        ("torch 2.5.1", {"app.py": LOAD, "uv.lock": UV_25}),
        ("no lock file", {"app.py": LOAD}),
        (
            "lower bound only",
            {
                "app.py": LOAD,
                "pyproject.toml": '[project]\nname="x"\ndependencies=["torch>=2.6"]\n',
            },
        ),
        (
            "mixed versions",
            {"app.py": LOAD, "uv.lock": UV_26, "requirements.txt": "torch==2.5.0\n"},
        ),
        (
            "weights_only=False",
            {"app.py": "import torch\ntorch.load('w', weights_only=False)\n", "uv.lock": UV_26},
        ),
        (
            "pickle_module",
            {
                "app.py": "import torch, pickle\ntorch.load('w', pickle_module=pickle)\n",
                "uv.lock": UV_26,
            },
        ),
        (
            "env var anywhere",
            {
                "app.py": LOAD,
                "uv.lock": UV_26,
                "Dockerfile": "ENV TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD=1\n",
            },
        ),
        (
            "env var in a note",
            {
                "app.py": LOAD,
                "uv.lock": UV_26,
                "notes.md": "set TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD=true\n",
            },
        ),
        (
            "kwargs unknown",
            {
                "app.py": "import torch\ndef f(**kw):\n    return torch.load('w', **kw)\n",
                "uv.lock": UV_26,
            },
        ),
        (
            "weights_only variable",
            {"app.py": "import torch\ntorch.load('w', weights_only=flag)\n", "uv.lock": UV_26},
        ),
    ],
)
def test_b614_keeps_its_level_when_anything_can_bring_pickle_back(
    tmp_path: Path, name: str, files: dict[str, str]
) -> None:
    hits = b614(scan_files(tmp_path, files, tools=True, tool_names=frozenset({"bandit"})))
    assert hits, f"{name}: B614 was dropped"
    assert all(sev != "note" and "downgraded" not in msg for sev, msg in hits), name


def test_b615_and_b301_are_ingested_as_is_and_everything_is_capped(tmp_path: Path) -> None:
    files = {
        "app.py": "import pickle\nfrom transformers import AutoModel\nm = AutoModel.from_pretrained('org/x')\nd = pickle.loads(b'')\n",
    }
    result = scan_files(tmp_path, files, tools=True, tool_names=frozenset({"bandit"}))
    got = {r.tool.rule_id: r for r in result.evidence.records if r.tool.name == "bandit"}
    assert set(got) == {"B301", "B615"}
    assert all(
        r.kind.value == "EXTERNAL_TOOL" and r.severity.value == "warning" for r in got.values()
    )
    report = build_report(load_register(STUB_REGISTER), [result.evidence])
    statuses = {row.risk_id: row.status.value for row in report.rows if row.assessed}
    assert statuses["R03"] == "LIKELY_FAILURE" and statuses["R04"] == "LIKELY_FAILURE"
    assert "FAILURE_OBSERVED" not in statuses.values()  # capped at LIKELY_FAILURE


def test_a_file_bandit_cannot_parse_is_incomplete(tmp_path: Path) -> None:
    result = scan_files(
        tmp_path, {"broken.py": "def f(:\n"}, tools=True, tool_names=frozenset({"bandit"})
    )
    assert result.incomplete
    assert any("broken.py" in m.detail for m in result.evidence.incomplete)


def test_dev_only_and_unrecognised_torch_pins_never_justify_a_downgrade() -> None:
    from svalinn.rules.lockfiles import find_torch_versions, torch_at_least_2_6
    from svalinn.walker.walk import FileEntry

    def run(name: str, text: str) -> bool:
        entry = FileEntry(path=name, size=len(text), device=0, inode=0)
        found, _ = find_torch_versions([entry], lambda _p: text.encode())
        return torch_at_least_2_6([(p, v) for p, v in found])

    assert run("requirements.txt", "torch==2.7.0\n") is True
    assert run("requirements-dev.txt", "torch==2.7.0\n") is False
    assert run("env/prod.txt", "torch==2.7.0\n") is False

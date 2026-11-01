"""Repository invariants that hold from day one."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_licences_present() -> None:
    assert (ROOT / "LICENSE").read_text(encoding="utf-8").startswith("Apache License")
    assert (ROOT / "probe" / "LICENSE").read_text(encoding="utf-8").startswith("Apache License")
    register = (ROOT / "register" / "LICENSE").read_text(encoding="utf-8")
    assert register.startswith("Creative Commons Attribution-ShareAlike 4.0")
    assert (ROOT / "NOTICE").is_file()

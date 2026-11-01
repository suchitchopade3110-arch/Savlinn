"""F3: `torch.load` defaults to `weights_only=True` from PyTorch 2.6 (B614 filter, M3.4).

Reads torch/serialization.py from GitHub at the v2.5.1 and v2.6.0 tags (no torch install).
"""

from __future__ import annotations

import hashlib
import inspect
import re
import urllib.request

from common import CONFIRMED, DIFFERENT, Fact, main

PLANNED = [
    ("F3.1", "v2.5.1: `torch.load(f)` without weights_only resolves to weights_only=False"),
    ("F3.2", "v2.6.0: `torch.load(f)` without weights_only resolves to weights_only=True"),
    ("F3.3", "no environment variable can bring back the old default in 2.6"),
    ("F3.4", "in 2.6 only an explicit `weights_only=False` re-enables full unpickling"),
    ("F3.5", "Bandit B614 itself is not torch-version-aware (the filter must be Svalinn's)"),
]
URL = "https://raw.githubusercontent.com/pytorch/pytorch/{tag}/torch/serialization.py"


def fetch(f: Fact, tag: str) -> list[str]:
    url = URL.format(tag=tag)
    with urllib.request.urlopen(url, timeout=60) as resp:  # fixed https URL, read-only
        raw = resp.read()
    f.note(f"## fetched {url}\nsha256 {hashlib.sha256(raw).hexdigest()}, {len(raw)} bytes\n")
    return raw.decode("utf-8").splitlines()


def find(lines: list[str], pattern: str, start: int = 0) -> int:
    """1-based line number of the first line at or after `start` matching `pattern`."""
    for i in range(start, len(lines)):
        if re.search(pattern, lines[i]):
            return i + 1
    raise LookupError(f"pattern not found: {pattern}")


def quote(f: Fact, tag: str, lines: list[str], first: int, last: int) -> str:
    text = "\n".join(f"    {n:5d}  {lines[n - 1]}" for n in range(first, last + 1))
    f.note(f"torch/serialization.py@{tag} lines {first}-{last}:\n{text}\n")
    return f"serialization.py@{tag} L{first}-{last}"


def body(f: Fact) -> None:
    old = fetch(f, "v2.5.1")
    load_old = find(old, r"^def load\(")
    sig_old = find(old, r"weights_only: Optional\[bool\] = None", load_old)
    quote(f, "v2.5.1", old, load_old, sig_old)
    none_old = find(old, r"if weights_only is None:", load_old)
    ref_old = quote(f, "v2.5.1", old, none_old, none_old + 3)
    f.expect(
        "F3.1",
        "weights_only, warn_weights_only = False, True" in old[none_old],
        f"{ref_old}: `if weights_only is None: weights_only, warn_weights_only = False, True`",
        f"{ref_old} does not set False: {old[none_old].strip()!r}",
    )

    new = fetch(f, "v2.6.0")
    default_fn = find(new, r"^def _default_to_weights_only\(")
    ref_fn = quote(f, "v2.6.0", new, default_fn, default_fn + 2)
    load_new = find(new, r"^def load\(")
    sig_new = find(new, r"weights_only: Optional\[bool\] = None", load_new)
    quote(f, "v2.6.0", new, load_new, sig_new)
    not_set = find(new, r"weights_only_not_set = weights_only is None", load_new)
    ref_set = quote(f, "v2.6.0", new, not_set, not_set + 3)
    returns = new[default_fn + 1].strip()
    f.expect(
        "F3.2",
        returns == "return pickle_module is None and not is_fbcode"
        and "_default_to_weights_only(pickle_module)" in new[not_set + 2],
        f"{ref_set} calls `_default_to_weights_only(pickle_module)`; {ref_fn}: `{returns}` "
        "(True for open-source builds when no pickle_module is passed)",
        f"unexpected default logic: {returns!r}",
    )

    env_names = sorted(set(re.findall(r"TORCH_FORCE_\w+", "\n".join(new[load_new:]))))
    f.note(f"environment variables read by load() in v2.6.0: {env_names}")
    if "TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD" in env_names:
        env = find(new, r"TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD", load_new)
        ref_env = quote(f, "v2.6.0", new, env - 7, find(new, r"weights_only = False", env))
        f.check(
            "F3.3",
            DIFFERENT,
            f"{ref_env}: `TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD` in ('1','y','yes','true') forces "
            "weights_only=False whenever the call site did not pass weights_only "
            "(`TORCH_FORCE_WEIGHTS_ONLY_LOAD` forces True). Both are deploy-time settings "
            "that may not appear in the repo",
        )
    else:
        f.check("F3.3", CONFIRMED, f"load() reads only {env_names}")
    f.expect(
        "F3.4",
        "pickle_module is None" not in returns,
        f"{ref_fn}: the default does not depend on pickle_module",
        f"{ref_fn}: passing any `pickle_module=` makes the default False and that module "
        "then does full unpickling, so `torch.load(f, pickle_module=pickle)` is as unsafe "
        "as `weights_only=False`",
    )

    # F3.5: Bandit's own B614 logic, from the installed plugin source.
    import bandit.plugins.pytorch_load as plugin

    src = inspect.getsource(plugin.pytorch_load)
    f.note("bandit.plugins.pytorch_load.pytorch_load source:\n" + src)
    version_aware = "version" in src.lower()
    f.expect(
        "F3.5",
        not version_aware and 'weights_only == "True"' in src,
        "B614 is raised for every torch.load / torch.serialization.load unless "
        "`weights_only=True` is passed literally; it never looks at the torch version",
        "B614 already inspects the torch version",
    )


if __name__ == "__main__":
    main(Fact("F3", "PyTorch torch.load default (source at tags)", PLANNED), body)

"""Capped parsers (M3.1, T7, T8, goal item 4). Every rule and detector parses repository data
through these and nothing else: never ``yaml.load``, raw ``json.load``/``json.loads``,
``tomllib`` or ``open()`` directly (``tests/security/test_parsers.py`` greps for it).

A cap hit raises ``ParseLimit``; the engine turns it into an INCOMPLETE marker with the path.
"""

from svalinn.parsers.notebook import load_notebook, notebook_python, notebook_source
from svalinn.parsers.requirements import Requirement, parse_requirements
from svalinn.parsers.safe import ParseLimit, load_json, load_toml, load_yaml, load_yaml_all

__all__ = [
    "ParseLimit",
    "Requirement",
    "load_json",
    "load_notebook",
    "load_toml",
    "load_yaml",
    "load_yaml_all",
    "notebook_python",
    "notebook_source",
    "parse_requirements",
]

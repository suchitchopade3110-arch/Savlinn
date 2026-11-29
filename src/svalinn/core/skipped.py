"""Words for the skip categories (M5-B). The categories themselves are decided in
``svalinn.rules.relevance``; this file only says what each one means in a report."""

from __future__ import annotations

CATEGORY_TEXT: dict[str, str] = {
    "config_not_parsed_no_rule_keyword": (
        "JSON, YAML or TOML that could not be parsed or was past the total budget, and holds no "
        "keyword of any rule that reads configuration (MCP server keys, the test-mode variable)"
    ),
    "oversize_data_no_rule_keyword": (
        "JSON, YAML or TOML data over the per-file size cap, searched in full and holding no "
        "keyword of any rule that reads configuration (MCP server keys, the test-mode variable)"
    ),
}


def describe(category: str) -> str:
    return CATEGORY_TEXT.get(category, "files no rule can read as found")

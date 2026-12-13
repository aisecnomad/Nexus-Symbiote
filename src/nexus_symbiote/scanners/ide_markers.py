"""IDE project markers and discovery of per-directory Claude settings."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from nexus_symbiote.utils.confined import ConfinedCollection, fold_name

IDE_AGENT_CONFIGS: dict[str, dict[str, Any]] = {
    "claude-code": {
        "markers": [
            ".claude/settings.json",
            ".claude/settings.local.json",
            "CLAUDE.md",
            ".claude/CLAUDE.md",
            "CLAUDE.local.md",
            ".claude/commands",
            ".claude/skills",
            ".claude/agents",
            ".claude/rules",
            ".claude-plugin/plugin.json",
            ".claude-plugin/marketplace.json",
        ],
        "mcp_config": [".claude/mcp.json", ".mcp.json"],
    },
    "codex": {
        "markers": [
            ".codex/config.toml",
            ".codex/config.json",
            "codex.md",
            "CODEX.md",
            ".codex/instructions.md",
        ],
        "mcp_config": [],
    },
    "cursor": {
        "markers": [
            ".cursorrules",
            ".cursor/rules",
            ".cursor/settings.json",
            ".cursor/cli.json",
            ".cursor/hooks.json",
        ],
        "mcp_config": [".cursor/mcp.json"],
    },
    "gemini": {
        "markers": ["GEMINI.md", ".gemini/settings.json"],
        "mcp_config": [],
    },
    "antigravity": {
        "markers": [
            ".antigravity/config.json",
            ".antigravity/settings.json",
        ],
        "mcp_config": [],
    },
    "xai": {
        "markers": [
            ".xai/config.json",
            ".xai/settings.json",
        ],
        "mcp_config": [],
    },
    "windsurf": {
        "markers": [
            ".windsurfrules",
            ".windsurf/settings.json",
            ".windsurf/rules",
        ],
        "mcp_config": [".windsurf/mcp.json"],
    },
    "cline": {
        "markers": [
            ".clinerules",
            ".cline/settings.json",
        ],
        "mcp_config": [".cline/mcp.json"],
    },
    "copilot": {
        "markers": [
            ".github/copilot-instructions.md",
            ".github/copilot-extensions.json",
            ".github/instructions",
        ],
        "mcp_config": [],
    },
}
_CODEX_SPELLINGS = frozenset({"codex.md", "CODEX.md"})
CLAUDE_SETTINGS = [".claude/settings.json", ".claude/settings.local.json"]
_FOLDED_SETTINGS_NAMES = {
    fold_name(name): name for name in ("settings.json", "settings.local.json")
}
# A Claude Code plugin repository's own manifests; its root hooks/hooks.json is the
# plugin's hook configuration only when one of them is present.
CLAUDE_PLUGIN_MANIFESTS = [".claude-plugin/plugin.json", ".claude-plugin/marketplace.json"]
CLAUDE_PLUGIN_HOOKS = "hooks/hooks.json"
CLAUDE_PLUGIN_MANIFEST = ".claude-plugin/plugin.json"
# Claude Code registers the hooks in a project subagent's or skill's front matter while
# that component runs; a skill's even under `claude -p` in an untrusted folder.
_FRONT_MATTER_HOOK_DIRECTORIES = ((".claude/agents", None), (".claude/skills", "SKILL.md"))
# The `agent.permissionMode` key read for these hosts is a project convention that
# vendor documentation does not describe; the files are read for it, and digested.
_AGENT_MODE_SETTINGS = {
    "cursor": [".cursor/settings.json"],
    "windsurf": [".windsurf/settings.json"],
    "cline": [".cline/settings.json"],
    "codex": [".codex/config.json"],
}
# Settings files whose values no record interprets. Each is read as editors read JSON,
# with comments and trailing commas, only to be digested.
_DIGESTED_SETTINGS = {
    "cursor": [".cursor/cli.json"],
    "antigravity": [".antigravity/config.json", ".antigravity/settings.json"],
    "xai": [".xai/config.json", ".xai/settings.json"],
    "copilot": [".github/copilot-extensions.json"],
}
CODEX_CONFIG = ".codex/config.toml"
CURSOR_HOOKS = ".cursor/hooks.json"
GEMINI_SETTINGS = ".gemini/settings.json"


def collect_nested_settings(
    files: ConfinedCollection, path: Path, nested: dict[str, list[str]]
) -> None:
    """Group nested project settings by directory, recording alternate spellings as gaps."""
    if len(path.parts) <= 2 or fold_name(path.parts[-2]) != ".claude":
        return
    name = _FOLDED_SETTINGS_NAMES.get(fold_name(path.name))
    if name is None:
        return
    if path.parts[-2] != ".claude" or path.name != name:
        files.report_case_variant(path, Path(*path.parts[:-2], ".claude", name))
        return
    nested.setdefault(Path(*path.parts[:-2]).as_posix(), []).append(path.as_posix())


def collect_linked_settings(
    files: ConfinedCollection, link: Path, nested: dict[str, list[str]]
) -> None:
    """Nested settings below a ``.claude`` directory symlink, which the walk skips.

    The walk covers the target under its own name, where the settings files are not
    recognised, so they are looked up through the link as a host started there would.
    """
    if len(link.parts) < 2 or fold_name(link.name) != ".claude":
        return
    for name in _FOLDED_SETTINGS_NAMES.values():
        path = link / name
        if files.regular_file(path) is None:
            # Records a refused link, or another spelling below the link.
            files.read_bytes(path, missing_ok=True)
        elif link.name != ".claude":
            files.report_case_variant(path, link.with_name(".claude") / name)
        else:
            nested.setdefault(link.parent.as_posix(), []).append(path.as_posix())


def marker_evidence(files: ConfinedCollection, marker: str) -> str | None:
    """The path that shows a marker exists: the file, or a file in the directory."""
    if files.is_directory(marker):
        for path in files.iter_files(marker):
            return path.as_posix()
        return None
    variants = _CODEX_SPELLINGS if marker in _CODEX_SPELLINGS else ()
    if files.regular_file(marker) is None:
        # Existence is a stat, charged to no budget; the read records a refused link
        # or another spelling of the name, and reads nothing when the file is absent.
        files.read_bytes(marker, missing_ok=True, variants_read=variants)
        return None
    return marker

"""MCP client configuration formats, path matching and launch directories."""

from __future__ import annotations

from dataclasses import dataclass, replace

from nexus_symbiote.utils.confined import fold_name


@dataclass(frozen=True)
class McpDialect:
    """An MCP client file: where it is, how it is written and how it nests servers.

    The client that reads it is named from its path by ``_detect_host_from_config``.
    """

    path: str
    syntax: str
    maps: tuple[str, ...]
    url_transport: str | None = None
    # Settings that hold one command line the client starts as the server ``mcp``.
    server_commands: tuple[tuple[str, ...], ...] = ()
    # The client's own server shape, which ``_normalized_server`` reads into the
    # common form; ``map`` is a map of server objects in that form already.
    shape: str = "map"
    # Set on a directory the client reads one server file at a time: the suffixes of
    # the files it reads there, each a document in the dialect's syntax.
    members: tuple[str, ...] = ()
    # The suffixes of files below such a directory that the client may read and the
    # collector does not read there: in a deeper directory, or not among ``members``.
    member_gaps: tuple[str, ...] = ()
    # The client whose file this is, when no host directory or file name names it.
    host: str | None = None


# Every MCP configuration file is read for both server maps, whichever its client
# reads; a server named in both is a failure. Gemini CLI settings and Codex
# configuration hold other settings too, so only their own map is read there.
_SERVER_MAPS = ("mcpServers", "servers")
MCP_DIALECTS = (
    McpDialect(".mcp.json", "json", _SERVER_MAPS),
    McpDialect("mcp.json", "json", _SERVER_MAPS),
    McpDialect("claude_desktop_config.json", "json", _SERVER_MAPS),
    McpDialect(".cursor/mcp.json", "json", _SERVER_MAPS),
    McpDialect(".claude/mcp.json", "json", _SERVER_MAPS),
    McpDialect(".vscode/mcp.json", "jsonc", _SERVER_MAPS),
    McpDialect(
        ".gemini/settings.json",
        "jsonc",
        ("mcpServers",),
        "sse",
        (("mcpServerCommand",), ("mcp", "serverCommand")),
    ),
    McpDialect(".roo/mcp.json", "json", _SERVER_MAPS),
    McpDialect(".kiro/settings/mcp.json", "json", _SERVER_MAPS),
    McpDialect(".amazonq/mcp.json", "json", _SERVER_MAPS),
    McpDialect(".windsurf/mcp.json", "json", _SERVER_MAPS),
    McpDialect(".cline/mcp.json", "json", _SERVER_MAPS),
    McpDialect(".codex/config.toml", "toml", ("mcp_servers",), shape="codex"),
    McpDialect(".zed/settings.json", "jsonc", ("context_servers",), shape="zed", host="zed"),
    # opencode reads comments and trailing commas in both names.
    McpDialect("opencode.json", "jsonc", ("mcp",), shape="opencode"),
    McpDialect("opencode.jsonc", "jsonc", ("mcp",), shape="opencode"),
    McpDialect(".continue/config.yaml", "yaml", ("mcpServers",), shape="continue", host="continue"),
    McpDialect(
        ".continue/mcpServers",
        "yaml",
        ("mcpServers",),
        shape="continue",
        members=(".yaml", ".yml"),
        member_gaps=(".json", ".yaml", ".yml"),
        host="continue",
    ),
    # Continue's local agent configurations, each in the config.yaml format; the
    # assistants and configs directories are the names it also reads them from.
    *(
        McpDialect(
            f".continue/{name}",
            "yaml",
            ("mcpServers",),
            shape="continue",
            members=(".yaml", ".yml"),
            member_gaps=(".yaml", ".yml"),
            host="continue",
        )
        for name in ("agents", "assistants", "configs")
    ),
    McpDialect(".junie/mcp/mcp.json", "json", _SERVER_MAPS, host="junie"),
    # Continue merges a workspace .continuerc.json onto its global config.json, whose
    # experimental.modelContextProtocolServers the collector does not read: a gap.
    McpDialect(".continuerc.json", "jsonc", (), shape="continuerc", host="continue"),
)
MCP_CONFIG_FILES = [dialect.path for dialect in MCP_DIALECTS if not dialect.members]
MCP_CONFIG_DIRECTORIES = [dialect.path for dialect in MCP_DIALECTS if dialect.members]

# The same names below the root: a package's own configuration, and the files
# other hosts read (.vscode/mcp.json, .windsurf/mcp_config.json, ...).
MCP_CONFIG_NAMES = frozenset(
    {
        ".mcp.json",
        "mcp.json",
        "mcp-config.json",
        "mcp_config.json",
        "mcp-servers.json",
        "claude_desktop_config.json",
        "cline_mcp_settings.json",
    }
)
_HOST_DIRECTORIES = {
    ".claude": "claude-code",
    ".cursor": "cursor",
    ".vscode": "vscode",
    ".windsurf": "windsurf",
    ".roo": "roo",
    ".amazonq": "amazon-q",
    ".kiro": "kiro",
    ".cline": "cline",
    ".gemini": "gemini-cli",
    ".codex": "codex",
}
# A file with one of these names names its client; any other names it from a host
# directory above it.
_CLIENTS_BY_NAME = {
    ".mcp.json": "claude-code",
    "claude_desktop_config.json": "claude-desktop",
    "cline_mcp_settings.json": "cline",
    "opencode.json": "opencode",
    "opencode.jsonc": "opencode",
}


def _is_dialect_file(dialect: McpDialect, path: str) -> bool:
    """Whether ``path`` is the dialect's file, or a member of its directory, at the root
    or below it."""
    if dialect.members:
        path, _, name = path.rpartition("/")
        if not fold_name(name).endswith(dialect.members):
            return False
    return path == dialect.path or path.endswith("/" + dialect.path)


def _template(path: str) -> McpDialect | None:
    """The dialect whose file ``path`` is, at the root or below it; the longest match wins."""
    matches = [dialect for dialect in MCP_DIALECTS if _is_dialect_file(dialect, path)]
    return max(matches, key=lambda dialect: len(dialect.path)) if matches else None


def _dialect(path: str) -> McpDialect:
    """How to read the client file at ``path``, a root dialect or one of its nested copies.

    A nested copy of a dialect's file (``packages/api/.vscode/mcp.json``) is read as
    that dialect; any other configuration name is a generic server map.
    """
    template = _template(path)
    return (
        McpDialect(path, "json", _SERVER_MAPS) if template is None else replace(template, path=path)
    )


def _launch_directory(path: str) -> str:
    """The directory, relative to the root, that a client starts the file's servers in.

    A root dialect file's servers start at the root; a nested copy's start where it
    is, as Claude Code and VS Code start them in the directory they were opened in.
    A client directory such as ``.windsurf`` names no project directory of its own.
    """
    template = _template(path)
    if template is not None:
        if template.members:
            path = path.rpartition("/")[0]
        return path[: -len(template.path)].rstrip("/")
    parts = path.split("/")[:-1]
    while parts and parts[-1] in _HOST_DIRECTORIES:
        parts.pop()
    return "/".join(parts)

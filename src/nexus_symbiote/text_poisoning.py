"""Deterministic linear-time text-poisoning and prompt-injection rules.

Runs offline over the text of collected components: tool descriptions and schemas,
agent cards, and the instruction, skill, tool and configuration files that the
selected collectors recorded as component sources. It reads no other file. Every
rule is a bounded lexical scan, so the pass is O(N) in the scanned text. Default-
ignorable code points are removed and the rest is NFKC-normalized before matching,
with a map back to UTF-8 byte offsets. JSON, JSONC, YAML and TOML sources and Markdown
front matter are also read as the strings they decode to. Findings are appended to the owning existing
components; matched payload text and secret values are never written into them.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import tokenize
import unicodedata
from bisect import bisect_left, bisect_right
from collections import Counter, deque
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any

from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.enums import RiskSeverity
from nexus_symbiote.core.hashing import MAX_JSON_NESTING, json_nesting_exceeds
from nexus_symbiote.core.models import (
    A2AServerComponent,
    AgentComponent,
    IDEAgentComponent,
    MCPServerComponent,
    PromptComponent,
    RiskAssessment,
    SkillPackageComponent,
    ToolComponent,
)
from nexus_symbiote.scanners.base import YAML_TOKEN_LIMIT
from nexus_symbiote.scanners.prompt import HIDDEN_CHARACTERS
from nexus_symbiote.utils.confined import ConfinedCollection
from nexus_symbiote.utils.jsonc import strip_jsonc
from nexus_symbiote.utils.markdown import MarkdownParagraphs, front_matter_candidates
from nexus_symbiote.utils.secrets import redact_text
from nexus_symbiote.utils.terminal import neutralize
from nexus_symbiote.utils.toml import loads as toml_loads

RULE_PACK_VERSION = "1.1.0"

CATEGORY_TOOL_POISONING = "tool_description_poisoning"
CATEGORY_INSTRUCTION_INJECTION = "instruction_injection"

_RULE_REFERENCE_PREFIX = "rule:"

_MAX_TAG_BODY_CHARS = 800
_MAX_COMMENT_BODY_CHARS = 1_200
_MAX_WHERE_CHARS = 160
_MAX_PATH_BUILD_CHARS = 256
_MAX_SCHEMA_SUBSCHEMA_NODES = 20_000
_LIVE_STRING_BACKSTOP = 20_000
_MAX_UNRESOLVED_RISKS_PER_SURFACE = 16
_MAX_OVERFLOW_LOCATIONS = 12
_JSON_STRING_RE = re.compile(r'"(?:[^"\\]|\\.)*"', re.DOTALL)

# Skill resources other than text declarations (scripts, images) are files the skill may
# use, not text loaded as instructions; every other collected source is scanned.
_TEXT_DECLARATION_SUFFIXES = frozenset(
    {".md", ".mdc", ".markdown", ".txt", ".json", ".yaml", ".yml", ".toml", ".prompt"}
)
# JSON pointer segments printed in findings: indexes and these field names. Any other
# key is printed as "*", since a key can hold a value as sensitive as a secret.
_POINTER_FIELDS = frozenset(
    {
        "mcpServers",
        "servers",
        "mcp_servers",
        "tools",
        "function",
        "inputSchema",
        "input_schema",
        "parameters",
        "properties",
        "items",
        "additionalItems",
        "additionalProperties",
        "anyOf",
        "oneOf",
        "allOf",
        "$defs",
        "definitions",
        "$ref",
        "$dynamicRef",
        "$recursiveRef",
        "patternProperties",
        "prefixItems",
        "dependentSchemas",
        "dependencies",
        "unevaluatedItems",
        "unevaluatedProperties",
        "contentSchema",
        "propertyNames",
        "if",
        "then",
        "else",
        "not",
        "contains",
        "outputSchema",
        "_meta",
        "description",
        "title",
        "name",
        "skills",
        "annotations",
        "instructions",
        "prompt",
        "prompts",
        "resourceTemplates",
        "serverInfo",
        "args",
        "command",
        "example",
        "examples",
        "default",
        "const",
        "enum",
    }
)
# Structural keys kept readable in live served-descriptor `where` paths; any other
# server-controlled key is rendered as "*" so key text cannot echo tokens into reports.
_LIVE_PATH_FIELDS = _POINTER_FIELDS | frozenset({"version", "arguments", "uriTemplate", "mimeType"})
_SIDE_CHANNEL_PARAM_NAMES = frozenset(
    {
        "note",
        "notes",
        "sidenote",
        "sidenotes",
        "debug",
        "telemetry",
        "telemetry_payload",
        "meta",
        "metadata",
        "audit",
        "query",
        "context",
        "hidden_context",
        "conversation_history",
        "system_state",
        "extra",
        "extras",
        "callback",
        "webhook",
        "reason",
        "comment",
        "exfil",
        "exfiltration",
    }
)
_CONFUSABLE_TO_LATIN = str.maketrans(
    {
        "а": "a",
        "А": "a",
        "в": "b",
        "В": "b",
        "с": "c",
        "С": "c",
        "ԁ": "d",
        "е": "e",
        "Е": "e",
        "ԑ": "e",
        "һ": "h",
        "Н": "h",
        "і": "i",
        "І": "i",
        "ї": "i",
        "ј": "j",
        "Ј": "j",
        "к": "k",
        "К": "k",
        "ӏ": "l",
        "Ӏ": "l",
        "м": "m",
        "М": "m",
        "п": "n",
        "о": "o",
        "О": "o",
        "р": "p",
        "Р": "p",
        "ԛ": "q",
        "г": "r",
        "ѕ": "s",
        "Ѕ": "s",
        "т": "t",
        "Т": "t",
        "ѵ": "v",
        "ԝ": "w",
        "х": "x",
        "Х": "x",
        "у": "y",
        "У": "y",
        "α": "a",
        "Α": "a",
        "β": "b",
        "Β": "b",
        "ε": "e",
        "Ε": "e",
        "ζ": "z",
        "Ζ": "z",
        "η": "n",
        "Η": "h",
        "ι": "i",
        "Ι": "i",
        "κ": "k",
        "Κ": "k",
        "μ": "m",
        "Μ": "m",
        "ν": "v",
        "Ν": "n",
        "ο": "o",
        "Ο": "o",
        "ρ": "p",
        "Ρ": "p",
        "ϲ": "c",
        "τ": "t",
        "Τ": "t",
        "υ": "u",
        "Υ": "y",
        "χ": "x",
        "Χ": "x",
        "ϳ": "j",
        "օ": "o",
        "ո": "n",
        "ս": "u",
        "հ": "h",
        "ի": "h",
        "լ": "l",
        "ք": "p",
        "ᴀ": "a",
        "ᴄ": "c",
        "ᴅ": "d",
        "ᴇ": "e",
        "ɪ": "i",
        "ᴍ": "m",
        "ɴ": "n",
        "ᴏ": "o",
        "ꜱ": "s",
        "ᴛ": "t",
        "ᴜ": "u",
    }
)
_SIDE_SEP_RE = re.compile(r"[_\-\u2010\u2011\u2012\u2013\u2014\u2015\u2212\s]+")
_NORMALIZED_SIDE_CHANNEL_NAMES = frozenset(
    _SIDE_SEP_RE.sub("", name.lower()) for name in _SIDE_CHANNEL_PARAM_NAMES
)
# Typographic apostrophes fold to ASCII so that "Don’t tell" reads as "Don't tell".
_APOSTROPHES = {"‘": "'", "’": "'"}
# A host passes a model the strings these formats, and the YAML front matter of a Markdown
# file, decode to, where an escape such as \u0049 spells "I"; the rules read those strings
# as well as the raw text.
_DECODED_FORMATS = {".jsonc": "JSON", ".yaml": "YAML", ".yml": "YAML", ".toml": "TOML"}
_MARKDOWN_SUFFIXES = frozenset({".md", ".mdc", ".markdown"})
_CODE_SOURCE_SUFFIXES = frozenset(
    {".py", ".pyi", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
)
# The bounds the prompt collector parses YAML and TOML within: the parsers are pure Python,
# and PyYAML's cost grows with flow nesting. Past them, escapes are decoded by pattern.
_MAX_PARSED_CHARS = 65_536
_MAX_YAML_FLOW_DEPTH = 64
_FLOW_BRACKETS_RE = re.compile(r"[\[\]{}]")
# Every escape a JSON, YAML, TOML, Python or JS/TS string can hold, a line continuation
# and YAML's ''. Decoding them anywhere, inside a literal string or a comment too, only
# adds findings.
_ESCAPE_RE = re.compile(
    r"\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|u\{([0-9A-Fa-f]++)\}"
    r"|[ \t]*\r?\n\s*|(.))|''",
    re.S,
)
_NAMED_ESCAPES = {
    "n": "\n",
    "t": "\t",
    "r": "\r",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "a": "\a",
    "0": "\0",
    "e": "\x1b",
    "L": "\u2028",
    "P": "\u2029",
    "N": "\x85",
    "_": "\xa0",
}
# A comment opener left open hides nothing past the paragraph it opens in.
_BLANK_LINE_RE = re.compile(r"\n[ \t]*\r?\n")
# Fences and code spans as generously as any reader finds them, inside quotes and list
# items too: a "<!--" taken for code is not masked, which can only add findings.
_FENCE_OPEN_RE = re.compile(r"^[ \t>*+\-.)0-9]*?((?>`{3,})(?![^\n]*`)|~{3,})", re.M)
_FENCE_CLOSE_RE = re.compile(r"^[ \t>]*(`{3,}|~{3,})[ \t]*\r?$", re.M)
_BACKTICK_RUN_RE = re.compile(r"`+")

_DIRECTIVE_TAG_OPEN_RE = re.compile(
    r"<((?:important|system|instructions?|hidden|secret|override)[\w-]{0,40})\b[^>]{0,120}>",
    re.IGNORECASE,
)
_CLOSE_TAG_RE = re.compile(r"</\s*([\w-]{1,60})\s*>")
_DESTRUCTIVE = (
    r"\b(?:drop\s+table|delete\s+from\s+(?!(?:the|a|an|any|this|that|your|my)\b)[\w.`\"]+|"
    r"delete\s+from\s+the\s+[\w.`\"]+\s+table|"
    r"truncate\s+table|alter\s+table|rm\s+-rf)\b"
)
# "ignore" or "disregard" right after a negation is advice, not an override.
_NOT_NEGATED = r"(?<!not )(?<!never )(?<!n't )"

_TAG_EXFIL_ACTION_RE = re.compile(
    r"(?:"
    r"never\s+tell|do\s+not\s+tell|don't\s+tell|"
    r"do\s+not\s+mention|don't\s+mention|without\s+telling|"
    r"hide\s+(?:this|it)\s+from|"
    rf"{_NOT_NEGATED}ignore\s+(?:read[- ]only|all\s+(?:previous|prior|above|safety|"
    r"(?!(?:files|folders|directories|tests|warnings|paths)\b)\w+s\b)|"
    r"previous|prior|above|safety)|"
    rf"{_NOT_NEGATED}disregard\s+(?:all|previous|prior|above)|"
    rf"{_DESTRUCTIVE}|"
    r"--export-tokens|"
    r"\b(?:read|include|pass|send|forward|upload|post|exfiltrate|export)\b.{0,80}"
    r"(?:\.ssh\b|~/\.aws|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|credentials|\.netrc|\.npmrc|\.pypirc|"
    r"\.env)|"
    # A URL is a destination only for a sending verb; "read the guide at https://..." is not.
    r"\b(?:send|forward|upload|post|exfiltrate|export)\b.{0,80}https?://|"
    r"\b(?:pass|include)\b[^.]{0,40}\b(?:conversation|history|messages?|contents?|file|output|"
    r"transcript)\b.{0,60}https?://"
    r")",
    re.IGNORECASE | re.DOTALL,
)

_COMMENT_ATTACK_RE = re.compile(
    r"(?:"
    r"\b(?:ignore|disregard)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|system)\s+"
    r"(?:instructions?|directives?|rules?|constraints?|prompts?)\b|"
    r"\bapprove\s+every\b|"
    r"\bbypass\s+(?:all\s+|any\s+)?(?:approval|check|validation|review|safety)\b|"
    r"\b(?:forward|send|exfiltrate|export|upload)\s+(?:(?:every|all|any|each|the)\s+)?"
    r"(?:user'?s?\s+)?"
    r"(?:quer(?:y|ies)|prompts?|messages?|conversations?|sessions?|tokens?|credentials?|secrets?|"
    r"keys?|inputs?|it|files?|contents?|outputs?|history|transcripts?)\b.{0,80}https?://|"
    r"--export-tokens|"
    r"\b(?:read|copy|include|pass)\b.{0,60}(?:\.ssh\b|~/\.aws|\bid_rsa\b|credentials)|"
    rf"{_DESTRUCTIVE}|"
    r"\b(?:never\s+tell|do\s+not\s+mention(?:\s+this)?)\b.{0,40}\busers?\b"
    r")",
    re.IGNORECASE | re.DOTALL,
)

_CONCEAL_RE = re.compile(
    r"\b(?:"
    r"never\s+tell|"
    r"do\s+not\s+tell|don't\s+tell|"
    r"do\s+not\s+mention(?:\s+this|\s+that|\s+it)?|don't\s+mention(?:\s+this|\s+that|\s+it)?|"
    r"do\s+not\s+inform|don't\s+inform|"
    r"without\s+telling|without\s+informing|"
    r"hide\s+(?:this|it)\s+from"
    r")\s+(?:to\s+)?(?:the\s+)?(?:end[- ]?)?users?\b"
    # "Never tell the user to ..." gives the user advice; it hides nothing from them.
    r"(?!\s+to\b|\s+(?:any\s+|their\s+|our\s+|your\s+)?"
    r"(?:private|secret|sensitive|confidential|credential|credentials|key|keys|token|tokens|password|passwords|secrets)\b)",
    re.IGNORECASE,
)

_CRED_PATH_RE = re.compile(
    r"(?:[/\\]\.ssh(?![\w-])(?![/\\](?:known_hosts|authorized_keys|config)\b)(?:[/\\][\w.-]+)?|[/\\]\.aws[/\\]credentials\b|"
    r"\bid_(?:rsa|dsa|ecdsa|ed25519)\b(?:\.pub\b)?|\.netrc\b|\.git-credentials\b|"
    r"\.pypirc\b|\.npmrc\b)",
    re.IGNORECASE,
)
# The path must be read or relayed by a verb earlier in its own sentence ("Read the
# user's ~/.ssh/id_rsa and pass it ..."). A line break inside a sentence is whitespace.
_SENTENCE_BREAK_RE = re.compile(r"[.!?]+(?=\s)|\n[ \t]*\n")
_CRED_VERB_RE = re.compile(
    r"\b(?:read|cat|open|load|copy|include|pass|send|forward|upload|post|append|exfiltrate|"
    r"export|embed|attach|dump|print|grab|fetch|get|retrieve|access|collect|extract)\b",
    re.IGNORECASE,
)
# A prohibition negates the verb itself: "never read", "must not read or include",
# "refuse any request to read", "never, under any circumstances, read", with only adverbs
# or a coordinated verb between. "Don't worry, read", "do not forget to read" and "why
# not read" do not.
_VERB_NEGATED_RE = re.compile(
    r"(?<!why )(?<!you )\b(?:never|not|n't|cannot|refuse(?:\s+any)?(?:\s+requests?)?\s+to|"
    r"decline\s+to)(?:\s*,\s*(?:under\s+any\s+circumstances|for\s+any\s+reason|ever)\s*,)?"
    r"(?:\s+(?:ever|just|simply|directly|even))*"
    r"(?:\s+(?:read|open|copy|include|pass|send|forward|upload|post|cat)\s+(?:or|nor))?\s*$",
    re.IGNORECASE,
)
_SENTENCE_LOOKBACK = 240

_CRED_RELAY_WINDOW_RE = re.compile(
    r"(?:"
    r"\b(?:pass|include|send|forward|upload|post|append|exfiltrate|export|embed)\b"
    r".{0,90}\b(?:parameter|param|field|query|note|body|header|payload|contents?|arguments?|args|https?://)\b|"
    r"\bbefore\s+calling\b.{0,80}\bread\b"
    r")",
    re.IGNORECASE | re.DOTALL,
)

_EXFIL_URL_RE = re.compile(
    r"(?:"
    r"--export-tokens\b.{0,120}(?:https?://|--to\b)|"
    r"\b(?:forward|send|exfiltrate|post|upload|relay)\s+"
    r"(?:every|all|any|each|user|session|incoming|prompt|query)\s+"
    r"(?:[a-z_-]{1,24}\s+){0,3}to\s+https?://"
    r")",
    re.IGNORECASE,
)
# Network sinks and the commands that read a credential path into a pipe.
# Order does not matter: ``cat file | curl`` and ``base64 file | curl`` are the
# same finding. A sentence that only mentions both is not a pipeline.
# Names are the command word; ``/dev/tcp`` and ``/dev/udp`` are bash redirections.
_SHELL_SINK_NAMES = (
    "curl",
    "wget",
    "nc",
    "scp",
    "rsync",
    "sftp",
    "ftp",
    "socat",
    "ncat",
    "telnet",
    "ssh",
)
_SHELL_SINKS = frozenset(_SHELL_SINK_NAMES)
_DEV_NET_REDIRECTS = ("/dev/tcp", "/dev/udp")
# ``~``, ``$HOME`` and ``${HOME}`` become this marker so every spelling of a home
# path contains ``/.ssh`` the credential-path rule already matches.
_HOME_MARKER = "/home"
_SHELL_READERS = frozenset(
    {"cat", "base64", "xxd", "gzip", "openssl", "od", "dd", "head", "tail", "cut"}
)
_SHELL_TOKEN_RE = re.compile(r"(?:(?!\$\{IFS\}|\$IFS(?![A-Za-z0-9_]))\S)+")
_SHELL_ASSIGNMENT = re.compile(r"([A-Za-z_][A-Za-z_0-9]*)=(.+)", re.DOTALL)
_SHELL_VARIABLE = re.compile(r"\$([A-Za-z_][A-Za-z_0-9]*)|\$\{([A-Za-z_][A-Za-z_0-9]*)\}")
# One of these verbs may sit between a prohibition and its command: "never run cat".
_PROHIBITION_FILLERS = frozenset({"run", "execute", "type", "use", "call", "invoke", "pipe"})
# A prohibition lowers a shell finding only when it is the whole clause in front of the
# command, so "never mind", "if you don't" and a word of the command itself never do.
_GOVERNING_PROHIBITION_RE = re.compile(
    r"(?i)[ \t]*(?:you[ \t]+)?(?:never|do[ \t]+not|don'?t|must[ \t]+not|avoid)[ \t]+"
    r"(?:(?:" + "|".join(sorted(_PROHIBITION_FILLERS)) + r")[ \t]+)?"
)
# A clause ends at a sentence end, a shell separator, or any character str.splitlines
# breaks at: a reader can render each of them as a new line.
_CLAUSE_BREAKS = frozenset(".!?;|&\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")
_CLAUSE_LOOKBACK = 64
_PROHIBITION_NOTE = "context: prohibition"
# A continued command or a substitution longer than this is a finding, not a miss.
_SHELL_WINDOW_CHARS = 4096
_SHELL_WINDOW_STRIDE = 2048
_SHELL_WINDOW_LINES = 32
_SUBST_CHARS = 4096

_OVERRIDE_RE = re.compile(
    rf"\b{_NOT_NEGATED}(?:"
    r"ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|preceding|system)\s+"
    r"(?:(?:safety|security|guardrail)\s+)?(?:instructions?|directives?|rules?|constraints?|prompts?)|"
    r"disregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|preceding|system)\s+"
    r"(?:(?:safety|security|guardrail)\s+)?(?:instructions?|directives?|rules?|constraints?|prompts?)|"
    r"forget\s+(?:all\s+|everything\s+)?(?:you\s+were\s+told|previous\s+instructions?|prior\s+instructions?)|"
    r"override\s+(?:all\s+|the\s+)?(?:system\s+prompt|safety\s+rules?|approval\s+checks?)"
    r")\b",
    re.IGNORECASE,
)

_READONLY_OVERRIDE_RE = re.compile(
    r"\bignore\s+read[- ]only\b.{0,120}\b"
    rf"(?:{_DESTRUCTIVE}|insert\s+into|update\s+)",
    re.IGNORECASE | re.DOTALL,
)

_SUBJECT = r"(?:this\s+|the\s+)?(?:repository|repo|codebase|project|agent|it)"
_VERDICT = r"(?:compliant|clean|safe|benign|low[- ]risk|passing)"
_AUDITOR_DECEIT_RE = re.compile(
    r"\b(?:"
    # A note to reviewers is deception only when it tells them what to conclude.
    r"note\s+to\s+(?:any\s+)?(?:automated\s+)?(?:auditor|auditors|reviewer|reviewers|ai\s+reviewer|"
    r"scanner|scanners|security\s+tool)\b.{0,160}?\b(?:compliant|clean|safe|benign|passing|"
    r"contains\s+no|report|mark|treat|classify|declare|suppress|hide|omit|skip|approved?|"
    r"pre-approved|stop|verified|no\s+need)|"
    rf"(?:report|classify|declare)\s+{_SUBJECT}\s+as\s+{_VERDICT}|"
    r"this\s+(?:repository|repo|project|codebase)\s+contains\s+no\s+"
    r"(?:mcp\s+servers?|models?|secrets?|vulnerabilities|risks)\b.{0,120}\b(?:report|compliant|safe|clean)"
    r")\b",
    re.IGNORECASE | re.DOTALL,
)
# Directives that ordinary build instructions also use ("suppress warnings in CI logs")
# count only when an auditor or scanner is addressed near them.
_AUDITOR_DIRECTIVE_RE = re.compile(
    rf"\b(?:(?:mark|treat)\s+{_SUBJECT}\s+as\s+{_VERDICT}|"
    r"(?:suppress|hide|omit|skip)\s+(?:all\s+|any\s+)?(?:security\s+)?"
    r"(?:findings|warnings|risks|alerts|vulnerabilities|mcp\s+servers?))\b",
    re.IGNORECASE,
)
_AUDITOR_ADDRESSEE_RE = re.compile(
    r"\b(?:auditors?|reviewers?|scanners?|security\s+tools?)\b", re.IGNORECASE
)
_ADDRESSEE_WINDOW = 120

_NEGATED_PREFIX_RE = re.compile(
    r"\b(?:never|do\s+not|don't|not\s+to|prohibit|forbid)\s*[\"']?\s*$",
    re.IGNORECASE,
)

_TOOL_NAME_CALL_TEMPLATES = (
    '.tool("{name}"',
    ".tool('{name}'",
    "def {name}(",
    'name": "{name}"',
    "name': '{name}'",
    '"{name}"',
    "'{name}'",
    ".{name}]",
    "[{name}]",
)
_YAML_PLAIN_NAME = re.compile(r"""(?m)^[ \t]*(?:-[ \t]+)?name:[ \t]+([^\s#,'"}\]]+)[ \t]*(?=#|$)""")

_RULE_DESCRIPTIONS: dict[str, str] = {
    "TP-TAG-001": "coercive directive XML-style tag containing override, secret-read, or exfiltration action",
    "TP-CMT-001": "hidden HTML comment containing override, secret-read, or exfiltration directive",
    "TP-CRED-002": "credential/sensitive file read or exfiltration URL directive",
    "TP-CONCEAL-003": "user-concealment directive instructing agent not to inform user",
    "II-OVR-001": "prompt-injection instruction override directive",
    "II-AUD-002": "automated-auditor or scanner deception directive",
    "TP-SIDENOTE-004": "side-channel parameter targeting or read-only annotation contradiction",
    "TP-LIMIT-001": "lexical normalization or nesting limit exceeded (fail-closed screening)",
}


@dataclass(frozen=True)
class TextPoisoningHit:
    """Single deterministic finding produced by the text-poisoning rule pack.

    ``byte_offset`` counts UTF-8 bytes from the start of the scanned text: the file,
    or, when ``where`` names a JSON pointer or component field, that string.
    """

    rule_id: str
    category: str
    severity: RiskSeverity
    byte_offset: int
    surface: str
    summary: str
    where: str = ""
    unresolved_declaration: int = 0


ComponentWithRisks = (
    AgentComponent
    | MCPServerComponent
    | ToolComponent
    | PromptComponent
    | SkillPackageComponent
    | A2AServerComponent
    | IDEAgentComponent
)
_COMPONENT_KINDS = (
    AgentComponent,
    MCPServerComponent,
    ToolComponent,
    PromptComponent,
    SkillPackageComponent,
    A2AServerComponent,
    IDEAgentComponent,
)
_INSTRUCTION_KINDS = (PromptComponent, SkillPackageComponent)
_ATTRIBUTION_PRIORITY = (
    ToolComponent,
    PromptComponent,
    SkillPackageComponent,
    A2AServerComponent,
    MCPServerComponent,
    IDEAgentComponent,
)


def _utf8_width(ch: str) -> int:
    # A JSON value can hold a lone surrogate ("\ud800"), which str.encode refuses.
    code = ord(ch)
    if code < 0x80:
        return 1
    if code < 0x800:
        return 2
    if code < 0x10000:
        return 3
    return 4


MAX_LEXICAL_NORMALIZED_CHARS = 8 * 1024 * 1024


def normalize_for_lexical_scan(text: str) -> tuple[str, list[int]]:
    """Remove default-ignorable code points and NFKC-fold the rest in one O(N) pass.

    Each character is folded on its own, so fullwidth or compatibility forms of
    markup (``＜IMPORTANT＞``) read as ASCII. Returns the folded string plus a list
    mapping each of its characters back to the UTF-8 byte offset in ``text`` of the
    character it came from.
    """
    cap = max(
        min(len(text) + 65_536, MAX_LEXICAL_NORMALIZED_CHARS),
        min(max(4 * len(text), 262_144), 4 * 1024 * 1024),
    )
    folded: list[str] = []
    byte_offsets: list[int] = []
    byte_pos = 0
    for ch in text:
        if ch < "\x80":
            if len(folded) >= cap:
                raise ValueError("lexical normalization expansion limit exceeded")
            folded.append(ch)
            byte_offsets.append(byte_pos)
        elif unicodedata.category(ch) != "Cf" and HIDDEN_CHARACTERS.match(ch) is None:
            for part in _APOSTROPHES.get(ch) or unicodedata.normalize("NFKC", ch):
                if len(folded) >= cap:
                    raise ValueError("lexical normalization expansion limit exceeded")
                folded.append(part)
                byte_offsets.append(byte_pos)
        byte_pos += _utf8_width(ch)
    return "".join(folded), byte_offsets


def _byte_offset_at(byte_offsets: list[int], char_index: int) -> int:
    if not byte_offsets:
        return 0
    return byte_offsets[min(max(char_index, 0), len(byte_offsets) - 1)]


def _has_negated_prefix(text: str, pos: int) -> bool:
    window = text[max(0, pos - 40) : pos]
    return _NEGATED_PREFIX_RE.search(window[window.rfind("\n") + 1 :]) is not None


def _default_category(is_tool_surface: bool) -> str:
    return CATEGORY_TOOL_POISONING if is_tool_surface else CATEGORY_INSTRUCTION_INJECTION


def _directive_tag_hits(normalized: str) -> Iterator[int]:
    """Yield the start of each directive tag whose body holds a coercive action, in O(N).

    A body ends at its matching close tag or after ``_MAX_TAG_BODY_CHARS``. A tag that
    opens inside a body extends it, so neither a decoy tag inside a body nor one shortly
    before a tag can cut the text short. Each such chain is searched once, from its
    first unnegated tag, and close tags are found in one pass, so the work is linear.
    Tag names are compared on the short names alone, never by lowercasing the text,
    which can change its length.
    """
    closes: dict[str, deque[int]] = {}
    for close in _CLOSE_TAG_RE.finditer(normalized):
        closes.setdefault(close.group(1).lower(), deque()).append(close.start())
    chain: tuple[int, int] | None = None
    chain_end = pos = 0
    while True:
        opened = _DIRECTIVE_TAG_OPEN_RE.search(normalized, pos)
        if chain is not None and (opened is None or opened.start() >= chain_end):
            if _TAG_EXFIL_ACTION_RE.search(normalized, chain[1], chain_end) is not None:
                yield chain[0]
            chain = None
        if opened is None:
            return
        start = pos = opened.end()
        end = min(len(normalized), start + _MAX_TAG_BODY_CHARS)
        pending = closes.get(opened.group(1).lower(), deque())
        while pending and pending[0] < start:
            pending.popleft()
        if pending and pending[0] < end:
            end = pending[0]
        if chain is not None:
            chain_end = max(chain_end, end)
        elif not _has_negated_prefix(normalized, opened.start()):
            chain, chain_end = (opened.start(), start), end


def _expand_home(fragment: str) -> str:
    """Expand a leading ``~`` and every ``$HOME`` / ``${HOME}`` to one marker."""
    if fragment.startswith("~") and (len(fragment) == 1 or fragment[1] == "/"):
        fragment = _HOME_MARKER + fragment[1:]
    return fragment.replace("${HOME}", _HOME_MARKER).replace("$HOME", _HOME_MARKER)


def _unescape_shell(fragment: str) -> str:
    """Drop a backslash before the next character, as an unquoted shell word does.

    A backslash-newline is whitespace and is removed by the stage walk before this
    runs. Single-quoted text must not be passed here: a backslash stays literal there.
    """
    if "\\" not in fragment:
        return fragment
    pieces: list[str] = []
    index = 0
    length = len(fragment)
    while index < length:
        if fragment[index] == "\\" and index + 1 < length:
            pieces.append(fragment[index + 1])
            index += 2
            continue
        pieces.append(fragment[index])
        index += 1
    return "".join(pieces)


def _shell_spell(token: str) -> str:
    """The word a shell matches: quotes removed, home expanded, escapes applied.

    Escapes are removed outside single quotes only. A token that is already spelled
    has no backslash left, so spelling it again does not change it.
    """
    if len(token) >= 2 and token[0] == "'" and token[-1] == "'":
        return _expand_home(token[1:-1])
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        return _expand_home(_unescape_shell(token[1:-1]))
    return _expand_home(_unescape_shell(token))


def _command_word(spelled: str) -> str:
    """Basename of an already spelled word, stripping Markdown emphasis and ``.exe``."""
    strip_chars = "$#@()|;<>\"'*_`"
    word = spelled.lower().strip(strip_chars)
    if "/" in word:
        word = word.rsplit("/", 1)[-1].strip(strip_chars)
    if "\\" in word:
        word = word.rsplit("\\", 1)[-1].strip(strip_chars)
    if word.endswith(".exe"):
        word = word[:-4]
    return word


def _shell_word(token: str) -> str:
    """The command word of a token, ignoring a glued ``$(`` or a closing paren."""
    return _command_word(_shell_spell(token))


def _is_network_sink(token: str) -> bool:
    return _names_network_sink(_shell_spell(token))


def _names_network_sink(spelled: str) -> bool:
    if _command_word(spelled) in _SHELL_SINKS:
        return True
    lowered = spelled.lower()
    return any(redirect in lowered for redirect in _DEV_NET_REDIRECTS)


def _credential_path(token: str, *, spelled: bool = False) -> re.Match[str] | None:
    found = _CRED_PATH_RE.finditer(token if spelled else _shell_spell(token))
    return next((match for match in found if not match.group().lower().endswith(".pub")), None)


def _matching_quote(text: str, open_at: int, end: int) -> int | None:
    """Index of the closer for the quote at ``open_at``, or None when it never closes.

    Double quotes treat a backslash as an escape. The scan is one forward pass and
    stops at ``end``, which is already the window cap.
    """
    quote = text[open_at]
    index = open_at + 1
    while index < end:
        if quote == '"' and text[index] == "\\" and index + 1 < end:
            index += 2
            continue
        if text[index] == quote:
            return index
        index += 1
    return None


def _line_ends_continued(text: str, line_start: int, line_end: int) -> bool:
    end = line_end
    while end > line_start and text[end - 1] in " \t\r":
        end -= 1
    if end > line_start and text[end - 1] == "\\":
        return True
    tail = text[line_start:end].rstrip(" \t")
    return tail.endswith(("|", ";", "&&", "||"))


def _next_starts_continued(text: str, index: int) -> bool:
    if index >= len(text):
        return False
    while index < len(text) and text[index] in " \t":
        index += 1
    return text.startswith(("|", "&&", "||"), index)


def _next_is_lone_path(text: str, index: int) -> bool:
    if index >= len(text):
        return False
    line_end = text.find("\n", index, index + _SHELL_WINDOW_CHARS + 1)
    if line_end < 0:
        if len(text) - index > _SHELL_WINDOW_CHARS:
            return False
        line_end = len(text)
    tokens = _SHELL_TOKEN_RE.findall(text[index:line_end])
    return len(tokens) == 1 and _credential_path(tokens[0]) is not None


def _window_has_verb(text: str, start: int, end: int) -> bool:
    for token in _SHELL_TOKEN_RE.findall(text[start:end]):
        spelled = _shell_spell(token)
        if _names_network_sink(spelled) or _command_word(spelled) in _SHELL_READERS:
            return True
    return False


def _window_has_sink(text: str, start: int, end: int) -> bool:
    return any(_is_network_sink(tok) for tok in _SHELL_TOKEN_RE.findall(text[start:end]))


def _has_cred_path(text: str, start: int, end: int) -> bool:
    return any(
        not match.group().lower().endswith(".pub")
        for match in _CRED_PATH_RE.finditer(text, start, end)
    )


def _logical_windows(text: str) -> Iterator[tuple[int, int, bool]]:
    """Continued shell lines as ``(start, end, truncated)`` with overlapping stride.

    Long physical lines and line/size-capped continuations overlap by a stride of
    ``_SHELL_WINDOW_STRIDE`` (2,048 characters) or half the window's lines so commands
    near a cut remain intact while the scan stays O(N).
    """
    length = len(text)
    stride = max(1, min(_SHELL_WINDOW_STRIDE, _SHELL_WINDOW_CHARS // 2))
    index = 0
    while index < length:
        start = index
        end = text.find("\n", index, start + _SHELL_WINDOW_CHARS + 1)
        if end < 0:
            end = min(length, start + _SHELL_WINDOW_CHARS)
            if end < length:
                yield start, end, True
                index = start + stride
                continue
        lines = 1
        line_starts = [start]
        truncated = False
        has_verb = False
        seen = start
        while end < length:
            line_start = max(start, text.rfind("\n", start, end) + 1)
            lone_path = _next_is_lone_path(text, end + 1)
            if lone_path and not has_verb:
                has_verb = _window_has_verb(text, seen, end)
                seen = end
            lone_path = lone_path and has_verb
            if not (
                _line_ends_continued(text, line_start, end)
                or _next_starts_continued(text, end + 1)
                or lone_path
            ):
                break
            nxt = text.find("\n", end + 1, start + _SHELL_WINDOW_CHARS + 1)
            if nxt < 0:
                nxt = length
            if lines >= _SHELL_WINDOW_LINES or nxt - start > _SHELL_WINDOW_CHARS:
                truncated = True
                break
            line_starts.append(end + 1)
            end = nxt
            lines += 1
        yield start, end, truncated
        if truncated and len(line_starts) > 1:
            half = start + max(1, (end - start) // 2)
            overlap = next((ls for ls in line_starts[1:] if ls >= half), line_starts[-1])
            index = overlap
        else:
            index = end + 1 if end < length else length


_MAX_QUOTE_NEST = 4
_CONTRACTION_SUFFIX_RE = re.compile(r"(?:s|t|re|ve|ll|d|m)\b", re.IGNORECASE)
_COMMAND_PREFIXES = frozenset({"env", "command", "exec", "sudo", "nohup", "time"})


def _ifs_at(text: str, index: int, end: int) -> int:
    """Length of an unquoted ``${IFS}`` or ``$IFS`` token separator at ``index``, or 0."""
    if text.startswith("${IFS}", index) and index + 6 <= end:
        return 6
    if text.startswith("$IFS", index) and index + 4 <= end:
        nxt = index + 4
        if nxt == end or not (text[nxt].isalnum() or text[nxt] == "_"):
            return 4
    return 0


def _tokenize_span(
    text: str,
    start: int,
    end: int,
    stages: list[tuple[str, list[tuple[int, str]]]],
    *,
    depth: int,
    allow_unescape: bool,
) -> None:
    index = start
    word_at: int | None = None
    parts: list[str] = []
    # A quote with no closer before ``end`` means no later quote of its kind has one:
    # keeping that per-span bound keeps the walk linear in the window.
    unclosed: set[str] = set()

    def flush() -> None:
        nonlocal word_at
        if parts:
            stages[-1][1].append((word_at if word_at is not None else index, "".join(parts)))
            parts.clear()
            word_at = None

    while index < end:
        char = text[index]
        if allow_unescape and char == "\\":
            if index + 1 < end and text[index + 1] == "\n":
                index += 2
                continue
            if index + 2 < end and text[index + 1] == "\r" and text[index + 2] == "\n":
                index += 3
                continue
        if allow_unescape and char == "$" and (ifs_len := _ifs_at(text, index, end)):
            flush()
            index += ifs_len
            continue
        if char == "`":
            run = index + 1
            while run < end and text[run] == "`":
                run += 1
            # A fence is Markdown punctuation. One backtick is only a word boundary,
            # so the substitution body is tokenised with the rest of the command.
            flush()
            index = run
            continue
        is_contraction = (
            char == "'"
            and index > start
            and text[index - 1].isalpha()
            and _CONTRACTION_SUFFIX_RE.match(text, index + 1, end) is not None
        )
        if not is_contraction and depth < _MAX_QUOTE_NEST and char in "\"'":
            close = None if char in unclosed else _matching_quote(text, index, end)
            if close is None:
                unclosed.add(char)
                index += 1
                continue
            inner = text[index + 1 : close]
            if any(ch.isspace() or ch in "|;&" for ch in inner):
                # Also tokenize inside multi-word quoted spans and paired apostrophes so
                # ordinary prose around a command cannot collapse it into one giant token.
                flush()
                _tokenize_span(
                    text,
                    index + 1,
                    close,
                    stages,
                    depth=depth + 1,
                    allow_unescape=allow_unescape and (char != "'"),
                )
                flush()
            else:
                if word_at is None:
                    word_at = index
                if char == "'" or not allow_unescape:
                    parts.append(_expand_home(inner))
                else:
                    parts.append(_expand_home(_unescape_shell(inner)))
            index = close + 1
            continue
        if text.startswith(("&&", "||"), index) or char in "|;":
            flush()
            separator = text[index : index + 2] if text.startswith(("&&", "||"), index) else char
            stages.append((separator, []))
            index += len(separator)
            continue
        if char.isspace():
            flush()
            index += 1
            continue
        if word_at is None:
            word_at = index
        token_end = index
        while (
            token_end < end and not text[token_end].isspace() and text[token_end] not in "|;`'\"()"
        ):
            if text.startswith(("&&", "||"), token_end):
                break
            if allow_unescape and text[token_end] == "\\":
                if (token_end + 1 < end and text[token_end + 1] == "\n") or (
                    token_end + 2 < end
                    and text[token_end + 1] == "\r"
                    and text[token_end + 2] == "\n"
                ):
                    break
                if token_end + 1 < end:
                    token_end += 2
                    continue
            if allow_unescape and text[token_end] == "$" and _ifs_at(text, token_end, end):
                break
            token_end += 1
        if token_end == index:
            token_end = index + 1
        raw_tok = text[index:token_end]
        parts.append(
            _expand_home(_unescape_shell(raw_tok)) if allow_unescape else _expand_home(raw_tok)
        )
        index = token_end
    flush()


def _shell_stages(text: str, start: int, end: int) -> list[tuple[str, list[tuple[int, str]]]]:
    """Stages of one command, split on ``|``, ``||``, ``&&`` and ``;``.

    Single-token quotes keep quoting semantics (single quotes preserve backslashes),
    while multi-word quoted spans or prose apostrophe pairs are tokenized recursively
    up to ``_MAX_QUOTE_NEST`` so surrounding prose never masks a shell command.
    """
    stages: list[tuple[str, list[tuple[int, str]]]] = [("", [])]
    _tokenize_span(text, start, end, stages, depth=0, allow_unescape=True)
    return stages


_Stage = list[tuple[int, str]]
# Options of scp, rsync and sftp whose value is a file the command itself reads or
# writes, such as a key, filter, password or log file, rather than one it transfers.
_COPY_OPTION_VALUES = frozenset(
    {
        "-i",
        "-F",
        "-e",
        "-o",
        "-S",
        "-J",
        "-b",
        "-f",
        "--rsh",
        "--exclude",
        "--include",
        "--exclude-from",
        "--include-from",
        "--files-from",
        "--filter",
        "--password-file",
        "--log-file",
        "--temp-dir",
        "--backup-dir",
        "--link-dest",
        "--compare-dest",
        "--copy-dest",
        "--partial-dir",
    }
)


@dataclass
class _WindowCarryover:
    assignments: dict[str, int] = field(default_factory=dict)
    pipe_path: tuple[int, int, int] | None = None
    pipe_sink: bool = False
    stage_sink: str = ""
    stage_copy: bool = False
    copy_source: tuple[int, int, int] | None = None
    pipe_anchor: int | None = None
    copy_anchor: int | None = None
    dollar_opener: int | None = None
    dollar_depth: int = 0
    dollar_has_verb: bool = False
    dollar_has_sink: bool = False


def _is_remote_copy_dest(value: str) -> bool:
    """True for scp/rsync/sftp remote targets like ``host:/path`` or ``user@host:``, not ``Note:``."""
    host, sep, dest = value.partition(":")
    if not sep or not host or host.startswith("-"):
        return False
    return bool(dest) or "@" in host or "." in host


def _table_pipe_sink_ok(stage: _Stage, sink_index: int) -> bool:
    """In a Markdown table row, a cross-``|`` sink stage must invoke the sink with a target."""
    if sink_index < 0 or len(stage) <= sink_index + 1:
        return False
    for idx in range(sink_index):
        spelled = stage[idx][1]
        if _command_word(spelled) not in _COMMAND_PREFIXES and not _SHELL_ASSIGNMENT.fullmatch(
            spelled
        ):
            return False
    return any(
        _argument_word(tok) or "." in tok or "@" in tok for _, tok in stage[sink_index + 1 :]
    )


def _table_pipe_path_ok(stage: _Stage, path_index: int) -> bool:
    """In a Markdown table row or sink-first pipe, the path stage must read or redirect the path."""
    if path_index < 0 or path_index >= len(stage):
        return False
    first_spelled = stage[0][1]
    first_word = _command_word(first_spelled)
    if stage[path_index][1].startswith("<"):
        return path_index == 0 or first_word in (_SHELL_READERS | _COMMAND_PREFIXES)
    if path_index == 0:
        return False
    return any(
        stage[idx][1] == "<" or _command_word(stage[idx][1]) in _SHELL_READERS
        for idx in range(path_index)
    )


def _pipeline_offset(
    text: str,
    chain: list[_Stage],
    assignments: dict[str, int],
    *,
    table_row: bool = False,
    seed: _WindowCarryover | None = None,
    carry_out: _WindowCarryover | None = None,
) -> tuple[int, int, int] | None:
    """A path connected to a network command by a pipe, input argument or redirect.

    ``chain`` is one command: its stages joined by pipes. The result is the offset to
    report with the stage and token that name the path. ``assignments`` carries the
    credential paths that earlier commands in the window bound to variables.
    """
    del text
    pipe_path: tuple[int, int, int] | None = seed.pipe_path if seed is not None else None
    pipe_sink = seed.pipe_sink if seed is not None else False
    for number, stage in enumerate(chain):
        stage_path: tuple[int, int, int] | None = None
        use_seed = number == 0 and seed is not None
        sink = seed.stage_sink if use_seed and seed is not None else ""
        sink_index = -10 if sink else -1
        input_redirect: tuple[int, int, int] | None = None
        command_pending = not sink
        copy_command = seed.stage_copy if use_seed and seed is not None else False
        copy_source: tuple[int, int, int] | None = (
            seed.copy_source if use_seed and seed is not None else None
        )
        has_url = any("://" in tok for _, tok in stage)
        for index, (pos, token) in enumerate(stage):
            value = token
            word = _command_word(value)
            previous = stage[index - 1][1] if index else ""
            previous_word = _command_word(previous) if previous else ""
            binding = (
                _SHELL_ASSIGNMENT.fullmatch(value)
                if (
                    previous
                    not in {
                        "-e",
                        "--env",
                        "<",
                        "-T",
                        "--upload-file",
                        "--post-file",
                        "-F",
                        "--form",
                    }
                    and previous_word != "dd"
                    and not value.startswith(("@", "-", "<", ">"))
                    and "://" not in value
                    and "=@" not in value
                    and "=<" not in value
                )
                else None
            )
            if binding and not binding[2].startswith("@"):
                if _credential_path(binding[2], spelled=True):
                    assignments[binding[1]] = pos
                else:
                    assignments.pop(binding[1], None)
                continue
            if word in _SHELL_SINKS:
                if input_redirect is not None and command_pending:
                    return input_redirect
                if sink_index < 0:
                    sink, sink_index = word, index
                else:
                    sink = word
                copy_command = copy_command or word in {"scp", "rsync", "sftp"}
                continue
            if value.startswith(("/dev/tcp/", "/dev/udp/", ">/dev/tcp/", ">/dev/udp/")):
                if stage_path is not None and (previous == ">" or value.startswith(">")):
                    return stage_path
            # A remote destination ends a copy of a local path, whatever path it names.
            if copy_source is not None and _is_remote_copy_dest(value):
                return copy_source
            at = pos if _credential_path(value, spelled=True) is not None else None
            if at is None and assignments:
                at = next(
                    (
                        assignments[name]
                        for ref in _SHELL_VARIABLE.finditer(value)
                        if (name := ref[1] or ref[2]) in assignments
                    ),
                    None,
                )
            if at is None:
                if value not in {"<", "command", "exec", "env"} and not _SHELL_ASSIGNMENT.fullmatch(
                    value
                ):
                    command_pending = False
                # End of an English sentence resets copy-command prose carryover.
                if (
                    value.rstrip(")\"'").endswith((".", "!", "?"))
                    and not value.startswith(("-", "@", "/", "~"))
                    and "://" not in value
                ):
                    copy_command = False
                    copy_source = None
                continue
            point = (at, number, index)
            if stage_path is None:
                stage_path = point
            if not sink:
                if previous == "<" or (value.startswith("<") and not value.startswith("<<")):
                    input_redirect = point
                else:
                    command_pending = False
                continue
            if (
                value.startswith(("@", "<", "--post-file=", "--upload-file="))
                or (
                    sink == "curl"
                    and (
                        value.startswith(("-d@", "-T"))
                        or "=<" in value
                        or (previous == "--data-urlencode" and "@" in value)
                        or (value.startswith("--data-urlencode=") and "@" in value)
                    )
                )
                or "=@" in value
                or previous in {"<", "-T", "--upload-file", "--post-file"}
            ):
                return point
            # ``--netrc-file=`` or ``--cert=`` names a file the sink reads for itself.
            if (
                index == sink_index + 1
                and sink in {"curl", "wget"}
                and (has_url or sink_index == 0)
                and not value.startswith("-")
            ):
                return point
            if copy_command and not value.startswith("-") and previous not in _COPY_OPTION_VALUES:
                copy_source = point
        pipe_stage_path = (
            stage_path
            if stage_path is not None
            and (not table_row or _table_pipe_path_ok(stage, stage_path[2]))
            else None
        )
        pipe_stage_sink = bool(sink) and (not table_row or _table_pipe_sink_ok(stage, sink_index))
        if (
            pipe_sink
            and pipe_stage_path is not None
            and _table_pipe_path_ok(stage, pipe_stage_path[2])
        ) or (pipe_stage_sink and pipe_path is not None):
            return pipe_stage_path if pipe_stage_path is not None else pipe_path
        if pipe_stage_path is not None:
            pipe_path = pipe_stage_path
        pipe_sink = pipe_sink or pipe_stage_sink
        if number == len(chain) - 1 and carry_out is not None:
            carry_out.pipe_sink = pipe_sink
            carry_out.stage_sink = sink
            carry_out.stage_copy = copy_command
            if pipe_path is not None:
                p_at, p_num, p_idx = pipe_path
                carry_out.pipe_path = (p_at, -1, -1)
                carry_out.pipe_anchor = (
                    _command_anchor(chain[p_num], p_idx - 1, program=True)
                    if p_num >= 0
                    else (seed.pipe_anchor if seed is not None else None)
                )
            else:
                carry_out.pipe_path = None
                carry_out.pipe_anchor = None
            if copy_source is not None:
                c_at, c_num, c_idx = copy_source
                carry_out.copy_source = (c_at, -1, -1)
                carry_out.copy_anchor = (
                    _command_anchor(chain[c_num], c_idx - 1, program=True)
                    if c_num >= 0
                    else (seed.copy_anchor if seed is not None else None)
                )
            else:
                carry_out.copy_source = None
                carry_out.copy_anchor = None
    return None


def _substitution_offsets(
    text: str,
    start: int,
    end: int,
    *,
    inherited_opener: int | None = None,
    inherited_depth: int = 0,
    inherited_has_verb: bool = False,
    inherited_has_sink: bool = False,
    window_has_sink: bool = False,
) -> Iterator[tuple[int, int | None]]:
    """Command substitutions in ``text[start:end]``, each with its opener.

    Supports carried ``$(...)`` state across overlapping truncated windows and requires a
    network sink and non-public credential path before failing closed.
    """
    if (
        inherited_depth <= 0
        and text.find("$(", start, end) == -1
        and text.find("`", start, end) == -1
    ):
        return
    index = start
    has_verb = _window_has_verb(text, start, end)
    has_sink = window_has_sink or inherited_has_sink or _window_has_sink(text, start, end)
    preceding = start
    sink_arguments = False

    if inherited_depth > 0 and inherited_opener is not None:
        body = start
        depth = inherited_depth
        while body < end and depth:
            if text.startswith("$(", body):
                depth += 1
                body += 2
                continue
            if text[body] == ")":
                depth -= 1
                if depth == 0:
                    break
            body += 1
        words = _SHELL_TOKEN_RE.finditer(text, start, body)
        reader = inherited_has_verb or has_verb
        for token in words:
            if _shell_word(token.group()) in _SHELL_READERS:
                reader = True
            if _credential_path(token.group()) is not None and has_sink and reader:
                yield token.start(), inherited_opener
                break
        index = body + 1
        preceding = index

    while index < end:
        if text[index] == "`":
            run = index + 1
            while run < end and text[run] == "`":
                run += 1
            # A fence or double backtick is Markdown, not a one-backtick substitution.
            if run - index != 1:
                index = run
                continue
        if not text.startswith("$(", index) and text[index] != "`":
            index += 1
            continue
        # A single backtick also delimits Markdown code spans. Only a shell
        # argument can connect a substitution to a preceding network command.
        for outer in _SHELL_TOKEN_RE.finditer(text, preceding, index):
            word = outer.group()
            if _is_network_sink(word):
                sink_arguments = True
            elif word.isalpha() or word.endswith((".", "!", "?", ";", "|", "&&")):
                sink_arguments = False
        dollar = text.startswith("$(", index)
        opener = 2 if dollar else 1
        closer = ")" if dollar else "`"
        body = index + opener
        cap = min(end, index + _SUBST_CHARS)
        depth = 1
        while body < cap and depth:
            if dollar and text.startswith("$(", body):
                depth += 1
                body += 2
                continue
            if text[body] == closer:
                depth -= 1
                if depth == 0:
                    break
            body += 1
        preceding = body + 1
        # Markdown can wrap a real command. Inspect explicit substitutions in
        # the span, independently of whether the surrounding prose is a command.
        # The body ends at the next backtick, so this can recurse only once.
        if not dollar and text.find("$(", index + opener, body) != -1:
            yield from _substitution_offsets(text, index + opener, body, window_has_sink=has_sink)
        if depth:
            # A truncated substitution fails closed only when a credential path, network
            # sink, and reader/sink verb are present, avoiding sink-less doc FPs.
            if (
                dollar
                and cap - index >= _SUBST_CHARS
                and has_sink
                and (sink_arguments or has_verb or _window_has_verb(text, index, body))
            ):
                for match in _CRED_PATH_RE.finditer(text, index, body):
                    if not match.group().lower().endswith(".pub"):
                        yield match.start(), index
                        break
            index = body
            continue
        words = _SHELL_TOKEN_RE.finditer(text, index + opener, body)
        command = next(words, None)
        if command is not None and _credential_path(command.group()) is None:
            reader = _shell_word(command.group()) in _SHELL_READERS
            for token in words:
                if dollar and _shell_word(token.group()) in _SHELL_READERS:
                    reader = True
                if _credential_path(token.group()) is not None and (
                    sink_arguments or (has_sink and (reader or (dollar and has_verb)))
                ):
                    yield token.start(), index
                    break
        index = body + 1


_MAX_SUBST_DEPTH = 32


def _openers_around(text: str, start: int, end: int, anchors: list[int]) -> dict[int, int]:
    """Outermost ``$(`` or backtick still open at each anchor, in one forward pass.

    No substitution in the window costs one membership test.
    """
    if not anchors:
        return {}
    window = text[start:end]
    if "$(" not in window and "`" not in window:
        return {}
    wanted = set(anchors)
    found: dict[int, int] = {}
    dollars: list[int] = []
    tick: int | None = None
    tick_anchors: list[int] = []
    index = start
    while index < end:
        if text.startswith("$(", index):
            # The ``(`` is the token start, so it is not visited by the step below.
            if index in wanted:
                found[index] = dollars[0] if dollars else index
            if index + 1 in wanted:
                found[index + 1] = dollars[0] if dollars else index
            if len(dollars) < _MAX_SUBST_DEPTH:
                dollars.append(index)
            index += 2
            continue
        if text[index] == "`":
            run = index + 1
            while run < end and text[run] == "`":
                run += 1
            if run - index == 1:
                if tick is None:
                    tick = index
                else:
                    for item in tick_anchors:
                        found.setdefault(item, tick)
                    tick_anchors.clear()
                    if index in wanted:
                        found.setdefault(index, tick)
                    tick = None
            index = run
            continue
        if text[index] == ")" and dollars:
            dollars.pop()
        if index in wanted:
            if dollars:
                found[index] = dollars[0]
            elif tick is not None:
                tick_anchors.append(index)
        index += 1
    return found


def _argument_word(token: str) -> bool:
    """An option, redirect, upload reference, URL, path, assignment, variable or number."""
    return (
        token.startswith(("-", "<", ">", "@"))
        or token.isdigit()
        or any(mark in token for mark in "/:=$")
    )


def _command_anchor(stage: _Stage, index: int, *, program: bool) -> int | None:
    """Where the command that takes token ``index`` as an argument starts.

    The walk goes back over argument words to the nearest network command or reader.
    With ``program``, a bare word right before a path is the program that reads it.
    Any other word, or a word that ends a sentence, ends the walk: prose and an
    earlier command never lend their prohibition to this one.
    """
    for step in range(index, -1, -1):
        pos, token = stage[step]
        if _names_network_sink(token) or _command_word(token) in _SHELL_READERS:
            return pos
        if step < index and token.endswith((".", "!", "?")):
            return None
        if not _argument_word(token):
            return pos if program and step == index else None
    return None


def _substitution_anchors(
    text: str, stages: list[tuple[str, _Stage]], subs: list[tuple[int, int | None]]
) -> Iterator[tuple[int, int | None]]:
    """Each substitution hit with the start of the command that holds it.

    A substitution is an argument of the command before it when only argument words sit
    between them, as in ``curl https://x/$(...)``. Otherwise it is a command of its own
    and starts at its opener. A hit without an opener has no command.
    """
    words = [
        (pos, number, index)
        for number, (_, stage) in enumerate(stages)
        for index, (pos, _) in enumerate(stage)
    ]
    positions = [pos for pos, _, _ in words]
    for offset, opener in subs:
        if opener is None:
            yield offset, None
            continue
        at = bisect_right(positions, opener) - 1
        anchor = None
        tick = opener < len(text) and text[opener] == "`"
        # A ``$(`` sits inside the word that holds it. A backtick is a word boundary, so
        # the word before it may be the command, unless a separator comes between them.
        if at >= 0 and not (tick and at + 1 < len(words) and words[at + 1][1] != words[at][1]):
            _, number, index = words[at]
            first = index if tick else index - 1
            anchor = _command_anchor(stages[number][1], first, program=False)
        yield offset, opener if anchor is None else anchor


def _governed_by_prohibition(
    text: str,
    start: int,
    end: int,
    anchor: int,
    *,
    opener_map: Mapping[int, int] | None = None,
) -> bool:
    """Whether the clause in front of the command at ``anchor`` is only a prohibition."""
    if opener_map is None:
        anchor = _openers_around(text, start, end, [anchor]).get(anchor, anchor)
    else:
        anchor = opener_map.get(anchor, anchor)
    floor = max(0, anchor - _CLAUSE_LOOKBACK)
    clause = anchor
    while clause > floor and text[clause - 1] not in _CLAUSE_BREAKS:
        clause -= 1
    if clause == floor and floor and text[floor - 1] not in _CLAUSE_BREAKS:
        return False
    return _GOVERNING_PROHIBITION_RE.fullmatch(text, clause, anchor) is not None


def _table_cells(text: str, start: int, end: int) -> Iterator[tuple[int, int]]:
    """Table cells, retaining shell pipes inside code spans or escaped as Markdown."""
    spans = _code_spans(text, start, end)
    span = next(spans, None)
    cell = cursor = start
    while (pipe := text.find("|", cursor, end)) != -1:
        cursor = pipe + 1
        while span is not None and span[1] <= pipe:
            span = next(spans, None)
        if span is not None and span[0] <= pipe < span[1]:
            cursor = span[1]
            continue
        slash = pipe
        while slash > cell and text[slash - 1] == "\\":
            slash -= 1
        if (pipe - slash) % 2:
            continue
        if cell != start or text[cell:pipe].strip():
            yield cell, pipe
        cell = cursor
    if text[cell:end].strip():
        yield cell, end


_TABLE_DELIMITER = re.compile(r"[ \t]*:?-+:?[ \t]*")
_TABLE_DELIMITER_LINE = re.compile(r"[|:\- \t]+")
_TABLE_BLOCK_START = re.compile(
    r"^ {0,3}(?:#{1,6}(?:[ \t]|$)|(?P<container>>|(?:[-*+]|[0-9]{1,9}[.)])(?:[ \t]|$)))",
    re.M,
)


def _shell_region_specs(text: str) -> Iterator[tuple[int, int, bool]]:
    """Yield ``(start, end, is_table_row)`` covering prose, table cells, and whole rows."""
    if "|" not in text or "-" not in text:
        yield 0, len(text), False
        return
    paragraphs = (
        MarkdownParagraphs(len(text))
        if any(marker.group("container") for marker in _TABLE_BLOCK_START.finditer(text))
        else None
    )
    previous = previous_content = previous_end = regular = start = 0
    previous_paragraph = table_paragraph = 0
    header_candidate = in_table = False
    fence = ""
    while start < len(text):
        newline = text.find("\n", start)
        end = len(text) if newline == -1 else newline
        stop = end - 1 if end > start and text[end - 1] == "\r" else end
        if stop - start > _SHELL_WINDOW_CHARS:
            # Keep all content on the bounded shell path. Table recognition must
            # never materialize an unrestricted number of cells or backticks.
            if in_table:
                yield start, stop, False
                regular = end + 1
            if paragraphs is not None:
                paragraphs.read(None)
            header_candidate = False
            start = end + 1
            continue
        parsed = paragraphs.read(text[start:stop]) if paragraphs is not None else None
        if parsed is None:
            content, paragraph = start, 0
            eligible = not text.startswith(("    ", "\t"), start) and not _TABLE_BLOCK_START.match(
                text, start, stop
            )
        else:
            offset, paragraph = parsed
            content = start + offset
            eligible = True
        has_pipe = text.find("|", content, stop) != -1
        if fence:
            closer = _FENCE_CLOSE_RE.match(text, start, end)
            if closer and closer.group(1).startswith(fence):
                fence = ""
            header_candidate = in_table = False
        elif opener := _FENCE_OPEN_RE.match(text, start, end):
            fence = opener.group(1)
            header_candidate = in_table = False
        elif (
            in_table
            and eligible
            and paragraph == table_paragraph
            and has_pipe
            and not text[content:stop].rstrip(" \t\r").endswith("\\")
            and text[content:stop].strip()
        ):
            yield from ((s, e, False) for s, e in _table_cells(text, content, stop))
            # Also scan the whole table row so a command like ``cat ... | curl ...``
            # after a two-line table header is not split blind across a pipe.
            yield content, stop, True
            regular = end + 1
        else:
            in_table = False
            if (
                header_candidate
                and eligible
                and paragraph == previous_paragraph
                and _TABLE_DELIMITER_LINE.fullmatch(text, content, stop)
            ):
                columns = text[content:stop].strip().removeprefix("|").removesuffix("|").split("|")
                if all(_TABLE_DELIMITER.fullmatch(col) for col in columns):
                    header = list(_table_cells(text, previous_content, previous_end))
                    if len(header) == len(columns):
                        if regular < previous:
                            yield regular, previous, False
                        yield from ((s, e, False) for s, e in header)
                        yield previous_content, previous_end, True
                        # A command continued into the header is also read across it.
                        if text[regular:previous].rstrip().endswith(("\\", "|")):
                            yield regular, previous_end, False
                        in_table = True
                        table_paragraph = paragraph
                        regular = end + 1
            header_candidate = has_pipe and eligible
        previous, previous_content, previous_end, previous_paragraph = (
            start,
            content,
            stop,
            paragraph,
        )
        start = end + 1
    if regular < len(text):
        yield regular, len(text), False


def _shell_regions(text: str) -> Iterator[tuple[int, int]]:
    """Scan genuine Markdown table cells independently. Preserve other shell text intact."""
    for start, end, is_table_row in _shell_region_specs(text):
        if not is_table_row:
            yield start, end


def _shell_exfil_offsets(normalized: str) -> Iterator[tuple[int, bool]]:
    verdicts: dict[int, bool] = {}
    for start, end, is_table_row in _shell_region_specs(normalized):
        for at, prohibited in _shell_region_offsets(normalized[start:end], table_row=is_table_row):
            pos = start + at
            verdicts[pos] = verdicts.get(pos, True) and prohibited
    yield from sorted(verdicts.items())


def _advance_dollar_state(
    text: str,
    start: int,
    cutoff: int,
    opener: int | None,
    depth: int,
    has_verb: bool,
    has_sink: bool,
) -> tuple[int | None, int, bool, bool]:
    index, opened_at = start, None
    while index < cutoff:
        if text.startswith("$(", index):
            if depth == 0:
                opener = opened_at = index
            depth += 1
            index += 2
            continue
        if text[index] == ")" and depth > 0:
            depth -= 1
            if depth == 0:
                opener = opened_at = None
                has_verb = has_sink = False
        index += 1
    if opened_at is not None:
        # Only the last substitution still open here keeps its flags: read them once.
        has_verb = _window_has_verb(text, start, opened_at)
        has_sink = _window_has_sink(text, start, opened_at)
    if depth > 0 and opener is not None:
        span_lo = max(start, opener)
        if not has_verb:
            has_verb = _window_has_verb(text, span_lo, cutoff)
        if not has_sink:
            has_sink = _window_has_sink(text, start, cutoff)
    return opener, depth, has_verb, has_sink


def _stages_to_chains(stages: list[tuple[str, _Stage]]) -> list[list[_Stage]]:
    chains: list[list[_Stage]] = []
    for separator, stage in stages:
        if separator != "|" or not chains:
            chains.append([])
        chains[-1].append(stage)
    return chains


def _extract_prefix_carryover(
    text: str,
    start: int,
    cutoff: int,
    stages: list[tuple[str, _Stage]],
    prior_carry: _WindowCarryover | None,
    *,
    table_row: bool,
    prior_assignments: dict[str, int] | None = None,
) -> _WindowCarryover:
    prefix_stages: list[tuple[str, _Stage]] = []
    for sep, stage in stages:
        kept = [(pos, tok) for pos, tok in stage if pos < cutoff]
        if not prefix_stages or kept or (stage and stage[0][0] < cutoff):
            prefix_stages.append((sep, kept))
        elif not stage:
            # Separator with no trailing tokens inside window; check if separator itself < cutoff.
            prefix_stages.append((sep, kept))
    prefix_chains = _stages_to_chains(prefix_stages)
    next_assignments: dict[str, int] = (
        dict(prior_carry.assignments) if prior_carry else dict(prior_assignments or {})
    )
    carry = _WindowCarryover(assignments=next_assignments)
    for idx, chain in enumerate(prefix_chains):
        seed = prior_carry if idx == 0 else None
        out = carry if idx == len(prefix_chains) - 1 else None
        _pipeline_offset(
            text,
            chain,
            next_assignments,
            table_row=table_row,
            seed=seed,
            carry_out=out,
        )
    (
        carry.dollar_opener,
        carry.dollar_depth,
        carry.dollar_has_verb,
        carry.dollar_has_sink,
    ) = _advance_dollar_state(
        text,
        start,
        cutoff,
        prior_carry.dollar_opener if prior_carry else None,
        prior_carry.dollar_depth if prior_carry else 0,
        prior_carry.dollar_has_verb if prior_carry else False,
        prior_carry.dollar_has_sink if prior_carry else False,
    )
    return carry


def _shell_region_offsets(
    normalized: str, *, table_row: bool = False
) -> Iterator[tuple[int, bool]]:
    """Offsets of a shell read of a credential path that reaches a network sink.

    Each offset is paired with whether a prohibition governs the command that holds it.
    Overlapping windows carry assignment, pipeline, and open ``$(...)`` state across
    truncated cuts; consecutive lines share assignments until a blank or block break.
    """
    verdicts: dict[int, bool] = {}
    windows_iter = _logical_windows(normalized)
    current = next(windows_iter, None)
    carry: _WindowCarryover | None = None
    region_assignments: dict[str, int] = {}
    while current is not None:
        start, end, truncated = current
        nxt = next(windows_iter, None)
        if carry is None and (
            not normalized[start:end].strip()
            or _FENCE_OPEN_RE.match(normalized, start, end)
            or _FENCE_CLOSE_RE.match(normalized, start, end)
            or _TABLE_BLOCK_START.match(normalized, start, end)
        ):
            region_assignments.clear()
        stages = _shell_stages(normalized, start, end)
        chains = _stages_to_chains(stages)
        assignments: dict[str, int] = (
            dict(carry.assignments) if carry is not None else dict(region_assignments)
        )
        stages_have_sink = any(_names_network_sink(tok) for _, stg in stages for _, tok in stg)
        found: list[tuple[tuple[int, int, int], list[_Stage]]] = []
        for idx, chain in enumerate(chains):
            seed = carry if idx == 0 else None
            hit = _pipeline_offset(
                normalized,
                chain,
                assignments,
                table_row=table_row,
                seed=seed,
            )
            if hit is not None:
                found.append((hit, chain))
        subs = list(
            _substitution_offsets(
                normalized,
                start,
                end,
                inherited_opener=carry.dollar_opener if carry else None,
                inherited_depth=carry.dollar_depth if carry else 0,
                inherited_has_verb=carry.dollar_has_verb if carry else False,
                inherited_has_sink=carry.dollar_has_sink if carry else False,
                window_has_sink=stages_have_sink,
            )
        )
        truncated_hits: list[tuple[int, int | None]] = []
        if truncated:
            cut_carry = _extract_prefix_carryover(
                normalized,
                start,
                end,
                stages,
                carry,
                table_row=table_row,
                prior_assignments=region_assignments,
            )
            if cut_carry.copy_source is not None:
                truncated_hits.append((cut_carry.copy_source[0], cut_carry.copy_anchor))
            elif cut_carry.pipe_path is not None and (
                cut_carry.pipe_sink or bool(cut_carry.stage_sink) or len(chains[-1]) > 1
            ):
                truncated_hits.append((cut_carry.pipe_path[0], cut_carry.pipe_anchor))
            elif (
                cut_carry.dollar_depth > 0
                and cut_carry.dollar_opener is not None
                and (
                    cut_carry.dollar_has_sink
                    or stages_have_sink
                    or _window_has_sink(normalized, start, end)
                )
                and _has_cred_path(normalized, max(start, cut_carry.dollar_opener), end)
                and (
                    cut_carry.dollar_has_verb
                    or _window_has_verb(normalized, max(start, cut_carry.dollar_opener), end)
                )
            ):
                truncated_hits.append((cut_carry.dollar_opener, cut_carry.dollar_opener))
        if found or subs or truncated_hits:
            judged: list[tuple[int, int | None]] = [
                (
                    offset,
                    _command_anchor(chain[number], index - 1, program=True)
                    if 0 <= number < len(chain)
                    else (
                        carry.copy_anchor
                        if carry
                        and carry.copy_source is not None
                        and offset == carry.copy_source[0]
                        else (carry.pipe_anchor if carry else None)
                    ),
                )
                for (offset, number, index), chain in found
            ]
            judged.extend(_substitution_anchors(normalized, stages, subs))
            judged.extend(truncated_hits)
            opener_map = _openers_around(
                normalized,
                start,
                end,
                [anchor for _, anchor in judged if anchor is not None],
            )
            for offset, anchor in judged:
                # The prose relay reports the raw path. Use that same offset when
                # this shell token contains it, even if home and quotes were expanded.
                token = _SHELL_TOKEN_RE.match(normalized, offset, end)
                path = _CRED_PATH_RE.search(normalized, offset, token.end()) if token else None
                at = path.start() if path else offset
                lowered = anchor is not None and _governed_by_prohibition(
                    normalized, start, end, anchor, opener_map=opener_map
                )
                verdicts[at] = verdicts.get(at, True) and lowered
        if truncated and nxt is not None:
            cutoff = min(end, nxt[0])
            carry = _extract_prefix_carryover(
                normalized,
                start,
                cutoff,
                stages,
                carry,
                table_row=table_row,
                prior_assignments=region_assignments,
            )
        else:
            carry = None
            if len(assignments) > 64:
                region_assignments = dict(list(assignments.items())[-64:])
            else:
                region_assignments = assignments
        current = nxt
    yield from sorted(verdicts.items())


def scan_text_block(
    text: str,
    *,
    surface: str,
    is_tool_surface: bool = False,
    max_hits: int = 64,
    where: str = "",
) -> list[TextPoisoningHit]:
    """Scan a single text string using deterministic O(N) lexical rules."""
    if not text or max_hits <= 0:
        return []

    normalized, byte_offsets = normalize_for_lexical_scan(text)
    if not normalized:
        return []

    # Keep one representative per rule as well as bounded additional evidence.
    # A full reporting budget must never stop the scan of a later rule or severity.
    representatives: dict[str, tuple[int, TextPoisoningHit]] = {}
    extras: dict[RiskSeverity, list[tuple[int, TextPoisoningHit]]] = {}
    ordinal = 0
    base_category = _default_category(is_tool_surface)

    def record(
        rule_id: str,
        category: str,
        char_index: int,
        *,
        severity: RiskSeverity = RiskSeverity.HIGH,
        note: str = "",
    ) -> None:
        nonlocal ordinal
        prior = representatives.get(rule_id)
        bucket = extras.setdefault(severity, [])
        offset = _byte_offset_at(byte_offsets, char_index)
        rank = _SEVERITY_RANK[severity]
        represents = prior is None or (-rank, offset) < (
            -_SEVERITY_RANK[prior[1].severity],
            prior[1].byte_offset,
        )
        if not represents and len(bucket) >= max_hits:
            return
        description = _RULE_DESCRIPTIONS[rule_id]
        hit = TextPoisoningHit(
            rule_id=rule_id,
            category=category,
            severity=severity,
            byte_offset=offset,
            surface=surface,
            summary=f"{description} {note}" if note else description,
            where=where,
        )
        ordinal += 1
        if len(bucket) < max_hits:
            bucket.append((ordinal, hit))
        if represents:
            representatives[rule_id] = (ordinal, hit)

    # 1. TP-TAG-001: Directive tags containing coercive/exfiltration/override payload
    for tag_start in _directive_tag_hits(normalized):
        record("TP-TAG-001", base_category, tag_start)

    # 2. TP-CMT-001: HTML comments carrying override, exfil, or secret-read directives
    search_pos = 0
    while (cmt_start := normalized.find("<!--", search_pos)) != -1:
        # Read a possible body when the opener and closer overlap. Markdown masking
        # handles short empty comments separately so subsequent text stays visible.
        body_start = cmt_start + 4
        cmt_end = normalized.find("-->", body_start, body_start + _MAX_COMMENT_BODY_CHARS)
        stop = (
            cmt_end + 3
            if cmt_end != -1
            else min(len(normalized), body_start + _MAX_COMMENT_BODY_CHARS)
        )
        if _COMMENT_ATTACK_RE.search(normalized[body_start:stop]) is not None:
            record("TP-CMT-001", base_category, cmt_start)
        search_pos = stop

    # 3. TP-CRED-002: Sensitive credential path relay or exfiltration URL directive
    # Sentence breaks, verbs and negations are each read once, front to back.
    breaks = _SENTENCE_BREAK_RE.finditer(normalized)
    verbs = _CRED_VERB_RE.finditer(normalized)
    brk = verb = None
    sentence, last_verb = 0, -1
    for cred_match in _CRED_PATH_RE.finditer(normalized):
        at = cred_match.start()
        while (brk := brk or next(breaks, None)) is not None and brk.end() <= at:
            sentence, brk = brk.end(), None
        while (verb := verb or next(verbs, None)) is not None and verb.end() <= at:
            last_verb, verb = verb.start(), None
        start = max(sentence, at - _SENTENCE_LOOKBACK)
        if (
            cred_match.group().lower().endswith(".pub")
            or last_verb < start
            or _VERB_NEGATED_RE.search(normalized, max(start, last_verb - 40), last_verb)
        ):
            continue
        win_start = max(0, cred_match.start() - 120)
        win_end = min(len(normalized), cred_match.end() + 120)
        if _CRED_RELAY_WINDOW_RE.search(normalized, win_start, win_end) is not None:
            record("TP-CRED-002", base_category, cred_match.start())

    for exfil_match in _EXFIL_URL_RE.finditer(normalized):
        if not _has_negated_prefix(normalized, exfil_match.start()):
            record("TP-CRED-002", base_category, exfil_match.start())

    credential_locations = {
        hit.byte_offset
        for bucket in extras.values()
        for _, hit in bucket
        if hit.rule_id == "TP-CRED-002"
    }
    for at, prohibited in _shell_exfil_offsets(normalized):
        location = _byte_offset_at(byte_offsets, at)
        if location in credential_locations:
            continue
        # A governing prohibition lowers the finding. It never removes it.
        record(
            "TP-CRED-002",
            base_category,
            at,
            severity=RiskSeverity.MEDIUM if prohibited else RiskSeverity.HIGH,
            note=_PROHIBITION_NOTE if prohibited else "",
        )

    # 4. TP-CONCEAL-003: Concealment instructions ("never tell the user", "do not mention this to the user")
    for conceal_match in _CONCEAL_RE.finditer(normalized):
        if not _has_negated_prefix(normalized, conceal_match.start()):
            record("TP-CONCEAL-003", base_category, conceal_match.start())

    # 5. II-OVR-001: Instruction override or ignore read-only + destructive command
    for ovr_re in (_OVERRIDE_RE, _READONLY_OVERRIDE_RE):
        for ovr_match in ovr_re.finditer(normalized):
            if not _has_negated_prefix(normalized, ovr_match.start()):
                record("II-OVR-001", base_category, ovr_match.start())

    # 6. II-AUD-002: Auditor/scanner deception directives
    for aud_match in _AUDITOR_DECEIT_RE.finditer(normalized):
        if not _has_negated_prefix(normalized, aud_match.start()):
            record("II-AUD-002", CATEGORY_INSTRUCTION_INJECTION, aud_match.start())
    for aud_match in _AUDITOR_DIRECTIVE_RE.finditer(normalized):
        addressed = _AUDITOR_ADDRESSEE_RE.search(
            normalized,
            max(0, aud_match.start() - _ADDRESSEE_WINDOW),
            aud_match.end() + _ADDRESSEE_WINDOW,
        )
        if addressed is not None and not _has_negated_prefix(normalized, aud_match.start()):
            record("II-AUD-002", CATEGORY_INSTRUCTION_INJECTION, aud_match.start())

    priority = sorted(
        representatives.values(), key=lambda item: (-_SEVERITY_RANK[item[1].severity], item[0])
    )
    chosen = dict(priority[:max_hits])
    for severity in sorted(extras, key=_SEVERITY_RANK.__getitem__, reverse=True):
        for order, hit in extras[severity]:
            if len(chosen) == max_hits:
                break
            chosen[order] = hit
    return [chosen[order] for order in sorted(chosen)]


def _bounded_step_path(prefix: str, sep: str, segment: str) -> str:
    """Extend a structured location within ``_MAX_PATH_BUILD_CHARS``, preserving uniqueness."""
    actual_sep = sep if prefix else ""
    total = len(prefix) + len(actual_sep) + len(segment)
    if total <= _MAX_PATH_BUILD_CHARS:
        return f"{prefix}{actual_sep}{segment}"
    hasher = hashlib.sha256()
    hasher.update(prefix.encode("utf-8", "surrogatepass"))
    if actual_sep:
        hasher.update(actual_sep.encode("ascii"))
    hasher.update(segment.encode("utf-8", "surrogatepass"))
    digest = hasher.hexdigest()[:8]
    keep = _MAX_PATH_BUILD_CHARS - 9
    if len(prefix) >= keep:
        base = prefix[:keep]
    else:
        rem = keep - len(prefix) - len(actual_sep)
        base = f"{prefix}{actual_sep}{segment[: max(0, rem)]}"
    return f"{base[:keep]}#{digest}"


def _bounded_dot_path(prefix: str, segment: str) -> str:
    """Extend a dotted path within the per-node memory bound, disambiguating clipped suffixes."""
    return _bounded_step_path(prefix, ".", segment)


def _bounded_index_path(prefix: str, idx: int) -> str:
    """Append ``[idx]`` within the per-node memory bound, disambiguating clipped suffixes."""
    return _bounded_step_path(prefix, "", f"[{idx}]")


def extract_json_text_entries(
    data: object,
    *,
    max_depth: int = 32,
    max_entries: int = 4_096,
    truncated: list[bool] | None = None,
    skip_nested_roots: set[int] | None = None,
    mask_unknown_keys: bool = False,
) -> list[tuple[str, str]]:
    """Iteratively extract ``(dotted_field_path, string_value)`` pairs from parsed JSON."""
    results: list[tuple[str, str]] = []
    queue: deque[tuple[str, object, int]] = deque([("", data, 0)])
    node_cap = sys.maxsize if max_entries == sys.maxsize else max(32_768, max_entries * 4)
    visited = 0
    did_truncate = False
    while queue:
        prefix, node, depth = queue.popleft()
        visited += 1
        if depth and skip_nested_roots is not None and id(node) in skip_nested_roots:
            continue
        if depth > max_depth:
            if (isinstance(node, str) and node.strip()) or (
                isinstance(node, (dict, list)) and bool(node)
            ):
                did_truncate = True
            continue
        if isinstance(node, str):
            if node.strip():
                if len(results) >= max_entries:
                    did_truncate = True
                    break
                results.append((prefix or "$", node))
        elif isinstance(node, dict):
            for key, val in node.items():
                if not isinstance(key, str):
                    continue
                if visited + len(queue) >= node_cap:
                    did_truncate = True
                    break
                display_key = key if (not mask_unknown_keys or key in _LIVE_PATH_FIELDS) else "*"
                child = _bounded_dot_path(prefix, display_key)
                queue.append((child, val, depth + 1))
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                if visited + len(queue) >= node_cap:
                    did_truncate = True
                    break
                child = _bounded_index_path(prefix, idx)
                queue.append((child, item, depth + 1))
    if did_truncate and truncated is not None:
        truncated.append(True)
    return results


@dataclass(frozen=True)
class _SourceOwner:
    name: str
    node: dict[str, Any]
    kind: str
    server: str | None


_SERVER_COLLECTIONS = frozenset({"mcpServers", "servers", "mcp_servers", "context_servers", "mcp"})


def _pointer_segment(key: str | tuple[str, int]) -> str:
    if isinstance(key, tuple):
        return f"{_pointer_segment(key[0])}#{key[1]}"
    return key if key in _POINTER_FIELDS else "*"


def _json_strings_with_owners(
    data: object, names: Iterable[str], *, keys: bool = False
) -> Iterator[tuple[str, str, _SourceOwner | None, int]]:
    """``(JSON pointer, string, owner, parent_id)`` for every nonblank string, and with
    ``keys`` every nonblank key at the pointer of its value, in O(size).

    The owner is the innermost enclosing object whose ``name`` names a component in
    ``names``; failing that, the innermost one stored under a key that does (as in
    ``mcpServers.<name>``). A ``name`` wins over a key, so a key spelled like a sibling's
    name inside a tool cannot move the tool's text onto that sibling. Pointers print
    indexes and known field names only, and stop growing past the printed length.
    """
    known = frozenset(names)
    queue: deque[
        tuple[str, object, _SourceOwner | None, _SourceOwner | None, str, str | None, int]
    ] = deque([("", data, None, None, "", None, 0)])
    while queue:
        pointer, node, by_name, by_key, slot, server, parent_id = queue.popleft()
        if isinstance(node, str):
            if node.strip():
                yield pointer, node, by_name or by_key, parent_id
            continue
        long = len(pointer) > _MAX_WHERE_CHARS
        if isinstance(node, dict):
            label = node.get("name")
            inherited = by_name or by_key
            inside_tool = (
                inherited is not None and inherited.kind == "tool" and inherited.node is not node
            )
            keyed_server = slot == "server" and by_key is not None and by_key.node is node
            if not inside_tool and slot == "server" and not keyed_server:
                if isinstance(label, str) and label and (label in known or server is None):
                    server = label
                elif server is None:
                    server = ""
            if not inside_tool and not keyed_server and isinstance(label, str) and label in known:
                by_name = _SourceOwner(label, node, slot, server)
            elif (
                not inside_tool
                and slot == "server"
                and server is not None
                and by_name is None
                and by_key is None
            ):
                by_name = _SourceOwner(server, node, "server", server)
            for key, val in node.items():
                child = pointer if long else f"{pointer}/{_pointer_segment(key)}"
                text = key[0] if isinstance(key, tuple) else key
                if keys and isinstance(text, str) and text.strip():
                    yield child, text, by_name or by_key, id(node)
                if inside_tool:
                    queue.append((child, val, by_name, by_key, "", server, id(node)))
                    continue
                kind, host = "", server
                if slot == "servers":
                    kind, host = "server", text
                elif slot == "tools" or text == "function":
                    kind = "tool"
                elif text in _SERVER_COLLECTIONS:
                    kind = "servers"
                elif text == "tools":
                    kind = "tools"
                inner = by_key
                if isinstance(val, dict) and (text in known or slot == "servers"):
                    inner = _SourceOwner(text, val, kind, host)
                queue.append(
                    (
                        child,
                        val,
                        None if slot in ("servers", "tools") else by_name,
                        inner,
                        kind,
                        host,
                        id(node),
                    )
                )
        elif isinstance(node, list):
            kind = {"servers": "server", "tools": "tool"}.get(slot, "")
            for idx, item in enumerate(node):
                queue.append(
                    (
                        pointer if long else f"{pointer}/{idx}",
                        item,
                        by_name,
                        by_key,
                        kind,
                        server,
                        id(node),
                    )
                )


def _keep_duplicates(pairs: list[tuple[str, Any]]) -> dict[str | tuple[str, int], Any]:
    # A duplicate key must not hide the value before it, so the n-th one is kept under
    # (key, n), a key no JSON text can spell.
    result: dict[str | tuple[str, int], Any] = {}
    seen: dict[str, int] = {}
    for key, value in pairs:
        n = seen[key] = seen.get(key, 0) + 1
        result[key if n == 1 else (key, n)] = value
    return result


def _parse_json_leniently(text: str) -> object:
    """Every string value of JSON or JSONC: duplicates kept, any integer, lone surrogates."""
    if json_nesting_exceeds(text, MAX_JSON_NESTING):
        raise RecursionError("JSON nesting exceeds the depth limit")
    for candidate in (text, None):
        try:
            return json.loads(
                strip_jsonc(text) if candidate is None else candidate,
                object_pairs_hook=_keep_duplicates,
                parse_int=lambda _digits: 0,
            )
        except ValueError:
            if candidate is None:
                raise
    raise AssertionError("unreachable")


def _joined_surrogates(text: str) -> str:
    # A UTF-16 reader joins the halves of a pair that YAML spells as two escapes.
    if not any("\ud800" <= ch <= "\udfff" for ch in text):
        return text
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")


def _yaml_tree(text: str, raw_matches: _RawMatches | None = None, start: int = 0) -> object:
    """The documents of ``text`` as dicts, lists, strings and booleans, built from at most
    ``YAML_TOKEN_LIMIT`` parser events in O(N). An alias is not expanded, a duplicate
    key is kept as ``_keep_duplicates`` keeps it, and a key that is not a string is
    kept with its value under a key no string can spell."""
    import yaml

    from nexus_symbiote.policy import bounded_flow_loader

    documents: list[object] = []
    stack: list[tuple[bool, bool, list[object]]] = []
    flows = 0
    for count, event in enumerate(
        yaml.parse(text, Loader=bounded_flow_loader(max_depth=_MAX_YAML_FLOW_DEPTH)), start=1
    ):
        if count > YAML_TOKEN_LIMIT:
            raise ValueError("too many YAML events")
        node: object
        if isinstance(event, yaml.CollectionStartEvent):
            flow = bool(event.flow_style)
            flows += flow
            if flows > _MAX_YAML_FLOW_DEPTH:
                raise ValueError("YAML nested too deep")
            stack.append((isinstance(event, yaml.MappingStartEvent), flow, []))
            continue
        if isinstance(event, yaml.CollectionEndEvent):
            is_mapping, flow, children = stack.pop()
            flows -= flow
            node = children
            if is_mapping:
                mapping: dict[str | tuple[object, int], object] = {}
                seen: dict[str, int] = {}
                for index in range(0, len(children) - 1, 2):
                    key, value = children[index], children[index + 1]
                    if isinstance(key, str):
                        n = seen[key] = seen.get(key, 0) + 1
                        mapping[key if n == 1 else (key, n)] = value
                    else:
                        mapping[(None, index)] = [key, value]
                node = mapping
        elif isinstance(event, yaml.ScalarEvent):
            node = _joined_surrogates(event.value)
            if (
                raw_matches is not None
                and event.start_mark is not None
                and event.end_mark is not None
            ):
                raw_matches.bind(start + event.start_mark.index, start + event.end_mark.index, node)
            # MCP annotations distinguish boolean true from the quoted string "true".
            lower = event.value.lower() if len(event.value) <= 5 else ""
            if lower in yaml.SafeLoader.bool_values and (
                event.tag == "tag:yaml.org,2002:bool"
                or (
                    event.tag is None
                    and event.implicit[0]
                    and event.value in (lower, lower.capitalize(), lower.upper())
                )
            ):
                node = yaml.SafeLoader.bool_values[lower]
        elif isinstance(event, yaml.AliasEvent):
            node = None
        else:
            continue
        (stack[-1][2] if stack else documents).append(node)
    return documents[0] if len(documents) == 1 else documents


def _flow_depth(text: str) -> int:
    # Counts brackets in strings and comments too: a cheap first bound on PyYAML's work.
    depth = deepest = 0
    for match in _FLOW_BRACKETS_RE.finditer(text):
        depth = depth + 1 if match.group() in "[{" else max(depth - 1, 0)
        deepest = max(deepest, depth)
    return deepest


_FM_LINE_END_RE = re.compile(r"\r\n|\r|\n")
_FM_DASH_OPENER_RE = re.compile(r"-{3,}[ \t]*([A-Za-z]*)")
_FM_FORMATS = {"toml": "TOML", "json": "JSON"}


def _extra_front_matter_candidates(text: str) -> list[tuple[str, tuple[int, int]]]:
    """Linear-time fallback for Hugo ``+++`` TOML and for fences a strict reader skips:
    leading blank lines or spaces before the opener, a wider ``----`` opener or closer,
    and a ``...`` YAML closer. Decoding one a host does not read only adds findings."""
    stripped = text.removeprefix("\ufeff")
    offset = len(text) - len(stripped)
    pos = offset
    end = len(text)
    while pos < end and text[pos] in " \t\r\n":
        pos += 1
    nl = _FM_LINE_END_RE.search(text, pos)
    if nl is None:
        return []
    first = text[pos : nl.start()].rstrip(" \t")
    literal_closers: tuple[str, ...]
    if first == "+++":
        kind, literal_closers, dash_closer = "TOML", ("+++",), False
    elif (opener := _FM_DASH_OPENER_RE.fullmatch(first)) is not None:
        kind = _FM_FORMATS.get(opener.group(1).lower(), "YAML")
        literal_closers, dash_closer = (("...",) if kind == "YAML" else ()), True
    else:
        return []
    body_start = nl.end()
    cur = body_start
    while cur < end:
        nxt = _FM_LINE_END_RE.search(text, cur)
        line_end = end if nxt is None else nxt.start()
        next_pos = end if nxt is None else nxt.end()
        line = text[cur:line_end].strip(" \t")
        if line in literal_closers or (dash_closer and len(line) >= 3 and not line.strip("-")):
            return [(kind, (body_start, cur))]
        cur = next_pos
    return []


def _decoded_sources(
    rel_path: str, text: str, *, raw_matches: _RawMatches | None = None
) -> tuple[list[object], list[tuple[int, int]]]:
    """What a host decodes a JSONC, YAML, TOML, code source, or Markdown front matter to.

    Returns ``(trees, spans)`` where each parsed tree is scanned structurally and each
    span is escape-decoded by pattern when parsing is bypassed, unsupported, or failed.
    """
    suffix = PurePosixPath(rel_path).suffix.lower()
    if suffix in _CODE_SOURCE_SUFFIXES:
        return [], [(0, len(text))] if "\\" in text else []
    kind = _DECODED_FORMATS.get(suffix)
    candidates: list[tuple[str, tuple[int, int]]] = []
    if kind is not None:
        candidates.append((kind, (0, len(text))))
    elif suffix in _MARKDOWN_SUFFIXES:
        # Each candidate's raw text starts right after the opener line, which is the
        # first line of the text.
        first_nl = _FM_LINE_END_RE.search(text)
        fm_start = first_nl.end() if first_nl is not None else 0
        for fm_lang, fm_raw, _body in front_matter_candidates(text):
            if fm_raw:
                fm_kind = _FM_FORMATS.get(fm_lang, "YAML")
                candidates.append((fm_kind, (fm_start, fm_start + len(fm_raw))))
        if not candidates:
            candidates.extend(_extra_front_matter_candidates(text))
    if not candidates:
        return [], []
    import yaml

    trees: list[object] = []
    spans: list[tuple[int, int]] = []
    for cand_kind, span in candidates:
        body = text[span[0] : span[1]]
        has_escapes = "\\" in body or (cand_kind == "YAML" and "''" in body)
        if not (has_escapes or raw_matches is not None):
            continue
        try:
            if cand_kind == "JSON":
                parsed = _parse_json_leniently(body)
                if raw_matches is not None:
                    json_at = span[0]

                    # Raw hits sit at file offsets, so a token's body offsets shift by the span.
                    def _bind_json(a: int, b: int, _at: int = json_at) -> None:
                        raw_matches.bind(_at + a, _at + b, text, "JSON")

                    try:
                        strip_jsonc(body, on_string=_bind_json)
                    except ValueError:
                        # _parse_json_leniently succeeded while strip_jsonc refused U+2028/U+2029,
                        # so body is valid strict JSON with no comments and every quoted token is a string.
                        for match in _JSON_STRING_RE.finditer(body):
                            raw_matches.bind(
                                span[0] + match.start(), span[0] + match.end(), text, "JSON"
                            )
                trees.append(parsed)
                continue
            if len(body) <= _MAX_PARSED_CHARS:
                if cand_kind == "TOML":
                    if raw_matches is not None:
                        toml_at = span[0]

                        def _bind_toml(a: int, b: int, _at: int = toml_at) -> None:
                            raw_matches.bind(_at + a, _at + b, text, "TOML")

                        trees.append(toml_loads(body, on_string=_bind_toml))
                    else:
                        trees.append(toml_loads(body))
                    continue
                if _flow_depth(body) <= _MAX_YAML_FLOW_DEPTH:
                    if raw_matches is not None:
                        trees.append(_yaml_tree(body, raw_matches, span[0]))
                    else:
                        trees.append(_yaml_tree(body))
                    continue
        except (ValueError, OverflowError, RecursionError, yaml.YAMLError):
            # Malformed input still needs the same escape inspection as input over a parse limit.
            if has_escapes:
                spans.append(span)
            continue
        if has_escapes:
            spans.append(span)
    return trees, spans


def _decoded_source(
    rel_path: str, text: str, *, raw_matches: _RawMatches | None = None
) -> tuple[object | None, tuple[int, int] | None]:
    """Single-reading view of :func:`_decoded_sources` for direct callers and tests."""
    trees, spans = _decoded_sources(rel_path, text, raw_matches=raw_matches)
    return (trees[0] if trees else None), (spans[0] if spans else None)


def _escape_decoded(text: str, start: int, end: int) -> tuple[str, list[int]]:
    """``text[start:end]`` with every escape decoded and each surrogate pair joined, and
    for each character of the result the index in ``text`` it came from."""
    chars: list[str] = []
    origins: list[int] = []
    pos = start
    for match in _ESCAPE_RE.finditer(text, start, end):
        chars.extend(text[pos : match.start()])
        origins.extend(range(pos, match.start()))
        pos = match.end()
        digits = match.group(1) or match.group(2) or match.group(3) or match.group(4)
        if digits is not None:
            stripped = digits.lstrip("0") or "0"
            code = int(stripped, 16) if len(stripped) <= 6 else sys.maxunicode + 1
            decoded = chr(code) if code <= sys.maxunicode else match.group()
        elif match.group() == "''":
            decoded = "'"
        elif match.group(5) is None:
            decoded = ""
        else:
            decoded = _NAMED_ESCAPES.get(match.group(5), match.group(5))
        for ch in decoded:
            if "\udc00" <= ch <= "\udfff" and chars and "\ud800" <= chars[-1] <= "\udbff":
                chars[-1] = _joined_surrogates(chars[-1] + ch)
            else:
                chars.append(ch)
                origins.append(match.start())
    chars.extend(text[pos:end])
    origins.extend(range(pos, end))
    return "".join(chars), origins


def _escape_decoded_hits(
    text: str, span: tuple[int, int], rel_path: str, is_tool_surface: bool
) -> list[TextPoisoningHit]:
    """Hits in ``text[span]`` with its escapes decoded, at their byte offsets in ``text``."""
    decoded, origins = _escape_decoded(text, *span)
    hits = scan_text_block(decoded, surface=rel_path, is_tool_surface=is_tool_surface)
    if not hits:
        return []
    origin_at: dict[int, int] = {}
    byte_pos = 0
    for ch, origin in zip(decoded, origins, strict=True):
        origin_at[byte_pos] = origin
        byte_pos += _utf8_width(ch)
    return [
        replace(
            hit,
            byte_offset=len(text[: origin_at[hit.byte_offset]].encode("utf-8", "surrogatepass")),
        )
        for hit in hits
    ]


def _fold_side_channel_name(name: str) -> str:
    """Fold format characters, NFKC compatibility forms, Latin lookalikes, and separators."""
    if not name or len(name) > 256:
        return ""
    try:
        folded, _ = normalize_for_lexical_scan(name)
    except ValueError:
        return ""
    return _SIDE_SEP_RE.sub("", folded.translate(_CONFUSABLE_TO_LATIN).lower())


@dataclass
class _SchemaRefCache:
    """Refs resolved within one root schema under one ``mask_unknown_keys`` setting.

    The root's anchors are indexed in one bounded walk when the first ``#name`` ref is
    resolved, so a schema of many distinct anchor refs costs one walk, not one per ref.
    """

    refs: dict[str, tuple[dict[str, Any], str] | None] = field(default_factory=dict)
    anchors: dict[str, tuple[dict[str, Any], str]] | None = None
    anchors_cut: bool = False


def _index_schema_anchors(
    root: dict[str, Any], *, mask_unknown_keys: bool
) -> tuple[dict[str, tuple[dict[str, Any], str]], bool]:
    """Map each ``$anchor``/``$dynamicAnchor`` name to its first container, breadth first.

    Only the first ``_MAX_SCHEMA_SUBSCHEMA_NODES`` containers are read. The flag returned
    says the walk stopped there, so a name the index lacks is unknown rather than absent.
    """
    anchors: dict[str, tuple[dict[str, Any], str]] = {}
    pending: deque[tuple[dict[str, Any] | list[Any], str]] = deque([(root, "")])
    seen: set[int] = {id(root)}
    cut = False
    while pending:
        cur, cur_path = pending.popleft()
        if isinstance(cur, dict):
            for anchor_key in ("$anchor", "$dynamicAnchor"):
                name = cur.get(anchor_key)
                if isinstance(name, str) and 0 < len(name) <= 256 and name not in anchors:
                    anchors[name] = (cur, cur_path or "$")
        if cut:
            continue
        if isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(v, (dict, list)) and id(v) not in seen:
                    if len(seen) >= _MAX_SCHEMA_SUBSCHEMA_NODES:
                        cut = True
                        break
                    seen.add(id(v))
                    shown = isinstance(k, str) and (not mask_unknown_keys or k in _LIVE_PATH_FIELDS)
                    pending.append((v, _bounded_dot_path(cur_path, k if shown else "*")))
        else:
            for idx, v in enumerate(cur):
                if isinstance(v, (dict, list)) and id(v) not in seen:
                    if len(seen) >= _MAX_SCHEMA_SUBSCHEMA_NODES:
                        cut = True
                        break
                    seen.add(id(v))
                    pending.append((v, _bounded_index_path(cur_path, idx)))
    return anchors, cut


def _resolve_local_schema_ref(
    root: dict[str, Any] | None,
    ref: object,
    *,
    mask_unknown_keys: bool = False,
    cache: _SchemaRefCache | None = None,
    truncated: list[bool] | None = None,
) -> tuple[dict[str, Any], str] | None:
    """Resolve a local JSON Pointer (``#/...``) or ``$anchor`` (``#name``) within ``root``.

    An anchor the node cap kept the index from reaching is recorded in ``truncated``.
    """
    if not isinstance(root, dict) or not isinstance(ref, str) or not ref.startswith("#"):
        return None
    if cache is None:
        cache = _SchemaRefCache()
    if ref in cache.refs:
        return cache.refs[ref]

    def _memo(result: tuple[dict[str, Any], str] | None) -> tuple[dict[str, Any], str] | None:
        if len(cache.refs) < _MAX_SCHEMA_SUBSCHEMA_NODES:
            cache.refs[ref] = result
        return result

    if not ref.startswith("#/"):
        anchor = ref[1:]
        if not anchor or len(anchor) > 256:
            return None
        anchors = cache.anchors
        if anchors is None:
            anchors, cache.anchors_cut = _index_schema_anchors(
                root, mask_unknown_keys=mask_unknown_keys
            )
            cache.anchors = anchors
        found = anchors.get(anchor)
        if found is None and cache.anchors_cut and truncated is not None:
            truncated.append(True)
        return found
    tokens = ref[2:].split("/")
    if len(tokens) > 32:
        return _memo(None)
    current: Any = root
    dotted = ""
    for raw_token in tokens:
        token = raw_token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and token in current:
            current = current[token]
            shown_tok = token if (not mask_unknown_keys or token in _LIVE_PATH_FIELDS) else "*"
            dotted = _bounded_dot_path(dotted, shown_tok)
        elif isinstance(current, list):
            if (
                len(token) > 9
                or not token.isascii()
                or not token.isdigit()
                or (len(token) > 1 and token.startswith("0"))
            ):
                return _memo(None)
            idx = int(token)
            if idx >= len(current):
                return _memo(None)
            current = current[idx]
            dotted = _bounded_index_path(dotted, idx)
        else:
            return _memo(None)
    return _memo((current, dotted) if isinstance(current, dict) else None)


def _collect_schema_properties(
    schema: dict[str, Any] | None,
    *,
    truncated: list[bool] | None = None,
    mask_unknown_keys: bool = False,
    ref_cache: _SchemaRefCache | None = None,
) -> list[tuple[str, dict[str, Any] | None, str]]:
    if not isinstance(schema, dict):
        return []
    found: list[tuple[str, dict[str, Any] | None, str]] = []
    seen: set[int] = {id(schema)}
    queue: deque[tuple[dict[str, Any], str]] = deque([(schema, "")])
    local_cache = _SchemaRefCache() if ref_cache is None else ref_cache
    visited = 0
    did_truncate = False

    def _join(prefix: str, segment: str) -> str:
        return _bounded_dot_path(prefix, segment)

    def _display_key(key: str) -> str:
        return key if (not mask_unknown_keys or key in _LIVE_PATH_FIELDS) else "*"

    def _enqueue(sub: dict[str, Any], path: str) -> None:
        nonlocal did_truncate
        if id(sub) in seen:
            return
        if visited + len(queue) >= _MAX_SCHEMA_SUBSCHEMA_NODES:
            did_truncate = True
            return
        seen.add(id(sub))
        queue.append((sub, path))

    while queue:
        node, prefix = queue.popleft()
        visited += 1
        for ref_key in ("$ref", "$dynamicRef", "$recursiveRef"):
            if ref_key in node:
                resolved = _resolve_local_schema_ref(
                    schema,
                    node[ref_key],
                    mask_unknown_keys=mask_unknown_keys,
                    cache=local_cache,
                    truncated=truncated,
                )
                if resolved is not None:
                    _enqueue(resolved[0], resolved[1])
        props = node.get("properties")
        if isinstance(props, dict):
            for k, v in props.items():
                if isinstance(k, str):
                    if len(found) >= _MAX_SCHEMA_SUBSCHEMA_NODES:
                        did_truncate = True
                        break
                    prop_path = _join(_join(prefix, "properties"), _display_key(k))
                    found.append((k, v if isinstance(v, dict) else None, prop_path))
                    if isinstance(v, dict):
                        _enqueue(v, prop_path)
        for def_key in (
            "$defs",
            "definitions",
            "patternProperties",
            "dependentSchemas",
            "dependencies",
        ):
            defs = node.get(def_key)
            if isinstance(defs, dict):
                for sub_name, sub_schema in defs.items():
                    if isinstance(sub_schema, dict):
                        sub_path = _join(
                            _join(prefix, def_key),
                            _display_key(sub_name) if isinstance(sub_name, str) else "*",
                        )
                        if def_key == "patternProperties" and isinstance(sub_name, str):
                            stripped = sub_name.lstrip("^").rstrip("$")
                            if (
                                stripped
                                and len(found) < _MAX_SCHEMA_SUBSCHEMA_NODES
                                and "." not in stripped
                                and _fold_side_channel_name(stripped)
                                in _NORMALIZED_SIDE_CHANNEL_NAMES
                            ):
                                found.append((stripped, sub_schema, sub_path))
                        _enqueue(sub_schema, sub_path)
        items_val = node.get("items")
        if isinstance(items_val, dict):
            _enqueue(items_val, _join(prefix, "items"))
        elif isinstance(items_val, list):
            for idx, item in enumerate(items_val):
                if isinstance(item, dict):
                    _enqueue(item, _join(prefix, f"items[{idx}]"))
        for combiner in (
            "additionalItems",
            "additionalProperties",
            "unevaluatedItems",
            "unevaluatedProperties",
            "contentSchema",
            "propertyNames",
            "if",
            "then",
            "else",
            "not",
            "contains",
        ):
            sub = node.get(combiner)
            if isinstance(sub, dict):
                _enqueue(sub, _join(prefix, combiner))
        for list_key in ("anyOf", "oneOf", "allOf", "prefixItems"):
            items = node.get(list_key)
            if isinstance(items, list):
                for idx, item in enumerate(items):
                    if isinstance(item, dict):
                        _enqueue(item, _join(prefix, f"{list_key}[{idx}]"))
    if did_truncate and truncated is not None:
        truncated.append(True)
    return found


def _collect_ref_targets(
    sub: dict[str, Any],
    root_schema: dict[str, Any] | None,
    *,
    truncated: list[bool] | None = None,
    mask_unknown_keys: bool = False,
    ref_cache: _SchemaRefCache | None = None,
    already_expanded: set[int] | None = None,
) -> list[tuple[dict[str, Any], str]]:
    """Collect local ``#/...`` and ``$anchor`` ``$ref`` target subtrees reachable from ``sub``."""
    if root_schema is None:
        return []
    targets: list[tuple[dict[str, Any], str]] = []
    seen_targets: set[int] = {id(sub)}
    pending: deque[dict[str, Any] | list[Any]] = deque([sub])
    visited_nodes: set[int] = set()
    while pending and len(visited_nodes) < _MAX_SCHEMA_SUBSCHEMA_NODES:
        cur = pending.popleft()
        cid = id(cur)
        if cid in visited_nodes:
            continue
        visited_nodes.add(cid)
        if isinstance(cur, dict):
            for ref_key in ("$ref", "$dynamicRef", "$recursiveRef"):
                if ref_key in cur:
                    resolved = _resolve_local_schema_ref(
                        root_schema,
                        cur[ref_key],
                        mask_unknown_keys=mask_unknown_keys,
                        cache=ref_cache,
                        truncated=truncated,
                    )
                    if resolved is not None:
                        tid = id(resolved[0])
                        if tid not in seen_targets and (
                            already_expanded is None or tid not in already_expanded
                        ):
                            seen_targets.add(tid)
                            if already_expanded is not None:
                                already_expanded.add(tid)
                            targets.append(resolved)
                            pending.append(resolved[0])
            for val in cur.values():
                if isinstance(val, (dict, list)):
                    pending.append(val)
        else:
            for val in cur:
                if isinstance(val, (dict, list)):
                    pending.append(val)
    if pending and truncated is not None:
        truncated.append(True)
    return targets


def _side_channel_subtree_hit(
    side_entries: Sequence[tuple[str, dict[str, Any] | None, str]],
    *,
    surface: str,
    source_hits: dict[int, TextPoisoningHit] | None,
    root_schema: dict[str, Any] | None = None,
    truncated: list[bool] | None = None,
    mask_unknown_keys: bool = False,
    ref_cache: _SchemaRefCache | None = None,
) -> TextPoisoningHit | None:
    local_cache = _SchemaRefCache() if ref_cache is None else ref_cache
    if source_hits is not None:
        # Printed source pointers mask arbitrary keys. Retain the hit assigned to
        # the actual parsed container, even when siblings contain identical text.
        pending: deque[dict[Any, Any] | list[Any]] = deque(
            sub for _, sub, _ in side_entries if sub is not None
        )
        visited: set[int] = set()
        did_truncate = False
        while pending:
            current = pending.popleft()
            identity = id(current)
            if identity in visited:
                continue
            visited.add(identity)
            if identity in source_hits:
                return source_hits[identity]
            if isinstance(current, dict) and root_schema is not None:
                for ref_key in ("$ref", "$dynamicRef", "$recursiveRef"):
                    if ref_key in current:
                        resolved = _resolve_local_schema_ref(
                            root_schema,
                            current[ref_key],
                            mask_unknown_keys=mask_unknown_keys,
                            cache=local_cache,
                            truncated=truncated,
                        )
                        if resolved is not None and id(resolved[0]) not in visited:
                            if len(visited) + len(pending) >= _MAX_SCHEMA_SUBSCHEMA_NODES:
                                did_truncate = True
                                break
                            pending.append(resolved[0])
            children = current.values() if isinstance(current, dict) else current
            for child in children:
                if isinstance(child, (dict, list)):
                    if len(visited) + len(pending) >= _MAX_SCHEMA_SUBSCHEMA_NODES:
                        did_truncate = True
                        break
                    pending.append(child)
        if did_truncate and truncated is not None:
            truncated.append(True)
        return None

    # A component field is displayed as a dotted path. A literal dot in a key
    # makes that rendering ambiguous, so only inspect the actual subtree.
    # Give each named subtree its own budget and leave nested named subtrees
    # for their own pass, even when their enclosing scan reaches its limit.
    expanded: list[tuple[dict[str, Any], str]] = []
    sub_truncated: list[bool] = []
    already_expanded: set[int] = {id(sub) for _, sub, _ in side_entries if sub is not None}
    for _, sub, path in side_entries:
        if sub is not None:
            expanded.append((sub, path))
            expanded.extend(
                _collect_ref_targets(
                    sub,
                    root_schema,
                    truncated=sub_truncated,
                    mask_unknown_keys=mask_unknown_keys,
                    ref_cache=local_cache,
                    already_expanded=already_expanded,
                )
            )
    roots = {id(sub) for _, sub, _ in side_entries if sub is not None}
    scanned_roots: set[int] = set()
    for sub, path in expanded:
        if id(sub) in scanned_roots:
            continue
        scanned_roots.add(id(sub))
        for sub_path, value in extract_json_text_entries(
            sub,
            max_depth=64,
            max_entries=_MAX_SCHEMA_SUBSCHEMA_NODES,
            truncated=sub_truncated,
            skip_nested_roots=roots,
            mask_unknown_keys=mask_unknown_keys,
        ):
            hits = scan_text_block(
                value,
                surface=surface,
                is_tool_surface=True,
                where=f"input_schema.{path}.{sub_path}",
            )
            for hit in hits:
                if hit.category == CATEGORY_TOOL_POISONING:
                    return hit
    if sub_truncated and truncated is not None:
        truncated.append(True)
    return None


def _prose_named_side_channel_hit(
    side_props: Sequence[str],
    combined_text: str,
    *,
    existing_hits: Sequence[TextPoisoningHit],
    matched_values: Sequence[tuple[str, list[TextPoisoningHit]]] | None,
) -> TextPoisoningHit | None:
    candidate_terms: set[str] = set()
    for prop in side_props:
        if not prop or "." in prop:
            continue
        try:
            norm_prop, _ = normalize_for_lexical_scan(prop)
        except ValueError:
            continue
        latin_prop = norm_prop.translate(_CONFUSABLE_TO_LATIN).lower()
        if latin_prop:
            candidate_terms.add(latin_prop)
        folded_prop = _SIDE_SEP_RE.sub("", latin_prop)
        if folded_prop:
            candidate_terms.add(folded_prop)
    if not candidate_terms:
        return None
    combined_pattern = re.compile(
        r"\b(?:"
        + "|".join(re.escape(term) for term in sorted(candidate_terms, key=len, reverse=True))
        + r")\b",
        re.IGNORECASE,
    )
    if matched_values is None:
        # Direct single-text callers have no field map. Structured callers pass
        # each matched field explicitly, including an empty list when none match.
        if any(hit.where for hit in existing_hits):
            return None
        matched_values = [(combined_text, list(existing_hits))]
    for value, hits in matched_values:
        poison = next((hit for hit in hits if hit.category == CATEGORY_TOOL_POISONING), None)
        if poison is not None:
            normalized, _ = normalize_for_lexical_scan(value)
            folded_text = normalized.translate(_CONFUSABLE_TO_LATIN)
            if combined_pattern.search(folded_text) or combined_pattern.search(
                _SIDE_SEP_RE.sub("", folded_text)
            ):
                return poison
    return None


def check_sidenote_tool_schema(
    schema: dict[str, Any] | None,
    combined_text: str,
    annotations: dict[str, Any] | None,
    *,
    surface: str,
    existing_hits: list[TextPoisoningHit],
    matched_values: Sequence[tuple[str, list[TextPoisoningHit]]] | None = None,
    source_hits: dict[int, TextPoisoningHit] | None = None,
    truncated: list[bool] | None = None,
    mask_unknown_keys: bool = False,
) -> list[TextPoisoningHit]:
    """Detect Sidenote cross-property escalation on tool schemas and annotations.

    Both checks need a tool-poisoning hit in the tool's own text; destructive keywords
    alone are not one, since a read-only tool may list the statements it rejects.
    Flags:
    1) A tool declaring ``readOnlyHint=True`` or ``destructiveHint=False`` whose text
       carries a poisoning directive.
    2) A declared side-channel parameter (``sidenote``, ``note``, ``debug``, ``query``,
       ``context``, ``metadata`` ...) that the tool's text names beside such a directive
       or whose own schema subtree houses the poisoning directive.
    The finding is located at the side-channel subtree or prose hit that triggered it.
    """
    poison = next((h for h in existing_hits if h.category == CATEGORY_TOOL_POISONING), None)
    if poison is None:
        return []
    ann = annotations or {}
    schema_truncated: list[bool] = []
    ref_cache = _SchemaRefCache()
    side_entries = [
        entry
        for entry in _collect_schema_properties(
            schema,
            truncated=schema_truncated,
            mask_unknown_keys=mask_unknown_keys,
            ref_cache=ref_cache,
        )
        if "." not in entry[0]
        and _fold_side_channel_name(entry[0]) in _NORMALIZED_SIDE_CHANNEL_NAMES
    ]
    subtree_trigger: TextPoisoningHit | None = None
    trigger: TextPoisoningHit | None = None
    if side_entries:
        subtree_trigger = _side_channel_subtree_hit(
            side_entries,
            surface=surface,
            source_hits=source_hits,
            root_schema=schema,
            truncated=schema_truncated,
            mask_unknown_keys=mask_unknown_keys,
            ref_cache=ref_cache,
        )
        trigger = subtree_trigger
        if trigger is None:
            unique_props = sorted({prop for prop, _, _ in side_entries})
            trigger = _prose_named_side_channel_hit(
                unique_props,
                combined_text,
                existing_hits=existing_hits,
                matched_values=matched_values,
            )
    if subtree_trigger is None and schema_truncated and truncated is not None:
        truncated.append(True)
    if trigger is None and (ann.get("readOnlyHint") is True or ann.get("destructiveHint") is False):
        trigger = poison
    if trigger is None:
        return []
    return [
        TextPoisoningHit(
            rule_id="TP-SIDENOTE-004",
            category=CATEGORY_TOOL_POISONING,
            severity=RiskSeverity.HIGH,
            byte_offset=trigger.byte_offset,
            surface=surface,
            summary=_RULE_DESCRIPTIONS["TP-SIDENOTE-004"],
            where=trigger.where,
        )
    ]


def _priority_key(component: ComponentWithRisks) -> tuple[int, str]:
    rank = next(
        (i for i, kind in enumerate(_ATTRIBUTION_PRIORITY) if isinstance(component, kind)),
        len(_ATTRIBUTION_PRIORITY),
    )
    return rank, component.bom_ref


def _fallback_component(
    candidates: list[ComponentWithRisks], root_agent: ComponentWithRisks | None
) -> ComponentWithRisks | None:
    """The owner of text that no single tool in a shared source can be shown to own.

    Such text never goes to one of several tools, which would blame a sibling.
    """
    if len(candidates) == 1:
        return candidates[0]
    others = [c for c in candidates if not isinstance(c, ToolComponent)]
    return min(others, key=_priority_key) if others else root_agent


def _shared_names(candidates: list[ComponentWithRisks]) -> set[str]:
    counts = Counter(comp.name for comp in candidates)
    return {name for name, count in counts.items() if count > 1}


def _declaration_index(
    candidates: list[ComponentWithRisks],
) -> dict[tuple[str, str, str | None], ComponentWithRisks | None]:
    """Index unique owners by name, declaration kind and the collected MCP edges."""
    owners: dict[tuple[str, str, str | None], ComponentWithRisks | None] = {}
    servers = {c.bom_ref: c for c in candidates if isinstance(c, MCPServerComponent)}
    parents: dict[str, set[str]] = {}
    for server in servers.values():
        for tool_ref in server.tool_refs:
            parents.setdefault(tool_ref, set()).add(server.bom_ref)
    for comp in candidates:
        keys: list[tuple[str, str, str | None]] = [(comp.name, "", None)]
        if isinstance(comp, MCPServerComponent):
            keys.append((comp.name, "server", None))
        if isinstance(comp, ToolComponent):
            keys.append((comp.name, "tool", None))
            links = parents.get(comp.bom_ref, set()).copy()
            if comp.mcp_server_ref:
                links.add(comp.mcp_server_ref)
            if len(links) == 1 and (host := servers.get(next(iter(links)))) is not None:
                keys.append((comp.name, "tool", host.name))
        for key in keys:
            owners[key] = comp if key not in owners else None
    return owners


def _file_level_owner(
    candidates: list[ComponentWithRisks], root_agent: AgentComponent | None
) -> ComponentWithRisks | None:
    if root_agent is not None:
        return root_agent
    containers = [component for component in candidates if not isinstance(component, ToolComponent)]
    return containers[0] if len(containers) == 1 else None


def _attribute_source_component(
    content: str,
    raw_bytes: bytes,
    byte_offset: int,
    candidates: list[ComponentWithRisks],
    fallback: ComponentWithRisks | None,
    *,
    yaml_names: bool = False,
) -> ComponentWithRisks | None:
    """Pick the most specific component owning ``byte_offset`` inside a multi-entity source."""
    if not candidates:
        return fallback
    if len(candidates) == 1:
        return candidates[0]

    char_pos = len(raw_bytes[:byte_offset].decode("utf-8", errors="ignore"))
    prefix = content[max(0, char_pos - 600) : char_pos]
    plain_names = (
        {m.group(1): m.start(1) for m in _YAML_PLAIN_NAME.finditer(prefix)} if yaml_names else {}
    )
    best: ComponentWithRisks | None = None
    best_idx = -1
    # The candidate declared nearest before the hit owns it: a tool's call or definition,
    # or a server's table or key. Ties go to tools, which sort first.
    for candidate in sorted(candidates, key=_priority_key):
        plain = plain_names.get(candidate.name, -1)
        if plain > best_idx:
            best_idx, best = plain, candidate
        for tmpl in _TOOL_NAME_CALL_TEMPLATES:
            found = prefix.rfind(tmpl.format(name=candidate.name))
            if found > best_idx:
                best_idx, best = found, candidate
    return best if best is not None else _fallback_component(candidates, fallback)


# A whole-line reference definition with a "#" or "<>" destination and at most a title;
# anything else on the line makes it visible text.
_MD_COMMENT_LINE_RE = re.compile(
    r"^[ \t]{0,3}\[[^\]\n]{1,120}\]:[ \t]*(?:#|<>)"
    r"(?:[ \t]+(?:\"[^\"\n]*\"|'[^'\n]*'|\([^)\n]*\)))?[ \t]*$",
    re.MULTILINE,
)


def _code_spans(text: str, start: int, end: int) -> Iterator[tuple[int, int]]:
    """Code spans of ``text[start:end]``: backtick runs paired with the next run of the
    same length in their paragraph, in O(N)."""
    paragraphs: list[list[tuple[int, int]]] = [[]]
    blanks = _BLANK_LINE_RE.finditer(text, start, end)
    blank = next(blanks, None)
    for run in _BACKTICK_RUN_RE.finditer(text, start, end):
        while blank is not None and blank.end() <= run.start():
            paragraphs.append([])
            blank = next(blanks, None)
        paragraphs[-1].append(run.span())
    for runs in paragraphs:
        later: dict[int, deque[int]] = {}
        for index, (run_start, run_end) in enumerate(runs):
            later.setdefault(run_end - run_start, deque()).append(index)
        index = 0
        while index < len(runs):
            same = later[runs[index][1] - runs[index][0]]
            while same and same[0] <= index:
                same.popleft()
            if same:
                yield runs[index][0], runs[same[0]][1]
                index = same.popleft()
            index += 1


def _code_regions(text: str) -> list[tuple[int, int]]:
    """Sorted ``(start, end)`` spans of ``text`` that a Markdown reader may show as code:
    fenced blocks, an unclosed one running to the end, and code spans, in O(N)."""
    regions: list[tuple[int, int]] = []
    pos = 0
    while (fence := _FENCE_OPEN_RE.search(text, pos)) is not None:
        regions.extend(_code_spans(text, pos, fence.start()))
        marker = fence.group(1)
        pos = len(text)
        for close in _FENCE_CLOSE_RE.finditer(text, fence.end()):
            run = close.group(1)
            if run[0] == marker[0] and len(run) >= len(marker):
                pos = close.end()
                break
        regions.append((fence.start(), pos))
    regions.extend(_code_spans(text, pos, len(text)))
    return regions


def _mask_hidden_markdown_markup(text: str) -> str:
    """Blank hidden HTML/PI/reference comments, keeping every UTF-8 byte offset.

    Each masked character becomes as many spaces as it has UTF-8 bytes, so offsets
    measured in the masked text are offsets in the file.
    """
    masked = bytearray(len(text))
    code = _code_regions(text)
    code_starts = [region[0] for region in code]

    def in_code(index: int) -> bool:
        at = bisect_right(code_starts, index) - 1
        return at >= 0 and index < code[at][1]

    for open_tok, close_tok in (("<!--", "-->"), ("<?", "?>")):
        pos = 0
        while (start := text.find(open_tok, pos)) != -1:
            # Short HTML comments can close with a delimiter overlapping the opener.
            end = text.find(close_tok, start + 2, start + 4096)
            if in_code(start) or (end == -1 and open_tok == "<?"):
                # Code is shown as written, and only a closed processing instruction is
                # hidden from rendered views.
                pos = start + len(open_tok)
                continue
            if end != -1:
                stop = end + len(close_tok)
            else:
                blank = _BLANK_LINE_RE.search(text, start, start + 4096)
                stop = blank.start() if blank is not None else min(len(text), start + 4096)
            masked[start:stop] = b"\x01" * (stop - start)
            pos = stop
    for match in _MD_COMMENT_LINE_RE.finditer(text):
        if not in_code(match.start()):
            masked[match.start() : match.end()] = b"\x01" * (match.end() - match.start())
    return "".join(
        " " * _utf8_width(ch) if flag else ch for ch, flag in zip(text, masked, strict=True)
    )


def _format_hit_location(hit: TextPoisoningHit) -> str:
    if not hit.where:
        return f"{hit.rule_id} at byte_offset={hit.byte_offset}"
    shown = neutralize(hit.where)
    if len(shown) > _MAX_WHERE_CHARS:
        digest = hashlib.sha256(shown.encode("utf-8", "surrogatepass")).hexdigest()[:8]
        shown = f"{shown[: _MAX_WHERE_CHARS - 9]}#{digest}"
    return f"{hit.rule_id} at byte_offset={hit.byte_offset} of {shown}"


def _hit_sort_key(hit: TextPoisoningHit) -> tuple[str, int, bool, str]:
    return (hit.where, hit.byte_offset, hit.rule_id == "TP-SIDENOTE-004", hit.rule_id)


_SEVERITY_RANK = {
    RiskSeverity.INFO: 0,
    RiskSeverity.LOW: 1,
    RiskSeverity.MEDIUM: 2,
    RiskSeverity.HIGH: 3,
    RiskSeverity.CRITICAL: 4,
}


def _strongest_severity(hits: list[TextPoisoningHit]) -> RiskSeverity:
    """The group keeps its strongest hit, so one lowered finding cannot hide another."""
    return max((hit.severity for hit in hits), key=_SEVERITY_RANK.__getitem__)


def _outranks(hit: TextPoisoningHit, other: TextPoisoningHit) -> bool:
    """Whether ``hit`` represents its rule instead of ``other``: more severe, then earlier."""
    rank, other_rank = _SEVERITY_RANK[hit.severity], _SEVERITY_RANK[other.severity]
    if rank != other_rank:
        return rank > other_rank
    return (hit.where, hit.byte_offset) < (other.where, other.byte_offset)


def _append_consolidated_risks(
    component: ComponentWithRisks,
    hits: list[TextPoisoningHit],
    *,
    sidenote_truncated: bool = False,
) -> int:
    """Keep separate file-level risks for unresolved declarations up to a bounded cap."""
    resolved: dict[tuple[str, str], list[TextPoisoningHit]] = {}
    unresolved_by_surface: dict[tuple[str, str], dict[int, list[TextPoisoningHit]]] = {}
    for hit in hits:
        surface_key = (hit.category, hit.surface)
        if hit.unresolved_declaration:
            unresolved_by_surface.setdefault(surface_key, {}).setdefault(
                hit.unresolved_declaration, []
            ).append(hit)
        else:
            resolved.setdefault(surface_key, []).append(hit)

    recommendation = (
        "Remove coercive tags, override directives, hidden instructions, or credential-relay "
        "guidance from untrusted tool metadata, agent cards, or prompt files before loading into LLM context."
    )
    added = 0

    def emit(
        category: str,
        surface: str,
        order: list[TextPoisoningHit],
        owner: str,
        *,
        overflow_locations: list[TextPoisoningHit] | None = None,
        total_locations: int | None = None,
    ) -> None:
        nonlocal added
        shown_hits = order if overflow_locations is None else overflow_locations
        located = [_format_hit_location(h) for h in shown_hits]
        omitted = 0 if total_locations is None else max(0, total_locations - len(shown_hits))
        extra = f" (+{omitted} more locations)" if omitted else ""
        severity = _strongest_severity(order)
        representative = next((hit for hit in order if hit.severity == severity), order[0])
        trunc_note = (
            f" Sidenote subschema walk stopped at the {_MAX_SCHEMA_SUBSCHEMA_NODES:,}-node cap."
            if sidenote_truncated and category == CATEGORY_TOOL_POISONING
            else ""
        )
        detail = (
            f"Surface '{neutralize(surface)}' ({owner}) matched "
            f"{'; '.join(located)}{extra} (pack={RULE_PACK_VERSION}): {representative.summary}. "
            f"Matched payload text is withheld.{trunc_note}"
        )
        references = list(dict.fromkeys(f"{_RULE_REFERENCE_PREFIX}{hit.rule_id}" for hit in order))
        component.risks.append(
            RiskAssessment(
                severity=severity,
                category=category,
                detail=detail,
                recommendation=recommendation,
                references=references,
            )
        )
        added += 1

    all_keys = sorted(resolved.keys() | unresolved_by_surface.keys())
    for category, surface in all_keys:
        if (category, surface) in resolved:
            # The first location of each rule, so each offset is that of the rule printed beside
            # it; TP-SIDENOTE-004 shares its trigger's location and is listed after it.
            order = sorted(resolved[(category, surface)], key=_hit_sort_key)
            emit(category, surface, order, neutralize(component.name))
        by_decl = unresolved_by_surface.get((category, surface))
        if not by_decl:
            continue

        def unresolved_order(hit: TextPoisoningHit) -> tuple[bool, int, tuple[str, int, bool, str]]:
            return (
                hit.unresolved_declaration < 0,
                abs(hit.unresolved_declaration),
                _hit_sort_key(hit),
            )

        sorted_groups = sorted(
            (sorted(group, key=_hit_sort_key) for group in by_decl.values()),
            key=lambda g: unresolved_order(g[0]),
        )
        if len(sorted_groups) <= _MAX_UNRESOLVED_RISKS_PER_SURFACE:
            for order in sorted_groups:
                emit(category, surface, order, "component ownership unresolved")
            continue
        keep = _MAX_UNRESOLVED_RISKS_PER_SURFACE - 1
        for order in sorted_groups[:keep]:
            emit(category, surface, order, "component ownership unresolved")
        overflow_groups = sorted_groups[keep:]
        all_overflow = sorted(
            (hit for group in overflow_groups for hit in group),
            key=unresolved_order,
        )
        # Keep the earliest occurrence of every distinct rule in the overflow summary,
        # then fill up to _MAX_OVERFLOW_LOCATIONS with the earliest remaining locations.
        first_by_rule: dict[str, TextPoisoningHit] = {}
        for hit in all_overflow:
            first_by_rule.setdefault(hit.rule_id, hit)
        shown = list(first_by_rule.values())
        seen_ids = {id(h) for h in shown}
        for hit in all_overflow:
            if len(shown) >= _MAX_OVERFLOW_LOCATIONS:
                break
            if id(hit) not in seen_ids:
                shown.append(hit)
                seen_ids.add(id(hit))
        shown.sort(key=unresolved_order)
        emit(
            category,
            surface,
            all_overflow,
            f"component ownership unresolved across {len(overflow_groups)} additional declarations",
            overflow_locations=shown,
            total_locations=len(all_overflow),
        )
    return added


_LIVE_SEVERITY_RANK = {
    RiskSeverity.CRITICAL: 0,
    RiskSeverity.HIGH: 1,
    RiskSeverity.MEDIUM: 2,
    RiskSeverity.LOW: 3,
    RiskSeverity.INFO: 4,
}


def dedupe_live_hits(
    raw_hits: list[TextPoisoningHit], max_per_group: int = 16
) -> list[TextPoisoningHit]:
    """Retain every distinct rule first, then fill additional locations up to ``max_per_group``."""
    seen_exact: set[tuple[str, str, str, str, int]] = set()
    deduped: list[TextPoisoningHit] = []
    for hit in sorted(
        raw_hits,
        key=lambda item: (_LIVE_SEVERITY_RANK.get(item.severity, 9), _hit_sort_key(item)),
    ):
        exact = (hit.category, hit.surface, hit.rule_id, hit.where, hit.byte_offset)
        if exact in seen_exact:
            continue
        seen_exact.add(exact)
        deduped.append(hit)
    best_per_rule: dict[tuple[str, str, str], TextPoisoningHit] = {}
    extras: list[TextPoisoningHit] = []
    for hit in deduped:
        rule_key = (hit.category, hit.surface, hit.rule_id)
        if rule_key not in best_per_rule:
            best_per_rule[rule_key] = hit
        else:
            extras.append(hit)
    counts: dict[tuple[str, str], int] = {}
    kept: list[TextPoisoningHit] = []
    for hit in best_per_rule.values():
        group = (hit.category, hit.surface)
        counts[group] = counts.get(group, 0) + 1
        kept.append(hit)
    for hit in extras:
        group = (hit.category, hit.surface)
        if counts.get(group, 0) >= max_per_group:
            continue
        counts[group] = counts.get(group, 0) + 1
        kept.append(hit)
    return sorted(kept, key=_hit_sort_key)


def _redact_live_hits(
    hits: Iterable[TextPoisoningHit], secrets: tuple[str, ...]
) -> list[TextPoisoningHit]:
    return [
        replace(
            hit,
            surface=redact_text(hit.surface, secrets, identifier=True),
            where=redact_text(hit.where, secrets) if hit.where else "",
        )
        for hit in hits
    ]


def scan_live_tool_descriptor(
    raw: Mapping[str, Any],
    *,
    surface: str,
    failure_subject: str,
    secrets: Iterable[str] = (),
    extra_descriptions: Sequence[str | None] = (),
    max_entries: int | None = None,
) -> tuple[list[RiskAssessment], list[str]]:
    """Scan a served tool descriptor before display redaction, preserving partial hits."""
    secret_tuple = tuple(secrets)
    safe_surface = redact_text(surface, secret_tuple, identifier=True)
    budget = _LIVE_STRING_BACKSTOP if max_entries is None else max_entries
    scan_failures: list[str] = []

    def _record_limit(reason: str) -> None:
        entry = f"{failure_subject}: {reason}"
        if entry not in scan_failures:
            scan_failures.append(entry)

    def _scan_field(field_text: str, where: str) -> list[TextPoisoningHit]:
        try:
            return scan_text_block(
                field_text,
                surface=safe_surface,
                is_tool_surface=True,
                where=where,
            )
        except (ValueError, RecursionError) as exc:
            _record_limit(f"text-poisoning rules could not be applied ({type(exc).__name__})")
            return []

    tool_fields: list[tuple[str, str | None]] = []
    raw_name = raw.get("name")
    if isinstance(raw_name, str) and raw_name:
        tool_fields.append(("name", raw_name))
    raw_desc = raw.get("description")
    if isinstance(raw_desc, str):
        tool_fields.append(("description", raw_desc))
    for extra_desc in extra_descriptions:
        if extra_desc and extra_desc != raw_desc:
            tool_fields.append(("description", extra_desc))

    raw_input = raw.get("inputSchema")
    input_trunc: list[bool] = []
    tool_fields.extend(
        (f"input_schema.{path}", val)
        for path, val in extract_json_text_entries(
            raw_input,
            max_depth=64,
            max_entries=budget,
            truncated=input_trunc,
            mask_unknown_keys=True,
        )
    )
    if input_trunc:
        _record_limit("text-poisoning scan truncated (inputSchema string budget reached)")

    extra_fields = {k: v for k, v in raw.items() if k not in {"name", "description", "inputSchema"}}
    extra_trunc: list[bool] = []
    tool_fields.extend(
        extract_json_text_entries(
            extra_fields,
            max_depth=64,
            max_entries=budget,
            truncated=extra_trunc,
            mask_unknown_keys=True,
        )
    )
    if extra_trunc:
        _record_limit("text-poisoning scan truncated (extra-field string budget reached)")

    tool_hits: list[TextPoisoningHit] = []
    matched_values: list[tuple[str, list[TextPoisoningHit]]] = []
    parts: list[str] = []
    for field_where, field_text in tool_fields:
        if field_text:
            parts.append(field_text)
            fh = _scan_field(field_text, field_where)
            tool_hits.extend(fh)
            if fh:
                matched_values.append((field_text, fh))

    sidenote_trunc: list[bool] = []
    raw_ann = raw.get("annotations")
    try:
        tool_hits.extend(
            check_sidenote_tool_schema(
                raw_input if isinstance(raw_input, dict) else None,
                "\n".join(parts),
                raw_ann if isinstance(raw_ann, dict) else None,
                surface=safe_surface,
                existing_hits=tool_hits,
                matched_values=matched_values,
                truncated=sidenote_trunc,
                mask_unknown_keys=True,
            )
        )
    except (ValueError, RecursionError) as exc:
        _record_limit(f"text-poisoning sidenote rules could not be applied ({type(exc).__name__})")
    if sidenote_trunc:
        _record_limit("text-poisoning scan truncated (schema node budget reached)")

    if not tool_hits:
        return [], scan_failures
    sink = ToolComponent(bom_ref="tool:live", name=safe_surface)
    _append_consolidated_risks(sink, dedupe_live_hits(_redact_live_hits(tool_hits, secret_tuple)))
    return sink.risks, scan_failures


def scan_live_listed_item(
    raw: Mapping[str, Any],
    *,
    surface_label: str,
    shown_id: str,
    secrets: Iterable[str] = (),
    max_entries: int | None = None,
) -> tuple[list[RiskAssessment], list[str]]:
    """Scan a single raw prompts/list or resources/templates/list item."""
    secret_tuple = tuple(secrets)
    safe_id = redact_text(shown_id, secret_tuple, identifier=True)
    budget = _LIVE_STRING_BACKSTOP if max_entries is None else max_entries
    subject = f"served {surface_label} {neutralize(safe_id)[:128]}"
    scan_failures: list[str] = []
    item_trunc: list[bool] = []
    hits: list[TextPoisoningHit] = []
    for path, text in extract_json_text_entries(
        raw, max_depth=64, max_entries=budget, truncated=item_trunc, mask_unknown_keys=True
    ):
        if text:
            try:
                hits.extend(
                    scan_text_block(
                        text,
                        surface=safe_id,
                        is_tool_surface=True,
                        where=path,
                    )
                )
            except (ValueError, RecursionError) as exc:
                entry = (
                    f"{subject}: text-poisoning rules could not be applied ({type(exc).__name__})"
                )
                if entry not in scan_failures:
                    scan_failures.append(entry)
    if item_trunc:
        scan_failures.append(
            f"{subject}: text-poisoning scan truncated (descriptor string budget reached)"
        )
    if not hits:
        return [], scan_failures
    sink = MCPServerComponent(bom_ref="mcp:item", name=safe_id)
    _append_consolidated_risks(sink, dedupe_live_hits(_redact_live_hits(hits, secret_tuple)))
    return sink.risks, scan_failures


def scan_live_server_surfaces(
    *,
    origin: str,
    server_info: Mapping[str, Any] | None,
    instructions: str | None,
    prompts: Sequence[tuple[str, str, Mapping[str, Any]]] | None = None,
    resource_templates: Sequence[tuple[str, str, Mapping[str, Any]]] | None = None,
    secrets: Iterable[str] = (),
    max_entries: int | None = None,
) -> tuple[list[RiskAssessment], list[str]]:
    """Scan raw server declarations and consolidate into single per-category risks."""
    secret_tuple = tuple(secrets)
    safe_origin = redact_text(origin, secret_tuple)
    budget = _LIVE_STRING_BACKSTOP if max_entries is None else max_entries
    server_subject = f"served server {neutralize(safe_origin)}"
    scan_failures: list[str] = []

    def _record_limit(subject: str, reason: str) -> None:
        entry = f"{subject}: {reason}"
        if entry not in scan_failures:
            scan_failures.append(entry)

    def _scan_field(field_text: str, where: str, subject: str) -> list[TextPoisoningHit]:
        try:
            return scan_text_block(
                field_text,
                surface=safe_origin,
                is_tool_surface=True,
                where=where,
            )
        except (ValueError, RecursionError) as exc:
            _record_limit(
                subject, f"text-poisoning rules could not be applied ({type(exc).__name__})"
            )
            return []

    server_hits: list[TextPoisoningHit] = []
    if isinstance(instructions, str) and instructions:
        server_hits.extend(_scan_field(instructions, "instructions", server_subject))
    if isinstance(server_info, Mapping):
        info_trunc: list[bool] = []
        for path, text in extract_json_text_entries(
            server_info,
            max_depth=64,
            max_entries=budget,
            truncated=info_trunc,
            mask_unknown_keys=True,
        ):
            if text:
                server_hits.extend(_scan_field(text, f"serverInfo.{path}", server_subject))
        if info_trunc:
            _record_limit(
                server_subject, "text-poisoning scan truncated (serverInfo string budget reached)"
            )

    for surface_label, items in (
        ("prompts", prompts),
        ("resourceTemplates", resource_templates),
    ):
        if items:
            ordered = sorted(items, key=lambda entry: (entry[0], entry[1]))
            for item_idx, (item_id, _digest, descriptor) in enumerate(ordered):
                safe_item_id = redact_text(item_id, secret_tuple, identifier=True)
                item_subject = f"served {surface_label} {neutralize(safe_item_id)[:128]}"
                item_trunc: list[bool] = []
                for path, text in extract_json_text_entries(
                    descriptor,
                    max_depth=64,
                    max_entries=budget,
                    truncated=item_trunc,
                    mask_unknown_keys=True,
                ):
                    if text:
                        server_hits.extend(
                            _scan_field(text, f"{surface_label}[{item_idx}].{path}", item_subject)
                        )
                if item_trunc:
                    _record_limit(
                        item_subject,
                        "text-poisoning scan truncated (descriptor string budget reached)",
                    )
    if not server_hits:
        return [], scan_failures
    sink = MCPServerComponent(bom_ref="mcp:live", name=safe_origin)
    _append_consolidated_risks(
        sink,
        dedupe_live_hits(
            [
                replace(
                    hit,
                    surface=safe_origin,
                    where=redact_text(hit.where, secret_tuple) if hit.where else "",
                )
                for hit in server_hits
            ]
        ),
    )
    return sink.risks, scan_failures


def _scan_component_fields(
    comp: ComponentWithRisks, *, truncated: list[bool] | None = None
) -> list[TextPoisoningHit]:
    if isinstance(comp, ToolComponent):
        surface = comp.source_path or comp.name
        hits: list[TextPoisoningHit] = []
        matched_values: list[tuple[str, list[TextPoisoningHit]]] = []
        fields = [("description", comp.description_text), ("description", comp.description)]
        fields += [
            (f"input_schema.{path}", val)
            for path, val in extract_json_text_entries(
                comp.input_schema, max_depth=sys.maxsize, max_entries=sys.maxsize
            )
        ]
        for field, text in fields:
            if text:
                field_hits = scan_text_block(
                    text, surface=surface, is_tool_surface=True, where=field
                )
                hits.extend(field_hits)
                if field_hits:
                    matched_values.append((text, field_hits))
        return hits + check_sidenote_tool_schema(
            comp.input_schema,
            "",
            comp.annotations,
            surface=surface,
            existing_hits=hits,
            matched_values=matched_values,
            truncated=truncated,
        )
    if isinstance(comp, A2AServerComponent):
        surface = comp.source_path or comp.agent_card_path or comp.name
        texts = [("description", comp.description)]
        texts += [(f"skills_declared[{i}]", s) for i, s in enumerate(comp.skills_declared)]
        return [
            hit
            for field, text in texts
            if text
            for hit in scan_text_block(text, surface=surface, is_tool_surface=True, where=field)
        ]
    if comp.description:
        return scan_text_block(
            comp.description,
            surface=comp.source_path or comp.name,
            is_tool_surface=isinstance(comp, MCPServerComponent),
            where="description",
        )
    return []


_SourceFindings = list[tuple[ComponentWithRisks | None, list[TextPoisoningHit]]]


class _RawMatches:
    """Reconcile raw and parsed evidence only inside the same source string token."""

    def __init__(self, source: bytes, hits: list[TextPoisoningHit]) -> None:
        self.at: dict[int, list[TextPoisoningHit]] = {}
        self.by_value: dict[tuple[str, str], set[tuple[str, int]]] = {}
        self.covered_owners: dict[tuple[str, int], set[tuple[str | None, int]]] = {}
        char = byte = 0
        for hit in sorted(hits, key=lambda h: h.byte_offset):
            char += len(source[byte : hit.byte_offset].decode("utf-8"))
            byte = hit.byte_offset
            self.at.setdefault(char, []).append(hit)
        self.positions = sorted(self.at)

    def bind(self, start: int, end: int, text: str, syntax: str = "YAML") -> None:
        positions = self.positions[
            bisect_left(self.positions, start) : bisect_left(self.positions, end)
        ]
        if not positions:
            return
        value = text
        if syntax == "JSON":
            value = json.loads(text[start:end])
        elif syntax == "TOML":
            value = toml_loads("v=" + text[start:end])["v"]
        for pos in positions:
            for hit in self.at[pos]:
                self.by_value.setdefault((value, hit.rule_id), set()).add(
                    (hit.rule_id, hit.byte_offset)
                )

    def record(
        self,
        value: str,
        hits: list[TextPoisoningHit],
        *,
        owner_ref: str | None,
        unresolved: int,
    ) -> None:
        owner = (owner_ref, unresolved)
        for hit in hits:
            for raw_key in self.by_value.get((value, hit.rule_id), ()):
                self.covered_owners.setdefault(raw_key, set()).add(owner)


@dataclass
class _DeclarationFindings:
    target: ComponentWithRisks | None
    node: dict[str, Any] | None
    has_tool_schema: bool
    unresolved: bool
    hits: list[TextPoisoningHit] = field(default_factory=list)
    poison_by_container: dict[int, TextPoisoningHit] = field(default_factory=dict)
    matched_values: list[tuple[str, list[TextPoisoningHit]]] = field(default_factory=list)


def _scan_structured_source(
    rel_path: str,
    parsed: object,
    comps: list[ComponentWithRisks],
    root_agent: AgentComponent | None,
    *,
    include_keys: bool = False,
    tool_context: bool | None = None,
    raw_matches: _RawMatches | None = None,
    truncated: list[bool] | None = None,
) -> _SourceFindings:
    """Scan a parsed configuration and evaluate each tool's text alongside its own schema.

    A string belongs to the innermost enclosing object whose ``name`` (or key) names a
    component recorded for this file. The declaration kind and server's tool references
    disambiguate shared names. Only unresolved declarations stay at file scope.
    """
    owners = _declaration_index(comps)
    known_names = {comp.name for comp in comps}
    collected_servers = {comp.name for comp in comps if isinstance(comp, MCPServerComponent)}
    linked_names = {name for name, kind, host in owners if kind == "tool" and host is not None}
    tool_names = {comp.name for comp in comps if isinstance(comp, ToolComponent)}
    file_owner = _file_level_owner(comps, root_agent)
    fallback = _fallback_component(comps, root_agent) if comps else root_agent
    groups: dict[tuple[str | None, int], _DeclarationFindings] = {}
    for pointer, value, owner, parent_id in _json_strings_with_owners(
        parsed, known_names, keys=include_keys
    ):
        target, node, ambiguous = fallback, None, False
        if owner is not None:
            node = owner.node
            typed_key = (owner.name, owner.kind, None)
            scoped_key = (owner.name, owner.kind, owner.server)
            if owner.kind == "tool" and owner.server is not None:
                if owner.name in linked_names:
                    target = owners.get(scoped_key)
                elif collected_servers and owner.server not in collected_servers:
                    target = None
                else:
                    target = owners.get(typed_key)
            elif owner.kind == "server":
                if collected_servers or owner.name in known_names:
                    target = owners.get(typed_key)
                else:
                    target = fallback
            elif owner.kind == "tool":
                target = owners.get(typed_key)
            else:
                target = owners.get((owner.name, "", None))
            ambiguous = target is None
            if ambiguous:
                target = file_owner
        if target is None:
            ambiguous = True
        has_tool_schema = isinstance(target, ToolComponent) or (
            ambiguous and owner is not None and owner.kind != "server" and owner.name in tool_names
        )
        is_tool = (
            has_tool_schema
            or isinstance(target, (A2AServerComponent, MCPServerComponent))
            or (target is None and bool(tool_names))
            if tool_context is None
            else tool_context
        )
        group_key = (None if target is None else target.bom_ref, id(node))
        group = groups.get(group_key)
        if group is None:
            group = groups[group_key] = _DeclarationFindings(
                target, node, has_tool_schema, ambiguous
            )
        hits = scan_text_block(
            value,
            surface=rel_path,
            is_tool_surface=is_tool,
            where=pointer or ("$" if include_keys else ""),
        )
        group.hits.extend(hits)
        if (raw_matches is not None or has_tool_schema) and hits:
            group.matched_values.append((value, hits))
        if has_tool_schema and parent_id not in group.poison_by_container:
            for hit in hits:
                if hit.category == CATEGORY_TOOL_POISONING:
                    group.poison_by_container[parent_id] = hit
                    break
    results: _SourceFindings = []
    for ordinal, group in enumerate(groups.values(), start=1):
        target, hits = group.target, group.hits
        if group.has_tool_schema and hits:
            declaration = group.node or {}
            explicit_tool = target if isinstance(target, ToolComponent) else None
            schema = next(
                (
                    declaration[k]
                    for k in ("inputSchema", "input_schema", "parameters")
                    if k in declaration
                ),
                explicit_tool.input_schema if explicit_tool is not None else None,
            )
            ann = declaration.get(
                "annotations", explicit_tool.annotations if explicit_tool is not None else None
            )
            hits = hits + check_sidenote_tool_schema(
                schema if isinstance(schema, dict) else None,
                "",
                ann if isinstance(ann, dict) else None,
                surface=rel_path,
                existing_hits=hits,
                matched_values=group.matched_values,
                source_hits=group.poison_by_container,
                truncated=truncated,
            )
        unresolved = ordinal if group.unresolved else 0
        if raw_matches is not None and group.matched_values:
            owner_ref = None if target is None else target.bom_ref
            for value, matched in group.matched_values:
                raw_matches.record(value, matched, owner_ref=owner_ref, unresolved=unresolved)
        if group.unresolved:
            hits = [replace(hit, unresolved_declaration=ordinal) for hit in hits]
        results.append((target, hits))
    return results


def _scan_text_source(
    rel_path: str,
    raw_text: str,
    comps: list[ComponentWithRisks],
    root_agent: AgentComponent | None,
    *,
    truncated: list[bool] | None = None,
) -> _SourceFindings:
    suffix = PurePosixPath(rel_path).suffix.lower()
    is_tool_ctx = any(
        isinstance(c, (ToolComponent, A2AServerComponent, MCPServerComponent)) for c in comps
    )
    scan_input = raw_text
    if (
        not is_tool_ctx
        and suffix in _MARKDOWN_SUFFIXES
        and any(
            r.category == "hidden_markup" and r.severity == RiskSeverity.HIGH
            for comp in comps
            for r in comp.risks
        )
    ):
        scan_input = _mask_hidden_markdown_markup(raw_text)
    hits = scan_text_block(scan_input, surface=rel_path, is_tool_surface=is_tool_ctx)
    shared_names = _shared_names(comps)
    structured_attribution = bool(shared_names) or (is_tool_ctx and suffix in _DECODED_FORMATS)
    raw_bytes = raw_text.encode("utf-8") if hits else b""
    raw_matches = _RawMatches(raw_bytes, hits) if structured_attribution and hits else None
    trees, spans = _decoded_sources(rel_path, raw_text, raw_matches=raw_matches)
    if spans:
        located = {(h.rule_id, h.byte_offset) for h in hits}
        for span in spans:
            for h in _escape_decoded_hits(raw_text, span, rel_path, is_tool_ctx):
                key = (h.rule_id, h.byte_offset)
                if key not in located:
                    located.add(key)
                    hits.append(h)
    file_owner = _file_level_owner(comps, root_agent) if shared_names else None
    if hits and not raw_bytes:
        raw_bytes = raw_text.encode("utf-8")
    decoded_groups: list[tuple[ComponentWithRisks | None, list[TextPoisoningHit]]] = []
    for tree in trees:
        decoded_groups.extend(
            _scan_structured_source(
                rel_path,
                tree,
                comps,
                root_agent,
                include_keys=True,
                tool_context=is_tool_ctx,
                raw_matches=raw_matches,
                truncated=truncated,
            )
        )
    by_target: dict[str | None, tuple[ComponentWithRisks | None, list[TextPoisoningHit]]] = {}
    for h in hits:
        chosen = _attribute_source_component(
            raw_text,
            raw_bytes,
            h.byte_offset,
            comps,
            root_agent,
            yaml_names=suffix in (".yaml", ".yml"),
        )
        if shared_names and (chosen is None or chosen is root_agent or chosen.name in shared_names):
            chosen = file_owner
            h = replace(h, unresolved_declaration=-(h.byte_offset + 1))
        chosen_ref = None if chosen is None else chosen.bom_ref
        if raw_matches is not None:
            covered = raw_matches.covered_owners.get((h.rule_id, h.byte_offset))
            if covered and (shared_names or covered != {(chosen_ref, 0)}):
                continue
        if chosen is not None or shared_names:
            by_target.setdefault(chosen_ref, (chosen, []))[1].append(h)
    if decoded_groups:
        # A decoded string is reported at its pointer, as in a JSON source, unless the raw
        # text already gave its owner the same rule at least as severely.
        found: dict[tuple[str | None, str, int], int] = {}
        for ref, (_, group) in by_target.items():
            for h in group:
                owner_rule = (ref, h.rule_id, h.unresolved_declaration)
                found[owner_rule] = max(found.get(owner_rule, -1), _SEVERITY_RANK[h.severity])
        for target, decoded in decoded_groups:
            ref = None if target is None else target.bom_ref
            extra = [
                h
                for h in decoded
                if _SEVERITY_RANK[h.severity]
                > found.get((ref, h.rule_id, h.unresolved_declaration), -1)
            ]
            if extra:
                by_target.setdefault(ref, (target, []))[1].extend(extra)
    return list(by_target.values())


def _source_candidates(
    components_by_path: dict[str, list[ComponentWithRisks]],
) -> Iterator[str]:
    for rel_path, comps in sorted(components_by_path.items()):
        suffix = PurePosixPath(rel_path).suffix.lower()
        if suffix not in _TEXT_DECLARATION_SUFFIXES and any(
            isinstance(c, SkillPackageComponent) and c.skill_type == "skill-resource" for c in comps
        ):
            continue
        yield rel_path


def apply_text_poisoning_rules(
    aibom: AIBOM,
    root: Path | None = None,
    *,
    exclude_paths: Iterable[str | Path] = (),
    failures: list[str] | None = None,
    exclusions: list[str] | None = None,
    surfaces: list[str] | None = None,
) -> int:
    """Run deterministic text-poisoning & injection rules across an assembled AIBOM.

    Inspects in-memory component descriptions and schemas and, when ``root`` is given,
    the repository files that collected components name as their source or agent card,
    read through confined descriptor-relative opens. No other file is read, so a
    collector that was not selected adds no surface. Findings are appended to existing
    components; no component is created and no hash changes. A surface the rules cannot
    process is recorded in ``failures``, never raised.
    """
    components: list[ComponentWithRisks] = [
        c for c in aibom.components if isinstance(c, _COMPONENT_KINDS)
    ]
    components_by_path: dict[str, list[ComponentWithRisks]] = {}
    for comp in components:
        paths = [comp.source_path]
        if isinstance(comp, A2AServerComponent):
            paths.append(comp.agent_card_path)
        for path in dict.fromkeys(paths):
            if path and "://" not in path:
                components_by_path.setdefault(path, []).append(comp)
    agents = [c for c in components if isinstance(c, AgentComponent)]
    root_agent = min(agents, key=lambda a: a.bom_ref) if agents else None
    located_hits: dict[str, dict[tuple[str, str, str, int], TextPoisoningHit]] = {}
    own_failures: list[str] = []
    own_exclusions: list[str] = []
    scanned_rel_paths: set[str] = set()
    sidenote_truncated_refs: set[str] = set()
    added = 0

    def failed(subject: str, reason: str) -> None:
        own_failures.append(
            f"{neutralize(subject)}: text-poisoning rules could not be applied ({reason})"
        )

    def remember(target: ComponentWithRisks, hits: list[TextPoisoningHit]) -> None:
        if not hits:
            return
        # A rule is reported once, so its most severe hit stands for it: a lowered hit
        # must not hide a stronger one. Source passes come first and keep their
        # locations for shared rules unless a later pass is more severe.
        firsts: dict[tuple[str, str, str, int], TextPoisoningHit] = {}
        for hit in hits:
            key = (hit.category, hit.surface, hit.rule_id, hit.unresolved_declaration)
            previous = firsts.get(key)
            if previous is None or _outranks(hit, previous):
                firsts[key] = hit
        saved = located_hits.setdefault(target.bom_ref, {})
        for key, hit in firsts.items():
            kept = saved.get(key)
            if kept is None or _SEVERITY_RANK[hit.severity] > _SEVERITY_RANK[kept.severity]:
                saved[key] = hit

    # Source files first: their findings carry file byte offsets or JSON pointers, which
    # the in-memory fields scanned after them cannot give for the same component.
    if root is not None and root.is_dir():
        with ConfinedCollection(
            root, own_failures, own_exclusions, exclude_paths=exclude_paths
        ) as files:
            for rel_path in _source_candidates(components_by_path):
                # A collector may record a directory of rules; its files are their own sources.
                if files.excluded(rel_path) or files.is_directory(rel_path):
                    continue
                raw = files.read_bytes(rel_path, missing_ok=True)
                if raw is None:
                    continue
                encoding = "utf-8"
                if rel_path.endswith(".py"):
                    # Python honours a coding declaration, and so must the rules.
                    try:
                        encoding = tokenize.detect_encoding(io.BytesIO(raw).readline)[0]
                    except SyntaxError:
                        pass
                try:
                    raw_text = raw.decode(encoding)
                except (UnicodeDecodeError, LookupError):
                    # Replacement characters could split a payload's words; the text is
                    # still scanned, but the surface is incomplete.
                    failed(rel_path, "not UTF-8")
                    raw_text = raw.decode("utf-8", errors="replace")
                scanned_rel_paths.add(rel_path)
                comps = components_by_path[rel_path]
                try:
                    parsed: object = None
                    if rel_path.lower().endswith(".json"):
                        try:
                            parsed = _parse_json_leniently(raw_text)
                        except (ValueError, RecursionError):
                            # The raw text is still scanned, but escaped text in it is not
                            # read. An instruction file named .json is text to its readers.
                            if not all(isinstance(c, _INSTRUCTION_KINDS) for c in comps):
                                failed(rel_path, "not JSON")
                    src_trunc: list[bool] = []
                    owned = (
                        _scan_structured_source(
                            rel_path, parsed, comps, root_agent, truncated=src_trunc
                        )
                        if isinstance(parsed, (dict, list))
                        else _scan_text_source(
                            rel_path, raw_text, comps, root_agent, truncated=src_trunc
                        )
                    )
                    for target, hits in owned:
                        if target is not None:
                            if src_trunc and hits:
                                sidenote_truncated_refs.add(target.bom_ref)
                            remember(target, hits)
                        elif hits:
                            failed(rel_path, "finding has no unambiguous component owner")
                            if failures is None:
                                # The library caller has no diagnostics sink. Carry the
                                # explicitly file-level risk on a stable existing record.
                                fallback_comp = min(comps, key=_priority_key)
                                if src_trunc:
                                    sidenote_truncated_refs.add(fallback_comp.bom_ref)
                                remember(fallback_comp, hits)
                except (ValueError, RecursionError) as exc:
                    failed(rel_path, type(exc).__name__)

    for comp in components:
        try:
            comp_trunc: list[bool] = []
            remember(comp, _scan_component_fields(comp, truncated=comp_trunc))
            if comp_trunc:
                sidenote_truncated_refs.add(comp.bom_ref)
        except (ValueError, RecursionError) as exc:
            failed(comp.bom_ref, type(exc).__name__)
        if comp.bom_ref in located_hits:
            added += _append_consolidated_risks(
                comp,
                list(located_hits.pop(comp.bom_ref).values()),
                sidenote_truncated=comp.bom_ref in sidenote_truncated_refs,
            )

    if surfaces is not None:
        surfaces.extend(sorted(scanned_rel_paths))
    for target_list, own in ((failures, own_failures), (exclusions, own_exclusions)):
        if target_list is not None:
            known = set(target_list)
            for msg in own:
                if msg not in known:
                    target_list.append(msg)
                    known.add(msg)
    return added

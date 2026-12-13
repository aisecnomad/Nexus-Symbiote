"""Go SDK declarations from literal, package-qualified request structs."""

from __future__ import annotations

from nexus_symbiote.scanners.go_tokens import Token, imports, literal, matching_ends, tokens
from nexus_symbiote.scanners.source_references import Declarations

_PACKAGES = {
    "github.com/sashabaranov/go-openai": (
        "openai",
        {"ChatCompletionRequest", "CompletionRequest", "EmbeddingRequest", "AudioRequest"},
    ),
    "github.com/openai/openai-go": (
        "openai",
        {"ChatCompletionNewParams", "CompletionNewParams", "EmbeddingNewParams"},
    ),
    "github.com/anthropics/anthropic-sdk-go": (
        "anthropic",
        {"MessageNewParams", "CompletionNewParams"},
    ),
}


def _strip_major_version(module: str) -> str:
    root, _, tail = module.rpartition("/")
    if root and tail.startswith("v") and tail[1:].isdigit():
        return root
    return module


def _requests(module: str) -> tuple[str, set[str]] | None:
    return _PACKAGES.get(_strip_major_version(module))


def _read_imports(items: list[Token]) -> tuple[dict[str, set[str]], set[int]]:
    """Only a literal SDK under an ordinary import name can qualify a request."""
    aliases: dict[str, set[str]] = {}
    declarations: set[int] = set()
    names: set[str] = set()
    for name, alias, position in imports(items):
        package = _requests(name)
        default_name = (
            package[0] if package is not None else _strip_major_version(name).rsplit("/", 1)[-1]
        )
        local = alias or default_name
        if local == "_":
            continue
        if local in aliases or (package is not None and (local == "." or local in names)):
            raise ValueError("ambiguous SDK binding")
        names.add(local)
        if package is not None:
            declarations.add(position)
            aliases[local] = package[1]
    return aliases, declarations


def read_go(path: str, text: str, found: Declarations) -> None:
    items = tokens(text)
    aliases, positions = _read_imports(items)
    if not aliases:
        return
    ends = matching_ends(items)
    # If an SDK name also appears unqualified, it may be a shadowing declaration.
    for i, item in enumerate(items):
        # The package clause names the package, not a file-local declaration.
        if i == 1 and items[0].value == "package":
            continue
        value = item.value
        if (
            value in aliases
            and i not in positions
            and (
                (i and items[i - 1].value == ".")
                or i + 1 == len(items)
                or items[i + 1].value != "."
            )
        ):
            raise ValueError("ambiguous SDK use")
    for i, item in enumerate(items):
        if item.value not in aliases or i + 2 >= len(items):
            continue
        kind = items[i + 2].value
        if items[i + 1].value != "." or kind not in aliases[item.value]:
            continue
        if i + 3 == len(items) or items[i + 3].value != "{":
            found.gap(path, item.line, "SDK request outside a struct literal not followed")
            continue
        j, end = i + 4, ends[i + 3]
        models: list[Token] = []
        while j < end:
            if (
                items[j].value == "Model"
                and (j == i + 4 or items[j - 1].value == ",")
                and j + 2 < end
                and items[j + 1].value == ":"
                and items[j + 3].value in {",", "}"}
            ):
                models.append(items[j + 2])
            j = ends.get(j, j) + 1
        if (
            len(models) != 1
            or found.model(
                literal(models[0]),
                path,
                models[0].line,
                method="go-sdk-struct",
                embedding=kind.startswith("Embedding"),
            )
            is None
        ):
            found.gap(path, item.line, "SDK request model unresolved")

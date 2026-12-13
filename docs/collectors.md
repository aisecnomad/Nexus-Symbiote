# Collector reference

Every path each built-in collector reads, and what the `ide_agents` collector records from coding-agent settings. The [registry collector](registry-collector.md) and [model integrity](model-integrity.md) pages describe those two collectors in full, and the [known limitations](known-limitations.md) list what each collector leaves out. A test checks that the `prompt`, `rag`, `a2a` and `ide_agents` rows below name every path those collectors read.

## What each collector reads

Every path is relative to the project root. Each collector also bounds what it reads; see [collection limits](collection-limits.md).

| Collector | Reads |
| --- | --- |
| `mcp` | At the root: `.mcp.json`, `mcp.json`, `claude_desktop_config.json`, `.claude/mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`, `.roo/mcp.json`, `.kiro/settings/mcp.json`, `.amazonq/mcp.json`, `.windsurf/mcp.json`, `.cline/mcp.json`, `.codex/config.toml`, `.zed/settings.json` (`context_servers`), `opencode.json` and `opencode.jsonc` (`mcp`), `.continue/config.yaml` (`mcpServers`), the `.yaml` and `.yml` files directly in `.continue/mcpServers` (each a block holding `mcpServers`), in `.continue/agents`, `.continue/assistants` and `.continue/configs` (Continue's local agent files, in the `config.yaml` format), `.junie/mcp/mcp.json` and `.continuerc.json` (read only for a gap when it declares `experimental.modelContextProtocolServers`). At any depth: files named `.mcp.json`, `mcp.json`, `mcp-config.json`, `mcp_config.json`, `mcp-servers.json`, `claude_desktop_config.json` and `cline_mcp_settings.json`, and a nested copy of a root path, such as `pkg/.gemini/settings.json`, `pkg/opencode.json` or `pkg/.continue/mcpServers/x.yaml`, read as that root path's dialect, also through a directory symlink such as `pkg/.gemini -> ../shared/gemini`; another spelling of one of them, or of the client directory that holds it, such as `pkg/.MCP.json`, `pkg/.VSCode/mcp.json` or `pkg/.Kiro/mcp.json`, and of a root path at any depth, such as `.Gemini/settings.json`, is a collection failure, beside the exact spelling too. In `.gemini/settings.json`, the server that `mcpServerCommand` or `mcp.serverCommand` starts, named `mcp`. A server with neither a command nor an endpoint, such as a Zed server that an editor extension provides, is inventoried with an unknown launcher, opencode's `{env:NAME}` and `{file:PATH}` are unresolved references, and a file in `.continue/mcpServers` or a Continue agent directory that the collector does not read there is a gap ([known limitations](known-limitations.md#mcp-servers-and-tools)). The root resolver settings that apply to launchers: `.npmrc`, `bunfig.toml`, `.yarnrc.yml`, `.yarnrc`, `.env.yarn`, `deno.json`, `deno.jsonc`, `uv.toml` and `pyproject.toml`. Go files with supported SDK markers (excluding `*_test.go` and skipped trees), Python files, and TypeScript and JavaScript files (`.ts`, `.mts`, `.cts`, `.tsx`, `.js`, `.mjs`, `.cjs` and `.jsx`), that name an MCP SDK or, in Python, a supported agent framework, outside directories named `tests`, `test`, `dist`, `build`, `docs`, `benchmarks` or `examples` unless a configured server launches the file ([which files](collection-limits.md#source-files-the-mcp-collector-searches)) |
| `model` | `.safetensors`, `.gguf`, `.ggml`, `.onnx`, Keras (`.h5`, `.hdf5`, `.keras`), `.tflite`, `.mlmodel`, `.pte`, `saved_model.pb`, `saved_model.pbtxt` and pickle-family files ([full list](model-integrity.md#model-files-and-references)), with ONNX external data, SavedModel variables, shard indexes, configuration, tokenizer files, chat templates and declared custom code |
| `prompt` | At the root: `CLAUDE.md`, `.claude/CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `AGENTS.override.md`, `.github/AGENTS.md`, `GEMINI.md`, `CODEX.md`, `codex.md`, `.codex/instructions.md`, `.github/copilot-instructions.md`, `.cursorrules`, `.clinerules` (a file or a directory), `.windsurfrules`, `system_prompt.md` and `system_prompt.txt`. At any depth: `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` and `.cursorrules`; another spelling of one of them, such as `pkg/claude.md`, is a collection failure unless a subagent, rule, prompt, skill or command directory inventories it. Every file under `.claude/rules`, `.cursor/rules`, `.windsurf/rules`, `.roo/rules`, `.kiro/steering`, `.github/instructions`, `.github/prompts`, `.claude/output-styles`, `.claude/agents` and `.github/agents`, and under the skill and command directories `.claude/skills`, `.claude/commands`, `skills`, `.agents/skills`, `.github/skills`, `.cursor/skills`, `.gemini/skills`, `.cursor/commands` and `.gemini/commands`, including a skill's bundled scripts, and under the hook script directories `.claude/hooks` and `.cursor/hooks`, recorded as skill resources. Every text file under a directory named exactly `prompts` at any depth (not `Prompts`), one whose name has no suffix and is not a dotfile, such as `LICENSE`, or ends in `.md`, `.mdc`, `.mdx`, `.markdown`, `.txt`, `.yaml`, `.yml`, `.json`, `.toml`, `.j2`, `.jinja`, `.jinja2`, `.tmpl`, `.tpl`, `.hbs`, `.mustache` or `.prompt`, and every file named `*.prompt.md`, `*.prompt.yaml` or `*.prompt.yml` at any depth, a suffix matched in any case, such as `src/Review.PROMPT.MD`, recorded as `prompt-template` components with `prompt_type` `template`, except under `tests`, `test`, `dist`, `build`, `docs`, `benchmarks`, `examples`, `node_modules` and `vendor`, the names the mcp collector's source search skips, and except where a walk of the directories above reaches the file, also through a directory symlink, which inventories it under its own kind; up to the [`prompt-files`](collection-limits.md#limits) limit. Other files under `prompts`, such as code or images, are not read; a text file there that is not UTF-8 or is larger than `file-bytes` is a failure and one named as holding credentials is a gap, as in a rule directory, so such a new file fails a scan that passed before; templates are read after every other file, so skills keep their `total-bytes` budget; without `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY`, templates without a content hash share one low completeness finding; and a directory symlink under which a file would be a prompt template that no walk inventories, such as `agent -> examples/agent`, is a gap. A file a memory file imports, also through a directory symlink, is recorded once, as that import, and another spelling of a nested instruction name, such as `pkg/prompts/claude.md`, stays a failure. What a JSON, YAML or TOML prompt template, or the YAML front matter of a Markdown one, decodes to is checked for hidden characters as well as its raw text ([known limitations](known-limitations.md#instructions-and-ide-settings)). `llms.txt` is not read. Files that the root `CLAUDE.md`, `.claude/CLAUDE.md`, `CLAUDE.local.md` and `GEMINI.md`, and every nested `CLAUDE.md` and `GEMINI.md`, import with `@path`, to five hops. A file named as holding credentials, or a symlink to one, is not read ([known limitations](known-limitations.md#instructions-and-ide-settings)) |
| `rag` | Dataset manifests in `data/datasets.yaml` and `data/datasets.yml`, and tabular outputs from `*.dvc` pointers under the root `data/` and `datasets/` directories ([dataset declarations](#dataset-declarations)). At any depth: `rag_config.json`, `rag_config.yaml`, `rag_config.yml`, `retrieval_config.json`, `vector_store_config.json`, `kb_config.json` and `knowledge_base.json`. At the root: `.env`, `.env.local` and `.env.example`, for key names only. Python files, for vector-store imports. Guardrail and evaluation configuration at any depth, by name and never parsed: `promptfooconfig.yaml`, `promptfooconfig.yml` and `promptfooconfig.json` (recorded with `guardrail_type` `evaluation`), `guardrails.yaml`, `guardrails.yml` and `guardrails.json` (`policy`), and a `config.yml` or `config.yaml` with at least one `.co` file in the same directory (`policy`, with the digest of each `.co` file in `rail_files`). Each is a `guardrail-policy` component whose `config_hash` is the SHA-256 of the file's bytes or, for the directory, the RFC 8785 digest of the map from each file name to its digest; another spelling of one of these names, such as `Guardrails.yaml`, is a collection failure. A configuration or Colang file whose own path or symlink target lies in a credential directory or store (including `.aws/`, `.ssh/`, `.gnupg/`, `.kube/`, `.docker/`, `.azure/`, `.gcloud/`, `.vault/`, `vault/`, and `.config/<store>/`), or whose name says it holds credentials, is a coverage gap and is not read or hashed; a direct `.co` rail or same-name rail symlink in an ordinary project directory is treated as a program, as a `.py` file is (so a direct `secrets.co` is withheld as `secrets.py` is, while `guardrails/secret_disclosure.co` is bound). If a Colang symlink leads to a credential file, the NeMo record binds the configuration and the other `.co` files. A configuration URL value such as `http:host/x` or `ht\ttp://host/x`, which WHATWG parsers normalise by stripping leading/trailing C0 controls and internal ASCII tabs/newlines, is checked and exported as that normalised URL; `source_uris` are not normalised |
| `registry` | At the root only: `package.json` with one lockfile (`npm-shrinkwrap.json` or `package-lock.json`, `pnpm-lock.yaml` or `yarn.lock`); `requirements*.txt`; `pyproject.toml`, with `uv.lock` or `poetry.lock`; `Dockerfile`, `Dockerfile.agent` and `Containerfile`; and the Compose files and override files Compose reads by default. For inventoried packages, also the registry and index settings of the root `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `bunfig.toml`, `pip.conf`, `pip.ini` and `uv.toml`, and those in requirements files and `pyproject.toml` ([registry and index settings](registry-collector.md#registry-and-index-settings)). [What it reads](registry-collector.md#what-it-reads) gives the fields, and [coverage gaps](registry-collector.md#coverage-gaps) the gaps, including those in [requirements files](registry-collector.md#requirements-files) and [Dockerfiles](registry-collector.md#dockerfiles) |
| `a2a` | `agent.json` and `agent-card.json` in any `.well-known` directory and in the root, and `a2a/agent.json`. At the root, client configuration in `a2a.json`, `a2a.yaml`, `a2a.yml` or `a2a_config.json`. Python files outside directories named `tests`, `test`, `dist`, `build`, `docs`, `benchmarks` or `examples`, for SDK references. A card or client configuration that is a symlink to a file whose name or directory says it holds credentials (including `.aws/`, `.ssh/`, `.gnupg/`, `.kube/`, `.docker/`, `.azure/`, `.gcloud/`, `.vault/`, `vault/`, and `.config/<store>/`), or a regular file inside a dotted or XDG credential store, is a coverage gap and is not read; a regular `.well-known` card under a plain service directory such as `services/credentials/.well-known/agent-card.json` remains inventoried. A card's `url` or `endpoint`, or an interface URL, such as `http:host/x` or `ht\ttp://host/x` is checked and exported as `http://host/x`, as WHATWG parsers read it; client configuration URLs and a security scheme's `tokenUrl` are not normalised |
| `ide_agents` | Marker files and settings of Claude Code (also `.claude` settings in subdirectories, plugin manifests and the hook files `.claude-plugin/plugin.json` names in `hooks`, and the `hooks` front matter of project subagents in `.claude/agents` and skills in `.claude/skills`), Codex (`.codex/config.toml` and `.codex/config.json`), Cursor (including `.cursor/hooks.json` and `.cursor/cli.json`), Gemini CLI (`.gemini/settings.json`), Windsurf, Cline, Copilot (`.github/copilot-extensions.json`), Antigravity and xAI; `.vscode/extensions.json`, for recommended AI extensions; immediate `.github/workflows/*.yml` and `*.yaml` files for coding-agent actions |
| `shadowscan` | A report at `.shadowscan/report.json`, `shadowscan-report.json` or `shadowscan.json`; reports at more than one of them are a failure |
| `source` | At any depth, outside directories named `tests`, `test`, `__tests__`, `dist`, `build`, `docs`, `benchmarks` and `examples`: Python files other than `test_*.py`, `*_test.py` and `conftest.py`, JS/TS application scripts, Go files except `*_test.go`, Terraform `*.tf`, and selected deployment and application files described below, including `Modelfile` and Promptfoo configurations. Links are subject to exclusions on the target. A credential-named Python file can contribute only checked identifiers. Other credential-named sources are excluded with a gap |

An optional [`agent.yaml` manifest](agent-manifest.md) at the project root names the agent and declares further instruction files and models.

In a Codex `.codex/config.toml`, MCP servers can declare host environment-variable
names through stdio `env_vars`, or through HTTP `bearer_token_env_var` and
`env_http_headers`. The native server's `properties.env_vars_referenced` lists
safe local names. Codex runs a server that has `command` over stdio and one that
has only `url` over HTTP, ignoring `type` and `transport`, and the collector reads
the references the same way. Codex refuses a server with neither field, one that
sets a field of the other transport (such as `env_vars` beside `url`, or `url` or
`bearer_token_env_var` beside `command`), and a local stdio server with a `remote`
`env_vars` source. Such a server forwards nothing: the collector exports none of
its names, records a coverage gap when it declares any, and still raises the high
`credential_exposure` finding for a value-shaped one. [Codex transport selection](https://github.com/openai/codex/blob/57b493a648aa44547f5debf6e3344fcd2b2af529/codex-rs/config/src/mcp_types.rs#L519-L574)
A literal stdio environment override takes precedence.
On Linux and macOS, local Codex stdio compares its custom CA variable names
without regard to ASCII case when applying overrides. Managed stdio uses exact
names. [Codex custom CA variables](https://github.com/openai/codex/blob/57b493a648aa44547f5debf6e3344fcd2b2af529/codex-rs/network-proxy/src/certs.rs#L274-L286)
Explicit remote stdio names appear in `properties.remote_env_vars_referenced`.
For local and remote stdio servers, the collector omits names that Codex removes
from the child environment, including explicit `env` assignments. Codex matches
these names without regard to ASCII case. HTTP bearer and header variables are
resolved separately. [Codex restricted names](https://github.com/openai/codex/blob/57b493a648aa44547f5debf6e3344fcd2b2af529/codex-rs/protocol/src/shell_environment.rs#L18-L35) · [Codex MCP environment handling](https://github.com/openai/codex/blob/57b493a648aa44547f5debf6e3344fcd2b2af529/codex-rs/rmcp-client/src/utils.rs#L16-L100).
An `env_http_headers` entry contributes a credential reference only when its
header name is valid HTTP syntax; declaring more than the per-server header
limit (64) fails collection for that server, matching `http_headers`. Case
variants of the same header can reference different variables, so the inventory
lists each candidate. [Codex header handling](https://github.com/openai/codex/blob/57b493a648aa44547f5debf6e3344fcd2b2af529/codex-rs/rmcp-client/src/utils.rs#L101-L155)
`blast-radius` uses only the local names when identifying shared credential
references. Non-local `environment_id` entries record a coverage gap (marking
`mcp` partial) because remote execution, local-only stdio launch analysis, and
remote HTTP credential bindings are not fully analyzed; remote HTTP
`bearer_token_env_var` and `env_http_headers` fields are still checked for
pasted secret-shaped values.
Only per-segment single-case ASCII composite variable names (two or more
`_`-separated segments) or per-segment single-case recognized credential variable
names are exported in clear. Non-composite or mixed-case ordinary identifiers
(such as `SystemRoot`, `PYTHONDONTWRITEBYTECODE`, or `AzureAd__ClientSecret`)
are emitted quietly as counted `[redacted-n]` placeholders with no finding and
no coverage gap. Entries that are value-shaped (non-identifiers, token-shaped
strings, or high-transition alphanumeric runs) or that match a masked
environment, header, parameter, or credential-option literal across collected
MCP client files are replaced with `[redacted-n]` and recorded as a coverage gap
(marking `mcp` partial); value-shaped entries also emit a high
`credential_exposure` finding. Codex name-declaring fields such as
model-provider `env_key`, `env_key_instructions`, and name-only
`env_http_headers` entries do not suppress matching variable names unless they
hold a value-shaped literal. A key named like one of them inside an `env`, header,
query-parameter or `shell_environment_policy.set` map holds a value, so a
matching name is withheld. The collector reads declarations without looking up
the variables. Runtime access and the equality of credential values remain
unknown.

## Declarations in application source

The `source` collector reads selected literal arguments and fields in ES imports of
supported AI SDK providers, OpenAI, Anthropic and Mistral, and in Go request structs
for OpenAI and Anthropic. It also looks for Bedrock declarations in Terraform,
Kubernetes workloads in YAML under `k8s`, `kubernetes`, `deploy`, `deployments` or
`manifests`, and YAML files named `k8s`, `kubernetes`, `deployment`, `pod`, `vllm` or
`mlflow` before the extension. Selected assistant and n8n JSON fields are read in
`assistant.json`, `assistants.json` and JSON under `assistants` or `n8n`.
For an Ollama `Modelfile`, the first instruction must be a literal `FROM`.
The root `providers` entries in `promptfooconfig.yaml`, `promptfooconfig.yml` and
`promptfooconfig.json` can declare OpenAI, Anthropic and Ollama models.
A model ID in a Terraform locals block in the same file as a Bedrock
resource or data source is labelled `terraform-local`. It can be unused.
A direct attribute on the Bedrock block is labelled `bedrock-hcl`.
Templates and runtime values cannot establish deployment or use.

A direct, unambiguous import of Hugging Face Datasets can contribute a data
source from a literal `load_dataset("owner/name")` or `load_dataset(path="name")`.
The collector records no dataset URL, contents, version, licence or access
rights. A local directory can have the same name. Dynamic paths, data-file
overrides and format builders such as `csv` leave a gap.

For Python, the `source` collector uses CPython's source encoding rules and parses files whose imports may name
a known SDK or a module that exports a known loader subclass. It never imports or executes project code or contacts the SDK. Project modules take
precedence when an import resolves to them, including a local `agents` package or `agents.researcher`.

The collector reads model keywords (`model=` and variants, deployment names, `llm=` and
CrewAI's `*_llm=`, and model-specific `repo_id=` or `id=`) and positional model arguments
of entry points such as `init_chat_model` and `litellm.completion`. It resolves scoped
imports, SDK-typed parameters, SDK subclasses' `super()` calls and callbacks passed to
`functools.partial`, `asyncio.to_thread` or an executor. Calls on unknown objects such
as framework state count when their names suggest an SDK method (e.g. `chat`, `create`,
`invoke` or `generate_content`). An unknown callee can take a model argument but forwarding
opaque keywords through a wrapper provides no declaration. A library function, a method of
its result and a library class's method are skipped. A project class's method is a gap.

A model argument is followed within its file, to each text it can hold: through names
and `:=`, conditionals (`if`/`else`, `or`, `and`), an environment variable's default
(`os.getenv`, `os.environ.get`, `decouple.config`), joined text (`+`, `+=` and
f-strings), `str()`, `.lower()`, `.upper()` and `.strip()`, and a dict spread with `**`
that is written out there or bound once to a name the file reads only to spread it. A
dict given as `model_kwargs` or `config_kwargs` is read the same way where only SDK calls
are given it. A dict a name holds may still be changed by code the collector does not
see, through `globals()`, a frame or another module, so it gives a model and can let the
model run its own code, but only options written at the call say that a weight loader
runs none: options read through a name leave that question a gap. A name is looked up
as Python looks it up: in its function, honouring `global` and `nonlocal`, then in the
scopes around it, skipping a class body from its methods. Until a class body's own
binding of a name runs, it reads the module's, so both count. A parameter's default and a
decorator, annotation or base class are read in the scope around their function or
class. In `or`, a variable read with no default falls through to what follows when it
is unset, so `os.environ.get("CHAT_MODEL") or "gpt-4o"` gives `gpt-4o`. `str()`, `dict()`
and an environment read count only where they are named as themselves: a name the file
binds may hold a `functools.partial` with arguments of its own.

Each model identifier becomes one `model` component for the project at `declared`
assurance. Its `source_reference` claim names the file and the line of the argument,
up to 16 places, and `references_unlisted` counts the rest. The environment variables
that may give a model in place of a value read are listed in `environment_variables`,
the first 16 in order, with `environment_variables_unlisted` when there are more, unless
a name is shaped like a key, which is never exported.
Where the call routes by a prefix on the identifier, the prefix names the provider.
LiteLLM's functions, CrewAI's `LLM`, `Agent` and `Crew`, DSPy's `LM` and `Embedder` and
smolagents' `LiteLLMModel` read `anthropic/claude-sonnet-4-5`, and PydanticAI's `Agent`
and `infer_model` and LangChain's `init_chat_model` and `init_embeddings` read
`anthropic:claude-sonnet-4-5`, as the model `claude-sonnet-4-5` with provider
`anthropic`. The text as written is kept in `requested_alias`, or in `requested_aliases`
when it is written more than one way, the first 16 in order, with
`requested_aliases_unlisted` and a scan failure when there are more. A provider is named
as OpenTelemetry's
`gen_ai.provider.name` names it, where it names one (`aws.bedrock`, `gcp.vertex_ai`,
`azure.ai.openai`), and LiteLLM's `bedrock/converse/` and `bedrock/invoke/`, which choose
an API, are no part of the name. A prefix is read as written, in lower case as routers
spell them, so `Groq/` is an owner on a model hub, and a call that names its provider by
keyword (`model_provider=`, `provider=`) reads no route, unless the keyword is written as
`None` or empty, which the routers read as unset. LiteLLM's `custom_llm_provider=`
is read as LiteLLM reads it: one that names the identifier's own route, or is `None` or
empty, leaves that route read, so `azure/prod-chat` given `custom_llm_provider="azure"`
is `prod-chat` at `azure.ai.openai`, and any other, or one not written as text, reads no
route and records none, as LiteLLM sends `openai/gpt-4o` given
`custom_llm_provider="openrouter"` to OpenRouter. Elsewhere an identifier is kept
as written: Replicate's `owner/name`, a weights library's `owner/name`, and the names a
model class or an OpenAI-compatible gateway is given. A route before what is no
identifier, such as `openai/x`, is a coverage gap. A name routed to two providers is two
components, and one written without a route is another, since an opaque name such as an
Azure deployment may name different models at each. A model of no other kind whose
provider does not serve local weights (`ollama`) is `hosted`, which `trace-diff` lists as
`unobserved` when no trace names it; `trace-diff` reads a provider's other spellings,
such as LiteLLM's `bedrock`, as OpenTelemetry's.
Any `trust_remote_code` but a false literal, given to a call or in a dict of its options,
such as `model_kwargs` or the Sentence Transformers 6 `processor_kwargs`, records that the
model may run its own code. The flag is read by
position too, where the SDK's signature gives it one, at each place a release has had it:
`SentenceTransformer` 7th (sentence-transformers 2.7) or 8th (3 to 5), `SparseEncoder` 8th (5.0 to
5.3), `CrossEncoder` 7th or, in 3.1 to 3.4, 9th, `vllm.LLM` 4th (0.4.0) or 5th, and transformers'
`pipeline` 14th (up to 4.45) or 15th (from 4.46); later releases of these take it by keyword
only (sentence-transformers from 5.4, and `MultiVectorEncoder`, which first appears in 6.0). A call
does not say which release it is for, so a false literal or an empty container at one of those
positions is no flag, `True` and any value that is no literal are read as the flag, and any
other literal (a text, a number or a container that is not empty, which the flag may be in one
release and another parameter is in another) is a coverage gap: a model is loaded with options
the collector cannot read. A dict given by position where a release has the options (`model_kwargs`, `tokenizer_kwargs`
and `config_kwargs` at the 14th to 16th place of a `SentenceTransformer`, the 13th to 15th of a
`SparseEncoder`, the like of a `CrossEncoder` at the 5th to 7th and the 11th to 13th,
`model_kwargs` at the 15th or 16th of a `pipeline`) is read as the keyword is, and one the reader cannot read (a name, a call) is the same
coverage gap. A pipeline's model is its second positional argument.
A project class that extends a weights loader, four classes deep at most, is read as that
loader when no class on the way has a metaclass, a decorator, an `__init__` or `__new__` of its
own (in a nested `if`, `try` or loop of its body too, and in what a method, a lambda or a nested
class has the body evaluate: a default, a decorator, an annotation, a base) or, for a call of
`Mine.from_pretrained`, a `from_pretrained` of its own, and each base is a class of the file
(not a name the file also imports, and not in a file with a star import), an SDK class,
`object` or one of `typing`, `typing_extensions` or `abc`; one that does, or has a base the
reader cannot see into (another module's class, a name the file also imports, a call's result,
a starred base), is not read as the loader. So is the class an alias names (`M2 = Mine`), a name
bound more than once when each binding makes the same loader and adds nothing, a class made with
`type(name, bases, namespace)` whose namespace is a dict of text keys that name no constructor,
method or hook, and `cls` in a class method of such a class; `super().__init__(...)` and
`super().from_pretrained(...)` in a class that extends a loader, and `Loader.__init__(self, ...)` or
`Base.__init__(self, ...)` of a class of the project that extends one, are calls of the loader
itself, as is a call of `type(name, bases, namespace)` where it is written. Direct imports of a module-level loader subclass, including qualified calls and import aliases, use the bases in its defining file. An earlier SDK mixin with an unknown implementation makes the call unresolved. A direct write to an imported loader’s constructor or loading method produces a coverage gap at the write. A wildcard import that can supply a known project loader produces a gap at its call. A fixed literal `__all__` narrows the imported names, and a local parameter shadows the wildcard binding. A loader that assigns an instance of an imported project descriptor with a declared `__set_name__` hook to a class attribute is treated as an unread constructor. The call is recorded as
the bases give it, and a coverage gap says that the class is read through its bases in its file
only: another module of the project, or the data of a program, may change it, which the collector
does not follow. No class of a file is read that way when the file may
change a class in a way the reader does not follow: it defines `__init_subclass__`,
`__set_name__`, `__class_getitem__`, `__mro_entries__` or `__prepare__`; it stores `__init__`,
`__new__`, `__bases__`, `__class__`, a hook or a loader's name (`from_pretrained`) on anything but
`self`, or reaches one through another attribute (`M.__init__.__defaults__`); it mentions
`setattr`, `delattr`, `globals`, `locals`, `vars`, `eval`, `exec`, `compile`, `__import__`,
`__build_class__`, `builtins` or `importlib`, or the `__setattr__`, `__delattr__`, `__setitem__`
or `__dict__` of anything but `self`; or it imports `builtins`, `importlib` or itself. A class
is not read either when the file stores an attribute of its name, or of its base's, on anything
but `self` (`module.Mine = x`). A class that extends a weights loader and is not read, for one
of those reasons or because it has a constructor, a loader method, a metaclass or a decorator of
its own, is no record, and a model written out and given to it is a coverage gap, by keyword or by
position; a class that extends no loader is no call of one. Without it,
the model collector reads a `./` or `../` path, a weight file and a weight loader's directory of
recorded weights.

A chain of simple assignments preserves a loader class's identity. A call through a nested
project class, a loader selected from a local container, or a class built with indirect
`type()` bases produces a coverage gap when the source identifies a possible loader.
Passing the class method's receiver to a runner such as `map` also produces a gap.

A class method's first parameter retains its class when annotated or referenced from a closure.
Another decorator or a mutation in the defining file makes the call uncertain. An explicit
`super` call naming a different class also leaves the target uncertain. A model name held in a
local constant, or an opaque keyword pack given to an overridden loader, produces a coverage gap.

What the reader knows is there and cannot read is a coverage gap:

- a file it cannot open, read or decode, one larger than `file-bytes`, and a link to a
  test, documentation or build output, whatever they hold;
- a file that may import an SDK and cannot be parsed, is larger than `syntax-bytes` or
  holds more syntax nodes than `python-nodes`;
- a file that imports an SDK by a name a module of the project also has;
- a model argument bound in another module of the project;
- a reflective read or change to an SDK class or module using `getattr`, `setattr`, `delattr`,
  `type.__setattr__`, `object.__setattr__`, their `__delattr__` counterparts, `operator.attrgetter` or `operator.methodcaller`.
  The reader reports access to a loader, a model call, a class, or an attribute with a dynamic
  name. It also checks lookups through `vars(Class)` or `Class.__dict__`, including `.get(name)`
  and values saved for later. A starred argument pack with an unknown receiver can produce
  a gap in ordinary application code. Changing a method of a weights loader counts for any
  attribute name, including `__defaults__`. Writes to a known loader function’s defaults, keyword defaults or closure also produce a gap when the function is held under a local alias.
- an attribute that loads a model (`from_pretrained`, a model call, `__new__`) of a weights
  loader, or an attribute of one of them, assigned, deleted or bound by a `for`, `with` or
  comprehension target (`AutoModel.from_pretrained = ...`,
  `SentenceTransformer.__init__.__defaults__ = ...`); a weights loader bound with
  `functools.partial`, whose later call may set `trust_remote_code`, also when the partial sets
  the flag and names no model; a loader method of an SDK, or of a class of the project that
  extends one, given to a call that runs it later, as `Thread(target=AutoModel.from_pretrained,
  ...)`, `map`, a pool or an executor do (a class too, when it is given to one of those, but not
  to `isinstance`, `print` or `typing.cast`); and a loader method called on an object the reader
  cannot resolve, such as a helper's result, an item of a container or an attribute of `self`,
  with a model written out or `trust_remote_code=True`, or such an object called with
  `trust_remote_code=True` (`loaders["m"]("org/model", trust_remote_code=True)`); a name, or a
  flag a variable holds, is not read as either;
- what a model argument can hold besides the text read, unless it is an object an SDK
  makes rather than text or a path one returns: a parameter, whatever its default; an
  attribute, an item or a call other than those above; text joined to something unread,
  or built from itself, which may grow when run again; a loop, `with`, `except` or
  pattern variable; a dict that is changed, handed on, spread from another, bound more
  than once, to two names at once (also by unpacking), with `:=` or updated in place
  with `|=`, or given as options to a call that is not an SDK's; whether a weight loader
  given options through a name runs the model's own code; `**options` without a model; a
  starred positional argument; a path on a host, behind a routing prefix or not; a name
  of the module that the file also imports, or that an import with `*` may bind, and a
  builtin such as `str` or `dict` in a file with an import with `*`; `str()`, `dict()` or
  an environment read reached through a name the file binds, or imported from two
  places; a name Python binds itself, such as `__doc__`, or mangles in a class, such as
  `__model`, and one a `type` statement or a type parameter binds; what a tokenizer's
  `decode()` gives; a name read in the body of a class with a base or a keyword, which its
  metaclass may give a value first; a parameter annotated with an SDK class whose
  default is text; `str()` of a value that is no text, and a number or bytes beside the
  text an argument can hold; a path or placeholder a call lets run its own code; and
  text that is no identifier, or a default a variable that cannot be named may override;
- a model that only an environment variable sets, once for each file that reads it so,
  as when its default names no model, such as `None`, `""` or `"default"`;
- options that a library loading a model here is given and the reader cannot read, such
  as `model_kwargs=options` or `**options`, which may let the model run its own code (a
  hosted endpoint, a hub client and a GGUF or ONNX runtime run none);
- a model argument given to a function or class the project defines, or to a method of
  one of its classes, which the reader does not follow;
- a bound the reader reached: a callee depth of 32, a following depth of 12, 16 values
  for one argument, 16 joined texts of up to 256 characters, 16 environment variables
  for one text, the directories it looks in for a module, a dotted name of 256
  characters, or the steps one file allows.

Unread arguments, and those given to the project's callees, are each counted in one gap
for the file, at the first of them; an argument bound in another module is a gap of its own.

`validate --project` reports the missing artifact of a reference it read again from
source as information, as it does for a cited model of an imported report. Without
`--project`, when another collector's component contradicts the reference, or when the
model may run its own code, it stays unknown.

## MCP servers declared in source

The collector treats a standard-library logger name such as
`logging.getLogger("mcp.server.demo")` as a logging label when it can establish
that `logging` is used only for attribute reads. Passing the module as a value,
including a default such as `def configure(mod=logging)`, produces a coverage gap
for that call. Other server and tool declarations in the file are still inventoried.

A tool the collector records from a Python decorator or a TypeScript registration
carries a `capabilities` declaration when its own body names an operation that raises risk:
process execution (`subprocess.run`, `os.system`, `eval`; `child_process.execSync`,
`new Function`), network egress and whether it sends data (an HTTP client's `post`, `put`,
`patch` or `delete`, `fetch` with such a `method`, mail), filesystem writes and deletions,
SQL that writes or that is built from a parameter, payment API writes (`stripe.Refund.create`,
`stripe.refunds.create`) and reads of secret-named environment variables. A name does not count when its last word, past any unit (`MS`, `SEC`, `SECS`, `SECONDS`, `MINS`, `MINUTES`, `HOURS`, `DAYS`, `BYTES`, `KB`, `MB`, `CHARS`, `TOKENS`), is `LIMIT`, `LEN`, `LENGTH`, `COUNT`, `SIZE`, `MAX`, `MIN`, `TIMEOUT`, `TTL`, `EXPIRY`, `AGE`, `WINDOW`, `MODE`, `TYPE`, `PREFIX`, `ENABLED`, `DISABLED`, `DOMAIN` or `MODEL` (`SESSION_TIMEOUT_MS`, `KEY_PREFIX`), when it holds `TOKENS` after `MAX`, `MIN`, `NUM` or `TOTAL` and no secret word after it (`MAX_TOKENS_TO_SAMPLE`, not `NUM_TOKENS_SECRET`), or when it is `PWD` or `OLDPWD`. Any other setting named beside a secret, such as `COOKIE_NAME`, `SECRET_VERSION` or `OPENAI_BASE_URL`, counts as a credential read. The profile is
`financial-transaction`, `destructive` or `state-modifying` by the strongest of these, and
the record says `capability_evidence: source-body-call-names`. SQL counts only when it is passed to a database call: in Python `execute`, `executemany`, `executescript` or `exec_driver_sql` on a client from a database module (`sqlite3`, `sqlalchemy`, `psycopg`, `pymysql`, `asyncpg`, `duckdb` and the like) or on a receiver named like one (`conn`, `con`, `cursor`, `session`, `engine`, `db`) at the head of the call or as the object the method is called on, also through a getter, so `ctx.request_context.lifespan_context.db.execute(q)`, `app.state.db.execute(q)` and `get_db().execute(q)` count, with the statement as the first argument or as `statement=`, `query=`, `sql=` or `operation=`; in TypeScript `query`, `queryRaw`, `execute`, `raw`, `unsafe` or `prepare` on a client from a database module (`pg`, `mysql2`, `knex`, `@prisma/client` and the like), under whatever name the file binds it to, or on a receiver named like one in any case (`db`, `pool`, `client`, `conn`, `sql`, `knex`, `prisma`, `tx`, so also D1's `env.DB`), or returned by a getter named like one, such as `getPool()`, whatever it is bound to, since a pool is often imported from the project's own module; the SQLite and pg-promise methods, such as `exec`, `run`, `all`, `none` and `any`, on a client from a database module; a tagged template of `postgres`, `@vercel/postgres` or `@neondatabase/serverless`, or one passed to `execute` or run by its own `.execute()`; and Prisma's `$`-prefixed raw methods on any receiver. A prepared statement's methods, other than the `prepare` that takes its statement, take bound values. So `searchClient.query(q)` and `cache.get(key)` are not SQL. Building a statement, such as with SQLAlchemy `text()`, runs nothing. A Python statement is read from every binding of its names that can reach the call: an assignment, `+=`, an unpacking, `:=`, a `for`, `with` or comprehension target, a `match` capture or a module-level constant, through what each is built from (another name, `+`, an f-string, `.format()`, `.join()`, `text()`, `textwrap.dedent()`, a conditional or `or`, or a method of the statement such as `.strip()` or `.bindparams()`), and every value stored into a name, as `parts.append(text)`, `extend`, `insert`, `add`, `update`, `setdefault` or an item or attribute store, also into what a method of the name returns, as `groups.setdefault(k, []).append(text)` (not into `self` or `cls`). A stored value is kept apart from the name's own: a binding of the name hides it as it hides an earlier binding, and the builtin `len()` reads none of it, so `f'${len(args)}'` after `args.append(name)` is not caller-supplied. A number is not caller text: what the builtins `len()`, `int()`, `float()`, `bool()` and `range()` return where nothing in scope rebinds them, and a comprehension's `range()` or `enumerate()` index, so `str(int(n))`, `['?'] * len(ids)` and `f'${i + 1}' for i, _ in enumerate(ids)` are not caller-supplied. A comprehension's text is its item's, so `','.join('?' for _ in ids)` is not caller-supplied either, while `','.join(str(i) for i in ids)` is, and `' '.join([...])` reads its items with the separator between them. A call that is a `+` operand, or that a branch or method of one is read from, reads its arguments as an f-string reads a value, other than a lookup key such as `ALLOWED.get(k)`'s, so `'...' + json.dumps(q)` is caller-supplied. In the frame that binds a name, the last binding that always runs before the call hides the earlier ones, a branch keeps every alternative and a binding later in a loop around the call reaches its next pass; a closure, a lambda or a generator runs later, so it reads every binding of the names it uses, a binding made through `nonlocal` or `global` reaches any call, and past 32 bindings of one name in a frame every binding counts. The names a binding is built from are read the same way where the binding is made, so `order_by = ALLOWED.get(order_by)` hides the parameter from a statement built after it, and a comprehension's item is read in the comprehension and its first iterable in the scope around it, as Python evaluates them. A statement taken from a parameter, or from an attribute, item or method of one, is caller-supplied, while one a parameter selects from fixed statements, such as `QUERIES[name]`, is not, nor is a fragment selected that way inside a built statement, as in `f'... WHERE {ALLOWED[field]} = ?'`, or a condition that only chooses between fixed text, as in `{'DESC' if desc else 'ASC'}`. TypeScript reads the statement at the call: a literal or template, the parts of a concatenation, a conditional, an array and what it spreads, `join` or `concat` (a call or construction there, or one that a branch or method of it is read from, reads its arguments as a template substitution does, other than a lookup key such as `COLUMNS.get(k)`'s, and `new String(q)` is `String(q)`), the object a member, item or method is read from, the value of an assignment or comma expression, and a query config's `text`, `sql` or `query`. A tagged template's substitutions and a prepared statement's arguments are bound values. A statement built from a parameter, or from a name bound from one anywhere in the handler (by a declaration, an assignment, `+=` or destructuring, a `for ... of` or `for ... in` target, a callback given to a method of one, other than the index `map`, `forEach`, `filter`, `reduce` and the like give it on an array or on a parameter nothing in the handler rebinds, a value `push`, `unshift`, `splice`, `fill`, `set` or `add` stores into the name its receiver is read from, as `m` in `m.get(k).push(v)`, or an object `Object.assign()` copies into its target), is caller-supplied. A number is not caller text: a unary operator's value, a call of the global `Number()`, `parseInt()` or `parseFloat()` when the handler spells that name nowhere else, and ``ids.map((_, i) => `$${i + 1}`)`` on such an array or parameter when the callback reads none of its parameters but the index, since it then returns no item. An array literal's `join` reads its items with the separator between them. A caller value's `length` is still caller-supplied, since a JSON object can hold a string `length`. An array, a name that every declaration and assignment in the handler binds to an array literal, has a number for the value of its `push` or `unshift`, and for its `length` when only such methods filled it, so `$${values.length}` after `values.push(name)` is not caller-supplied, nor is a name bound or filled from such a value, as `where` in ``where.push(`name = $${values.push(name)}`)``, unless the same statement reads the array otherwise, as `(c.push(v), c.join())` does; another receiver's `push`, such as a query builder's, or one from `Array()`, is read as its arguments. Statement text is read as SQL tokens, after a TypeScript literal's escapes: words in string literals (PostgreSQL dollar quotes included, while a `$` inside a name such as `a$b` is part of it), quoted names and comments count for nothing, a literal or name that a backslash or a bracket could end elsewhere is read both ways and the more destructive reading counts, any other part of a built statement reads as `?` (a name inside a quoted literal, as in `'{mode}'`, is data, though a parameter there is still caller-supplied), a plain `EXPLAIN`, or one whose last `ANALYZE` or `ANALYSE` is `FALSE`, `OFF` or `0`, describes a plan and runs nothing while `EXPLAIN ANALYZE` runs its statement, and an operation counts where a statement or subquery starts, with the clause it needs (`INSERT INTO`, `UPDATE ... SET`, `DELETE FROM`, or `DROP`, `CREATE` or `ALTER` and what they act on). So `SELECT ... FOR UPDATE` and `ON DELETE CASCADE` write nothing, while a second statement such as `; DROP TABLE t` or a data-modifying `WITH` clause, nested or after `SEARCH` or `CYCLE`, does.

Names are resolved only through the file's imports (in TypeScript also `require`, `import x = require()`, dynamic `import()`, and `promisify` or `.bind()` of an imported function), a name bound or assigned from an imported name, or from calling or constructing one, such as a client (`axios.create()`, `new Stripe(key)`), a connection or `run = subprocess.run`, destructuring of any of these (`const { execSync } = cp`), through a type assertion such as `as any`, and builtins. What calling an HTTP module returns is a client only when it sends requests itself, such as `axios.create()`, `got.extend()` or undici's `new Client()`; a server, a response, headers, a form or an agent is not. Python names follow Python's scoping: a name a function binds anywhere in its own body (a parameter, an assignment, a loop, `with` or `except` target, an `import`, a `def` or a `class`) is local to it, so it never reaches an import of the same name in the module or in another function, and a nested function's or comprehension's bindings stay its own. A binding in a branch that never runs still makes the name local, as it does in Python, where reading it then raises `UnboundLocalError`.
A TypeScript parameter of the handler or of a function around it, the handler's own name, or a name one of them declares at the top of its body otherwise than from a bound name, shadows an import, in the names taken from it too, such as `const run = exec`, and a parameter named like a global, such as `self`, is the parameter. A binding in a nested block, a callback or a `catch` clause does not, so it cannot hide a call; one spelled like a module, such as `for (const fs of items)`, counts as that module. An unimported name spelled like a module names nothing. A name a TypeScript function binds reaches only the handlers inside it, so one handler's names never reach another's. A module-level name, and a TypeScript name a scope binds to a module, keeps every binding it has, so a second binding, such as an unused `require` or a fallback import of the same name, cannot hide the first. A method of a value a module returns is not the module's function: `os.getenv(...).replace(...)` writes nothing, and a server an `http` module creates is not a client.
TypeScript is read from its syntax tree, so comments and strings name nothing either, and a
callee chain of more than 16 steps names nothing, and a property, key or `method` is read only from a name or a literal, never from an expression it nests, which keeps every node's cost constant. The classifier cannot show that a body does nothing else:
it does not follow helpers, dynamic dispatch, a handler bound elsewhere or another file. It
therefore never records `read` or `read-only`; a body that names only reads, or nothing it
knows, keeps no declaration and stays `unknown`, which the graph and trifecta rules treat as
not safe. A body of more than 20,000 syntax nodes, one that reads a name with more than 32
distinct targets (in Python, in one scope), or a TypeScript handler inside more than 32 functions, is not classified and records a coverage gap. So does a TypeScript handler that reads a name, a key or a module specifier written with an escape sequence, such as `\u0065val` or `'child\x5fprocess'`, which can spell any name, and every handler in a file whose imports or module-level bindings use one; a string whose escapes spell only control characters (`'\n'`, `'\t'`) names nothing and is no gap. A TypeScript file over the `ts-nodes` limit (20,000 nodes by default) is refused as a whole first, as a collection failure that names the limit. A shell or evaluation call, a caller-supplied SQL statement and a payment write are `capability_scope` findings at high, as a configured tool that declares destructive or financial effects is. A deletion alone sets the `destructive` profile without a finding, because a body often deletes what it made itself, such as a temporary file or a session row, while a configured `destructiveHint` states the tool's purpose. A TypeScript receiver named `stripe`, such as `this.stripe`, counts as a Stripe client unless its chain starts at a parameter.

The `mcp` collector names a server it finds in Python, TypeScript or JavaScript
source by the name its constructor declares as a string literal, the name clients
see: the first argument or `name=` of `FastMCP("analytics-mcp")` or `MCPServer`,
and `name` in the object literal given to
`new McpServer({ name: "analytics-mcp", version: "1.0.0" })`. A name computed at
run time, such as an f-string, a template literal with a substitution, a variable
or a concatenation, keeps the variable the server is bound to as its name, as does
a literal of more than 128 characters, one with characters other than ASCII
letters, digits, `_`, `.`, `-` and single spaces between words, one without a
letter or digit, one that redaction would change, or one that holds a value the
scan read and does not publish. Those are the values of the MCP configuration
files and of Claude Code and Cursor settings, whose `env` reaches every server the
host starts: a credential in any field, such as an `env` value with no token shape,
a server's `apiKey` or Codex's `experimental_bearer_token`, URL user information,
and every `env`, header or query parameter value of at least 8 characters. While
one of those files cannot be read whole, every source server keeps its variable
([known limitations](known-limitations.md#mcp-servers-and-tools)). Every source
server records that variable in its `binding` property and the line of its
declaration in `declaration_line`. A TypeScript
server's reference (`mcp-source:<path>:<name>:<line>:<offset>`) carries the name
it is given. A Python server's reference stays `mcp-python:<path>:<variable>`,
because a file binds each variable once while two servers in it can declare the same
name. The [TypeScript inventory](typescript-inventory.md) page covers the
TypeScript forms in full.

For Python SDK imports, the collector considers both script-directory and module-launch search roots. A local framework import must resolve to a regular module in each applicable first search root before it can suppress a coverage gap. A checkout module that could supply an SDK import produces a gap. The SDK’s standard session and request types can appear directly in a Context annotation. SDK subscriptions receiving a server or agent class and unions combining SDK objects remain visible to registration analysis. Runtime changes to import paths are unverified.
Qualified SDK module imports remain unresolved when an installed or isolated launcher can skip a checkout package. An SDK-named helper inside a regular package can be ruled out when its bounded source contains only passive definitions and cannot supply the imported name or submodule. A same-stem alternate module, an adjacent excluded bytecode cache, or a directory link beneath the package leaves the import unresolved. Common standard-library imports before the helper definition are allowed only when the applicable search roots contain no candidate that could shadow the standard library.

## Coding-agent settings

A hook can select PowerShell through a variable or glob. When the program name
offers no PowerShell hint, `-enc` and longer prefixes of `-EncodedCommand` are
critical. The shorter `-e`, `-ec` and `-en` forms require a base64 operand that
has recognizable UTF-16LE text structure. Evidence includes a byte-order mark
with content, a quoted string, a command-like prefix, or sufficient ASCII text.
Ordinary search arguments such as
`$GREP -e Makefile` and a value computed by the shell stay medium.

Shell assignment prefixes end at the first command word. After a wrapper such
as `command` or `nohup`, an assignment-shaped word can name the program.
`env` consumes its own assignment operands.

The default scan records direct GitHub Actions job steps that declare
`anthropics/claude-code-action` (or its `base-action`), `anthropics/claude-code-base-action`,
`openai/codex-action`, or `google-github-actions/run-gemini-cli` with a literal
repository ref of up to 255 ASCII letters, digits, or `._/+-` characters.
A `uses` value is split as GitHub splits it: names before the `@` are separated by `/`
or `\` with empty names dropped, the first two name the repository in any case and the
rest a directory in it, so `Anthropics//claude-code-action/@v1` is recorded as
`anthropics/claude-code-action`. Any other directory in these repositories, such as
`base-action` in another case, records an incomplete scan; `agent-approval-check` runs no
agent and is not recorded. Local (`./`) and `docker://` actions are not read.
An allowlisted action outside that ref syntax records an incomplete scan without
reporting the ref value. Each agent record names its workflow and action, counts matching
steps and counts refs spelled as 40 hexadecimal characters. The collector does
not verify pins, resolve actions or reusable workflows, inspect shell steps, or
establish runtime execution or granted permissions. Step inputs, environment
values and ref strings are omitted. With `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY`,
a keyed digest binds each action's refs to its job and step positions. Without
it, same-shape ref changes cannot be identified and `diff` flags the unbound
comparison. The YAML reader enforces file and token limits on every workflow but
parses only one with a YAML scalar that names one of these repositories in such a
spelling; there, an anchor, alias, tag or unparseable YAML records a coverage failure.
Use `audit-control-plane` for additional workflow risk analysis.

For Claude Code, `ide_agents` records the permission mode (`bypassPermissions` is a high finding, `acceptEdits` medium), blanket grants in its allow list, how many allow, ask and deny rules and hook handlers it declares, and findings for hook commands (in settings, in `hooks/hooks.json` and the `./` hook files that `.claude-plugin/plugin.json` names in `hooks`, read inside the plugin root, and in the YAML front matter of `.claude/agents/*.md` subagents and `.claude/skills/*/SKILL.md` skills, each bound by a digest like a settings file), the `statusLine` and `fileSuggestion` commands, the credential helpers `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `gcpAuthRefresh` and `otelHeadersHelper` (each command rated as a hook command is), `env` variables that redirect the API endpoint or load code (by name only), MCP auto-approval, plugins and additional directories. It does not record the rules, commands or `env` values themselves. For Codex it records the approval and sandbox settings, for Cursor its hook commands, and for Cursor, Windsurf, Cline and Codex an `agent.permissionMode` key in their JSON settings. The MCP servers that Codex and Gemini CLI settings declare are inventoried by the `mcp` collector.

Every settings file `ide_agents` recognizes is bound by a digest of its redacted form, so a changed value is a high `diff` alert. A change only to a value the redaction removes, such as a token, an `env` value, a credential helper command or a URL path on the same host, changes the digest only with `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY`; without it the record carries a low `completeness` finding, so `diff` raises a medium alert on every comparison that its values are unbound, without naming one, while a host glued to such a URL after a shell operator or another URL scheme still alerts. Without the key, a URL whose host URL parsers read differently, such as one with a backslash in its authority, is a collection failure. See [source binding](verification-source-binding.md#ide-agent-settings); [instructions and IDE settings](known-limitations.md#instructions-and-ide-settings) lists what this leaves out.

## Dataset declarations

The `rag` collector records a `data-source` for each literal `datasets[].id` in
`data/datasets.yaml` or `data/datasets.yml`. A DVC pointer under `data/` or
`datasets/` can also declare a dataset through an `outs[].path` ending in
`.arrow`, `.avro`, `.csv`, `.feather`, `.jsonl`, `.ndjson`, `.orc`, `.parquet`, or `.tsv`.
The pointer supplies a path relative to its directory. A non-default DVC working
directory is a coverage gap. Ordinary data files and untyped directory outputs
do not establish a dataset declaration. Only these exact spellings are read: a
path that matches one only when case is ignored, such as `Data/datasets.yaml` or
`data/t.DVC`, is a collection failure, and so is a directory symlink at or below
`data/` or `datasets/`, whose files the walk reads under the target's name.

Each component identifies the declaration file and list position. The collector
reads no data payloads and fetches no URLs. Its assurance is `declared`; a DVC
checksum is not independently verified. URLs retain their origin only. A
redacted identifier, an omitted part of a URL, or an unreadable or dynamic
declaration produces a coverage gap. No declaration establishes training,
evaluation, license, consent, retention, or observed use.

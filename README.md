# toren-prowl

**`toren-prowl`** is a lightweight (~13 MB RSS), pure-Go (`CGO_ENABLED=0`) companion for AI coding agents on **Toren Linux** (and any Linux/macOS environment). It combines:

1. **Cited SQLite Code Index + Secret Masking (`mcp`, `index`, `search`)** — Per-project SQLite FTS5 code index (`~/.cache/prowl/<project-hash>.db`) that masks unambiguous vendor API keys/secrets *before* writing to disk or returning snippets, served over both CLI and MCP stdio.
2. **Zero-LLM Smart Router (`serve`, `route`)** — A bounded local classifier (inspecting up to **24 KiB** of the latest turn) that detects domain and effort in microseconds with \$0 API cost, then routes across your enabled model pool using live EWMA latency, RPM/daily quotas, exponential cooldowns, pricing, and optional Artificial Analysis benchmark scores.
3. **Localhost Dashboard (`http://127.0.0.1:4317/`)** — Built-in web UI for inspecting per-project index stats, masked secrets, cited search, model pool health, and testing routes live.
4. **Universal Coding Tool Wiring (`wire`, `unwire`, `status`)** — One-command MCP registration across Claude Code, OpenCode, Codex, Gemini CLI, Antigravity, Cursor, Windsurf, and Zed.

---

## Quick Start

```sh
# 1. Auto-register toren-prowl MCP into all installed coding tools
toren-prowl wire --installed

# 2. Index the current repository (secrets are masked before SQLite write)
toren-prowl index --root .

# 3. Start the localhost dashboard + OpenAI/Anthropic Zero-LLM router
toren-prowl serve --root . --addr 127.0.0.1:4317
```

Open `http://127.0.0.1:4317/` in your browser to inspect the index and test routing.

---

## CLI Commands

| Command | Description |
| :--- | :--- |
| `toren-prowl index [--root .] [--db PATH]` | Incrementally index workspace into SQLite FTS5 (skips unchanged files via SHA-256, prunes deleted files, masks secrets before insert). |
| `toren-prowl search [--root .] [--db PATH] [--limit 10] <query>` | Search the cited code index and print `path`, `start_line`, `end_line`, `symbol`, and masked snippet. |
| `toren-prowl stats [--root .] [--db PATH]` | Print indexed file count, chunk count, and total masked secrets. |
| `toren-prowl mcp [--root .] [--db PATH] [--config PATH]` | Run the JSON-RPC 2.0 MCP server over `stdin`/`stdout`. |
| `toren-prowl serve [--addr 127.0.0.1:4317] [--root .] [--config PATH]` | Start the localhost web dashboard and OpenAI + Anthropic compatible router proxy. |
| `toren-prowl route [--config PATH] <prompt>` | Dry-run the 24 KiB Zero-LLM classifier and print the selected model + score breakdown. |
| `toren-prowl wire [tool \| --installed \| --all]` | Register `toren-prowl mcp --root .` into coding tool configs (non-destructive merge). |
| `toren-prowl unwire [tool]` | Remove `toren-prowl` from coding tool configs while keeping other settings intact. |
| `toren-prowl status` | Show installed coding tools and whether each is wired to `toren-prowl`. |
| `toren-prowl setup` | Print manual MCP & router environment setup snippets. |

---

## Supported Coding Tools

`toren-prowl wire` writes directly to each tool's native config format without overwriting existing keys:

| Tool ID | Name | Config File |
| :--- | :--- | :--- |
| `claude` | Claude Code | `~/.claude.json` (`mcpServers.prowl`) |
| `opencode` | OpenCode CLI | `~/.config/opencode/opencode.json` (`mcp.prowl`) |
| `codex` | Codex CLI | `~/.codex/config.toml` (`[mcp_servers.prowl]`) |
| `gemini` | Gemini CLI | `~/.gemini/settings.json` (`mcpServers.prowl`) |
| `antigravity` | Antigravity | `~/.gemini/antigravity/mcp_config.json` (`mcpServers.prowl`) |
| `cursor` | Cursor | `~/.cursor/mcp.json` (`mcpServers.prowl`) |
| `windsurf` | Windsurf | `~/.codeium/windsurf/mcp_config.json` (`mcpServers.prowl`) |
| `zed` | Zed | `~/.config/zed/settings.json` (`context_servers.prowl`) |

### Routing LLM Traffic Through `toren-prowl serve`
Any OpenAI- or Anthropic-compatible tool can route its model calls through `http://127.0.0.1:4317`:

```sh
# Claude Code
export ANTHROPIC_BASE_URL="http://127.0.0.1:4317"

# Codex / OpenCode / Aider / OpenAI-compatible tools
export OPENAI_BASE_URL="http://127.0.0.1:4317/v1"
```

Exposed HTTP endpoints:
- `GET /` — Localhost web dashboard
- `GET /healthz` — Health check
- `GET /v1/models` — Lists `auto` plus all enabled pool models
- `POST /v1/chat/completions` — OpenAI Chat Completions proxy
- `POST /v1/responses` — OpenAI Responses API proxy
- `POST /v1/messages` — Anthropic Messages API proxy

Responses include `X-Prowl-Routed-Model`, `X-Prowl-Domain`, and `X-Prowl-Effort` headers.

---

## MCP Tools

When running `toren-prowl mcp`, the following tools are exposed:

- `prowl_search` (`query`, `limit`) — FTS5 cited search returning `path`, `start_line`, `end_line`, `symbol`, and masked snippet.
- `prowl_read` (`path`, `start_line`, `end_line`) — Reads a cited line range from disk with automatic secret masking.
- `prowl_index` — Incrementally re-indexes the workspace.
- `prowl_stats` — Returns indexed file, chunk, and masked secret counts.
- `prowl_route` (`prompt`) — Dry-run Zero-LLM classification and model selection.

---

## Secret Masking

Before any chunk is written to SQLite (or returned via `prowl_read`), `MaskSecrets` redacts unambiguous vendor tokens while preserving a short prefix + last 4 characters for debugging:

- OpenAI (`sk-proj-...`, `sk-svcacct-...`, legacy `sk-...T3BlbkFJ...`)
- Anthropic (`sk-ant-...`)
- OpenRouter (`sk-or-v1-...`)
- Google / Gemini (`AIza...`)
- GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`)
- AWS Access Key IDs (`AKIA`, `ASIA`, `AROA`, `AIDA`)
- Slack (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-`)
- Stripe (`sk_live_`, `rk_live_`)
- HuggingFace (`hf_`), Groq (`gsk_`), Perplexity (`pplx-`), xAI (`xai-`), npm (`npm_`), PyPI (`pypi-AgEI...`)
- PEM Private Key blocks (`-----BEGIN ... PRIVATE KEY-----`)

---

## Zero-LLM Smart Routing & Configuration

1. **Bounded Classifier (`<= 24 KiB`)**: Inspects at most `24 * 1024` bytes of the latest user turn to classify:
   - **Domain**: `coding`, `agentic`, `math`, `reasoning`, `research`, `writing`, `general`
   - **Effort**: `low`, `medium`, `high`
2. **Pool Scoring**: Scores every `enabled` model in `~/.config/prowl/config.json` (excluding models in cooldown or over `max_rpm` / `max_daily_requests`) using:
   - Optional **Artificial Analysis** scores (`intelligence`, `coding`, `math`, `reasoning`)
   - Input/output pricing (`input_price_per_1m`, `output_price_per_1m`), weighted more heavily on `low`/`medium` effort
   - Live EWMA latency
   - Quota headroom
3. **Failover & Cooldowns**: On `429` or `5xx`, the model enters exponential cooldown (`15s`/`30s` up to `5m`) and `toren-prowl` automatically retries with the next-best candidate.

See [docs/configuration.md](docs/configuration.md) for a full `config.json` example.

---

## Storage & Resource Usage

- **Per-project index DB**: `~/.cache/prowl/<project-hash>.db` (never writes inside your git repository).
- **Binary size**: ~11 MB static binary (`CGO_ENABLED=0`).
- **Memory**: ~10 MB RSS idle, ~13 MB RSS active on a ~2,900-file / ~10,400-chunk codebase.

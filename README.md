# toren-prowl

**`toren-prowl`** lets AI coding tools search and read your project without
seeing your secrets. It is one small static binary (about 3 MB, pure Rust, no system
dependencies) for **Toren Linux** and any Linux or macOS machine.

- **Nothing runs in the background.** A coding tool starts `toren-prowl mcp`
  when it needs it, talks to it over stdin/stdout (MCP), and stops it with
  itself. There is no server, no open port, no index and no database.
- **Always current.** Every search reads the files as they are now, through
  [ripgrep](https://github.com/BurntSushi/ripgrep) when it is installed (honours `.gitignore`, skips hidden files) and a plain walk otherwise.
- **Secrets are masked** in everything it returns: known API key formats
  (OpenAI, Anthropic, OpenRouter, GitHub, AWS, Stripe, Google, Slack, Hugging Face,
  Groq, Perplexity, xAI, npm, PyPI and JWT), private keys, `password` / `token` / `secret` / `api_key` values in
  code, config and `KEY=value` lines, `Authorization` headers, and passwords in
  URLs.
- **It stays inside the project.** A path that leads outside it, including
  through a symlink, is refused, and `.git`, `node_modules`, build output and
  similar folders are never read.

## Quick start

```sh
# Register prowl in the coding tools installed on this machine
toren-prowl wire --installed

# Or try it by hand
toren-prowl search HandleLogin
toren-prowl read internal/auth/login.go 40 80
toren-prowl files --glob '*.go'
```

## Commands

| Command | What it does |
| :--- | :--- |
| `toren-prowl mcp [--root .]` | Serve the tools below over MCP stdio. Coding tools run this; you do not. |
| `toren-prowl search [--root .] [--regex] [--glob G] [--limit N] [--json] <query>` | Matching lines as `path:line: text`, secrets masked. A query with no capital letter matches any case. |
| `toren-prowl read [--root .] <path> [start [end]]` | A numbered line range (at most 400 lines), secrets masked. |
| `toren-prowl files [--root .] [--glob G] [--limit N]` | The project's files, as the search sees them. |
| `toren-prowl wire [tool \| --installed \| --all]` | Add prowl to coding tools' MCP settings, keeping everything else in them. |
| `toren-prowl unwire [tool]` | Remove it again. |
| `toren-prowl status` | Which coding tools are installed, and which have prowl. |
| `toren-prowl version` | Print the version (`--version` works too). |

## MCP tools

| Tool | Arguments |
| :--- | :--- |
| `prowl_search` | `query`, optional `regex`, `glob`, `limit` (default 30, max 200) |
| `prowl_read` | `path`, optional `start_line`, `end_line` |
| `prowl_files` | optional `glob`, `limit` (default 200, max 1000) |

## Coding tools `wire` knows

| Tool ID | Name | Settings file |
| :--- | :--- | :--- |
| `claude` | Claude Code | `~/.claude.json` (`mcpServers.prowl`) |
| `opencode` | OpenCode | `~/.config/opencode/opencode.json` (`mcp.prowl`) |
| `codex` | Codex CLI | `~/.codex/config.toml` (`[mcp_servers.prowl]`) |
| `gemini` | Gemini CLI | `~/.gemini/settings.json` (`mcpServers.prowl`) |
| `antigravity` | Antigravity | `~/.gemini/config/mcp_config.json` (`mcpServers.prowl`) |
| `cursor` | Cursor | `~/.cursor/mcp.json` (`mcpServers.prowl`) |
| `windsurf` | Windsurf | `~/.codeium/windsurf/mcp_config.json` (`mcpServers.prowl`) |
| `zed` | Zed | `~/.config/zed/settings.json` (`context_servers.prowl`) |

`wire` only changes a tool's settings when you run it. OpenCode and Zed use
`$XDG_CONFIG_HOME` when it is set.

Tools move their settings files now and then. This asks the ones installed here
(Claude Code, OpenCode, Antigravity) whether they see prowl after `wire`, in a
throwaway home folder:

```sh
cargo test --locked --test live -- --ignored --nocapture
```

## What masking does not catch

Masking is pattern based. It catches the formats above; a secret with no
recognisable name or format (a bare random string in a file) is returned as it
is. So is a named one that is shorter than 8 characters (3 for a URL password),
holds spaces (except in PHP `define()`), sits unquoted on the line below its
name, or reads like code (`password: Capitalised`, `$variable`).

Hidden files such as `.env` are never searched or listed, but `prowl_read` opens
one that is asked for by name, masked like any other file. Keep real secrets out
of the project, in a secret store.

## Building

```sh
cargo build --release --locked
cargo test --locked
```

## Licence

[MIT](LICENSE)

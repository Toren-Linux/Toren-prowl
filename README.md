# Prowl

Standalone secret-masked SQLite code index (CLI + MCP) and Zero-LLM smart router for AI coding agents (OpenCode, Claude Code, Codex, Gemini CLI).

## Features
- **MCP + Secret Masking (`prowl mcp`, `prowl index`, `prowl search`)**: Per-project SQLite FTS5 code index (`~/.cache/prowl/<project-hash>.db`) that masks unambiguous vendor secrets/API keys before writing to disk or returning snippets.
- **Zero-LLM Smart Routing (`prowl serve`, `prowl route`)**: Bounded 24 KiB local classifier (domain + effort) + pool router using live latency, RPM/daily quotas, exponential cooldowns, pricing, and optional Artificial Analysis benchmark scores.
- **Localhost Dashboard (`http://127.0.0.1:4317/`)**: Live UI for inspecting indexed stats, cited search, model pool status, and testing routing decisions.

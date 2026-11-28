# Configuration (`~/.config/prowl/config.json`)

By default, `toren-prowl` reads `~/.config/prowl/config.json` (or `--config PATH`). If no config file exists, it falls back to a built-in starter pool (`openai-mini` + `claude-sonnet`) reading `OPENAI_API_KEY` and `ANTHROPIC_API_KEY` from the environment.

## Example `config.json`

```json
{
  "listen_addr": "127.0.0.1:4317",
  "models": [
    {
      "id": "gpt-4.1-mini",
      "provider": "openai",
      "base_url": "https://api.openai.com/v1",
      "api_key_env": "OPENAI_API_KEY",
      "upstream_model": "gpt-4.1-mini",
      "enabled": true,
      "tier": "fast",
      "input_price_per_1m": 0.40,
      "output_price_per_1m": 1.60,
      "max_rpm": 60,
      "max_daily_requests": 2000,
      "benchmarks": {
        "intelligence": 68,
        "coding": 66,
        "math": 67,
        "reasoning": 65
      }
    },
    {
      "id": "claude-sonnet-4-5",
      "provider": "anthropic",
      "base_url": "https://api.anthropic.com",
      "api_key_env": "ANTHROPIC_API_KEY",
      "upstream_model": "claude-sonnet-4-5",
      "enabled": true,
      "tier": "frontier",
      "input_price_per_1m": 3.00,
      "output_price_per_1m": 15.00,
      "max_rpm": 40,
      "max_daily_requests": 1000,
      "benchmarks": {
        "intelligence": 88,
        "coding": 93,
        "math": 84,
        "reasoning": 89
      }
    }
  ]
}
```

## Field Reference

- `listen_addr`: Bind address for `toren-prowl serve` (default `127.0.0.1:4317`).
- `models[].provider`: `openai`, `anthropic`, `openrouter`, `google`, or `custom`.
- `models[].api_key_env`: Environment variable holding the provider API key (recommended over hardcoding `api_key`).
- `models[].tier`: `fast`, `balanced`, or `frontier` (used as fallback quality score when `benchmarks` are omitted).
- `models[].benchmarks`: Optional Artificial Analysis scores (`intelligence`, `coding`, `math`, `reasoning` on a `0..100` scale).
- `models[].max_rpm` / `max_daily_requests`: Optional per-model rate/daily caps (`0` = unlimited).

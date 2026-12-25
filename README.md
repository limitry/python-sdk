# `limitry` (Python SDK)

Official Python SDK for **Limitry** — make your API and MCP safe for AI agents.

## Features

- Sub-millisecond local policy evaluation using Ed25519-signed policy snapshots
- First-class adapters for **FastAPI** (`limitry_guard`) and **FastMCP** (`wrap_mcp_tool`)
- Cryptographic single-use approval tokens bound to canonicalized `params_hash`
- HMAC-SHA256 webhook verification (`construct_webhook_event`)
- Python 3.11+ with Pydantic v2 and `httpx`

## Install

```bash
uv add limitry
# or
pip install limitry
```

## Documentation

- [Python SDK Reference](https://limitry.com/docs/python-sdk/)
- [5-Minute Quickstart](https://limitry.com/docs/quickstart/)

---

> *This repository is an automated public mirror synced with GitHub-verified commits by the Limitry Release GitHub App. Please report issues here or in [`limitry/limitry`](https://github.com/limitry/limitry/issues).*

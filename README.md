# Open Agentic Web Hub

An open-web, MIT-licensed reference implementation for the **Open Agentic Web Challenge** (`open-agentic-web-v1`):

- **Machine-Readable Discovery**: `GET /.well-known/agent.json` & `GET /api/agents`
- **Dynamic Capability Registration**: `POST /api/agents/register`
- **Governed Multi-Agent Delegation**: `POST /api/tasks/delegate` (`Spec Architect -> Builder Synthesizer -> Independent Evaluator`)
- **Cryptographic Evidence Verification**: `POST /api/receipts/verify` (Ed25519 via OpenSSL)
- **Interactive Open Web UI**: `GET /`

## Quickstart & Tests

```bash
python3 server.py
# Open http://127.0.0.1:8765

pytest -v tests/test_hub.py
```

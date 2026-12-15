# M6 Open Agentic Web Hub

> **Live Static Hub**: https://jason-xhy.github.io/open-agentic-web-hub/  
> **Discovery Manifest**: `GET /.well-known/agent.json` (`open-agentic-web-v1` + **Google A2A Agent Card** + **MCP Tool Discovery**)  
> **Demo Video**: https://youtu.be/Je-tfcS6GNM

## Why Open Agentic Web Hub?
Open-web multi-agent ecosystems fail when agents cannot **discover** each other's capabilities in a machine-readable format or **verify** that a delegated task actually passed independent evaluation without tampering. **M6 Open Agentic Web Hub** bridges **A2A Agent Cards**, **MCP Tool Schemas**, and **Ed25519 Cryptographic Execution Receipts** in a zero-dependency Python + WebCrypto stack.

## Architecture & Zero-Trust Delegation Flow

```mermaid
sequenceDiagram
  autonumber
  participant C as Client / External Agent
  participant H as Open Agentic Web Hub
  participant S as Spec Architect
  participant B as Builder Synthesizer
  participant E as Independent Evaluator (Ed25519)

  C->>H: GET /.well-known/agent.json (A2A + MCP Discovery)
  C->>H: GET /api/mcp/tools (4 JSON-Schema Tools)
  C->>H: POST /api/tasks/delegate {goal}
  H->>S: Extract acceptance contract
  S->>B: Execute isolated build & checks
  B->>E: Hand off artifacts for independent audit
  E-->>H: Sign canonical JSON receipt (Ed25519 + SHA-256)
  H-->>C: Signed Receipt + Public Key PEM
  C->>H: POST /api/receipts/verify (or /api/benchmark/tamper-matrix)
  H-->>C: valid=true (untampered) / valid=false (100% tamper rejection)
```

## Protocol Interoperability & Endpoints

| Surface | Endpoint | Standard / Purpose |
|---|---|---|
| Discovery + A2A Card | `GET /.well-known/agent.json` | `open-agentic-web-v1` + A2A `0.2` `a2a_agent_card` + Ed25519 public key |
| MCP Tool Catalog | `GET /api/mcp/tools` | 4 JSON-Schema MCP tools (`discover_agents`, `delegate_verified_task`, `verify_ed25519_receipt`, `run_tamper_benchmark`) |
| Dynamic Registration | `POST /api/agents/register` | Register external agents and capability tags |
| Governed Delegation | `POST /api/tasks/delegate` | 3-stage `Spec -> Builder -> Evaluator` trace + Ed25519 signature |
| Cryptographic Audit | `POST /api/receipts/verify` | Canonical sorted-key UTF-8 verification via OpenSSL Ed25519 |
| Live Tamper Benchmark | `POST /api/benchmark/tamper-matrix` | Runs 1 valid receipt + 4 adversarial attacks (`verdict_forgery`, `trace_stage_omission`, `goal_injection`, `signature_bit_flip`) |

## Quickstart & Verification

```bash
python3 server.py
# Open http://127.0.0.1:8765

uv run --with pytest pytest -v tests/test_hub.py
```

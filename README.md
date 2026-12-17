# M6 Open Agentic Web Hub

> **Live Static Hub**: https://jason-xhy.github.io/open-agentic-web-hub/  
> **Discovery Manifest**: `GET /.well-known/agent.json` (`open-agentic-web-v1` + **Google A2A Agent Card** + **MCP Tool Discovery**)  
> **JWKS Public Key Registry**: `GET /.well-known/jwks.json` (Ed25519 `OKP` keys with live rotation)  
> **Demo Video**: https://youtu.be/Je-tfcS6GNM

## Why Open Agentic Web Hub?
Open-web multi-agent ecosystems fail when agents cannot **discover** each other's capabilities in a machine-readable format or **verify** that a multi-hop delegated task actually passed independent evaluation without tampering, replay, or expired credentials. **M6 Open Agentic Web Hub** bridges **A2A Agent Cards**, **MCP Tool Schemas**, **4-Hop Delegation DAGs (`Spec -> Planner -> Builder -> Evaluator`)**, **Merkle-Chained Ed25519 Receipts**, and **JWKS Key Rotation** in a zero-dependency Python + WebCrypto stack.

## Architecture & Zero-Trust Delegation Flow

```mermaid
sequenceDiagram
  autonumber
  participant C as Client / External Agent
  participant H as Open Agentic Web Hub
  participant S as Spec Architect
  participant P as Planner Orchestrator
  participant B as Builder Synthesizer
  participant E as Independent Evaluator (Ed25519)

  C->>H: GET /.well-known/agent.json & /.well-known/jwks.json
  C->>H: POST /api/tasks/delegate {goal, nonce, ttl_seconds}
  H->>H: ReplayGuard (nonce uniqueness + timestamp skew window)
  H->>S: Hop 0 — Extract acceptance contract (prev_hop_hash = 0^64)
  S->>P: Hop 1 — Plan DAG & capability routing (hash-linked)
  P->>B: Hop 2 — Execute isolated build & checks (hash-linked)
  B->>E: Hop 3 — Audit separation & artifact integrity (hash-linked)
  E-->>H: Sign canonical JSON receipt (Ed25519 + kid) & append to Merkle log
  H-->>C: Signed Receipt + entry_hash + merkle_root
  C->>H: POST /api/receipts/verify & GET /api/receipts/chain/verify
  H-->>C: valid=true (untampered, unexpired, non-replayed) / valid=false
```

## Security Guarantees

1. **4-Hop Hash-Linked Delegation (`Spec -> Planner -> Builder -> Evaluator`)**: Every hop records `hop_index`, `stage`, `agent`, `prev_hop_hash`, and `hop_hash = SHA-256(canonical(hop))`. Omitting, reordering, or mutating any hop invalidates the chain.
2. **Ed25519 Canonical Receipt Attestation**: Receipts are canonicalized (`sort_keys=True`, compact UTF-8 JSON) and signed with OpenSSL Ed25519 (or WebCrypto Ed25519 in static mode).
3. **Merkle-Chained Receipt Log**: Each receipt is chained via `prev_hash` and `entry_hash = SHA-256(seq:prev_hash:receipt_sha256)`, with a binary SHA-256 `merkle_root` verifiable via `GET /api/receipts/chain/verify`.
4. **Replay-Attack & Expiry Protection**: `ReplayGuard` enforces unique delegation nonces (HTTP `409 Conflict` on replay), configurable timestamp skew windows (`±300s`), `ttl_seconds` / `expires_at_utc` expiration checks, and optional one-time receipt verification (`enforce_replay: true`).
5. **JWKS Key Rotation (`/.well-known/jwks.json`)**: `POST /api/keys/rotate` promotes a fresh Ed25519 `kid` while preserving historical `"rotated"` keys in the JWKS registry so previously issued receipts remain verifiable.
6. **Live Conformance Self-Test (`/api/conformance`)**: Runs 9 isolated protocol checks (A2A card, JWKS, 4-hop DAG, Ed25519 verify, 100% tamper rejection, replay rejection, expiry rejection, key rotation continuity, and Merkle chain integrity).

## Protocol Interoperability & Endpoints

| Surface | Endpoint | Standard / Purpose |
|---|---|---|
| Discovery + A2A Card | `GET /.well-known/agent.json` | `open-agentic-web-v1` + A2A `0.2` `a2a_agent_card` + trust metadata |
| JWKS Public Key Registry | `GET /.well-known/jwks.json` | RFC-style `OKP`/`Ed25519` JWK set with `active_kid` and rotated keys |
| Key Rotation | `POST /api/keys/rotate` | Rotates active Ed25519 signing key while retaining historical verification |
| MCP Tool Catalog | `GET /api/mcp/tools` | 6 JSON-Schema MCP tools (`discover_agents`, `delegate_verified_task`, `verify_ed25519_receipt`, `run_tamper_benchmark`, `verify_merkle_chain`, `run_conformance_suite`) |
| Dynamic Registration | `POST /api/agents/register` | Register external agents and capability tags |
| Governed Delegation | `POST /api/tasks/delegate` | 4-stage `Spec -> Planner -> Builder -> Evaluator` trace + Merkle-chained Ed25519 signature |
| Cryptographic Audit | `POST /api/receipts/verify` | Canonical Ed25519, 4-hop chain, expiry, and optional replay verification |
| Merkle Log & Audit | `GET /api/receipts`, `GET /api/receipts/chain/verify` | Inspect receipt log, `merkle_root`, and full chain integrity |
| Live Tamper Benchmark | `POST /api/benchmark/tamper-matrix` | Runs 1 valid receipt + 4 adversarial attacks (`verdict_forgery`, `trace_stage_omission`, `goal_injection`, `signature_bit_flip`) |
| Conformance Suite | `GET /api/conformance` | 9-check live protocol self-test |

## Quickstart & Verification

```bash
python3 server.py
# Open http://127.0.0.1:8765

# Run full test suite (21 tests)
uv run --with pytest pytest -v

# Verify static and GitHub Pages UI are identical
diff -q static/index.html docs/index.html
```

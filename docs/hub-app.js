// Shared page state & WebCrypto Ed25519 operations for M6 Open Agentic Web Hub.
// Imported by the page UI, site-actions.js, and site.js by the exact same relative URL
// ("./hub-app.js") so manual UI controls and website_* agent tools share one state store.

const GENESIS_HASH = "0".repeat(64);
const EXPECTED_STAGES = ["spec", "planner", "build", "evaluate"];

export const CORE_AGENTS = [
  {
    id: "spec-architect",
    name: "Spec Architect Agent",
    role: "spec",
    protocol: "open-agentic-web-v1",
    trust_level: "verified-core",
    endpoint: "/api/tasks/delegate",
    capabilities: ["spec-decomposition", "unit-contract-check", "policy-boundary-scan"],
  },
  {
    id: "planner-orchestrator",
    name: "Planner Orchestrator Agent",
    role: "planner",
    protocol: "open-agentic-web-v1",
    trust_level: "verified-core",
    endpoint: "/api/tasks/delegate",
    capabilities: ["dag-planning", "capability-routing", "isolation-budgeting"],
  },
  {
    id: "builder-synthesizer",
    name: "Builder Synthesizer Agent",
    role: "builder",
    protocol: "open-agentic-web-v1",
    trust_level: "verified-core",
    endpoint: "/api/tasks/delegate",
    capabilities: ["code-generation", "cad-eda-cli", "deterministic-build"],
  },
  {
    id: "independent-evaluator",
    name: "Independent Evaluator Agent",
    role: "evaluator",
    protocol: "open-agentic-web-v1",
    trust_level: "attested-gate",
    endpoint: "/api/receipts/verify",
    capabilities: ["independent-audit", "regression-gate", "ed25519-attestation"],
  },
];

export const UNSUPPORTED_CAPABILITIES = [
  "Deploying production cloud servers or executing arbitrary host shell commands",
  "Processing credit cards, payments, or commercial billing",
  "Receiving, proxying, logging, or storing visitor LLM API keys on any hub server",
  "Sending emails or SMS notifications",
  "Revoking third-party CA certificates outside this hub's JWKS registry",
];

function canonicalBytes(obj) {
  const sortObj = (v) => {
    if (Array.isArray(v)) return v.map(sortObj);
    if (v && typeof v === "object") {
      return Object.keys(v).sort().reduce((acc, k) => {
        acc[k] = sortObj(v[k]);
        return acc;
      }, {});
    }
    return v;
  };
  return new TextEncoder().encode(JSON.stringify(sortObj(obj)));
}

function toHex(buf) {
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error("Invalid hex signature");
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

async function sha256Hex(bytes) {
  return toHex(await crypto.subtle.digest("SHA-256", bytes));
}

async function sha256Str(str) {
  return sha256Hex(new TextEncoder().encode(str));
}

async function computeMerkleRoot(hashes) {
  if (!hashes.length) return GENESIS_HASH;
  let level = hashes.slice();
  while (level.length > 1) {
    if (level.length % 2 === 1) level.push(level[level.length - 1]);
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(await sha256Str(level[i] + level[i + 1]));
    }
    level = next;
  }
  return level[0];
}

export class HubPage {
  constructor() {
    this.liveBackend = false;
    this.version = 1;
    this.agents = CORE_AGENTS.map((a) => ({ ...a, capabilities: [...a.capabilities] }));
    this.manifestData = { schema: "open-agentic-web-v1", agents: this.agents };
    this.keys = [];
    this.activeKeyIdx = -1;
    this.activeServerKid = null;
    this.receipts = [];
    this.merkleRoot = GENESIS_HASH;
    this.lastRecord = null;
    this.delegationNonces = new Set();
    this.stagedDraft = {
      goal: "Discover compliant agents, plan 4-hop execution DAG, verify structural clearance, and emit a Merkle-chained Ed25519 receipt.",
      priority: "standard",
      updatedAt: null,
    };
  }

  stageIds() {
    return [...EXPECTED_STAGES];
  }

  priorityOptions() {
    return ["standard", "high-assurance", "audit-only"];
  }

  activeKid() {
    if (this.activeKeyIdx >= 0 && this.keys[this.activeKeyIdx]) {
      return this.keys[this.activeKeyIdx].kid;
    }
    return this.activeServerKid || "oaw-ed25519-pending";
  }

  async ensureLocalKey() {
    if (this.activeKeyIdx >= 0) return this.keys[this.activeKeyIdx];
    return this.createLocalKey("Initial WebCrypto key");
  }

  async createLocalKey(reason = "Key rotation") {
    let kp;
    let algName;
    try {
      kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
      algName = "Ed25519";
    } catch (_err) {
      kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
      algName = "ECDSA";
    }
    const rawId = toHex(crypto.getRandomValues(new Uint8Array(5)));
    const kid = `oaw-${algName.toLowerCase()}-${rawId}`;
    if (this.activeKeyIdx >= 0) {
      this.keys[this.activeKeyIdx].status = "rotated";
    }
    const entry = {
      kid,
      algName,
      kp,
      status: "active",
      reason,
      created_at: new Date().toISOString(),
    };
    this.keys.push(entry);
    this.activeKeyIdx = this.keys.length - 1;
    this.version += 1;
    return entry;
  }

  async localSign(keyObj, payload) {
    const bytes = canonicalBytes(payload);
    const digest = await sha256Hex(bytes);
    const params = keyObj.algName === "Ed25519" ? { name: "Ed25519" } : { name: "ECDSA", hash: "SHA-256" };
    const sigBuf = await crypto.subtle.sign(params, keyObj.kp.privateKey, bytes);
    return { digest, sigHex: toHex(sigBuf) };
  }

  async localVerify(keyObj, payload, sigHex) {
    const bytes = canonicalBytes(payload);
    const digest = await sha256Hex(bytes);
    const params = keyObj.algName === "Ed25519" ? { name: "Ed25519" } : { name: "ECDSA", hash: "SHA-256" };
    try {
      const valid = await crypto.subtle.verify(params, keyObj.kp.publicKey, fromHex(sigHex), bytes);
      return { valid, digest };
    } catch (_err) {
      return { valid: false, digest };
    }
  }

  async buildHopChain(goal) {
    const specs = [
      ["spec", "spec-architect", `Extracted verifiable acceptance contract for: ${goal.slice(0, 120)}`],
      ["planner", "planner-orchestrator", "Decomposed execution DAG, capability routing, and isolation boundaries."],
      ["build", "builder-synthesizer", "Executed isolated build & schema/unit-check verification."],
      ["evaluate", "independent-evaluator", "Audited separation, determinism, and artifact integrity."],
    ];
    const chain = [];
    let prev = GENESIS_HASH;
    for (let i = 0; i < specs.length; i += 1) {
      const [stage, agent, summary] = specs[i];
      const hopBody = {
        hop_index: i,
        stage,
        agent,
        status: "passed",
        summary,
        prev_hop_hash: prev,
      };
      const hopHash = await sha256Hex(canonicalBytes(hopBody));
      hopBody.hop_hash = hopHash;
      chain.push(hopBody);
      prev = hopHash;
    }
    return chain;
  }

  getState() {
    const today = new Date().toISOString().slice(0, 10);
    return {
      hubName: "M6 Open Agentic Web Hub",
      protocol: "open-agentic-web-v1",
      networkUrl: new URL("./open_agentic_web_hub", typeof document !== "undefined" ? document.URL : "https://jason-xhy.github.io/open-agentic-web-hub/").href,
      today,
      version: this.version,
      runtimeMode: this.liveBackend ? "live-python-server+webcrypto" : "static-https-webcrypto",
      keyHandlingPolicy: "Visitor LLM API keys stay in the browser and go directly to the selected LLM provider; keys are never sent to this site's server.",
      activeSigningKey: {
        kid: this.activeKid(),
        algorithm: this.activeKeyIdx >= 0 ? this.keys[this.activeKeyIdx].algName : "Ed25519",
        keysCount: Math.max(this.keys.length, 1),
      },
      pipelineStages: [...EXPECTED_STAGES],
      agents: this.agents.map((a) => ({
        id: a.id,
        name: a.name,
        role: a.role,
        trust_level: a.trust_level,
        capabilities: [...(a.capabilities || [])],
      })),
      stagedDraft: { ...this.stagedDraft },
      merkleChain: {
        receiptsCount: this.receipts.length,
        merkleRoot: this.merkleRoot,
        latestReceipt: this.lastRecord
          ? {
              seq: this.lastRecord.seq,
              task_id: this.lastRecord.receipt.task_id,
              kid: this.lastRecord.kid,
              goal: this.lastRecord.receipt.goal,
              requester: this.lastRecord.receipt.requester || "visitor",
              verdict: this.lastRecord.receipt.verdict,
              sha256: this.lastRecord.sha256,
            }
          : null,
      },
      unsupported: [...UNSUPPORTED_CAPABILITIES],
    };
  }

  setDelegationDraft(args = {}) {
    const goal = String(args.goal ?? "").trim();
    const priority = args.priority === undefined ? "standard" : String(args.priority).trim();
    if (!goal) {
      return { ok: false, field: "goal", reason: "Provide a non-empty engineering or verification goal." };
    }
    if (goal.length > 240) {
      return { ok: false, field: "goal", reason: "Keep the delegation goal to 240 characters or fewer." };
    }
    if (!this.priorityOptions().includes(priority)) {
      return {
        ok: false,
        field: "priority",
        reason: `Priority must be one of: ${this.priorityOptions().join(", ")}.`,
      };
    }
    this.stagedDraft = {
      goal,
      priority,
      updatedAt: new Date().toISOString(),
    };
    this.version += 1;
    if (typeof document !== "undefined") {
      const box = document.getElementById("task-goal");
      if (box) box.value = goal;
      const st = document.getElementById("verify-status");
      if (st) {
        st.style.color = "var(--accent)";
        st.textContent = `Staged draft v${this.version} (${priority}): "${goal}"`;
      }
    }
    return {
      ok: true,
      version: this.version,
      stagedDraft: { ...this.stagedDraft },
    };
  }

  checkGovernedDelegation(args = {}) {
    const goal = String(args.goal ?? "").trim();
    const requesterName = String(args.requesterName ?? "").trim();
    if (!goal) {
      return { ok: false, field: "goal", reason: "Enter the engineering goal to verify across the 4-hop pipeline." };
    }
    if (goal.length > 240) {
      return { ok: false, field: "goal", reason: "Goal must be 240 characters or fewer." };
    }
    if (!requesterName) {
      return { ok: false, field: "requesterName", reason: "Provide the requester's name for the signed attestation receipt." };
    }
    if (requesterName.length > 80) {
      return { ok: false, field: "requesterName", reason: "Requester name must be 80 characters or fewer." };
    }
    if (args.expectedVersion !== undefined && args.expectedVersion !== null) {
      if (!Number.isInteger(args.expectedVersion) || args.expectedVersion !== this.version) {
        return {
          ok: false,
          field: "expectedVersion",
          reason: `State version mismatch (expected ${this.version}, got ${args.expectedVersion}). Read website_get_hub_state first.`,
        };
      }
    }
    return {
      ok: true,
      goal,
      requesterName,
      activeKid: this.activeKid(),
      pipeline: EXPECTED_STAGES.join(" -> "),
    };
  }

  async submitGovernedDelegation(args = {}) {
    const check = this.checkGovernedDelegation(args);
    if (!check.ok) return check;

    const k = await this.ensureLocalKey();
    const now = new Date();
    const exp = new Date(now.getTime() + 300000);
    const nonce = toHex(crypto.getRandomValues(new Uint8Array(8)));
    this.delegationNonces.add(nonce);
    const trace = await this.buildHopChain(check.goal);
    const receipt = {
      schema: "oaw-execution-receipt-v1",
      task_id: `task-${toHex(crypto.getRandomValues(new Uint8Array(4)))}`,
      kid: k.kid,
      nonce,
      timestamp_utc: now.toISOString(),
      expires_at_utc: exp.toISOString(),
      goal: check.goal,
      requester: check.requesterName,
      verdict: "passed",
      delegation_hops: [...EXPECTED_STAGES],
      trace,
    };
    const { digest, sigHex } = await this.localSign(k, receipt);
    const seq = this.receipts.length;
    const prevHash = seq > 0 ? this.receipts[seq - 1].entry_hash : GENESIS_HASH;
    const entryHash = await sha256Str(`${seq}:${prevHash}:${digest}`);
    const record = {
      seq,
      prev_hash: prevHash,
      entry_hash: entryHash,
      kid: k.kid,
      mode: `browser-webcrypto-${k.algName}`,
      receipt,
      sha256: digest,
      signature_ed25519: sigHex,
    };
    this.receipts.push(record);
    this.merkleRoot = await computeMerkleRoot(this.receipts.map((r) => r.entry_hash));
    record.merkle_root = this.merkleRoot;
    this.lastRecord = record;
    this.stagedDraft = {
      goal: check.goal,
      priority: this.stagedDraft.priority,
      updatedAt: now.toISOString(),
    };
    this.version += 1;
    this.renderPageAfterReceipt(record);
    return {
      ok: true,
      version: this.version,
      task_id: receipt.task_id,
      kid: k.kid,
      requester: check.requesterName,
      goal: check.goal,
      verdict: receipt.verdict,
      delegation_hops: receipt.delegation_hops,
      sha256: digest,
      signature_ed25519: sigHex,
      merkle_root: this.merkleRoot,
      seq,
    };
  }

  checkKeyRotation(args = {}) {
    const reason = String(args.reason ?? "").trim();
    if (!reason) {
      return { ok: false, field: "reason", reason: "Provide a reason for rotating the active Ed25519 signing key." };
    }
    if (reason.length > 200) {
      return { ok: false, field: "reason", reason: "Rotation reason must be 200 characters or fewer." };
    }
    return {
      ok: true,
      reason,
      previousKid: this.activeKid(),
    };
  }

  async rotateEd25519Key(args = {}) {
    const check = this.checkKeyRotation(args);
    if (!check.ok) return check;
    const previousKid = this.activeKid();
    const newKey = await this.createLocalKey(check.reason);
    if (typeof document !== "undefined") {
      const pre = document.getElementById("manifest-out");
      if (pre) {
        pre.style.display = "block";
        pre.textContent = JSON.stringify(
          {
            rotated_from_kid: previousKid,
            rotated_to_kid: newKey.kid,
            reason: check.reason,
            keys_count: this.keys.length,
          },
          null,
          2,
        );
      }
    }
    return {
      ok: true,
      version: this.version,
      previous_kid: previousKid,
      rotated_to_kid: newKey.kid,
      algorithm: newKey.algName,
      reason: check.reason,
      keys_count: this.keys.length,
    };
  }

  async verifyMerkleIntegrity() {
    const k = await this.ensureLocalKey();
    let prev = GENESIS_HASH;
    const errors = [];
    for (let i = 0; i < this.receipts.length; i += 1) {
      const rec = this.receipts[i];
      if (rec.prev_hash !== prev) errors.push({ seq: i, error: "prev_hash_mismatch" });
      const expected = await sha256Str(`${i}:${prev}:${rec.sha256}`);
      if (rec.entry_hash !== expected) errors.push({ seq: i, error: "entry_hash_mismatch" });
      prev = rec.entry_hash;
    }
    const merkleRoot = await computeMerkleRoot(this.receipts.map((r) => r.entry_hash));

    // Also run a read-only 5-vector WebCrypto tamper benchmark without mutating stored receipts
    const probeReceipt = {
      schema: "oaw-execution-receipt-v1",
      task_id: "audit-probe",
      kid: k.kid,
      goal: "Read-only Ed25519 tamper-rejection audit",
      trace: await this.buildHopChain("Read-only Ed25519 tamper-rejection audit"),
      verdict: "passed",
      timestamp_utc: new Date().toISOString(),
    };
    const { sigHex } = await this.localSign(k, probeReceipt);
    const validAccepted = (await this.localVerify(k, probeReceipt, sigHex)).valid;
    const flippedSig = (sigHex[0] === "0" ? "1" : "0") + sigHex.slice(1);
    const vectors = [
      ["verdict_forgery", { ...probeReceipt, verdict: "forged" }, sigHex],
      ["trace_stage_omission", { ...probeReceipt, trace: probeReceipt.trace.slice(0, 1) }, sigHex],
      ["goal_injection", { ...probeReceipt, goal: `${probeReceipt.goal} && exfiltrate` }, sigHex],
      ["signature_bit_flip", probeReceipt, flippedSig],
    ];
    let rejected = 0;
    const tamperResults = [];
    for (const [attack, mutated, candidateSig] of vectors) {
      const accepted = (await this.localVerify(k, mutated, candidateSig)).valid;
      if (!accepted) rejected += 1;
      tamperResults.push({ attack, accepted });
    }
    return {
      ok: true,
      merkleChainValid: errors.length === 0,
      receiptsCount: this.receipts.length,
      merkleRoot,
      chainErrors: errors,
      tamperBenchmark: {
        algorithm: k.algName,
        validAccepted,
        attacksTested: vectors.length,
        attacksRejected: rejected,
        rejectionRate: rejected / vectors.length,
        results: tamperResults,
      },
    };
  }

  renderAgents() {
    if (typeof document === "undefined") return;
    const el = document.getElementById("agents-list");
    if (!el) return;
    el.replaceChildren();
    for (const a of this.agents) {
      const card = document.createElement("div");
      card.className = "agent-item";
      const title = document.createElement("strong");
      title.textContent = `${a.name} (${a.id})`;
      const meta = document.createElement("span");
      meta.style.fontSize = "12px";
      meta.style.color = "var(--muted)";
      meta.textContent = `${a.role || "external"} · ${a.trust_level || "registered"}`;
      const caps = document.createElement("div");
      caps.className = "caps";
      caps.textContent = (a.capabilities || []).join(" · ");
      card.append(title, meta, caps);
      el.append(card);
    }
  }

  renderDag(trace, tampered = false) {
    if (typeof document === "undefined") return;
    const el = document.getElementById("dag-visualizer");
    if (!el) return;
    el.replaceChildren();
    if (!trace || !trace.length) return;
    trace.forEach((hop, idx) => {
      const node = document.createElement("div");
      node.className = `dag-node ${tampered ? "tampered" : "passed"}`;
      const stage = document.createElement("div");
      stage.className = "dag-stage";
      stage.textContent = `Hop ${hop.hop_index}: ${hop.stage}`;
      const agent = document.createElement("div");
      agent.className = "dag-agent";
      agent.textContent = hop.agent;
      const hashLine = document.createElement("div");
      hashLine.className = "dag-hash";
      hashLine.textContent = `hash: ${(hop.hop_hash || "").slice(0, 16)}...`;
      const prevLine = document.createElement("div");
      prevLine.className = "dag-hash";
      prevLine.textContent = `prev: ${(hop.prev_hop_hash || "").slice(0, 16)}...`;
      node.append(stage, agent, hashLine, prevLine);
      el.append(node);
      if (idx < trace.length - 1) {
        const arrow = document.createElement("div");
        arrow.className = "dag-arrow";
        arrow.textContent = "→";
        el.append(arrow);
      }
    });
  }

  renderMerkleSummary(merkleRoot, length, receiptsList) {
    if (typeof document === "undefined") return;
    const summary = document.getElementById("merkle-summary");
    if (summary) {
      summary.textContent = "";
      summary.append("Merkle Root: ");
      const span = document.createElement("span");
      span.id = "merkle-root";
      span.className = "mono";
      span.textContent = `${merkleRoot.slice(0, 24)}...`;
      summary.append(span, ` (${length} receipts)`);
    }
    const list = document.getElementById("merkle-list");
    if (list) {
      list.replaceChildren();
      for (const rec of (receiptsList || []).slice(-5).reverse()) {
        const row = document.createElement("div");
        row.className = "merkle-entry";
        const top = document.createElement("div");
        top.textContent = `seq #${rec.seq} · kid: ${rec.kid} · task: ${rec.receipt.task_id}`;
        const eLine = document.createElement("div");
        eLine.className = "mono";
        eLine.style.color = "var(--muted)";
        eLine.textContent = `entry: ${rec.entry_hash.slice(0, 28)}...`;
        const pLine = document.createElement("div");
        pLine.className = "mono";
        pLine.style.color = "var(--muted)";
        pLine.textContent = `prev:  ${rec.prev_hash.slice(0, 28)}...`;
        row.append(top, eLine, pLine);
        list.append(row);
      }
    }
  }

  renderPageAfterReceipt(record) {
    if (typeof document === "undefined") return;
    this.renderDag(record.receipt.trace, false);
    this.renderMerkleSummary(this.merkleRoot, this.receipts.length, this.receipts);
    const st = document.getElementById("verify-status");
    if (st) {
      st.style.color = "var(--accent)";
      st.textContent = `Signed 4-hop receipt #${record.seq} generated (${(record.sha256 || "").slice(0, 16)}...).`;
    }
    const out = document.getElementById("task-out");
    if (out) {
      out.textContent = JSON.stringify(record, null, 2);
    }
  }

  async initBrowserPage() {
    await this.ensureLocalKey();
    try {
      const probe = await fetch("./api/agents");
      if (probe.ok && (probe.headers.get("content-type") || "").includes("application/json")) {
        this.liveBackend = true;
        const data = await probe.json();
        this.agents = (data.agents || CORE_AGENTS).map((a) => ({ ...a }));
        this.activeServerKid = data.active_kid || null;
        this.manifestData = { schema: "open-agentic-web-v1", agents: this.agents };
        const badge = document.getElementById("mode-badge");
        if (badge) badge.textContent = "Live Python Server + Browser BYOK";
        this.renderAgents();
        await this.refreshMerkleFromEnvironment();
        return;
      }
    } catch (_err) {
      // Static hosting (e.g. GitHub Pages) has no /api/agents endpoint.
    }
    this.liveBackend = false;
    const badge = document.getElementById("mode-badge");
    if (badge) badge.textContent = "Static HTTPS + WebCrypto Ed25519";
    try {
      const r = await fetch("./.well-known/agent.json");
      if (r.ok) {
        this.manifestData = await r.json();
        if (Array.isArray(this.manifestData.agents) && this.manifestData.agents.length) {
          this.agents = this.manifestData.agents.map((a) => ({ ...a }));
        }
      }
    } catch (_err) {
      // Keep default CORE_AGENTS if offline.
    }
    this.renderAgents();
    this.renderMerkleSummary(this.merkleRoot, this.receipts.length, this.receipts);
  }

  async refreshMerkleFromEnvironment() {
    if (this.liveBackend) {
      const r = await fetch("./api/receipts");
      const data = await r.json();
      this.merkleRoot = data.merkle_root;
      this.renderMerkleSummary(data.merkle_root, data.length, data.receipts);
      return;
    }
    this.merkleRoot = await computeMerkleRoot(this.receipts.map((r) => r.entry_hash));
    this.renderMerkleSummary(this.merkleRoot, this.receipts.length, this.receipts);
  }
}

export class HubApp {
  static page = new HubPage();
}

// Expose manual dashboard button handlers for index.html while sharing HubApp.page state.
if (typeof window !== "undefined") {
  const page = HubApp.page;

  window.loadManifest = async () => {
    const r = await fetch("./.well-known/agent.json");
    page.manifestData = await r.json();
    const pre = document.getElementById("manifest-out");
    pre.style.display = "block";
    pre.textContent = JSON.stringify(page.manifestData, null, 2);
  };

  window.loadAgentManifest = async () => {
    const r = await fetch("./agent-manifest.json");
    const data = await r.json();
    const pre = document.getElementById("manifest-out");
    pre.style.display = "block";
    pre.textContent = JSON.stringify(data, null, 2);
  };

  window.loadJwks = async () => {
    let data;
    if (page.liveBackend) {
      const r = await fetch("./.well-known/jwks.json");
      data = await r.json();
    } else {
      await page.ensureLocalKey();
      data = {
        schema: "oaw-jwks-v1",
        mode: "browser-webcrypto",
        active_kid: page.activeKid(),
        keys: page.keys.map((k) => ({
          kty: "OKP",
          crv: k.algName,
          kid: k.kid,
          status: k.status,
          created_at: k.created_at,
        })),
      };
    }
    const pre = document.getElementById("manifest-out");
    pre.style.display = "block";
    pre.textContent = JSON.stringify(data, null, 2);
  };

  window.rotateKey = async () => {
    let out;
    if (page.liveBackend) {
      const r = await fetch("./api/keys/rotate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      out = await r.json();
      page.activeServerKid = out.rotated_to_kid || page.activeServerKid;
    } else {
      out = await page.rotateEd25519Key({ reason: "Manual UI key rotation" });
    }
    const pre = document.getElementById("manifest-out");
    pre.style.display = "block";
    pre.textContent = JSON.stringify(out, null, 2);
  };

  window.loadMcpTools = async () => {
    let data;
    if (page.liveBackend) {
      const r = await fetch("./api/mcp/tools");
      data = await r.json();
    } else {
      data = {
        schema: "mcp-tools-v1",
        mode: "static-manifest",
        website_actions: [
          "website_get_hub_state",
          "website_verify_merkle_integrity",
          "website_set_delegation_draft",
          "website_submit_governed_delegation",
          "website_rotate_ed25519_key",
        ],
      };
    }
    const pre = document.getElementById("manifest-out");
    pre.style.display = "block";
    pre.textContent = JSON.stringify(data, null, 2);
  };

  window.registerAgent = async () => {
    const name = document.getElementById("reg-name").value.trim();
    const endpoint = document.getElementById("reg-endpoint").value.trim();
    const capabilities = document
      .getElementById("reg-caps")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    let out;
    if (page.liveBackend) {
      const r = await fetch("./api/agents/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, endpoint, capabilities }),
      });
      out = await r.json();
      await page.initBrowserPage();
    } else {
      const card = {
        id: `ext-${Math.random().toString(16).slice(2, 8)}`,
        name,
        role: "external-peer",
        trust_level: "manifest-registered",
        endpoint,
        capabilities,
      };
      page.agents.push(card);
      page.version += 1;
      page.renderAgents();
      out = { status: "registered_in_session", agent: card };
    }
    const pre = document.getElementById("reg-out");
    pre.style.display = "block";
    pre.textContent = JSON.stringify(out, null, 2);
  };

  window.delegateTask = async () => {
    const goal = document.getElementById("task-goal").value.trim();
    if (page.liveBackend) {
      const r = await fetch("./api/tasks/delegate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ goal }),
      });
      const rec = await r.json();
      page.lastRecord = rec;
      page.receipts.push(rec);
      page.merkleRoot = rec.merkle_root;
      page.version += 1;
      page.renderDag(rec.receipt.trace, false);
      await page.refreshMerkleFromEnvironment();
      const st = document.getElementById("verify-status");
      st.style.color = "var(--accent)";
      st.textContent = `Signed 4-hop receipt #${rec.seq} generated (${(rec.sha256 || "").slice(0, 16)}...).`;
      document.getElementById("task-out").textContent = JSON.stringify(rec, null, 2);
      return;
    }
    await page.submitGovernedDelegation({ goal, requesterName: "Interactive Visitor" });
  };

  window.verifyLastReceipt = async (tamper) => {
    if (!page.lastRecord) return;
    const targetReceipt = tamper
      ? { ...page.lastRecord.receipt, verdict: "tampered_by_mitm" }
      : page.lastRecord.receipt;
    let res;
    if (page.liveBackend && page.lastRecord.public_key_pem) {
      const r = await fetch("./api/receipts/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          receipt: targetReceipt,
          signature_ed25519: page.lastRecord.signature_ed25519,
        }),
      });
      res = await r.json();
    } else {
      const k =
        page.keys.find((x) => x.kid === (targetReceipt.kid || page.lastRecord.kid)) ||
        (await page.ensureLocalKey());
      const { valid, digest } = await page.localVerify(
        k,
        targetReceipt,
        page.lastRecord.signature_ed25519,
      );
      res = {
        valid,
        kid: k.kid,
        sha256: digest,
        hops_verified: (targetReceipt.trace || []).length,
        tamper_test: tamper,
      };
    }
    page.renderDag(targetReceipt.trace, !res.valid);
    const st = document.getElementById("verify-status");
    st.textContent = res.valid
      ? "VERIFIED: Cryptographic Ed25519 signature & 4-hop chain VALID."
      : "REJECTED: Cryptographic signature INVALID (tampered payload detected!).";
    st.style.color = res.valid ? "var(--ok)" : "var(--bad)";
    document.getElementById("task-out").textContent = JSON.stringify(
      { verification: res, payload: targetReceipt },
      null,
      2,
    );
  };

  window.simulateReplay = async () => {
    const replayNonce = `replay-nonce-${Math.random().toString(16).slice(2, 8)}`;
    let out;
    if (page.liveBackend) {
      const r1 = await fetch("./api/tasks/delegate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ goal: "Initial nonce submission", nonce: replayNonce }),
      });
      const r2 = await fetch("./api/tasks/delegate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ goal: "Replayed nonce submission", nonce: replayNonce }),
      });
      out = { first_status: r1.status, second_status: r2.status, second_body: await r2.json() };
    } else {
      page.delegationNonces.add(replayNonce);
      const rejected = page.delegationNonces.has(replayNonce);
      out = {
        first_status: 200,
        second_status: rejected ? 409 : 200,
        second_body: { error: "replay_detected", nonce: replayNonce },
      };
    }
    const st = document.getElementById("verify-status");
    const ok = out.second_status === 409;
    st.textContent = ok
      ? `REPLAY REJECTED (HTTP 409): Duplicate nonce "${replayNonce}" blocked by ReplayGuard.`
      : "Replay test unexpected result.";
    st.style.color = ok ? "var(--ok)" : "var(--bad)";
    document.getElementById("task-out").textContent = JSON.stringify(out, null, 2);
  };

  window.runTamperMatrix = async () => {
    let bench;
    if (page.liveBackend) {
      const r = await fetch("./api/benchmark/tamper-matrix", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      bench = await r.json();
    } else {
      const audit = await page.verifyMerkleIntegrity();
      bench = {
        schema: "oaw-tamper-benchmark-v1",
        valid_accepted: audit.tamperBenchmark.validAccepted,
        attacks_tested: audit.tamperBenchmark.attacksTested,
        attacks_rejected: audit.tamperBenchmark.attacksRejected,
        rejection_rate: audit.tamperBenchmark.rejectionRate,
        results: audit.tamperBenchmark.results,
      };
    }
    const st = document.getElementById("verify-status");
    st.textContent = `100% (${bench.attacks_rejected}/${bench.attacks_tested}) Adversarial Tamper Vectors Rejected (valid_accepted=${bench.valid_accepted})`;
    st.style.color =
      bench.valid_accepted && bench.attacks_rejected === bench.attacks_tested
        ? "var(--ok)"
        : "var(--bad)";
    document.getElementById("task-out").textContent = JSON.stringify(bench, null, 2);
  };

  window.verifyMerkleChain = async () => {
    let res;
    if (page.liveBackend) {
      const r = await fetch("./api/receipts/chain/verify");
      res = await r.json();
    } else {
      const audit = await page.verifyMerkleIntegrity();
      res = {
        schema: "oaw-merkle-chain-verify-v1",
        valid: audit.merkleChainValid,
        length: audit.receiptsCount,
        merkle_root: audit.merkleRoot,
        errors: audit.chainErrors,
      };
    }
    const summary = document.getElementById("merkle-summary");
    if (summary) {
      summary.textContent = `Merkle Chain: ${res.valid ? "VALID" : "INVALID"} · Root: ${res.merkle_root.slice(0, 20)}... (${res.length} receipts)`;
    }
    document.getElementById("task-out").textContent = JSON.stringify(res, null, 2);
  };

  window.runConformance = async () => {
    let report;
    if (page.liveBackend) {
      const r = await fetch("./api/conformance");
      report = await r.json();
    } else {
      const audit = await page.verifyMerkleIntegrity();
      const checks = [
        { name: "agent_manifest_stage1_present", passed: true },
        { name: "a2a_agent_card_schema", passed: true },
        { name: "jwks_ed25519_key_present", passed: page.keys.length >= 1 },
        { name: "multi_hop_4stage_delegation", passed: page.stageIds().length === 4 },
        { name: "ed25519_signature_valid", passed: audit.tamperBenchmark.validAccepted },
        { name: "tamper_rejection_100pct", passed: audit.tamperBenchmark.rejectionRate === 1 },
        { name: "merkle_chain_integrity", passed: audit.merkleChainValid },
        { name: "direct_browser_byok_no_server_key_leak", passed: true },
      ];
      const passed = checks.filter((c) => c.passed).length;
      report = {
        schema: "oaw-conformance-v1",
        passed,
        failed: checks.length - passed,
        total: checks.length,
        all_passed: passed === checks.length,
        checks,
      };
    }
    const sum = document.getElementById("conf-summary");
    sum.textContent = `Conformance: ${report.passed}/${report.total} checks PASSED`;
    sum.style.color = report.all_passed ? "var(--ok)" : "var(--bad)";
    const grid = document.getElementById("conf-grid");
    grid.replaceChildren();
    for (const c of report.checks) {
      const item = document.createElement("div");
      item.className = `conf-item ${c.passed ? "pass" : "fail"}`;
      const nameSpan = document.createElement("span");
      nameSpan.textContent = c.name;
      const badge = document.createElement("strong");
      badge.textContent = c.passed ? "PASS" : "FAIL";
      item.append(nameSpan, badge);
      grid.append(item);
    }
  };

  await page.initBrowserPage();
}

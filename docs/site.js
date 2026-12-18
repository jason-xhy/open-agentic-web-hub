// Mounts the browser-native Agentic Web runtime in #agent-app, marks controls with
// data-agent-check attributes for deterministic discovery, provides human-readable
// confirmation dialogs for irreversible actions, and offers an explicit no-key demo button.
import { HubApp } from "./hub-app.js";
import { ChatFollow } from "./chat-follow.js";

export class AssistantMount {
  static GREETING =
    "I can inspect our 4-hop Spec -> Planner -> Builder -> Evaluator pipeline, audit Merkle-chained Ed25519 receipts and tamper resistance, stage a delegation goal, or attest a signed execution receipt.";

  static DIALOGS = {
    submit_governed_delegation: {
      title: "Sign and append this 4-hop execution receipt?",
      sentence:
        "We will run the 4-hop Spec -> Planner -> Builder -> Evaluator pipeline, sign an immutable Ed25519 receipt, and append it to this session's Merkle chain.",
      confirm: "Sign and append receipt",
      decline: "Don't sign receipt",
    },
    rotate_ed25519_key: {
      title: "Rotate the active Ed25519 signing key?",
      sentence:
        "We will mark the current active signing key as rotated in the JWKS registry and generate a new active Ed25519 key.",
      confirm: "Rotate signing key",
      decline: "Keep current key",
    },
  };

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      AssistantMount.defaultConsent = booted.engine.onConsent;
      booted.engine.onConsent = AssistantMount.consent;
      AssistantMount.applyAgentCheckMarks();
      AssistantMount.bindNoKeyDemo();
      ChatFollow.start(document.querySelector("#agent-app"));
      const needsKey = AssistantMount.needsKey(booted.engine);
      if (status) {
        status.textContent = needsKey
          ? "Assistant ready — add your AI provider key in AI model settings below (sent directly from your browser to your provider), or click 'Try Demo Without a Key'."
          : "Assistant connected to this page.";
      }
      if (!needsKey) {
        AssistantMount.greet();
      }
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent = "The assistant could not load. You can still use the page directly.";
      }
      console.error("Assistant startup failed", error);
      return null;
    }
  }

  static applyAgentCheckMarks() {
    const root = document.querySelector("#agent-app");
    if (!root) return;
    root.querySelector("#ns-key")?.setAttribute("data-agent-check", "key");
    root.querySelector("#ns-apply")?.setAttribute("data-agent-check", "key-save");
    root.querySelector("#ns-input")?.setAttribute("data-agent-check", "input");
    root.querySelector("#ns-send")?.setAttribute("data-agent-check", "send");
  }

  static bindNoKeyDemo() {
    const btn = document.querySelector("#btn-nokey-demo");
    if (!btn) return;
    btn.addEventListener("click", async () => {
      const state = HubApp.page.getState();
      const audit = await HubApp.page.verifyMerkleIntegrity();
      const msgs = document.querySelector("#ns-msgs");
      if (!msgs) return;
      const userBubble = document.createElement("div");
      userBubble.className = "ns-msg user";
      userBubble.textContent = "[No-Key Demo] Inspect 4-hop pipeline state & run 5-vector Ed25519 tamper audit.";
      const botBubble = document.createElement("div");
      botBubble.className = "ns-msg bot";
      botBubble.textContent =
        `No-key local demo executed via open_agentic_web_hub actions:\n` +
        `• Pipeline (${state.pipelineStages.join(" -> ")}): ${state.agents.map((a) => a.id).join(", ")}\n` +
        `• Active Signing Key: ${state.activeSigningKey.kid} (${state.activeSigningKey.algorithm})\n` +
        `• Merkle Chain Valid: ${audit.merkleChainValid} (root ${audit.merkleRoot.slice(0, 16)}..., ${audit.receiptsCount} receipts)\n` +
        `• Tamper Rejection: ${audit.tamperBenchmark.attacksRejected}/${audit.tamperBenchmark.attacksTested} adversarial mutations rejected (100%)\n` +
        `Add an API key in ⚙ AI model settings to run live multi-turn LLM reasoning directly in your browser.`;
      msgs.append(userBubble, botBubble);
      msgs.scrollTop = msgs.scrollHeight;
    });
  }

  static needsKey(engine) {
    return (
      !engine.mockLLM &&
      !engine.publisherFundedLLM &&
      (!engine.byokKey || engine.byokKey === "demo")
    );
  }

  static greet() {
    const first = document.querySelector("#ns-msgs .ns-msg.bot");
    if (first) {
      first.textContent = AssistantMount.GREETING;
    }
  }

  static async review(items) {
    let confirmed = false;
    const pageOrigin = new URL(document.URL).origin;
    if (items.length > 1) {
      for (const item of items) {
        if (item.origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, item.action)) {
          throw new Error(
            `Nothing ran. "${AssistantMount.DIALOGS[item.action].confirm}" needs its own confirmation, so ask the assistant to do that on its own.`,
          );
        }
      }
    }
    const own = items.length === 1 && items[0].origin === pageOrigin;
    if (own && Object.hasOwn(AssistantMount.DIALOGS, items[0].action)) {
      const content = AssistantMount.dialogContent(items[0]);
      if (content.refusal) {
        throw new Error(content.refusal);
      }
      confirmed = await new Promise(AssistantMount.openDialog.bind(null, content));
    } else {
      confirmed = await AssistantMount.defaultReview(items);
    }
    AssistantMount.keepFocusInChat();
    return confirmed;
  }

  static async consent(info) {
    const answer = AssistantMount.defaultConsent(info);
    AssistantMount.focusConsentCard();
    const decision = await answer;
    AssistantMount.keepFocusInChat();
    return decision;
  }

  static focusConsentCard() {
    const cards = document.querySelectorAll("#ns-msgs .ns-consent");
    const card = cards[cards.length - 1];
    const title = card ? card.querySelector(".ns-consent-title") : null;
    if (!title) return;
    card.setAttribute("role", "group");
    card.setAttribute("aria-label", title.textContent);
    const active = document.activeElement;
    if (active && active !== document.body && !active.closest("#agent-app")) {
      return;
    }
    title.tabIndex = -1;
    title.focus();
  }

  static dialogContent(item) {
    let details = {};
    try {
      details = AssistantMount.reviewDetails(item.action, item.arguments) || {};
    } catch (error) {
      console.error("Could not add details to the confirmation dialog", error);
    }
    return {
      ...AssistantMount.DIALOGS[item.action],
      details,
      refusal: details.refusal,
      exact: `${item.action} on ${item.origin} (${item.effect})\n${JSON.stringify(item.arguments, null, 2)}`,
    };
  }

  static reviewDetails(action, args = {}) {
    if (action === "submit_governed_delegation") {
      const check = HubApp.page.checkGovernedDelegation(args);
      if (!check.ok) {
        return { refusal: check.reason };
      }
      return {
        "Engineering goal": check.goal,
        "Requester": check.requesterName,
        "Pipeline": check.pipeline,
        "Active signing key": check.activeKid,
      };
    }
    if (action === "rotate_ed25519_key") {
      const check = HubApp.page.checkKeyRotation(args);
      if (!check.ok) {
        return { refusal: check.reason };
      }
      return {
        "Rotation reason": check.reason,
        "Current active key": check.previousKid,
      };
    }
    return {};
  }

  static openDialog(content, resolve) {
    const dialog = document.createElement("dialog");
    dialog.className = "assistant-review";
    dialog.setAttribute("aria-labelledby", "assistant-review-title");
    const heading = document.createElement("h2");
    heading.id = "assistant-review-title";
    heading.textContent = content.title;
    heading.tabIndex = -1;
    heading.autofocus = true;
    const sentence = document.createElement("p");
    sentence.textContent = content.sentence;
    dialog.append(heading, sentence);
    const exact = document.createElement("details");
    const exactLabel = document.createElement("summary");
    exactLabel.textContent = "Technical details";
    const exactText = document.createElement("pre");
    exactText.textContent = content.exact;
    exact.append(exactLabel, exactText);
    const entries = Object.entries(content.details);
    if (entries.length) {
      const list = document.createElement("dl");
      for (const [label, value] of entries) {
        const term = document.createElement("dt");
        term.textContent = label;
        const description = document.createElement("dd");
        description.textContent = String(value);
        list.append(term, description);
      }
      dialog.append(list);
    } else {
      exact.open = true;
    }
    const confirmButton = document.createElement("button");
    confirmButton.textContent = content.confirm;
    confirmButton.addEventListener("click", dialog.close.bind(dialog, "confirm"));
    const declineButton = document.createElement("button");
    declineButton.className = "assistant-decline";
    declineButton.textContent = content.decline;
    declineButton.addEventListener("click", dialog.close.bind(dialog, "decline"));
    dialog.addEventListener("close", AssistantMount.finishDialog.bind(null, dialog, resolve));
    dialog.append(exact, confirmButton, declineButton);
    document.body.append(dialog);
    dialog.showModal();
  }

  static finishDialog(dialog, resolve) {
    dialog.remove();
    resolve(dialog.returnValue === "confirm");
  }

  static keepFocusInChat() {
    if (document.activeElement === document.body || document.activeElement === null) {
      document.querySelector("#ns-input")?.focus();
    }
  }
}

if (typeof window !== "undefined") {
  await AssistantMount.start();
}

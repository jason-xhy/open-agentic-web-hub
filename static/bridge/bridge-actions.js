// Public read-only actions shared with partner agent websites via the action bridge.
// Runs in a hidden frame on this site's origin with no access to any visitor's session tab.
import { CORE_AGENTS, UNSUPPORTED_CAPABILITIES } from "../hub-app.js";

class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register(BridgeActions.readHubStateAction());
  }

  static readHubStateAction() {
    return {
      name: "get_hub_state",
      description:
        "Read M6 Open Agentic Web Hub's public 4-hop verification agent catalog (spec, planner, builder, evaluator), protocol capabilities, key-privacy guarantees, and unsupported operations. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: BridgeActions.readHubState,
    };
  }

  static readHubState() {
    return {
      hubName: "M6 Open Agentic Web Hub",
      protocol: "open-agentic-web-v1",
      pipelineStages: ["spec", "planner", "build", "evaluate"],
      keyHandlingPolicy:
        "Visitor LLM API keys stay in the browser and go directly to the selected LLM provider; keys are never sent to this site's server.",
      agents: CORE_AGENTS.map((a) => ({
        id: a.id,
        name: a.name,
        role: a.role,
        trust_level: a.trust_level,
        capabilities: [...a.capabilities],
      })),
      unsupported: [...UNSUPPORTED_CAPABILITIES],
    };
  }
}

export const registerActions = BridgeActions.registerActions;

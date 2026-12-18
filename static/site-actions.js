// Registers M6 Open Agentic Web Hub's page operations with the browser agent runtime.
// agent-manifest.json loads this module via "actions.module", and only actions listed
// in "actions.agentTools" become website_<name> tools.
import { HubApp } from "./hub-app.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.readHubStateAction());
    actions.register(SiteActions.verifyMerkleIntegrityAction());
    actions.register(SiteActions.setDelegationDraftAction());
    actions.register(SiteActions.submitGovernedDelegationAction());
    actions.register(SiteActions.rotateEd25519KeyAction());
  }

  static readHubStateAction() {
    return {
      name: "get_hub_state",
      description:
        "Read the current 4-hop pipeline agents (ids, roles, trust levels, capabilities), active Ed25519 signing key metadata, staged delegation draft with state version, Merkle receipt chain summary, key-privacy policy, and unsupported features. Changes nothing. Call it before answering about agents, keys, receipts, or capabilities, and again in each turn that needs the latest version.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: SiteActions.readHubState,
    };
  }

  static readHubState() {
    return HubApp.page.getState();
  }

  static verifyMerkleIntegrityAction() {
    return {
      name: "verify_merkle_integrity",
      description:
        "Audit the current Merkle-chained Ed25519 receipt log and run a read-only 5-vector adversarial tamper-rejection check (verdict forgery, stage omission, goal injection, signature bit-flip). Changes nothing on the page.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: SiteActions.verifyMerkleIntegrity,
    };
  }

  static verifyMerkleIntegrity() {
    return HubApp.page.verifyMerkleIntegrity();
  }

  static setDelegationDraftAction() {
    return {
      name: "set_delegation_draft",
      description:
        "Call it only when the visitor asks to stage or edit a delegation goal draft on the page. Updates the visible delegation goal input and priority without signing an irreversible receipt, and returns the new state version.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["goal"],
        properties: {
          goal: {
            type: "string",
            minLength: 1,
            maxLength: 240,
            description: "The engineering or verification goal to stage in the page's delegation form.",
          },
          priority: {
            type: "string",
            enum: HubApp.page.priorityOptions(),
            description: "Optional assurance tier for the staged draft.",
          },
        },
      },
      execute: SiteActions.setDelegationDraft,
    };
  }

  static setDelegationDraft(args) {
    return HubApp.page.setDelegationDraft(args);
  }

  static submitGovernedDelegationAction() {
    return {
      name: "submit_governed_delegation",
      description:
        "Execute the governed 4-hop Spec -> Planner -> Builder -> Evaluator pipeline, sign an immutable Ed25519 execution receipt, and append it to the Merkle receipt chain. First ask for the engineering goal and the requester's name if either is missing. The browser asks the visitor to confirm before signing. Returns the attested receipt summary and new Merkle root.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["goal", "requesterName"],
        properties: {
          goal: {
            type: "string",
            minLength: 1,
            maxLength: 240,
            description: "The engineering or verification goal to execute and attest across 4 hops.",
          },
          requesterName: {
            type: "string",
            minLength: 1,
            maxLength: 80,
            description: "The name of the visitor requesting the attested receipt.",
          },
        },
      },
      execute: SiteActions.submitGovernedDelegation,
    };
  }

  static submitGovernedDelegation(args) {
    return HubApp.page.submitGovernedDelegation(args);
  }

  static rotateEd25519KeyAction() {
    return {
      name: "rotate_ed25519_key",
      description:
        "Rotate the active Ed25519 signing key in this hub's JWKS registry, marking the current key rotated and generating a fresh active key. First ask the visitor for the rotation reason if missing. The browser asks the visitor to confirm before rotating.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["reason"],
        properties: {
          reason: {
            type: "string",
            minLength: 1,
            maxLength: 200,
            description: "The visitor's reason for rotating the active Ed25519 signing key.",
          },
        },
      },
      execute: SiteActions.rotateEd25519Key,
    };
  }

  static rotateEd25519Key(args) {
    return HubApp.page.rotateEd25519Key(args);
  }
}

export const registerActions = SiteActions.registerActions;

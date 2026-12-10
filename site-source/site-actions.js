import {
  registerActions as registerSecurityActions
} from "./src/product/agent-actions.mjs";

import {
  registerPartnerActions
} from "./src/product/partner-agent-actions.mjs";

import {
  getPartnerSession
} from "./partner-client.js";

export function registerActions(actions) {
  registerSecurityActions(actions);
  registerPartnerActions(actions, getPartnerSession);
}

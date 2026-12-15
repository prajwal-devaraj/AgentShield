import {
  ActionBridgeClient
} from "./runtime/action-transport.js";

import {
  createPartnerSession
} from "./src/product/partner-session.mjs";

import {
  deployment
} from "./deployment-settings.mjs";

let session;

export function getPartnerSession() {
  if (!session) {
    session = createPartnerSession({
      callerOrigin: location.origin,
      deployment,

      createClient(url) {
        return new ActionBridgeClient(url, "ServiceDesk");
      }
    });
  }

  return session;
}

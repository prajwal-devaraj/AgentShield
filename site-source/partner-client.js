import {
  ActionBridgeClient
} from "./runtime/action-transport.js";

import {
  createPartnerSession
} from "./src/product/partner-session.mjs";

let session;

export function getPartnerSession() {
  if (!session) {
    session = createPartnerSession({
      callerOrigin: location.origin,

      createClient(url) {
        return new ActionBridgeClient(url, "ServiceDesk");
      }
    });
  }

  return session;
}

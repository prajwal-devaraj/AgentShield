import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import {
  readFileSync,
  mkdtempSync,
  mkdirSync,
  writeFileSync,
  rmSync
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { request } from "node:https";

import {
  createHostingServer
} from "../src/hosting/http-server.mjs";

import {
  tlsLabConfig
} from "../src/product/deployment-config.mjs";

const root = process.env.AGENTSHIELD_MULTI_TLS_LAB;

assert.ok(root, "Multi-origin TLS laboratory missing");

function credentials(service) {
  return {
    key: readFileSync(join(root, service, "server-key.pem")),
    cert: readFileSync(join(root, service, "server-cert.pem"))
  };
}

const agent = credentials("agentshield");
const partner = credentials("servicedesk");

async function withService(service, operation, options = {}) {
  const origin = new URL(
    service === "agentshield"
      ? tlsLabConfig.agentShieldOrigin
      : tlsLabConfig.serviceDeskOrigin
  );

  const tlsCredentials = service === "agentshield"
    ? agent
    : partner;

  const server = createHostingServer({
    ...options,
    tlsLabService: service,
    tlsCredentials
  });

  server.listen(Number(origin.port), "127.0.0.1");
  await once(server, "listening");

  function send(overrides = {}) {
    return new Promise((resolve, reject) => {
      const req = request({
        hostname: "127.0.0.1",
        port: Number(origin.port),
        servername: origin.hostname,
        path: "/healthz",
        ca: tlsCredentials.cert,
        rejectUnauthorized: true,
        agent: false,
        signal: AbortSignal.timeout(5000),
        headers: {
          Host: origin.host,
          Connection: "close"
        },
        ...overrides
      }, response => {
        const authorized = response.socket.authorized;
        const encrypted = response.socket.encrypted;
        let body = "";

        response.setEncoding("utf8");
        response.on("data", chunk => body += chunk);
        response.on("error", reject);

        response.on("end", () => resolve({
          status: response.statusCode,
          headers: response.headers,
          authorized,
          encrypted,
          body
        }));
      });

      req.on("error", reject);
      req.end();
    });
  }

  try {
    await operation(send);
  } finally {
    await new Promise(resolve => {
      server.close(resolve);
      server.closeAllConnections();
    });
  }
}

for (const service of ["agentshield", "servicedesk"]) {
  test(`${service} accepts its verified TLS identity`, async () => {
    await withService(service, async send => {
      const result = await send();

      assert.equal(result.status, 200);
      assert.equal(result.authorized, true);
      assert.equal(result.encrypted, true);
      assert.equal(JSON.parse(result.body).status, "healthy");
    });
  });
}

test("rejects swapped service certificates", () => {
  assert.throws(() => createHostingServer({
    tlsLabService: "agentshield",
    tlsCredentials: partner
  }), /Invalid local TLS certificate/);

  assert.throws(() => createHostingServer({
    tlsLabService: "servicedesk",
    tlsCredentials: agent
  }), /Invalid local TLS certificate/);
});

test("rejects mismatched certificate and private key", () => {
  assert.throws(() => createHostingServer({
    tlsLabService: "agentshield",
    tlsCredentials: {
      key: partner.key,
      cert: agent.cert
    }
  }), /Invalid local TLS certificate/);
});

test("requires TLS for laboratory services", () => {
  assert.throws(() => createHostingServer({
    tlsLabService: "agentshield"
  }), /Invalid TLS laboratory service/);
});

test("rejects unauthorized laboratory service configuration", () => {
  assert.throws(() => createHostingServer({
    tlsLabService: "unknown",
    tlsCredentials: agent
  }), /Invalid TLS laboratory service/);

  assert.throws(() => createHostingServer({
    tlsLabService: "servicedesk",
    tlsCredentials: partner,
    bridgeCallerOrigin: "https://untrusted.test"
  }), /Invalid TLS laboratory service/);
});

test("rejects cross-service HTTP authority", async () => {
  await withService("agentshield", async send => {
    const result = await send({
      headers: {
        Host: "servicedesk.test:8444",
        Connection: "close"
      }
    });

    assert.equal(result.authorized, true);
    assert.equal(result.status, 400);
    assert.equal(JSON.parse(result.body).error, "INVALID_HOST");
  });
});

test("rejects trust in the wrong service certificate", async () => {
  await withService("agentshield", async send => {
    await assert.rejects(
      () => send({ ca: partner.cert }),
      { code: "DEPTH_ZERO_SELF_SIGNED_CERT" }
    );
  });
});


async function withStaticService(service, operation) {
  const directory = mkdtempSync(
    join(tmpdir(), "AgentShield-TLS-Fixture-")
  );

  try {
    mkdirSync(join(directory, "bridge"));

    writeFileSync(
      join(directory, "index.html"),
      "<!doctype html><title>TLS fixture</title>"
    );

    writeFileSync(
      join(directory, "bridge", "action-bridge.html"),
      "<!doctype html><title>Bridge fixture</title>"
    );

    await withService(service, operation, {
      staticDirectory: directory
    });
  } finally {
    rmSync(directory, {
      recursive: true,
      force: true
    });
  }
}

const caller = tlsLabConfig.agentShieldOrigin;
const partnerHost = new URL(
  tlsLabConfig.serviceDeskOrigin
).host;

test("HTTPS partner bridge permits exact trusted caller", async () => {
  await withStaticService("servicedesk", async send => {
    const result = await send({
      path: "/bridge/action-bridge.html",
      headers: {
        Host: partnerHost,
        Origin: caller,
        Connection: "close"
      }
    });

    assert.equal(result.status, 200);
    assert.equal(result.authorized, true);
    assert.equal(result.encrypted, true);

    assert.equal(
      result.headers["access-control-allow-origin"],
      caller
    );

    assert.equal(
      result.headers["content-security-policy"],
      `frame-ancestors ${caller}`
    );

    assert.equal(result.headers["vary"], "Origin");

    assert.equal(
      result.headers["x-frame-options"],
      undefined
    );
  });
});

test("HTTPS partner withholds CORS from unauthorized origins", async () => {
  await withStaticService("servicedesk", async send => {
    for (const origin of [
      "https://untrusted.test:8443",
      "http://agentshield.test:8443",
      "https://agentshield.test:8445",
      "https://agentshield.test.evil.test:8443",
      "null"
    ]) {
      const result = await send({
        path: "/bridge/action-bridge.html",
        headers: {
          Host: partnerHost,
          Origin: origin,
          Connection: "close"
        }
      });

      assert.equal(result.status, 200);

      assert.equal(
        result.headers["access-control-allow-origin"],
        undefined
      );

      assert.equal(
        result.headers["content-security-policy"],
        `frame-ancestors ${caller}`
      );
    }
  });
});

test("ordinary HTTPS pages prohibit framing", async () => {
  await withStaticService("servicedesk", async send => {
    const result = await send({
      path: "/",
      headers: {
        Host: partnerHost,
        Origin: caller,
        Connection: "close"
      }
    });

    assert.equal(result.status, 200);
    assert.equal(result.headers["x-frame-options"], "DENY");

    assert.equal(
      result.headers["content-security-policy"],
      "frame-ancestors 'none'"
    );
  });
});

test("AgentShield does not expose a permitted inbound frame", async () => {
  await withStaticService("agentshield", async send => {
    const result = await send({
      path: "/bridge/action-bridge.html",
      headers: {
        Host: new URL(caller).host,
        Origin: tlsLabConfig.serviceDeskOrigin,
        Connection: "close"
      }
    });

    assert.equal(result.status, 200);

    assert.equal(
      result.headers["access-control-allow-origin"],
      undefined
    );

    assert.equal(
      result.headers["content-security-policy"],
      "frame-ancestors 'none'"
    );

    assert.equal(result.headers["x-frame-options"], "DENY");
  });
});

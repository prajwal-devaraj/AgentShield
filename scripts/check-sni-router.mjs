import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createServer, request } from "node:https";
import { once } from "node:events";
import { createSniRouter } from "../src/hosting/sni-router.mjs";

const root = process.env.AGENTSHIELD_MULTI_TLS_LAB;

if (!root) {
  throw new Error("TLS laboratory directory required");
}

function credentials(target) {
  return {
    key: readFileSync(join(root, target, "server-key.pem")),
    cert: readFileSync(join(root, target, "server-cert.pem"))
  };
}

const agent = credentials("agentshield");
const partner = credentials("servicedesk");

const settings = {
  agentShieldHostname: "agentshield.test",
  serviceDeskHostname: "servicedesk.test",
  agentShieldCredentials: agent,
  serviceDeskCredentials: partner
};

const router = createSniRouter(settings);

let server;
let port;

before(async () => {
  server = createServer({
    key: agent.key,
    cert: agent.cert,
    SNICallback: router.SNICallback,
    minVersion: "TLSv1.2",
    maxVersion: "TLSv1.3",
    handshakeTimeout: 5000,
    ALPNProtocols: ["http/1.1"]
  }, (req, res) => {
    const hosts = [];

    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      if (req.rawHeaders[i].toLowerCase() === "host") {
        hosts.push(req.rawHeaders[i + 1]);
      }
    }

    const identity = hosts.length === 1
      ? router.resolveAuthority(
          req.socket.servername,
          hosts[0]
        )
      : null;

    if (!identity) {
      res.writeHead(400, { Connection: "close" });
      return res.end("INVALID_AUTHORITY");
    }

    res.writeHead(200, {
      "Content-Type": "text/plain",
      Connection: "close"
    });

    res.end(identity);
  });

  server.on("secureConnection", socket => {
    if (!router.resolveAuthority(
      socket.servername,
      socket.servername
    )) {
      socket.destroy();
    }
  });

  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  port = server.address().port;
});

after(async () => {
  if (server?.listening) {
    const closed = once(server, "close");
    server.close();
    server.closeAllConnections();
    await closed;
  }
});

function fetchIdentity({
  servername,
  host = servername,
  ca,
  minVersion = "TLSv1.2",
  maxVersion = "TLSv1.3"
}) {
  return new Promise((resolve, reject) => {
    const req = request({
      hostname: "127.0.0.1",
      port,
      servername,
      path: "/",
      method: "GET",
      headers: { Host: host },
      ca,
      rejectUnauthorized: true,
      agent: false,
      minVersion,
      maxVersion
    }, res => {
      const chunks = [];

      res.on("data", chunk => chunks.push(chunk));
      res.on("error", reject);

      res.on("end", () => resolve({
        status: res.statusCode,
        body: Buffer.concat(chunks).toString("utf8"),
        authorized: res.socket.authorized
      }));
    });

    req.on("error", reject);

    req.setTimeout(5000, () => {
      req.destroy(new Error("HTTPS test timed out"));
    });

    req.end();
  });
}

test("router exposes immutable interface", () => {
  assert.ok(Object.isFrozen(router));
});

test("resolves exact AgentShield authority", () => {
  assert.equal(router.resolveAuthority(
    "agentshield.test", "agentshield.test"
  ), "agentshield");
});

test("resolves exact ServiceDesk authority", () => {
  assert.equal(router.resolveAuthority(
    "servicedesk.test", "servicedesk.test"
  ), "servicedesk");
});

test("rejects mismatched authority", () => {
  assert.equal(router.resolveAuthority(
    "agentshield.test", "servicedesk.test"
  ), null);
});

test("rejects unknown authority", () => {
  assert.equal(router.resolveAuthority(
    "unknown.test", "unknown.test"
  ), null);
});

test("rejects absent SNI identity", () => {
  assert.equal(router.resolveAuthority(
    false, "agentshield.test"
  ), null);
});

test("rejects wildcard hostnames", () => {
  assert.throws(() => createSniRouter({
    ...settings,
    agentShieldHostname: "*.test"
  }), /Invalid TLS hostname/);
});

test("rejects duplicate hostnames", () => {
  assert.throws(() => createSniRouter({
    ...settings,
    serviceDeskHostname: "agentshield.test"
  }), /Distinct TLS hostnames/);
});

test("rejects swapped certificates", () => {
  assert.throws(() => createSniRouter({
    ...settings,
    agentShieldCredentials: partner,
    serviceDeskCredentials: agent
  }), /Invalid TLS identity/);
});

test("rejects mismatched private key", () => {
  assert.throws(() => createSniRouter({
    ...settings,
    agentShieldCredentials: {
      key: partner.key,
      cert: agent.cert
    }
  }), /Invalid TLS identity/);
});

test("rejects incomplete credentials", () => {
  assert.throws(() => createSniRouter({
    ...settings,
    agentShieldCredentials: {}
  }), /Invalid TLS credentials/);
});

test("AgentShield serves verified HTTPS on shared port", async () => {
  const result = await fetchIdentity({
    servername: "agentshield.test",
    ca: agent.cert
  });

  assert.equal(result.status, 200);
  assert.equal(result.body, "agentshield");
  assert.equal(result.authorized, true);
});

test("ServiceDesk serves verified HTTPS on shared port", async () => {
  const result = await fetchIdentity({
    servername: "servicedesk.test",
    ca: partner.cert
  });

  assert.equal(result.status, 200);
  assert.equal(result.body, "servicedesk");
  assert.equal(result.authorized, true);
});

test("rejects cross-site HTTP Host over verified TLS", async () => {
  const result = await fetchIdentity({
    servername: "agentshield.test",
    host: "servicedesk.test",
    ca: agent.cert
  });

  assert.equal(result.status, 400);
  assert.equal(result.body, "INVALID_AUTHORITY");
});

test("rejects unknown SNI during handshake", async () => {
  await assert.rejects(fetchIdentity({
    servername: "unknown.test",
    ca: agent.cert
  }), error => error.code === "ECONNRESET" ||
    error.code === "EPROTO" ||
    String(error.code).startsWith("ERR_SSL_"));
});

test("rejects incorrect certificate trust", async () => {
  await assert.rejects(fetchIdentity({
    servername: "servicedesk.test",
    ca: agent.cert
  }), error => [
    "DEPTH_ZERO_SELF_SIGNED_CERT",
    "SELF_SIGNED_CERT_IN_CHAIN",
    "UNABLE_TO_VERIFY_LEAF_SIGNATURE"
  ].includes(error.code));
});

test("supports verified TLS 1.2", async () => {
  const result = await fetchIdentity({
    servername: "agentshield.test",
    ca: agent.cert,
    minVersion: "TLSv1.2",
    maxVersion: "TLSv1.2"
  });

  assert.equal(result.status, 200);
  assert.equal(result.authorized, true);
});

test("supports verified TLS 1.3", async () => {
  const result = await fetchIdentity({
    servername: "servicedesk.test",
    ca: partner.cert,
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3"
  });

  assert.equal(result.status, 200);
  assert.equal(result.authorized, true);
});

test("missing SNI cannot retrieve HTTP content", {
  timeout: 7000
}, async () => {
  const { connect, checkServerIdentity } = await import("node:tls");
  const chunks = [];

  await new Promise((resolve, reject) => {
    const socket = connect({
      host: "127.0.0.1",
      port,
      servername: "",
      ca: agent.cert,
      rejectUnauthorized: true,
      checkServerIdentity: (_, certificate) =>
        checkServerIdentity("agentshield.test", certificate)
    });

    const timer = setTimeout(() => {
      socket.destroy(new Error("Missing SNI test timed out"));
    }, 5000);

    socket.once("secureConnect", () => {
      socket.write(
        "GET / HTTP/1.1\r\n" +
        "Host: agentshield.test\r\n" +
        "Connection: close\r\n\r\n"
      );
    });

    socket.on("data", chunk => chunks.push(chunk));

    socket.once("error", error => {
      if (!["ECONNRESET", "EPIPE"].includes(error.code)) {
        reject(error);
      }
    });

    socket.once("close", () => {
      clearTimeout(timer);
      resolve();
    });
  });

  assert.equal(Buffer.concat(chunks).length, 0);
});

test("rejects deceptive HTTP authority aliases", async () => {
  const aliases = [
    "agentshield.test.evil.test",
    "agentshield.test.",
    "AGENTSHIELD.TEST",
    "agentshield.test:443"
  ];

  for (const host of aliases) {
    const result = await fetchIdentity({
      servername: "agentshield.test",
      host,
      ca: agent.cert
    });

    assert.equal(result.status, 400);
    assert.equal(result.body, "INVALID_AUTHORITY");
  }
});

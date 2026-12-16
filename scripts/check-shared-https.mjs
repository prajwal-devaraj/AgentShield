import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import {
  mkdtempSync,
  mkdirSync,
  writeFileSync,
  readFileSync,
  rmSync
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { request } from "node:https";
import { once } from "node:events";
import { checkServerIdentity } from "node:tls";
import {
  createHostingServer
} from "../src/hosting/http-server.mjs";

const tlsRoot = process.env.AGENTSHIELD_MULTI_TLS_LAB;

if (!tlsRoot) {
  throw new Error("TLS laboratory directory required");
}

function credentials(target) {
  return {
    key: readFileSync(join(tlsRoot, target, "server-key.pem")),
    cert: readFileSync(join(tlsRoot, target, "server-cert.pem"))
  };
}

const agent = credentials("agentshield");
const partner = credentials("servicedesk");

let root;
let settings;
let server;
let port;

const sockets = new Set();

before(async () => {
  root = mkdtempSync(join(tmpdir(), "AgentShield-shared-"));

  const agentDirectory = join(root, "agentshield");
  const partnerDirectory = join(root, "servicedesk");

  mkdirSync(join(agentDirectory, "bridge"), {
    recursive: true
  });

  mkdirSync(join(partnerDirectory, "bridge"), {
    recursive: true
  });

  writeFileSync(
    join(agentDirectory, "index.html"),
    "<html>AgentShield isolated website</html>"
  );

  writeFileSync(
    join(partnerDirectory, "index.html"),
    "<html>ServiceDesk isolated website</html>"
  );

  writeFileSync(
    join(agentDirectory, "agent-only.js"),
    "export const identity = 'AgentShield';"
  );

  writeFileSync(
    join(partnerDirectory, "partner-only.js"),
    "export const identity = 'ServiceDesk';"
  );

  writeFileSync(
    join(partnerDirectory, "bridge", "action-bridge.html"),
    "<html>ServiceDesk bridge</html>"
  );

  writeFileSync(
    join(partnerDirectory, "bridge", "bridge-actions.js"),
    "export const approved = true;"
  );

  settings = {
    agentShieldDirectory: agentDirectory,
    serviceDeskDirectory: partnerDirectory,
    agentShieldCredentials: agent,
    serviceDeskCredentials: partner
  };

  server = createHostingServer({
    sharedTlsLab: settings
  });

  server.on("connection", socket => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });

  server.listen(0, "127.0.0.1");

  await once(server, "listening");

  port = server.address().port;
});

after(async () => {
  try {
    if (server?.listening) {
      const closed = once(server, "close");

      server.close();

      for (const socket of sockets) {
        socket.destroy();
      }

      await closed;
    }
  } finally {
    if (root) {
      rmSync(root, { recursive: true, force: true });
    }
  }
});

function fetchSite(target, options = {}) {
  const listenerPort = options.port ?? port;
  const hostname = target === "agentshield"
    ? "agentshield.test"
    : "servicedesk.test";

  const certificate = target === "agentshield"
    ? agent.cert
    : partner.cert;

  return new Promise((resolve, reject) => {
    const req = request({
      hostname: "127.0.0.1",
      port: listenerPort,
      servername: options.servername ?? hostname,
      path: options.path ?? "/",
      method: options.method ?? "GET",
      headers: {
        Host: `${hostname}:${listenerPort}`,
        ...options.headers
      },
      ca: options.ca ?? certificate,
      rejectUnauthorized: true,
      checkServerIdentity: (_, cert) =>
        checkServerIdentity(hostname, cert),
      agent: false
    }, res => {
      const chunks = [];

      res.on("data", chunk => chunks.push(chunk));
      res.on("error", reject);

      res.on("end", () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString("utf8"),
        authorized: res.socket.authorized
      }));
    });

    req.on("error", reject);

    req.setTimeout(5000, () => {
      req.destroy(new Error("HTTPS request timed out"));
    });

    req.end();
  });
}

test("shared HTTPS listener remains on loopback", () => {
  assert.equal(server.address().address, "127.0.0.1");
});

test("AgentShield delivers its independent website", async () => {
  const result = await fetchSite("agentshield");

  assert.equal(result.status, 200);
  assert.equal(result.authorized, true);
  assert.match(result.body, /AgentShield isolated website/);
  assert.doesNotMatch(result.body, /ServiceDesk/);
});

test("ServiceDesk delivers its independent website", async () => {
  const result = await fetchSite("servicedesk");

  assert.equal(result.status, 200);
  assert.equal(result.authorized, true);
  assert.match(result.body, /ServiceDesk isolated website/);
  assert.doesNotMatch(result.body, /AgentShield/);
});

test("website assets remain isolated across origins", async () => {
  const cases = [
    ["agentshield", "/agent-only.js", 200],
    ["agentshield", "/partner-only.js", 404],
    ["servicedesk", "/partner-only.js", 200],
    ["servicedesk", "/agent-only.js", 404]
  ];

  for (const [target, path, status] of cases) {
    const result = await fetchSite(target, { path });
    assert.equal(result.status, status);
  }
});

test("AgentShield does not expose inbound bridge actions", async () => {
  const result = await fetchSite("agentshield", {
    path: "/bridge/bridge-actions.js"
  });

  assert.equal(result.status, 404);
});

test("ServiceDesk delivers approved bridge resources", async () => {
  const result = await fetchSite("servicedesk", {
    path: "/bridge/bridge-actions.js"
  });

  assert.equal(result.status, 200);
  assert.match(result.body, /approved/);
});

test("partner bridge permits exact configured caller", async () => {
  const origin = `https://agentshield.test:${port}`;

  const result = await fetchSite("servicedesk", {
    path: "/bridge/action-bridge.html",
    headers: { Origin: origin }
  });

  assert.equal(result.status, 200);
  assert.equal(
    result.headers["access-control-allow-origin"],
    origin
  );
  assert.equal(
    result.headers["content-security-policy"],
    `frame-ancestors ${origin}`
  );
  assert.equal(result.headers["x-frame-options"], undefined);
  assert.equal(result.headers.vary, "Origin");
});

test("partner withholds CORS from unauthorized callers", async () => {
  const result = await fetchSite("servicedesk", {
    path: "/bridge/action-bridge.html",
    headers: { Origin: "https://untrusted.test" }
  });

  assert.equal(result.status, 200);

  assert.equal(
    result.headers["access-control-allow-origin"],
    undefined
  );
});

test("ordinary pages deny framing on both origins", async () => {
  for (const target of ["agentshield", "servicedesk"]) {
    const result = await fetchSite(target);

    assert.equal(result.headers["x-frame-options"], "DENY");
    assert.equal(
      result.headers["content-security-policy"],
      "frame-ancestors 'none'"
    );
  }
});

test("rejects cross-origin HTTP Host claims", async () => {
  const result = await fetchSite("agentshield", {
    headers: { Host: `servicedesk.test:${port}` }
  });

  assert.equal(result.status, 400);
  assert.equal(JSON.parse(result.body).error, "INVALID_HOST");
});

test("forwarded host cannot override website selection", async () => {
  const result = await fetchSite("agentshield", {
    headers: {
      "X-Forwarded-Host": `servicedesk.test:${port}`
    }
  });

  assert.equal(result.status, 200);
  assert.match(result.body, /AgentShield isolated website/);
});

test("both origins preserve health endpoints", async () => {
  for (const target of ["agentshield", "servicedesk"]) {
    const result = await fetchSite(target, {
      path: "/healthz"
    });

    assert.equal(result.status, 200);
    assert.equal(JSON.parse(result.body).status, "healthy");
  }
});

test("HEAD preserves headers without returning content", async () => {
  const result = await fetchSite("agentshield", {
    method: "HEAD"
  });

  assert.equal(result.status, 200);
  assert.equal(result.body, "");
  assert.ok(Number(result.headers["content-length"]) > 0);
});

test("rejects unsupported HTTP methods", async () => {
  const result = await fetchSite("servicedesk", {
    method: "POST",
    headers: { "Content-Length": "0" }
  });

  assert.equal(result.status, 405);
});

test("rejects missing SNI on integrated listener", async () => {
  await assert.rejects(fetchSite("agentshield", {
    servername: ""
  }), error => ["ECONNRESET", "EPIPE"].includes(error.code));
});

test("rejects conflicting hosting modes", () => {
  assert.throws(() => createHostingServer({
    sharedTlsLab: settings,
    tlsCredentials: agent
  }), /Invalid shared TLS laboratory configuration/);
});

test("rejects identical website directories", () => {
  assert.throws(() => createHostingServer({
    sharedTlsLab: {
      ...settings,
      serviceDeskDirectory: settings.agentShieldDirectory
    }
  }), /Independent website directories required/);
});


test("rejects physical directory aliases", () => {
  assert.throws(() => createHostingServer({
    sharedTlsLab: {
      ...settings,
      serviceDeskDirectory:
        settings.agentShieldDirectory + "/."
    }
  }), /Overlapping website directories/);
});

test("rejects nested website directories", () => {
  assert.throws(() => createHostingServer({
    sharedTlsLab: {
      ...settings,
      serviceDeskDirectory: join(
        settings.agentShieldDirectory,
        "bridge"
      )
    }
  }), /Overlapping website directories/);
});

async function withLimitedServer(options, operation) {
  const instance = createHostingServer({
    ...options,
    sharedTlsLab: settings
  });

  const active = new Set();

  instance.on("connection", socket => {
    active.add(socket);
    socket.once("close", () => active.delete(socket));
  });

  try {
    instance.listen(0, "127.0.0.1");
    await once(instance, "listening");

    await operation(instance.address().port, instance);
  } finally {
    if (instance.listening) {
      const closed = once(instance, "close");
      instance.close();

      for (const socket of active) {
        socket.destroy();
      }

      await closed;
    }
  }
}

test("both websites share the per-IP request budget", async () => {
  await withLimitedServer({
    rateLimit: {
      capacity: 2,
      refillPerSecond: 1,
      globalCapacity: 20,
      globalRefillPerSecond: 1,
      clock: () => 0
    }
  }, async port => {
    assert.equal(
      (await fetchSite("agentshield", { port })).status,
      200
    );

    assert.equal(
      (await fetchSite("servicedesk", { port })).status,
      200
    );

    const blocked = await fetchSite("agentshield", {
      port,
      headers: { "X-Forwarded-For": "192.0.2.10" }
    });

    assert.equal(blocked.status, 429);
    assert.equal(blocked.headers["retry-after"], "1");
    assert.equal(
      JSON.parse(blocked.body).error,
      "RATE_LIMIT_EXCEEDED"
    );
  });
});

test("both websites consume the global request budget", async () => {
  await withLimitedServer({
    rateLimit: {
      capacity: 10,
      refillPerSecond: 1,
      globalCapacity: 2,
      globalRefillPerSecond: 1,
      clock: () => 0
    }
  }, async port => {
    assert.equal(
      (await fetchSite("servicedesk", { port })).status,
      200
    );

    assert.equal(
      (await fetchSite("agentshield", { port })).status,
      200
    );

    assert.equal(
      (await fetchSite("servicedesk", { port })).status,
      429
    );
  });
});

async function exerciseConnectionLimit(encrypted) {
  const { connect: tcpConnect } = await import("node:net");
  const { connect: tlsConnect } = await import("node:tls");

  await withLimitedServer({
    connectionLimits: {
      maxConnections: 4,
      maxPerIp: 1
    }
  }, async (port, instance) => {
    const accepted = once(instance, "connection");

    const held = encrypted
      ? tlsConnect({
          host: "127.0.0.1",
          port,
          servername: "agentshield.test",
          ca: agent.cert,
          rejectUnauthorized: true
        })
      : tcpConnect({
          host: "127.0.0.1",
          port
        });

    held.on("error", () => {});

    const ready = once(
      held,
      encrypted ? "secureConnect" : "connect"
    );

    try {
      const [[raw]] = await Promise.all([
        accepted,
        ready
      ]);

      if (encrypted) {
        assert.equal(held.authorized, true);
      }

      try {
        await assert.rejects(
          fetchSite("servicedesk", { port }),
          error => ["ECONNRESET", "EPIPE"].includes(error.code)
        );
      } finally {
        const released = once(raw, "close");
        held.destroy();
        await released;
      }

      const recovered = await fetchSite("servicedesk", {
        port
      });

      assert.equal(recovered.status, 200);
    } finally {
      held.destroy();
    }
  });
}

test("established TLS connections share capacity and recover", {
  timeout: 10000
}, async () => {
  await exerciseConnectionLimit(true);
});

test("pending TLS handshakes share capacity and recover", {
  timeout: 10000
}, async () => {
  await exerciseConnectionLimit(false);
});

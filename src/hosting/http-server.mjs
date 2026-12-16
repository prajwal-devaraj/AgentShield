import { createServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { X509Certificate, createPrivateKey } from "node:crypto";
import { createRateLimiter } from "./rate-limiter.mjs";
import { tlsLabConfig } from "../product/deployment-config.mjs";
import { createConnectionGuard } from "./connection-guard.mjs";
import {
  createStaticStore,
  resolveStaticRequestPath
} from "./static-store.mjs";

export const HOSTING_VERSION = "0.5.0";
export const MAX_REQUEST_HEADERS = 50;

function validateRequest(request, labOrigin) {
  const raw = request.rawHeaders;

  if (raw.length / 2 > MAX_REQUEST_HEADERS) {
    return { status: 431, error: "TOO_MANY_HEADERS" };
  }

  const hosts = [];
  const lengths = [];

  let transferEncoding = false;
  let expectation = false;

  for (let i = 0; i < raw.length; i += 2) {
    const name = raw[i].toLowerCase();
    const value = raw[i + 1];

    if (name === "host") hosts.push(value);
    if (name === "content-length") lengths.push(value);
    if (name === "transfer-encoding") transferEncoding = true;
    if (name === "expect") expectation = true;
  }

  const expectedHost = labOrigin === null
    ? `127.0.0.1:${request.socket.localPort}`
    : labOrigin.host;

  if (
    labOrigin !== null &&
    (
      request.socket.encrypted !== true ||
      request.socket.servername !== labOrigin.hostname ||
      request.socket.localPort !== Number(labOrigin.port)
    )
  ) {
    return { status: 400, error: "INVALID_TLS_AUTHORITY" };
  }

  if (
    request.socket.localAddress !== "127.0.0.1" ||
    hosts.length !== 1 ||
    hosts[0] !== expectedHost
  ) {
    return { status: 400, error: "INVALID_HOST" };
  }

  if (expectation) {
    return { status: 417, error: "EXPECTATION_NOT_SUPPORTED" };
  }

  if (
    transferEncoding ||
    lengths.length > 1 ||
    (lengths.length === 1 && lengths[0] !== "0")
  ) {
    return { status: 400, error: "REQUEST_BODY_NOT_ALLOWED" };
  }

  return null;
}

function respond(request, response, status, payload) {
  const body = Buffer.from(JSON.stringify(payload), "utf8");

  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": body.length,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer"
  });

  response.end(
    request.method === "HEAD" ? undefined : body
  );
}

function serveAsset(request, response, asset, bridgeCallerOrigin) {
  const bridge =
    request.url === "/bridge/action-bridge.html" &&
    bridgeCallerOrigin !== null;

  const headers = {
    "Content-Type": asset.contentType,
    "Content-Length": asset.body.length,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": bridge
      ? `frame-ancestors ${bridgeCallerOrigin}`
      : "frame-ancestors 'none'"
  };

  if (!bridge) {
    headers["X-Frame-Options"] = "DENY";
  }

  if (bridgeCallerOrigin !== null) {
    headers["Vary"] = "Origin";

    if (request.headers.origin === bridgeCallerOrigin) {
      headers["Access-Control-Allow-Origin"] =
        bridgeCallerOrigin;
    }
  }

  response.writeHead(200, headers);

  response.end(
    request.method === "HEAD" ? undefined : asset.body
  );
}

export function createHostingServer({
  staticDirectory = null,
  bridgeCallerOrigin = null,
  rateLimit = {},
  connectionLimits = {},
  idleTimeoutMs = 10000,
  maxConnectionLifetimeMs = 60000,
  tlsCredentials = null,
  tlsLabService = null
} = {}) {
  let labOrigin = null;

  if (tlsLabService !== null) {
    if (
      !["agentshield", "servicedesk"].includes(tlsLabService) ||
      tlsCredentials === null ||
      bridgeCallerOrigin !== null
    ) {
      throw new TypeError("Invalid TLS laboratory service");
    }

    labOrigin = new URL(
      tlsLabService === "agentshield"
        ? tlsLabConfig.agentShieldOrigin
        : tlsLabConfig.serviceDeskOrigin
    );
  }

  if (
    bridgeCallerOrigin !== null &&
    ![
      "http://127.0.0.1:8093",
      "http://127.0.0.1:8094"
    ].includes(bridgeCallerOrigin)
  ) {
    throw new Error("Invalid development bridge origin");
  }

  const store = staticDirectory === null
    ? null
    : createStaticStore(staticDirectory);

  if (
    !Number.isSafeInteger(idleTimeoutMs) ||
    idleTimeoutMs < 100 ||
    idleTimeoutMs > 120000 ||
    !Number.isSafeInteger(maxConnectionLifetimeMs) ||
    maxConnectionLifetimeMs < 100 ||
    maxConnectionLifetimeMs > 3600000
  ) {
    throw new TypeError("Invalid connection timeout configuration");
  }

  let tlsOptions = {};

  if (tlsCredentials !== null) {
    if (
      typeof tlsCredentials !== "object" ||
      !Buffer.isBuffer(tlsCredentials.key) ||
      !Buffer.isBuffer(tlsCredentials.cert) ||
      bridgeCallerOrigin !== null
    ) {
      throw new TypeError("Invalid local TLS configuration");
    }

    const key = Buffer.from(tlsCredentials.key);
    const cert = Buffer.from(tlsCredentials.cert);

    const certificate = new X509Certificate(cert);
    const privateKey = createPrivateKey(key);

    const identityMatches = labOrigin === null
      ? certificate.checkIP("127.0.0.1") === "127.0.0.1"
      : certificate.checkHost(labOrigin.hostname, {
          subject: "never",
          wildcards: false
        }) === labOrigin.hostname &&
        certificate.checkHost(
          tlsLabService === "agentshield"
            ? "servicedesk.test"
            : "agentshield.test"
        ) === undefined;

    if (
      !certificate.checkPrivateKey(privateKey) ||
      !identityMatches ||
      certificate.ca ||
      Date.parse(certificate.validFrom) > Date.now() ||
      Date.parse(certificate.validTo) <= Date.now()
    ) {
      throw new Error("Invalid local TLS certificate");
    }

    tlsOptions = {
      key,
      cert,
      minVersion: "TLSv1.2",
      maxVersion: "TLSv1.3",
      handshakeTimeout: 5000,
      ALPNProtocols: ["http/1.1"]
    };
  }

  if (tlsLabService === "servicedesk") {
    bridgeCallerOrigin = tlsLabConfig.agentShieldOrigin;
  }

  const connectionGuard = createConnectionGuard(connectionLimits);
  const limiter = createRateLimiter(rateLimit);
  const rejectedSockets = new WeakSet();

  function rejectRequest(request, response, status, error) {
    if (rejectedSockets.has(request.socket)) return;

    rejectedSockets.add(request.socket);
    response.shouldKeepAlive = false;
    response.setHeader("Connection", "close");

    return respond(request, response, status, { error });
  }

  function admitRequest(request, response) {
    if (
      rejectedSockets.has(request.socket) ||
      request.socket.destroyed
    ) {
      return false;
    }

    const decision = limiter.consume(
      request.socket.remoteAddress
    );

    if (!decision.allowed) {
      response.setHeader(
        "Retry-After",
        String(decision.retryAfter)
      );

      rejectRequest(
        request,
        response,
        429,
        "RATE_LIMIT_EXCEEDED"
      );

      return false;
    }

    return true;
  }

  const createTransportServer = tlsCredentials === null
    ? createServer
    : createHttpsServer;

  const server = createTransportServer({
    ...tlsOptions,
    maxHeaderSize: 8192,
    requestTimeout: 10000,
    headersTimeout: 5000,
    keepAliveTimeout: 5000,
    connectionsCheckingInterval: 1000
  }, (request, response) => {
    if (!admitRequest(request, response)) return;

    const rejection = validateRequest(request, labOrigin);

    if (rejection !== null) {
      return rejectRequest(
        request,
        response,
        rejection.status,
        rejection.error
      );
    }

    if (!["GET", "HEAD"].includes(request.method)) {
      response.setHeader("Allow", "GET, HEAD");

      return rejectRequest(
        request,
        response,
        405,
        "METHOD_NOT_ALLOWED"
      );
    }

    if (request.url === "/healthz") {
      return respond(request, response, 200, {
        service: "AgentShield Hosting Engine",
        status: "healthy",
        version: HOSTING_VERSION
      });
    }

    if (store !== null) {
      const asset = store.lookup(
        resolveStaticRequestPath(request.url)
      );

      if (asset !== null) {
        return serveAsset(
          request,
          response,
          asset,
          bridgeCallerOrigin
        );
      }

      return respond(request, response, 404, {
        error: "NOT_FOUND"
      });
    }

    if (request.url === "/") {
      return respond(request, response, 200, {
        product: "AgentShield",
        engine: "Native Hosting Engine",
        mode: "development",
        status: "running"
      });
    }

    return respond(request, response, 404, {
      error: "NOT_FOUND"
    });
  });

  server.on("checkContinue", (request, response) => {
    if (!admitRequest(request, response)) return;

    rejectRequest(
      request, response, 417, "EXPECTATION_NOT_SUPPORTED"
    );
  });

  server.on("checkExpectation", (request, response) => {
    if (!admitRequest(request, response)) return;

    rejectRequest(
      request, response, 417, "EXPECTATION_NOT_SUPPORTED"
    );
  });

  server.on("upgrade", (request, socket) => {
    socket.destroy();
  });

  server.on("connect", (request, socket) => {
    socket.destroy();
  });

  // Inspect all headers within the parser byte limit.
  server.maxHeadersCount = 0;
  server.maxRequestsPerSocket = 100;

  server.setTimeout(idleTimeoutMs, socket => {
    socket.destroy();
  });

  server.on("connection", socket => {
    if (
      labOrigin !== null &&
      (
        socket.localAddress !== "127.0.0.1" ||
        socket.localPort !== Number(labOrigin.port)
      )
    ) {
      socket.destroy();
      return;
    }

    const release = connectionGuard.acquire(
      socket.remoteAddress
    );

    if (!release) {
      socket.destroy();
      return;
    }

    const lifetime = setTimeout(() => {
      socket.destroy();
    }, maxConnectionLifetimeMs);

    lifetime.unref();

    socket.once("close", () => {
      clearTimeout(lifetime);
      release();
    });
  });

  return server;
}

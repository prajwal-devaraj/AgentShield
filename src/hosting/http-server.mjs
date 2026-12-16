import { createServer } from "node:http";
import {
  createStaticStore,
  resolveStaticRequestPath
} from "./static-store.mjs";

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
  bridgeCallerOrigin = null
} = {}) {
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

  const server = createServer({
    maxHeaderSize: 8192,
    requestTimeout: 10000,
    headersTimeout: 5000,
    keepAliveTimeout: 5000,
    connectionsCheckingInterval: 1000
  }, (request, response) => {
    if (!["GET", "HEAD"].includes(request.method)) {
      response.setHeader("Allow", "GET, HEAD");

      return respond(request, response, 405, {
        error: "METHOD_NOT_ALLOWED"
      });
    }

    if (request.url === "/healthz") {
      return respond(request, response, 200, {
        service: "AgentShield Hosting Engine",
        status: "healthy",
        version: "0.1.0"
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

  server.maxHeadersCount = 50;
  server.maxRequestsPerSocket = 100;

  return server;
}

import { createServer } from "node:http";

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

export function createHostingServer() {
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

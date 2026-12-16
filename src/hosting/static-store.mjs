import {
  readdirSync,
  readFileSync,
  lstatSync,
  realpathSync
} from "node:fs";

import {
  join,
  extname
} from "node:path";

const mimeTypes = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".wasm": "application/wasm",
  ".txt": "text/plain; charset=utf-8"
});

const limits = Object.freeze({
  files: 2048,
  fileBytes: 16 * 1024 * 1024,
  totalBytes: 64 * 1024 * 1024,
  depth: 16,
  entries: 8192
});

function validSegment(value) {
  return (
    typeof value === "string" &&
    /^[a-zA-Z0-9_-][a-zA-Z0-9._-]*$/.test(value) &&
    !value.endsWith(".")
  );
}

export function normalizeRequestPath(value) {
  if (
    typeof value !== "string" ||
    value.length > 2048 ||
    !value.startsWith("/")
  ) {
    return null;
  }

  if (value === "/") {
    return "/index.html";
  }

  const segments = value.slice(1).split("/");

  if (!segments.every((segment, index) =>
    validSegment(segment) ||
    (index === 0 && segment === ".well-known")
  )) {
    return null;
  }

  return "/" + segments.join("/");
}

export function resolveStaticRequestPath(target) {
  if (
    typeof target !== "string" ||
    target.length > 2048
  ) {
    return null;
  }

  const queryIndex = target.indexOf("?");

  if (queryIndex === -1) {
    return normalizeRequestPath(target);
  }

  const pathname = target.slice(0, queryIndex);
  const query = target.slice(queryIndex + 1);

  if (
    pathname !== "/" &&
    pathname !== "/index.html"
  ) {
    return null;
  }

  if (!/^utm_source=[a-zA-Z0-9._-]{1,64}$/.test(query)) {
    return null;
  }

  return normalizeRequestPath(pathname);
}

export function createStaticStore(directory) {
  const root = realpathSync(directory);

  if (!lstatSync(root).isDirectory()) {
    throw new Error("Invalid static root");
  }

  const assets = new Map();

  let totalBytes = 0;
  let inspectedEntries = 0;

  function scan(folder, prefix = "", depth = 0) {
    if (depth > limits.depth) {
      throw new Error("Static directory depth exceeded");
    }

    for (const entry of readdirSync(folder, {
      withFileTypes: true
    })) {
      inspectedEntries++;

      if (inspectedEntries > limits.entries) {
        throw new Error("Static directory entry limit exceeded");
      }

      const name = entry.name;

      if (
        !validSegment(name) &&
        !(depth === 0 && name === ".well-known")
      ) {
        continue;
      }

      const fullPath = join(folder, name);
      const route = prefix + "/" + name;

      if (
        route === "/src/hosting" ||
        route === "/node_modules" ||
        route === "/tests"
      ) {
        continue;
      }

      const stat = lstatSync(fullPath);

      if (stat.isSymbolicLink()) {
        throw new Error("Symbolic links are not supported");
      }

      if (stat.isDirectory()) {
        scan(fullPath, route, depth + 1);
        continue;
      }

      if (!stat.isFile()) {
        continue;
      }

      const extension = extname(name).toLowerCase();

      if (!Object.hasOwn(mimeTypes, extension)) {
        continue;
      }

      if (
        assets.size >= limits.files ||
        stat.size > limits.fileBytes ||
        totalBytes + stat.size > limits.totalBytes
      ) {
        throw new Error("Static resource limit exceeded");
      }

      const body = readFileSync(fullPath);

      if (
        body.length > limits.fileBytes ||
        totalBytes + body.length > limits.totalBytes
      ) {
        throw new Error("Static resource limit exceeded");
      }

      totalBytes += body.length;

      assets.set(route, {
        body,
        contentType: mimeTypes[extension]
      });
    }
  }

  scan(root);

  if (!assets.has("/index.html")) {
    throw new Error("Static root requires index.html");
  }

  return Object.freeze({
    lookup(requestPath) {
      const path = normalizeRequestPath(requestPath);

      if (path === null) {
        return null;
      }

      const asset = assets.get(path);

      if (!asset) {
        return null;
      }

      return {
        contentType: asset.contentType,
        body: Buffer.from(asset.body)
      };
    },

    statistics() {
      return Object.freeze({
        files: assets.size,
        bytes: totalBytes
      });
    }
  });
}

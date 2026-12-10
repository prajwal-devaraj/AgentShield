import test from "node:test";
import assert from "node:assert/strict";
import {
  createActionAuthorizer
} from "../src/security/authorization.mjs";

const origin = "https://agents.example";

const rules = [
  {
    origin,
    action: "search_rooms",
    effect: "read"
  },
  {
    origin,
    action: "place_booking",
    effect: "write"
  }
];

const authorize = createActionAuthorizer(rules);

function request(action, destination = origin) {
  return { destination, action };
}

test("allows explicitly authorized read actions", () => {
  const result = authorize(request("search_rooms"));

  assert.equal(result.allowed, true);
  assert.equal(result.status, "ALLOW");
});

test("requires approval for state-changing actions", () => {
  const result = authorize(request("place_booking"));

  assert.equal(result.allowed, false);
  assert.equal(result.status, "REVIEW");
  assert.equal(result.reason, "APPROVAL_REQUIRED");
});

test("denies unauthorized peers", () => {
  const result = authorize(
    request("search_rooms", "https://external.example")
  );

  assert.equal(result.status, "DENY");
  assert.equal(result.reason, "ORIGIN_NOT_ALLOWED");
});

test("denies undeclared actions", () => {
  const result = authorize(request("delete_records"));

  assert.equal(result.reason, "ACTION_NOT_ALLOWED");
});

test("denies actions when policy is empty", () => {
  const empty = createActionAuthorizer();

  assert.equal(
    empty(request("search_rooms")).allowed,
    false
  );
});

test("denies insecure destinations", () => {
  const result = authorize(
    request("search_rooms", "http://agents.example")
  );

  assert.equal(result.reason, "INSECURE_PROTOCOL");
});

test("rejects destinations containing credentials", () => {
  const result = authorize(
    request("search_rooms", "https://user@agents.example")
  );

  assert.equal(result.reason, "EMBEDDED_CREDENTIALS");
});

test("rejects malformed action requests", () => {
  assert.equal(authorize(null).reason, "INVALID_REQUEST");
  assert.equal(authorize({}).reason, "INVALID_REQUEST");
});

test("ignores agent-supplied approval claims", () => {
  const result = authorize({
    ...request("place_booking"),
    approved: true,
    effect: "read"
  });

  assert.equal(result.allowed, false);
  assert.equal(result.status, "REVIEW");
});

test("isolates action permissions between origins", () => {
  const scoped = createActionAuthorizer([
    ...rules,
    {
      origin: "https://partner.example",
      action: "get_status",
      effect: "read"
    }
  ]);

  const result = scoped(
    request("search_rooms", "https://partner.example")
  );

  assert.equal(result.reason, "ACTION_NOT_ALLOWED");
});

test("rejects malformed authorization policies", () => {
  assert.throws(
    () => createActionAuthorizer(null),
    TypeError
  );
});

test("rejects invalid policy origins", () => {
  assert.throws(
    () => createActionAuthorizer([
      { ...rules[0], origin: origin + "/path" }
    ]),
    TypeError
  );
});

test("rejects unsupported action classifications", () => {
  assert.throws(
    () => createActionAuthorizer([
      { ...rules[0], effect: "unknown" }
    ]),
    TypeError
  );
});

test("rejects conflicting or duplicate rules", () => {
  assert.throws(
    () => createActionAuthorizer([
      rules[0],
      { ...rules[0], effect: "write" }
    ]),
    TypeError
  );
});

test("isolates permissions from later policy mutations", () => {
  const mutable = [{ ...rules[1] }];
  const scoped = createActionAuthorizer(mutable);

  mutable[0].effect = "read";

  assert.equal(
    scoped(request("place_booking")).status,
    "REVIEW"
  );
});

test("requires exact action name matching", () => {
  assert.equal(
    authorize(request("SEARCH_ROOMS")).allowed,
    false
  );

  assert.equal(
    authorize(request("search_rooms_extra")).allowed,
    false
  );
});

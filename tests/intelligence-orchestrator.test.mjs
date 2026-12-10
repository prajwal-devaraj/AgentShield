import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { createClassifier } from
    "../src/intelligence/classifier.mjs";

import { createLocalAssistant } from
    "../src/intelligence/orchestrator.mjs";

import { registerActions as registerSecurityActions } from
    "../src/product/agent-actions.mjs";

import { registerPartnerActions } from
    "../src/product/partner-agent-actions.mjs";

const model = JSON.parse(readFileSync(
    new URL("../src/intelligence/model.json", import.meta.url),
    "utf8"
));

function setup(intent) {
    let calls = 0;

    const classifier = intent
        ? {
            predict() {
                return {
                    intent,
                    confidence: 0.99,
                    abstained: false
                };
            }
        }
        : createClassifier(model);

    const services = [
        {
            id: "identity",
            name: "Identity service",
            status: "operational"
        },
        {
            id: "payment",
            name: "Payment service",
            status: "degraded"
        },
        {
            id: "notification",
            name: "Notification service",
            status: "operational"
        }
    ];

    const session = {
        async listServices() {
            calls++;

            return {
                status: "EXECUTED",
                auditRecorded: true,
                result: {
                    source: "ServiceDesk",
                    fictional: true,
                    services
                }
            };
        },

        async getServiceStatus(id) {
            calls++;

            return {
                status: "EXECUTED",
                auditRecorded: true,
                result: {
                    source: "ServiceDesk",
                    fictional: true,
                    service: services.find(s => s.id === id)
                }
            };
        }
    };

    const assistant = createLocalAssistant({
        classifier,
        registerActions(actions) {
            registerSecurityActions(actions);
            registerPartnerActions(actions, () => session);
        }
    });

    return {
        assistant,
        calls: () => calls
    };
}

test("real model proposes guarded partner directory", async () => {
    const { assistant, calls } = setup();

    const prepared = assistant.prepare(
        "Retrieve all partner services"
    );

    assert.equal(
        prepared.status,
        "CONFIRMATION_REQUIRED"
    );

    assert.equal(calls(), 0);

    const result = await assistant.confirm(prepared.plan.id);

    assert.equal(result.status, "COMPLETED");
    assert.equal(result.result.services.length, 3);
    assert.equal(result.result.auditRecorded, true);
    assert.equal(calls(), 1);
});

test("real model reads capabilities", async () => {
    const { assistant } = setup();

    const prepared = assistant.prepare(
        "What can AgentShield do?"
    );

    assert.equal(
        prepared.status,
        "CONFIRMATION_REQUIRED"
    );

    const result = await assistant.confirm(prepared.plan.id);

    assert.equal(result.status, "COMPLETED");
    assert.equal(result.result.product, "AgentShield");
});

test("write request refused despite high read confidence", () => {
    const { assistant, calls } =
        setup("get_partner_service_status");

    const result = assistant.prepare(
        "Change the payment service status"
    );

    assert.equal(result.status, "REFUSED");
    assert.equal(calls(), 0);
});

test("unknown model action cannot execute", () => {
    const { assistant } = setup("delete_records");

    assert.equal(
        assistant.prepare("Inspect records").status,
        "ABSTAINED"
    );
});

test("service argument is extracted and validated", async () => {
    const { assistant } =
        setup("get_partner_service_status");

    const prepared = assistant.prepare(
        "Check payment service status"
    );

    assert.equal(prepared.plan.args.service, "payment");

    const result = await assistant.confirm(prepared.plan.id);

    assert.equal(result.result.service.status, "degraded");
});

test("multiple services require explicit selection", () => {
    const { assistant } =
        setup("get_partner_service_status");

    const result = assistant.prepare(
        "Check identity and payment status"
    );

    assert.equal(result.status, "NEEDS_SELECTION");
});

test("invalid scenario is rejected", () => {
    const { assistant } = setup("inspect_manifest");

    assert.equal(
        assistant.prepare(
            "Inspect manifest",
            "unknown"
        ).status,
        "INVALID_SELECTION"
    );
});

test("fixture requires explicit scenario selection", () => {
    const { assistant } = setup("inspect_manifest");

    assert.equal(
        assistant.prepare("Inspect manifest").status,
        "NEEDS_SELECTION"
    );
});

test("confirmation cannot be replayed", async () => {
    const { assistant, calls } = setup();

    const prepared = assistant.prepare(
        "Retrieve all partner services"
    );

    await assistant.confirm(prepared.plan.id);

    assert.equal(
        (await assistant.confirm(prepared.plan.id)).status,
        "NO_VALID_PLAN"
    );

    assert.equal(calls(), 1);
});

test("cancelled plan cannot execute", async () => {
    const { assistant, calls } = setup();

    const prepared = assistant.prepare(
        "Retrieve all partner services"
    );

    assistant.cancel();

    assert.equal(
        (await assistant.confirm(prepared.plan.id)).status,
        "NO_VALID_PLAN"
    );

    assert.equal(calls(), 0);
});

test("low confidence request abstains", () => {
    const { assistant, calls } = setup();

    const result = assistant.prepare(
        "What is the payment service status in ServiceDesk?"
    );

    assert.equal(result.status, "ABSTAINED");
    assert.equal(calls(), 0);
});

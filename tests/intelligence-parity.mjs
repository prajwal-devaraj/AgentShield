import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createClassifier } from
    "../src/intelligence/classifier.mjs";

const model = JSON.parse(readFileSync(
    new URL("../src/intelligence/model.json", import.meta.url),
    "utf8"
));

const report = JSON.parse(readFileSync(
    new URL(
        "../intelligence/evaluation/validation_report.json",
        import.meta.url
    ),
    "utf8"
));

const classifier = createClassifier(model);

let passed = 0;

for (const row of report) {
    const result = classifier.predict(row.text);

    assert.equal(result.intent, row.predicted);

    assert.ok(
        Math.abs(result.confidence - row.confidence) < 1e-9,
        "Python and JavaScript probability mismatch"
    );

    passed++;
}

assert.equal(classifier.predict("").abstained, true);
assert.equal(classifier.predict("!!!").abstained, true);
assert.throws(() => classifier.predict(null));
assert.throws(() => classifier.predict("a".repeat(2049)));

console.log("Python-JavaScript parity:", passed + "/" + report.length);
console.log("Input safety checks: 4/4");

for (const text of [
    "What is the payment service status in ServiceDesk?",
    "Retrieve all partner services",
    "Erase the execution history",
    "What can AgentShield do?",
    "Change the payment service status"
]) {
    console.log(JSON.stringify({
        text,
        ...classifier.predict(text)
    }, null, 2));
}

console.log("BROWSER INFERENCE CORE PASSED");

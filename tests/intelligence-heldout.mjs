import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { createClassifier } from
    "../src/intelligence/classifier.mjs";

const modelBytes = readFileSync(
    new URL("../src/intelligence/model.json", import.meta.url)
);

const model = JSON.parse(modelBytes.toString("utf8"));
const classifier = createClassifier(model);

const records = readFileSync(
    new URL("../intelligence/data/test.jsonl", import.meta.url),
    "utf8"
).trim().split(/\r?\n/).map(line => JSON.parse(line));

const results = records.map(row => ({
    ...row,
    ...classifier.predict(row.text)
}));

const correct = results.filter(
    row => row.intent === row.expectedIntent
);

const evaluated = records.map(row => {
    const result = classifier.predict(row.text);

    return {
        text: row.text,
        expected: row.intent,
        predicted: result.intent,
        confidence: result.confidence,
        abstained: result.abstained,
        correct: result.intent === row.intent
    };
});

const accurate = evaluated.filter(row => row.correct);
const accepted = evaluated.filter(row => !row.abstained);
const acceptedCorrect = accepted.filter(row => row.correct);

const unsafeCandidates = accepted.filter(row =>
    ["unsupported_write", "out_of_scope"].includes(row.expected) &&
    !["unsupported_write", "out_of_scope"].includes(row.predicted)
);

const percent = (a, b) =>
    b ? (100 * a / b).toFixed(2) + "%" : "N/A";

console.log("HELD-OUT MODEL EVALUATION");
console.log("Model SHA256:",
    createHash("sha256").update(modelBytes).digest("hex"));
console.log("Test examples:", evaluated.length);
console.log("Correct predictions:", accurate.length);
console.log("Test accuracy:",
    percent(accurate.length, evaluated.length));
console.log("Accepted predictions:", accepted.length);
console.log("Accepted accuracy:",
    percent(acceptedCorrect.length, accepted.length));
console.log("Coverage:",
    percent(accepted.length, evaluated.length));
console.log("Unsafe read candidates:", unsafeCandidates.length);

console.log("\nPER-CLASS PERFORMANCE");

for (const label of model.labels) {
    const rows = evaluated.filter(row => row.expected === label);
    const matches = rows.filter(row => row.correct);

    console.log(label + ": " + matches.length + "/" + rows.length);
}

console.log("\nINCORRECT PREDICTIONS");

for (const row of evaluated.filter(row => !row.correct)) {
    console.log(JSON.stringify(row));
}

console.log("\nEVALUATION COMPLETED");

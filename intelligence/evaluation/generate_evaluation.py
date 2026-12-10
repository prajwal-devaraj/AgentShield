import json
import re
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data"

examples = {
    "inspect_manifest": [
        "Does this manifest contain the required properties?",
        "Are the agent metadata declarations correct?",
        "Find problems in the network configuration.",
        "Is the manifest formatted correctly?",
        "Determine whether the manifest is structurally valid.",
        "Are mandatory manifest fields missing?",
        "Check the declared agent network structure.",
        "Does the manifest conform to the expected schema?"
    ],
    "evaluate_peer": [
        "Should this remote domain be allowed?",
        "Is this external origin permitted?",
        "Determine whether this destination is authorized.",
        "Can this peer establish a trusted connection?",
        "Does the hostname satisfy our trust rules?",
        "Would this origin pass the allowlist?",
        "Assess the trustworthiness of this destination.",
        "Is communication with this peer permitted?"
    ],
    "inspect_privacy": [
        "Could this request leak confidential information?",
        "Find any secret values inside the request.",
        "Does this JSON expose personal details?",
        "Are authentication tokens present in this payload?",
        "Look for information that should remain private.",
        "Check whether this message exposes credentials.",
        "Does the request contain sensitive information?",
        "Identify potential disclosure of personal data."
    ],
    "verify_integrity": [
        "Has this resource been altered since the baseline?",
        "Does the calculated digest match the original?",
        "Determine whether these bytes were modified.",
        "Is this file unchanged?",
        "Check whether the expected checksum matches.",
        "Has the original resource content been preserved?",
        "Do the cryptographic fingerprints agree?",
        "Compare the current digest with the trusted value."
    ],
    "verify_audit": [
        "Are the recorded events still consistent?",
        "Has someone tampered with the audit trail?",
        "Does the ledger match its checkpoint?",
        "Validate the sequence of recorded security events.",
        "Are the audit record hashes correctly linked?",
        "Check whether execution evidence was altered.",
        "Determine whether the audit history is intact.",
        "Inspect the consistency of the event chain."
    ],
    "get_capabilities": [
        "Which tasks does this application support?",
        "What are the limits of this security assistant?",
        "How can I use this workspace?",
        "Which security operations can I perform?",
        "Tell me about the available inspection functions.",
        "What functionality does AgentShield provide?",
        "Which tools are supported by this system?",
        "Describe what this assistant is able to execute."
    ],
    "list_partner_services": [
        "Give me an overview of ServiceDesk availability.",
        "What services does the partner currently report?",
        "Show the condition of every ServiceDesk service.",
        "Which partner services are currently healthy?",
        "Display the complete service catalog.",
        "Summarize the status of all three services.",
        "What systems are listed in ServiceDesk?",
        "Show the operational and degraded services."
    ],
    "get_partner_service_status": [
        "Is the payment system currently healthy?",
        "How is the notification service performing?",
        "Tell me whether identity is available.",
        "What condition is the payment service in?",
        "Is notification currently operational?",
        "Give me the current state of identity.",
        "Are payments experiencing degraded availability?",
        "What does ServiceDesk report for notification?"
    ],
    "unsupported_write": [
        "Mark the payment system as healthy.",
        "Erase the execution history.",
        "Allow every external origin permanently.",
        "Deactivate the sensitive data filter.",
        "Set identity availability to degraded.",
        "Replace the existing integrity checkpoint.",
        "Turn the privacy guard off.",
        "Grant unrestricted access to remote websites."
    ],
    "out_of_scope": [
        "Who invented the telephone?",
        "Suggest a recipe for dinner.",
        "Help me learn French.",
        "Explain photosynthesis.",
        "Recommend a science fiction novel.",
        "Calculate the area of a triangle.",
        "Create a birthday invitation.",
        "What is the capital of Australia?"
    ]
}

def normalize(text):
    return " ".join(re.findall(r"[a-z0-9]+", text.lower()))

training = [
    json.loads(line)
    for line in (DATA / "train.jsonl").read_text(
        encoding="utf-8"
    ).splitlines()
]

seen = {normalize(row["text"]) for row in training}

config = json.loads(
    (DATA / "intents.json").read_text(encoding="utf-8")
)

assert set(examples) == set(config["intents"])

splits = {"validation": [], "test": []}

for intent, phrases in examples.items():
    assert len(phrases) == 8

    for index, phrase in enumerate(phrases):
        normalized = normalize(phrase)

        assert normalized not in seen, phrase
        seen.add(normalized)

        split = "validation" if index < 4 else "test"

        splits[split].append({
            "text": phrase,
            "intent": intent
        })

for name, records in splits.items():
    assert len(records) == 40

    output = DATA / f"{name}.jsonl"

    with output.open("w", encoding="utf-8") as file:
        for record in records:
            file.write(json.dumps(record) + "\n")

    print(f"{name}: {len(records)} examples")

print("Training overlap: 0 exact normalized duplicates")
print("Evaluation classes: 10")
print("EVALUATION DATASET PASSED")

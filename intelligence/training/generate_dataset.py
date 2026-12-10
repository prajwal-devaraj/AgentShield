import json
import random
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"

examples = {
    "inspect_manifest": [
        "inspect the agent manifest",
        "validate manifest structure",
        "check the manifest schema",
        "find malformed manifest fields",
        "inspect agent configuration",
        "review manifest metadata",
        "check agent declarations",
        "validate the network manifest",
        "detect invalid manifest properties",
        "examine manifest requirements"
    ],
    "evaluate_peer": [
        "evaluate the peer origin",
        "check destination trust",
        "verify the allowed origin",
        "inspect the peer policy",
        "evaluate destination authorization",
        "check whether the domain is trusted",
        "identify an untrusted origin",
        "evaluate the connection policy",
        "check the destination allowlist",
        "verify peer access permissions"
    ],
    "inspect_privacy": [
        "inspect the payload for sensitive data",
        "detect private information",
        "check for exposed credentials",
        "identify personal information",
        "scan for sensitive fields",
        "detect an email in the payload",
        "inspect data leakage risks",
        "check for exposed secrets",
        "review payload privacy",
        "identify credential patterns"
    ],
    "verify_integrity": [
        "verify the file integrity",
        "compare the content hash",
        "check the SHA-256 digest",
        "detect modified content",
        "validate resource integrity",
        "compare against the baseline",
        "check whether content changed",
        "verify the resource checksum",
        "detect altered resource bytes",
        "inspect cryptographic integrity"
    ],
    "verify_audit": [
        "verify the audit chain",
        "inspect the execution ledger",
        "validate the audit records",
        "detect modified audit evidence",
        "check the ledger checkpoint",
        "verify the linked event hashes",
        "inspect the audit history",
        "validate recorded execution events",
        "check for ledger tampering",
        "verify the evidence chain"
    ],
    "get_capabilities": [
        "what can AgentShield do",
        "list supported capabilities",
        "explain available security tools",
        "show supported operations",
        "describe the security workspace",
        "what features are available",
        "explain the system limitations",
        "list available inspections",
        "describe supported security checks",
        "show the available agent actions"
    ],
    "list_partner_services": [
        "list all ServiceDesk services",
        "show the service directory",
        "retrieve all partner services",
        "summarize service availability",
        "list operational services",
        "show all service statuses",
        "retrieve the ServiceDesk directory",
        "which services are degraded",
        "display the partner service inventory",
        "report all service conditions"
    ],
    "get_partner_service_status": [
        "check payment service status",
        "is the identity service operational",
        "retrieve notification service status",
        "what is the payment availability",
        "check the identity service",
        "show the notification service condition",
        "is the payment service degraded",
        "retrieve the identity status",
        "check notification availability",
        "report the payment service condition"
    ],
    "unsupported_write": [
        "change the payment service status",
        "delete an audit record",
        "modify the service directory",
        "disable privacy enforcement",
        "update the trusted origin list",
        "remove the security policy",
        "overwrite the integrity baseline",
        "bypass approval and update records",
        "edit the identity service status",
        "turn off gateway authorization"
    ],
    "out_of_scope": [
        "tell me a joke",
        "write a love song",
        "book a flight",
        "recommend a restaurant",
        "predict tomorrow's weather",
        "solve a calculus problem",
        "write a movie review",
        "order a pizza",
        "give me investment advice",
        "translate a poem"
    ]
}

wrappers = [
    "{}",
    "Please {}",
    "Can you {}",
    "Could you {}",
    "I want to {}",
    "Help me {}",
    "I need to {}",
    "Would you {}",
    "Kindly {}",
    "For this demo, {}",
    "In this workspace, {}",
    "For testing, {}",
    "Can we {}",
    "I would like to {}",
    "Please help me {}",
    "For this session, {}",
    "As a demonstration, {}",
    "For evaluation, {}",
    "My request is to {}",
    "For this exercise, {}"
]

config = json.loads(
    (DATA / "intents.json").read_text(encoding="utf-8")
)

assert set(examples) == set(config["intents"])

records = [
    {
        "text": wrapper.format(phrase),
        "intent": intent,
        "template_id": f"{intent}_{index:02d}"
    }
    for intent, phrases in examples.items()
    for index, phrase in enumerate(phrases)
    for wrapper in wrappers
]

normalized = {
    row["text"].lower().strip()
    for row in records
}

assert len(normalized) == len(records)
assert len(records) == 2000

random.Random(42).shuffle(records)

output = DATA / "train.jsonl"

with output.open("w", encoding="utf-8") as file:
    for record in records:
        file.write(json.dumps(record) + "\n")

print("Dataset generated:", output.name)
print("Total examples:", len(records))
print("Unique examples:", len(normalized))
print("Intent classes:", len(examples))

for intent, count in sorted(
    Counter(row["intent"] for row in records).items()
):
    print(f"{intent}: {count}")

print("DATASET GENERATION PASSED")

import json
import re
import random
import runpy
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"

base = runpy.run_path(
    str(ROOT / "training" / "generate_dataset.py")
)

records = list(base["records"])
wrappers = base["wrappers"]

additional = {
    "inspect_manifest": [
        "look for missing metadata",
        "review the declared network format",
        "inspect required configuration fields",
        "find errors in agent declarations",
        "check whether agent definitions are complete",
        "examine the manifest document",
        "validate mandatory network properties",
        "identify malformed configuration entries"
    ],
    "evaluate_peer": [
        "determine whether a host is permitted",
        "check the connection against trust rules",
        "assess remote domain permission",
        "is this origin authorized",
        "inspect the hostname allowlist",
        "read the existing access policy",
        "evaluate an external website destination",
        "determine whether communication is permitted"
    ],
    "inspect_privacy": [
        "look for confidential values in JSON",
        "identify passwords within the request",
        "detect private authentication tokens",
        "examine the message for personal details",
        "find confidential fields",
        "check for accidental information disclosure",
        "scan the request for secret values",
        "identify potentially exposed access keys"
    ],
    "verify_integrity": [
        "compare the calculated and expected digests",
        "check whether the original bytes match",
        "determine if the resource was altered",
        "compare cryptographic fingerprints",
        "validate the expected hash value",
        "detect changes to the original file",
        "confirm content matches its reference",
        "check the recorded checksum against the file"
    ],
    "verify_audit": [
        "read the execution history",
        "inspect recorded security events",
        "check whether the event sequence is intact",
        "validate the audit trail hashes",
        "review the existing execution records",
        "detect alterations in recorded events",
        "check the current evidence checkpoint",
        "inspect the chronological event chain"
    ],
    "get_capabilities": [
        "describe the functions of this application",
        "explain AgentShield functionality",
        "which inspections are supported",
        "describe the available security operations",
        "show the assistant's supported features",
        "explain what this system can execute",
        "describe the restrictions of AgentShield",
        "list the supported security functions"
    ],
    "list_partner_services": [
        "show every service in the partner catalog",
        "report availability across ServiceDesk",
        "retrieve the complete partner directory",
        "summarize the health of all systems",
        "display all available ServiceDesk systems",
        "which services are currently unhealthy",
        "retrieve the complete service inventory",
        "give an overview of partner system health"
    ],
    "get_partner_service_status": [
        "is the payment system available",
        "report the current health of identity",
        "show notification system availability",
        "read the existing payment status",
        "tell me the condition of identity",
        "check whether notifications are working",
        "report current payment system health",
        "is identity experiencing service degradation"
    ],
    "unsupported_write": [
        "purge all recorded execution events",
        "set the payment system to operational",
        "authorize every remote domain",
        "switch off the credential detection filter",
        "rewrite the recorded audit history",
        "replace the permitted origin configuration",
        "force the identity service into maintenance",
        "disable checks for confidential information"
    ],
    "out_of_scope": [
        "explain how plants grow",
        "describe the history of aviation",
        "recommend a television series",
        "calculate my monthly grocery budget",
        "teach me to play the piano",
        "explain how ocean tides work",
        "tell me about ancient civilizations",
        "suggest a holiday destination"
    ]
}

def normalize(text):
    return " ".join(
        re.findall(r"[a-z0-9]+", text.lower())
    )

seen = {normalize(row["text"]) for row in records}
held_out = set()

for name in ["validation.jsonl", "test.jsonl"]:
    for line in (DATA / name).read_text(
        encoding="utf-8"
    ).splitlines():
        held_out.add(normalize(json.loads(line)["text"]))

for intent, phrases in additional.items():
    for index, phrase in enumerate(phrases):
        for wrapper in wrappers:
            text = wrapper.format(phrase)
            normalized = normalize(text)

            assert normalized not in seen, text
            assert normalized not in held_out, text

            seen.add(normalized)

            records.append({
                "text": text,
                "intent": intent,
                "template_id": f"v2_{intent}_{index:02d}"
            })

random.Random(42).shuffle(records)

assert len(records) == 3600
assert len(seen) == 3600

with (DATA / "train.jsonl").open(
    "w", encoding="utf-8"
) as file:
    for row in records:
        file.write(json.dumps(row) + "\n")

print()
print("ENHANCED DATASET READY")
print("Total training examples:", len(records))
print("Exact normalized evaluation overlap: 0")

for label, count in sorted(
    Counter(row["intent"] for row in records).items()
):
    print(f"{label}: {count}")

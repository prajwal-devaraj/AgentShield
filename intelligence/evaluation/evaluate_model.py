import json
import math
import sys
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0, str(ROOT / "intelligence" / "training")
)

from features import encode

model = json.loads(
    (ROOT / "src/intelligence/model.json").read_text(
        encoding="utf-8"
    )
)

records = [
    json.loads(line)
    for line in (
        ROOT / "intelligence/data/validation.jsonl"
    ).read_text(encoding="utf-8").splitlines()
]

labels = model["labels"]
weights = model["weights"]
biases = model["biases"]
vocabulary = model["vocabulary"]

def predict(text):
    indices, scale = encode(text, vocabulary)

    logits = [
        biases[index] +
        sum(weights[index][i] for i in indices) * scale
        for index in range(len(labels))
    ]

    maximum = max(logits)
    values = [
        math.exp(value - maximum)
        for value in logits
    ]

    total = sum(values)

    ranked = sorted(
        [
            (labels[index], value / total)
            for index, value in enumerate(values)
        ],
        key=lambda item: item[1],
        reverse=True
    )

    return ranked[0][0], ranked[0][1]

results = []
correct_by_class = Counter()
total_by_class = Counter()

print("AgentShield Validation Diagnostics")
print("=" * 50)

for row in records:
    predicted, confidence = predict(row["text"])
    expected = row["intent"]
    correct = predicted == expected

    total_by_class[expected] += 1
    correct_by_class[expected] += int(correct)

    results.append({
        "text": row["text"],
        "expected": expected,
        "predicted": predicted,
        "confidence": confidence,
        "correct": correct
    })

    if not correct:
        print()
        print("MISCLASSIFICATION")
        print("Text:", row["text"])
        print("Expected:", expected)
        print("Predicted:", predicted)
        print(f"Confidence: {confidence:.2%}")

print()
print("PER-CLASS ACCURACY")

for label in labels:
    correct = correct_by_class[label]
    total = total_by_class[label]

    print(
        f"{label}: {correct}/{total} "
        f"({correct / total:.2%})"
    )

print()
print("CONFIDENCE THRESHOLD ANALYSIS")

for threshold in [0.50, 0.60, 0.70, 0.80, 0.90, 0.95]:
    accepted = [
        row for row in results
        if row["confidence"] >= threshold
    ]

    correct = sum(
        row["correct"] for row in accepted
    )

    accuracy = (
        correct / len(accepted)
        if accepted else None
    )

    coverage = len(accepted) / len(results)

    accuracy_text = (
        f"{accuracy:.2%}"
        if accuracy is not None else "N/A"
    )

    print(
        f"Threshold {threshold:.2f} | "
        f"Accepted {len(accepted)}/{len(results)} | "
        f"Accuracy {accuracy_text} | "
        f"Coverage {coverage:.2%}"
    )

output = ROOT / "intelligence/evaluation/validation_report.json"

output.write_text(
    json.dumps(results, indent=2),
    encoding="utf-8"
)

print()
print("Validation report exported")

import json
import math
import random
from pathlib import Path
from collections import Counter

from features import extract_features, encode

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "intelligence" / "data"

SEED = 42
EPOCHS = 30
LEARNING_RATE = 0.15

def load_records(name):
    return [
        json.loads(line)
        for line in (DATA / name).read_text(
            encoding="utf-8"
        ).splitlines()
    ]

config = json.loads(
    (DATA / "intents.json").read_text(encoding="utf-8")
)

labels = config["intents"]
label_index = {
    label: index
    for index, label in enumerate(labels)
}

training = load_records("train.jsonl")
validation = load_records("validation.jsonl")

frequency = Counter()

for row in training:
    frequency.update(extract_features(row["text"]))

vocabulary = {
    feature: index
    for index, feature in enumerate(sorted(
        feature for feature, count in frequency.items()
        if count >= 2
    ))
}

class_count = len(labels)
feature_count = len(vocabulary)

weights = [
    [0.0] * feature_count
    for _ in labels
]

biases = [0.0] * class_count

def predict(indices, scale):
    logits = [
        biases[index] +
        sum(weights[index][feature] for feature in indices) * scale
        for index in range(class_count)
    ]

    maximum = max(logits)

    exponentials = [
        math.exp(value - maximum)
        for value in logits
    ]

    total = sum(exponentials)

    return [
        value / total
        for value in exponentials
    ]

def prepare(records):
    return [
        (
            *encode(row["text"], vocabulary),
            label_index[row["intent"]]
        )
        for row in records
    ]

train_data = prepare(training)
validation_data = prepare(validation)

def evaluate(records):
    correct = 0
    loss = 0.0

    for indices, scale, target in records:
        probabilities = predict(indices, scale)

        predicted = max(
            range(class_count),
            key=probabilities.__getitem__
        )

        correct += int(predicted == target)

        loss -= math.log(
            max(probabilities[target], 1e-15)
        )

    return {
        "accuracy": correct / len(records),
        "loss": loss / len(records),
        "correct": correct,
        "total": len(records)
    }

rng = random.Random(SEED)

print("AgentShield Intelligence Engine")
print("Architecture: sparse softmax classifier")
print("Training examples:", len(train_data))
print("Validation examples:", len(validation_data))
print("Vocabulary size:", feature_count)
print("Trainable parameters:",
      class_count * (feature_count + 1))

for epoch in range(1, EPOCHS + 1):
    rng.shuffle(train_data)

    rate = LEARNING_RATE / (
        1.0 + 0.05 * (epoch - 1)
    )

    for indices, scale, target in train_data:
        probabilities = predict(indices, scale)

        for index in range(class_count):
            error = (
                probabilities[index] -
                float(index == target)
            )

            biases[index] -= rate * error

            adjustment = rate * error * scale

            for feature in indices:
                weights[index][feature] -= adjustment

    if epoch == 1 or epoch % 5 == 0:
        train_metrics = evaluate(train_data)
        val_metrics = evaluate(validation_data)

        print(
            f"Epoch {epoch:02d}/{EPOCHS} | "
            f"Train accuracy: {train_metrics['accuracy']:.2%} | "
            f"Validation accuracy: {val_metrics['accuracy']:.2%} | "
            f"Loss: {train_metrics['loss']:.4f}"
        )

metrics = evaluate(validation_data)

model = {
    "version": 1,
    "architecture": "sparse-softmax",
    "featureVersion": 1,
    "labels": labels,
    "vocabulary": vocabulary,
    "weights": weights,
    "biases": biases,
    "training": {
        "seed": SEED,
        "epochs": EPOCHS,
        "examples": len(training)
    },
    "validation": metrics
}

output = ROOT / "src" / "intelligence" / "model.json"

output.write_text(
    json.dumps(model, separators=(",", ":"), allow_nan=False),
    encoding="utf-8"
)

print()
print("Validation results:")
print(json.dumps(metrics, indent=2))
print("Model exported:", output)
print("Model size:", output.stat().st_size, "bytes")
print("TRAINING COMPLETED")

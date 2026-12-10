import re
import math

def tokenize(text):
    return re.findall(r"[a-z0-9]+", text.lower())

def extract_features(text):
    tokens = tokenize(text)
    features = set()

    for token in tokens:
        features.add("w:" + token)

        padded = "^" + token + "$"

        for index in range(len(padded) - 2):
            features.add(
                "c:" + padded[index:index + 3]
            )

    for first, second in zip(tokens, tokens[1:]):
        features.add("b:" + first + "_" + second)

    return sorted(features)

def encode(text, vocabulary):
    indices = [
        vocabulary[feature]
        for feature in extract_features(text)
        if feature in vocabulary
    ]

    scale = 1.0 / math.sqrt(max(1, len(indices)))

    return indices, scale

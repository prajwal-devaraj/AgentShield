export function extractFeatures(text) {
    if (typeof text !== "string") {
        throw new TypeError("Text input required");
    }

    if (text.length > 2048) {
        throw new RangeError("Input exceeds limit");
    }

    const tokens = text.toLowerCase()
        .match(/[a-z0-9]+/g) ?? [];

    const features = new Set();

    for (const token of tokens) {
        features.add("w:" + token);

        const padded = "^" + token + "$";

        for (let i = 0; i < padded.length - 2; i++) {
            features.add("c:" + padded.slice(i, i + 3));
        }
    }

    for (let i = 0; i < tokens.length - 1; i++) {
        features.add(
            "b:" + tokens[i] + "_" + tokens[i + 1]
        );
    }

    return [...features].sort();
}

export function createClassifier(model) {
    if (
        model.version !== 1 ||
        model.featureVersion !== 1 ||
        model.architecture !== "sparse-softmax"
    ) {
        throw new Error("Unsupported model format");
    }

    const { labels, vocabulary, weights, biases } = model;
    const size = Object.keys(vocabulary).length;

    if (
        labels.length !== 10 ||
        new Set(labels).size !== labels.length ||
        weights.length !== labels.length ||
        biases.length !== labels.length ||
        !biases.every(Number.isFinite) ||
        !weights.every(row =>
            row.length === size &&
            row.every(Number.isFinite)
        )
    ) {
        throw new Error("Invalid model dimensions");
    }

    const indices = Object.values(vocabulary);

    if (
        new Set(indices).size !== size ||
        !indices.every(i =>
            Number.isInteger(i) && i >= 0 && i < size
        )
    ) {
        throw new Error("Invalid vocabulary");
    }

    return Object.freeze({
        predict(text) {
            const features = extractFeatures(text);

            const known = features
                .filter(f => Object.hasOwn(vocabulary, f))
                .map(f => vocabulary[f]);

            if (known.length === 0) {
                return {
                    intent: null,
                    confidence: 0,
                    margin: 0,
                    abstained: true
                };
            }

            const scale = 1 / Math.sqrt(known.length);

            const logits = weights.map((row, index) =>
                biases[index] +
                known.reduce((sum, i) => sum + row[i], 0)
                * scale
            );

            const maximum = Math.max(...logits);

            const values = logits.map(
                value => Math.exp(value - maximum)
            );

            const total = values.reduce(
                (sum, value) => sum + value, 0
            );

            const ranked = values.map((value, index) => ({
                intent: labels[index],
                confidence: value / total
            })).sort((a, b) => b.confidence - a.confidence);

            const confidence = ranked[0].confidence;
            const margin = confidence - ranked[1].confidence;

            return {
                intent: ranked[0].intent,
                confidence,
                margin,
                abstained: confidence < 0.95
            };
        }
    });
}

import argparse
from collections import Counter

from pymongo import MongoClient
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline


MONGO_URI = "mongodb://localhost:27017"
MONGO_DB = "attacks"
MONGO_COLLECTION = "webattack_dataset_5000_v2"


def load_classifier(collection=MONGO_COLLECTION):
    with MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000) as client:
        documents = list(
            client[MONGO_DB][collection].find(
                {}, {"payload": 1, "attack_type": 1, "sub_attack_type": 1}
            )
        )

    if not documents:
        raise ValueError(
            f"No documents found in {MONGO_DB}.{collection}."
        )

    payloads = []
    labels = []
    attack_counts = Counter()
    subtype_counts = Counter()
    for document in documents:
        payload = document.get("payload")
        attack_type = document.get("attack_type")
        sub_attack_type = document.get("sub_attack_type")
        if not isinstance(payload, str) or not payload.strip():
            raise ValueError(
                f"Document {document.get('_id')} has no non-empty string payload."
            )
        if not isinstance(attack_type, str) or not attack_type.strip():
            raise ValueError(
                f"Document {document.get('_id')} has no non-empty attack_type."
            )
        if not isinstance(sub_attack_type, str) or not sub_attack_type.strip():
            raise ValueError(
                f"Document {document.get('_id')} has no non-empty sub_attack_type."
            )
        payloads.append(payload)
        attack_type = attack_type.strip().upper()
        sub_attack_type = sub_attack_type.strip().upper()
        labels.append(f"{attack_type}/{sub_attack_type}")
        attack_counts[attack_type] += 1
        subtype_counts[sub_attack_type] += 1

    label_counts = Counter(labels)
    if len(label_counts) < 2:
        raise ValueError(
            "Need at least two different attack/subtype combinations to train a classifier."
        )
    if len(payloads) < 5 or min(label_counts.values()) < 2:
        raise ValueError(
            "Need at least five documents and two examples of each attack/subtype "
            "to create a stratified train/test split."
        )

    x_train, x_test, y_train, y_test = train_test_split(
        payloads, labels, test_size=0.25, random_state=42, stratify=labels
    )

    model = make_pipeline(
        TfidfVectorizer(analyzer="char", ngram_range=(2, 5)),
        LogisticRegression(max_iter=1000, class_weight="balanced"),
    )
    model.fit(x_train, y_train)
    predictions = model.predict(x_test)

    return model, {
        "payload_count": len(payloads),
        "attack_counts": dict(sorted(attack_counts.items())),
        "subtype_counts": dict(sorted(subtype_counts.items())),
        "label_counts": dict(sorted(label_counts.items())),
        "holdout_accuracy": accuracy_score(y_test, predictions),
    }


def predict_payload(model, payload):
    prediction = model.predict([payload])[0]
    attack_type, sub_attack_type = prediction.split("/", 1)
    probabilities = model.predict_proba([payload])[0]
    highest_probability = float(max(probabilities))
    return {
        "attack_type": attack_type,
        "sub_attack_type": sub_attack_type,
        "confidence": highest_probability,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Train a payload attack classifier with attack subtypes."
    )
    parser.add_argument(
        "--collection",
        default=MONGO_COLLECTION,
        help=f"MongoDB collection to use (default: {MONGO_COLLECTION})",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="enter payloads after training and get predicted attack types/subtypes",
    )
    args = parser.parse_args()

    model, statistics = load_classifier(args.collection)

    # Rebuild the holdout report for the command-line training view.
    with MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000) as client:
        documents = list(
            client[MONGO_DB][args.collection].find(
                {}, {"payload": 1, "attack_type": 1, "sub_attack_type": 1}
            )
        )
    payloads = []
    labels = []
    for document in documents:
        payloads.append(document["payload"])
        labels.append(
            f"{document['attack_type'].strip().upper()}/"
            f"{document['sub_attack_type'].strip().upper()}"
        )
    x_train, x_test, y_train, y_test = train_test_split(
        payloads, labels, test_size=0.25, random_state=42, stratify=labels
    )
    predictions = model.predict(x_test)
    classes = sorted(statistics["label_counts"])

    print(f"Loaded {len(payloads)} MongoDB documents from {MONGO_DB}.{args.collection}.")
    print(f"Attack types: {statistics['attack_counts']}")
    print(f"Attack subtypes: {statistics['subtype_counts']}")
    print(f"Attack/subtype classes: {statistics['label_counts']}")
    print(f"Holdout accuracy: {accuracy_score(y_test, predictions):.3f}")
    print(
        classification_report(
            y_test, predictions, labels=classes, zero_division=0
        )
    )
    print(
        f"Confusion matrix (rows=true, columns=predicted; {', '.join(classes)}):"
    )
    print(confusion_matrix(y_test, predictions, labels=classes))

    print("\nExample predictions from the held-out test data:")
    shown_types = set()
    for payload, actual, predicted in zip(x_test, y_test, predictions):
        if actual not in shown_types:
            print(
                f"actual={actual:14} predicted={predicted:14} "
                f"payload={payload[:100]!r}"
            )
            shown_types.add(actual)
        if len(shown_types) == len(classes):
            break

    if args.interactive:
        print(
            "\nEnter a payload to classify (type 'quit' to stop). "
            "Predictions include the attack type and subtype."
        )
        while True:
            try:
                payload = input("> ")
            except EOFError:
                break
            if payload.strip().lower() in {"quit", "exit"}:
                break
            if payload.strip():
                result = predict_payload(model, payload)
                print(
                    f"Predicted attack: {result['attack_type']} "
                    f"(subtype: {result['sub_attack_type']}) "
                    f"confidence={result['confidence']:.3f}"
                )


if __name__ == "__main__":
    main()

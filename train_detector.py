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
MONGO_COLLECTION = "webattack_dataset_1000"


def main():
    parser = argparse.ArgumentParser(description="Train a payload attack-type classifier.")
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="enter payloads after training and get predicted attack types",
    )
    args = parser.parse_args()

    with MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000) as client:
        documents = list(
            client[MONGO_DB][MONGO_COLLECTION].find(
                {}, {"payload": 1, "attack_type": 1}
            )
        )

    if not documents:
        raise ValueError(
            f"No documents found in {MONGO_DB}.{MONGO_COLLECTION}."
        )

    payloads = []
    attack_types = []
    for document in documents:
        payload = document.get("payload")
        attack_type = document.get("attack_type")
        if not isinstance(payload, str) or not payload.strip():
            raise ValueError(
                f"Document {document.get('_id')} has no non-empty string payload."
            )
        if not isinstance(attack_type, str) or not attack_type.strip():
            raise ValueError(
                f"Document {document.get('_id')} has no non-empty attack_type."
            )
        payloads.append(payload)
        attack_types.append(attack_type.strip().upper())

    type_counts = Counter(attack_types)
    if len(type_counts) < 2:
        raise ValueError(
            "Need at least two different attack_type values to train a classifier."
        )
    if len(payloads) < 5 or min(type_counts.values()) < 2:
        raise ValueError(
            "Need at least five documents and two examples of each attack_type "
            "to create a stratified train/test split."
        )

    x_train, x_test, y_train, y_test = train_test_split(
        payloads, attack_types, test_size=0.25, random_state=42, stratify=attack_types
    )

    model = make_pipeline(
        TfidfVectorizer(analyzer="char", ngram_range=(2, 5)),
        LogisticRegression(max_iter=1000, class_weight="balanced"),
    )
    model.fit(x_train, y_train)

    predictions = model.predict(x_test)
    classes = sorted(type_counts)
    print(f"Loaded {len(payloads)} MongoDB documents.")
    print(f"Attack types: {dict(sorted(type_counts.items()))}")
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
            "This model predicts an attack type; it does not detect benign input."
        )
        while True:
            try:
                payload = input("> ")
            except EOFError:
                break
            if payload.strip().lower() in {"quit", "exit"}:
                break
            if payload.strip():
                print(f"Predicted attack type: {model.predict([payload])[0]}")


if __name__ == "__main__":
    main()

from __future__ import annotations

import argparse
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier


LABEL_COLUMN = "label"


def main():
    parser = argparse.ArgumentParser(
        description="UniShield ML training engine"
    )

    parser.add_argument(
        "--dataset",
        required=True,
        help="Training dataset CSV",
    )

    parser.add_argument(
        "--model",
        default="models/unishield_model.joblib",
        help="Output model path",
    )

    args = parser.parse_args()

    dataset_path = Path(args.dataset)

    if not dataset_path.exists():
        raise FileNotFoundError(
            f"Dataset not found: {dataset_path}"
        )

    dataframe = pd.read_csv(dataset_path)

    if LABEL_COLUMN not in dataframe.columns:
        raise ValueError(
            "Dataset does not contain a label column."
        )

    labels = dataframe[LABEL_COLUMN]

    print("=" * 60)
    print("UniShield ML Training")
    print("=" * 60)
    print(f"Dataset: {dataset_path}")
    print(f"Rows: {len(dataframe)}")
    print()
    print("Class distribution:")
    print(labels.value_counts())
    print()

    if labels.nunique() < 2:
        raise ValueError(
            "ML training requires at least two classes. "
            f"Current dataset contains only: "
            f"{labels.unique().tolist()}"
        )

    excluded_columns = [
        LABEL_COLUMN,
        "source_ip",
        "destination_ip",
        "protocol",
    ]

    feature_columns = [
        column
        for column in dataframe.columns
        if column not in excluded_columns
    ]

    X = dataframe[feature_columns]
    y = labels

    model = RandomForestClassifier(
        n_estimators=200,
        random_state=42,
        class_weight="balanced",
    )

    model.fit(X, y)

    model_path = Path(args.model)

    model_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    joblib.dump(
        {
            "model": model,
            "features": feature_columns,
        },
        model_path,
    )

    print("=" * 60)
    print("Training complete")
    print("=" * 60)
    print(f"Model: {model_path}")
    print(f"Features: {len(feature_columns)}")
    print(f"Classes: {list(model.classes_)}")


if __name__ == "__main__":
    main()
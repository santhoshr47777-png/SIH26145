from __future__ import annotations

import argparse
from pathlib import Path

import joblib
import pandas as pd


def predict(model_path: str, feature_csv: str) -> pd.DataFrame:
    model_file = Path(model_path)
    feature_file = Path(feature_csv)

    if not model_file.exists():
        raise FileNotFoundError(
            f"Model not found: {model_file}"
        )

    if not feature_file.exists():
        raise FileNotFoundError(
            f"Feature CSV not found: {feature_file}"
        )

    bundle = joblib.load(model_file)

    model = bundle["model"]
    feature_columns = bundle["features"]

    dataframe = pd.read_csv(feature_file)

    missing = [
        column
        for column in feature_columns
        if column not in dataframe.columns
    ]

    if missing:
        raise ValueError(
            f"Missing model features: {missing}"
        )

    X = dataframe[feature_columns]

    predictions = model.predict(X)
    probabilities = model.predict_proba(X)

    results = dataframe[
        [
            column
            for column in [
                "flow_id",
                "source_ip",
                "destination_ip",
                "protocol",
            ]
            if column in dataframe.columns
        ]
    ].copy()

    results["ml_prediction"] = predictions
    results["ml_confidence"] = probabilities.max(axis=1)

    return results


def main():
    parser = argparse.ArgumentParser(
        description="UniShield ML prediction engine"
    )

    parser.add_argument(
        "--model",
        default="models/unishield_model.joblib",
    )

    parser.add_argument(
        "--input",
        required=True,
    )

    parser.add_argument(
        "--output",
        default="data/ml/predictions.csv",
    )

    args = parser.parse_args()

    results = predict(
        args.model,
        args.input,
    )

    output = Path(args.output)

    output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    results.to_csv(
        output,
        index=False,
    )

    print("=" * 60)
    print("UniShield ML Prediction")
    print("=" * 60)
    print(f"Flows analyzed: {len(results)}")
    print()
    print(results.to_string(index=False))
    print()
    print(f"Written to: {output}")


if __name__ == "__main__":
    main()
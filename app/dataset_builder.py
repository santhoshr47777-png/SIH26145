from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd


def build_dataset(
    feature_directory: str,
    output: str,
) -> None:

    feature_dir = Path(feature_directory)

    if not feature_dir.exists():
        raise FileNotFoundError(
            f"Feature directory not found: {feature_dir}"
        )

    files = sorted(
        feature_dir.glob("*.csv")
    )

    if not files:
        raise FileNotFoundError(
            f"No feature CSV files found in {feature_dir}"
        )

    print("Feature files found:")

    datasets = []

    for file in files:

        print(f"  - {file}")

        if file.stat().st_size == 0:
            print(f"    Skipping empty file: {file}")
            continue

        try:
            dataframe = pd.read_csv(file)
        except pd.errors.EmptyDataError:
            print(f"    Skipping empty CSV: {file}")
            continue

        if dataframe.empty:
            print(
                f"    Skipping empty file: {file}"
            )
            continue

        datasets.append(dataframe)

        print(
            f"    {len(dataframe)} flows"
        )

    if not datasets:
        raise ValueError(
            "No usable feature datasets found."
        )

    dataset = pd.concat(
        datasets,
        ignore_index=True,
    )

    # Remove accidental duplicate flow records.
    #
    # A flow ID by itself is not globally unique because
    # every feature CSV may start numbering from 1.
    identity_columns = [
        column
        for column in [
            "source_ip",
            "destination_ip",
            "source_port",
            "destination_port",
            "protocol",
            "start_time",
            "duration",
            "total_packets",
            "total_bytes",
            "label",
        ]
        if column in dataset.columns
    ]

    if identity_columns:
        dataset = dataset.drop_duplicates(
            subset=identity_columns
        )

    output_path = Path(output)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    dataset.to_csv(
        output_path,
        index=False,
    )

    print()
    print("=" * 60)
    print("UniShield Dataset")
    print("=" * 60)
    print(
        f"Total flows: {len(dataset)}"
    )
    print(
        f"Total features: {len(dataset.columns)}"
    )

    if "label" in dataset.columns:
        print()
        print("Class distribution:")
        print(
            dataset["label"].value_counts()
        )

    print()
    print(
        f"Dataset written to: {output_path}"
    )


def main():

    parser = argparse.ArgumentParser(
        description="UniShield dataset builder"
    )

    parser.add_argument(
        "--features",
        default="data/features",
        help="Feature CSV directory",
    )

    parser.add_argument(
        "--output",
        default="data/dataset/dataset.csv",
        help="Output dataset",
    )

    args = parser.parse_args()

    build_dataset(
        args.features,
        args.output,
    )


if __name__ == "__main__":
    main()
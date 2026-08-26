from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd


def build_training_data(
    input_directory: str,
    output_file: str,
) -> None:

    input_path = Path(input_directory)

    if not input_path.exists():
        raise FileNotFoundError(
            f"Directory not found: {input_path}"
        )

    files = sorted(input_path.glob("*.csv"))

    if not files:
        raise FileNotFoundError(
            f"No CSV files found in {input_path}"
        )

    datasets = []

    print("Training feature files:")

    for file in files:

        if file.stat().st_size == 0:
            print(f"  SKIP empty: {file}")
            continue

        try:
            dataframe = pd.read_csv(file)
        except pd.errors.EmptyDataError:
            print(f"  SKIP empty: {file}")
            continue

        if dataframe.empty:
            print(f"  SKIP empty dataframe: {file}")
            continue

        # Only actual feature datasets should contain
        # the core flow features required by ML.
        required = {
            "source_ip",
            "destination_ip",
            "protocol",
            "total_packets",
            "total_bytes",
            "packets_per_second",
            "bytes_per_second",
            "label",
        }

        if not required.issubset(dataframe.columns):
            print(f"  SKIP non-feature output: {file}")
            continue

        datasets.append(dataframe)

        print(
            f"  USE  {file} "
            f"({len(dataframe)} flows)"
        )

    if not datasets:
        raise ValueError(
            "No valid ML feature datasets found."
        )

    dataset = pd.concat(
        datasets,
        ignore_index=True,
    )

    dataset = dataset.drop_duplicates()

    output_path = Path(output_file)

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
    print("UniShield ML Training Dataset")
    print("=" * 60)
    print(f"Rows: {len(dataset)}")
    print(f"Columns: {len(dataset.columns)}")
    print()
    print("Class distribution:")

    print(
        dataset["label"].value_counts()
    )

    print()
    print(
        f"Written to: {output_path}"
    )


def main():

    parser = argparse.ArgumentParser(
        description="Build UniShield ML training dataset"
    )

    parser.add_argument(
        "--input",
        default="data/features",
    )

    parser.add_argument(
        "--output",
        default="data/ml/features/training.csv",
    )

    args = parser.parse_args()

    build_training_data(
        args.input,
        args.output,
    )


if __name__ == "__main__":
    main()
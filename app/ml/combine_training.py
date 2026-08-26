from __future__ import annotations

from pathlib import Path

import pandas as pd


REAL_BENIGN = Path(
    "data/ml/features/training.csv"
)

SYNTHETIC = Path(
    "data/ml/raw/synthetic_training.csv"
)

OUTPUT = Path(
    "data/ml/training/combined.csv"
)


def main():

    print("Loading training datasets...")

    if not SYNTHETIC.exists():
        raise FileNotFoundError(
            f"Synthetic dataset not found: {SYNTHETIC}"
        )

    synthetic = pd.read_csv(
        SYNTHETIC
    )

    datasets = [
        synthetic
    ]

    if REAL_BENIGN.exists():

        benign = pd.read_csv(
            REAL_BENIGN
        )

        if "label" in benign.columns:

            benign = benign[
                benign["label"] == "BENIGN"
            ]

            if not benign.empty:
                datasets.append(
                    benign
                )

                print(
                    f"Real BENIGN samples: "
                    f"{len(benign)}"
                )

    combined = pd.concat(
        datasets,
        ignore_index=True,
    )

    combined = combined.drop_duplicates()

    OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    combined.to_csv(
        OUTPUT,
        index=False,
    )

    print()
    print("=" * 60)
    print("UniShield Combined ML Dataset")
    print("=" * 60)
    print(
        f"Rows: {len(combined)}"
    )
    print(
        f"Features: {len(combined.columns)}"
    )
    print()
    print("Class distribution:")
    print(
        combined["label"].value_counts()
    )
    print()
    print(
        f"Written to: {OUTPUT}"
    )


if __name__ == "__main__":
    main()
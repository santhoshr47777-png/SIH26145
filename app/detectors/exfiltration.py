from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd


def calculate_exfil_score(row) -> tuple[int, str, list[str]]:
    """
    Multi-signal data-exfiltration detector.

    The detector considers:
      - outbound/inbound asymmetry
      - outbound volume
      - outbound fraction
      - persistence

    A single characteristic should not produce HIGH/CRITICAL.
    """

    outbound_bytes = float(row["forward_bytes"])
    inbound_bytes = float(row["reverse_bytes"])
    total_bytes = float(row["total_bytes"])
    outbound_ratio = float(
        row["outbound_inbound_ratio"]
    )
    duration = float(row["duration"])

    score = 0
    evidence: list[str] = []

    strong_indicators = 0
    moderate_indicators = 0

    # --------------------------------------------------------
    # 1. Outbound / inbound asymmetry
    # --------------------------------------------------------

    if outbound_ratio >= 50:

        score += 30
        strong_indicators += 1

        evidence.append(
            f"Extreme outbound/inbound ratio: "
            f"{outbound_ratio:.2f}"
        )

    elif outbound_ratio >= 20:

        score += 22
        strong_indicators += 1

        evidence.append(
            f"Very high outbound/inbound ratio: "
            f"{outbound_ratio:.2f}"
        )

    elif outbound_ratio >= 10:

        score += 15
        moderate_indicators += 1

        evidence.append(
            f"High outbound/inbound ratio: "
            f"{outbound_ratio:.2f}"
        )

    elif outbound_ratio >= 5:

        score += 7
        moderate_indicators += 1

        evidence.append(
            f"Elevated outbound/inbound ratio: "
            f"{outbound_ratio:.2f}"
        )

    # --------------------------------------------------------
    # 2. Outbound volume
    # --------------------------------------------------------

    if outbound_bytes >= 500_000_000:

        score += 30
        strong_indicators += 1

        evidence.append(
            f"Very large outbound volume: "
            f"{outbound_bytes / 1_000_000:.2f} MB"
        )

    elif outbound_bytes >= 100_000_000:

        score += 22
        strong_indicators += 1

        evidence.append(
            f"Large outbound volume: "
            f"{outbound_bytes / 1_000_000:.2f} MB"
        )

    elif outbound_bytes >= 10_000_000:

        score += 12
        moderate_indicators += 1

        evidence.append(
            f"Elevated outbound volume: "
            f"{outbound_bytes / 1_000_000:.2f} MB"
        )

    elif outbound_bytes >= 1_000_000:

        score += 5
        moderate_indicators += 1

        evidence.append(
            f"Moderate outbound volume: "
            f"{outbound_bytes / 1_000_000:.2f} MB"
        )

    # --------------------------------------------------------
    # 3. Outbound fraction
    # --------------------------------------------------------

    outbound_fraction = 0.0

    if total_bytes > 0:

        outbound_fraction = (
            outbound_bytes / total_bytes
        )

        if outbound_fraction >= 0.99:

            score += 20
            strong_indicators += 1

            evidence.append(
                f"Extremely outbound-dominant flow: "
                f"{outbound_fraction:.2%}"
            )

        elif outbound_fraction >= 0.95:

            score += 12
            strong_indicators += 1

            evidence.append(
                f"Strong outbound dominance: "
                f"{outbound_fraction:.2%}"
            )

        elif outbound_fraction >= 0.85:

            score += 6
            moderate_indicators += 1

            evidence.append(
                f"Outbound traffic dominates flow: "
                f"{outbound_fraction:.2%}"
            )

    # --------------------------------------------------------
    # 4. Persistent transfer
    # --------------------------------------------------------

    if duration >= 600:

        score += 15
        strong_indicators += 1

        evidence.append(
            f"Long-running transfer: "
            f"{duration:.2f} seconds"
        )

    elif duration >= 300:

        score += 10
        moderate_indicators += 1

        evidence.append(
            f"Extended transfer duration: "
            f"{duration:.2f} seconds"
        )

    elif duration >= 60:

        score += 5
        moderate_indicators += 1

        evidence.append(
            f"Transfer persisted for "
            f"{duration:.2f} seconds"
        )

    # --------------------------------------------------------
    # 5. Minimum-volume sanity check
    #
    # Very small flows should not be called exfiltration.
    # --------------------------------------------------------

    if outbound_bytes < 100_000:

        score = min(score, 10)

        evidence.append(
            "Outbound volume is very small; "
            "insufficient volume for exfiltration"
        )

    # --------------------------------------------------------
    # 6. Corroboration
    # --------------------------------------------------------

    score = min(score, 100)

    if strong_indicators >= 3:

        score = max(score, 75)
        severity = "CRITICAL"

        evidence.append(
            "Multiple independent exfiltration "
            "indicators strongly corroborated"
        )

    elif strong_indicators >= 2:

        score = max(score, 50)
        severity = "HIGH"

        evidence.append(
            "Multiple exfiltration indicators "
            "corroborated"
        )

    elif (
        strong_indicators == 1
        and moderate_indicators >= 2
    ):

        score = max(score, 35)
        severity = "MEDIUM"

        evidence.append(
            "One strong exfiltration indicator "
            "with supporting evidence"
        )

    elif strong_indicators == 1:

        score = min(score, 29)
        severity = "LOW"

        evidence.append(
            "One exfiltration indicator detected; "
            "additional evidence required"
        )

    elif moderate_indicators >= 2:

        score = min(score, 24)
        severity = "LOW"

        evidence.append(
            "Weak outbound anomalies; "
            "insufficient evidence for exfiltration"
        )

    else:

        score = 0
        severity = "LOW"

        evidence.append(
            "No significant exfiltration indicators"
        )

    return score, severity, evidence


def analyze_dataset(csv_path: str) -> pd.DataFrame:

    path = Path(csv_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Feature dataset not found: {path}"
        )

    dataframe = pd.read_csv(path)

    required_columns = [
        "flow_id",
        "source_ip",
        "destination_ip",
        "protocol",
        "forward_bytes",
        "reverse_bytes",
        "total_bytes",
        "outbound_inbound_ratio",
        "duration",
    ]

    missing = [
        column
        for column in required_columns
        if column not in dataframe.columns
    ]

    if missing:
        raise ValueError(
            f"Missing required columns: {missing}"
        )

    results = []

    for _, row in dataframe.iterrows():

        score, severity, evidence = (
            calculate_exfil_score(row)
        )

        total_bytes = float(
            row["total_bytes"]
        )

        outbound_bytes = float(
            row["forward_bytes"]
        )

        outbound_fraction = (
            outbound_bytes / total_bytes
            if total_bytes > 0
            else 0.0
        )

        results.append(
            {
                "flow_id": row["flow_id"],
                "source_ip": row["source_ip"],
                "destination_ip": row["destination_ip"],
                "protocol": row["protocol"],
                "outbound_bytes": outbound_bytes,
                "inbound_bytes": float(
                    row["reverse_bytes"]
                ),
                "total_bytes": total_bytes,
                "outbound_inbound_ratio": float(
                    row["outbound_inbound_ratio"]
                ),
                "outbound_fraction": outbound_fraction,
                "duration": float(
                    row["duration"]
                ),
                "risk_score": score,
                "severity": severity,
                "evidence": " | ".join(
                    evidence
                ),
            }
        )

    return pd.DataFrame(results)


def main():

    parser = argparse.ArgumentParser(
        description="UniShield data exfiltration detector"
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Feature CSV",
    )

    parser.add_argument(
        "--output",
        default=(
            "data/features/"
            "exfiltration_results.csv"
        ),
        help="Detection output CSV",
    )

    args = parser.parse_args()

    print("Loading feature dataset...")

    results = analyze_dataset(
        args.input
    )

    output_path = Path(
        args.output
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    results.to_csv(
        output_path,
        index=False,
    )

    print()
    print("=" * 60)
    print(
        "UniShield Data Exfiltration Detection"
    )
    print("=" * 60)

    print(
        f"Flows analyzed: {len(results)}"
    )

    print(
        f"Results: {output_path}"
    )

    print("=" * 60)

    for _, result in results.iterrows():

        print()

        print(
            f"Flow ID: {result['flow_id']}"
        )

        print(
            f"Source: {result['source_ip']}"
        )

        print(
            f"Destination: {result['destination_ip']}"
        )

        print(
            f"Protocol: {result['protocol']}"
        )

        print(
            "Outbound/Inbound: "
            f"{result['outbound_inbound_ratio']:.2f}"
        )

        print(
            "Outbound fraction: "
            f"{result['outbound_fraction']:.2%}"
        )

        print(
            f"Risk Score: {result['risk_score']}"
        )

        print(
            f"Severity: {result['severity']}"
        )

        print(
            f"Evidence: {result['evidence']}"
        )


if __name__ == "__main__":
    main()
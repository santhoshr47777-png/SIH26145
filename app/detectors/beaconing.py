from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd


def calculate_beacon_score(row) -> tuple[int, str, list[str]]:
    """
    Behavioral C2/beaconing detector.

    Strong evidence requires:
      - enough packets
      - repeated communication
      - reasonably regular timing
      - limited destination set

    A single characteristic should not produce HIGH/CRITICAL.
    """

    score = 0
    evidence: list[str] = []

    strong_indicators = 0
    moderate_indicators = 0

    interarrival_mean = float(row["interarrival_mean"])
    interarrival_std = float(row["interarrival_std"])
    destination_hosts = int(row["unique_destination_hosts"])
    total_packets = int(row["total_packets"])
    duration = float(row["duration"])

    # --------------------------------------------------------
    # 1. Minimum observation requirement
    # --------------------------------------------------------

    if total_packets < 10:
        return (
            0,
            "LOW",
            ["Insufficient packets for beacon analysis"],
        )

    if interarrival_mean <= 0:
        return (
            0,
            "LOW",
            ["Insufficient timing information"],
        )

    # --------------------------------------------------------
    # 2. Timing coefficient of variation
    # --------------------------------------------------------

    coefficient_variation = (
        interarrival_std / interarrival_mean
    )

    if coefficient_variation <= 0.10 and total_packets >= 20:
        score += 35
        strong_indicators += 1

        evidence.append(
            f"Highly regular communication timing "
            f"(CV={coefficient_variation:.3f})"
        )

    elif coefficient_variation <= 0.20 and total_packets >= 15:
        score += 25
        strong_indicators += 1

        evidence.append(
            f"Regular communication timing "
            f"(CV={coefficient_variation:.3f})"
        )

    elif coefficient_variation <= 0.35 and total_packets >= 15:
        score += 12
        moderate_indicators += 1

        evidence.append(
            f"Moderately regular timing "
            f"(CV={coefficient_variation:.3f})"
        )

    # --------------------------------------------------------
    # 3. Repeated communication
    # --------------------------------------------------------

    if total_packets >= 50:
        score += 20
        strong_indicators += 1

        evidence.append(
            f"Repeated communication observed "
            f"({total_packets} packets)"
        )

    elif total_packets >= 25:
        score += 12
        moderate_indicators += 1

        evidence.append(
            f"Repeated communication observed "
            f"({total_packets} packets)"
        )

    elif total_packets >= 15:
        score += 5
        moderate_indicators += 1

        evidence.append(
            f"Limited repeated communication "
            f"({total_packets} packets)"
        )

    # --------------------------------------------------------
    # 4. Meaningful observation duration
    # --------------------------------------------------------

    if duration >= 120:
        score += 20
        strong_indicators += 1

        evidence.append(
            f"Persistent communication over "
            f"{duration:.1f} seconds"
        )

    elif duration >= 60:
        score += 12
        moderate_indicators += 1

        evidence.append(
            f"Communication persisted for "
            f"{duration:.1f} seconds"
        )

    elif duration >= 30:
        score += 5
        moderate_indicators += 1

        evidence.append(
            f"Communication observed for "
            f"{duration:.1f} seconds"
        )

    # --------------------------------------------------------
    # 5. Destination concentration
    # --------------------------------------------------------

    if destination_hosts == 1 and total_packets >= 20:
        score += 20
        strong_indicators += 1

        evidence.append(
            "Repeated communication with a single destination"
        )

    elif destination_hosts <= 2 and total_packets >= 20:
        score += 12
        moderate_indicators += 1

        evidence.append(
            f"Limited destination set: "
            f"{destination_hosts} host(s)"
        )

    elif destination_hosts <= 5 and total_packets >= 20:
        score += 5
        moderate_indicators += 1

        evidence.append(
            f"Small destination set: "
            f"{destination_hosts} hosts"
        )

    # --------------------------------------------------------
    # 6. Corroboration
    # --------------------------------------------------------

    score = min(score, 100)

    if strong_indicators >= 3:
        score = max(score, 75)
        severity = "CRITICAL"

        evidence.append(
            "Multiple independent C2 beaconing indicators "
            "strongly corroborated"
        )

    elif strong_indicators >= 2:
        score = max(score, 50)
        severity = "HIGH"

        evidence.append(
            "Multiple C2 behavioral indicators corroborated"
        )

    elif strong_indicators == 1 and moderate_indicators >= 2:
        score = max(score, 35)
        severity = "MEDIUM"

        evidence.append(
            "One strong beaconing indicator with "
            "supporting behavioral evidence"
        )

    elif strong_indicators == 1:
        score = min(score, 29)
        severity = "LOW"

        evidence.append(
            "One beaconing indicator detected; "
            "additional evidence required"
        )

    elif moderate_indicators >= 2:
        score = min(score, 24)
        severity = "LOW"

        evidence.append(
            "Weak behavioral indicators; "
            "insufficient evidence for C2"
        )

    else:
        score = min(score, 10)
        severity = "LOW"

        evidence.append(
            "No significant C2 beaconing indicators"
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
        "interarrival_mean",
        "interarrival_std",
        "unique_destination_hosts",
        "total_packets",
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

        score, severity, evidence = calculate_beacon_score(row)

        interarrival_mean = float(
            row["interarrival_mean"]
        )

        interarrival_std = float(
            row["interarrival_std"]
        )

        if interarrival_mean > 0:
            coefficient_variation = (
                interarrival_std /
                interarrival_mean
            )
        else:
            coefficient_variation = 0.0

        results.append(
            {
                "flow_id": row["flow_id"],
                "source_ip": row["source_ip"],
                "destination_ip": row["destination_ip"],
                "protocol": row["protocol"],
                "interarrival_mean": row[
                    "interarrival_mean"
                ],
                "interarrival_std": row[
                    "interarrival_std"
                ],
                "timing_cv": coefficient_variation,
                "risk_score": score,
                "severity": severity,
                "evidence": " | ".join(evidence),
            }
        )

    return pd.DataFrame(results)


def main():

    parser = argparse.ArgumentParser(
        description="UniShield C2 beaconing detector"
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Feature CSV",
    )

    parser.add_argument(
        "--output",
        default="data/features/beacon_results.csv",
        help="Detection output CSV",
    )

    args = parser.parse_args()

    print("Loading feature dataset...")

    results = analyze_dataset(args.input)

    output_path = Path(args.output)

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
    print("UniShield C2 Beaconing Detection")
    print("=" * 60)
    print(f"Flows analyzed: {len(results)}")
    print(f"Results: {output_path}")
    print("=" * 60)

    for _, result in results.iterrows():

        print()
        print(f"Flow ID: {result['flow_id']}")
        print(f"Source: {result['source_ip']}")
        print(f"Destination: {result['destination_ip']}")
        print(f"Protocol: {result['protocol']}")
        print(f"Timing CV: {result['timing_cv']:.3f}")
        print(f"Risk Score: {result['risk_score']}")
        print(f"Severity: {result['severity']}")
        print(f"Evidence: {result['evidence']}")


if __name__ == "__main__":
    main()
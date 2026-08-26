from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd


# ============================================================
# UniShield DDoS Detector
# Multi-signal scoring designed to reduce normal-traffic
# false positives.
# ============================================================


def calculate_ddos_score(row) -> tuple[int, str, list[str]]:
    """
    Calculate a DDoS risk score using multiple corroborating
    traffic indicators.

    The detector deliberately avoids assigning HIGH/CRITICAL
    severity from a single weak signal.
    """

    packets_per_second = float(row["packets_per_second"])
    bytes_per_second = float(row["bytes_per_second"])
    syn_ratio = float(row["syn_ratio"])
    unique_sources = int(row["unique_sources_to_destination"])
    total_packets = int(row["total_packets"])

    score = 0
    evidence: list[str] = []

    strong_indicators = 0
    moderate_indicators = 0

    # --------------------------------------------------------
    # 1. Packet-rate analysis
    # --------------------------------------------------------

    if packets_per_second >= 20000:
        score += 30
        strong_indicators += 1

        evidence.append(
            f"Very high packet rate: "
            f"{packets_per_second:.2f} packets/sec"
        )

    elif packets_per_second >= 10000:
        score += 25
        strong_indicators += 1

        evidence.append(
            f"High packet rate: "
            f"{packets_per_second:.2f} packets/sec"
        )

    elif packets_per_second >= 5000:
        score += 15
        moderate_indicators += 1

        evidence.append(
            f"Elevated packet rate: "
            f"{packets_per_second:.2f} packets/sec"
        )

    elif packets_per_second >= 2000:
        score += 5
        moderate_indicators += 1

        evidence.append(
            f"Moderately elevated packet rate: "
            f"{packets_per_second:.2f} packets/sec"
        )

    # --------------------------------------------------------
    # 2. Byte-rate analysis
    # --------------------------------------------------------

    if bytes_per_second >= 100_000_000:
        score += 25
        strong_indicators += 1

        evidence.append(
            f"Very high traffic rate: "
            f"{bytes_per_second:.2f} bytes/sec"
        )

    elif bytes_per_second >= 50_000_000:
        score += 20
        strong_indicators += 1

        evidence.append(
            f"High traffic rate: "
            f"{bytes_per_second:.2f} bytes/sec"
        )

    elif bytes_per_second >= 10_000_000:
        score += 10
        moderate_indicators += 1

        evidence.append(
            f"Elevated traffic rate: "
            f"{bytes_per_second:.2f} bytes/sec"
        )

    elif bytes_per_second >= 2_000_000:
        score += 3
        moderate_indicators += 1

        evidence.append(
            f"Moderately elevated byte rate: "
            f"{bytes_per_second:.2f} bytes/sec"
        )

    # --------------------------------------------------------
    # 3. SYN concentration
    #
    # Only meaningful when there are enough packets.
    # --------------------------------------------------------

    if total_packets >= 500:

        if syn_ratio >= 0.95:
            score += 30
            strong_indicators += 1

            evidence.append(
                f"Extreme SYN concentration: "
                f"{syn_ratio:.2%}"
            )

        elif syn_ratio >= 0.90:
            score += 25
            strong_indicators += 1

            evidence.append(
                f"Strong SYN concentration: "
                f"{syn_ratio:.2%}"
            )

        elif syn_ratio >= 0.80:
            score += 15
            moderate_indicators += 1

            evidence.append(
                f"Elevated SYN concentration: "
                f"{syn_ratio:.2%}"
            )

        elif syn_ratio >= 0.70:
            score += 5
            moderate_indicators += 1

            evidence.append(
                f"Moderate SYN concentration: "
                f"{syn_ratio:.2%}"
            )

    # --------------------------------------------------------
    # 4. Source concentration
    #
    # A large number of sources targeting the same destination
    # is much stronger evidence than simply having traffic.
    # --------------------------------------------------------

    if unique_sources >= 200:
        score += 25
        strong_indicators += 1

        evidence.append(
            f"Very high source concentration: "
            f"{unique_sources} unique sources"
        )

    elif unique_sources >= 100:
        score += 20
        strong_indicators += 1

        evidence.append(
            f"High source concentration: "
            f"{unique_sources} unique sources"
        )

    elif unique_sources >= 50:
        score += 10
        moderate_indicators += 1

        evidence.append(
            f"Multiple sources targeting destination: "
            f"{unique_sources}"
        )

    elif unique_sources >= 25:
        score += 5
        moderate_indicators += 1

        evidence.append(
            f"Several sources targeting destination: "
            f"{unique_sources}"
        )

    # --------------------------------------------------------
    # 5. Corroboration logic
    #
    # Prevent a single metric from producing HIGH/CRITICAL.
    # --------------------------------------------------------

    score = min(score, 100)

    # No meaningful evidence.
    if strong_indicators == 0 and moderate_indicators == 0:
        score = 0
        severity = "LOW"

        evidence = [
            "No significant DDoS indicators"
        ]

    # Only weak/moderate evidence.
    elif strong_indicators == 0:
        score = min(score, 24)
        severity = "LOW"

        evidence.append(
            "Indicators are insufficient for a DDoS classification"
        )

    # One strong indicator without corroboration.
    elif strong_indicators == 1:
        score = min(score, 39)
        severity = "MEDIUM"

        evidence.append(
            "One strong indicator detected; "
            "additional corroboration required"
        )

    # Two strong indicators.
    elif strong_indicators == 2:
        score = min(max(score, 50), 69)
        severity = "HIGH"

        evidence.append(
            "Multiple strong DDoS indicators corroborated"
        )

    # Three or more strong indicators.
    else:
        score = min(max(score, 75), 100)
        severity = "CRITICAL"

        evidence.append(
            "Multiple independent DDoS indicators strongly corroborated"
        )

    return score, severity, evidence


# ============================================================
# Dataset analysis
# ============================================================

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
        "packets_per_second",
        "bytes_per_second",
        "syn_ratio",
        "unique_sources_to_destination",
        "total_packets",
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

    scores = []

    for _, row in dataframe.iterrows():

        score, severity, evidence = calculate_ddos_score(row)

        scores.append(
            {
                "flow_id": row["flow_id"],
                "source_ip": row["source_ip"],
                "destination_ip": row["destination_ip"],
                "protocol": row["protocol"],
                "risk_score": score,
                "severity": severity,
                "evidence": " | ".join(evidence),
            }
        )

    return pd.DataFrame(scores)


# ============================================================
# Command-line interface
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description="UniShield DDoS detector"
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Feature CSV",
    )

    parser.add_argument(
        "--output",
        default="data/features/ddos_results.csv",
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
    print("UniShield DDoS Detection")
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
        print(f"Risk Score: {result['risk_score']}")
        print(f"Severity: {result['severity']}")
        print(f"Evidence: {result['evidence']}")


if __name__ == "__main__":
    main()
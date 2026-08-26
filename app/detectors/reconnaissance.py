from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd


def calculate_recon_score(row) -> tuple[int, str, list[str]]:
    """
    Multi-signal reconnaissance / port-scanning detector.

    The detector considers:
      - destination-port fan-out
      - destination-host fan-out
      - SYN probing
      - small probe-like flows

    A single characteristic should not create HIGH/CRITICAL.
    """

    packets = float(row.get("total_packets", 0))
    destination_ports = float(
        row.get("unique_destination_ports", 0)
    )
    destination_hosts = float(
        row.get("unique_destination_hosts", 0)
    )
    syn_count = float(
        row.get("syn_count", 0)
    )
    syn_ratio = float(
        row.get("syn_ratio", 0)
    )

    score = 0
    evidence: list[str] = []

    strong_indicators = 0
    moderate_indicators = 0

    # --------------------------------------------------------
    # 1. Destination-port fan-out
    # --------------------------------------------------------

    if destination_ports >= 100:

        score += 35
        strong_indicators += 1

        evidence.append(
            f"Very large destination-port spread: "
            f"{int(destination_ports)} ports"
        )

    elif destination_ports >= 50:

        score += 25
        strong_indicators += 1

        evidence.append(
            f"Large destination-port spread: "
            f"{int(destination_ports)} ports"
        )

    elif destination_ports >= 25:

        score += 15
        moderate_indicators += 1

        evidence.append(
            f"Elevated destination-port spread: "
            f"{int(destination_ports)} ports"
        )

    elif destination_ports >= 10:

        score += 5
        moderate_indicators += 1

        evidence.append(
            f"Multiple destination ports: "
            f"{int(destination_ports)}"
        )

    # --------------------------------------------------------
    # 2. Destination-host fan-out
    # --------------------------------------------------------

    if destination_hosts >= 100:

        score += 35
        strong_indicators += 1

        evidence.append(
            f"Very large destination-host spread: "
            f"{int(destination_hosts)} hosts"
        )

    elif destination_hosts >= 50:

        score += 25
        strong_indicators += 1

        evidence.append(
            f"Large destination-host spread: "
            f"{int(destination_hosts)} hosts"
        )

    elif destination_hosts >= 20:

        score += 15
        moderate_indicators += 1

        evidence.append(
            f"Multiple destination hosts: "
            f"{int(destination_hosts)}"
        )

    elif destination_hosts >= 10:

        score += 5
        moderate_indicators += 1

        evidence.append(
            f"Elevated destination-host count: "
            f"{int(destination_hosts)}"
        )

    # --------------------------------------------------------
    # 3. SYN probing
    #
    # SYN activity becomes strong evidence only when there
    # are enough SYN packets and a meaningful SYN ratio.
    # --------------------------------------------------------

    if syn_count >= 100 and syn_ratio >= 0.60:

        score += 30
        strong_indicators += 1

        evidence.append(
            f"Strong SYN probing pattern: "
            f"{int(syn_count)} SYN packets "
            f"(ratio {syn_ratio:.2%})"
        )

    elif syn_count >= 50 and syn_ratio >= 0.50:

        score += 20
        strong_indicators += 1

        evidence.append(
            f"Elevated SYN probing: "
            f"{int(syn_count)} SYN packets "
            f"(ratio {syn_ratio:.2%})"
        )

    elif syn_count >= 20 and syn_ratio >= 0.30:

        score += 10
        moderate_indicators += 1

        evidence.append(
            f"Moderate SYN probing activity: "
            f"{int(syn_count)} SYN packets"
        )

    elif syn_count >= 10 and syn_ratio >= 0.20:

        score += 5
        moderate_indicators += 1

        evidence.append(
            f"Some SYN probing activity: "
            f"{int(syn_count)} SYN packets"
        )

    # --------------------------------------------------------
    # 4. Probe-like small flows
    #
    # Small packet counts combined with broad fan-out are
    # more suspicious than small flows by themselves.
    # --------------------------------------------------------

    broad_port_scan = destination_ports >= 10
    broad_host_scan = destination_hosts >= 10

    if (
        packets <= 10
        and (broad_port_scan or broad_host_scan)
    ):

        score += 15
        strong_indicators += 1

        evidence.append(
            "Small probe-like flow with broad "
            "destination fan-out"
        )

    elif (
        packets <= 20
        and broad_port_scan
        and broad_host_scan
    ):

        score += 10
        moderate_indicators += 1

        evidence.append(
            "Low-volume probing across "
            "multiple hosts and ports"
        )

    # --------------------------------------------------------
    # 5. Combined horizontal/vertical scan pattern
    # --------------------------------------------------------

    if (
        destination_ports >= 25
        and destination_hosts >= 20
    ):

        score += 20
        strong_indicators += 1

        evidence.append(
            "Combined horizontal and vertical "
            "scanning pattern"
        )

    # --------------------------------------------------------
    # 6. Corroboration
    # --------------------------------------------------------

    score = min(score, 100)

    if strong_indicators >= 3:

        score = max(score, 75)
        severity = "CRITICAL"

        evidence.append(
            "Multiple independent reconnaissance "
            "indicators strongly corroborated"
        )

    elif strong_indicators >= 2:

        score = max(score, 50)
        severity = "HIGH"

        evidence.append(
            "Multiple reconnaissance indicators "
            "corroborated"
        )

    elif (
        strong_indicators == 1
        and moderate_indicators >= 2
    ):

        score = max(score, 35)
        severity = "MEDIUM"

        evidence.append(
            "One strong reconnaissance indicator "
            "with supporting evidence"
        )

    elif strong_indicators == 1:

        score = min(score, 29)
        severity = "LOW"

        evidence.append(
            "One reconnaissance indicator detected; "
            "additional evidence required"
        )

    elif moderate_indicators >= 2:

        score = min(score, 24)
        severity = "LOW"

        evidence.append(
            "Weak scanning indicators; "
            "insufficient evidence for reconnaissance"
        )

    else:

        score = 0
        severity = "LOW"

        evidence.append(
            "No significant reconnaissance indicators"
        )

    return score, severity, evidence


def analyze_dataset(csv_path: str) -> pd.DataFrame:

    path = Path(csv_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Feature dataset not found: {path}"
        )

    dataframe = pd.read_csv(csv_path)

    required_columns = [
        "flow_id",
        "source_ip",
        "destination_ip",
        "protocol",
        "total_packets",
        "syn_count",
        "syn_ratio",
        "unique_destination_ports",
        "unique_destination_hosts",
    ]

    missing = [
        column
        for column in required_columns
        if column not in dataframe.columns
    ]

    if missing:
        raise ValueError(
            f"Missing required reconnaissance features: "
            f"{missing}"
        )

    results = []

    for _, row in dataframe.iterrows():

        score, severity, evidence = (
            calculate_recon_score(row)
        )

        results.append(
            {
                "flow_id": row["flow_id"],
                "source_ip": row["source_ip"],
                "destination_ip": row["destination_ip"],
                "protocol": row["protocol"],
                "total_packets": row["total_packets"],
                "syn_count": row["syn_count"],
                "syn_ratio": row["syn_ratio"],
                "unique_destination_ports": (
                    row["unique_destination_ports"]
                ),
                "unique_destination_hosts": (
                    row["unique_destination_hosts"]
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
        description="UniShield reconnaissance detector"
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Feature CSV",
    )

    parser.add_argument(
        "--output",
        default="data/features/recon_results.csv",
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
    print("UniShield Reconnaissance Detection")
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
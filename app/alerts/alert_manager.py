from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd


THREAT_CLASS_MAP = {
    "ddos": "DDoS",
    "recon": "RECONNAISSANCE",
    "beacon": "C2_BEACONING",
    "dns": "DGA_DNS_TUNNEL",
    "encrypted": "ENCRYPTED_SESSION",
    "exfiltration": "DATA_EXFILTRATION",
}


def calculate_confidence(risk_score: float) -> float:
    """
    Convert a 0-100 risk score into a 0-1 confidence value.
    """

    return round(
        max(0.0, min(100.0, risk_score)) / 100.0,
        4,
    )


def normalize_detector_result(
    dataframe: pd.DataFrame,
    detector_name: str,
) -> list[dict]:

    if dataframe.empty:
        return []

    threat_class = THREAT_CLASS_MAP.get(
        detector_name,
        detector_name.upper(),
    )

    alerts = []

    for _, row in dataframe.iterrows():

        risk_score = float(
            row.get("risk_score", 0)
        )

        severity = str(
            row.get("severity", "LOW")
        )

        evidence = str(
            row.get(
                "evidence",
                "No evidence available",
            )
        )

        alert = {
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),

            "flow_id": row.get(
                "flow_id",
                row.get("query_id", None),
            ),

            "source_ip": row.get(
                "source_ip",
                None,
            ),

            "destination_ip": row.get(
                "destination_ip",
                None,
            ),

            "protocol": row.get(
                "protocol",
                None,
            ),

            "threat_class": threat_class,

            "severity": severity,

            "risk_score": round(
                risk_score,
                2,
            ),

            "confidence": calculate_confidence(
                risk_score
            ),

            "supporting_evidence": evidence,
        }

        alerts.append(alert)

    return alerts


def load_detector_csv(
    path: str,
    detector_name: str,
) -> list[dict]:

    file_path = Path(path)

    if not file_path.exists():
        print(
            f"[WARNING] Missing detector output: "
            f"{file_path}"
        )

        return []

    dataframe = pd.read_csv(
        file_path
    )

    return normalize_detector_result(
        dataframe,
        detector_name,
    )


def build_alerts(
    detector_files: dict[str, str],
) -> list[dict]:

    alerts = []

    for detector_name, file_path in detector_files.items():

        detector_alerts = load_detector_csv(
            file_path,
            detector_name,
        )

        alerts.extend(
            detector_alerts
        )

    return alerts


def filter_alerts(
    alerts: list[dict],
    minimum_score: float,
) -> list[dict]:

    return [
        alert
        for alert in alerts
        if alert["risk_score"]
        >= minimum_score
    ]


def save_json(
    alerts: list[dict],
    output_path: str,
):

    path = Path(output_path)

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with path.open(
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            alerts,
            file,
            indent=2,
        )


def save_csv(
    alerts: list[dict],
    output_path: str,
):

    path = Path(output_path)

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    dataframe = pd.DataFrame(
        alerts
    )

    dataframe.to_csv(
        path,
        index=False,
    )


def print_alerts(
    alerts: list[dict],
):

    print()
    print("=" * 70)
    print("UniShield Alert Manager")
    print("=" * 70)
    print(
        f"Alerts generated: {len(alerts)}"
    )
    print("=" * 70)

    for index, alert in enumerate(
        alerts,
        start=1,
    ):

        print()
        print(
            f"ALERT #{index}"
        )

        print(
            f"Threat: "
            f"{alert['threat_class']}"
        )

        print(
            f"Severity: "
            f"{alert['severity']}"
        )

        print(
            f"Risk Score: "
            f"{alert['risk_score']}"
        )

        print(
            f"Confidence: "
            f"{alert['confidence']:.2%}"
        )

        print(
            f"Source: "
            f"{alert['source_ip']}"
        )

        print(
            f"Destination: "
            f"{alert['destination_ip']}"
        )

        print(
            f"Evidence: "
            f"{alert['supporting_evidence']}"
        )


def main():

    parser = argparse.ArgumentParser(
        description=(
            "UniShield standardized alert manager"
        )
    )

    parser.add_argument(
        "--ddos",
        default=None,
        help="DDoS detector CSV",
    )

    parser.add_argument(
        "--recon",
        default=None,
        help="Recon detector CSV",
    )

    parser.add_argument(
        "--beacon",
        default=None,
        help="Beacon detector CSV",
    )

    parser.add_argument(
        "--dns",
        default=None,
        help="DNS detector CSV",
    )

    parser.add_argument(
        "--encrypted",
        default=None,
        help="Encrypted traffic CSV",
    )

    parser.add_argument(
        "--exfiltration",
        default=None,
        help="Exfiltration detector CSV",
    )

    parser.add_argument(
        "--minimum-score",
        type=float,
        default=25,
        help="Minimum score for an alert",
    )

    parser.add_argument(
        "--json-output",
        default="data/alerts/alerts.json",
        help="JSON output",
    )

    parser.add_argument(
        "--csv-output",
        default="data/alerts/alerts.csv",
        help="CSV output",
    )

    args = parser.parse_args()

    detector_files = {
        "ddos": args.ddos,
        "recon": args.recon,
        "beacon": args.beacon,
        "dns": args.dns,
        "encrypted": args.encrypted,
        "exfiltration": args.exfiltration,
    }

    detector_files = {
        name: path
        for name, path
        in detector_files.items()
        if path
    }

    alerts = build_alerts(
        detector_files
    )

    alerts = filter_alerts(
        alerts,
        args.minimum_score,
    )

    save_json(
        alerts,
        args.json_output,
    )

    save_csv(
        alerts,
        args.csv_output,
    )

    print_alerts(
        alerts
    )

    print()
    print(
        f"JSON: {args.json_output}"
    )

    print(
        f"CSV : {args.csv_output}"
    )


if __name__ == "__main__":
    main()
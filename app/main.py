from __future__ import annotations

import argparse
from pathlib import Path
import tempfile

import pandas as pd

from app.features.feature_engine import build_features
from app.detectors.ddos import analyze_dataset as analyze_ddos
from app.detectors.reconnaissance import analyze_dataset as analyze_recon
from app.detectors.beaconing import analyze_dataset as analyze_beacon
from app.detectors.dns_tunnel import analyze_pcap
from app.detectors.encrypted_traffic import analyze_pcap as analyze_encrypted
from app.detectors.exfiltration import analyze_dataset as analyze_exfil
from app.ml.predict import predict


def main():
    parser = argparse.ArgumentParser(
        description="UniShield Windows Security Analyzer"
    )

    parser.add_argument(
        "--pcap",
        required=True,
        help="PCAP file to analyze",
    )

    parser.add_argument(
        "--model",
        default="models/unishield_model.joblib",
        help="ML model",
    )

    parser.add_argument(
        "--output",
        default="data/alerts",
        help="Output directory",
    )

    args = parser.parse_args()

    pcap = Path(args.pcap)
    output = Path(args.output)

    if not pcap.exists():
        raise FileNotFoundError(
            f"PCAP not found: {pcap}"
        )

    output.mkdir(
        parents=True,
        exist_ok=True,
    )

    print()
    print("=" * 70)
    print("UniShield Security Analyzer")
    print("=" * 70)
    print(f"PCAP: {pcap}")
    print("=" * 70)

    # ---------------------------------------------------------
    # 1. Feature extraction
    # ---------------------------------------------------------

    print()
    print("[1/7] Extracting flow features...")

    features = build_features(
        str(pcap)
    )

    feature_file = output / "features.csv"

    features.to_csv(
        feature_file,
        index=False,
    )

    print(
        f"Flows detected: {len(features)}"
    )

    # ---------------------------------------------------------
    # 2. DDoS
    # ---------------------------------------------------------

    print()
    print("[2/7] Running DDoS detector...")

    ddos = analyze_ddos(
        str(feature_file)
    )

    ddos_file = output / "ddos.csv"

    ddos.to_csv(
        ddos_file,
        index=False,
    )

    # ---------------------------------------------------------
    # 3. Recon
    # ---------------------------------------------------------

    print()
    print("[3/7] Running reconnaissance detector...")

    recon = analyze_recon(
        str(feature_file)
    )

    recon_file = output / "recon.csv"

    recon.to_csv(
        recon_file,
        index=False,
    )

    # ---------------------------------------------------------
    # 4. C2 Beaconing
    # ---------------------------------------------------------

    print()
    print("[4/7] Running C2 beaconing detector...")

    beacon = analyze_beacon(
        str(feature_file)
    )

    beacon_file = output / "beacon.csv"

    beacon.to_csv(
        beacon_file,
        index=False,
    )

    # ---------------------------------------------------------
    # 5. DNS / DGA
    # ---------------------------------------------------------

    print()
    print("[5/7] Running DNS/DGA detector...")

    dns = analyze_pcap(
        str(pcap)
    )

    dns_file = output / "dns.csv"

    dns.to_csv(
        dns_file,
        index=False,
    )

    # ---------------------------------------------------------
    # 6. Encrypted traffic
    # ---------------------------------------------------------

    print()
    print("[6/7] Running encrypted-session detector...")

    encrypted = analyze_encrypted(
        str(pcap)
    )

    encrypted_file = output / "encrypted.csv"

    encrypted.to_csv(
        encrypted_file,
        index=False,
    )

    # ---------------------------------------------------------
    # 7. Exfiltration + ML
    # ---------------------------------------------------------

    print()
    print("[7/7] Running exfiltration and ML analysis...")

    exfil = analyze_exfil(
        str(feature_file)
    )

    exfil_file = output / "exfiltration.csv"

    exfil.to_csv(
        exfil_file,
        index=False,
    )

    ml_file = output / "ml_predictions.csv"

    ml = predict(
        args.model,
        str(feature_file),
    )

    ml.to_csv(
        ml_file,
        index=False,
    )

    # ---------------------------------------------------------
    # Summary
    # ---------------------------------------------------------

    print()
    print("=" * 70)
    print("UniShield Analysis Complete")
    print("=" * 70)

    print(
        f"Flows analyzed       : {len(features)}"
    )

    print(
        f"DDoS results         : {len(ddos)}"
    )

    print(
        f"Recon results        : {len(recon)}"
    )

    print(
        f"Beacon results       : {len(beacon)}"
    )

    print(
        f"DNS queries          : {len(dns)}"
    )

    print(
        f"Encrypted flows      : {len(encrypted)}"
    )

    print(
        f"Exfiltration results : {len(exfil)}"
    )

    print(
        f"ML predictions       : {len(ml)}"
    )

    print()
    print(
        f"Output directory: {output}"
    )

    print("=" * 70)


if __name__ == "__main__":
    main()
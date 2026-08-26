from __future__ import annotations

import argparse
import math
import re
from collections import Counter
from pathlib import Path

import pandas as pd
from scapy.all import DNS, DNSQR, IP, rdpcap


# ============================================================
# Utility
# ============================================================

def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0

    counts = Counter(text)
    length = len(text)

    entropy = 0.0

    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return entropy


# ============================================================
# PCAP DNS extraction
# ============================================================

def extract_dns_queries(pcap_path: str) -> list[dict]:

    packets = rdpcap(pcap_path)

    queries = []

    for packet in packets:

        if IP not in packet or DNS not in packet:
            continue

        dns = packet[DNS]

        # DNS query, not response
        if not dns.qr and DNSQR in dns:

            query_name = (
                dns[DNSQR]
                .qname
                .decode(errors="ignore")
                .rstrip(".")
            )

            queries.append(
                {
                    "source_ip": packet[IP].src,
                    "destination_ip": packet[IP].dst,
                    "query": query_name,
                    "timestamp": float(packet.time),
                }
            )

    return queries


# ============================================================
# Feature extraction
# ============================================================

def analyze_query(query: str) -> dict:

    labels = [
        label
        for label in query.split(".")
        if label
    ]

    longest_label = max(
        labels,
        key=len,
        default=""
    )

    normalized = re.sub(
        r"[^a-zA-Z0-9]",
        "",
        longest_label
    )

    entropy = shannon_entropy(
        normalized
    )

    digit_count = sum(
        character.isdigit()
        for character in normalized
    )

    digit_ratio = (
        digit_count / len(normalized)
        if normalized
        else 0.0
    )

    alphabetic_count = sum(
        character.isalpha()
        for character in normalized
    )

    alphabetic_ratio = (
        alphabetic_count / len(normalized)
        if normalized
        else 0.0
    )

    # Base32/Base64/hex-like characteristics.
    hex_characters = sum(
        character.lower() in "0123456789abcdef"
        for character in normalized
    )

    hex_ratio = (
        hex_characters / len(normalized)
        if normalized
        else 0.0
    )

    # Estimate consonant-heavy/random-looking labels.
    vowels = sum(
        character.lower() in "aeiou"
        for character in normalized
        if character.isalpha()
    )

    consonants = sum(
        character.isalpha()
        and character.lower() not in "aeiou"
        for character in normalized
    )

    vowel_ratio = (
        vowels / alphabetic_count
        if alphabetic_count
        else 0.0
    )

    consonant_ratio = (
        consonants / alphabetic_count
        if alphabetic_count
        else 0.0
    )

    return {
        "query_length": len(query),
        "longest_label_length": len(longest_label),
        "label_count": len(labels),
        "entropy": entropy,
        "digit_ratio": digit_ratio,
        "alphabetic_ratio": alphabetic_ratio,
        "hex_ratio": hex_ratio,
        "vowel_ratio": vowel_ratio,
        "consonant_ratio": consonant_ratio,
    }


# ============================================================
# DNS / DGA scoring
# ============================================================

def calculate_dns_score(
    query_features: dict
) -> tuple[int, str, list[str]]:

    score = 0
    evidence: list[str] = []

    strong_indicators = 0
    moderate_indicators = 0

    query_length = query_features[
        "query_length"
    ]

    longest_label_length = query_features[
        "longest_label_length"
    ]

    entropy = query_features[
        "entropy"
    ]

    digit_ratio = query_features[
        "digit_ratio"
    ]

    alphabetic_ratio = query_features[
        "alphabetic_ratio"
    ]

    vowel_ratio = query_features[
        "vowel_ratio"
    ]

    consonant_ratio = query_features[
        "consonant_ratio"
    ]

    # --------------------------------------------------------
    # 1. Query length
    # --------------------------------------------------------

    if query_length >= 120:

        score += 25
        strong_indicators += 1

        evidence.append(
            f"Very long DNS query: "
            f"{query_length} characters"
        )

    elif query_length >= 90:

        score += 18
        strong_indicators += 1

        evidence.append(
            f"Long DNS query: "
            f"{query_length} characters"
        )

    elif query_length >= 60:

        score += 8
        moderate_indicators += 1

        evidence.append(
            f"Elevated DNS query length: "
            f"{query_length} characters"
        )

    # --------------------------------------------------------
    # 2. Long individual label
    # --------------------------------------------------------

    if longest_label_length >= 70:

        score += 25
        strong_indicators += 1

        evidence.append(
            f"Very long DNS label: "
            f"{longest_label_length} characters"
        )

    elif longest_label_length >= 50:

        score += 15
        strong_indicators += 1

        evidence.append(
            f"Long DNS label: "
            f"{longest_label_length} characters"
        )

    elif longest_label_length >= 35:

        score += 5
        moderate_indicators += 1

        evidence.append(
            f"Elevated DNS label length: "
            f"{longest_label_length} characters"
        )

    # --------------------------------------------------------
    # 3. Entropy
    # --------------------------------------------------------

    if entropy >= 4.6:

        score += 25
        strong_indicators += 1

        evidence.append(
            f"Very high label entropy: "
            f"{entropy:.2f}"
        )

    elif entropy >= 4.2:

        score += 15
        strong_indicators += 1

        evidence.append(
            f"High label entropy: "
            f"{entropy:.2f}"
        )

    elif entropy >= 3.7:

        score += 7
        moderate_indicators += 1

        evidence.append(
            f"Elevated label entropy: "
            f"{entropy:.2f}"
        )

    # --------------------------------------------------------
    # 4. Digit concentration
    # --------------------------------------------------------

    if digit_ratio >= 0.50:

        score += 15
        strong_indicators += 1

        evidence.append(
            f"Very high digit ratio: "
            f"{digit_ratio:.2%}"
        )

    elif digit_ratio >= 0.35:

        score += 8
        moderate_indicators += 1

        evidence.append(
            f"Elevated digit ratio: "
            f"{digit_ratio:.2%}"
        )

    # --------------------------------------------------------
    # 5. DGA-like lexical structure
    #
    # DGA names can have unusually low vowel ratios and
    # high consonant/random-character concentration.
    # --------------------------------------------------------

    if (
        longest_label_length >= 20
        and alphabetic_ratio >= 0.70
        and vowel_ratio <= 0.20
        and consonant_ratio >= 0.70
        and entropy >= 3.5
    ):

        score += 20
        strong_indicators += 1

        evidence.append(
            "DGA-like lexical pattern: "
            f"low vowel ratio={vowel_ratio:.2%}, "
            f"entropy={entropy:.2f}"
        )

    # --------------------------------------------------------
    # 6. Corroboration
    # --------------------------------------------------------

    score = min(score, 100)

    if strong_indicators >= 3:

        score = max(score, 75)
        severity = "CRITICAL"

        evidence.append(
            "Multiple independent DNS/DGA indicators "
            "strongly corroborated"
        )

    elif strong_indicators >= 2:

        score = max(score, 50)
        severity = "HIGH"

        evidence.append(
            "Multiple DNS/DGA indicators corroborated"
        )

    elif (
        strong_indicators == 1
        and moderate_indicators >= 2
    ):

        score = max(score, 35)
        severity = "MEDIUM"

        evidence.append(
            "One strong DNS indicator with "
            "supporting evidence"
        )

    elif strong_indicators == 1:

        score = min(score, 29)
        severity = "LOW"

        evidence.append(
            "One suspicious DNS characteristic; "
            "additional evidence required"
        )

    elif moderate_indicators >= 2:

        score = min(score, 24)
        severity = "LOW"

        evidence.append(
            "Weak DNS anomalies; "
            "insufficient evidence for DGA/tunnelling"
        )

    else:

        score = min(score, 10)
        severity = "LOW"

        evidence.append(
            "No significant DGA/DNS tunnelling indicators"
        )

    return score, severity, evidence


# ============================================================
# PCAP analysis
# ============================================================

def analyze_pcap(
    pcap_path: str
) -> pd.DataFrame:

    queries = extract_dns_queries(
        pcap_path
    )

    results = []

    for index, query in enumerate(
        queries,
        start=1
    ):

        features = analyze_query(
            query["query"]
        )

        score, severity, evidence = (
            calculate_dns_score(
                features
            )
        )

        results.append(
            {
                "query_id": index,
                "source_ip": query[
                    "source_ip"
                ],
                "destination_ip": query[
                    "destination_ip"
                ],
                "query": query[
                    "query"
                ],
                "query_length": features[
                    "query_length"
                ],
                "longest_label_length":
                    features[
                        "longest_label_length"
                    ],
                "label_count": features[
                    "label_count"
                ],
                "entropy": features[
                    "entropy"
                ],
                "digit_ratio": features[
                    "digit_ratio"
                ],
                "alphabetic_ratio":
                    features[
                        "alphabetic_ratio"
                    ],
                "vowel_ratio": features[
                    "vowel_ratio"
                ],
                "consonant_ratio":
                    features[
                        "consonant_ratio"
                    ],
                "risk_score": score,
                "severity": severity,
                "evidence": " | ".join(
                    evidence
                ),
            }
        )

    return pd.DataFrame(
        results
    )


# ============================================================
# CLI
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description=(
            "UniShield DGA/DNS tunneling detector"
        )
    )

    parser.add_argument(
        "--pcap",
        required=True,
        help="PCAP file"
    )

    parser.add_argument(
        "--output",
        default="data/features/dns_results.csv",
        help="Output CSV"
    )

    args = parser.parse_args()

    pcap_path = Path(
        args.pcap
    )

    if not pcap_path.exists():
        raise FileNotFoundError(
            f"PCAP not found: {pcap_path}"
        )

    print("Loading PCAP...")
    print(f"PCAP: {pcap_path}")

    results = analyze_pcap(
        str(pcap_path)
    )

    output_path = Path(
        args.output
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    results.to_csv(
        output_path,
        index=False
    )

    print()
    print("=" * 60)
    print(
        "UniShield DGA / DNS Tunnel Detection"
    )
    print("=" * 60)

    print(
        f"DNS queries analyzed: "
        f"{len(results)}"
    )

    print(
        f"Results: {output_path}"
    )

    print("=" * 60)

    if results.empty:

        print()
        print(
            "No DNS queries found in the PCAP."
        )

        return

    for _, result in results.iterrows():

        print()

        print(
            f"Query ID: "
            f"{result['query_id']}"
        )

        print(
            f"Source: "
            f"{result['source_ip']}"
        )

        print(
            f"DNS Server: "
            f"{result['destination_ip']}"
        )

        print(
            f"Query: "
            f"{result['query']}"
        )

        print(
            f"Entropy: "
            f"{result['entropy']:.2f}"
        )

        print(
            f"Digit Ratio: "
            f"{result['digit_ratio']:.2%}"
        )

        print(
            f"Risk Score: "
            f"{result['risk_score']}"
        )

        print(
            f"Severity: "
            f"{result['severity']}"
        )

        print(
            f"Evidence: "
            f"{result['evidence']}"
        )


if __name__ == "__main__":
    main()
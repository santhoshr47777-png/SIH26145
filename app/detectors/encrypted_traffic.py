from __future__ import annotations

import argparse
import statistics
from pathlib import Path

import pandas as pd
from scapy.all import IP, TCP, UDP, rdpcap


def packet_statistics(packets):
    sizes = [len(packet) for packet in packets]

    if not sizes:
        return 0.0, 0.0, 0.0

    average_size = statistics.mean(sizes)

    size_std = (
        statistics.stdev(sizes)
        if len(sizes) > 1
        else 0.0
    )

    size_range = max(sizes) - min(sizes)

    return average_size, size_std, size_range


def timing_statistics(packets):
    timestamps = sorted(
        float(packet.time)
        for packet in packets
    )

    if len(timestamps) < 2:
        return 0.0, 0.0

    intervals = [
        timestamps[i] - timestamps[i - 1]
        for i in range(1, len(timestamps))
    ]

    mean_interval = statistics.mean(intervals)

    std_interval = (
        statistics.stdev(intervals)
        if len(intervals) > 1
        else 0.0
    )

    return mean_interval, std_interval


def identify_encrypted_protocol(packets):

    tcp_443 = False
    udp_443 = False

    for packet in packets:

        if TCP in packet:

            if (
                packet[TCP].sport == 443
                or packet[TCP].dport == 443
            ):
                tcp_443 = True

        elif UDP in packet:

            if (
                packet[UDP].sport == 443
                or packet[UDP].dport == 443
            ):
                udp_443 = True

    if udp_443:
        return "QUIC/UDP-443"

    if tcp_443:
        return "TLS/TCP-443"

    return "UNKNOWN"


def calculate_risk(
    protocol,
    packet_count,
    average_size,
    size_std,
    size_range,
    mean_interval,
    interval_std,
):
    """
    Analyze encrypted-session metadata.

    IMPORTANT:
    TLS/QUIC itself is NOT treated as malicious.

    The score represents behavioral anomaly,
    not proof of malware.
    """

    score = 0
    evidence = []

    strong_indicators = 0
    moderate_indicators = 0

    # --------------------------------------------------------
    # Encryption identification
    # --------------------------------------------------------

    if protocol == "TLS/TCP-443":

        evidence.append(
            "TLS-like TCP/443 metadata observed"
        )

    elif protocol == "QUIC/UDP-443":

        evidence.append(
            "QUIC-like UDP/443 metadata observed"
        )

    else:

        return (
            0,
            "LOW",
            ["No TLS/QUIC candidate flow detected"],
        )

    # --------------------------------------------------------
    # Very small flows are not useful for behavioral analysis
    # --------------------------------------------------------

    if packet_count < 8:

        return (
            0,
            "LOW",
            [
                "Encrypted flow observed but "
                "insufficient packets for behavioral analysis"
            ],
        )

    # --------------------------------------------------------
    # Packet-size behavior
    # --------------------------------------------------------

    if size_std >= 1000:

        score += 20
        strong_indicators += 1

        evidence.append(
            f"Very high packet-size variation: "
            f"{size_std:.2f} bytes"
        )

    elif size_std >= 600:

        score += 12
        moderate_indicators += 1

        evidence.append(
            f"High packet-size variation: "
            f"{size_std:.2f} bytes"
        )

    elif size_std >= 300:

        score += 5
        moderate_indicators += 1

        evidence.append(
            f"Moderate packet-size variation: "
            f"{size_std:.2f} bytes"
        )

    # --------------------------------------------------------
    # Packet-size range
    # --------------------------------------------------------

    if size_range >= 1800:

        score += 15
        strong_indicators += 1

        evidence.append(
            f"Very large packet-size range: "
            f"{size_range:.0f} bytes"
        )

    elif size_range >= 1200:

        score += 8
        moderate_indicators += 1

        evidence.append(
            f"Large packet-size range: "
            f"{size_range:.0f} bytes"
        )

    # --------------------------------------------------------
    # Timing behavior
    # --------------------------------------------------------

    timing_cv = 0.0

    if mean_interval > 0:

        timing_cv = (
            interval_std / mean_interval
        )

        if (
            timing_cv <= 0.10
            and packet_count >= 20
        ):

            score += 20
            strong_indicators += 1

            evidence.append(
                f"Highly regular encrypted-session "
                f"timing: CV={timing_cv:.3f}"
            )

        elif (
            timing_cv <= 0.20
            and packet_count >= 15
        ):

            score += 12
            moderate_indicators += 1

            evidence.append(
                f"Regular encrypted-session "
                f"timing: CV={timing_cv:.3f}"
            )

        elif (
            timing_cv <= 0.35
            and packet_count >= 15
        ):

            score += 5
            moderate_indicators += 1

            evidence.append(
                f"Moderately regular timing: "
                f"CV={timing_cv:.3f}"
            )

    # --------------------------------------------------------
    # Persistent encrypted communication
    # --------------------------------------------------------

    if packet_count >= 100:

        score += 10
        moderate_indicators += 1

        evidence.append(
            f"Persistent encrypted session: "
            f"{packet_count} packets"
        )

    elif packet_count >= 50:

        score += 5
        moderate_indicators += 1

        evidence.append(
            f"Repeated encrypted communication: "
            f"{packet_count} packets"
        )

    # --------------------------------------------------------
    # Corroboration
    # --------------------------------------------------------

    score = min(score, 100)

    if strong_indicators >= 3:

        score = max(score, 75)
        severity = "CRITICAL"

        evidence.append(
            "Multiple independent encrypted-session "
            "anomalies strongly corroborated"
        )

    elif strong_indicators >= 2:

        score = max(score, 50)
        severity = "HIGH"

        evidence.append(
            "Multiple encrypted-session behavioral "
            "anomalies corroborated"
        )

    elif (
        strong_indicators == 1
        and moderate_indicators >= 2
    ):

        score = max(score, 35)
        severity = "MEDIUM"

        evidence.append(
            "One strong encrypted-session anomaly "
            "with supporting evidence"
        )

    elif strong_indicators == 1:

        score = min(score, 29)
        severity = "LOW"

        evidence.append(
            "One encrypted-session anomaly detected; "
            "additional evidence required"
        )

    elif moderate_indicators >= 2:

        score = min(score, 24)
        severity = "LOW"

        evidence.append(
            "Weak encrypted-session anomalies; "
            "insufficient evidence for malicious activity"
        )

    else:

        score = 0
        severity = "LOW"

        evidence.append(
            "Encrypted traffic observed without "
            "significant behavioral anomalies"
        )

    return score, severity, evidence


def analyze_pcap(pcap_path):

    packets = rdpcap(pcap_path)

    results = []

    flows = {}

    for packet in packets:

        if IP not in packet:
            continue

        protocol = identify_encrypted_protocol(
            [packet]
        )

        if protocol == "UNKNOWN":
            continue

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        if TCP in packet:

            source_port = int(
                packet[TCP].sport
            )

            destination_port = int(
                packet[TCP].dport
            )

        elif UDP in packet:

            source_port = int(
                packet[UDP].sport
            )

            destination_port = int(
                packet[UDP].dport
            )

        else:
            continue

        endpoints = sorted(
            [
                (
                    source_ip,
                    source_port,
                ),
                (
                    destination_ip,
                    destination_port,
                ),
            ]
        )

        key = (
            endpoints[0],
            endpoints[1],
            protocol,
        )

        flows.setdefault(
            key,
            []
        ).append(packet)

    for flow_id, (
        key,
        flow_packets,
    ) in enumerate(
        flows.items(),
        start=1,
    ):

        protocol = key[2]

        (
            average_size,
            size_std,
            size_range,
        ) = packet_statistics(
            flow_packets
        )

        (
            mean_interval,
            interval_std,
        ) = timing_statistics(
            flow_packets
        )

        (
            score,
            severity,
            evidence,
        ) = calculate_risk(
            protocol,
            len(flow_packets),
            average_size,
            size_std,
            size_range,
            mean_interval,
            interval_std,
        )

        first_packet = flow_packets[0]

        results.append(
            {
                "flow_id": flow_id,
                "source_ip": first_packet[
                    IP
                ].src,
                "destination_ip": first_packet[
                    IP
                ].dst,
                "protocol": protocol,
                "packet_count": len(
                    flow_packets
                ),
                "average_packet_size":
                    average_size,
                "packet_size_std":
                    size_std,
                "packet_size_range":
                    size_range,
                "interarrival_mean":
                    mean_interval,
                "interarrival_std":
                    interval_std,
                "timing_cv": (
                    interval_std /
                    mean_interval
                    if mean_interval > 0
                    else 0.0
                ),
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


def main():

    parser = argparse.ArgumentParser(
        description=(
            "UniShield TLS/QUIC metadata detector"
        )
    )

    parser.add_argument(
        "--pcap",
        required=True,
        help="Path to PCAP file",
    )

    parser.add_argument(
        "--output",
        default=(
            "data/features/"
            "encrypted_results.csv"
        ),
        help="Output CSV",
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
    print(
        f"PCAP: {pcap_path}"
    )

    results = analyze_pcap(
        str(pcap_path)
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
        "UniShield Encrypted Traffic Detection"
    )
    print("=" * 60)

    print(
        "Encrypted candidate flows: "
        f"{len(results)}"
    )

    print(
        f"Results: {output_path}"
    )

    print("=" * 60)

    if results.empty:

        print()
        print(
            "No TCP/443 or UDP/443 "
            "candidate flows found."
        )

        return

    for _, result in results.iterrows():

        print()

        print(
            f"Flow ID: "
            f"{result['flow_id']}"
        )

        print(
            f"Source: "
            f"{result['source_ip']}"
        )

        print(
            f"Destination: "
            f"{result['destination_ip']}"
        )

        print(
            f"Protocol: "
            f"{result['protocol']}"
        )

        print(
            f"Packets: "
            f"{result['packet_count']}"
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
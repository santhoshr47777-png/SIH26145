from __future__ import annotations

import argparse
import math
import statistics
from collections import Counter
from pathlib import Path

import pandas as pd
from scapy.all import IP, TCP, UDP, rdpcap

from app.flows.flow_engine import load_flows


def safe_ratio(numerator: float, denominator: float) -> float:
    if denominator == 0:
        return 0.0
    return numerator / denominator


def entropy(values: list[str]) -> float:
    if not values:
        return 0.0

    counts = Counter(values)
    total = len(values)

    result = 0.0

    for count in counts.values():
        probability = count / total
        result -= probability * math.log2(probability)

    return result


def packet_statistics(packets):
    sizes = [len(packet) for packet in packets]

    if not sizes:
        return 0.0, 0.0

    average_size = statistics.mean(sizes)

    if len(sizes) > 1:
        size_std = statistics.stdev(sizes)
    else:
        size_std = 0.0

    return average_size, size_std


def interarrival_statistics(packets):
    timestamps = sorted(
        float(packet.time)
        for packet in packets
    )

    if len(timestamps) < 2:
        return 0.0, 0.0

    intervals = [
        timestamps[index] - timestamps[index - 1]
        for index in range(1, len(timestamps))
    ]

    mean_interval = statistics.mean(intervals)

    if len(intervals) > 1:
        std_interval = statistics.stdev(intervals)
    else:
        std_interval = 0.0

    return mean_interval, std_interval


def calculate_extra_features(pcap_path: str):
    packets = rdpcap(pcap_path)

    destination_sources = {}
    destination_ports = {}
    destination_hosts = {}

    all_source_ips = []

    for packet in packets:

        if IP not in packet:
            continue

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        all_source_ips.append(source_ip)

        destination_sources.setdefault(
            destination_ip,
            set()
        ).add(source_ip)

        destination_hosts.setdefault(
            source_ip,
            set()
        ).add(destination_ip)

        if TCP in packet:
            destination_ports.setdefault(
                source_ip,
                set()
            ).add(int(packet[TCP].dport))

        elif UDP in packet:
            destination_ports.setdefault(
                source_ip,
                set()
            ).add(int(packet[UDP].dport))

    return (
        destination_sources,
        destination_ports,
        destination_hosts,
        all_source_ips,
    )


def build_features(pcap_path: str):
    pcap = Path(pcap_path)

    if not pcap.exists():
        raise FileNotFoundError(
            f"PCAP not found: {pcap}"
        )

    print("Loading PCAP...")

    packets = rdpcap(str(pcap))

    print(f"Packets loaded: {len(packets)}")

    flows = load_flows(str(pcap))

    print(f"Flows detected: {len(flows)}")

    (
        destination_sources,
        destination_ports,
        destination_hosts,
        all_source_ips,
    ) = calculate_extra_features(str(pcap))

    rows = []

    for flow_id, flow in enumerate(flows, start=1):

        flow_packets = []

        for packet in packets:

            if IP not in packet:
                continue

            protocol = flow.protocol

            if protocol == "TCP" and TCP not in packet:
                continue

            if protocol == "UDP" and UDP not in packet:
                continue

            if protocol == "ICMP" and "ICMP" not in packet:
                continue

            if (
                packet[IP].src in {
                    flow.source_ip,
                    flow.destination_ip,
                }
                and packet[IP].dst in {
                    flow.source_ip,
                    flow.destination_ip,
                }
            ):
                flow_packets.append(packet)

        average_packet_size, packet_size_std = packet_statistics(
            flow_packets
        )

        interarrival_mean, interarrival_std = (
            interarrival_statistics(flow_packets)
        )

        syn_count = 0

        for packet in flow_packets:
            if TCP in packet:
                flags = int(packet[TCP].flags)

                if flags & 0x02:
                    syn_count += 1

        syn_ratio = safe_ratio(
            syn_count,
            flow.total_packets
        )

        unique_sources = len(
            destination_sources.get(
                flow.destination_ip,
                set()
            )
        )

        unique_destination_ports = len(
            destination_ports.get(
                flow.source_ip,
                set()
            )
        )

        unique_destination_hosts = len(
            destination_hosts.get(
                flow.source_ip,
                set()
            )
        )

        source_ip_entropy = entropy(
            all_source_ips
        )

        outbound_inbound_ratio = safe_ratio(
            flow.forward_bytes,
            flow.reverse_bytes
        )

        row = {
            "flow_id": flow_id,

            "source_ip": flow.source_ip,
            "source_port": flow.source_port,

            "destination_ip": flow.destination_ip,
            "destination_port": flow.destination_port,

            "protocol": flow.protocol,

            "start_time": flow.start_time,
            "duration": flow.duration,

            "total_packets": flow.total_packets,
            "total_bytes": flow.total_bytes,

            "forward_packets": flow.forward_packets,
            "reverse_packets": flow.reverse_packets,

            "forward_bytes": flow.forward_bytes,
            "reverse_bytes": flow.reverse_bytes,

            "packets_per_second": flow.packets_per_second,
            "bytes_per_second": flow.bytes_per_second,

            "forward_packet_ratio": safe_ratio(
                flow.forward_packets,
                flow.total_packets
            ),

            "reverse_packet_ratio": safe_ratio(
                flow.reverse_packets,
                flow.total_packets
            ),

            "forward_byte_ratio": safe_ratio(
                flow.forward_bytes,
                flow.total_bytes
            ),

            "reverse_byte_ratio": safe_ratio(
                flow.reverse_bytes,
                flow.total_bytes
            ),

            "average_packet_size": average_packet_size,
            "packet_size_std": packet_size_std,

            "interarrival_mean": interarrival_mean,
            "interarrival_std": interarrival_std,

            "bytes_per_packet": safe_ratio(
                flow.total_bytes,
                flow.total_packets
            ),

            "syn_count": syn_count,
            "syn_ratio": syn_ratio,

            "unique_sources_to_destination":
                unique_sources,

            "unique_destination_ports":
                unique_destination_ports,

            "unique_destination_hosts":
                unique_destination_hosts,

            "source_ip_entropy":
                source_ip_entropy,

            "outbound_inbound_ratio":
                outbound_inbound_ratio,
        }

        rows.append(row)

    return pd.DataFrame(rows)


def main():

    parser = argparse.ArgumentParser(
        description="UniShield security feature engine"
    )

    parser.add_argument(
        "--pcap",
        required=True,
        help="Path to PCAP file"
    )

    parser.add_argument(
        "--output",
        default="data/features/features.csv",
        help="Output CSV path"
    )

    parser.add_argument(
        "--label",
        default="UNKNOWN",
        choices=[
            "BENIGN",
            "DDOS",
            "RECON",
            "UNKNOWN",
        ],
    )

    args = parser.parse_args()

    dataframe = build_features(args.pcap)

    dataframe["label"] = args.label

    output_path = Path(args.output)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    dataframe.to_csv(
        output_path,
        index=False
    )

    print()
    print("=" * 60)
    print("UniShield Feature Engine")
    print("=" * 60)
    print(f"Dataset written to: {output_path}")
    print(f"Rows: {len(dataframe)}")
    print(f"Features: {len(dataframe.columns)}")
    print("=" * 60)

    if not dataframe.empty:
        print()
        print(dataframe.to_string(index=False))


if __name__ == "__main__":
    main()
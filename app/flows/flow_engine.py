from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional

from scapy.all import IP, TCP, UDP, ICMP, rdpcap


@dataclass
class Flow:
    source_ip: str
    source_port: int
    destination_ip: str
    destination_port: int
    protocol: str

    start_time: float
    end_time: float
    duration: float

    forward_packets: int
    reverse_packets: int

    forward_bytes: int
    reverse_bytes: int

    total_packets: int
    total_bytes: int

    packets_per_second: float
    bytes_per_second: float


def get_protocol(packet) -> Optional[str]:
    if TCP in packet:
        return "TCP"

    if UDP in packet:
        return "UDP"

    if ICMP in packet:
        return "ICMP"

    if IP in packet:
        return str(packet[IP].proto)

    return None


def get_ports(packet) -> tuple[int, int]:
    if TCP in packet:
        return int(packet[TCP].sport), int(packet[TCP].dport)

    if UDP in packet:
        return int(packet[UDP].sport), int(packet[UDP].dport)

    return 0, 0


def flow_key(packet):
    if IP not in packet:
        return None

    protocol = get_protocol(packet)

    if protocol is None:
        return None

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    source_port, destination_port = get_ports(packet)

    endpoint_a = (source_ip, source_port)
    endpoint_b = (destination_ip, destination_port)

    # Canonical ordering gives us a bidirectional flow.
    if endpoint_a <= endpoint_b:
        return (
            source_ip,
            source_port,
            destination_ip,
            destination_port,
            protocol,
        )

    return (
        destination_ip,
        destination_port,
        source_ip,
        source_port,
        protocol,
    )


def load_flows(pcap_path: str) -> list[Flow]:
    path = Path(pcap_path)

    if not path.exists():
        raise FileNotFoundError(f"PCAP not found: {path}")

    packets = rdpcap(str(path))

    print(f"Loading PCAP...")
    print(f"Packets loaded: {len(packets)}")

    flow_data = defaultdict(
        lambda: {
            "packets": [],
            "forward_packets": 0,
            "reverse_packets": 0,
            "forward_bytes": 0,
            "reverse_bytes": 0,
        }
    )

    for packet in packets:
        if IP not in packet:
            continue

        key = flow_key(packet)

        if key is None:
            continue

        (
            canonical_source_ip,
            canonical_source_port,
            canonical_destination_ip,
            canonical_destination_port,
            protocol,
        ) = key

        actual_source_ip = packet[IP].src
        actual_source_port, actual_destination_port = get_ports(packet)

        packet_size = len(packet)

        data = flow_data[key]

        data["packets"].append(packet)

        if (
            actual_source_ip == canonical_source_ip
            and actual_source_port == canonical_source_port
            and actual_destination_port == canonical_destination_port
        ):
            data["forward_packets"] += 1
            data["forward_bytes"] += packet_size
        else:
            data["reverse_packets"] += 1
            data["reverse_bytes"] += packet_size

    flows = []

    for (
        source_ip,
        source_port,
        destination_ip,
        destination_port,
        protocol,
    ), data in flow_data.items():

        packets_for_flow = data["packets"]

        if not packets_for_flow:
            continue

        timestamps = [float(packet.time) for packet in packets_for_flow]

        start_time = min(timestamps)
        end_time = max(timestamps)

        duration = max(end_time - start_time, 0.0)

        forward_packets = data["forward_packets"]
        reverse_packets = data["reverse_packets"]

        forward_bytes = data["forward_bytes"]
        reverse_bytes = data["reverse_bytes"]

        total_packets = forward_packets + reverse_packets
        total_bytes = forward_bytes + reverse_bytes

        rate_duration = max(duration, 1e-9)

        packets_per_second = total_packets / rate_duration
        bytes_per_second = total_bytes / rate_duration

        flow = Flow(
            source_ip=source_ip,
            source_port=source_port,
            destination_ip=destination_ip,
            destination_port=destination_port,
            protocol=protocol,
            start_time=start_time,
            end_time=end_time,
            duration=duration,
            forward_packets=forward_packets,
            reverse_packets=reverse_packets,
            forward_bytes=forward_bytes,
            reverse_bytes=reverse_bytes,
            total_packets=total_packets,
            total_bytes=total_bytes,
            packets_per_second=packets_per_second,
            bytes_per_second=bytes_per_second,
        )

        flows.append(flow)

    return flows


def print_flows(flows: list[Flow]):

    print(f"Bidirectional flows: {len(flows)}")

    for index, flow in enumerate(flows, start=1):

        print()
        print(f"FLOW #{index}")
        print("-" * 60)

        for key, value in asdict(flow).items():
            print(f"{key:25}: {value}")


def main():

    parser = argparse.ArgumentParser(
        description="UniShield bidirectional flow engine"
    )

    parser.add_argument(
        "--pcap",
        required=True,
        help="Path to PCAP file",
    )

    args = parser.parse_args()

    flows = load_flows(args.pcap)

    print_flows(flows)


if __name__ == "__main__":
    main()
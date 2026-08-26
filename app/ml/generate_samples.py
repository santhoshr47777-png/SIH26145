from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd


FEATURES = [
    "flow_id",
    "source_ip",
    "source_port",
    "destination_ip",
    "destination_port",
    "protocol",
    "start_time",
    "duration",
    "total_packets",
    "total_bytes",
    "forward_packets",
    "reverse_packets",
    "forward_bytes",
    "reverse_bytes",
    "packets_per_second",
    "bytes_per_second",
    "forward_packet_ratio",
    "reverse_packet_ratio",
    "forward_byte_ratio",
    "reverse_byte_ratio",
    "average_packet_size",
    "packet_size_std",
    "interarrival_mean",
    "interarrival_std",
    "bytes_per_packet",
    "syn_count",
    "syn_ratio",
    "unique_sources_to_destination",
    "unique_destination_ports",
    "unique_destination_hosts",
    "source_ip_entropy",
    "outbound_inbound_ratio",
    "label",
]


def make_sample(
    flow_id: int,
    label: str,
    protocol: str,
    packets: int,
    bytes_total: int,
    duration: float,
    syn_count: int,
    destination_ports: int,
    destination_hosts: int,
    source_count: int,
    interarrival_mean: float,
    interarrival_std: float,
    outbound_ratio: float,
) -> dict:

    forward_packets = max(
        1,
        int(packets * 0.55),
    )

    reverse_packets = max(
        0,
        packets - forward_packets,
    )

    forward_bytes = int(
        bytes_total
        * outbound_ratio
        / (1 + outbound_ratio)
    )

    reverse_bytes = (
        bytes_total - forward_bytes
    )

    packets_per_second = (
        packets / duration
        if duration > 0
        else 0
    )

    bytes_per_second = (
        bytes_total / duration
        if duration > 0
        else 0
    )

    return {
        "flow_id": flow_id,
        "source_ip": "10.10.0.10",
        "source_port": 40000 + flow_id,
        "destination_ip": "10.10.0.20",
        "destination_port": (
            443 if protocol == "TCP" else 53
        ),
        "protocol": protocol,
        "start_time": 1700000000 + flow_id,
        "duration": duration,
        "total_packets": packets,
        "total_bytes": bytes_total,
        "forward_packets": forward_packets,
        "reverse_packets": reverse_packets,
        "forward_bytes": forward_bytes,
        "reverse_bytes": reverse_bytes,
        "packets_per_second": packets_per_second,
        "bytes_per_second": bytes_per_second,
        "forward_packet_ratio": (
            forward_packets / packets
        ),
        "reverse_packet_ratio": (
            reverse_packets / packets
        ),
        "forward_byte_ratio": (
            forward_bytes / bytes_total
            if bytes_total
            else 0
        ),
        "reverse_byte_ratio": (
            reverse_bytes / bytes_total
            if bytes_total
            else 0
        ),
        "average_packet_size": (
            bytes_total / packets
            if packets
            else 0
        ),
        "packet_size_std": (
            50 if protocol == "TCP" else 10
        ),
        "interarrival_mean": interarrival_mean,
        "interarrival_std": interarrival_std,
        "bytes_per_packet": (
            bytes_total / packets
            if packets
            else 0
        ),
        "syn_count": syn_count,
        "syn_ratio": (
            syn_count / packets
            if packets
            else 0
        ),
        "unique_sources_to_destination": source_count,
        "unique_destination_ports": destination_ports,
        "unique_destination_hosts": destination_hosts,
        "source_ip_entropy": (
            0.5 if source_count <= 2 else 3.5
        ),
        "outbound_inbound_ratio": (
            outbound_ratio
        ),
        "label": label,
    }


def generate_samples(
    samples_per_class: int = 20,
) -> pd.DataFrame:

    rows = []
    flow_id = 1

    for _ in range(samples_per_class):

        # BENIGN
        rows.append(
            make_sample(
                flow_id,
                "BENIGN",
                "TCP",
                25,
                10000,
                2.0,
                1,
                1,
                1,
                1,
                0.08,
                0.03,
                0.5,
            )
        )
        flow_id += 1

        # DDOS
        rows.append(
            make_sample(
                flow_id,
                "DDOS",
                "TCP",
                15000,
                1500000,
                2.0,
                12000,
                1,
                1,
                500,
                0.0001,
                0.00005,
                1.2,
            )
        )
        flow_id += 1

        # RECON
        rows.append(
            make_sample(
                flow_id,
                "RECON",
                "TCP",
                150,
                12000,
                2.0,
                80,
                100,
                50,
                1,
                0.02,
                0.04,
                0.7,
            )
        )
        flow_id += 1

        # C2 BEACONING
        rows.append(
            make_sample(
                flow_id,
                "C2_BEACONING",
                "TCP",
                30,
                9000,
                60.0,
                1,
                1,
                1,
                1,
                2.0,
                0.05,
                0.8,
            )
        )
        flow_id += 1

        # DGA / DNS TUNNEL
        rows.append(
            make_sample(
                flow_id,
                "DGA_DNS_TUNNEL",
                "UDP",
                80,
                30000,
                15.0,
                0,
                1,
                1,
                1,
                0.18,
                0.12,
                0.9,
            )
        )
        flow_id += 1

        # ENCRYPTED SESSION
        rows.append(
            make_sample(
                flow_id,
                "ENCRYPTED_SESSION",
                "TCP",
                60,
                50000,
                8.0,
                1,
                1,
                1,
                1,
                0.12,
                0.04,
                0.55,
            )
        )
        flow_id += 1

        # DATA EXFILTRATION
        rows.append(
            make_sample(
                flow_id,
                "DATA_EXFILTRATION",
                "TCP",
                1000,
                20000000,
                180.0,
                1,
                1,
                1,
                1,
                0.18,
                0.10,
                20.0,
            )
        )
        flow_id += 1

    return pd.DataFrame(
        rows,
        columns=FEATURES,
    )


def main():

    parser = argparse.ArgumentParser(
        description="Generate safe synthetic UniShield ML data"
    )

    parser.add_argument(
        "--samples-per-class",
        type=int,
        default=20,
    )

    parser.add_argument(
        "--output",
        default="data/ml/raw/synthetic_training.csv",
    )

    args = parser.parse_args()

    if args.samples_per_class < 1:
        raise ValueError(
            "samples-per-class must be at least 1"
        )

    dataframe = generate_samples(
        args.samples_per_class
    )

    output_path = Path(
        args.output
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    dataframe.to_csv(
        output_path,
        index=False,
    )

    print("=" * 60)
    print("UniShield Synthetic ML Dataset")
    print("=" * 60)
    print(
        f"Rows: {len(dataframe)}"
    )
    print(
        f"Features: {len(dataframe.columns)}"
    )
    print()
    print(
        dataframe["label"].value_counts()
    )
    print()
    print(
        f"Written to: {output_path}"
    )


if __name__ == "__main__":
    main()
from __future__ import annotations
import re
import subprocess

import argparse
from datetime import datetime
from pathlib import Path

from scapy.all import AsyncSniffer, get_if_list, wrpcap

def get_wifi_interface():
    """
    Find the Npcap interface for the active Windows Wi-Fi adapter.
    """

    try:
        result = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                r"""
                $adapter = Get-NetAdapter |
                    Where-Object {
                        $_.Status -eq "Up" -and
                        $_.Name -eq "Wi-Fi"
                    } |
                    Select-Object -First 1

                if ($adapter) {
                    $adapter.InterfaceGuid
                }
                """
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )

        guid = result.stdout.strip()

        print(f"Windows Wi-Fi GUID: {guid}")

        if not guid:
            return None

        guid = guid.strip("{}").lower()

        print("Searching Npcap interfaces...")

        for interface in get_if_list():

            match = re.search(
                r"\{([0-9a-fA-F-]{36})\}",
                interface,
            )

            if not match:
                continue

            npf_guid = match.group(1).lower()

            print(
                f"  Npcap: {npf_guid}"
            )

            if npf_guid == guid:
                return interface

    except Exception as exc:
        print(
            f"Wi-Fi interface detection error: {exc}"
        )

    return None
def capture(interface: str, duration: int, output: str):
    output_path = Path(output)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    print("=" * 60)
    print("UniShield Live Network Capture")
    print("=" * 60)

    print(f"Interface : {interface}")
    print(f"Duration  : {duration} seconds")
    print(f"Output    : {output_path}")
    print()

    packets = []

    sniffer = AsyncSniffer(
        iface=interface,
        prn=packets.append,
        store=False
    )

    print("● CAPTURE STARTED")
    print("Capturing network traffic...")
    print()

    sniffer.start()

    try:
        import time
        time.sleep(duration)

    finally:
        sniffer.stop()

    print("● CAPTURE STOPPED")

    wrpcap(
        str(output_path),
        packets
    )

    print()
    print("=" * 60)
    print("Capture complete")
    print("=" * 60)
    print(f"Packets captured : {len(packets)}")
    print(f"PCAP file        : {output_path}")
    print("=" * 60)


def main():

    parser = argparse.ArgumentParser(
        description="UniShield passive network capture"
    )
    parser.add_argument(
    "--auto",
    action="store_true",
    help="Automatically select the active Wi-Fi Npcap interface",
)

    parser.add_argument(
        "--list",
        action="store_true",
        help="List available network interfaces"
    )

    parser.add_argument(
        "--interface",
        help="Network interface to capture"
    )

    parser.add_argument(
        "--duration",
        type=int,
        default=30,
        help="Capture duration in seconds"
    )

    parser.add_argument(
        "--output",
        default=None,
        help="Output PCAP file"
    )

    args = parser.parse_args()

    if args.list:
        list_interfaces()
        return

        if args.auto:
            args.interface = get_wifi_interface()

        if not args.interface:
            parser.error(
            "Could not automatically locate the active Wi-Fi Npcap interface"
        )

    print(f"Auto-selected Wi-Fi interface: {args.interface}")

    if not args.interface:
        parser.error(
        "--interface is required unless --list or --auto is used"
    )
    output = args.output

    if output is None:

        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        )

        output = (
            f"data/pcap/live/"
            f"capture_{timestamp}.pcap"
        )

    capture(
        args.interface,
        args.duration,
        output
    )


if __name__ == "__main__":
    main()
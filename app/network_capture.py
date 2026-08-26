from __future__ import annotations

import argparse
import subprocess
import time
from datetime import datetime
from pathlib import Path

from scapy.all import AsyncSniffer, get_if_list, wrpcap


def get_wifi_interface():
    """
    Automatically locate the active Windows Wi-Fi adapter
    and return the corresponding Npcap interface.
    """

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                (
                    "Get-NetAdapter -Name 'Wi-Fi' "
                    "-ErrorAction SilentlyContinue | "
                    "Select-Object -ExpandProperty InterfaceGuid"
                ),
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )

        guid = result.stdout.strip()

        if not guid:
            print(
                "Wi-Fi adapter GUID could not be detected."
            )
            return None

        # Remove braces if PowerShell returned them.
        guid = guid.strip("{}")

        npf_interface = (
            rf"\Device\NPF_{{{guid}}}"
        )

        # Check Scapy/Npcap interfaces.
        interfaces = get_if_list()

        # Exact match.
        for interface in interfaces:

            if interface.lower() == npf_interface.lower():
                return interface

        # GUID-based fallback.
        guid_lower = guid.lower()

        for interface in interfaces:

            if guid_lower in interface.lower():
                return interface

        print(
            "Wi-Fi adapter found, but matching "
            "Npcap interface was not found."
        )

        print("Detected Npcap interfaces:")

        for interface in interfaces:
            print(
                f"  {interface}"
            )

    except subprocess.TimeoutExpired:

        print(
            "Wi-Fi interface detection timed out."
        )

    except Exception as exc:

        print(
            f"Wi-Fi interface detection error: {exc}"
        )

    return None


def list_interfaces():
    """
    Display interfaces visible to Scapy/Npcap.
    """

    print(
        "Available network interfaces:"
    )

    print(
        "=" * 60
    )

    interfaces = get_if_list()

    if not interfaces:

        print(
            "No Scapy/Npcap interfaces found."
        )

        return

    for index, interface in enumerate(
        interfaces,
        start=1,
    ):

        print(
            f"{index}. {interface}"
        )


def capture(
    interface: str,
    duration: int,
    output: str,
):
    """
    Capture packets from the selected Npcap interface.
    """

    output_path = Path(
        output
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    print(
        "=" * 60
    )

    print(
        "UniShield Live Network Capture"
    )

    print(
        "=" * 60
    )

    print(
        f"Interface : {interface}"
    )

    print(
        f"Duration  : {duration} seconds"
    )

    print(
        f"Output    : {output_path}"
    )

    print()

    packets = []

    try:

        sniffer = AsyncSniffer(
            iface=interface,
            prn=packets.append,
            store=False,
        )

        print(
            "[CAPTURE STARTED]"
        )

        print(
            "Capturing network traffic..."
        )

        print()

        sniffer.start()

        try:

            time.sleep(
                duration
            )

        finally:

            sniffer.stop()

        print(
            "[CAPTURE STOPPED]"
        )

        wrpcap(
            str(output_path),
            packets,
        )

        print()

        print(
            "=" * 60
        )

        print(
            "Capture complete"
        )

        print(
            "=" * 60
        )

        print(
            f"Packets captured : {len(packets)}"
        )

        print(
            f"PCAP file        : {output_path}"
        )

        print(
            "=" * 60
        )

    except Exception as exc:

        print()

        print(
            "[CAPTURE ERROR]"
        )

        print(
            f"{type(exc).__name__}: {exc}"
        )

        # Make sure a partial capture is not silently
        # reported as successful.
        if output_path.exists():

            try:

                if output_path.stat().st_size == 0:
                    output_path.unlink()

            except OSError:
                pass

        raise


def main():

    parser = argparse.ArgumentParser(
        description=(
            "UniShield passive network capture"
        )
    )

    parser.add_argument(
        "--auto",
        action="store_true",
        help=(
            "Automatically select the active "
            "Wi-Fi Npcap interface"
        ),
    )

    parser.add_argument(
        "--list",
        action="store_true",
        help=(
            "List available network interfaces"
        ),
    )

    parser.add_argument(
        "--interface",
        help=(
            "Network interface to capture"
        ),
    )

    parser.add_argument(
        "--duration",
        type=int,
        default=30,
        help=(
            "Capture duration in seconds"
        ),
    )

    parser.add_argument(
        "--output",
        default=None,
        help=(
            "Output PCAP file"
        ),
    )

    args = parser.parse_args()

    # ---------------------------------------------------------
    # LIST INTERFACES
    # ---------------------------------------------------------

    if args.list:

        list_interfaces()

        return

    # ---------------------------------------------------------
    # AUTOMATIC INTERFACE SELECTION
    # ---------------------------------------------------------

    if args.auto:

        args.interface = (
            get_wifi_interface()
        )

        print(
            "Auto-selected Wi-Fi interface: "
            f"{args.interface}"
        )

        if not args.interface:

            parser.error(
                "Could not automatically locate "
                "the active Wi-Fi Npcap interface"
            )

    # ---------------------------------------------------------
    # MANUAL INTERFACE
    # ---------------------------------------------------------

    elif not args.interface:

        parser.error(
            "--interface is required unless "
            "--list or --auto is used"
        )

    # ---------------------------------------------------------
    # VALIDATE DURATION
    # ---------------------------------------------------------

    if args.duration <= 0:

        parser.error(
            "--duration must be greater than 0"
        )

    # ---------------------------------------------------------
    # OUTPUT FILE
    # ---------------------------------------------------------

    output = args.output

    if output is None:

        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S_%f"
        )

        output = (
            f"data/pcap/live/"
            f"live_{timestamp}.pcap"
        )

    # ---------------------------------------------------------
    # START CAPTURE
    # ---------------------------------------------------------

    capture(
        args.interface,
        args.duration,
        output,
    )


if __name__ == "__main__":
    main()
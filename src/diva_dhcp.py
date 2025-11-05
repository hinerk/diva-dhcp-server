#!/usr/bin/env python3
"""
Minimal stateless DHCP server that always offers/acks the same IP
for a single UUT on a test bench.

Requirements:
  - Python 3.8+
  - scapy (pip install scapy)
  - Run as root/admin (needs raw sockets)

Usage example:
  sudo python3 dhcp_fixed.py \
    --iface eth0 \
    --offer-ip 192.168.10.50 \
    --server-ip 192.168.10.1 \
    --router 192.168.10.1 \
    --dns 192.168.10.1 \
    --subnet 255.255.255.0 \
    --lease 86400

Notes:
  - Always responds to DHCPDISCOVER with DHCPOFFER and to DHCPREQUEST
    with DHCPACK for the configured IP.
  - Stateless: no persistence, no lease table.
  - Always broadcasts replies to avoid unicast quirks before the UUT
    has configured its IP.
  - Designed for an isolated test network with exactly one client.
"""
from __future__ import annotations

import argparse
import ipaddress
import logging
from multiprocessing.sharedctypes import Synchronized, Value
from typing import Optional

from scapy.all import (
    BOOTP,
    DHCP,
    IP,
    UDP,
    Ether,
    sniff,
    sendp,
)

# DHCP option constants
DHCP_MSGTYPE = 53
DHCP_SERVER_ID = 54
DHCP_REQ_IP = 50
DHCP_LEASE_TIME = 51
DHCP_RENEWAL_TIME = 58
DHCP_REBINDING_TIME = 59

DHCP_DISCOVER = 1
DHCP_OFFER = 2
DHCP_REQUEST = 3
DHCP_DECLINE = 4
DHCP_ACK = 5
DHCP_NAK = 6
DHCP_RELEASE = 7
DHCP_INFORM = 8

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
BROADCAST_IP = "255.255.255.255"


def parse_args():
    p = argparse.ArgumentParser(description="Stateless fixed-IP DHCP server")
    p.add_argument("--iface", required=True, help="Interface to listen/send on (e.g., eth0)")
    p.add_argument("--offer-ip", required=True, help="The IPv4 address to always offer/ack")
    p.add_argument("--server-ip", required=True, help="The server identifier (and src IP)")
    p.add_argument("--mac-starts-with", default=None, help="Only serve clients whose MAC address starts with this prefix (e.g. 'aa:bb:cc').")
    p.add_argument("--router", default=None, help="Default gateway option (router)")
    p.add_argument("--dns", default=None, help="DNS server option")
    p.add_argument("--subnet", default="255.255.255.0", help="Subnet mask option")
    p.add_argument("--lease", type=int, default=86400, help="Lease time in seconds (default 1 day)")
    p.add_argument("--verbose", action="store_true", help="Enable debug logging")
    return p.parse_args()


def opt_value(options, code) -> Optional[bytes]:
    """Small helper to pull an option value by numeric code from scapy DHCP options list."""
    for k, v in options:
        if k == "end":
            break
        if isinstance(k, int) and k == code:
            return v
        if isinstance(k, str) and k == "message-type" and code == DHCP_MSGTYPE:
            return v
        if isinstance(k, str) and k == "requested_addr" and code == DHCP_REQ_IP:
            return v
    return None


def msg_type_str(t: int) -> str:
    return {
        DHCP_DISCOVER: "DISCOVER",
        DHCP_OFFER: "OFFER",
        DHCP_REQUEST: "REQUEST",
        DHCP_DECLINE: "DECLINE",
        DHCP_ACK: "ACK",
        DHCP_NAK: "NAK",
        DHCP_RELEASE: "RELEASE",
        DHCP_INFORM: "INFORM",
    }.get(t, f"UNKNOWN({t})")


def make_common_options(server_ip: str, subnet: str, router: Optional[str],
                        dns: Optional[str], lease: int):
    opts = [
        ("server_id", server_ip),
        ("subnet_mask", subnet),
        ("lease_time", lease),
        ("renewal_time", max(1, lease // 2)),
        ("rebinding_time", max(1, int(lease * 0.875))),
    ]
    if router:
        opts.append(("router", router))
    if dns:
        opts.append(("name_server", dns))
    opts.append("end")
    return opts


def send_dhcp_reply(
        iface: str,
        client_mac: str,
        xid: int,
        your_ip: str,
        server_ip: str,
        msgtype: int,
        options: list,
):
    """Craft and broadcast a DHCP reply (OFFER or ACK)."""
    bootp = BOOTP(op=2, yiaddr=your_ip, siaddr=server_ip,
                  chaddr=bytes.fromhex(client_mac.replace(":", "")), xid=xid,
                  flags=0x8000)
    dhcp_opts = [("message-type", msgtype)] + options

    pkt = (
            Ether(dst=BROADCAST_MAC)
            / IP(src=server_ip, dst=BROADCAST_IP)
            / UDP(sport=67, dport=68)
            / bootp
            / DHCP(options=dhcp_opts)
    )
    sendp(pkt, iface=iface, verbose=0)


class DivaDHCPServer:
    def __init__(
            self,
            iface: str,
            offer_ip: str,
            server_ip: str,
            mac_starts_with: str | None = None,
            router: str | None = None,
            dns: str | None = None,
            subnet: str = "255.255.255.0",
            lease: int = 3600,
            running: Synchronized | None = None,
    ):
        """A DHCP server which is quite picky when it comes to whom to serve.

        Args:
            iface: interface to operate on
            offer_ip: the one IP which is always offered
            server_ip: the server IP
            mac_starts_with: only offer IP to clients whose MAC address
            starts with a certain string. Must be lower-case and
            column-separated.
            router: gateway to offer.
            dns: DNS server to offer
            subnet: subnet to offer.
            lease: lease duration in seconds.
            running: a multiprocessing synchronized bool. As long as it
            evaluates True, the server keeps running.
        """
        # Validate IPs early
        self.iface = iface
        self.offer_ip = str(ipaddress.IPv4Address(offer_ip))
        self.server_ip = str(ipaddress.IPv4Address(server_ip))
        self.mac_starts_with = mac_starts_with
        self.router = str(ipaddress.IPv4Address(router)) if router else None
        self.dns = str(ipaddress.IPv4Address(dns)) if dns else None
        self.subnet = str(ipaddress.IPv4Address(subnet))
        self.lease = int(lease)
        self.running = running or Value("b", True)
        self.common_opts = make_common_options(self.server_ip, self.subnet,
                                               self.router, self.dns,
                                               self.lease)

    def handle(self, pkt):
        if not (pkt.haslayer(BOOTP) and pkt.haslayer(DHCP)):
            return

        bootp = pkt[BOOTP]
        dhcp = pkt[DHCP]
        opts = dhcp.options

        if not hasattr(pkt, "fields"):
            return
        if "src" not in pkt.fields:
            return
        if (self.mac_starts_with is not None and
                not pkt.fields["src"].lower().startswith(self.mac_starts_with)):
            return

        # Extract message type
        mtype_raw = opt_value(opts, DHCP_MSGTYPE)
        if mtype_raw is None:
            return
        msgtype = int(mtype_raw)

        client_mac = ":".join(f"{b:02x}" for b in bootp.chaddr[:6])
        xid = bootp.xid

        logging.info(
            "Got DHCP %s from %s (xid=0x%08x)", msg_type_str(msgtype),
            client_mac, xid
        )

        if msgtype == DHCP_DISCOVER:
            logging.info("→ Sending DHCPOFFER %s", self.offer_ip)
            send_dhcp_reply(self.iface, client_mac, xid, self.offer_ip,
                            self.server_ip, DHCP_OFFER, self.common_opts)
        elif msgtype == DHCP_REQUEST:
            req_ip = opt_value(opts, DHCP_REQ_IP)
            if req_ip:
                try:
                    req_ip_str = str(ipaddress.IPv4Address(req_ip))
                except Exception:
                    req_ip_str = "<parse-error>"
                logging.info("Client requested IP: %s (ignoring, will ACK %s)",
                             req_ip_str, self.offer_ip)
            else:
                logging.info("No requested_ip option; will ACK %s",
                             self.offer_ip)

            logging.info("→ Sending DHCPACK %s", self.offer_ip)
            send_dhcp_reply(self.iface, client_mac, xid, self.offer_ip,
                            self.server_ip, DHCP_ACK, self.common_opts)
        else:
            # Ignore other types in this minimal server
            logging.debug("Ignoring DHCP message type %s",
                          msg_type_str(msgtype))

    def serve(self):
        # Only process client->server DHCP (avoid sniffing our own replies)
        bpf = "udp and src port 68 and dst port 67"
        logging.info("Listening on %s; fixed IP=%s, server_ip=%s",
                     self.iface, self.offer_ip, self.server_ip)
        # Use short, repeated sniffs so we can be interrupted cleanly
        # (KeyboardInterrupt or external control)
        while self.running:
            sniff(filter=bpf, prn=self.handle, store=False,
                  iface=self.iface, timeout=1)


def main():
    args = parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="[%(asctime)s] %(levelname)s: %(message)s")
    srv = DivaDHCPServer(
        iface=args.iface,
        offer_ip=args.offer_ip,
        server_ip=args.server_ip,
        router=args.router,
        dns=args.dns,
        subnet=args.subnet,
        lease=args.lease,
    )
    try:
        srv.serve()
    except KeyboardInterrupt:
        print("\nShutting down…")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Live Linux kernel integration test for ipv8.ko (IPv4 fallback + IPv8-in-IPv4 tunnel)."""
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KO = ROOT / "kernel" / "ipv8.ko"
CTL = ROOT / "build" / "ipv8ctl"
ETH_P_IPV8 = 0x8080
IPPROTO_IPV8 = 253


def csum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def build_ipv8_pkt(src_rn: int, src_la: bytes, dst_rn: int, dst_la: bytes,
                   proto: int, ttl: int, payload: bytes) -> bytes:
    tot_len = 28 + len(payload)
    hdr0 = struct.pack(
        "!BBHHHBBH4s4s4s4s",
        (8 << 4) | 7,  # version=8, ihl=7 (28 bytes)
        0,             # tos
        tot_len,
        0x1234,        # id
        0,             # frag_off
        ttl,
        proto,
        0,             # check placeholder
        struct.pack("!I", src_rn),
        src_la,
        struct.pack("!I", dst_rn),
        dst_la,
    )
    chk = csum16(hdr0)
    hdr = hdr0[:10] + struct.pack("!H", chk) + hdr0[12:]
    return hdr + payload


def build_icmp_echo() -> bytes:
    icmp0 = struct.pack("!BBHHH", 8, 0, 0, 0x4242, 1) + b"ipv8test"
    chk = csum16(icmp0)
    return icmp0[:2] + struct.pack("!H", chk) + icmp0[4:]


def run(cmd, check=True):
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def parse_stats(out: str) -> dict:
    res = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            res[k.strip()] = int(v.strip())
    return res


def main():
    run(["insmod", str(KO)])
    try:
        # Configure 8-in-4 tunnel route for 64512-10.0.0.0/24 via 127.0.0.1
        r = run([str(CTL), "route", "add", "64512-10.0.0.0/24", "via4", "127.0.0.1", "mode", "native"])
        print(r.stdout.strip())

        # Test A: IPv8-in-IPv4 (proto 253) carrying IPv4-compatible IPv8 (RN=0) + ICMP Echo
        icmp = build_icmp_echo()
        pkt_v4compat = build_ipv8_pkt(
            0, socket.inet_aton("127.0.0.1"),
            0, socket.inet_aton("127.0.0.1"),
            proto=1, ttl=64, payload=icmp,
        )
        s_ip = socket.socket(socket.AF_INET, socket.SOCK_RAW, IPPROTO_IPV8)
        s_ip.sendto(pkt_v4compat, ("127.0.0.1", 0))
        s_ip.close()

        # Test B: Native ETH_P_IPV8 (0x8080) on lo -> FIB match -> 8-in-4 tunnel encap -> decap
        pkt_native = build_ipv8_pkt(
            64512, socket.inet_aton("10.0.0.2"),
            64512, socket.inet_aton("10.0.0.1"),
            proto=17, ttl=2, payload=b"hello-ipv8",
        )
        eth = b"\x00" * 12 + struct.pack("!H", ETH_P_IPV8) + pkt_native
        s_eth = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IPV8))
        s_eth.bind(("lo", 0))
        s_eth.send(eth)
        s_eth.close()

        time.sleep(0.2)
        stats_out = run([str(CTL), "stats"]).stdout
        print(stats_out.strip())
        stats = parse_stats(stats_out)

        assert stats["rx_packets"] >= 3, f"expected >=3 rx_packets, got {stats}"
        assert stats["rx_v4_compat"] >= 1, f"expected >=1 rx_v4_compat, got {stats}"
        assert stats["fwd_packets"] >= 1, f"expected >=1 fwd_packets, got {stats}"
        print("LIVE KERNEL TEST PASSED!")

        r = run([str(CTL), "route", "del", "64512-10.0.0.0/24"])
        print(r.stdout.strip())
    finally:
        run(["rmmod", "ipv8"], check=False)


if __name__ == "__main__":
    sys.exit(main())

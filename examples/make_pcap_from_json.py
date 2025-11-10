#!/usr/bin/env python3
# Generate PCAP packets from a parser-only JSON by covering parse graph paths.
# Usage:
#   python3 make_pcap_from_json.py --json <parser_only.json> --out <output.pcap> [--count 10000]

import argparse
import json
import os
import random
import struct
from pathlib import Path


def write_pcap(packets, path):
    gh = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)  # LINKTYPE_ETHERNET
    with open(path, 'wb') as f:
        f.write(gh)
        for data in packets:
            ts_sec, ts_usec = 0, 0
            incl_len = orig_len = len(data)
            f.write(struct.pack('<IIII', ts_sec, ts_usec, incl_len, orig_len))
            f.write(data)


def mac_bytes(n: int) -> bytes:
    return bytes([
        (n >> 40) & 0xff, (n >> 32) & 0xff, (n >> 24) & 0xff,
        (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff
    ])


def build_eth(ethertype: int, payload: bytes) -> bytes:
    dst = mac_bytes(0x001122334455)
    src = mac_bytes(0x66778899aabb)
    return dst + src + struct.pack('!H', ethertype & 0xFFFF) + payload


def build_ipv4(payload: bytes, proto: int = 17) -> bytes:
    ver_ihl = 0x45
    dscp_ecn = 0
    total_len = 20 + len(payload)
    identification = 0x1234
    flags_frag = 0x4000
    ttl = 64
    protocol = proto & 0xFF
    checksum = 0
    src = struct.pack('!I', 0xc0a80101)  # 192.168.1.1
    dst = struct.pack('!I', 0xc0a80102)  # 192.168.1.2
    hdr = struct.pack('!BBHHHBBH4s4s', ver_ihl, dscp_ecn, total_len, identification,
                      flags_frag, ttl, protocol, checksum, src, dst)
    return hdr + payload


def build_udp(payload: bytes, src_port: int = 12345, dst_port: int = 80) -> bytes:
    length = 8 + len(payload)
    checksum = 0
    return struct.pack('!HHHH', src_port & 0xFFFF, dst_port & 0xFFFF, length & 0xFFFF, checksum) + payload


def build_tcp(payload: bytes, src_port: int = 1234, dst_port: int = 80) -> bytes:
    seq = 1
    ack = 0
    off_res_flags = (5 << 12) | 0x18  # data offset 5, PSH+ACK
    win = 4096
    csum = 0
    urgp = 0
    hdr = struct.pack('!HHIIHHHH', src_port & 0xFFFF, dst_port & 0xFFFF, seq, ack,
                      off_res_flags, win, csum, urgp)
    return hdr + payload


def build_icmp_echo(payload: bytes, typ: int = 8, code: int = 0) -> bytes:
    csum = 0
    ident = 0x1234
    seq = 1
    hdr = struct.pack('!BBHHH', typ & 0xFF, code & 0xFF, csum, ident & 0xFFFF, seq & 0xFFFF)
    return hdr + payload


def build_vlan(vid: int, inner_ethertype: int, inner_payload: bytes) -> bytes:
    tci = (0 << 13) | (0 << 12) | (vid & 0x0fff)
    vlan_hdr = struct.pack('!HH', 0x8100, tci) + struct.pack('!H', inner_ethertype & 0xFFFF)
    return vlan_hdr + inner_payload


def build_mpls(labels, inner_ethertype: int, inner_payload: bytes) -> bytes:
    segs = []
    for i, lab in enumerate(labels):
        entry = ((lab & 0xfffff) << 12) | (0 << 9) | (((1 if i == len(labels) - 1 else 0) & 1) << 8) | (64)
        segs.append(struct.pack('!I', entry))
    return b''.join(segs) + struct.pack('!H', inner_ethertype & 0xFFFF) + inner_payload


def build_ipv6(payload: bytes, next_header: int = 17) -> bytes:
    ver_tc_fl = (6 << 28) | 0
    payload_len = len(payload)
    hop_limit = 64
    src = bytes.fromhex('20010db8000000000000000000000001')
    dst = bytes.fromhex('20010db8000000000000000000000002')
    hdr = struct.pack('!IHBB16s16s', ver_tc_fl, payload_len, next_header & 0xFF, hop_limit & 0xFF, src, dst)
    return hdr + payload


def build_state_index(parser_obj):
    return {st['name']: st for st in parser_obj.get('parse_states', [])}


def extract_headers(state_obj):
    headers = []
    for op in state_obj.get('parser_ops', []):
        if op.get('op') == 'extract' and op.get('parameters'):
            p = op['parameters'][0]
            if p.get('type') == 'regular':
                headers.append(p['value'])
    return headers


def discover_paths(obj):
    paths = []
    for p in obj.get('parsers', []):
        init = p.get('init_state') or (p.get('parse_states', [{}])[0].get('name'))
        idx = build_state_index(p)

        def dfs(state_name, acc_headers, decisions):
            st = idx.get(state_name)
            if not st:
                paths.append((list(acc_headers), list(decisions)))
                return
            acc_headers = acc_headers + extract_headers(st)
            key = st.get('transition_key', [])
            trans = st.get('transitions', [])
            if not key or not trans:
                paths.append((list(acc_headers), list(decisions)))
                return
            # Single-key assumption (per current generator capability)
            for tr in trans:
                t = tr.get('type')
                nxt = tr.get('next_state')
                if t == 'hexstr' and nxt:
                    val = tr.get('value')
                    try:
                        v = int(val, 16)
                    except Exception:
                        v = None
                    if v is not None:
                        dfs(nxt, acc_headers, decisions + [(tuple(key[0]['value']) if key else None, v)])
                elif t == 'default' and nxt:
                    dfs(nxt, acc_headers, decisions + [(tuple(key[0]['value']) if key else None, 'default')])
                else:
                    paths.append((list(acc_headers), list(decisions)))

        dfs(init, [], [])
    return paths


def synth_packet_from_path(headers, decisions):
    # Base payload
    payload = b'\x00' * 16

    # Extract decisions
    etype = None
    ip_proto = 17  # UDP default
    for (key, val) in decisions:
        if key and key[0] == 'ethernet' and key[1] == 'ethertype':
            if isinstance(val, int):
                etype = val & 0xFFFF
            elif val == 'default' and etype is None:
                etype = 0x88B5  # experimental default
        if key and key[0] == 'ipv4' and key[1] == 'protocol':
            if isinstance(val, int):
                ip_proto = val & 0xFF
            elif val == 'default':
                ip_proto = 59  # IPv6 No Next Header as default

    # L4 first
    if 'udp' in headers or ip_proto == 17:
        payload = build_udp(payload)
    elif ip_proto == 6 or 'tcp' in headers:
        payload = build_tcp(payload)
    elif ip_proto == 1:
        payload = build_icmp_echo(payload)

    # L3
    if 'ipv4' in headers or (etype == 0x0800 or etype is None):
        l3 = build_ipv4(payload, proto=ip_proto)
        etype = 0x0800 if etype is None else etype
    elif 'ipv6' in headers or etype == 0x86DD:
        nh = 17 if ('udp' in headers) else (6 if ('tcp' in headers) else 59)
        l3 = build_ipv6(payload, next_header=nh)
        etype = 0x86DD
    else:
        l3 = payload

    # L2 extras (VLAN/MPLS)
    l2_payload = l3
    if etype == 0x8100 and any(h.startswith('vlan') for h in headers):
        inner = l3
        inner = build_vlan(vid=100, inner_ethertype=0x0800, inner_payload=inner)
        if sum(1 for h in headers if h.startswith('vlan')) > 1:
            inner = build_vlan(vid=200, inner_ethertype=0x8100, inner_payload=inner)
        l2_payload = inner
    elif etype == 0x8847 and 'mpls' in headers:
        labels = [100000, 200000][:max(1, min(3, headers.count('mpls')))]
        l2_payload = build_mpls(labels, 0x0800, l3)

    return build_eth(etype if etype is not None else 0x0800, l2_payload)


def generate_packets(obj, target_count: int = 10000):
    paths = discover_paths(obj)
    packets = []
    for headers, decisions in paths:
        try:
            pkt = synth_packet_from_path(headers, decisions)
            packets.append(pkt)
        except Exception:
            continue

    # Expand to target by light mutations
    while len(packets) < target_count and packets:
        base = random.choice(packets)
        b = bytearray(base)
        # mutate two bytes after Ethernet header
        for _ in range(2):
            if len(b) > 14:
                idx = random.randint(14, len(b) - 1)
                b[idx] ^= random.randint(1, 255)
        packets.append(bytes(b))

    return packets


def main():
    ap = argparse.ArgumentParser(description='Generate PCAP from parser-only JSON (path coverage).')
    ap.add_argument('--json', required=True, help='Input parser-only JSON path')
    ap.add_argument('--out', required=True, help='Output PCAP path')
    ap.add_argument('--count', type=int, default=10000, help='Target number of packets (default: 10000)')
    args = ap.parse_args()

    in_json = Path(args.json)
    out_pcap = Path(args.out)
    out_pcap.parent.mkdir(parents=True, exist_ok=True)

    with open(in_json, 'r') as f:
        obj = json.load(f)

    packets = generate_packets(obj, target_count=args.count)
    write_pcap(packets, out_pcap)
    print(f'Generated PCAP: {out_pcap} ({len(packets)} packets)')


if __name__ == '__main__':
    main()



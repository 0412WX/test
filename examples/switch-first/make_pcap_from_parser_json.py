#!/usr/bin/env python3
# Generate PCAP packets from parser-only JSON by covering transition cases.

import json
import os
import struct
import random
from pathlib import Path

JSON_PATH = Path('switch-first.parser_only.json')
OUT_DIR = Path('PCAP')
OUT_PCAP = OUT_DIR / 'switch-first_10k.pcap'


def write_pcap(packets, path):
    gh = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)  # LINKTYPE_ETHERNET
    with open(path, 'wb') as f:
        f.write(gh)
        for data in packets:
            ts_sec, ts_usec = 0, 0
            incl_len = orig_len = len(data)
            f.write(struct.pack('<IIII', ts_sec, ts_usec, incl_len, orig_len))
            f.write(data)


def mac_bytes(n):
    return bytes([(n >> 40) & 0xff, (n >> 32) & 0xff, (n >> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff])


def build_eth(ethertype, payload):
    dst = mac_bytes(0x001122334455)
    src = mac_bytes(0x66778899aabb)
    return dst + src + struct.pack('!H', ethertype) + payload


def build_ipv4(payload, proto=17):
    # Minimal IPv4 header (no options)
    ver_ihl = 0x45
    dscp_ecn = 0
    total_len = 20 + len(payload)
    identification = 0x1234
    flags_frag = 0x4000
    ttl = 64
    protocol = proto
    checksum = 0
    src = struct.pack('!I', 0xc0a80101)
    dst = struct.pack('!I', 0xc0a80102)
    hdr = struct.pack('!BBHHHBBH4s4s', ver_ihl, dscp_ecn, total_len, identification, flags_frag, ttl, protocol, checksum, src, dst)
    return hdr + payload


def build_udp(payload, src_port=12345, dst_port=80):
    length = 8 + len(payload)
    checksum = 0
    return struct.pack('!HHHH', src_port, dst_port, length, checksum) + payload


def build_tcp(payload, src_port=1234, dst_port=80):
    seq = 1; ack = 0; off_res_flags = (5 << 12) | 0x18  # data offset 5, PSH+ACK
    win = 4096; csum = 0; urgp = 0
    hdr = struct.pack('!HHIIHHHH', src_port, dst_port, seq, ack, off_res_flags, win, csum, urgp)
    return hdr + payload


def build_icmp_echo(payload, typ=8, code=0):
    csum = 0; ident = 0x1234; seq = 1
    hdr = struct.pack('!BBHHH', typ, code, csum, ident, seq)
    return hdr + payload


def build_vlan(vid, inner_ethertype, inner_payload):
    tci = (0 << 13) | (0 << 12) | (vid & 0x0fff)
    vlan_hdr = struct.pack('!HH', 0x8100, tci) + struct.pack('!H', inner_ethertype)
    return vlan_hdr + inner_payload


def build_mpls(labels, inner_ethertype, inner_payload):
    segs = []
    for i, lab in enumerate(labels):
        entry = ((lab & 0xfffff) << 12) | (0 << 9) | (1 if i == len(labels)-1 else 0) << 8 | (64)
        segs.append(struct.pack('!I', entry))
    return b''.join(segs) + struct.pack('!H', inner_ethertype) + inner_payload


def build_ipv6(payload, next_header=17):
    ver_tc_fl = (6 << 28) | 0
    payload_len = len(payload)
    hop_limit = 64
    src = bytes.fromhex('20010db8000000000000000000000001')
    dst = bytes.fromhex('20010db8000000000000000000000002')
    hdr = struct.pack('!IHBB16s16s', ver_tc_fl, payload_len, next_header, hop_limit, src, dst)
    return hdr + payload


def build_state_index(parser):
    index = {}
    for st in parser.get('parse_states', []):
        index[st['name']] = st
    return index


def extract_headers(st):
    headers = []
    for op in st.get('parser_ops', []):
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
            # If no switch, terminate
            if not key or not trans:
                paths.append((list(acc_headers), list(decisions)))
                return
            # Assume single key for now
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
                    # default drop
                    paths.append((list(acc_headers), list(decisions)))

        dfs(init, [], [])
    return paths


def synth_packet_from_path(headers, decisions):
    # Build bottom-up payload according to headers list and decisions
    payload = b'\x00' * 16
    last_proto = 17
    # Decide EtherType and IPv4 protocol from decisions
    etype = None
    ip_proto = 17
    for (key, val) in decisions:
        if key and key[0] == 'ethernet' and key[1] == 'ethertype' and isinstance(val, int):
            etype = val & 0xFFFF
        if key and key[0] == 'ipv4' and key[1] == 'protocol' and isinstance(val, int):
            ip_proto = val & 0xFF
        if key and key[0] == 'ethernet' and key[1] == 'ethertype' and val == 'default' and etype is None:
            etype = 0x88B5  # 使用一个未具体指定的实验性以太类型覆盖 default
        if key and key[0] == 'ipv4' and key[1] == 'protocol' and val == 'default':
            ip_proto = 59  # No Next Header 覆盖 default
    # Build L4 if needed
    if 'udp' in headers or ip_proto == 17:
        payload = build_udp(payload)
    elif ip_proto == 6 or 'tcp' in headers:
        payload = build_tcp(payload)
    elif ip_proto == 1:
        payload = build_icmp_echo(payload)
    # L3
    l3 = b''
    if 'ipv4' in headers or (etype == 0x0800 or etype is None):
        l3 = build_ipv4(payload, proto=ip_proto)
        etype = 0x0800 if etype is None else etype
    elif 'ipv6' in headers or etype == 0x86DD:
        nh = 17 if ('udp' in headers) else (6 if ('tcp' in headers) else 59)
        l3 = build_ipv6(payload, next_header=nh)
        etype = 0x86DD
    else:
        l3 = payload
    # VLAN/MPLS if requested
    l2_payload = l3
    if etype == 0x8100 and any(h.startswith('vlan') for h in headers):
        # 支持 1~2 层 VLAN 叠加
        inner = l3
        inner = build_vlan(vid=100, inner_ethertype=0x0800, inner_payload=inner)
        if sum(1 for h in headers if h.startswith('vlan')) > 1:
            inner = build_vlan(vid=200, inner_ethertype=0x8100, inner_payload=inner)
        l2_payload = inner
    elif etype == 0x8847 and 'mpls' in headers:
        # 支持可变 label 数（最多 3 个）
        labels = [100000, 200000][:max(1, min(3, headers.count('mpls')))]
        l2_payload = build_mpls(labels, 0x0800, l3)
    # Ethernet
    pkt = build_eth(etype if etype is not None else 0x0800, l2_payload)
    return pkt


def generate_packets(obj, target_count=10000):
    # Enumerate parse graph paths and synthesize one packet per path
    paths = discover_paths(obj)
    packets = []
    for headers, decisions in paths:
        try:
            pkt = synth_packet_from_path(headers, decisions)
            packets.append(pkt)
        except Exception:
            continue
    # If less than target_count, expand by random mutation
    while len(packets) < target_count and packets:
        base = random.choice(packets)
        b = bytearray(base)
        for _ in range(2):
            idx = random.randint(14, len(b) - 1)
            b[idx] ^= random.randint(1, 255)
        packets.append(bytes(b))
    return packets


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with open(JSON_PATH, 'r') as f:
        obj = json.load(f)
    packets = generate_packets(obj, target_count=10000)
    write_pcap(packets, OUT_PCAP)
    print(f'Generated PCAP: {OUT_PCAP} ({len(packets)} packets)')


if __name__ == '__main__':
    main()



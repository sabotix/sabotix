#!/usr/bin/env python3
"""Test equipment of scripts/compose_acceptance.py `--with-threat-intel`: which other hosts the containers talk to.

    python3 watch.py br-0123456789ab=172.20.0.0/16 br-ba9876543210=172.21.0.0/16

It runs in a container on the host network with one capability (NET_RAW) and listens on the installation's own bridge
interfaces only, so it sees no other traffic of the machine. It is started before the installation's first start. For
every packet that arrives from a container and is addressed outside the installation's subnets it prints one line,
`WATCH <json>`: a TCP connection attempt (SYN), the server name of a TLS ClientHello, the name of a DNS query, or the
first datagram or packet of another kind to an address. No payload is kept or printed. Standard library only.

What it cannot see: traffic between containers (it stays on the bridge), traffic of a container with no network,
a lookup Docker's own resolver answers itself or forwards from the host, and a server name inside an encrypted
ClientHello. The kernel's count of dropped packets is printed (`WATCH-STATS`), so a gap is visible.
"""
from __future__ import annotations

import ctypes
import ipaddress
import json
import select
import signal
import socket
import struct
import sys
import time

READY = 'WATCH-READY '
EVENT = 'WATCH '
STATS = 'WATCH-STATS '

ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD
SOL_PACKET = 263
PACKET_STATISTICS = 6
SO_ATTACH_FILTER = 26
PACKET_OUTGOING = 4
#: `ld pkttype` of the classic BPF machine (SKF_AD_OFF + SKF_AD_PKTTYPE).
AD_PKTTYPE = 0xFFFFF004


def tls_server_name(payload):
    """The SNI of a TLS ClientHello that starts `payload` (the first segment of one is enough), or ''."""
    try:
        if payload[0] != 0x16 or payload[1] != 0x03 or payload[5] != 0x01:
            return ''
        at = 5 + 4 + 2 + 32                                        # record, handshake, version, random
        at += 1 + payload[at]                                      # session id
        at += 2 + int.from_bytes(payload[at:at + 2], 'big')        # cipher suites
        at += 1 + payload[at]                                      # compression methods
        at += 2                                                    # extensions length
        while at + 4 <= len(payload):
            kind = int.from_bytes(payload[at:at + 2], 'big')
            size = int.from_bytes(payload[at + 2:at + 4], 'big')
            at += 4
            if kind == 0:                                          # server_name: list length, type, name length
                length = int.from_bytes(payload[at + 3:at + 5], 'big')
                return payload[at + 5:at + 5 + length].decode('ascii', 'replace')
            at += size
    except IndexError:
        pass
    return ''


def dns_query_name(message):
    """The first name a DNS query asks for, or '' (an answer, or not a DNS message)."""
    try:
        if message[2] & 0x80 or not int.from_bytes(message[4:6], 'big'):
            return ''
        at, labels = 12, []
        while message[at]:
            length = message[at]
            if length > 63:
                return ''
            labels.append(message[at + 1:at + 1 + length].decode('ascii', 'replace'))
            at += 1 + length
        return '.'.join(labels)
    except IndexError:
        return ''


def read_frame(frame, subnets):
    """The events of one Ethernet frame: a list of dicts, empty unless a container sends it outside the installation."""
    if len(frame) < 34:
        return []
    ethertype = int.from_bytes(frame[12:14], 'big')
    packet = frame[14:]
    if ethertype == ETH_P_IP:
        header = (packet[0] & 0x0F) * 4
        protocol = packet[9]
        source, target = ipaddress.ip_address(packet[12:16]), ipaddress.ip_address(packet[16:20])
        total = int.from_bytes(packet[2:4], 'big')
        body = packet[header:total] if total >= header else packet[header:]
    elif ethertype == ETH_P_IPV6 and len(packet) >= 40:
        protocol = packet[6]
        source, target = ipaddress.ip_address(packet[8:24]), ipaddress.ip_address(packet[24:40])
        body = packet[40:]
    else:
        return []
    if not any(source in net for net in subnets):
        return []
    if any(target in net for net in subnets) or target.is_multicast or str(target) == '255.255.255.255':
        return []
    base = {'src': str(source), 'dst': str(target)}
    if protocol == 6 and len(body) >= 20:
        port = int.from_bytes(body[2:4], 'big')
        flags = body[13]
        data = body[(body[12] >> 4) * 4:]
        events = []
        if flags & 0x02 and not flags & 0x10:
            events.append(dict(base, kind='tcp', port=port))
        if data:
            name = tls_server_name(data)
            if name:
                events.append(dict(base, kind='tls', port=port, name=name))
            elif port == 53 and len(data) > 2:
                asked = dns_query_name(data[2:])
                if asked:
                    events.append(dict(base, kind='dns', port=port, name=asked))
        return events
    if protocol == 17 and len(body) >= 8:
        port = int.from_bytes(body[2:4], 'big')
        if port == 53:
            asked = dns_query_name(body[8:])
            if asked:
                return [dict(base, kind='dns', port=port, name=asked)]
        return [dict(base, kind='udp', port=port)]
    return [dict(base, kind='other', port=protocol)]


def open_socket(interface):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    # Drop, in the kernel, what goes towards the containers (the downloads themselves): only what they send is read.
    program = b''.join(struct.pack('HBBI', *instruction) for instruction in (
        (0x20, 0, 0, AD_PKTTYPE),               # ld pkttype
        (0x15, 0, 1, PACKET_OUTGOING),          # jeq outgoing
        (0x06, 0, 0, 0),                        # ret 0 (drop)
        (0x06, 0, 0, 0x40000),                  # ret (keep)
    ))
    buffer = ctypes.create_string_buffer(program)
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack('HP', len(program) // 8, ctypes.addressof(buffer)))
    sock.bind((interface, 0))
    sock.setblocking(False)
    return sock


def main(argv):
    interfaces = dict(item.split('=', 1) for item in argv)
    subnets = [ipaddress.ip_network(value) for value in interfaces.values()]
    sockets = {open_socket(name): name for name in interfaces}
    seen, totals = set(), {'packets': 0, 'dropped': 0}
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(True))

    def statistics():
        for sock in sockets:
            packets, dropped = struct.unpack('II', sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
            totals['packets'] += packets                           # the kernel resets both on every read
            totals['dropped'] += dropped
        print(STATS + json.dumps(totals), flush=True)

    print(READY + json.dumps({'interfaces': sorted(interfaces), 't': time.time()}), flush=True)
    reported = time.monotonic()
    while not stop:
        readable, _, _ = select.select(list(sockets), [], [], 1.0)
        for sock in readable:
            while True:
                try:
                    frame = sock.recv(65535)
                except BlockingIOError:
                    break
                except OSError:                                    # the bridge is not up yet
                    break
                for event in read_frame(frame, subnets):
                    if event['kind'] in ('udp', 'other'):
                        key = (event['kind'], event['src'], event['dst'], event['port'])
                        if key in seen:
                            continue
                        seen.add(key)
                    event['t'] = round(time.time(), 3)
                    print(EVENT + json.dumps(event), flush=True)
        if time.monotonic() - reported >= 5:
            reported = time.monotonic()
            statistics()
    statistics()


if __name__ == '__main__':
    main(sys.argv[1:])

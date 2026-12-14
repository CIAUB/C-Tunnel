"""Observe outer IP headers between the fixture endpoints in each direction."""
import json
import socket
import sys
import time

ipv6 = len(sys.argv) == 1 or sys.argv[1] == '6'
expected = int(sys.argv[2]) if len(sys.argv) > 2 else None
family = socket.AF_INET6 if ipv6 else socket.AF_INET
addresses = ('2001:db8::1', '2001:db8::2') if ipv6 else ('192.0.2.1', '192.0.2.2')
left, right = (socket.inet_pton(family, address) for address in addresses)
seen = {left: set(), right: set()}
# ETH_P_ALL is required to see both outgoing and incoming packets.
with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003)) as capture:
    capture.bind(('veth-a', 0x0003))
    capture.settimeout(1)
    print('ready', flush=True)
    until = time.monotonic() + 60
    while time.monotonic() < until:
        try:
            header = capture.recv(48 if ipv6 else 20)
        except TimeoutError:
            continue
        if ipv6:
            if len(header) < 40 or header[0] >> 4 != 6:
                continue
            source, destination, proto = header[8:24], header[24:40], header[6]
            # Neighbor discovery precedes carrier traffic on a fresh veth pair.
            if proto == 58 and (len(header) < 41 or header[40] not in (128, 129)):
                continue
        else:
            if len(header) < 20 or header[0] >> 4 != 4:
                continue
            source, destination, proto = header[12:16], header[16:20], header[9]
        if (source, destination) in ((left, right), (right, left)):
            seen[source].add(proto)
            if all(expected in protocols if expected is not None else bool(protocols) for protocols in seen.values()):
                break
print(json.dumps({socket.inet_ntop(family, ip): sorted(protocols) for ip, protocols in seen.items()}))

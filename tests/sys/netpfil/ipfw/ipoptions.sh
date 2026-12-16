#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Olivier Cochard <olivier@FreeBSD.org>
#

. $(atf_get_srcdir)/../common/utils.subr

# The ipoptions option matches the options of an IPv4 header.  ipfw sees
# a packet before ip_dooptions() validates its options, so it must reject
# a malformed option list itself.  Send IPv4 packets through an
# "ipoptions rr" rule: a valid record-route option must match it, an
# option with a length of 1, or with its length byte past the header,
# must not.

# Send count IPv4 packets of protocol 253 from src to dst on iface, with
# the given option bytes and payload bytes, both in hex.  The header is
# built by hand, so that the option bytes go out as given.
ipoptions_send()
{
	python3 - "$@" <<'EOF'
import logging
import socket
import struct
import sys

logging.getLogger("scapy").setLevel(logging.CRITICAL)
import scapy.all as sp

iface, dmac, src, dst, opts, payload = sys.argv[1:7]
count = int(sys.argv[7])
opts = bytes.fromhex(opts)
payload = bytes.fromhex(payload)

hlen = 20 + len(opts)
hdr = struct.pack("!BBHHHBBH4s4s", 0x40 | (hlen >> 2), 0,
    hlen + len(payload), 1, 0, 64, 253, 0, socket.inet_aton(src),
    socket.inet_aton(dst)) + opts
hdr = hdr[:10] + struct.pack("!H", sp.checksum(hdr)) + hdr[12:]
pkt = sp.Ether(dst=dmac, type=0x0800) / sp.Raw(hdr + payload)
sp.sendp([pkt] * count, iface=iface, verbose=False)
EOF
}

# Check that the packet counter of the given rule in the rcv jail
# reaches the expected value.  The epair delivers packets
# asynchronously, so wait for it for up to five seconds.  Check rule
# 200 first: once it has counted a packet, rule 100 has seen it.
ipoptions_check()
{
	rule=$1
	expect=$2

	for i in $(seq 50); do
		count=$(jexec rcv ipfw show ${rule} | awk '{ print $2 }')
		[ "${count}" = "${expect}" ] && break
		sleep 0.1
	done
	atf_check_equal "${expect}" "${count}"
}

atf_test_case "malformed" "cleanup"
malformed_head()
{
	atf_set descr 'ipoptions rule and malformed IPv4 options'
	atf_set require.user root
	atf_set require.progs python3 scapy
}

malformed_body()
{
	src=192.0.2.1
	dst=192.0.2.2

	firewall_init ipfw

	epair=$(vnet_mkepair)
	vnet_mkjail rcv ${epair}b
	ifconfig ${epair}a inet ${src}/24 up
	jexec rcv ifconfig ${epair}b inet ${dst}/24 up
	dmac=$(jexec rcv ifconfig ${epair}b ether | awk '/ether/ { print $2 }')

	firewall_config rcv ipfw ipfw \
	    "ipfw -q add 100 count ip from any to any ipoptions rr in" \
	    "ipfw -q add 200 count 253 from any to any in"

	# A record-route option with one slot, then an end of list, matches.
	ipoptions_send ${epair}a ${dmac} ${src} ${dst} 0707040000000000 \
	    0000000000000000 10
	ipoptions_check 200 10
	ipoptions_check 100 10

	# A record-route option of length 1 does not match.
	ipoptions_send ${epair}a ${dmac} ${src} ${dst} 07010000 \
	    0000000000000000 10
	ipoptions_check 200 20
	ipoptions_check 100 10

	# A record-route option in the last byte of the header, its length
	# byte being the first payload byte, does not match.
	ipoptions_send ${epair}a ${dmac} ${src} ${dst} 01010107 \
	    0100000000000000 10
	ipoptions_check 200 30
	ipoptions_check 100 10
}

malformed_cleanup()
{
	firewall_cleanup ipfw
}

atf_init_test_cases()
{
	atf_add_test_case "malformed"
}

/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Olivier Cochard <olivier@FreeBSD.org>
 */

/*
 * cbmc(1) harness for pf_osfp_fingerprint_hdr(), sys/netpfil/pf/pf_osfp.c:
 * the OS-fingerprint parser pf runs on a TCP SYN.  It has its own
 * hand-rolled TCP option walk (older than the unified pf_find_tcpopt()):
 * starting past the fixed TCP header it reads each option's type and, for a
 * non-NOP option, its length byte, records MSS/window-scale/timestamp
 * fields, and advances by the option's own length.  Proven, on the real
 * source:
 *
 * - every byte read is inside the pulled header buffer: the type byte, the
 *   length byte (guarded by cnt >= 2), and each recorded field
 *   (memcpy of optp[2..] under optlen >= its option length and
 *   optlen <= cnt);
 * - the walk terminates (every option advances optp by optlen, floored to
 *   one by the MAX(optlen, 1) paranoia step), so the bounded buffer cannot
 *   spin.
 *
 * The buffer is a struct tcphdr followed by HLEN option bytes, the shape
 * pf_osfp_fingerprint() pulls off the wire with pf_pull_hdr(); here it is
 * free data.  pf_osfp_find() (a tree lookup) and the address printers are
 * modelled away where the option-walk proof does not need them.
 */

#include SOURCE

#include <vm/vm.h>
#include <vm/vm_page.h>
#include "kern.h"

#ifndef HLEN
#define	HLEN	40		/* option bytes after the fixed TCP header */
#endif

struct pf_os_fingerprint *
cbmc_pf_osfp_find(struct pf_osfp_list *list, struct pf_os_fingerprint *find,
    u_int8_t ttldiff)
{
	return (NULL);
}

char *
cbmc_inet_ntoa_r(struct in_addr ina, char *buf)
{
	buf[0] = '\0';
	return (buf);
}

char *
cbmc_ip6_sprintf(char *ip6buf, const struct in6_addr *addr)
{
	ip6buf[0] = '\0';
	return (ip6buf);
}

void
proof_osfp_fingerprint(void)
{
	static struct ip ip;
	static uint8_t buf[sizeof(struct tcphdr) + HLEN];
	struct tcphdr *th = (struct tcphdr *)buf;
	int i, off;

	for (i = 0; i < (int)sizeof(buf); i++)
		buf[i] = (uint8_t)nondet_int();

	/*
	 * th_off is a 4-bit field counting 32-bit words; the walk reads
	 * (th_off << 2) bytes.  Keep it in [5, 15] (a full fixed header, up to
	 * the buffer size) so the read stays within buf and off << 2 does not
	 * overflow.
	 */
	off = nondet_int();
	/* The caller pf_osfp_fingerprint() drops th_off << 2 below the fixed
	 * header, so the walk sees at least a full struct tcphdr. */
	__CPROVER_assume(off >= (int)(sizeof(struct tcphdr) >> 2) && off <= 0xf);
	__CPROVER_assume((off << 2) <= (int)sizeof(buf));
	th->th_off = off;

	memset(&ip, 0, sizeof(ip));
	ip.ip_off = 0;

	/* Debug off, so the DPFPRINTF() formatting is dead code, not a huge
	 * variadic branch CBMC would explore every iteration. */
	V_pf_status.debug = 0;

	(void)pf_osfp_fingerprint_hdr(&ip, (struct ip6_hdr *)NULL, th);
}

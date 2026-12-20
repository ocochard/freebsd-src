/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Olivier Cochard <olivier@FreeBSD.org>
 */

/*
 * cbmc(1) harness for pf_walk_option6(), sys/netpfil/pf/pf.c: the walk of
 * the options inside an IPv6 Hop-by-Hop or Destination options header.  It
 * reads each option's type and length off the wire and advances by the
 * option's own length.  Proven, on the real source:
 *
 * - every byte read is inside the packet (pf_pull_hdr()'s check);
 * - the walk terminates: every option advances the cursor by at least one,
 *   the PAD1 single byte or sizeof(ip6_opt) + the length field, and the
 *   loop runs only while the cursor is before the option-area end, so the
 *   bounded reads cannot spin;
 * - a jumbo-payload length it accepts is at least IPV6_MAXPACKET (a shorter
 *   one, which would not need the jumbo option, is dropped).
 *
 * pf_pull_hdr() is modelled as the bounds-checked copy it is: it fills the
 * caller's buffer with free bytes when the requested range is within the
 * packet, else fails.  END, the option-area length, is a constant per job.
 */

#include SOURCE

#include <vm/vm.h>
#include <vm/vm_page.h>
#include "kern.h"

#ifndef END
#define	END	16
#endif

/* The packet length pf_pull_hdr() may read; set in the proof. */
static uint64_t g_mlen;

void *
cbmc_pf_pull_hdr(const struct mbuf *m, int off, void *p, int len,
    u_short *actionp, sa_family_t af)
{
	int i;

	if (off < 0 || len < 0 || (uint64_t)off + (uint64_t)len > g_mlen) {
		if (actionp != NULL)
			*actionp = PF_DROP;
		return (NULL);
	}
	for (i = 0; i < len; i++)
		((uint8_t *)p)[i] = (uint8_t)nondet_int();
	return (p);
}

void
proof_walk_option6(void)
{
	static struct pf_pdesc pd;
	static struct mbuf m;
	static struct ip6_hdr h;
	u_short reason;
	int off0, end, ret;

	memset(&pd, 0, sizeof(pd));
	pd.m = &m;
	pd.af = AF_INET6;

	/* The mbuf may hold more than the option area, as a real one does. */
	g_mlen = (uint64_t)(unsigned)nondet_int();
	__CPROVER_assume(g_mlen <= END + sizeof(struct ip6_opt_jumbo));

	end = END;
	off0 = nondet_int();
	__CPROVER_assume(off0 >= 0 && off0 <= end);

	ret = pf_walk_option6(&pd, &h, off0, end, &reason);

	/* A jumbo length that is accepted is at least IPV6_MAXPACKET. */
	if (ret == PF_PASS)
		__CPROVER_assert(pd.jumbolen == 0 || pd.jumbolen >= IPV6_MAXPACKET,
		    "a jumbo length is at least IPV6_MAXPACKET");
}

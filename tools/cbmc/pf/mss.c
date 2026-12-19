/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Olivier Cochard <olivier@FreeBSD.org>
 */

/*
 * cbmc(1) harness for pf_normalize_mss(), sys/netpfil/pf/pf_norm.c: the
 * scrub step that caps a TCP segment's advertised MSS.  It pulls the option
 * area into a MAX_TCPOPTLEN buffer, then loops: pf_find_tcpopt() finds the
 * next MSS option, it reads the 2-byte value just past the option header,
 * lowers it if needed, and advances past the option by its own length byte
 * before looking for the next one.  Proven, on the real source:
 *
 * - the 2-byte MSS read sits inside the option buffer, for every option
 *   pf_find_tcpopt() can return;
 * - the post-match advance opt += opt[1] keeps opt a valid pointer (no
 *   out-of-bounds pointer handed to the next pf_find_tcpopt()), which holds
 *   only because the option length is bounded by what the scan guarantees.
 *
 * pf_find_tcpopt() lives in pf.c and is proven by its own harness
 * (pf/tcpopt.c); here it is modelled by its proven contract -- NULL, or a
 * pointer into the buffer, not before the cursor it was given, whose kind
 * is TCPOPT_MAXSEG, whose length byte is at least TCPOLEN_MAXSEG, and with
 * TCPOLEN_MAXSEG bytes left in the buffer from it.  pf_pull_hdr() fills the
 * buffer with free bytes or fails; pf_patch_16() and m_copyback() only
 * write the packet, modelled as no-ops.
 */

#include SOURCE

#include <vm/vm.h>
#include <vm/vm_page.h>
#include "kern.h"

/* The option buffer pf_normalize_mss() fills, shared with the models. */
static uint8_t *g_opts;
static int g_olen;

/*
 * pf_pull_hdr() here copies olen free bytes into the caller's buffer, or
 * fails; pf_normalize_mss() passes its on-stack opts[] and olen.
 */
void *
pf_pull_hdr(const struct mbuf *m, int off, void *p, int len,
    u_short *actionp, sa_family_t af)
{
	int i;

	if (nondet_int()) {
		if (actionp != NULL)
			*actionp = PF_DROP;
		return (NULL);
	}
	for (i = 0; i < len; i++)
		((uint8_t *)p)[i] = (uint8_t)nondet_int();
	g_opts = p;
	g_olen = len;
	return (p);
}

/*
 * pf_find_tcpopt()'s proven contract: NULL, or a match in [opt, eoh) of
 * kind type, at least min_typelen long, with min_typelen bytes left from
 * it.  (type is TCPOPT_MAXSEG and min_typelen is TCPOLEN_MAXSEG here.)
 */
uint8_t *
pf_find_tcpopt(uint8_t *opt, uint8_t *opts, size_t hlen, uint8_t type,
    uint8_t min_typelen)
{
	uint8_t *ret;
	int pos;

	if (nondet_int())
		return (NULL);

	pos = nondet_int();
	__CPROVER_assume(pos >= (int)(opt - opts));
	__CPROVER_assume(pos >= 0 && (size_t)pos + min_typelen <= hlen);
	ret = opts + pos;
	ret[0] = type;
	__CPROVER_assume(ret[1] >= min_typelen);
	return (ret);
}

int
pf_patch_16(struct pf_pdesc *pd, void *f, u_int16_t v, bool hi)
{
	return (0);
}

void
m_copyback(struct mbuf *m, int off, int len, const void *cp)
{
}

void
proof_normalize_mss(void)
{
	static struct pf_pdesc pd;
	static struct mbuf m;

	memset(&pd, 0, sizeof(pd));
	pd.m = &m;
	pd.af = AF_INET;
	pd.off = 0;
	/* th_off is a 4-bit field: the option area is at most MAX_TCPOPTLEN. */
	pd.hdr.tcp.th_off = (uint8_t)nondet_int() & 0xf;
	pd.act.max_mss = (uint16_t)nondet_int();

	(void)pf_normalize_mss(&pd);
}

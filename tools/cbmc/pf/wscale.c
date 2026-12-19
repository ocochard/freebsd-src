/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Olivier Cochard <olivier@FreeBSD.org>
 */

/*
 * cbmc(1) harness for pf_get_wscale(), sys/netpfil/pf/pf.c: it reads the
 * window-scale value from a packet's TCP window-scale option.  Like
 * pf_normalize_mss() it pulls the option area into a MAX_TCPOPTLEN buffer,
 * then loops over the options pf_find_tcpopt() returns, reading the scale
 * byte at opt[2] and advancing past the option by its own length byte.
 * Proven, on the real source:
 *
 * - the opt[2] read sits inside the option buffer, for every option
 *   pf_find_tcpopt() can return (its contract leaves TCPOLEN_WINDOW = 3
 *   bytes from the match, so opt[0..2] are present);
 * - the post-match advance opt += MIN(opt[1], olen - (opt - opts)) keeps
 *   opt a valid pointer, so no out-of-bounds pointer reaches the next
 *   pf_find_tcpopt() call.
 *
 * pf_find_tcpopt() (same file, proven by pf/tcpopt.c) is modelled here by
 * its proven contract -- NULL, or a pointer into the buffer, not before the
 * cursor, of kind TCPOPT_WINDOW, at least TCPOLEN_WINDOW long, with
 * TCPOLEN_WINDOW bytes left from it -- so the nested walk does not blow the
 * proof up.  pf_pull_hdr() fills the buffer with free bytes or fails.
 */

#include SOURCE

#include <vm/vm.h>
#include <vm/vm_page.h>
#include "kern.h"

void *
cbmc_pf_pull_hdr(const struct mbuf *m, int off, void *p, int len,
    u_short *actionp, sa_family_t af)
{
	int i;

	if (nondet_int()) {
		if (actionp != NULL)
			*actionp = PF_DROP;
		return (NULL);
	}
	__CPROVER_assume(len >= 0 && len <= MAX_TCPOPTLEN);
	for (i = 0; i < len; i++)
		((uint8_t *)p)[i] = (uint8_t)nondet_int();
	return (p);
}

/*
 * pf_find_tcpopt()'s proven contract: NULL, or a match in [opt, eoh) of the
 * asked kind, at least min_typelen long, with min_typelen bytes left from
 * it (type is TCPOPT_WINDOW, min_typelen TCPOLEN_WINDOW here).
 */
uint8_t *
cbmc_pf_find_tcpopt(uint8_t *opt, uint8_t *opts, size_t hlen, uint8_t type,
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

void
proof_get_wscale(void)
{
	static struct pf_pdesc pd;
	static struct mbuf m;

	memset(&pd, 0, sizeof(pd));
	pd.m = &m;
	pd.af = AF_INET;
	pd.off = 0;
	/* th_off is a 4-bit field: the option area is at most MAX_TCPOPTLEN. */
	pd.hdr.tcp.th_off = (uint8_t)nondet_int() & 0xf;

	(void)pf_get_wscale(&pd);
}

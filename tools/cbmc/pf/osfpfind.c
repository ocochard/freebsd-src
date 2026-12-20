/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Olivier Cochard <olivier@FreeBSD.org>
 */

/*
 * cbmc(1) harness for pf_osfp_find(), sys/netpfil/pf/pf_osfp.c: it matches a
 * fingerprint parsed from a packet against the pfctl-loaded fingerprint
 * list.  Its match macros divide and take the remainder of fingerprint
 * fields -- the window size by the MSS or MTU, a field by a stored modulus.
 * Each such divisor has a preceding zero test (f->_field == 0, find->fp_mss
 * == 0, f->fp_wsize == 0), or is a sum that cannot be zero.  Proven, on the
 * real source: no division or remainder divides by zero.
 *
 * A nondet query fingerprint is matched against a short list of nondet
 * fingerprints, built here; pf_osfp_find() runs for real (not modelled, as
 * it is in pf/osfp.c), so NFP is the list length and the run adds
 * --div-by-zero-check.
 */

#include SOURCE

#include <vm/vm.h>
#include <vm/vm_page.h>
#include "kern.h"

#ifndef NFP
#define	NFP	2		/* fingerprints in the match list */
#endif

static void
fill_fp(struct pf_os_fingerprint *fp)
{
	fp->fp_tcpopts = (pf_tcpopts_t)nondet_int();
	fp->fp_wsize = (uint16_t)nondet_int();
	fp->fp_psize = (uint16_t)nondet_int();
	fp->fp_mss = (uint16_t)nondet_int();
	fp->fp_flags = (uint16_t)nondet_int();
	fp->fp_optcnt = (uint8_t)nondet_int();
	fp->fp_wscale = (uint8_t)nondet_int();
	fp->fp_ttl = (uint8_t)nondet_int();
}

void
proof_osfp_find(void)
{
	static struct pf_osfp_list list;
	static struct pf_os_fingerprint fps[NFP];
	static struct pf_os_fingerprint find;
	int i;

	SLIST_INIT(&list);
	for (i = NFP - 1; i >= 0; i--) {
		fill_fp(&fps[i]);
		SLIST_INSERT_HEAD(&list, &fps[i], fp_next);
	}
	fill_fp(&find);

	(void)pf_osfp_find(&list, &find, (uint8_t)nondet_int());
}

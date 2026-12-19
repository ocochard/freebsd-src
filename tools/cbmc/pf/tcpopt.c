/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Olivier Cochard <olivier@FreeBSD.org>
 */

/*
 * cbmc(1) harness for pf_find_tcpopt(), sys/netpfil/pf/pf.c: the TCP option
 * scanner pf uses to locate an option by kind (MSS, window scale, SACK
 * permitted) in a packet's option area.  It walks a byte buffer, skipping
 * EOL and NOP one byte at a time and every other option by its own length
 * byte, and returns the first option of the wanted kind whose length is at
 * least the caller's minimum, or NULL.  The callers (pf_normalize_mss(),
 * pf_get_wscale(), ...) then read fixed fields past that pointer, so the
 * returned option must leave min_typelen bytes inside the buffer.  Proven,
 * on the real source:
 *
 * - every byte read is inside the option buffer (CBMC's own bounds check);
 * - the walk terminates (every step advances the cursor by at least one,
 *   from the opt++ of EOL/NOP and the MAX(opt[1], 2) of the rest);
 * - on a non-NULL return the result points into the buffer, its kind is
 *   the one asked for, its length byte is at least min_typelen, and
 *   min_typelen bytes remain in the buffer from it, so the caller's read of
 *   that option cannot run off the end.
 *
 * Not a program: run.sh compiles it with SOURCE naming pf.c or a mutant.
 * The buffer is MAX_TCPOPTLEN bytes of free data, hlen a free length no
 * larger than it, and the start cursor a free position within it, as a
 * caller's loop produces across calls.
 */

#include SOURCE

#include <vm/vm.h>
#include <vm/vm_page.h>
#include "kern.h"

void
proof_find_tcpopt(void)
{
	static uint8_t opts[MAX_TCPOPTLEN];
	uint8_t *opt, *ret;
	size_t hlen;
	uint8_t type, min_typelen;
	int i, start;

	/* A free option buffer, a free length within it. */
	for (i = 0; i < MAX_TCPOPTLEN; i++)
		opts[i] = (uint8_t)nondet_int();
	hlen = (size_t)(unsigned)nondet_int();
	__CPROVER_assume(hlen <= MAX_TCPOPTLEN);

	/* The start cursor is somewhere in [opts, opts + hlen], as a caller's
	 * loop leaves it (it may sit at the end after the last advance). */
	start = nondet_int();
	__CPROVER_assume(start >= 0 && (size_t)start <= hlen);
	opt = opts + start;

	type = (uint8_t)nondet_int();
	min_typelen = (uint8_t)nondet_int();

	ret = pf_find_tcpopt(opt, opts, hlen, type, min_typelen);

	if (ret != NULL) {
		__CPROVER_assert(ret >= opts && ret < opts + hlen,
		    "the match points into the buffer");
		__CPROVER_assert((size_t)(ret - opts) + min_typelen <= hlen,
		    "min_typelen bytes remain from the match");
		__CPROVER_assert(ret[0] == type, "the match is of the asked kind");
		__CPROVER_assert(ret[1] >= min_typelen,
		    "the match is at least min_typelen long");
	}
}

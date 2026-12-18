/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Olivier Cochard <olivier@FreeBSD.org>
 */

/*
 * cbmc(1) harness for the packet walkers of pf(4),
 * sys/netpfil/pf/pf_norm.c.
 *
 * pf_scan_sctp() walks the SCTP chunks of a packet before the firewall
 * acts on it, reading each chunk header off the wire and advancing by the
 * chunk's own length.  The contract is pf_pull_hdr()'s: it copies a run of
 * bytes out of the packet, or fails if they are not there.  Proven, on the
 * real source:
 *
 * - the walk terminates (every chunk advances the offset), from the
 *   "length includes the header, this must be at least 4" guard; the
 *   unwinding assertion holds only because of it.
 * - when it returns PF_PASS, the chunk-bundling rules hold: an INIT,
 *   INIT_ACK or SHUTDOWN_COMPLETE is the only chunk, and DATA is not
 *   bundled with ABORT (RFC 9260, RFC 4960 3.3.7).
 *
 * pf_frent_index() and pf_frent_holes() are the accounting the fragment
 * reassembly queue keeps (sys/netpfil/pf/pf_norm.c).  Every fragment is
 * filed under one of PF_FRAG_ENTRY_POINTS entry points by its offset, and
 * the queue tracks fr_holes, the number of gaps left to fill before the
 * packet is whole.  Proven, on the real source:
 *
 * - pf_frent_index() lands in [0, PF_FRAG_ENTRY_POINTS - 1] for every
 *   16-bit offset, and is monotone: a fragment at a higher offset never
 *   files under a lower entry point.  A wrong bucket strands a fragment
 *   where pf_frent_previous() will not find it.
 * - pf_frent_holes() returns the hole delta a fragment makes, in
 *   {-1, 0, 1}, equal to (no left neighbour abutting) + (more fragments or
 *   a right neighbour not abutting) - 1, under the non-overlap invariant
 *   the queue KASSERTs.  fr_holes reaching zero is what lets the packet be
 *   reassembled; an off-by-one here reassembles a packet with a gap, or
 *   never reassembles a whole one.
 *
 * Not a program: run.sh compiles it with SOURCE naming pf_norm.c or a
 * mutant.  pf_pull_hdr() is modelled as the bounds-checked copy it is
 * (NULL unless the requested bytes are within the packet); the two
 * multihome scanners it calls are modelled as "pass or drop", since they
 * walk their own parameters and are proven on their own.  TOTLEN is the
 * SCTP region length, a constant per job.  The fragment proofs build the
 * one or two queue neighbours pf_frent_holes() reads, nothing more.
 */

#include SOURCE

#include <vm/vm.h>
#include <vm/vm_page.h>
#include "kern.h"

#ifndef TOTLEN
#define	TOTLEN	28		/* 12-byte common header + chunk area */
#endif

/* The number of packet bytes pf_pull_hdr() may read; set in the proof. */
static uint64_t g_mlen;

/*
 * pf_pull_hdr(): copy len bytes from the packet at off into p, or fail if
 * they are not all present.  The real function also rejects a few
 * malformed IP headers; here every byte it returns is free.
 */
void *
pf_pull_hdr(const struct mbuf *m, int off, void *p, int len,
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

/*
 * The multihome scanners walk the INIT/ASCONF parameters themselves; here
 * they either pass or drop, covering both the continue and the early
 * return of pf_scan_sctp().
 */
int
pf_multihome_scan_init(int start, int len, struct pf_pdesc *pd)
{
	return (nondet_int() ? PF_PASS : PF_DROP);
}

int
pf_multihome_scan_asconf(int start, int len, struct pf_pdesc *pd)
{
	return (nondet_int() ? PF_PASS : PF_DROP);
}

void
proof_scan_sctp(void)
{
	static struct pf_pdesc pd;
	static struct mbuf m;
	int ret;

	/*
	 * The mbuf may hold more than the SCTP region tot_len claims, so a
	 * chunk header read, and an INIT chunk's optimistic 24-byte read,
	 * can succeed past tot_len; bound it by the longest such read.
	 */
	g_mlen = (uint64_t)(unsigned)nondet_int();
	__CPROVER_assume(g_mlen <= TOTLEN + sizeof(struct sctp_init_chunk));

	memset(&pd, 0, sizeof(pd));
	pd.m = &m;
	pd.af = AF_INET;
	pd.off = 0;
	pd.tot_len = TOTLEN;
	pd.hdr.sctp.v_tag = (uint32_t)nondet_int();

	ret = pf_scan_sctp(&pd);

	if (ret == PF_PASS) {
		/* INIT, INIT_ACK and SHUTDOWN_COMPLETE stand alone. */
		__CPROVER_assert(!((pd.sctp_flags & PFDESC_SCTP_INIT) &&
		    (pd.sctp_flags & ~PFDESC_SCTP_INIT)),
		    "an INIT is the only chunk");
		__CPROVER_assert(!((pd.sctp_flags & PFDESC_SCTP_INIT_ACK) &&
		    (pd.sctp_flags & ~PFDESC_SCTP_INIT_ACK)),
		    "an INIT ACK is the only chunk");
		__CPROVER_assert(
		    !((pd.sctp_flags & PFDESC_SCTP_SHUTDOWN_COMPLETE) &&
		    (pd.sctp_flags & ~PFDESC_SCTP_SHUTDOWN_COMPLETE)),
		    "a SHUTDOWN COMPLETE is the only chunk");
		/* DATA is never bundled with ABORT. */
		__CPROVER_assert(!((pd.sctp_flags & PFDESC_SCTP_ABORT) &&
		    (pd.sctp_flags & PFDESC_SCTP_DATA)),
		    "DATA is not bundled with ABORT");
	}
}

/*
 * pf_frent_index() maps a 16-bit fragment offset to one of the
 * PF_FRAG_ENTRY_POINTS buckets.  It must stay in range and be monotone, or
 * a fragment is filed where the queue walk will not find it.
 */
void
proof_frent_index(void)
{
	struct pf_frent a, b;
	int ia, ib;

	a.fe_off = (uint16_t)nondet_int();
	b.fe_off = (uint16_t)nondet_int();
	__CPROVER_assume(a.fe_off <= b.fe_off);

	ia = pf_frent_index(&a);
	ib = pf_frent_index(&b);

	__CPROVER_assert(ia >= 0 && ia < PF_FRAG_ENTRY_POINTS,
	    "entry point in range");
	__CPROVER_assert(ia <= ib, "entry point is monotone in the offset");
}

/*
 * pf_frent_holes() returns the change frent makes to fr_holes.  Build the
 * at-most-two neighbours it reads (prev, next), honour the non-overlap and
 * the mff invariants the queue keeps, and check the delta is the gap count
 * {-1, 0, 1} the body computes.  The fragment is 8-byte aligned and within
 * a 16-bit packet, as pf_fillup_fragment() has already checked.
 */
void
proof_frent_holes(void)
{
	static struct pf_fragq q;
	struct pf_frent prev, frent, next;
	int have_prev, have_next;
	int holes, expect;

	TAILQ_INIT(&q);

	frent.fe_off = (uint16_t)nondet_int();
	frent.fe_len = (uint16_t)nondet_int();
	frent.fe_mff = (uint16_t)nondet_int();
	__CPROVER_assume(frent.fe_len > 0);
	__CPROVER_assume((uint32_t)frent.fe_off + frent.fe_len <= 0xffff);
	__CPROVER_assume(frent.fe_mff <= 1);

	have_prev = nondet_int() ? 1 : 0;
	have_next = nondet_int() ? 1 : 0;

	/*
	 * If there is a predecessor, frent is not the first fragment, so its
	 * offset is non-zero (the pf_frent_holes() KASSERT), and prev ends at
	 * or before frent starts (the non-overlap invariant).
	 */
	if (have_prev) {
		prev.fe_off = (uint16_t)nondet_int();
		prev.fe_len = (uint16_t)nondet_int();
		prev.fe_mff = 1;
		__CPROVER_assume(prev.fe_len > 0);
		__CPROVER_assume((uint32_t)prev.fe_off + prev.fe_len <= 0xffff);
		__CPROVER_assume(frent.fe_off != 0);
		__CPROVER_assume((uint32_t)prev.fe_off + prev.fe_len <=
		    frent.fe_off);
		TAILQ_INSERT_TAIL(&q, &prev, fr_next);
	}
	TAILQ_INSERT_TAIL(&q, &frent, fr_next);
	if (have_next) {
		next.fe_off = (uint16_t)nondet_int();
		next.fe_len = (uint16_t)nondet_int();
		next.fe_mff = (uint16_t)nondet_int();
		__CPROVER_assume(next.fe_len > 0);
		__CPROVER_assume((uint32_t)next.fe_off + next.fe_len <= 0xffff);
		__CPROVER_assume(next.fe_mff <= 1);
		/* A successor means frent is not the last: it has mff set. */
		__CPROVER_assume(frent.fe_mff == 1);
		__CPROVER_assume((uint32_t)frent.fe_off + frent.fe_len <=
		    next.fe_off);
		TAILQ_INSERT_TAIL(&q, &next, fr_next);
	}

	holes = pf_frent_holes(&frent);

	/*
	 * A hole on the left unless a predecessor abuts frent (or frent starts
	 * at 0); a hole on the right unless frent is terminal (no mff) or a
	 * successor abuts it.  pf_frent_holes() returns that count less one.
	 */
	expect = -1;
	if (have_prev) {
		if (frent.fe_off != (uint16_t)(prev.fe_off + prev.fe_len))
			expect++;
	} else if (frent.fe_off != 0)
		expect++;
	if (have_next) {
		if (next.fe_off != (uint16_t)(frent.fe_off + frent.fe_len))
			expect++;
	} else if (frent.fe_mff)
		expect++;

	__CPROVER_assert(holes >= -1 && holes <= 1,
	    "hole delta is in {-1, 0, 1}");
	__CPROVER_assert(holes == expect, "hole delta is the gap count");
}

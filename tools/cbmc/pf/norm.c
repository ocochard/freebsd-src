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

/*
 * The overlap trimming of pf_fillup_fragment(): when a new fragment covers
 * part of a neighbour already in the queue, the head overlap is cut off the
 * new fragment and each tail overlap is cut off the old ones (or the old
 * one is dropped when fully covered), so the queue stays a strictly ordered,
 * non-overlapping sequence.  The inner pf_frent_insert()/pf_frent_remove()
 * KASSERT the non-overlap and firstoff invariants on every step; CBMC
 * checks them, and we add the end-state checks below.
 *
 * The queue setup and the trim run on the real source.  pf_find_fragment()
 * is modelled to hand back the frag we built, so the uma_zalloc()/RB_INSERT
 * first-fragment branch is never taken; m_adj()/m_freem() are no-ops (the
 * fragment data is not modelled, only the (off, len) accounting);
 * pf_free_fragment() is a no-op (the queue is static storage, and a freed
 * queue ends the run).  Two pre-existing fragments is enough to exercise
 * the head cut, a tail cut and a full-overlap drop in one queue.
 */
#define	NPRE	2
#define	NPREV	3	/* proof_previous wants a third fragment for the walk */

static struct pf_fragment	g_frag;
static struct pf_frnode		g_frnode;

struct pf_fragment *
cbmc_pf_find_fragment(struct pf_frnode *key, uint32_t id)
{
	return (&g_frag);
}

void
cbmc_pf_free_fragment(struct pf_fragment *frag)
{
}

/*
 * The fragment entries are static storage here, not uma objects, so the
 * trim path's uma_zfree() must not deallocate them; it only drops them from
 * the queue, which pf_frent_remove() has already done.
 */
void
cbmc_uma_zfree_noop(uma_zone_t zone, void *item, void *udata)
{
}

void
m_adj(struct mbuf *m, int req_len)
{
}

void
m_freem(struct mbuf *m)
{
}

void
proof_trim(void)
{
	static struct pf_frent pre[NPRE];
	static struct pf_frent frent;
	struct pf_frnode key;
	struct pf_frent *fe, *prev;
	u_short reason;
	uint32_t end;
	int i;

	memset(&g_frag, 0, sizeof(g_frag));
	memset(&g_frnode, 0, sizeof(g_frnode));
	g_frnode.fn_af = AF_INET;
	g_frag.fr_node = &g_frnode;
	TAILQ_INIT(&g_frag.fr_queue);

	/*
	 * Build a valid queue of NPRE non-overlapping fragments in order,
	 * through the real pf_frent_insert(), so fr_firstoff[], fr_entries[]
	 * and fr_holes are exactly what the code maintains.  Each is 8-byte
	 * aligned with the more-fragments flag set, as a non-final fragment
	 * is; offsets ascend with a nondet gap so holes and abutting both
	 * occur.
	 */
	end = 0;
	for (i = 0; i < NPRE; i++) {
		uint32_t off, len;

		/*
		 * Each offset and length is a free 16-bit value; the ordering
		 * and non-overlap are stated as 32-bit comparisons so the
		 * arithmetic cannot wrap.  off starts at or past the previous
		 * fragment's end, so the queue is ordered and gap-or-abut.
		 */
		off = (uint16_t)nondet_int();
		len = (uint16_t)nondet_int();
		__CPROVER_assume((off & 0x7) == 0);
		__CPROVER_assume((len & 0x7) == 0);
		__CPROVER_assume(len > 0 && len <= 0x100);
		__CPROVER_assume(off >= end);
		__CPROVER_assume(off + len <= 0xffff);
		pre[i].fe_off = (uint16_t)off;
		pre[i].fe_len = (uint16_t)len;
		pre[i].fe_mff = 1;
		pre[i].fe_m = NULL;
		prev = (i == 0) ? NULL : &pre[i - 1];
		__CPROVER_assume(pf_frent_insert(&g_frag, &pre[i], prev) == 0);
		end = off + len;
	}
	g_frag.fr_maxlen = pre[NPRE - 1].fe_len;

	/* The new fragment: anywhere, 8-byte aligned, within the packet. */
	frent.fe_off = (uint16_t)nondet_int();
	frent.fe_len = (uint16_t)nondet_int();
	frent.fe_mff = (uint16_t)nondet_int();
	frent.fe_m = NULL;
	__CPROVER_assume((frent.fe_off & 0x7) == 0);
	__CPROVER_assume(frent.fe_len > 0);
	__CPROVER_assume(frent.fe_mff <= 1);
	__CPROVER_assume((frent.fe_len & 0x7) == 0 || !frent.fe_mff);
	__CPROVER_assume((uint32_t)frent.fe_off + frent.fe_len <= IP_MAXPACKET);

	memset(&key, 0, sizeof(key));
	key.fn_af = AF_INET;
	reason = 0;

	if (pf_fillup_fragment(&key, 0, &frent, &reason) == NULL)
		return;

	/*
	 * The queue is a strictly ordered, non-overlapping sequence: that is
	 * the invariant pf_frent_previous(), pf_isfull_fragment() and
	 * pf_join_fragment() all walk on.  (fr_holes is maintained by the
	 * per-insert/remove deltas the inner KASSERTs already guard, not by a
	 * sum over the queue, so it is not rechecked here.)
	 */
	prev = NULL;
	TAILQ_FOREACH(fe, &g_frag.fr_queue, fr_next) {
		if (prev != NULL)
			__CPROVER_assert(prev->fe_off + prev->fe_len <=
			    fe->fe_off, "queue stays ordered, no overlap");
		prev = fe;
	}
}

/*
 * pf_frent_previous() finds, for a new fragment, the queued fragment it
 * belongs behind: the one with the greatest offset not past the new one, or
 * NULL if the new fragment sorts before them all.  It takes a shortcut
 * through the fr_firstoff[] entry points instead of walking the whole
 * queue; prove it lands on the same fragment a plain scan would.  The
 * fragments span more than one 4096-octet entry point, so the index jump
 * and its back-step are exercised, not just a single-bucket walk.
 */
void
proof_previous(void)
{
	static struct pf_frent pre[NPREV];
	static struct pf_frent probe;
	struct pf_frent *prev, *fe, *want;
	uint32_t end;

	memset(&g_frag, 0, sizeof(g_frag));
	memset(&g_frnode, 0, sizeof(g_frnode));
	g_frnode.fn_af = AF_INET;
	g_frag.fr_node = &g_frnode;
	TAILQ_INIT(&g_frag.fr_queue);

	/* An ordered, non-overlapping queue built by the real insert. */
	end = 0;
	for (int i = 0; i < NPREV; i++) {
		uint32_t off, len;

		off = (uint16_t)nondet_int();
		len = (uint16_t)nondet_int();
		__CPROVER_assume((off & 0x7) == 0);
		__CPROVER_assume((len & 0x7) == 0);
		__CPROVER_assume(len > 0 && len <= 0x100);
		__CPROVER_assume(off >= end);
		__CPROVER_assume(off + len <= 0xffff);
		pre[i].fe_off = (uint16_t)off;
		pre[i].fe_len = (uint16_t)len;
		pre[i].fe_mff = 1;
		pre[i].fe_m = NULL;
		prev = (i == 0) ? NULL : &pre[i - 1];
		__CPROVER_assume(pf_frent_insert(&g_frag, &pre[i], prev) == 0);
		end = off + len;
	}

	probe.fe_off = (uint16_t)nondet_int();
	__CPROVER_assume((probe.fe_off & 0x7) == 0);

	/* The scan's answer: the last queued fragment at or before the probe. */
	want = NULL;
	TAILQ_FOREACH(fe, &g_frag.fr_queue, fr_next) {
		if (fe->fe_off <= probe.fe_off)
			want = fe;
	}

	__CPROVER_assert(pf_frent_previous(&g_frag, &probe) == want,
	    "pf_frent_previous finds the scan's predecessor");
}

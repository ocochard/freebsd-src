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
 * Not a program: run.sh compiles it with SOURCE naming pf_norm.c or a
 * mutant.  pf_pull_hdr() is modelled as the bounds-checked copy it is
 * (NULL unless the requested bytes are within the packet); the two
 * multihome scanners it calls are modelled as "pass or drop", since they
 * walk their own parameters and are proven on their own.  TOTLEN is the
 * SCTP region length, a constant per job.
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

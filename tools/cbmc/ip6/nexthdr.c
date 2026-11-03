/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Olivier Cochard <olivier@FreeBSD.org>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * cbmc(1) harness for ip6_nexthdr(), sys/netinet6/ip6_input.c: read the
 * extension/upper-layer header at offset `off` of proto `proto`, report its
 * Next Header, and return the offset just past it.  Every caller walking a
 * peer's IPv6 header chain relies on it reading only within the packet.
 *
 * Not a program: run.sh compiles it with SOURCE naming ip6_input.c or a
 * mutant, included whole.  The packet is one mbuf of exactly LEN bytes
 * (every byte free), so a copy past it is out of bounds.  m_copydata is the
 * proven byte-copy model.  PROTO and off and LEN are constants per job.
 *
 * Properties:
 * - no read outside the packet (CBMC memory safety, via m_copydata);
 * - the function returns -1 exactly when the fixed header for PROTO does not
 *   fit in [off, LEN) (or, for a fragment, it is not the first fragment);
 * - on success the returned offset is off plus that header's size, and for
 *   an option/AH header the advance uses the length byte as the code does.
 *
 * The entry point, for --function:
 *
 *   proof_nexthdr	ip6_nexthdr() of a PROTO header at OFF in a LEN-byte
 *			packet.
 */

#include SOURCE

#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/counter.h>
#include "kern.h"

/* The proven byte-copy, reading within the mbuf (one contiguous buffer):
 * an off+len past it is an out-of-bounds read of buf. */
void
m_copydata(const struct mbuf *m, int off, int len, caddr_t cp)
{
	int i;

	for (i = 0; i < len; i++)
		cp[i] = m->m_data[off + i];
}

#ifndef LEN
#define	LEN	48
#endif
#ifndef OFF
#define	OFF	40
#endif
#ifndef PROTO
#define	PROTO	IPPROTO_HOPOPTS
#endif

void
proof_nexthdr(void)
{
	struct mbuf *m;
	uint8_t *buf;
	int i, ret, nxt, fits, want;
	struct ip6_ext e;

	buf = __CPROVER_allocate(LEN, 0);
	for (i = 0; i < LEN; i++)
		buf[i] = nondet_char();
	m = __CPROVER_allocate(sizeof(*m), 1);
	m->m_data = (caddr_t)buf;
	m->m_len = LEN;
	m->m_next = NULL;
	m->m_flags = M_PKTHDR;
	m->m_pkthdr.len = LEN;

	nxt = -1;
	ret = ip6_nexthdr(m, OFF, PROTO, &nxt);

	/* Does the fixed header for PROTO fit at OFF? */
#if PROTO == IPPROTO_IPV6
	fits = (LEN >= OFF + (int)sizeof(struct ip6_hdr));
#elif PROTO == IPPROTO_FRAGMENT
	fits = (LEN >= OFF + (int)sizeof(struct ip6_frag));
#else	/* AH, HOPOPTS, ROUTING, DSTOPTS */
	fits = (LEN >= OFF + (int)sizeof(struct ip6_ext));
#endif

#if PROTO == IPPROTO_NONE || PROTO == IPPROTO_ESP || PROTO == IPPROTO_IPCOMP
	__CPROVER_assert(ret == -1, "terminal/unhandled proto gives up");
	return;
#endif

#if PROTO == IPPROTO_FRAGMENT
	/* A non-first fragment (offset bits set) also returns -1. */
	if (fits) {
		struct ip6_frag fh;
		memcpy(&fh, buf + OFF, sizeof(fh));
		if (fh.ip6f_offlg & IP6F_OFF_MASK)
			fits = 0;
	}
#endif

	if (!fits) {
		__CPROVER_assert(ret == -1, "header that does not fit: -1");
		return;
	}

	__CPROVER_assert(ret != -1, "a fitting header is accepted");

	/* The returned offset is off plus the header's advance. */
#if PROTO == IPPROTO_IPV6
	want = OFF + (int)sizeof(struct ip6_hdr);
#elif PROTO == IPPROTO_FRAGMENT
	want = OFF + (int)sizeof(struct ip6_frag);
#elif PROTO == IPPROTO_AH
	memcpy(&e, buf + OFF, sizeof(e));
	want = OFF + ((e.ip6e_len + 2) << 2);
#else	/* HOPOPTS, ROUTING, DSTOPTS */
	memcpy(&e, buf + OFF, sizeof(e));
	want = OFF + ((e.ip6e_len + 1) << 3);
#endif
	__CPROVER_assert(ret == want, "returned offset is past the header");
}

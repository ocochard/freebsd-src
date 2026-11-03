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
 * cbmc(1) harness for ah_massage_headers(), sys/netipsec/xform_ah.c: zero
 * the fields of a received packet's IP header, IPv4 options or IPv6
 * extension headers that may change in transit, before AH computes the
 * ICV over it (RFC 4302 section 3.3.3.1).  It runs before the ICV is
 * checked: its input is anyone's who sends to the SPI.
 *
 * Not a program: run.sh compiles it with SOURCE naming xform_ah.c or a
 * mutant of it, included whole.  The packet is one mbuf whose bytes are an
 * object of exactly skip + TAIL bytes (TAIL the AH header and ICV, which
 * ah_input() has checked the packet holds), so a write past the packet is
 * out of bounds.  The header bytes are free, none validated before (with
 * net.inet.ip.process_options=0 ip_dooptions() checks no IPv4 option);
 * skip is a constant per job.  For IPv6, with
 * -DALLOC the mbuf holds no more than skip bytes, so the extension headers
 * are copied into a malloc()ed buffer of their size.  m_copydata(),
 * m_copyback() (proven lemmas), malloc/free and m_freem() are modelled.
 *
 * Properties: no access outside the packet or the copy; the mbuf freed
 * exactly when an error is returned; for IPv4, on success, the TTL,
 * checksum and fragment fields zero, each option RFC 4302 Appendix A1
 * calls mutable zeroed and each it calls immutable kept.
 *
 * The entry points, for --function:
 *
 *   proof_ah4		ah_massage_headers() of an IPv4 header of SKIP bytes.
 *   proof_ah6		ah_massage_headers() of an IPv6 header and SKIP - 40
 *			bytes of extension headers.
 */

#include SOURCE

#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/counter.h>
#include "kern.h"

#ifndef SKIP
#define	SKIP		24
#endif
#define	TAIL		24

static struct mbuf *g_m;
static int g_freed;

void
m_freem(struct mbuf *m)
{
	__CPROVER_assert(m == g_m && !g_freed, "the mbuf is freed once");
	g_freed = 1;
}

/* One mbuf holds the header: m_pullup() has nothing to do. */
struct mbuf *
__m_pullup(struct mbuf *m, int len)
{
	__CPROVER_assert(0, "model: the header is contiguous");
	return (NULL);
}

/* The proven lemmas, for one mbuf holding the bytes. */
void
m_copydata(const struct mbuf *m, int off, int len, caddr_t cp)
{
	int i;

	__CPROVER_assert(off >= 0 && len >= 0 &&
	    off + len <= m->m_pkthdr.len, "copy within the packet");
	for (i = 0; i < len; i++)
		cp[i] = m->m_data[off + i];
}

void
m_copyback(struct mbuf *m, int off, int len, c_caddr_t cp)
{
	int i;

	__CPROVER_assert(off >= 0 && len >= 0 &&
	    off + len <= m->m_pkthdr.len, "copy within the packet");
	for (i = 0; i < len; i++)
		m->m_data[off + i] = cp[i];
}

/* malloc(9) by call replacement: of exactly the size asked, may fail. */
void *
ah_malloc(size_t size, struct malloc_type *type, int flags)
{
	if (nondet_bool())
		return (NULL);
	return (__CPROVER_allocate(size, (flags & M_ZERO) != 0));
}

void
ah_free(void *addr, struct malloc_type *type)
{
	__CPROVER_assert(__CPROVER_r_ok(addr, 1), "free of a live buffer");
	__CPROVER_deallocate(addr);
}

static struct mbuf *
ah_mbuf(uint8_t *p, int len)
{
	struct mbuf *m;

	m = __CPROVER_allocate(sizeof(*m), 1);
	m->m_data = (caddr_t)p;
	m->m_len = len;
	m->m_flags = M_PKTHDR;
	m->m_pkthdr.len = SKIP + TAIL;
	g_m = m;
	return (m);
}

/* RFC 4302 Appendix A1: the IPv4 options kept in the ICV. */
static bool
ah_immutable(int t)
{
	return (t == IPOPT_SECURITY || t == 0x85 || t == 0x86 ||
	    t == 0x94 || t == 0x95);
}

void
proof_ah4(void)
{
	uint8_t *p, o[SKIP];
	struct mbuf *m;
	struct ip *ip;
	int i, j, n, off, ret;

	p = __CPROVER_allocate(SKIP + TAIL, 0);
	ip = (struct ip *)p;
	ip->ip_v = IPVERSION;
	ip->ip_hl = SKIP >> 2;
	for (i = 0; i < SKIP; i++)
		o[i] = p[i];
	m = ah_mbuf(p, SKIP + TAIL);

	ret = ah_massage_headers(&m, AF_INET, SKIP, 0, 0);

	__CPROVER_assert((ret != 0) == (g_freed != 0),
	    "the mbuf freed exactly on an error");
	if (ret != 0)
		return;
	__CPROVER_assert(ip->ip_ttl == 0 && ip->ip_sum == 0 &&
	    ip->ip_off == 0, "the mutable header fields zero");
	for (off = sizeof(struct ip); off < SKIP; off += n) {
		if (o[off] == IPOPT_EOL)
			break;
		if (o[off] == IPOPT_NOP) {
			n = 1;
			continue;
		}
		n = o[off + 1];
		for (j = 0; j < n; j++)
			__CPROVER_assert(ah_immutable(o[off]) ?
			    p[off + j] == o[off + j] : p[off + j] == 0,
			    "a mutable option zeroed, an immutable one kept");
	}
}

void
proof_ah6(void)
{
	uint8_t *p;
	struct mbuf *m;
	int ret;

	p = __CPROVER_allocate(SKIP + TAIL, 0);
	((struct ip6_hdr *)p)->ip6_vfc = IPV6_VERSION;
#ifdef ALLOC
	m = ah_mbuf(p, SKIP);
#else
	m = ah_mbuf(p, SKIP + TAIL);
#endif

	ret = ah_massage_headers(&m, AF_INET6, SKIP, 0, 0);

	__CPROVER_assert((ret != 0) == (g_freed != 0),
	    "the mbuf freed exactly on an error");
}

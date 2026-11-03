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
 * cbmc(1) harness for sctp_validate_init_auth_params(), sys/netinet/sctp_auth.c:
 * walk the parameters of an INIT / INIT-ACK chunk a peer sent, before any
 * association exists, to check the AUTH-related ones (RANDOM, HMAC list,
 * chunk list, supported-extensions).  Pre-association, so the parameters are
 * an unauthenticated peer's.  For a known type it fetches the whole
 * parameter into a fixed stack buffer with sctp_m_getptr, then walks it; the
 * `plen > sizeof(buffer)` guards must keep that fetch within the buffer.
 *
 * Not a program: run.sh compiles it with SOURCE naming sctp_auth.c or a
 * mutant, included whole.  One parameter of type PTYPE and length PLEN (both
 * constant per job; PLEN sweeps the empty, one-entry and exact-fit cases)
 * sits in a buffer of LEN bytes, its content free.  sctp_m_getptr is the
 * proven byte-copy: it copies PLEN bytes into the stack buffer, so an
 * over-long parameter whose guard was removed overruns that buffer.
 *
 * Properties: no access outside the stack buffers or the packet; the walk
 * returns 0, -1 or -2.
 *
 * The entry point, for --function:
 *
 *   proof_init_auth	sctp_validate_init_auth_params() over one parameter.
 */

#include SOURCE

#include <sys/mbuf.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/counter.h>
#include "kern.h"

#ifndef PTYPE
#define	PTYPE	SCTP_SUPPORTED_CHUNK_EXT
#endif
#ifndef PLEN
#define	PLEN	8
#endif
#ifndef LEN
#define	LEN	SCTP_SIZE32(PLEN)
#endif

static struct mbuf *g_m;
static uint8_t *g_buf;

/*
 * sctp_m_getptr(), the proven fetch: return an in-place pointer when the run
 * is contiguous, else copy into the caller buffer.  Modelled as the copy
 * case (the one the size guards protect): copy `len` bytes from the packet
 * into `in_ptr` when the packet holds them, so a `len` past the caller
 * buffer is an out-of-bounds write of it.  NULL when the packet is too short.
 */
caddr_t
sctp_m_getptr(struct mbuf *m, int off, int len, uint8_t *in_ptr)
{
	int i;

	if (off < 0 || len < 0 || off + len > m->m_pkthdr.len)
		return (NULL);
	for (i = 0; i < len; i++)
		in_ptr[i] = m->m_data[off + i];
	return ((caddr_t)in_ptr);
}

/* sctp_get_next_param() is the typed wrapper over sctp_m_getptr(). */
struct sctp_paramhdr *
sctp_get_next_param(struct mbuf *m, int offset, struct sctp_paramhdr *pull,
    int pull_limit)
{
	return ((struct sctp_paramhdr *)sctp_m_getptr(m, offset, pull_limit,
	    (uint8_t *)pull));
}

void
proof_init_auth(void)
{
	struct sctp_paramhdr *ph;
	int i, ret;

	g_buf = __CPROVER_allocate(LEN, 0);
	for (i = 0; i < LEN; i++)
		g_buf[i] = nondet_char();
	g_m = __CPROVER_allocate(sizeof(*g_m), 1);
	g_m->m_data = (caddr_t)g_buf;
	g_m->m_len = LEN;
	g_m->m_next = NULL;
	g_m->m_flags = M_PKTHDR;
	g_m->m_pkthdr.len = LEN;

	/* One parameter: type PTYPE, length PLEN. */
	ph = (struct sctp_paramhdr *)g_buf;
	ph->param_type = htons(PTYPE);
	ph->param_length = htons(PLEN);

	ret = sctp_validate_init_auth_params(g_m, 0, LEN);
	__CPROVER_assert(ret == 0 || ret == -1 || ret == -2,
	    "returns 0, -1 or -2");
	/*
	 * A RANDOM parameter of the wrong length must be rejected (RFC 4895):
	 * the one explicit length enforcement in the walk.  Our single-param
	 * buffers carry no HMAC/chunk list, so a correct-length RANDOM alone
	 * yields 0 (auth needs both RANDOM and HMACs).
	 */
#if PTYPE == SCTP_RANDOM
	if (PLEN != sizeof(struct sctp_auth_random) +
	    SCTP_AUTH_RANDOM_SIZE_REQUIRED)
		__CPROVER_assert(ret == -1, "a RANDOM of the wrong length is "
		    "rejected");
#endif
}

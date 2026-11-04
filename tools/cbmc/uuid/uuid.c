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
 * cbmc(1) harness for sys_uuidgen() and kern_uuidgen(),
 * sys/kern/kern_uuid.c: uuidgen(2), count DCE version 1 UUIDs.
 *
 * Not a program: run.sh compiles it with SOURCE naming kern_uuid.c or a
 * mutant, included whole.  The clock (uuid_time()) is a model returning
 * any 60-bit time that does not wrap within the call, backwards included;
 * arc4random() is symbolic.  The generator state before the calls is any:
 * uuid_last, and uuid_ether[0] empty, random or a MAC address.
 *
 * The clock never reads 0 (see cbmc_uuid_time()).
 *
 * Properties, from uuidgen(2) and RFC 4122 4.1-4.2, 4.5:
 *   - count below 1 or above 2048 is EINVAL; otherwise the kernel buffer
 *     holds count UUIDs, all copied out, and is freed;
 *   - each UUID has version 1 and variant 10b, the node of uuid_ether[0],
 *     a multicast node when that is random;
 *   - the set of one call is dense: consecutive timestamps;
 *   - no UUID of a call equals one of the call before it, whatever the
 *     clock did between them (RFC 4122 4.2.1: a clock that did not advance
 *     past the last timestamp bumps the clock sequence).
 *
 * Question (uuidgen_node): uuidgen(2) says that without a MAC address "a
 * random multicast address is generated for each invocation", forcing "a
 * new random clock sequence"; since ef1f916971dc the random node is made
 * once.  -DNODE_QUESTION asserts that the second call draws a new clock
 * sequence; it fails until that is settled.
 *
 * The entry points, for --function:
 *
 *   proof_uuidgen_sys	sys_uuidgen() over any count (uuid_sys.c).
 *   proof_uuidgen_two	two kern_uuidgen() calls, the second against the first.
 */

#include SOURCE

#include <sys/mbuf.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/counter.h>

static void *uuid_malloc(size_t, struct malloc_type *, int);
static int uuid_free(void *, struct malloc_type *);
#define	CBMC_MALLOC_HOOK	uuid_malloc
#define	CBMC_FREE_HOOK		uuid_free
#include "kern.h"

uint64_t nondet_uint64_t(void);
uint16_t nondet_uint16_t(void);

/* UUIDs per call in the two-call proof. */
#ifndef CMAX
#define	CMAX	3
#endif

static int g_allocs;
static void *g_store;

static void *
uuid_malloc(size_t size, struct malloc_type *type, int flags)
{
	g_allocs++;
	g_store = __CPROVER_allocate(size, 0);
	return (g_store);
}

static int
uuid_free(void *addr, struct malloc_type *type)
{
	__CPROVER_assert(addr == g_store && g_allocs == 1,
	    "free the UUID buffer");
	g_allocs--;
	__CPROVER_deallocate(addr);
	return (1);
}

static int g_arc4;

uint32_t
arc4random(void)
{
	g_arc4++;
	return (nondet_u_int());
}

/*
 * The clock: any 60-bit time that does not wrap within a call, but 0.
 * uuid_last.time.ll == 0 is kern_uuidgen()'s "none generated yet": a call
 * at time 0 for one UUID leaves it 0, and the next draws a new random
 * clock sequence, which may repeat.  Time 0 is 1582-10-15 00:00:00 exactly.
 */
static size_t g_count;

uint64_t
cbmc_uuid_time(void)
{
	uint64_t t = nondet_uint64_t();

	__CPROVER_assume(t > 0 && t < (1ULL << 60) &&
	    t + g_count <= (1ULL << 60));
	return (t);
}

static const void *g_out_src;
static size_t g_out_len = (size_t)-1;

int
cbmc_copyout(const void *kaddr, void *uaddr, size_t len)
{
	const volatile uint8_t *p = kaddr;
	uint8_t sink;

	g_out_src = kaddr;
	g_out_len = len;
	if (len == 0)
		return (0);
	sink = p[0];
	sink = p[len - 1];
	(void)sink;
	return (nondet_bool() ? EFAULT : 0);
}

/* The generator state before: any, with a well-formed ether slot. */
static void
state_setup(void)
{
	int i;

	uuid_last.time.ll = nondet_uint64_t();
	__CPROVER_assume(uuid_last.time.ll < (1ULL << 60));
	uuid_last.seq = nondet_uint16_t();
	__CPROVER_assume(uuid_last.seq <= 0x3fff);
	for (i = 0; i < UUID_NODE_LEN >> 1; i++) {
		uuid_last.node[i] = nondet_uint16_t();
		uuid_ether[0].node[i] = nondet_uint16_t();
	}
	uuid_ether[0].state = nondet_uint16_t();
	__CPROVER_assume(uuid_ether[0].state <= UUID_ETHER_UNIQUE);
	/* A random node is a multicast one, as uuid_node() makes it. */
	__CPROVER_assume(uuid_ether[0].state != UUID_ETHER_RANDOM ||
	    (*(uint8_t *)uuid_ether[0].node & 0x01) != 0);
}

/*
 * The node of s[i], byte k, against uuid_ether[0].  Indexed, never through
 * a pointer to s[i].node: cbmc 6.11 resolves such a pointer, at offset 0
 * and a symbolic i, into s[0].node[i * sizeof(*s)], which reads an
 * unconstrained byte and loses a write (as in diffblue/cbmc#8128).
 */
static int
node_is_ether(const struct uuid *s, size_t i)
{
	uint16_t w;
	int k;

	for (k = 0; k < UUID_NODE_LEN; k++) {
		w = uuid_ether[0].node[k >> 1];
		if (s[i].node[k] != (uint8_t)((k & 1) ? w >> 8 : w))
			return (0);
	}
	return (1);
}

static int
uuid_eq(const struct uuid *a, size_t i, const struct uuid *b, size_t j)
{
	int k;

	for (k = 0; k < UUID_NODE_LEN; k++)
		if (a[i].node[k] != b[j].node[k])
			return (0);
	return (a[i].time_low == b[j].time_low &&
	    a[i].time_mid == b[j].time_mid &&
	    a[i].time_hi_and_version == b[j].time_hi_and_version &&
	    a[i].clock_seq_hi_and_reserved == b[j].clock_seq_hi_and_reserved &&
	    a[i].clock_seq_low == b[j].clock_seq_low);
}

static uint64_t
uuid_ts(const struct uuid *u)
{
	return ((uint64_t)u->time_low | (uint64_t)u->time_mid << 32 |
	    (uint64_t)(u->time_hi_and_version & 0xfff) << 48);
}

static void
check_one(const struct uuid *s, size_t n)
{
	size_t i = nondet_size_t();

	__CPROVER_assume(i < n);
	__CPROVER_assert((s[i].time_hi_and_version >> 12) == 1,
	    "version 1");
	__CPROVER_assert((s[i].clock_seq_hi_and_reserved & 0xc0) == 0x80,
	    "variant 10b");
	__CPROVER_assert(node_is_ether(s, i), "the node of uuid_ether[0]");
	__CPROVER_assert((s[i].node[0] & 0x01) != 0 ||
	    uuid_ether[0].state == UUID_ETHER_UNIQUE,
	    "a random node is multicast");
	if (i + 1 < n)
		__CPROVER_assert(uuid_ts(&s[i + 1]) == uuid_ts(&s[i]) + 1 &&
		    s[i + 1].clock_seq_low == s[i].clock_seq_low &&
		    s[i + 1].clock_seq_hi_and_reserved ==
		    s[i].clock_seq_hi_and_reserved,
		    "the set is dense: consecutive timestamps");
}

void
proof_uuidgen_two(void)
{
	struct uuid a[CMAX], b[CMAX];
	size_t na = nondet_size_t(), nb = nondet_size_t(), i, j;
	int arc4;

	__CPROVER_assume(na >= 1 && na <= CMAX && nb >= 1 && nb <= CMAX);
	state_setup();
	g_count = na;
	kern_uuidgen(a, na);
	arc4 = g_arc4;
	g_count = nb;
	kern_uuidgen(b, nb);

	check_one(a, na);
	check_one(b, nb);
	i = nondet_size_t();
	j = nondet_size_t();
	__CPROVER_assume(i < na && j < nb);
	__CPROVER_assert(!uuid_eq(a, i, b, j),
	    "no UUID repeats one of the call before");
#ifdef NODE_QUESTION
	if (uuid_ether[0].state != UUID_ETHER_UNIQUE)
		__CPROVER_assert(g_arc4 > arc4,
		    "a random node forces a new random clock sequence");
#endif
	(void)arc4;
}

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
 * cbmc(1) harness for user_cpuset_getaffinity() and
 * user_cpuset_setaffinity(), sys/kern/kern_cpuset.c: the size handling of
 * cpuset_getaffinity(2) and cpuset_setaffinity(2).  The user's mask is
 * cpusetsize bytes, any size; the kernel's is sizeof(cpuset_t).
 *
 * Not a program: run.sh compiles it with SOURCE naming kern_cpuset.c or a
 * mutant, included whole.  cpusetsize is symbolic, from 0 to a few bytes
 * past sizeof(cpuset_t); the user buffer is an object of exactly that
 * size, with symbolic contents, so a user access past it is a fault.  The
 * copy callbacks copy byte by byte (sizeof(cpuset_t) at most), and
 * subyte/fubyte fault past the buffer.  getaffinity runs the real
 * kern_cpuset_getaffinity() for CPU_LEVEL_WHICH (or an invalid level; the
 * ROOT and CPUSET levels walk the set tree) on a CPU_WHICH_CPUSET set
 * of symbolic mask (cpuset_which() and cpuset_rel() modelled) and on a
 * CPU_WHICH_DOMAIN of symbolic id; setaffinity's kern_cpuset_setaffinity()
 * is replaced by a model checking the mask it is given.
 *
 * Properties, from cpuset_getaffinity(2):
 *   - getaffinity: a mask too large for cpusetsize fails with ERANGE;
 *     on success the user's cpusetsize bytes hold the kernel mask, then
 *     zeros (no CPU dropped, nothing past the buffer written);
 *   - setaffinity: "tolerate masks of any size"; a set bit past the
 *     kernel's mask fails with EINVAL; otherwise the kernel gets the
 *     user's bytes, then zeros, and nothing past the buffer is read;
 *   - a buffer of cpusetsize valid bytes does not fault;
 *   - the kernel mask buffer is freed.
 *
 * The entry points, for --function:
 *
 *   proof_getaffinity	user_cpuset_getaffinity(), symbolic cpusetsize.
 *   proof_setaffinity	user_cpuset_setaffinity(), symbolic cpusetsize.
 */

#include SOURCE

#include <sys/mbuf.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/counter.h>

/* The kernel mask: a cpuset_t, M_ZERO honoured, counted. */
static void *aff_malloc(size_t, struct malloc_type *, int);
static int aff_free(void *, struct malloc_type *);
#define	CBMC_MALLOC_HOOK	aff_malloc
#define	CBMC_FREE_HOOK		aff_free
#include "kern.h"

char	nondet_char(void);
long	nondet_long(void);
cpuset_t nondet_cpuset_t(void);

/* At most this many bytes past the kernel's mask. */
#ifndef EXTRA
#define	EXTRA	9
#endif
/* The longest copy to or from the kernel mask, the largest user buffer. */
#ifndef KMAX
#define	KMAX	sizeof(cpuset_t)
#endif
#ifndef UMAX
#define	UMAX	(sizeof(cpuset_t) + EXTRA)
#endif

static int g_allocs;
static void *g_kmask;

/* The size of the kernel mask the code allocates. */
#ifndef MASK_SIZE_OK
#define	MASK_SIZE_OK(size)	((size) == sizeof(cpuset_t))
#endif

static void *
aff_malloc(size_t size, struct malloc_type *type, int flags)
{
	__CPROVER_assert(MASK_SIZE_OK(size), "only a kernel mask");
	g_allocs++;
	g_kmask = __CPROVER_allocate(size, (flags & M_ZERO) != 0);
	return (g_kmask);
}

static int
aff_free(void *addr, struct malloc_type *type)
{
	__CPROVER_assert(g_allocs == 1 && addr == g_kmask,
	    "free only the kernel mask");
	g_allocs--;
	__CPROVER_deallocate(addr);
	return (1);
}

/* The user's buffer, cpusetsize bytes, and a copy of what it held. */
static uint8_t *g_ubuf;
static size_t g_usize;
static uint8_t g_uorig[UMAX];

static int
ucopyin(const void *uaddr, void *kaddr, size_t len)
{
	const uint8_t *s = uaddr;
	uint8_t *d = kaddr;
	size_t i;

	__CPROVER_assert(len <= KMAX, "copyin within the mask");
	for (i = 0; i < len; i++)
		d[i] = s[i];
	return (0);
}

static int
ucopyout(const void *kaddr, void *uaddr, size_t len)
{
	const uint8_t *s = kaddr;
	uint8_t *d = uaddr;
	size_t i;

	__CPROVER_assert(len <= KMAX, "copyout within the mask");
	for (i = 0; i < len; i++)
		d[i] = s[i];
	return (0);
}

static const struct cpuset_copy_cb ucb = {
	.cpuset_copyin = ucopyin,
	.cpuset_copyout = ucopyout
};

/* A user byte: past the buffer is a fault. */
static int
uin(volatile const void *base)
{
	return (__CPROVER_same_object(base, g_ubuf) &&
	    (const uint8_t *)base >= g_ubuf &&
	    (const uint8_t *)base < g_ubuf + g_usize);
}

int
cbmc_subyte(volatile void *base, int byte)
{
	if (!uin(base))
		return (-1);
	*(volatile uint8_t *)base = byte;
	return (0);
}

int
cbmc_fubyte(volatile const void *base)
{
	if (!uin(base))
		return (-1);
	return (*(volatile const uint8_t *)base);
}

/* cpuset_which(): a set for CPU_WHICH_CPUSET, nothing else looked up. */
static struct cpuset g_set;

int
cbmc_cpuset_which(cpuwhich_t which, id_t id, struct proc **pp,
    struct thread **tdp, struct cpuset **setp)
{
	*pp = NULL;
	*tdp = NULL;
	*setp = NULL;
	if (which == CPU_WHICH_CPUSET) {
		*setp = &g_set;
		return (0);
	}
	if (which == CPU_WHICH_DOMAIN)
		return (0);
	return (ESRCH);
}

static int g_rels;

void
cbmc_cpuset_rel(struct cpuset *set)
{
	__CPROVER_assert(set == &g_set, "release the set looked up");
	g_rels++;
}

int
cbmc_cpuset_check_capabilities(struct thread *td, cpulevel_t level,
    cpuwhich_t which, id_t id)
{
	return (nondet_bool() ? ECAPMODE : 0);
}

/* The kernel mask a getaffinity reports, for the check after. */
static cpuset_t g_mask;

/* setaffinity's work: check the mask it is given. */
static int g_kcalled;

int
cbmc_kern_cpuset_setaffinity(struct thread *td, cpulevel_t level,
    cpuwhich_t which, id_t id, cpuset_t *mask)
{
	size_t j = nondet_size_t();
	size_t n = g_usize < sizeof(cpuset_t) ? g_usize : sizeof(cpuset_t);

	g_kcalled = 1;
	__CPROVER_assume(j < sizeof(cpuset_t));
	__CPROVER_assert(((uint8_t *)mask)[j] == (j < n ? g_uorig[j] : 0),
	    "the kernel gets the user's bytes, then zeros");
	return (nondet_bool() ? EINVAL : 0);
}

static void
ubuf_setup(void)
{
	size_t i;

	g_usize = nondet_size_t();
	__CPROVER_assume(g_usize <= UMAX);
	g_ubuf = __CPROVER_allocate(g_usize, 0);
	for (i = 0; i < sizeof(g_uorig); i++)
		g_uorig[i] = i < g_usize ? g_ubuf[i] : 0;
}

void
proof_getaffinity(void)
{
	cpuwhich_t which = nondet_bool() ? CPU_WHICH_CPUSET : CPU_WHICH_DOMAIN;
	cpulevel_t level = nondet_bool() ? CPU_LEVEL_WHICH : nondet_int();
	id_t id = nondet_long();
	size_t j;
	int error, k, past;

	/* The ROOT and CPUSET levels walk the set tree: not modelled. */
	__CPROVER_assume(level != CPU_LEVEL_ROOT && level != CPU_LEVEL_CPUSET);
	__CPROVER_assume(id >= -1 && id <= MAXMEMDOM);
	ubuf_setup();
	g_set.cs_mask = nondet_cpuset_t();
	for (k = 0; k < MAXMEMDOM; k++)
		cpuset_domain[k] = nondet_cpuset_t();
	g_mask = which == CPU_WHICH_CPUSET ? g_set.cs_mask :
	    (id >= 0 && id < MAXMEMDOM ? cpuset_domain[id] : g_set.cs_mask);

	error = user_cpuset_getaffinity(&cbmc_thread, level, which, id,
	    g_usize, (cpuset_t *)g_ubuf, &ucb);

	__CPROVER_assert(g_allocs == 0, "the kernel mask is freed");
	__CPROVER_assert(error != EFAULT, "a valid buffer does not fault");
	__CPROVER_assert(g_rels == (which == CPU_WHICH_CPUSET &&
	    error != ECAPMODE ? 1 : 0), "the set is released once");
	/* Whether a CPU of the mask lies past the user's buffer. */
	past = 0;
	for (j = 0; j < sizeof(cpuset_t); j++)
		if (j >= g_usize && ((uint8_t *)&g_mask)[j] != 0)
			past = 1;
	if (error == 0) {
		__CPROVER_assert(!past,
		    "no CPU of the mask past the user's buffer");
		j = nondet_size_t();
		__CPROVER_assume(j < g_usize);
		__CPROVER_assert(g_ubuf[j] ==
		    (j < sizeof(cpuset_t) ? ((uint8_t *)&g_mask)[j] : 0),
		    "the user gets the mask, then zeros");
	}
	if (error == ERANGE)
		__CPROVER_assert(past, "ERANGE only when a CPU would be lost");
}

void
proof_setaffinity(void)
{
	cpuwhich_t which = nondet_int();
	cpulevel_t level = nondet_int();
	id_t id = nondet_long();
	size_t j;
	int error, high;

	ubuf_setup();
	error = user_cpuset_setaffinity(&cbmc_thread, level, which, id,
	    g_usize, (const cpuset_t *)g_ubuf, &ucb);

	__CPROVER_assert(g_allocs == 0, "the kernel mask is freed");
	__CPROVER_assert(error != EFAULT, "a valid buffer does not fault");
	/* Any byte past the kernel's mask set: EINVAL, nothing set. */
	high = 0;
	for (j = sizeof(cpuset_t); j < sizeof(g_uorig); j++)
		if (g_uorig[j] != 0)
			high = 1;
	__CPROVER_assert(!high || (error == EINVAL && !g_kcalled),
	    "a CPU past the kernel's mask is refused");
	__CPROVER_assert(high || g_kcalled,
	    "a mask of any size is otherwise accepted");
}

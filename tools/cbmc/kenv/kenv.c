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
 * cbmc(1) harness for sys_kenv(), sys/kern/kern_environment.c: the
 * KENV_DUMP and KENV_GET copy-out to a user buffer of len bytes.
 *
 * Not a program: run.sh compiles it with SOURCE naming
 * kern_environment.c or a mutant, included whole.  The dynamic
 * environment is NENV strings of symbolic contents and length (at most
 * SLEN characters each); len is any int, value NULL or a user buffer of
 * len bytes.  copyout copies byte by byte (the environment is small) and
 * records what it was given; kenv_read_allowed() may refuse;
 * kern_getenv() returns a symbolic value or NULL.
 *
 * Properties, from kenv(2):
 *   - KENV_DUMP "dump[s] as much of the dynamic kernel environment as will
 *     fit in value": the user gets the first min(len, needed) bytes of the
 *     NUL-separated environment, never more than len, nothing for a
 *     NULL value or a len <= 0, and the kernel buffer stays within it and
 *     the clamp;
 *   - KENV_DUMP returns the size needed when it does not all fit (and for
 *     a NULL value), 0 when it does: the contract kenv(1) relies on and
 *     06afcd9d10d8 set (see the question below);
 *   - KENV_GET copies out min(strlen(value) + 1, len) bytes and returns
 *     that count, for a len >= 0;
 *   - every buffer is freed, the value released.
 *
 * Question (kenv_dump_return): RETURN VALUES says KENV_DUMP returns "the
 * number of bytes copied into value"; -DDUMP_RETURN_QUESTION asserts it.
 *
 * The entry points, for --function:
 *
 *   proof_kenv_dump	KENV_DUMP over a symbolic environment and len.
 *   proof_kenv_get	KENV_GET over a symbolic value and len.
 */

#include SOURCE

#include <sys/mbuf.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/counter.h>

/* Every malloc: of the size asked, counted. */
static void *kenv_malloc(size_t, struct malloc_type *, int);
static int kenv_free(void *, struct malloc_type *);
#define	CBMC_MALLOC_HOOK	kenv_malloc
#define	CBMC_FREE_HOOK		kenv_free
#include "kern.h"

char	nondet_char(void);

#ifndef NENV
#define	NENV	3
#endif
#ifndef SLEN
#define	SLEN	3
#endif
/* The whole environment, NUL-separated: at most this many bytes. */
#define	ENVMAX	(NENV * (SLEN + 1))
/* kenv_dump()'s clamp on the kernel buffer. */
#define	CLAMP	(KENV_SIZE * (KENV_MNAMELEN + KENV_MVALLEN + 2))

static int g_allocs;

static void *
kenv_malloc(size_t size, struct malloc_type *type, int flags)
{
	__CPROVER_assert(size <= CLAMP, "a kernel buffer within the clamp");
	g_allocs++;
	return (__CPROVER_allocate(size, (flags & M_ZERO) != 0));
}

static int
kenv_free(void *addr, struct malloc_type *type)
{
	g_allocs--;
	__CPROVER_deallocate(addr);
	return (1);
}

/* The environment, and its NUL-separated concatenation. */
static char g_str[NENV][SLEN + 1];
static char *g_envp[NENV + 1];
static char g_concat[ENVMAX];
static size_t g_needed;

static void
env_setup(void)
{
	size_t i, k, n;

	for (k = 0; k < NENV; k++) {
		n = nondet_size_t();
		__CPROVER_assume(n <= SLEN);
		for (i = 0; i < SLEN + 1; i++) {
			g_str[k][i] = nondet_char();
			__CPROVER_assume((i < n) == (g_str[k][i] != 0));
		}
		for (i = 0; i <= n; i++)
			g_concat[g_needed + i] = g_str[k][i];
		g_needed += n + 1;
		g_envp[k] = g_str[k];
	}
	g_envp[NENV] = NULL;
	kenvp = g_envp;
	dynamic_kenv = true;
}

size_t
cbmc_strlen(const char *s)
{
	size_t n;

	for (n = 0; s[n] != 0; n++)
		;
	return (n);
}

/* copyout: copy and record. */
static const void *g_out_src;
static void *g_out_dst;
static size_t g_out_len = (size_t)-1;

int
cbmc_copyout(const void *kaddr, void *uaddr, size_t len)
{
	const char *s = kaddr;
	char *d = uaddr;
	size_t i;

	g_out_src = kaddr;
	g_out_dst = uaddr;
	g_out_len = len;
	__CPROVER_assert(len <= ENVMAX, "copyout of at most the environment");
	for (i = 0; i < len; i++)
		d[i] = s[i];
	return (0);
}

int
cbmc_copyinstr(const void *uaddr, void *kaddr, size_t len, size_t *done)
{
	char *p = kaddr;

	if (len == 0)
		return (ENAMETOOLONG);
	if (nondet_bool())
		return (nondet_bool() ? EFAULT : ENAMETOOLONG);
	p[0] = 'a';
	p[len - 1] = 0;
	if (done != NULL)
		*done = len;
	return (0);
}

int
cbmc_kenv_read_allowed(struct thread *td, int which)
{
	return (nondet_bool() ? EPERM : 0);
}

/* kern_getenv(): a copy of g_str[0], or not found. */
static char *g_value;
static int g_values;

char *
cbmc_kern_getenv(const char *name)
{
	size_t i;

	if (nondet_bool())
		return (NULL);
	g_value = __CPROVER_allocate(SLEN + 1, 0);
	for (i = 0; i < SLEN + 1; i++)
		g_value[i] = g_str[0][i];
	g_values++;
	return (g_value);
}

void
cbmc_freeenv(char *env)
{
	__CPROVER_assert(env == g_value && g_values == 1,
	    "release the value got");
	g_values--;
	__CPROVER_deallocate(env);
}

void
proof_kenv_dump(void)
{
	struct kenv_args uap;
	char *ubuf;
	size_t fit, j;
	int error, len = nondet_int();

	env_setup();
	/* A real buffer even for a len <= 0: nothing may be written to it. */
	ubuf = __CPROVER_allocate(len > 0 ? (size_t)len : ENVMAX, 0);
	uap.what = KENV_DUMP;
	uap.name = NULL;
	uap.value = nondet_bool() ? ubuf : NULL;
	uap.len = len;
	cbmc_thread.td_retval[0] = -1;
	error = sys_kenv(&cbmc_thread, &uap);

	__CPROVER_assert(g_allocs == 0, "every buffer is freed");
	if (error != 0)
		return;
	fit = uap.value == NULL || len <= 0 ? 0 :
	    ((size_t)len < g_needed ? (size_t)len : g_needed);
	__CPROVER_assert(fit == 0 ? g_out_len == (size_t)-1 ||
	    g_out_len == 0 : g_out_dst == uap.value && g_out_len == fit,
	    "the user gets as much as fits, never past len");
	j = nondet_size_t();
	__CPROVER_assume(j < fit);
	__CPROVER_assert(ubuf[j] == g_concat[j],
	    "the user gets the environment's first bytes");
#ifdef DUMP_RETURN_QUESTION
	/* kenv(2) RETURN VALUES: the number of bytes copied. */
	__CPROVER_assert(cbmc_thread.td_retval[0] == fit,
	    "KENV_DUMP returns the bytes copied");
#else
	__CPROVER_assert(cbmc_thread.td_retval[0] ==
	    (fit == g_needed ? 0 : g_needed),
	    "KENV_DUMP returns the size needed, or 0 when all fit");
#endif
}

void
proof_kenv_get(void)
{
	struct kenv_args uap;
	char ubuf[SLEN + 2], name[2];
	size_t want;
	int error, len = nondet_int();

	env_setup();
	__CPROVER_assume(len >= 0 && len <= SLEN + 2);
	uap.what = KENV_GET;
	uap.name = name;
	uap.value = ubuf;
	uap.len = len;
	cbmc_thread.td_retval[0] = -1;
	error = sys_kenv(&cbmc_thread, &uap);

	__CPROVER_assert(g_allocs == 0, "every buffer is freed");
	__CPROVER_assert(g_values == 0, "the value is released");
	if (error != 0)
		return;
	want = strlen(g_str[0]) + 1;
	if (want > (size_t)len)
		want = len;
	__CPROVER_assert(g_out_dst == ubuf && g_out_len == want &&
	    cbmc_thread.td_retval[0] == want,
	    "KENV_GET copies and returns min(strlen + 1, len)");
}

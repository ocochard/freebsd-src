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
 * cbmc(1) harness for sys_ioctl(), sys/kern/sys_generic.c: the ioctl(2)
 * argument copy-in.  The request encodes the direction (in, out, void)
 * and the size of the argument (ioctl(2), <sys/ioccom.h>); sys_ioctl()
 * refuses an inconsistent encoding, then hands the handler a kernel
 * buffer of that size: a 128-byte stack buffer or a malloc(), copied in
 * from the user for an in argument, zeroed for an out-only one, an int
 * holding the argument value for _IOWINT, and copies it back out for an
 * out argument when the handler succeeds.
 *
 * Not a program: run.sh compiles it with SOURCE naming sys_generic.c or a
 * mutant, included whole.  The request is symbolic over all 32 bits, so
 * every size up to IOCPARM_MASK and every direction is covered.  copyin,
 * copyout and bzero are modelled as bounds-checked endpoint accesses that
 * record the range they were given (O(1) for any size); the handler,
 * kern_ioctl(), is replaced by a model checking what it receives.
 *
 * Properties, from the request encoding (the handlers' contract):
 *   - the handler is called only for a request with a direction, of
 *     size 0 or sizeof(int) when void, of size > 0 when in or out (but
 *     the COMPAT_43/4/5 size-0 in argument, with -DCOMPAT_FREEBSD5,
 *     which is the user's pointer value);
 *   - an in or out argument is a kernel buffer of the request's size,
 *     copied in whole for in, zeroed whole for out only (no stale kernel
 *     stack reaches the handler or the user);
 *   - a void int argument holds the value the user passed;
 *   - on success, an out argument is copied out whole, from the buffer
 *     the handler had;
 *   - a malloc()ed buffer is freed, and only that one.
 *
 * The entry point, for --function:
 *
 *   proof_ioctl	sys_ioctl() over a symbolic request.
 */

#include SOURCE

#include <sys/mbuf.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/counter.h>

/* The argument buffer: exactly the requested size, counted. */
static void *ioc_malloc(size_t, struct malloc_type *, int);
static int ioc_free(void *, struct malloc_type *);
#define	CBMC_MALLOC_HOOK	ioc_malloc
#define	CBMC_FREE_HOOK		ioc_free
#include "kern.h"

char	nondet_char(void);
u_long	nondet_u_long(void);

static int g_allocs;
static void *g_alloc;

static void *
ioc_malloc(size_t size, struct malloc_type *type, int flags)
{
	__CPROVER_assert(type == M_IOCTLOPS, "only the argument buffer");
	g_allocs++;
	g_alloc = __CPROVER_allocate(size, 0);
	return (g_alloc);
}

static int
ioc_free(void *addr, struct malloc_type *type)
{
	__CPROVER_assert(g_allocs == 1 && addr == g_alloc,
	    "free only the allocated argument buffer");
	g_allocs--;
	__CPROVER_deallocate(addr);
	return (1);
}

/* What each copy was given; len -1 when it did not run. */
static void *g_in_dst, *g_zero_dst, *g_out_src;
static size_t g_in_len = (size_t)-1, g_zero_len = (size_t)-1;
static size_t g_out_len = (size_t)-1;

int
cbmc_copyin(const void *uaddr, void *kaddr, size_t len)
{
	volatile uint8_t *p = kaddr;

	g_in_dst = kaddr;
	g_in_len = len;
	if (len == 0)
		return (0);
	p[0] = nondet_char();
	p[len - 1] = nondet_char();
	return (nondet_bool() ? EFAULT : 0);
}

int
cbmc_copyout(const void *kaddr, void *uaddr, size_t len)
{
	const volatile uint8_t *p = kaddr;
	uint8_t sink;

	g_out_src = (void *)kaddr;
	g_out_len = len;
	if (len == 0)
		return (0);
	sink = p[0];
	sink = p[len - 1];
	(void)sink;
	return (nondet_bool() ? EFAULT : 0);
}

/* bzero(): zero the endpoints, record the range. */
void *
cbmc_ioc_memset(void *b, int c, size_t len)
{
	volatile uint8_t *p = b;

	if (c == 0) {
		g_zero_dst = b;
		g_zero_len = len;
	}
	if (len != 0) {
		p[0] = c;
		p[len - 1] = c;
	}
	return (b);
}

static char *g_udata;
static void *g_hdata;
static int g_called;

/* The handler: check the argument it is given, then use it whole. */
int
cbmc_kern_ioctl(struct thread *td, int fd, u_long com, caddr_t data)
{
	u_int len = IOCPARM_LEN(com);
	volatile uint8_t *p = (uint8_t *)data;

	g_called = 1;
	g_hdata = data;
	__CPROVER_assert((com & IOC_DIRMASK) != 0,
	    "a request without a direction is refused");
	if (com & IOC_VOID) {
		__CPROVER_assert(len == 0 || len == sizeof(int),
		    "a void request is of size 0 or an int");
		if (len == sizeof(int))
			__CPROVER_assert(*(int *)data == (int)(intptr_t)g_udata,
			    "an int argument holds the user's value");
		return (nondet_int());
	}
	__CPROVER_assert(len > 0 || (com & IOC_OUT) == 0,
	    "an out request has a size");
#ifndef COMPAT_FREEBSD5
	__CPROVER_assert(len > 0, "an in request has a size");
#endif
	if (len == 0) {
		/* The old size-0 in request: the argument is the pointer. */
		__CPROVER_assert(*(char **)data == g_udata,
		    "a size-0 in argument holds the user's pointer");
		return (nondet_int());
	}
	__CPROVER_assert(__CPROVER_w_ok(data, len),
	    "the argument buffer holds the request's size");
	if (com & IOC_IN)
		__CPROVER_assert(g_in_dst == data && g_in_len == len,
		    "an in argument is copied in whole");
	else
		__CPROVER_assert(g_zero_dst == data && g_zero_len == len,
		    "an out-only argument is zeroed whole");
	if (com & IOC_OUT) {
		p[0] = nondet_char();
		p[len - 1] = nondet_char();
	}
	return (nondet_bool() ? 0 : ENOTTY);
}

void
proof_ioctl(void)
{
	struct ioctl_args uap;
	u_long com = nondet_u_long();
	int error;

	cbmc_thread.td_proc = &cbmc_proc;
	g_udata = (char *)(uintptr_t)nondet_u_long();
	uap.fd = nondet_int();
	uap.com = com;
	uap.data = g_udata;
	error = sys_ioctl(&cbmc_thread, &uap);
	__CPROVER_assert(g_allocs == 0, "the argument buffer is freed");
	if (g_called && error == 0 && (com & IOC_OUT) &&
	    (com & IOC_VOID) == 0 && IOCPARM_LEN(com) > 0)
		__CPROVER_assert(g_out_src == g_hdata &&
		    g_out_len == IOCPARM_LEN(com),
		    "a successful out argument is copied out whole");
}

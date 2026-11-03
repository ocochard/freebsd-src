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
 * cbmc(1) harness for kern_poll(), sys/kern/sys_generic.c: the poll(2)
 * argument copy-in.  nfds pollfd structs are copied from userland into a
 * 32-entry stack buffer, or a mallocarray() when there are more; the
 * buffer choice and the count must keep that copy in bounds.
 *
 * Not a program: run.sh compiles it with SOURCE naming sys_generic.c or a
 * mutant, included whole.  nfds is symbolic and bounded so it straddles the
 * stack/heap threshold (32).  copyin/copyout are modelled as bounds-checked
 * endpoint writes (first and last byte of the range), so an over-long copy
 * into the stack buffer is an out-of-bounds write CBMC catches, without a
 * per-byte loop.  The poll work (kern_poll_kfds) and the write-back
 * (pollout) are stubbed via --replace-calls; mallocarray gives a buffer of
 * the requested size.
 *
 * Property: the copy-in of nfds pollfd structs stays within kfds, whether
 * it lands in the stack buffer or the allocation.
 *
 * The entry point, for --function:
 *
 *   proof_poll	kern_poll() argument copy-in over a bounded nfds.
 */

#include SOURCE

#include <sys/mbuf.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/counter.h>
#include "kern.h"

/* At most this many fds; straddles the 32-entry stack-buffer threshold. */
#ifndef MAXNFDS
#define	MAXNFDS	40
#endif

/*
 * copyin/copyout, modelled for the bound only: touch the first and last
 * byte of the kernel range so an out-of-bounds range is caught, O(1).
 */
int
cbmc_copyin(const void *uaddr, void *kaddr, size_t len)
{
	volatile uint8_t *p = kaddr;

	if (len == 0)
		return (0);
	p[0] = nondet_char();
	p[len - 1] = nondet_char();
	return (0);
}

int
cbmc_copyout(const void *kaddr, void *uaddr, size_t len)
{
	const volatile uint8_t *p = kaddr;
	uint8_t sink;

	if (len == 0)
		return (0);
	sink = p[0];
	sink = p[len - 1];
	(void)sink;
	return (0);
}

/* mallocarray(): a buffer of count * size, or NULL. */
void *
cbmc_mallocarray(size_t n, size_t s, struct malloc_type *t, int fl)
{
	if (n != 0 && s != 0 && n > (size_t)-1 / s)
		return (NULL);			/* overflow */
	if (nondet_bool() && (fl & M_WAITOK) == 0)
		return (NULL);
	return (__CPROVER_allocate(n * s, 0));
}

/* The poll work and the write-back are out of scope for the copy-in proof. */
int
cbmc_poll_kfds(struct thread *td, struct pollfd *kfds, u_int nfds,
    struct timespec *tsp, sigset_t *set)
{
	return (0);
}
int
cbmc_pollout(struct thread *td, struct pollfd *fds, struct pollfd *ufds,
    u_int nfd)
{
	return (0);
}

void
proof_poll(void)
{
	struct thread *td = &cbmc_thread;
	struct pollfd *ufds = (struct pollfd *)__CPROVER_allocate(
	    MAXNFDS * sizeof(struct pollfd), 0);
	u_int nfds = nondet_uint();

	__CPROVER_assume(nfds <= MAXNFDS);
	maxfilesperproc = 1000;
	(void)kern_poll(td, ufds, nfds, NULL, NULL);
}

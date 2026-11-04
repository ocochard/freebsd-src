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
 * cbmc(1) harness for kern_semop(), sys/kern/sysv_sem.c: the semop(2)
 * operation-vector copy-in.  nsops sembuf structs are copied from userland
 * into an 8-entry stack buffer (small_sops), or a malloc() when there are
 * more (up to seminfo.semopm); the buffer choice and the count must keep
 * that copy in bounds.  Shape of poll(2); the semaphore work after the
 * copy-in is reached only far enough to return EINVAL (the semid is left
 * unallocated), so the proof is the copy-in bound.
 *
 * Not a program: run.sh compiles it with SOURCE naming sysv_sem.c or a
 * mutant, included whole.  nsops is symbolic, straddling the 8-entry
 * threshold; copyin is modelled as a bounds-checked endpoint write (O(1)),
 * so an over-long copy into the stack buffer is an out-of-bounds write.
 * sem_find_prison is stubbed; malloc of the (symbolic) size goes through the
 * harness hook.
 *
 * Property: the copy-in of nsops sembuf structs stays within the chosen
 * buffer.
 *
 * The entry point, for --function:
 *
 *   proof_semop	kern_semop() operation-vector copy-in over a bounded nsops.
 */

#include SOURCE

#include <sys/mbuf.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/counter.h>

static void *sem_malloc(size_t, struct malloc_type *, int);
#define	CBMC_MALLOC_HOOK	sem_malloc
#include "kern.h"

static void *
sem_malloc(size_t size, struct malloc_type *type, int flags)
{
	return (__CPROVER_allocate(size, 0));
}

#ifndef MAXNSOPS
#define	MAXNSOPS	12
#endif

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

/* sem_find_prison: a non-NULL prison so the lookup proceeds. */
static struct prison g_prison;
struct prison *
cbmc_sem_find_prison(struct ucred *cred)
{
	return (&g_prison);
}

static struct semid_kernel g_sema[16];
static struct mtx g_semmtx[16];

void
proof_semop(void)
{
	size_t nsops = nondet_uint();
	int semid = 0;				/* IX 0, in range */

	__CPROVER_assume(nsops <= MAXNSOPS);
	/* The id pool and its locks. */
	sema = g_sema;
	sema_mtx = g_semmtx;
	seminfo.semmni = 16;
	seminfo.semopm = 100;
	/* Leave semid 0 unallocated: kern_semop returns EINVAL after copyin. */
	g_sema[0].u.sem_perm.mode = 0;

	(void)kern_semop(&cbmc_thread, IXSEQ_TO_IPCID(0, g_sema[0].u.sem_perm),
	    (struct sembuf *)__CPROVER_allocate(MAXNSOPS * sizeof(struct sembuf), 0),
	    nsops, NULL);
}

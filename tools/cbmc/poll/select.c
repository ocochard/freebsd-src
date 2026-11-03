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
 * cbmc(1) harness for kern_select(), sys/kern/sys_generic.c: the select(2)
 * fd_set copy-in.  The in/out/except sets are copied from userland into a
 * 256-byte stack buffer (s_selbits), or a malloc() when they do not fit;
 * each set's copy length ncpubytes (the caller's ABI width) must stay
 * within the ncpbytes the kernel laid out for it.  Twin of poll/poll.c.
 *
 * Not a program: run.sh compiles it with SOURCE naming sys_generic.c or a
 * mutant, included whole.  nd (the descriptor count) is symbolic, bounded to
 * straddle the stack/heap threshold, and <= the process fd count so it is
 * neither clamped nor checked by select_check_badfd().  copyin/copyout are
 * modelled as bounds-checked endpoint writes (O(1)); the select work
 * (selscan, seltdwait) is stubbed; malloc of the (symbolic) buffer size goes
 * through the harness hook.  ABI_NFDBITS is constant per job (native 64 and
 * compat 32).
 *
 * Property: each fd_set copy-in and copy-out stays within the chosen buffer.
 *
 * The entry point, for --function:
 *
 *   proof_select	kern_select() fd_set copy-in over a bounded nd.
 */

#include SOURCE

#include <sys/mbuf.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/counter.h>

/* selbits malloc: a buffer of exactly the requested (symbolic) size. */
static void *sel_malloc(size_t, struct malloc_type *, int);
#define	CBMC_MALLOC_HOOK	sel_malloc
#include "kern.h"

static void *
sel_malloc(size_t size, struct malloc_type *type, int flags)
{
	return (__CPROVER_allocate(size, 0));
}

#ifndef MAXND
#define	MAXND	400
#endif
#ifndef ABI_NFDBITS
#define	ABI_NFDBITS	NFDBITS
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
int
cbmc_copyout(const void *kaddr, void *uaddr, size_t len)
{
	const volatile uint8_t *p = kaddr;
	uint8_t s;

	if (len == 0)
		return (0);
	s = p[0];
	s = p[len - 1];
	(void)s;
	return (0);
}

/* The select work is out of scope for the copy-in proof. */
void cbmc_seltdinit(struct thread *td) { }
void cbmc_seltdclear(struct thread *td) { }
int cbmc_selscan(struct thread *td, fd_mask **ib, fd_mask **ob, int nfd)
{
	return (0);			/* nothing ready */
}
int cbmc_seltdwait(struct thread *td, sbintime_t sbt, sbintime_t pr)
{
	return (EWOULDBLOCK);		/* exit the retry loop */
}

static struct filedesc g_fdp;
static struct fdescenttbl g_fdt;

void
proof_select(void)
{
	struct thread *td = &cbmc_thread;
	int nd = nondet_int();
	fd_set *fin, *fou, *fex;

	__CPROVER_assume(nd >= 0 && nd <= MAXND);
	cbmc_thread.td_proc = &cbmc_proc;
	cbmc_proc.p_fd = &g_fdp;
	g_fdp.fd_files = &g_fdt;
	g_fdt.fdt_nfiles = MAXND + 64;	/* so nd is never clamped */

	fin = __CPROVER_allocate((MAXND + 64) / 8 + 8, 0);
	fou = __CPROVER_allocate((MAXND + 64) / 8 + 8, 0);
	fex = __CPROVER_allocate((MAXND + 64) / 8 + 8, 0);

	(void)kern_select(td, nd, fin, fou, fex, NULL, ABI_NFDBITS);
}

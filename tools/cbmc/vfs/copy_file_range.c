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
 * cbmc(1) harness for kern_copy_file_range(), sys/kern/vfs_syscalls.c: the
 * offset/length validation of copy_file_range(2).  When the source and
 * destination are the same file it rejects overlapping ranges and range-locks
 * [inoff, inoff + len) and [outoff, outoff + len); inoff/outoff come from the
 * caller (up to OFF_MAX) and len is clamped to SSIZE_MAX, so inoff + len and
 * outoff + len can overflow off_t.  This checks whether that overflow reaches
 * the range lock as a wrapped (end < start) range.
 *
 * Not a program: run.sh compiles it with SOURCE naming vfs_syscalls.c or a
 * mutant, included whole.  inoff/outoff/len are symbolic; the files resolve
 * to one shared vnode (so the same-file overlap path runs); the VFS tail
 * (fget, foffset locking, the range lock, vn_copy_file_range) is stubbed via
 * --replace-calls.  The range-lock stub asserts its range is well formed.
 *
 * The entry point, for --function:
 *
 *   proof_cfr	kern_copy_file_range() offset/length validation.
 */

#include SOURCE

#include <sys/mbuf.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/counter.h>
#include "kern.h"

static struct file g_infp, g_outfp;
static struct vnode g_vp;
static struct fileops g_ops;		/* != badfileops */

int
cbmc_fget_read(struct thread *td, int fd, const cap_rights_t *r, struct file **fpp)
{
	*fpp = &g_infp;
	return (0);
}
int
cbmc_fget_write(struct thread *td, int fd, const cap_rights_t *r, struct file **fpp)
{
	*fpp = &g_outfp;
	return (0);
}
void cbmc_foffset_lock_pair(struct file *f1, off_t *o1, struct file *f2,
    off_t *o2, int fl) { }

/* The range-lock stubs: the range must be well formed (no overflow wrap). */
void *
cbmc_rangelock_wlock(struct rangelock *rl, vm_ooffset_t start, vm_ooffset_t end)
{
	__CPROVER_assert(end >= start, "write range lock range is well formed");
	return ((void *)1);
}
void *
cbmc_rangelock_tryrlock(struct rangelock *rl, vm_ooffset_t start, vm_ooffset_t end)
{
	__CPROVER_assert(end >= start, "read range lock range is well formed");
	return ((void *)1);
}
void *
cbmc_rangelock_rlock(struct rangelock *rl, vm_ooffset_t start, vm_ooffset_t end)
{
	__CPROVER_assert(end >= start, "read range lock range is well formed");
	return ((void *)1);
}
void cbmc_rangelock_unlock(struct rangelock *rl, void *cookie) { }
void cbmc_rangelock_may_recurse(struct rangelock *rl) { }
int
cbmc_vn_copy_file_range(struct vnode *invp, off_t *inoffp, struct vnode *outvp,
    off_t *outoffp, size_t *lenp, unsigned int flags, struct ucred *ic,
    struct ucred *oc, struct thread *fsize_td)
{
	*lenp = 0;
	return (0);
}
void cbmc_fdrop_close(struct file *fp, struct thread *td) { }

void
proof_cfr(void)
{
	off_t inoff = nondet_long(), outoff = nondet_long();
	size_t len = nondet_ulong();

	g_infp.f_count = 2;
	g_outfp.f_count = 2;
	g_infp.f_vnode = &g_vp;
	g_infp.f_flag = FREAD;
	g_infp.f_ops = &g_ops;
	g_outfp.f_vnode = &g_vp;		/* same file: overlap path */
	g_outfp.f_flag = FWRITE;
	g_outfp.f_ops = &g_ops;

	(void)kern_copy_file_range(&cbmc_thread, 0, &inoff, 1, &outoff, len, 0);
}

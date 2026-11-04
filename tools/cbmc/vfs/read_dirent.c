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
 * cbmc(1) harness for vfs_read_dirent(), sys/kern/vfs_subr.c: the generic
 * dirent emitter every filesystem's VOP_READDIR uses.  It copies a dirent of
 * d_reclen bytes into the caller's uio, but only after checking d_reclen
 * fits the remaining resid; d_reclen comes from the on-disk directory, so
 * that guard is what keeps a getdirentries(2) read within the user buffer.
 *
 * Not a program: run.sh compiles it with SOURCE naming vfs_subr.c or a
 * mutant, included whole.  The uio is one user iovec of RESID bytes; the
 * dirent's d_reclen is symbolic, straddling resid.  uiomove is modelled as a
 * bounds-checked endpoint copy into the iovec (O(1)), so an emit past the
 * user buffer is an out-of-bounds write CBMC catches.  The cookie path is
 * not taken (a_ncookies NULL).
 *
 * Property: the emit copies d_reclen bytes into the user buffer only when
 * they fit, so no write lands past it.
 *
 * The entry point, for --function:
 *
 *   proof_read_dirent	vfs_read_dirent() emitting one dirent.
 */

#include SOURCE

#include <sys/mbuf.h>
#include <sys/dirent.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/counter.h>
#include "kern.h"

#ifndef RESID
#define	RESID	64
#endif
#define	MAXRECLEN	128

static uint8_t g_ubuf[RESID];

/* uiomove into the user iovec, modelled for the bound: touch the first and
 * last byte of the n-byte destination, O(1). */
int
uiomove(void *cp, int n, struct uio *uio)
{
	struct iovec *iov = uio->uio_iov;
	volatile uint8_t *d = iov->iov_base;

	if (n <= 0)
		return (0);
	d[0] = nondet_char();
	d[n - 1] = nondet_char();		/* OOB if n > iovec size */
	uio->uio_resid -= n;
	uio->uio_offset += n;
	return (0);
}

static struct iovec g_iov;
static struct uio g_uio;

void
proof_read_dirent(void)
{
	struct vop_readdir_args ap;
	struct dirent *dp;
	uint16_t reclen = nondet_ushort();
	int ret;

	__CPROVER_assume(reclen <= MAXRECLEN);
	dp = __CPROVER_allocate(MAXRECLEN, 0);
	dp->d_reclen = reclen;

	g_iov.iov_base = g_ubuf;
	g_iov.iov_len = RESID;
	g_uio.uio_iov = &g_iov;
	g_uio.uio_iovcnt = 1;
	g_uio.uio_resid = RESID;
	g_uio.uio_offset = 0;
	g_uio.uio_segflg = UIO_USERSPACE;
	g_uio.uio_rw = UIO_READ;

	memset(&ap, 0, sizeof(ap));
	ap.a_uio = &g_uio;
	ap.a_ncookies = NULL;

	ret = vfs_read_dirent(&ap, dp, 0);
	__CPROVER_assert(ret == 0 || ret == ENAMETOOLONG,
	    "emit succeeds or is refused as too long");
}

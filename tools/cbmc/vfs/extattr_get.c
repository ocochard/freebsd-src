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
 * cbmc(1) harness for sys_extattr_get_fd(), sys/kern/vfs_extattr.c: the
 * extattr_get_fd(2) entry copies the attribute name from userland into a
 * fixed stack buffer attrname[EXTATTR_MAXNAMELEN + 1] with copyinstr(),
 * bounded by sizeof(attrname).  This proves the length passed to copyinstr
 * matches the buffer, so the name copy-in cannot overrun it.
 *
 * Not a program: run.sh compiles it with SOURCE naming vfs_extattr.c or a
 * mutant, included whole.  copyinstr is modelled as a bounds-checked
 * endpoint write of up to len bytes into the kernel buffer, so a length past
 * the buffer is an out-of-bounds write CBMC catches.  The attribute fetch
 * (kern_extattr_get_fd, the VFS/VOP tail) is stubbed via --replace-calls;
 * this harness covers the name copy-in only (the data copy-out is in
 * VOP_GETEXTATTR, out of scope).
 *
 * The entry point, for --function:
 *
 *   proof_extattr_get	sys_extattr_get_fd() attribute-name copy-in.
 */

#include SOURCE

#include <sys/mbuf.h>
#include <sys/sysproto.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/counter.h>
#include "kern.h"

/*
 * copyinstr, modelled for the bound: it writes up to len bytes (a string
 * that fills the buffer) into kaddr, so touch the first and last byte of
 * the len-byte range -- an out-of-bounds write if len exceeds the buffer.
 */
int
cbmc_copyinstr(const void *uaddr, void *kaddr, size_t len, size_t *done)
{
	volatile uint8_t *p = kaddr;

	if (len == 0)
		return (ENAMETOOLONG);
	p[0] = nondet_char();
	p[len - 1] = nondet_char();
	if (done != NULL)
		*done = 1;
	return (0);
}

/* The attribute fetch is out of scope for the name copy-in proof. */
int
cbmc_extattr_get_fd(struct thread *td, int fd, int attrnamespace,
    const char *attrname, void *data, size_t nbytes)
{
	return (0);
}

void
proof_extattr_get(void)
{
	struct extattr_get_fd_args uap;

	memset(&uap, 0, sizeof(uap));
	uap.attrname = (const char *)__CPROVER_allocate(NAME_MAX + 8, 0);
	(void)sys_extattr_get_fd(&cbmc_thread, &uap);
}

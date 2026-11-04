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
 * cbmc(1) harness for sys_uuidgen(), sys/kern/kern_uuid.c, on uuid.c's
 * models: the count check, the buffer of count UUIDs and their copy-out,
 * over any int count.  kern_uuidgen(), proven in uuid.c, is replaced by a
 * model writing the first and last UUID of the buffer, so that the 2048
 * iterations of its loop are not unwound (45G and no verdict).
 *
 * The entry point, for --function:
 *
 *   proof_uuidgen_sys	sys_uuidgen() over any count.
 */

#include "uuid.c"

struct uuid *
cbmc_kern_uuidgen(struct uuid *store, size_t count)
{
	__CPROVER_assert(count >= 1, "at least one UUID");
	store[0].time_low = nondet_u_int();
	store[count - 1].time_low = nondet_u_int();
	return (store);
}

void
proof_uuidgen_sys(void)
{
	struct uuidgen_args uap;
	int error;

	state_setup();
	uap.count = nondet_int();
	uap.store = (struct uuid *)(uintptr_t)nondet_u_long();
	g_count = uap.count > 0 ? (size_t)uap.count : 0;
	error = sys_uuidgen(&cbmc_thread, &uap);

	__CPROVER_assert(g_allocs == 0, "the UUID buffer is freed");
	if (uap.count < 1 || uap.count > UUIDGEN_BATCH_MAX)
		__CPROVER_assert(error == EINVAL && g_out_len == (size_t)-1,
		    "a count out of range is EINVAL");
	else
		__CPROVER_assert(g_out_src == g_store &&
		    g_out_len == (size_t)uap.count * sizeof(struct uuid),
		    "count UUIDs are copied out");
}


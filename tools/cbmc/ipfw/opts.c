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
 * cbmc(1) harness for the packet option parsers of ipfw(4),
 * sys/netpfil/ipfw/ip_fw2.c: ipopts_match(), behind the "ipoptions" rule
 * option, and tcpopts_parse(), behind "tcpoptions" and "tcpmss".  Both
 * read options straight off the packet, before the stack validates them:
 * on input, pfil runs before ip_dooptions() and tcp_dooptions().
 *
 * Not a program: run.sh compiles it with SOURCE naming ip_fw2.c or a
 * mutant of it, included whole.  The header is a CBMC object of exactly
 * its length, so a read past it is out of bounds; its length is a
 * constant per job and its option bytes are free.  The contract is what
 * ipfw_chk() gives: the whole header contiguous (ip_hl << 2 or
 * th_off << 2 bytes).  The references are RFC 791 3.1 for IPv4 options,
 * as ip_dooptions() validates them (EOL ends the list, NOP is one byte,
 * any other option a length byte of at least 2 that fits what is left),
 * and RFC 9293 3.1, RFC 7323 and RFC 2018 for TCP options, as
 * tcp_dooptions() validates them.  The entry points, for --function:
 *
 *   proof_ipopts	ipopts_match() on an IPv4 header of HLEN bytes: no
 *			read outside it; an invalid or truncated list never
 *			matches; a valid one matches as its options say.
 *   proof_tcpopts	tcpopts_parse() on a TCP header of 20 + CNT bytes:
 *			no read outside it; the bits returned are those of
 *			the well-formed options before the first malformed
 *			one, and the MSS is the last valid MSS option's.
 */

#include SOURCE

#include <vm/vm.h>
#include <vm/vm_page.h>
#include "kern.h"

#ifndef HLEN
#define	HLEN	28		/* IPv4 header with options: 24..60 */
#endif
#ifndef CNT
#define	CNT	12		/* TCP option bytes: 0..40 */
#endif

static u_char g_ip[HLEN];
static u_char g_tcp[sizeof(struct tcphdr) + CNT];

/* RFC 791 3.1 as ip_dooptions() applies it: 1 if valid, with its bits. */
static int
ipopts_ref(const u_char *cp, int x, int *bits)
{
	int opt, optlen;

	*bits = 0;
	for (; x > 0; x -= optlen, cp += optlen) {
		opt = cp[0];
		if (opt == IPOPT_EOL)
			break;
		if (opt == IPOPT_NOP)
			optlen = 1;
		else {
			if (x < 2)
				return (0);
			optlen = cp[1];
			if (optlen < 2 || optlen > x)
				return (0);
		}
		if (opt == IPOPT_LSRR)
			*bits |= IP_FW_IPOPT_LSRR;
		else if (opt == IPOPT_SSRR)
			*bits |= IP_FW_IPOPT_SSRR;
		else if (opt == IPOPT_RR)
			*bits |= IP_FW_IPOPT_RR;
		else if (opt == IPOPT_TS)
			*bits |= IP_FW_IPOPT_TS;
	}
	return (1);
}

void
proof_ipopts(void)
{
	struct ip *ip;
	ipfw_insn cmd;
	int bits, i, r, valid;

	for (i = 0; i < HLEN; i++)
		g_ip[i] = (u_char)nondet_int();
	ip = (struct ip *)g_ip;
	ip->ip_v = IPVERSION;
	ip->ip_hl = HLEN >> 2;
	cmd.arg1 = (u_int16_t)nondet_int();

	r = ipopts_match(ip, &cmd);

	valid = ipopts_ref(g_ip + sizeof(struct ip),
	    HLEN - (int)sizeof(struct ip), &bits);
	if (!valid)
		__CPROVER_assert(r == 0,
		    "an invalid or truncated option list never matches");
	else
		__CPROVER_assert(r == flags_match(&cmd, bits),
		    "a valid option list matches as its options say");
}

/*
 * RFC 9293 3.1 (MSS, length 4), RFC 7323 (window scale 3, timestamps 10),
 * RFC 2018 (SACK permitted 2, SACK 2 + 8n): the bits of the options before
 * the first malformed one, and the last valid MSS.
 */
static int
tcpopts_ref(const u_char *cp, int cnt, uint16_t *mss)
{
	int bits, opt, optlen;

	bits = 0;
	for (; cnt > 0; cnt -= optlen, cp += optlen) {
		opt = cp[0];
		if (opt == TCPOPT_EOL)
			break;
		if (opt == TCPOPT_NOP)
			optlen = 1;
		else {
			if (cnt < 2)
				break;
			optlen = cp[1];
			if (optlen < 2 || optlen > cnt)
				break;
		}
		if (opt == TCPOPT_MAXSEG && optlen == 4) {
			bits |= IP_FW_TCPOPT_MSS;
			*mss = (uint16_t)(cp[2] << 8 | cp[3]);
		} else if (opt == TCPOPT_WINDOW && optlen == 3)
			bits |= IP_FW_TCPOPT_WINDOW;
		else if (opt == TCPOPT_SACK_PERMITTED && optlen == 2)
			bits |= IP_FW_TCPOPT_SACK;
		else if (opt == TCPOPT_SACK && optlen > 2 &&
		    (optlen - 2) % 8 == 0)
			bits |= IP_FW_TCPOPT_SACK;
		else if (opt == TCPOPT_TIMESTAMP && optlen == 10)
			bits |= IP_FW_TCPOPT_TS;
	}
	return (bits);
}

void
proof_tcpopts(void)
{
	struct tcphdr *th;
	uint16_t mss, mss_ref;
	int bits, i;

	for (i = 0; i < (int)sizeof(g_tcp); i++)
		g_tcp[i] = (u_char)nondet_int();
	th = (struct tcphdr *)g_tcp;
	th->th_off = sizeof(g_tcp) >> 2;
	mss = mss_ref = (uint16_t)nondet_int();

	bits = tcpopts_parse(th, &mss);

	__CPROVER_assert(bits == tcpopts_ref(g_tcp + sizeof(struct tcphdr),
	    CNT, &mss_ref), "the bits are those of the well-formed options");
	__CPROVER_assert(mss == mss_ref, "the MSS is the last valid one's");
}

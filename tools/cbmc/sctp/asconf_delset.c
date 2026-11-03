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
 * cbmc(1) harness for sctp_process_asconf_delete_ip() and
 * sctp_process_asconf_set_primary(), sys/netinet/sctp_asconf.c: validate and
 * act on one inbound ASCONF "delete IP" or "set primary" parameter.  Each
 * casts the inner address parameter to a fixed sctp_ipv4addr_param /
 * sctp_ipv6addr_param and reads the address out of it; the size checks
 * (aparam_length lower bound, param_length + asconf-hdr == aparam_length,
 * param_length == the address-param size) must keep that read within the
 * aparam_length-byte buffer.  Same shape as asconf_addip.c.
 *
 * Not a program: run.sh compiles it with SOURCE naming sctp_asconf.c or a
 * mutant, included whole.  The parameter is a CBMC object of exactly APLEN
 * bytes, so a cast read past it is out of bounds.  The act-on-it tails
 * (sctp_del_remote_addr, sctp_set_primary_addr, sctp_cmpaddr, the notify)
 * are stubbed via --replace-calls; the address is pinned to a plain unicast
 * value so the flow reaches the (stubbed) tail, not the error-response or
 * zero-address path.  PTYPE/APLEN pick the IPv4 (16-byte) and IPv6 (28-byte)
 * parameters.
 *
 * The entry points, for --function:
 *
 *   proof_asconf_delip		sctp_process_asconf_delete_ip() address read.
 *   proof_asconf_setprim	sctp_process_asconf_set_primary() address read.
 */

#include SOURCE

#include <sys/mbuf.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/uma.h>
#include <sys/counter.h>
#include "kern.h"

/* Act-on-it tails, replaced by run.sh. */
int
cbmc_del_remote_addr(struct sctp_tcb *stcb, struct sockaddr *remaddr)
{
	return (0);			/* deleted; not the last-addr error */
}
int
cbmc_set_primary_addr(struct sctp_tcb *stcb, struct sockaddr *sa,
    struct sctp_nets *net)
{
	return (-1);			/* fail: skip the primary_destination tail */
}
int
cbmc_cmpaddr(struct sockaddr *sa1, struct sockaddr *sa2)
{
	return (0);			/* not the source address */
}
void cbmc_ulp_notify(uint32_t n, struct sctp_tcb *s, uint32_t e, void *d,
    int l) { }
struct mbuf *
cbmc_asconf_error_response(uint32_t id, uint16_t cause, uint8_t *tlv,
    uint16_t tlv_length)
{
	return (NULL);			/* the reply mbuf is out of scope */
}

static struct sctp_tcb g_stcb;
static union sctp_sockstore g_src;

/* Build an APLEN-byte parameter whose length fields and type reach the
 * address read, with a plain unicast address, as a wire packet would. */
static struct sctp_asconf_paramhdr *
asconf_param(uint8_t *buf)
{
	struct sctp_asconf_paramhdr *aph;
	struct sctp_paramhdr *ph;
	int i;

	for (i = 0; i < APLEN; i++)
		buf[i] = nondet_char();
	aph = (struct sctp_asconf_paramhdr *)buf;
	aph->ph.param_length = htons(APLEN);
	ph = (struct sctp_paramhdr *)(aph + 1);
	ph->param_length = htons(APLEN - sizeof(struct sctp_asconf_paramhdr));
	ph->param_type = htons(PTYPE);
#if PTYPE == SCTP_IPV4_ADDRESS
	if (APLEN >= (int)sizeof(struct sctp_ipv4addr_param) +
	    (int)sizeof(struct sctp_asconf_paramhdr))
		((struct sctp_ipv4addr_param *)ph)->addr = htonl(0x01010101);
#elif PTYPE == SCTP_IPV6_ADDRESS
	{
		struct sctp_ipv6addr_param *v6 = (struct sctp_ipv6addr_param *)ph;
		for (i = 0; i < (int)sizeof(v6->addr); i++)
			v6->addr[i] = (i == 0) ? 0x20 : 0x01;
	}
#endif
	return (aph);
}

static void
asconf_src(void)
{
	/* A unicast source that differs from the parameter address. */
	g_src.sin.sin_family = AF_INET;
	g_src.sin.sin_len = sizeof(struct sockaddr_in);
	g_src.sin.sin_addr.s_addr = htonl(0x02020202);
	/* Not NAT-friendly: never take the zero-address (delete-all) path, a
	 * pcb walk out of scope for this address-read proof. */
	SCTP_BASE_SYSCTL(sctp_nat_friendly) = 0;
}

void
proof_asconf_delip(void)
{
	uint8_t *buf = __CPROVER_allocate(APLEN == 0 ? 1 : APLEN, 0);

	asconf_src();
	(void)sctp_process_asconf_delete_ip(&g_src.sa, asconf_param(buf),
	    &g_stcb, 0);
}

void
proof_asconf_setprim(void)
{
	uint8_t *buf = __CPROVER_allocate(APLEN == 0 ? 1 : APLEN, 0);

	asconf_src();
	(void)sctp_process_asconf_set_primary(&g_src.sa, asconf_param(buf),
	    &g_stcb, 0);
}

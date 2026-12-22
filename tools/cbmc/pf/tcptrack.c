/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Olivier Cochard <olivier@FreeBSD.org>
 */

/*
 * cbmc(1) harness for pf_tcp_track_full(), sys/netpfil/pf/pf.c: the stateful
 * TCP sequence-window check (Guido van Rooij's algorithm) pf runs on every
 * packet of a tracked connection.  It is pure 32-bit sequence/ack/window
 * arithmetic over the state's two peers and the packet; the only sharp
 * memory-safety concern is the window-scale shifts (win << sws,
 * dst->max_win << dws, MAXACKWINDOW << sws), which are undefined if the
 * shift count reaches the operand width.  Proven, on the real source:
 *
 * - every shift count stays below the operand width: sws and dws come from
 *   wscale & PF_WSCALE_MASK (0x0f), at most 15, so the shifts are defined
 *   (CBMC's shift check catches a count >= width directly);
 * - the function is memory-safe: it reads the packet's TCP header and the
 *   state peers through their structs, and writes only through the modelled
 *   mbuf/state helpers.
 *
 * The seq/ack math wraps on purpose (modular sequence space), so the job
 * runs with --no-signed-overflow-check, as the kernel is built -fwrapv.
 * The helpers it calls are modelled: pf_change_proto_a() and
 * pf_set_protostate() write the packet/state, pf_normalize_tcp_init() and
 * pf_normalize_tcp_stateful() return pass or drop, pf_modulate_sack()
 * rewrites SACK blocks (proven in pf.c's option-walk work), pf_get_wscale()
 * returns a scale (proven in pf/wscale.c).  None affects the shift bounds.
 */

#include SOURCE

#include <vm/vm.h>
#include <vm/vm_page.h>
#include "kern.h"

void
cbmc_pf_change_proto_a(struct mbuf *m, void *a, u_int16_t *c, u_int32_t an,
    u_int8_t udp)
{
}

void
cbmc_pf_set_protostate(struct pf_kstate *s, int which, u_int8_t newstate)
{
}

int
cbmc_pf_normalize_tcp_init(struct pf_pdesc *pd, struct tcphdr *th,
    struct pf_state_peer *src)
{
	return (nondet_int() ? 0 : 1);
}

int
cbmc_pf_normalize_tcp_stateful(struct pf_pdesc *pd, u_short *reason,
    struct tcphdr *th, struct pf_kstate *state, struct pf_state_peer *src,
    struct pf_state_peer *dst, int *writeback)
{
	return (nondet_int() ? PF_PASS : PF_DROP);
}

int
cbmc_pf_modulate_sack(struct pf_pdesc *pd, struct tcphdr *th,
    struct pf_state_peer *dst)
{
	return (nondet_int() ? 1 : 0);
}

u_int8_t
cbmc_pf_get_wscale(struct pf_pdesc *pd)
{
	return ((u_int8_t)nondet_int());
}

uint32_t
cbmc_arc4random(void)
{
	return ((uint32_t)nondet_int());
}

/*
 * The RST sent on a handshake state mismatch, and the clock read for the
 * state expiry: side effects, not part of the sequence arithmetic.
 */
void
cbmc_pf_send_tcp(const struct pf_krule *r, sa_family_t af,
    const struct pf_addr *saddr, const struct pf_addr *daddr,
    u_int16_t sport, u_int16_t dport, u_int32_t seq, u_int32_t ack,
    u_int8_t tcp_flags, u_int16_t win, u_int16_t mss, u_int8_t ttl,
    int mbuf_flags, u_int16_t mtag_tag, u_int16_t mtag_flags, int rtableid,
    u_short *reason)
{
}

void
cbmc_getmicrouptime(struct timeval *tvp)
{
	tvp->tv_sec = nondet_int();
	tvp->tv_usec = nondet_int();
}

void
proof_tcp_track_full(void)
{
	static struct pf_kstate state;
	static struct pf_krule rule;
	static struct pf_pdesc pd;
	static struct mbuf m;
	u_short reason;
	int copyback = 0;

	memset(&state, 0, sizeof(state));
	memset(&rule, 0, sizeof(rule));
	memset(&pd, 0, sizeof(pd));
	state.rule = &rule;		/* read for the RST's return_ttl */
	pd.m = &m;
	pd.af = AF_INET;

	/* A free TCP header and payload length. */
	pd.hdr.tcp.th_sport = (uint16_t)nondet_int();
	pd.hdr.tcp.th_dport = (uint16_t)nondet_int();
	pd.hdr.tcp.th_seq = (uint32_t)nondet_int();
	pd.hdr.tcp.th_ack = (uint32_t)nondet_int();
	pd.hdr.tcp.th_win = (uint16_t)nondet_int();
	tcp_set_flags(&pd.hdr.tcp, (uint16_t)nondet_int());
	pd.p_len = (uint16_t)nondet_int();

	/* Free peer state (seq counters, window, scale). */
	state.src.seqlo = (uint32_t)nondet_int();
	state.src.seqhi = (uint32_t)nondet_int();
	state.src.seqdiff = (uint32_t)nondet_int();
	state.src.max_win = (uint16_t)nondet_int();
	state.src.wscale = (uint8_t)nondet_int();
	state.src.state = (uint8_t)nondet_int();
	state.dst.seqlo = (uint32_t)nondet_int();
	state.dst.seqhi = (uint32_t)nondet_int();
	state.dst.seqdiff = (uint32_t)nondet_int();
	/*
	 * Skip only the deferred-modulator case (dst->seqdiff && !src->seqdiff),
	 * whose body is a retry loop picking a random nonzero seqdiff -- a
	 * liveness property of arc4random, not arithmetic this proof covers.
	 * Every other seqdiff combination, and all the sequence math after it,
	 * is still exercised.
	 */
	__CPROVER_assume(!(state.dst.seqdiff != 0 && state.src.seqdiff == 0));
	state.dst.max_win = (uint16_t)nondet_int();
	state.dst.wscale = (uint8_t)nondet_int();
	state.dst.state = (uint8_t)nondet_int();

	(void)pf_tcp_track_full(&state, &pd, &reason, &copyback,
	    &state.src, &state.dst, PF_PEER_SRC, PF_PEER_DST);
}

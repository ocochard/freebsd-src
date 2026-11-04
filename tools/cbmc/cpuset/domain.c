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
 * cbmc(1) harness for kern_cpuset_getdomain() and kern_cpuset_setdomain(),
 * sys/kern/kern_cpuset.c: the mask size and policy handling of
 * cpuset_getdomain(2) and cpuset_setdomain(2).  The user's mask is
 * domainsetsize bytes; the kernel's is sizeof(domainset_t) (8 on amd64,
 * MAXMEMDOM bits), at most DOMAINSET_MAXSIZE / NBBY (32) accepted.
 *
 * Built on affinity.c (its user buffer, copy callbacks, set lookup and
 * capability models).  domainsetsize is symbolic from 0 to 8 bytes past
 * the largest accepted size; the user buffer is exactly that size.
 * getdomain runs at CPU_LEVEL_WHICH (or an invalid level) on a
 * CPU_WHICH_CPUSET set whose domain set has a symbolic mask and policy
 * (a PREFER one with its preferred domain in range, as the kernel builds
 * them).  setdomain runs the real domainset_populate(); the set update
 * (cpuset_modify_domain()) is a model checking the domain it is given,
 * and domainset_empty_vm() finds no empty VM domain.
 *
 * Properties, from cpuset_getdomain(2):
 *   - ERANGE for a size "preposterously large or smaller than the kernel
 *     set size" (ERRORS), and only then;
 *   - getdomain: on success the user's bytes are the domain mask (a
 *     PREFER set reported as its preferred domain alone), then zeros, and
 *     the policy is the set's;
 *   - setdomain: "tolerates large sets as long as all domains specified
 *     in the set exist": a byte past the kernel's mask set, a domain not
 *     in all_domains, an invalid policy, or a PREFER mask of other than
 *     one domain is EINVAL; an empty mask is EDEADLK; otherwise the set
 *     gets the user's mask and policy (PREFER: the preferred domain, and
 *     all domains as fallback);
 *   - the kernel mask buffer is freed.
 *
 * Question (setdomain_small): the DESCRIPTION says setdomain "tolerate[s]
 * small sets with no restrictions", but a size below sizeof(domainset_t)
 * is ERANGE, as ERRORS says.  -DSMALL_SET_QUESTION asserts the
 * DESCRIPTION's reading; it fails until that is settled.
 *
 * The entry points, for --function:
 *
 *   proof_getdomain	kern_cpuset_getdomain(), symbolic size and set.
 *   proof_setdomain	kern_cpuset_setdomain(), symbolic size, mask, policy.
 */

/* The largest size accepted, and how far past it the proofs go. */
#define	DMAX	(DOMAINSET_MAXSIZE / NBBY)
#define	DPAST	8

#define	MASK_SIZE_OK(size)	((size) >= sizeof(domainset_t) &&	\
				    (size) <= DMAX)
#define	KMAX	DMAX
#define	UMAX	(DMAX + DPAST)
#include "affinity.c"

domainset_t all_domains;
domainset_t nondet_domainset_t(void);
uint16_t nondet_uint16_t(void);

/* The domain set of g_set, for getdomain. */
static struct domainset g_dset;

/* suword32(): the policy goes to a user int. */
static int32_t g_upolicy;
static int g_upolicy_set;

int
cbmc_suword32(volatile void *base, int32_t word)
{
	if (base != &g_upolicy)
		return (-1);
	g_upolicy = word;
	g_upolicy_set = 1;
	return (0);
}

bool
cbmc_domainset_empty_vm(struct domainset *domain)
{
	return (false);
}

/* The set update: check the domain the user's mask and policy made. */
static int g_modified;
static domainset_t g_umask;

int
cbmc_cpuset_modify_domain(struct cpuset *set, struct domainset *domain)
{
	__CPROVER_assert(set == &g_set, "update the set looked up");
	g_modified = 1;
	if (domain->ds_policy == DOMAINSET_POLICY_PREFER) {
		__CPROVER_assert(DOMAINSET_ISSET(domain->ds_prefer, &g_umask) &&
		    DOMAINSET_COUNT(&g_umask) == 1,
		    "PREFER: the user's one domain is preferred");
		__CPROVER_assert(DOMAINSET_CMP(&domain->ds_mask,
		    &all_domains) == 0, "PREFER: all domains as fallback");
	} else
		__CPROVER_assert(DOMAINSET_CMP(&domain->ds_mask,
		    &g_umask) == 0, "the set gets the user's mask");
	return (nondet_bool() ? EPERM : 0);
}

/* The user buffer, and the kernel-mask part of what it held. */
static void
dsize_setup(void)
{
	size_t j;

	ubuf_setup();
	for (j = 0; j < sizeof(domainset_t); j++)
		((uint8_t *)&g_umask)[j] = g_uorig[j];
}

static int
range_error(size_t size)
{
	return (size < sizeof(domainset_t) || size > DMAX);
}

void
proof_getdomain(void)
{
	cpulevel_t level = nondet_bool() ? CPU_LEVEL_WHICH : nondet_int();
	domainset_t want;
	size_t j;
	int error;

	__CPROVER_assume(level != CPU_LEVEL_ROOT && level != CPU_LEVEL_CPUSET);
	dsize_setup();
	g_dset.ds_mask = nondet_domainset_t();
	g_dset.ds_policy = nondet_uint16_t();
	g_dset.ds_prefer = nondet_int();
	__CPROVER_assume(g_dset.ds_policy > DOMAINSET_POLICY_INVALID &&
	    g_dset.ds_policy <= DOMAINSET_POLICY_MAX);
	__CPROVER_assume(g_dset.ds_policy != DOMAINSET_POLICY_PREFER ||
	    (g_dset.ds_prefer >= 0 && g_dset.ds_prefer < MAXMEMDOM));
	g_set.cs_domain = &g_dset;
	if (g_dset.ds_policy == DOMAINSET_POLICY_PREFER) {
		DOMAINSET_ZERO(&want);
		DOMAINSET_SET(g_dset.ds_prefer, &want);
	} else
		want = g_dset.ds_mask;

	error = kern_cpuset_getdomain(&cbmc_thread, level, CPU_WHICH_CPUSET,
	    nondet_long(), g_usize, (domainset_t *)g_ubuf, &g_upolicy, &ucb);

	__CPROVER_assert(g_allocs == 0, "the kernel mask is freed");
	__CPROVER_assert(!range_error(g_usize) || error == ERANGE,
	    "a size out of range is ERANGE");
	__CPROVER_assert(range_error(g_usize) || error != ERANGE,
	    "ERANGE only for a size out of range");
	__CPROVER_assert(error != EFAULT, "a valid buffer does not fault");
	if (error == 0) {
		j = nondet_size_t();
		__CPROVER_assume(j < g_usize);
		__CPROVER_assert(g_ubuf[j] == (j < sizeof(domainset_t) ?
		    ((uint8_t *)&want)[j] : 0),
		    "the user gets the domain mask, then zeros");
		__CPROVER_assert(g_upolicy_set &&
		    g_upolicy == g_dset.ds_policy, "the user gets the policy");
	}
}

void
proof_setdomain(void)
{
	cpulevel_t level = nondet_bool() ? CPU_LEVEL_WHICH : nondet_int();
	cpuwhich_t which = nondet_bool() ? CPU_WHICH_CPUSET : nondet_int();
	int policy = nondet_int();
	size_t j;
	int error, high;

	__CPROVER_assume(level != CPU_LEVEL_ROOT && level != CPU_LEVEL_CPUSET);
	/* The other targets are threads and processes: not modelled. */
	__CPROVER_assume(level != CPU_LEVEL_WHICH ||
	    (which != CPU_WHICH_TID && which != CPU_WHICH_PID &&
	    which != CPU_WHICH_TIDPID && which != CPU_WHICH_JAIL));
	dsize_setup();
	all_domains = nondet_domainset_t();

	error = kern_cpuset_setdomain(&cbmc_thread, level, which,
	    nondet_long(), g_usize, (const domainset_t *)g_ubuf, policy, &ucb);

	__CPROVER_assert(g_allocs == 0, "the kernel mask is freed");
	__CPROVER_assert(error != EFAULT, "a valid buffer does not fault");
#ifdef SMALL_SET_QUESTION
	/* cpuset_getdomain(2) DESCRIPTION: small sets are tolerated. */
	__CPROVER_assert(g_usize >= sizeof(domainset_t) || error != ERANGE,
	    "setdomain tolerates small sets");
#else
	if (error == ECAPMODE)
		return;
	__CPROVER_assert(!range_error(g_usize) || error == ERANGE,
	    "a size out of range is ERANGE");
	__CPROVER_assert(range_error(g_usize) || error != ERANGE,
	    "ERANGE only for a size out of range");
	if (range_error(g_usize))
		return;
	high = 0;
	for (j = sizeof(domainset_t); j < DMAX; j++)
		if (j < g_usize && g_uorig[j] != 0)
			high = 1;
	if (policy <= DOMAINSET_POLICY_INVALID ||
	    policy > DOMAINSET_POLICY_MAX || high ||
	    !DOMAINSET_SUBSET(&all_domains, &g_umask) ||
	    (policy == DOMAINSET_POLICY_PREFER &&
	    DOMAINSET_COUNT(&g_umask) > 1))
		__CPROVER_assert(error == EINVAL && !g_modified,
		    "an invalid policy or mask is EINVAL");
	else if (DOMAINSET_EMPTY(&g_umask))
		__CPROVER_assert(error == EDEADLK && !g_modified,
		    "an empty mask is EDEADLK");
	else if (level == CPU_LEVEL_WHICH && which == CPU_WHICH_CPUSET)
		__CPROVER_assert(g_modified, "a valid mask updates the set");
#endif
}

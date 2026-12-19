# pf reports

Bugs found by the CBMC proofs of `tools/cbmc/pf`.  Each names its fix by
commit subject, which is stable, and by hash on the `cbmc` branch, which
changes when the branch is rebased: look the hash up again before filing.

| # | Bug | Fix | Status |
|---|---|---|---|
| 1 | `pf_find_tcpopt()` advances the option cursor past the buffer, forming an out-of-bounds pointer | [9149acebc1a5](https://github.com/ocochard/freebsd-src/commit/9149acebc1a5) | ready |

---

## 1. pf_find_tcpopt() advances the cursor past the option buffer

**Fix:** 9149acebc1a5 "pf: Do not advance a TCP option cursor past the
option buffer" (`Fixes: c114db294d5d`)

**What happens:** `pf_find_tcpopt()`, `sys/netpfil/pf/pf.c`, walks the TCP
option area for an option of a given kind.  It advances past each option by
the option's own length byte:

	while ((eoh - opt) >= min_typelen) {
		switch (*opt) {
		...
		}
		opt += MAX(opt[1], 2); /* evade infinite loops */
	}

`opt[1]` is a packet byte, up to 255, while the buffer is at most
`MAX_TCPOPTLEN` (40) bytes.  When the option near the end of the buffer
carries a large length byte, `opt += MAX(opt[1], 2)` moves `opt` well past
`eoh` (the counterexample lands it 246 bytes past a 40-byte buffer).  The
next loop test then evaluates `eoh - opt` with `opt` far outside the
object.

The option-byte reads themselves are safe: the loop guard `(eoh - opt) >=
min_typelen` with `min_typelen >= 2` means `opt[0]` and `opt[1]` are read
only while `opt + 1 < eoh`, and once `opt` overshoots the guard is false
(the difference is negative) so the loop exits before any further read.  So
this is not an over-read and leaks nothing.  It is undefined behaviour: C
does not define a pointer more than one past the end of an object, nor the
`eoh - opt` computed from it.  On a flat-address arch the difference is a
negative `ptrdiff_t` and the loop exits correctly; under UBSan it is a
diagnostic, and on CHERI the out-of-bounds pointer arithmetic traps, so a
crafted TCP option length remotely faults pf on CheriBSD.

The same overshoot exists in every caller: after `pf_find_tcpopt()`
returns a match, the caller reads the option and re-advances with
`opt += opt[1]`, then passes `opt` straight back into `pf_find_tcpopt()`.
`pf_find_tcpopt()` only guaranteed `opt + min_typelen <= eoh`, not
`opt + opt[1] <= eoh`, so a match whose length byte exceeds the bytes left
makes `opt += opt[1]` step past the buffer, and the next call's `eoh - opt`
is the same undefined arithmetic.  There are six such sites:
`pf_normalize_mss()`, `pf_normalize_tcp_init()` and
`pf_normalize_tcp_stateful()` in `pf_norm.c`, and `pf_normalize_sack()`,
`pf_get_wscale()` and `pf_get_mss()` in `pf.c`.

**Why:** the helper is new: c114db294d5d (Kristof Provost, 2025-06-24)
unified the six open-coded TCP option walks into this one function.  Both
the helper's `MAX(opt[1], 2)` and the callers' `opt += opt[1]` guard
against a zero-length option looping forever, but not against a length byte
that steps past the buffer end.

**Reachability:** every pf path that inspects TCP options reaches one of
the walks: they fill `opts` from the packet with `pf_pull_hdr()`, where
`hlen` is `(th_off << 2) - sizeof(struct tcphdr)`, at most 40, and the
option bytes are attacker-controlled, so any packet carrying a TCP option
with a crafted length byte triggers the overshoot.

**Fix detail:** cap each advance to what is left in the buffer, so `opt`
never passes `eoh`.  In the helper, where `eoh` is in scope:

		if (MAX(opt[1], 2) > eoh - opt)
			break;
		opt += MAX(opt[1], 2); /* evade infinite loops */

and at each caller's re-advance, where `opts` and `olen` are in scope:

		opt += MIN(opt[1], olen - (opt - opts));

Both compute the remaining count while `opt` is still in bounds (after a
match `opt + min_typelen <= eoh`, so `opt - opts < olen`), so no undefined
pointer is formed.  A malformed option that would step past the end ends
the walk.

**Reproduce:** two CBMC proofs (`run.sh pf`, with the fix applied).
`pf_find_tcpopt` bites the helper: on the base, `hlen = 40`, the cursor at
offset 31, the length byte `opts[32] = 255`, so `opt += 255` lands at
`opts + 286`; the next `eoh - opt` is `pointer_arithmetic` /
`arithmetic overflow on signed - in eoh - opt`.  `pf_normalize_mss` bites
the caller re-advance: `pf_find_tcpopt()` returns a match at `opts + 17`,
`opt += opt[1]` lands at `opts + 48` past the 40-byte buffer, and the next
call's `eoh - opt` is out of bounds.  The mutants `pf_find_tcpopt_overrun`
and `pf_mss_overrun` take each cap back out.  No ATF test: the fault is
undefined behaviour visible only under UBSan or on CHERI, not a wrong
result on a flat-address kernel, so the proofs are the regression check.

**Found by:** the memory-safety and pointer-validity checks CBMC makes on
every access, proving each read of the real `pf_find_tcpopt()` and
`pf_normalize_mss()` is in bounds and the cursor stays a valid pointer.

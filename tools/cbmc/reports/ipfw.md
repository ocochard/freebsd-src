# ipfw reports

Bugs found by the CBMC proofs of `tools/cbmc/ipfw`.  Each names its fix by
commit subject, which is stable, and by hash on the `cbmc` branch, which
changes when the branch is rebased: look the hash up again before filing.

| # | Bug | Fix | Status |
|---|---|---|---|
| 1 | `ipopts_match()` reads an option's length byte past the IPv4 header, and takes a length of 1 | [d85cb2fd7154](https://github.com/ocochard/freebsd-src/commit/d85cb2fd7154) | ready |
| 2 | `O_IPOPT` on the layer 2 hook reads options never pulled up or checked against the frame length | (none) | question drafted, not sent |

---

## 1. ipopts_match() reads past the IPv4 header and takes a length of 1

**Fix:** d85cb2fd7154 "ipfw: Validate IP option lengths in ipopts_match()" (`Fixes: 9758b77ff1a5`)

**What happens:** `ipopts_match()`, `sys/netpfil/ipfw/ip_fw2.c`, walks the
IPv4 options for an `ipoptions` rule.  For an option other than EOL and NOP
it reads the length byte `cp[IPOPT_OLEN]` without checking that two bytes
are left, and it accepts any length above 0:

	optlen = cp[IPOPT_OLEN];
	if (optlen <= 0 || optlen > x)
		return 0; /* invalid or truncated */

RFC 791 3.1 gives every option but EOL and NOP a length octet that counts
the type and length octets, so 2 at least.  Two results:

- an option type in the last byte of the header (`x == 1`) has its length
  read from the first byte after the header: the payload, or past the
  packet data when there is none.  When that byte is 1, the option is
  taken.
- a length of 1 is taken, and the walk then reads the length byte as the
  next option type.

Either way a malformed option list matches the rule as if it carried the
option.  `ip_dooptions()` rejects both lists (`sys/netinet/ip_options.c`:
`if (cnt < IPOPT_OLEN + sizeof(*cp))` and `if (optlen < IPOPT_OLEN +
sizeof(*cp) || optlen > cnt)`), but on input pfil runs before it.

**Why:** the check was written as `optlen <= 0` in the 2002 ipfw2 import,
not as the minimum the RFC gives.  `tcpopts_parse()` in the same file
already has the two checks (`if (cnt < 2)`, `if (optlen < 2 || optlen >
cnt)`).  Same class as the AH option walk fixed in c1914b1be9ed.

**Reachability:** any sender of an IPv4 packet to or through a host whose
ruleset has an `ipoptions` rule.  The effect is a wrong match and a read
of one byte past the IP header.  On the IP input and output paths the
header is contiguous and the byte is within the mbuf storage, so it is
no crash: a malformed packet takes the action of a rule meant for another
option list (`deny`, `count`, `skipto`, a `pipe`).

**Fix detail:** return no match when fewer than two bytes are left for a
non-EOL, non-NOP option, and when its length is below 2, as
`ip_dooptions()` does.  The old code already returned no match for a
length of 0 or one past the header, so a malformed list keeps one meaning.

**Not fixed:** `ipfw_chk()` pulls up only `sizeof(struct ip)` before
`O_IPOPT` and never compares `ip_hl << 2` with the packet length, unlike
`O_TCPOPTS`, which pulls up `th_off << 2`.  On the layer 2 path
(`net.link.ether.ipfw=1`) and the pfil memory path (iflib, mlx5, cxgbe) a
frame with a long `ip_hl` and few bytes has its options read past the
frame data, within the receive buffer.  Not covered by the proof (its
contract is a contiguous header) and not fixed: question #2.

**Reproduce:** ATF test `tests/sys/netpfil/ipfw/ipoptions.sh`, rule
`count ip from any to any ipoptions rr`.  In a bhyve guest, ipfw.ko
without the fix counts 20 packets against the 10 valid ones, for the
1-byte option `07 01 00 00` and, on its own, for `01 01 01 07` with a
payload starting `01`; with the fix both cases pass.  CBMC: run.sh
mutants `ipopts_trunc` (`HLEN=28`, options `01 01 04 02 41 03 00 21`:
`pointer outside object bounds in cp[1]` on the last byte) and
`ipopts_minlen` (an option list with a 1-byte length matches).

**Found by:** proof `ipopts_28` (`tools/cbmc/ipfw/opts.c`, `proof_ipopts`):
no read past the header, and the match result is that of the RFC 791
reading of the options.

---

## 2. O_IPOPT on the layer 2 hook reads past the frame

**Status:** question drafted, not sent.  From reading the code; not
reproduced, not covered by a proof.

**To:** maxim@, ae@ (ipfw); cc glebius@ (f355cb3e6fa1, the memory hook)
**Subject:** ipfw: should O_IPOPT pull up the IPv4 header on the layer 2 path?

Hi Maxim, Andrey,

I'm trying out CBMC on parts of the kernel, and it found a bug in
ipopts_match(): it reads an option's length byte past the IPv4 header and
accepts a length of 1.  The fix, with an ATF test:
https://github.com/ocochard/freebsd-src/commit/d85cb2fd7154

While writing it I saw a gap on the caller side that the fix does not
cover (line numbers at main 0437c190a0f2, sys/netpfil/ipfw/ip_fw2.c):

- ipfw_chk() pulls up only sizeof(struct ip) (`PULLUP(ip)`, line 1548),
  then takes `hlen = ip->ip_hl << 2` (line 1768) without comparing it
  with pktlen.
- O_IPOPT (line 2420) calls ipopts_match(), which reads up to hlen bytes.
  O_TCPOPTS does `PULLUP_LEN(tcp, tcp->th_off << 2)` first (line 2543).

On layer 3 this is fine: ip_input() has already pulled up and checked
hlen.  On the layer 2 hook (net.link.ether.ipfw=1) nothing has.  For a
frame with ip_hl = 15 and only the 20-byte fixed header, the 40 option
bytes are read past the frame data: past m_len in
ipfw_check_frame_mbuf(), past the frame in the driver's receive buffer in
ipfw_check_frame_mem() (iflib, mlx5, cxgbe).  The bytes read are stale
bytes inside the buffer, not past it, so I expect a wrong match, not a
crash.  This is from reading the code; I have not reproduced it.

Should O_IPOPT pull up hlen as O_TCPOPTS does, with no match when the
header does not fit in pktlen, or would you rather check hlen against
pktlen once in ipfw_chk()?

Olivier

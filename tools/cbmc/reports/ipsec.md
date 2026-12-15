# IPsec reports

Bugs found by the CBMC proofs of `tools/cbmc/ipsec`.  Hashes move on rebase;
re-check before filing.

| # | Bug | Fix | Status |
|---|---|---|---|
| 1 | `ah_massage_headers()` zeroes an IPv4 option past the header before the length check | [c1914b1be9ed](https://github.com/freebsd/freebsd-src/commit/c1914b1be9ed) | committed upstream |
| 2 | `ah_massage_headers()` reads an IPv6 option's length byte one past the header copy | [337c01e48b77](https://github.com/freebsd/freebsd-src/commit/337c01e48b77) | committed upstream |

---

## 1. ah_massage_headers() writes zeros past an IPv4 header

**Fix:** c1914b1be9ed (upstream) "ipsec: Reject an AH IPv4 option that runs past the header"
(`Fixes: b12a7532e390`)

On input `ah_massage_headers()` zeroes each mutable IPv4 option
(`bcopy(ipseczeroes, ptr + off, count)` with `count = ptr[off + 1]`) and
only afterwards rejects an option past the header (`off > skip`,
`sys/netipsec/xform_ah.c`).  A length byte up to 255 writes up to 255 bytes
past the IP header -- over the AH header and past the mbuf.  The walk
assumes `ip_dooptions()` validated the options; `net.inet.ip.process_options=0`
skips that.  Same class as the IPv6 bug fixed in 055679e67e13 (2018).

**Reachability:** narrow, and a zero-write, not attacker content.  Needs
IPsec *AH* (deprecated) with `process_options=0` (non-default).  No key
needed (write precedes the ICV check) but the SPI must match an inbound SA,
so the attacker is the AH peer or on-path.  A GENERIC kernel survived 200
injections + a loopback flood (corrupts adjacent, mostly-free mbufs);
KASAN/INVARIANTS report at the `bcopy`.  Latent memory-safety bug, not a
single-packet remote panic.

**Fix:** refuse, before the switch, an option (not EOL/NOP) whose length
runs past `skip`.

**Reproduce:** run.sh mutant `ah4_overrun`, `SKIP=24`, options `01 01 40 22`
-> `pointer outside object bounds` in the `bcopy()`.  Proof `ah4_24`.

---

## 2. ah_massage_headers() reads one byte past the IPv6 header copy

**Fix:** 337c01e48b77 (upstream) "ipsec: Reject an AH IPv6 option length byte past the header" (`Fixes: 055679e67e13`)

In the IPv6 option walk `ad = ptr[count + 1] + 2` reads the length byte
before checking `count + 1` is in the header.  When a non-Pad1 option is the
header's last byte and the headers were copied into a `malloc()`ed buffer of
their exact size, that read is one byte past it; the value is then rejected.
A one-byte heap over-read, KASAN only.

**Fix:** `if (count + 1 >= noff) goto error6;` before the read.

**Reproduce:** run.sh mutant `ah6_lenbyte`, `SKIP=48 -DALLOC` -> `pointer
outside object bounds in ptr[count + 1]`.  Proof `ah6_alloc_48`.

# Bounded model checking of system calls with CBMC

Proofs of kernel code with [CBMC](https://www.cprover.org/cbmc/), a
bounded model checker for C.  The reference is the system call's manual
page: a harness states what it promises as assertions, and CBMC checks
them against the kernel's own source for every input within the bounds.

    pkg install cbmc
    tools/cbmc/run.sh                # every proof, about three hours
    SLOW=1 tools/cbmc/run.sh         # and the longest or largest
    ONLY=nocache tools/cbmc/run.sh   # the jobs whose name matches
    tools/cbmc/run.sh ktls           # one harness: sendfile, ktls, accept, kevent, close, unp, tcp

## Why this, for a kernel developer

CBMC compiles a C function to a logical formula and asks a solver whether,
for *every* input within stated bounds, any assertion can fail or any
memory-safety rule (out-of-bounds access, use-after-free, a failed
`KASSERT`) can be broken.  On kernel code those inputs are what a syscall
caller or a network peer controls, so "every input" means every argument
or packet an attacker could send, up to the bound -- checked exhaustively,
not sampled.  Where a fuzzer has to reach a path by luck and a review can
miss one offset, a proof within its bounds cannot.

That fits the parts of the kernel most worth worrying about: the
peer- and caller-controlled parsers and copy routines -- option walks,
reassembly queues, `copyin`/`copyout`, length arithmetic -- where the
properties that matter ("no read past the buffer", "every object freed
once", "the count is kept") are exactly what CBMC checks.  Error and
resource-exhaustion paths that are painful to hit in a test (a `malloc`
that fails, an `m_pullup` that relocates the chain) are just
nondeterministic choices here, so they are all covered at once.

What makes these proofs worth trusting, and not just another paper:

- The harness `#include`s the real `.c`.  The code checked is the
  kernel's own source, not a transcription of it.
- The specification is the manual page, the RFC, or the callers'
  contract, cited in each harness -- not invented to match the code.
- Every property is guarded by a **mutant**: a copy of the source with one
  line changed to put back exactly the mistake the property forbids (a
  bounds check deleted, a `<=` made `<`, a free removed).  The suite
  compiles each mutant and *requires* the proof to fail on it.  If a mutant
  passes, the proof was not really constraining that line -- a vacuous or
  mis-aimed proof -- and the suite reports it.  A proof is only as good as
  the mutants that fail against it; this is the check most CBMC write-ups
  skip.  (It is mutation testing, borrowed to keep the proofs honest rather
  than to score a test suite.)

The method has found, and this branch has fixed, real bugs in shipping
syscalls and input paths -- so far 17 committed fixes across some 25
syscalls and subsystems (79 harnesses, ~200 proofs, ~510 mutants).  A few:

- a shared-memory object truncated during `sendfile(2)` was sent as zeros
  ([2853a44f05a5](https://github.com/ocochard/freebsd-src/commit/2853a44f05a5));
- `ktls_reset_receive_tag()` tested interface-capability bit numbers as
  masks, so IPv6 RX TLS never re-got its tag (upstream 32a981471c01);
- `icmp6_notify_error()` read a routing header through an mbuf a second
  `m_pullup()` had already freed -- a remote use-after-free
  (upstream [c5a3d7922621](https://github.com/freebsd/freebsd-src/commit/c5a3d7922621));
- with `log_redirect` set, `icmp_input()` read the quoted header past a
  short ICMP redirect
  ([29267b0215ef](https://github.com/ocochard/freebsd-src/commit/29267b0215ef));
- AH header massaging zeroed an IPv4 option past the mbuf before checking
  its length (upstream c1914b1be9ed; KASAN then panicked at the exact byte CBMC
  flagged, `ah_massage_headers`).

Each fix carries an ATF regression test where one is possible, or, when it
needs hardware, its mutant is the regression check.  The open questions
the proofs raised but did not settle are in `reports/`.

What it does **not** do, stated plainly so the proofs are not read for more
than they are:

- It is **bounded**.  Loops are unwound to a stated count and input sizes
  are fixed per job; a bug that needs a larger structure than the bound is
  out of scope.  The bounds are chosen to cover the boundary cases (0, 1,
  exact fit, one past, maximum) and are written next to each job.
- A **model can be wrong**.  An external function modelled incorrectly can
  hide a real bug or invent a false one.  The mutants and the manual page
  guard against this but do not remove the risk; `model/kern.h` is as much
  a part of the review as the harness.
- It builds **with every kernel option off** (empty `opt_*.h`, no
  `opt_global.h`) but those a job defines: no `SMP`, so `MAXCPU` is 1 and
  `cpuset_t` one word, no `NUMA`, no `VIMAGE`.  Of the code proven, only
  the cpuset harnesses depend on it, and their jobs define `SMP`; KTLS keeps
  one worker thread on purpose (so its NUMA queue choice in
  `ktls_get_cpu()` is not run), and the other `NUMA` blocks only store a
  domain id.
- It checks the **C semantics** of the source as `goto-cc` compiles it:
  not the assembly, not concurrency (each harness is single-threaded, with
  locks modelled as no-ops), not timing.
- It proves a property of **one function over its inputs**, not a
  **protocol state machine** across packets and connections.  It answers
  "is this function memory-safe for all inputs in bounds?", not "can this
  connection ever reach a bad state?".  A bug that needs a particular
  *sequence* -- several packets, a cached handshake, a state transition the
  code did not expect -- is out of reach: to even set it up you would have
  to model the whole connection state and drive it, which is both the wrong
  shape (the defect is a wrong transition, not a read past a buffer) and far
  too large.  For example, a known crash in the RACK TCP stack is triggered
  by a TCP Fast Open client that, holding a cached cookie, receives a
  pure-SYN (no ACK) segment in SYN_SENT: a two-connection, stateful
  sequence through a 25,000-line stack.  CBMC cannot find or prove the
  absence of that class.  That is the domain of a stateful kernel fuzzer
  (syzkaller) with the sanitizers (KASAN/KMSAN) catching the violation; CBMC
  and the fuzzer are complementary, not substitutes.
- It **complements** review, tests and fuzzing; it does not replace them.

Try it in ten minutes, on the AH bug above:

    pkg install cbmc
    cd tools/cbmc
    ONLY='ah4_24|ah4_overrun' ./run.sh ipsec

`proof ah4_24` verifies the fixed `ah_massage_headers()`; `mutant
ah4_overrun` is that fix deleted, and CBMC rediscovers the out-of-bounds
write on the real `sys/netipsec/xform_ah.c`.  Then read a harness and its
header comment (`ipsec/ah_massage.c` is a short one), the matching section
below, and its report in `reports/`.

## sendfile(2): fixes

Each fix comes with a regression test in
`lib/libc/tests/sys/sendfile_test.c` (but #4), which fails on the base
kernel and passes with the fix in a bhyve guest.  Bug reports, ready to
file: [reports/sendfile.md](reports/sendfile.md).

| # | Bug | Fix | Status |
|---|---|---|---|
| 1 | `nbytes` above `OFF_MAX` (e.g. `SIZE_MAX`) sends nothing and returns 0 | [399b5b3def2a](https://github.com/ocochard/freebsd-src/commit/399b5b3def2a) | ready |
| 2 | a trailer cut short by EPIPE is left out of `*sbytes` | [a6b1394a698f](https://github.com/ocochard/freebsd-src/commit/a6b1394a698f) | ready |
| 3 | with no file data (offset past EOF, empty file) the header is dropped | [cee4763b3c66](https://github.com/ocochard/freebsd-src/commit/cee4763b3c66) | ready |
| 4 | `SF_NODISKIO` with a short page grab sends bytes never read from the file | [70acce61450f](https://github.com/ocochard/freebsd-src/commit/70acce61450f) | sent privately to glebius@ |
| 5 | a file truncated during the call loses its header and trailer | [b4419cf8182f](https://github.com/ocochard/freebsd-src/commit/b4419cf8182f) | waiting for the developer |
| 6 | a short header or trailer write is reported as success | [d81ce126254b](https://github.com/ocochard/freebsd-src/commit/d81ce126254b) | confirmed by the developer |
| 7 | a shared memory object truncated during the call is sent as zeros | [2853a44f05a5](https://github.com/ocochard/freebsd-src/commit/2853a44f05a5) | ready |
| 8 | sendfile.2: readahead is added to the internal one, not the larger used | [1020f61f70e4](https://github.com/ocochard/freebsd-src/commit/1020f61f70e4) | confirmed by the developer |
| 9 | sendfile.2: document EINVAL for bad iovecs and pending socket errors | [f85eee221035](https://github.com/ocochard/freebsd-src/commit/f85eee221035) | confirmed by the developer |

The pager those proofs model has its own fix, in the VM interface, not in
sendfile(2): report [reports/vm.md](reports/vm.md).

| # | Bug | Fix | Status |
|---|---|---|---|
| 1 | async `VOP_GETPAGES` skips the completion on its no-I/O exits | [30cc1670a2a4](https://github.com/ocochard/freebsd-src/commit/30cc1670a2a4) | confirmed by the developer (kib@) |

Open question: sendfile is zero-copy, so a file truncated after
`sendfile()` returns, before the peer reads, arrives part old, part
zeroed (two pages of `x` truncated to 100 bytes: 100 `x`, 3996 zeros,
4096 `x`).  sendfile.2 says nothing of the file changing before
transmission (`run.sh` question `sendfile_resize_window`).

## sendfile(2): what is proven

Harness `sendfile/sendfile.c`, for `sys/kern/kern_sendfile.c`.  Every
proof checks the manual's contract (the whole header, then the file
bytes asked for in order, then the whole trailer; `*sbytes` is what the
socket received), memory safety, every `KASSERT()`, and that the call
leaves no lock, page busy state or reference behind.  `offset` and
`nbytes` are free; files span up to three pages (six for one case).

- calls that send no file data; the send loop over one and two
  iterations; the paging path; `SF_NODISKIO` short grabs
- mapped and unmapped (`mb_use_ext_pgs`) mbufs, KTLS (software, NIC,
  TOE), `SF_NOCACHE`
- vnodes, tmpfs-like vnodes (size from `VOP_GETATTR()`), shared memory
  and largepage shared memory objects, with mapped and unmapped mbufs
- I/O errors, at once and after the call; the file truncated or grown
  during the call, with page removal and partial-page zeroing
- page wiring released once, busy state, what `sbready()`,
  `ktls_frame()` and `vm_pager_assert_in()` require

Each property is shown to bite by a mutant, the source with one fix or
check taken back, which `run.sh` requires to fail.

The pager those proofs model, for a file on UFS (harness
`sendfile/pager.c`, for `vnode_pager_generic_getpages()`,
`sys/vm/vnode_pager.c`, as `ffs_getpages_async()` calls it): on a run
as `vm_pager_assert_in()` takes it, up to three pages of a four-page
file, read-behind and read-ahead asked for or not, any block map and
sector size, blocks of 4K and 8K, the read failing or not.  Success,
and the completion runs once, after the read, on the run given; the
run valid up to the end of the file; read-behind and read-ahead pages
freed on an error, queued otherwise, and reported; the pager buffer
freed; one asynchronous read of the file's bytes in whole sectors and
no more, from where the block map puts them.  The page cache is taken
as the pager states it, a page partly valid only past the end of the
file, and the run as `sendfile_swapin()` ends it, on a page not valid.
The block size is a constant per job: 64-bit division by a variable
block size took the formula past 46G in 40 minutes, a constant one 40
seconds.

The completion covers every requested page, exactly once, on the no-I/O
exits too.  kib@ confirmed the contract: the callback must be called for
all pages.  Four paths broke it (reports/vm.md): a run ending on the file's last
page valid up to its end trimmed that page and completed on one less
(`pager_lastvalid`); a hole, or a file system without `VOP_BMAP()`, read
with no I/O and `VM_PAGER_OK` and never ran the completion
(`pager_nobmap`, `pager_smlfs`).  sendfile does not take these paths (it
asks `vm_pager_has_page()` first, under the vnode lock, and UFS has
`VOP_BMAP()`), so no in-tree caller hit them and the mutants
(`pager_lasttrim`, `pager_oldnodone`, `pager_smlnodone`,
`pager_holenodone`) are the regression check.

Not covered: a page busied by another thread (only as a short grab).

## KTLS: what is proven

Harness `ktls/ktls.c`, for `sys/kern/uipc_ktls.c`, on sessions made by
the kernel's own `ktls_create_session()` from any parameters it accepts.
The reference is the TLS record layer: RFC 2246, 4346, 5246 and 8446,
with RFC 5288 (AES-GCM) and RFC 7905 (ChaCha20-Poly1305).  No bug found.

- `ktls_frame()`, on chains of up to three records, every cipher and
  version: the header and trailer each takes, CBC padding of 1 to 16
  bytes to whole blocks, the header's type, version and length, TLS 1.3
  records passed as TLS 1.2 application data with the real type in the
  trailer, a GCM nonce never used before, a random CBC IV from TLS 1.1
  on, a session reference per record, and with software encryption the
  pages left to encrypt.  This is what sendfile's model of it assumes.
- `ktls_enqueue()`, on the session state `ktls_create_session()` leaves
  (proven by the above): a batch of up to three records is queued to
  its session's queue and the queue's thread woken when idle; TLS 1.0
  records, whose CBC IVs chain them, are queued in sequence however
  their I/O completes, by induction over one call from any state the
  queue can be in.
- The worker, `ktls_encrypt()` and `ktls_encrypt_async()` with its
  completion, on a batch from either caller, then a record appended
  after it: each record is encrypted once, in place when its pages are
  anonymous, else into new pages or a contiguous buffer exactly over the
  payload, then the trailer; an encrypted record holds no session, is
  read-only and anonymous, its file pages let go once; the batch is
  readied whole, or the connection dropped with EIO and the batch freed;
  every page and buffer the worker took holds a record or is freed; the
  socket and session references are dropped once; the next record is
  left alone.  On a one record batch, and two synchronously (`SLOW=1`).
  Encryption itself (`ktls_ocf_encrypt()`) is modelled by what it is
  given; an asynchronous completion runs after the worker moves on.
- Receive: `tls13_find_record_type()` against RFC 8446 5.4 (the type is
  the last byte not zero before the tag, content with none refused);
  `ktls_detach_record()` takes exactly the record's bytes off the TLS
  chain, splitting an mbuf if need be, leaves the rest with its tail,
  and keeps the socket buffer's counts; `ktls_check_rx()` queues the
  socket once a whole record is in, once, with a reference, an error if
  only part of one is and no more can come.
- The ifnet send tag: `ktls_alloc_snd_tag()` allocates it on the
  route's interface, rate limited for a paced connection when the
  interface can, or fails with the error of what is missing (a
  connection, leave to offload unless forced, a route, unmapped mbufs,
  TLS offload for the address family), the interface reference let go;
  `ktls_output_eagain()` schedules a reset once, referenced;
  `ktls_reset_send_tag()` releases the old tag and installs a new one,
  or aborts the connection and leaves the reset pending, dropping its
  reference; `ktls_try_ifnet()` offloads the session with its tag, or
  leaves it as it was.  `ktls_set_tx_mode()` switches an open
  connection between software and NIC offload by a clone of its
  session, which replaces the old one, or is destroyed with the old one
  left in place when the mode cannot be set up, the send lock is not
  had, or another change won the race while the inpcb was unlocked;
  offload is refused twice, or once disabled; the inpcb is locked
  again on return.  `ktls_disable_ifnet()`, on too many retransmits,
  disables offload once per connection by a task holding the session
  and the socket, which switches an open connection to software and
  tells the stack, leaves a closed one alone, and lets go of both
  references and the inpcb.
- The receive tag: `ktls_alloc_rcv_tag()` allocates it on the route's
  interface or fails with the error of what is missing;
  `ktls_input_ifp_mismatch()` follows packets to another interface and
  schedules a reset once, referenced; `ktls_reset_receive_tag()` lets
  the old tag go and asks for a new one where the interface can receive
  TLS for the connection's family, leaving decryption to software
  where not.
- `sbappend_ktls_rx()` (harness `ktls/ktls_sb.c`, for
  `sys/kern/uipc_sockbuf.c`): TCP data lands in a TLS receive buffer as
  plain data, not ready, each mbuf decrypted as its packet was, then the
  buffer is checked for a whole record, and the session told when the
  last packet came in on another interface than its receive tag's.
  `sbcompress_ktls_rx()` (harness `ktls/ktls_sbc.c`), which appends the
  chain: the bytes follow those already there, in order, none moved
  between decrypted and encrypted data; empty mbufs are dropped and small
  ones copied into a tail that has the room, unless coalescing is off;
  a read-only tail is not written; the counts and the tail are kept.
  `sbcut_internal()`, which soreceive() and the flushes drop data with,
  on a TLS receive buffer: decrypted records, the one being decrypted,
  the TLS chain; each part counts out the bytes cut from it, the record
  being decrypted is let go so its worker frees it, the mbufs cut whole
  come back once each, and what is left stays in place.
  `sbappendcontrol_locked()`, as `ktls_decrypt()` appends a decrypted
  record: the control message then the payload, linked as the last
  record, counted and ready to read, its protocol flags cleared, the TLS
  data left alone.
- `sbready()` on TLS send records, as the KTLS worker readies encrypted
  records and sendfile(2) records whose pages were read: a record counts
  its unready pages, one for an empty TLS 1.0 record, and is ready when
  they all are; readying the first record not ready makes it and the
  ready ones behind it readable, readying one behind it nothing; and
  `sbready_compress()` moves a header to the end of the trailer before
  it, byte for byte, only out of a session, where it fits and coalescing
  is on.  Two records, on trailers of a fixed length; small unmapped
  mbufs are not turned plain (`mb_unmapped_compress()` declines).  With
  `SLOW=1`: about 36G each.
- `ktls_decrypt()` (harness `ktls/ktls_rx.c`), on one record in one
  mbuf decrypted by the NIC, AES-GCM TLS 1.2: delivered as a
  TLS_GET_RECORD control message and its payload, no more.  Only on
  fixed shapes: over a byte stream the proof is past 80G.
- Software decryption (harness `ktls/ktls_ocf.c`, for
  `sys/opencrypto/ktls_ocf.c`), on records of any bytes over two mbufs,
  the crypto framework modelled by what it is asked: every request
  reads and writes inside its buffer, mbuf or iovecs.
  `ktls_ocf_tls_cbc_decrypt()` (TLS 1.1 and 1.2, every MAC) against RFC
  5246 6.2.3.2: a record not whole blocks or too short for IV, MAC and
  padding is refused; a padding that does not fit or is not all its
  length is refused; any other, up to 255 bytes, goes on to the MAC,
  checked over the content, and the trailer is the MAC and padding.  On
  records of 40, 48, 64, 176 and 304 bytes (`SLOW=1`, 83 minutes, 8G),
  as the padding walk at an offset CBMC cannot settle took over 16
  minutes at any length up to 192.  `ktls_ocf_tls12_aead_decrypt()` and
  `ktls_ocf_tls13_aead_decrypt()` (AES-GCM, ChaCha20-Poly1305) against
  RFC 5288, RFC 7905 and RFC 8446 5.2, records of up to 64 bytes: too
  short for nonce, content type and tag is refused, else one request
  decrypts the content and checks the tag ending the record, the
  trailer is the tag.  The recrypt of a record the NIC decrypted in
  part (AES-GCM, TLS 1.2 and 1.3): the ciphertext goes back into the
  decrypted mbufs, over the content only, every other byte left.
  Timing is not a property CBMC checks.
- write(2) on a socket with a TLS send session (harness
  `ktls/ktls_send.c`, for the TLS branch of `sosend_generic_locked()`,
  `sys/kern/uipc_socket.c`), on sends of up to 3 bytes into a send
  buffer of up to 4, with or without a control message of exactly the
  bytes given, software or NIC sessions: a `TLS_SET_RECORD_TYPE`
  message's byte is the type of that send's records, read from within
  the message (ktls(4)), the message freed once and not passed to TCP;
  an empty write is refused unless TLS 1.0 CBC; every chain cut from the
  user's data is framed, sent not ready for software sessions, then
  queued to the worker with a socket reference, or freed on an error
  TCP leaves to the caller; the session is held for the call.
  `m_uiotombuf()` with `M_EXTPG` (harness `ktls/ktls_uio.c`, for
  `sys/kern/uipc_mbuf.c`), which cuts the data for it and sendfile(2):
  the bytes asked for, all of them for a length of 0, one empty mbuf for
  none, in records of the frame length, each but the last full, of new
  anonymous pages holding their bytes; on a fault, NULL and every page
  freed.  Up to two records, any frame length up to 16K.
- setsockopt(2) TCP_TXTLS_ENABLE and TCP_RXTLS_ENABLE (harness
  `ktls/ktls_enable.c`, for `sys/kern/uipc_ktls.c`):
  `ktls_copyin_tls_enable()` on an option of any size, the old one
  included, from a process or the kernel, any lengths and key pointers:
  a length past its bound or no cipher key refused, each key in a kernel
  buffer of exactly its length holding the process's bytes, the old
  option's fields kept from sequence number 0, or on an error nothing
  left for `tcp_setsockopt()` to free.  `ktls_enable_tx()` and
  `ktls_enable_rx()`, `ktls_create_session()` and the NIC modelled by
  their contracts, on a TCP socket or not, with a session or not,
  spliced or not, racing another enable while waiting for the I/O lock:
  refused with the error ktls(4) and 1000cc4a0d39 give, the session
  freed and the socket as it was; or the session installed at the
  option's sequence number, the stack told of NIC offload, receive data
  marked and checked.

Hardening: `ktls_decrypt()` takes a NIC-decrypted record to hold its
header and trailer, without the check the software paths make; one
shorter than its tag (20 bytes, where header and tag are 29) would come
to a payload of -9 bytes and a trailer trim walking off the chain to a
NULL dereference.  The developer answered that a driver passes up such
a record only with a length known to hold them, which cxgbe's TOE path
does by building it; for mlx5 it is the NIC's.
[d27185aae5e2](https://github.com/ocochard/freebsd-src/commit/d27185aae5e2)
refuses one with EMSGSIZE all the same (`run.sh` mutant
`ktls_rx_decrypt_tagless` takes it back).  Report:
[reports/ktls.md](reports/ktls.md).

Fix [32a981471c01](https://github.com/freebsd/freebsd-src/commit/32a981471c01) (upstream):
`ktls_reset_receive_tag()` tested the receive TLS capabilities with
`IFCAP2_RXTLS4` and `IFCAP2_RXTLS6`, which are bit numbers (0 and 1),
not masks: an IPv4 connection never got a new receive tag after packets
moved to another interface, and an IPv6 one got one where the interface
had RXTLS4 but not RXTLS6.  `ktls_alloc_rcv_tag()` had the same mistake,
fixed in c721694a1ca8 (`run.sh` mutants `ktls_rx_tag_v4` and
`ktls_rx_tag_v6` take this fix back).

Fix [c9599b80015a](https://github.com/freebsd/freebsd-src/commit/c9599b80015a) (upstream):
`sbappend_ktls_rx()` read each packet's receiving interface from the
chain's first mbuf, whose packet header it had demoted by then, so a
chain of two packets or more had no interface and a change of input
interface went unnoticed (`run.sh` mutant `ktls_rx_append_first` takes
the fix back).

Fix [07d27ea667e3](https://github.com/ocochard/freebsd-src/commit/07d27ea667e3):
`check_padding()` compared each CBC padding byte, read as a signed
`char`, with the padding length, a `uint8_t`, so on amd64 every record
with a padding length byte of 128 or more was refused, against RFC
5246, which allows up to 255 (`run.sh` mutant `ktls_ocf_cbc_sign` takes
the fix back; ATF cases `ktls_receive_*_padding_128_extra`).

Fix upstream [bd4975e5fb05](https://github.com/freebsd/freebsd-src/commit/bd4975e5fb05): a `TLS_SET_RECORD_TYPE` control message was checked to
hold a `struct cmsghdr` only, not the byte after it: one of 12 to 16
bytes had its record type read past its end, from what the mbuf held
before, and sent to the peer (`run.sh` mutant `ktls_send_cmsglen` takes
the fix back; ATF case `ktls_transmit_short_record_type`).

Fix [2298ddca34e5](https://github.com/ocochard/freebsd-src/commit/2298ddca34e5):
`ktls_enable_rx()` refused a spliced socket with EALREADY, not the
EINVAL 1000cc4a0d39 set, which `ktls_enable_tx()` returns (`run.sh`
mutant `ktls_enable_rx_ret` takes the fix back; ATF case
`ktls_spliced_socket_rx`).

A TLS 1.0 sequence number past 2^64-1, which RFC 2246 forbids, would
leave a record waiting for good; only a session set up within a few
records of the end gets there, and the harness assumes none.

Model choices: the enqueue proofs pass `ktls_enqueue()` a token for its
socket, and one call each.  cbmc takes a pointer read from a union, as
the `m_epg_` fields of an mbuf are, to be any pointer written to it, so
every access through the session read back was also one to the socket
and the other records: two calls on two records took over 40G.  The
worker reads through both, so its proofs bear that cost: two records
asynchronously are past 100G.

## accept(2) and accept4(2): what is proven

Harness `accept/accept.c`, for `sys_accept()`, `sys_accept4()`,
`user_accept()` and `kern_accept4()`, `sys/kern/uipc_syscalls.c`, against
lib/libsys/accept.2.  The descriptor table, the listen queue, the
protocol's address and the socket's ioctls are modelled by what they
do.  On any descriptor (a listening socket, a socket not listening, a
file not a socket, none), a connection or an error from the queue
(EWOULDBLOCK for a non-blocking socket, EINTR, ECONNABORTED), a full
descriptor table, an address buffer of any length or none, faults on
either copy, and for accept4(2) any flags: refused with the manual's
errors (EINVAL for bad flags and for a socket not listening), no
descriptor, reference or capability left behind; or a new descriptor
for the connection, returned, with O_NONBLOCK, O_ASYNC and the signal
destination inherited (accept) or O_NONBLOCK from SOCK_NONBLOCK and
O_ASYNC and the signal destination cleared (accept4), close-on-exec and
close-on-fork from SOCK_CLOEXEC and SOCK_CLOFORK, the socket's
blocking and async state in step with its file, the peer's address
copied out to the room given and its own length returned.  No bug
found.  Not covered: MAC, capability rights, COMPAT_OLDSOCK.

## kevent(2): what is proven

Harness `kevent/kevent.c`, for `sys_kevent()`, `kern_kevent()`,
`kern_kevent_fp()` and `kqueue_kevent()`, `sys/kern/kern_event.c`,
against lib/libsys/kqueue.2: the layer between the process's change
and event lists and the kqueue, `kqueue_register()` and
`kqueue_scan()` modelled by what they are given and return.  On a
kqueue or another descriptor, up to 3 changes and 3 events (and 9
changes, two batches of `KQ_NEVENTS`), a timeout or none, any
registration results, faults on every copy: a negative list length
refused with EINVAL before any change, a timeout or change list that
cannot be read with EFAULT; every change applied in order, its system
flags cleared, before any event is read; an error or `EV_RECEIPT`
reported as an EV_ERROR event (its ident and filter, the error in
`data`) where there is room, the call failing with the error and the
changes after it left where not; the EV_ERROR events counted, or the
events read up to `nevents` with the timeout given; the descriptor and
kqueue references let go.

Fix [2854d13052db](https://github.com/ocochard/freebsd-src/commit/2854d13052db):
a negative `nevents` was refused only in `kqueue_scan()`, after the
changes, so a change that failed or had `EV_RECEIPT` was written as an
EV_ERROR event past the event list and counted, where e00bae5c181a and
kqueue.2 give EINVAL (`run.sh` mutant `kevent_negevents_late` takes the
fix back; ATF `tests/sys/kqueue/kqueue_lengths`).  Report:
[reports/kevent.md](reports/kevent.md).

Fix [e71b4995901c](https://github.com/ocochard/freebsd-src/commit/e71b4995901c):
an EV_ERROR event whose copyout faulted was counted and
kevent() returned success with nothing written, where kqueue.2 gives
EFAULT; markj@ confirmed the drop (from the 2000 original) was a bug
(`run.sh` mutant `kevent_outfault_drop`; ATF
`tests/sys/kqueue/kqueue_lengths` eventlist_fault).

Open question (`run.sh` question): a change with filter 0 is skipped,
where kqueue.2 gives EINVAL for an invalid filter (`kevent_zerofilter`).

## close(2) and close_range(2): what is proven

Harness `close/close.c`, for `kern_close()`, `closefp()`, `closef()`,
`kern_close_range()` and the descriptor table's own code,
`sys/kern/kern_descrip.c`, against lib/libsys/close.2 and closefrom.2,
on a table of 4 slots whose files may be shared between slots and held
elsewhere; a file's last close, its knotes and VOP_ADVLOCK() are
modelled.  close(2) of any descriptor: EBADF for one not active, the
table as it was; else the slot, its bit in the map and its capabilities
freed, the free-slot hint kept, the file's reference dropped once and
the file deactivated on its last one only, its knotes dropped and the
file told (`fo_fdclose()`), the process's POSIX locks on a vnode
released on any close, the last close's error returned with EINTR for
a restart (the descriptor freed all the same), every other slot as it
was, the table unlocked.  close_range(2) on any range, the ends past
the table and past `INT_MAX` included, and any flags: EINVAL for a bad
flag or `highfd` below `lowfd`, nothing done; else every open
descriptor in the range clamped to the table closed as above, or
flagged close-on-exec or close-on-fork, the others as they were, 0
returned whatever the closes return.  No bug found.  Not covered: a
table shared by process leaders (`p_fdtol`), capabilities' seqc, AUDIT.
goto-cc cannot evaluate the `_Static_assert()`s on constant arrays in
the file: they are compiled out.

## semop(2): what is proven

Harness `ipc/semop.c`, for `kern_semop()`, `sys/kern/sysv_sem.c`: the
semop(2) operation-vector copy-in, in the shape of poll(2).  `nsops` sembuf
structs are copied from userland into an 8-entry stack buffer (`small_sops`)
or a `malloc()` buffer when there are more (up to `seminfo.semopm`); the
buffer choice and the count must keep the copy in bounds.  `nsops` is
symbolic, straddling the threshold; `copyin` is modelled as a bounds-checked
endpoint write.  The semaphore work after the copy-in is reached only far
enough to return `EINVAL` (the semid is left unallocated), so the proof is
the copy-in bound; `sem_find_prison` is stubbed and the (symbolic-size)
`malloc` goes through the harness hook.  Proven: the copy-in stays within
the chosen buffer.  Mutants `semop_stackovf` (always using the stack buffer)
and `semop_copylen` (copying one sembuf too many) are caught by an
out-of-bounds write.  No bug found.

## getdirentries(2): the dirent emit bound

Harness `vfs/read_dirent.c`, for `vfs_read_dirent()`, `sys/kern/vfs_subr.c`:
the generic dirent emitter that every filesystem's `VOP_READDIR` calls to
copy one directory entry into the caller's `uio` -- the shared bound on the
getdirentries(2) read path.  It `uiomove`s `d_reclen` bytes into the user
buffer, but only after `d_reclen > uio_resid` is refused with
`ENAMETOOLONG`; `d_reclen` comes from the on-disk directory, so that one
guard is what keeps a readdir within the user buffer.  The uio is one user
iovec of `RESID` bytes, `d_reclen` symbolic across it; `uiomove` is modelled
as a bounds-checked endpoint copy (O(1)), the cookie path not taken.
Proven: the emit copies into the user buffer only when the entry fits, so no
write lands past it.  The mutant `read_dirent_reclen` (dropping the length
guard) is caught by an out-of-bounds write.  `vfs_subr.c` defines
`assert_vop_locked()`, which `kern.h` also models; the harness `-D`
`CBMC_SOURCE_DEFINES_VOP_ASSERTS` drops the `kern.h` one for this harness
only.  No bug found.  (`kern_getdirentries()` itself is VFS dispatch, and
the per-entry copy it relies on is `uiomove`, proven above.)

## copy_file_range(2): what is proven

Harness `vfs/copy_file_range.c`, for `kern_copy_file_range()`,
`sys/kern/vfs_syscalls.c`: the offset/length validation.  When the source
and destination are the same file it rejects overlapping ranges and
range-locks `[inoff, inoff + len)` and `[outoff, outoff + len)`; `inoff` and
`outoff` come from the caller (up to `OFF_MAX`) and `len` is clamped to
`SSIZE_MAX`.  `inoff`/`outoff`/`len` are symbolic, the files resolve to one
shared vnode (so the same-file path runs), the VFS tail (`fget`, the offset
locking, the range lock, `vn_copy_file_range`) is stubbed, and the
range-lock stub asserts its range is well formed.  Proven: the
`len <= SSIZE_MAX` clamp together with the non-negative offset checks keep
`inoff + len` and `outoff + len` from overflowing the unsigned 64-bit lock
range -- `OFF_MAX + SSIZE_MAX` is `2^64 - 2`, which still fits.  The mutants
`cfr_ssize_clamp` (dropping the clamp) and `cfr_negoff` (dropping the
non-negative checks) are each caught by a wrapped (end < start) lock range.
This is the same offset-overflow class as the sendfile `nbytes > OFF_MAX`
fix (sendfile report #1); here the checks prevent it.  No bug found.

Harness `vfs/extattr_get.c`, for `sys_extattr_get_fd()`, same file as the
other extattr entries (`sys/kern/vfs_extattr.c`): the extattr_get_fd(2)
attribute-name copy-in.  `copyinstr()` fills a fixed
`attrname[EXTATTR_MAXNAMELEN + 1]` stack buffer bounded by
`sizeof(attrname)`; the harness proves the length passed matches the
buffer, so the name copy-in cannot overrun it.  `copyinstr` is modelled as
a bounds-checked endpoint write; the attribute fetch
(`kern_extattr_get_fd`, the VFS/VOP tail) is stubbed, and the data copy-out
is in `VOP_GETEXTATTR`, out of scope.  The mutant `extattr_get_namelen`
(passing a length past the buffer) is caught by an out-of-bounds write.
No bug found.

## poll(2): what is proven

Harness `poll/poll.c`, for `kern_poll()`, `sys/kern/sys_generic.c`: the
poll(2) argument copy-in.  `nfds` pollfd structs are copied from userland
into a 32-entry stack buffer (`stackfds[32]`), or a `mallocarray()` buffer
when there are more; the buffer choice and the copy length must keep that
copy in bounds.  `nfds` is symbolic, bounded to straddle the stack/heap
threshold; `copyin`/`copyout` are modelled as bounds-checked endpoint writes
(the first and last byte of the range, O(1)), so an over-long copy into the
stack buffer is an out-of-bounds write CBMC catches without a per-byte loop.
The poll work (`kern_poll_kfds`) and the write-back (`pollout`) are stubbed
via `--replace-calls`; `mallocarray()` gives a buffer of the requested size.
Proven: the copy-in of `nfds` structs stays within the chosen buffer.  Two
mutants are caught: `poll_stackovf` (always using the stack buffer, so an
`nfds` past 32 overruns it) and `poll_copylen` (copying one pollfd too many).
No bug found.

Harness `poll/select.c`, for `kern_select()`, same file: the twin for the
select(2) fd_set copy-in.  The in/out/except sets are copied into the
256-byte stack buffer `s_selbits` or a `malloc()` buffer; each set's copy
length (`ncpubytes`, the caller's ABI width) must stay within the `ncpbytes`
the kernel laid out for it.  `nd` is symbolic across the threshold, and the
jobs cover the native (64-bit) and compat (32-bit) ABI widths; the select
work is stubbed and the buffer `malloc` goes through the harness hook.
Proven: each copy-in and copy-out stays within the chosen buffer.  Mutants
`select_stackovf` (forcing the stack buffer) and `select_copylen` (copying
the kernel width instead of the user ABI width) are caught by an
out-of-bounds access.  No bug found.

## ioctl(2): what is proven

Harness `ioctl/ioctl.c`, for `sys_ioctl()`, `sys/kern/sys_generic.c`: the
ioctl(2) argument copy-in every handler relies on.  The request encodes a
direction (in, out, void) and an argument size (`<sys/ioccom.h>`);
`sys_ioctl()` refuses an inconsistent encoding with `ENOTTY`, then gives the
handler a 128-byte stack buffer or a `malloc()` buffer, copied in from the
user or zeroed, and copies it out after a successful out request.  The
request is symbolic over all 32 bits, so every size up to `IOCPARM_MASK`
and every direction combination is covered.  `copyin`, `copyout` and
`bzero` are endpoint models that record the range they were given (O(1) at
any size); `kern_ioctl()` is replaced by a model of the handler that checks
what it receives.  Proven, natively and with the COMPAT_43/4/5 rules
GENERIC builds (`-DCOMPAT_FREEBSD5`): the handler is called only for a
request with a direction, void requests of size 0 or `sizeof(int)`, in and
out requests of size > 0 (but the compat size-0 in request, whose argument
is then the user's pointer value); the buffer holds the request's size and
is copied in whole (in) or zeroed whole (out only, so no stale kernel stack
reaches the handler or the user); an int argument holds the user's value;
a successful out argument is copied out whole from the handler's buffer;
the `malloc()` buffer, and only it, is freed.  Eleven mutants, one per
property, are caught (`run.sh ioctl`, 27 s).  The `size > IOCPARM_MAX` test
is redundant (`IOCPARM_LEN()` is at most `IOCPARM_MASK`, one less), so it
has no mutant.  Not covered: the handlers themselves (`fo_ioctl` and the
`kern_ioctl()` FIO* cases).  No bug found.

## cpuset_getaffinity(2) and cpuset_setaffinity(2): what is proven

Harness `cpuset/affinity.c`, for `user_cpuset_getaffinity()` and
`user_cpuset_setaffinity()`, `sys/kern/kern_cpuset.c`: how a user mask of
any size (`cpusetsize`) meets the kernel's `cpuset_t`.  `cpusetsize` is
symbolic from 0 to 9 bytes past `sizeof(cpuset_t)`, and the user buffer is
an object of exactly that size with symbolic contents, so a user access
past it is a fault (`subyte`/`fubyte` return -1 there).  The copy callbacks
are the harness's, byte by byte.  getaffinity runs the real
`kern_cpuset_getaffinity()` at `CPU_LEVEL_WHICH` (or an invalid level) on a
`CPU_WHICH_CPUSET` set of symbolic mask and a `CPU_WHICH_DOMAIN` of symbolic
id, with `cpuset_which()`, `cpuset_rel()` and the capability check
modelled; the ROOT and CPUSET levels walk the set tree and are not run.
setaffinity's `kern_cpuset_setaffinity()` is replaced by a model checking
the mask it gets.  Proven, against cpuset_getaffinity(2): getaffinity fails
with `ERANGE` exactly when a CPU of the mask lies past the user's buffer;
on success the user's `cpusetsize` bytes are the mask, then zeros;
setaffinity "tolerates masks of any size", refuses a set byte past the
kernel's mask with `EINVAL` before any work, and otherwise hands the kernel
the user's bytes, then zeros; neither faults on a valid buffer, writes or
reads past it, and the kernel mask buffer is freed.  Ten mutants are caught.

The jobs define `SMP`: without it `MAXCPU` is 1 and `cpuset_t` a single
word, which leaves the multi-word `CPU_FLS()` untested.  They run with
`MAXCPU=128` (two words, 12 s); GENERIC's 1024 (16 words) is the same code
and proves too, setaffinity in seconds, getaffinity in 15 min and 10 GB
(`SLOW=1`, `getaffinity_generic`).  Not covered: the man page's `EINVAL`
for a set bit of a CPU that does not exist inside `cpuset_t`; that check
is `CPU_SUBSET()` against the root set in `cpuset_modify()`, past the
model.  No bug found.

## cpuset_getdomain(2) and cpuset_setdomain(2): what is proven

Harness `cpuset/domain.c`, for `kern_cpuset_getdomain()` and
`kern_cpuset_setdomain()`, same file, on `affinity.c`'s models: the
`domainsetsize` range, the mask and policy copy-out, and
`domainset_populate()`'s checks of the user's mask and policy.
`domainsetsize` is symbolic from 0 to 8 bytes past the largest accepted
(`DOMAINSET_MAXSIZE / NBBY`, 32); `domainset_t` is 8 bytes (`MAXMEMDOM` 8).
getdomain reads a set whose domain set has a symbolic mask and policy (a
PREFER one with its preferred domain in range, as the kernel builds them).
setdomain runs the real `domainset_populate()` against a symbolic
`all_domains`; `cpuset_modify_domain()` is a model checking the domain it
gets, and `domainset_empty_vm()` finds no empty VM domain.  Proven: both
fail with `ERANGE` exactly for a size "preposterously large or smaller than
the kernel set size" (ERRORS); getdomain's user bytes are the domain mask
(a PREFER set reported as its preferred domain alone), then zeros, and the
policy is the set's; setdomain refuses with `EINVAL` an invalid policy, a
set byte past the kernel's mask, a domain not in `all_domains`, or a
PREFER mask of more than one domain, with `EDEADLK` an empty mask, and
otherwise updates the set with the user's mask and policy (PREFER: that
one domain preferred, all domains as fallback); the kernel mask is freed.
Fourteen mutants are caught (`run.sh cpuset`, with affinity, 75 s).  No bug.

Open question (`run.sh` question `setdomain_small`): the DESCRIPTION of
cpuset_getdomain(2) says calls to `cpuset_setdomain` "tolerate small sets
with no restrictions", but `kern_cpuset_setdomain()` returns `ERANGE` for a
`domainsetsize` below `sizeof(domainset_t)`, as the page's own ERRORS
says.  The sentence was copied in 2018 from cpuset_getaffinity(2), where it
was already wrong (`kern_cpuset_setaffinity()` returned `ERANGE` for a short
set until f35093f8d6d8 made it tolerant).  Also undocumented there:
`DOMAINSET_POLICY_INTERLEAVE`, which setdomain accepts (domainset(9) has it).

## kenv(2): what is proven

Harness `kenv/kenv.c`, for `sys_kenv()` and `kenv_dump()`,
`sys/kern/kern_environment.c`: the `KENV_DUMP` and `KENV_GET` copy-out to a
user buffer of `len` bytes.  The dynamic environment is 3 strings of up to 3
symbolic characters; `len` is any `int`, the user buffer `len` bytes (or a
real buffer for a `len <= 0`, which nothing may be written to).  `copyout`
copies byte by byte and records its arguments; `kenv_read_allowed()` may
refuse; `kern_getenv()` returns a symbolic value or NULL.  Proven:
`KENV_DUMP` gives the user the first `min(len, needed)` bytes of the
NUL-separated environment, never more than `len`, nothing for a NULL value
or a `len <= 0`; the kernel buffer stays within it and within the clamp;
the call returns the size needed when the environment does not all fit, 0
when it does; `KENV_GET` copies and returns `min(strlen(value) + 1, len)`
bytes for a `len >= 0`, and releases the value; the name copy-in stays in
its buffer; every buffer is freed.  Ten mutants are caught (`run.sh kenv`,
under a minute).  No bug.

Open question (`run.sh` question `kenv_dump_return`): RETURN VALUES says
`KENV_DUMP` returns "the number of bytes copied into value", but
`kenv_dump()` returns 0 when everything fits and the size needed when it
does not (`td->td_retval[0] = ((done == needed) ? 0 : needed)`).
kenv(1)'s `kdumpenv()` relies on that (it retries while the return exceeds
its buffer), and 06afcd9d10d8 (2004) chose it, so the page is the likely
side to fix.  Not covered: a negative `len` for `KENV_GET`.  `len > u_len`
compares a `size_t` with an `int`, so a negative `len` becomes huge, and the
whole value (`strlen + 1` bytes) is copied out.  That is the user's own
memory, checked by `copyout()`, so it is no kernel bug, but such a `len` is
not refused.

## uuidgen(2): what is proven

Harnesses `uuid/uuid.c` and `uuid/uuid_sys.c`, for `kern_uuidgen()` and
`sys_uuidgen()`, `sys/kern/kern_uuid.c`.  Two `kern_uuidgen()` calls of up
to 3 UUIDs each run from any generator state (`uuid_last`, and
`uuid_ether[0]` empty, random or a MAC address), with the clock
(`uuid_time()`, modelled) any 60-bit time that does not wrap within a call,
going backwards included, but 0.  Proven, against uuidgen(2) and RFC 4122
4.1-4.2 and 4.5: each UUID is version 1, variant 10b, with the node of
`uuid_ether[0]`, a multicast one when it is random; the UUIDs of one call
have consecutive timestamps (the man page's "dense" set); no UUID of the
second call equals one of the first, whatever the clock did between them.
`sys_uuidgen()`, with `kern_uuidgen()` modelled (its 2048-iteration loop ran
out of memory at 45 GB): a count below 1 or above 2048 is `EINVAL`;
otherwise a buffer of exactly `count` UUIDs is filled, all copied out, and
freed.  Twelve mutants are caught (`run.sh uuid`, seconds).  No bug.

The clock is never 0: `uuid_last.time.ll == 0` doubles as "nothing
generated yet", so a call at time 0 for one UUID leaves it 0, and the next
call draws a new random clock sequence, which may repeat the first UUID.
CBMC found that trace.  Time 0 is 1582-10-15 00:00:00 exactly (or the
60-bit wrap, in the year 5236), so it is an assumption, not a bug.  Not
covered: more than two calls; with a clock that keeps going back, the
14-bit sequence wraps after 16384 calls.

Open question (`run.sh` question `uuidgen_node`): uuidgen(2) says that
without a MAC address "a random multicast address is generated for each
invocation of the system call", which "will also force a new random clock
sequence".  Since ef1f916971dc (2013) `uuid_node()` makes the random node
once and keeps it, so later calls take the time-based sequence.

## Unix socket SCM_RIGHTS: what is proven

Harness `unp/unp.c`, for `unp_internalize()` and `unp_externalize()`,
`sys/kern/uipc_usrreq.c`, against unix.4: the conversion of a sender's
file descriptors into file references and their installation in the
receiver's descriptor table, which `sendmsg(2)` and `recvmsg(2)` drive.
The descriptor table, the control mbufs and the file garbage collector
are modelled; the files passed are regular files, not sockets, so no
unpcb message count is touched.  On a SCM_RIGHTS message of 0, 1 or 2
descriptors, each slot open or not, passable or not, shared between
slots or held elsewhere:

- `unp_internalize()`: every descriptor is checked, and the first that
  is missing (EBADF) or not passable (EOPNOTSUPP) rejects the whole
  message; each file accepted is held once and internalized once; on any
  error every reference taken is rolled back and every allocation freed;
  the total of all files' reference counts is the baseline plus the
  references the message now holds, none lost or leaked.
- `unp_externalize()`: a descriptor is allocated and the file installed
  for each (its reference handed to the table), or, when the receiver
  does not want them or has cleared SO_PASSRIGHTS, or descriptor
  allocation fails (EMFILE), every file's message reference is released
  once; the message keeps no reference and its filedescent array is
  freed in every case.

No bug found.  Not covered: files that are themselves Unix sockets (the
`unp_msgcount` cycle the garbage collector walks), a message split over
several mbufs, SCM_CREDS content, and a descriptor array of more than
two (NFDS=3 internalize proves but at ~40G, through the real
`sbcreatecontrol()` and `filecaps_copy()`).  goto-cc cannot evaluate the
`_Static_assert()`s on constant arrays: they are compiled out.

## tcp_dooptions(): what is proven

Harness `tcp/tcp.c`, for `tcp_dooptions()`, `sys/netinet/tcp_input.c`,
against RFC 9293 3.1 (option format), RFC 7323 (window scale,
timestamps) and RFC 2018 (SACK): the parser of a TCP segment's options,
driven straight off the wire by any remote peer.  The callers pass
`cnt = (th_off << 2) - sizeof(struct tcphdr)`, so 0 to 40 bytes, and
`cp` at that many peer-controlled bytes.  On option buffers of 2, 4, 10
and 18 bytes (the 18-byte SIGNATURE and a two-block SACK included; cnt=20
proves too), SYN or not, every byte free: no read outside the buffer;
each option accepted only at its exact length and only where RFC allows
(MSS and window scale and SACK-permitted and TFO on a SYN, SACK off a
SYN); each parsed value the option's bytes (MSS in network order, window
scale `min(byte, 14)`, the SACK block count `(optlen - 2) / 8`, the TFO
cookie length `optlen - 2`); and every saved pointer (SACK blocks, the
MD5 signature, the TFO cookie) within the buffer with the length its
flag claims.  No bug found.

The option count is a constant per job: a symbolic 0..40 option stream
ran past 40 minutes, a fixed length seconds to a couple of minutes.  Not
covered: the one-byte over-read a dropped `cnt < 2` guard would cause is
not modelled (the harness array is a fixed size, so a read at `cp[cnt]`
stays in bounds, where the kernel buffer is the segment's); the
`nsacks` count mutant is equivalent (a valid SACK optlen is `2 + 8k`, so
`(optlen - 2) / 8` and `optlen / 8` are both `k`).

## tcp_sack_doack(): what is proven (partial)

Harness `tcp/sack.c`, for `tcp_sack_doack()`, `sys/netinet/tcp_sack.c`,
against RFC 2018: the peer's SACK blocks parsed from an option into the
retransmission scoreboard (a list of holes).  This function is large and
stateful, and the scoreboard sweep walks a doubly-linked hole list with
two crossing cursors; the symbolic version runs out of memory (over 50G).
So the proof is **partial**: the sequence space is a concrete constant per
job (GEO), and two geometries are proven, each with its accounting
checked (the returned status, `hole_bytes`, and `sacked_bytes`):

- GEO 0 - a pure cumulative ack with no SACK block: nothing sacked, the
  scoreboard untouched, `SACK_NOCHANGE`.
- GEO 2 - a peer block trimming a hole's front: the block accepted, the
  hole's start advanced, `hole_bytes` and `sacked_bytes` reduced by the
  acked amount, `SACK_CHANGE`.

Memory safety and every `KASSERT()` hold on both.  Mutants
(`sack_delivered`, `sack_holebytes`, `sack_movestart`) take the trim
accounting back.

Harness `tcp/sack_list.c`, for `tcp_update_sack_list()`, same file: the
receiver's SACK-block list maintenance, which merges a received range into
the ordered `sackblks[]` list, capped at `MAX_SACK_BLKS`.  A starting list
of 0..`MAX_SACK_BLKS` well-formed blocks (non-empty, ordered,
non-overlapping, above `rcv_nxt`) and a received range are
nondeterministic.  Proven, over the whole `SEQ_LEQ(rcv_start, rcv_end)`
range the function's `KASSERT` permits: after the call `rcv_numsacks` stays
within `MAX_SACK_BLKS` and no `sackblks[]` write runs past the array.  The
mutant `sack_list_cap`, dropping the cap, is caught by the count
overflowing.

This found a latent defect and its fix (this branch): the original cap sat
inside the `SEQ_LT(rcv_start, rcv_end)` branch, so on a *zero-length* range
(`rcv_start == rcv_end`) that keeps a DSACK block it was skipped while
`num_head` could still become 1 -- leaving `rcv_numsacks == MAX_SACK_BLKS +
1` and writing one block past `sackblks[]`.  No in-tree caller passes a
zero-length range (all pass `todrop`/`save_tlen > 0` or an existing block's
start..end), so it was not reachable; the fix moves the cap to after
`num_head` is set (`num_head + num_saved > MAX_SACK_BLKS`), so the bound
holds for every input, which this proof then confirms over the full range.

Harness `tcp/dsack_list.c`, for `tcp_update_dsack_list()`, same file: the
receiver's DSACK-block list maintenance, the companion to
`tcp_update_sack_list()`.  Same `sackblks[]`/`MAX_SACK_BLKS` bound.  Proven,
for any starting list and received range: `rcv_numsacks` stays within
`MAX_SACK_BLKS` and no `sackblks[]` write runs past the array.  Unlike its
sibling, this caps inside the saved-block loop's condition
(`n < MAX_SACK_BLKS`), so the bound holds for every input, including the
edge cases that break the other; the mutant `dsack_list_cap`, dropping that
condition, is caught by a `saved_blks[]` out-of-bounds write.  No bug found.

Harness `tcp/addoptions.c`, for `tcp_addoptions()`, `sys/netinet/tcp_output.c`:
the TCP option writer, the complement to `tcp_dooptions()`.  It assembles
the requested options (MSS, window scale, SACK-permitted, timestamp,
signature, SACK blocks, TFO cookie) into the fixed `TCP_MAXOLEN`-byte option
area, NOP-padding for alignment, and returns the length.  The option area is
a CBMC object of exactly `TCP_MAXOLEN` bytes, so a write past it is an
out-of-bounds write.  The requested option set and the attacker-influenced
counts (`to_nsacks <= TCP_MAX_SACK`, `to_tfo_len`) are nondeterministic.
Proven: every write stays within the option area and the returned length is
at most `TCP_MAXOLEN`, for any option combination.  The mutant
`addopt_sackclamp`, dropping the SACK-block count clamp to the remaining
room, is caught by an out-of-bounds write.  No bug found.

Not covered, for want of memory on this host: the whole-hole-removal,
back-trim, hole-split and new-hole-at-tail geometries (the sweep walks
more holes/blocks than fits), and the fully symbolic sequence space.  The
security-relevant property a remote peer can push on - that the SACK
block count cannot overflow `sack_blocks[TCP_MAX_SACK + 1]` - is bounded
separately by the `tcp_dooptions()` proof, which holds `to_nsacks <= 4`.
No bug found.

## read(2)/readv(2): what is proven

Harness `read/read.c`, for `copyinuio()`, `sys/kern/subr_uio.c`: the
iovec array copy-in shared by `readv(2)`, `writev(2)`, `preadv(2)` and
`pwritev(2)`.  A user `iovcnt` and up to `NIOV` iovecs of nondeterministic
length, against the readv(2) contract:

- `iovcnt` past `UIO_MAXIOV` is refused with `EINVAL` and no `uio`.
- a faulting copyin of the iovec array is propagated with no `uio`.
- each iovec length is checked so the running total never passes
  `IOSIZE_MAX`; on overflow the call fails with `EINVAL` and no `uio`.
- on success the `uio`'s `uio_resid` is the exact sum of the lengths and
  `uio_iovcnt` is the requested count.

The success path is where the arithmetic matters: a 64-bit running sum of
attacker-chosen lengths that must not wrap.  Mutants `copyinuio_overflow`,
`copyinuio_overflow2`, `copyinuio_resid` and `copyinuio_iovcnt` take the
overflow guard, the total and the iovcnt back.

Not covered: the `UIO_MAXIOV` cap itself (reaching it needs `iovcnt >
1024`, past the modelled iovec array of `NIOV`), and the single `M_IOV`
allocation's free on the fault path (not observable in the malloc model).
No bug found.

Harness `read/copyiniov.c`, for `copyiniov()`, same file: the lower-level
helper that copies a user iovec array into a freshly allocated kernel
array, behind `readv(2)`/`writev(2)` and the `sendmsg`/`recvmsg` iovec
handling.  The `M_IOV` buffer is a CBMC object of exactly `iovlen` bytes,
so the copyin is bounds-checked against it.  Proven: a count past
`UIO_MAXIOV` is refused with no array; an accepted count has `iovcnt *
sizeof(struct iovec)` not overflow (`iovlen` equals the size_t product) and
the copyin fills a buffer that holds it; a fault frees the array and yields
`NULL`.  The mutant `copyiniov_cap`, dropping the `UIO_MAXIOV` cap, is
caught by an out-of-bounds copy.  `iovcnt` is a constant per job sweeping
across the cap (`0`, `2`, `UIO_MAXIOV`, one past).  (This is the cap the
`copyinuio` proof above could not reach through its modelled array.)  No bug
found.

Harness `read/uiomove.c`, for `uiomove()` (through `uiomove_faultflag()`),
same file: the kernel's copy of `n` bytes between a kernel buffer and a user
iovec list, the workhorse behind `read(2)`, `write(2)` and most device and
socket I/O.  The loop copies `min(iov_len, remaining n)` bytes per iovec,
advancing the kernel pointer and shrinking `n`.  The kernel buffer is an
`N`-byte object and each iovec points at its own object; the user path
(`UIO_USERSPACE`) drives the modelled `copyin()`/`copyout()`.  Proven: every
copy stays within the `N`-byte kernel buffer and the addressed iovec, and
`uio_resid` is drawn down by exactly the bytes moved.  The mutant
`uiomove_clamp`, dropping the `cnt > n` clamp, is caught by an out-of-bounds
write past the kernel buffer (and the residual check); `uiomove_advance`,
dropping the `n` decrement, likewise.  Geometry is a constant per job: an
exact fit, a second iovec clamped by the count, a skipped empty iovec, and an
iovec larger than `N`.  No bug found.

## sockargs() and getsockaddr(): what is proven

Harness `sockargs/sockargs.c`, for `sockargs()`, `sys/kern/uipc_syscalls.c`:
the copy-in of a socket name or control buffer into an mbuf, shared by
`sendto(2)`, `sendmsg(2)`, `bind(2)`, `connect(2)` and their kin.  A
`buflen` and a `type` of `MT_SONAME` or `MT_DATA`, against the contract:

- `buflen` past `MCLBYTES` is refused with `EMSGSIZE` and no mbuf.
- a faulting copyin is reported, with the mbuf freed and none handed back.
- on success the mbuf's `m_len` is `buflen`, exactly `buflen` bytes are
  copied into a data area that holds them, and for a name `sa_len` is the
  low byte of `buflen`.

The data area is a CBMC object of the exact size class `m_get2()` would
give (`MLEN`, else a `MCLBYTES` cluster), so the copyin's write is
bounds-checked against the real capacity: the mutant `sockargs_cap`, which
drops the `MCLBYTES` refusal, is caught by an out-of-bounds write, which
is what makes the cap load-bearing.  Mutants `sockargs_mlen` and
`sockargs_salen` take the length and the stored `sa_len` back.

`buflen` is a constant per job (the copyin is a byte loop; a symbolic
length runs out of memory): the jobs sweep the boundaries, an `MLEN` mbuf
(`0`, `MLEN`), a cluster (`MLEN+1`, `MCLBYTES`) and a length past the cap
(`MCLBYTES+1`).  Not covered: a name longer than 255, whose `sa_len`
truncates to one byte; the only in-tree caller passes control data, not a
name, so that path is dead.  No bug found.

Harness `sockargs/getsockaddr.c`, for `getsockaddr()`, same file: the
copy-in of a socket address for `bind(2)`, `connect(2)`, `sendto(2)` and
`sendmsg(2)`.  A `len`, against the contract:

- `len` past `SOCK_MAXADDRLEN` (255) is refused with `ENAMETOOLONG` and no
  name.
- `len` below the fixed header (`offsetof(struct sockaddr, sa_data[0])`)
  is refused with `EINVAL`.
- a faulting copyin is reported, with the buffer freed and no name.
- on success the name's `sa_len` is `len` (capped at 255, so no byte
  truncation here), `len` bytes copied into a buffer that holds them.

The `M_SONAME` buffer is a CBMC object of exactly `len` bytes, so dropping
the cap (`getsockaddr_cap`) is caught by an out-of-bounds copy.  Mutants
`getsockaddr_hdr` and `getsockaddr_salen` take the header check and the
`sa_len` stamp back.  `len` is a constant per job, the jobs sweeping below
the header, the header, the cap and one past it.  No bug found.

## setsockopt(2) and getsockopt(2): what is proven

Harness `setsockopt/sooptcopyin.c`, for `sooptcopyin()`,
`sys/kern/uipc_socket.c`: the copy-in of a socket option value, used by
`setsockopt(2)` through `sosetopt()` and by every protocol
`pr_ctloutput()`.  The user controls `sopt_valsize`, against a caller
buffer of `len` bytes and a minimum `minlen`:

- a `valsize` below `minlen` is refused with `EINVAL`, `sopt_valsize`
  untouched, no copy.
- a `valsize` above `len` is clamped to `len`, and `sopt_valsize` reports
  the clamped length.
- the copy is only ever `min(valsize, len)` bytes, into the caller's
  buffer, never past it; on the user path it is a copyin that may fault.

The caller's buffer is a CBMC object of exactly `len` bytes, so the clamp
is load-bearing: the mutant `sooptcopyin_clamp`, which drops it, is caught
by an out-of-bounds write of the over-long value.  Mutants
`sooptcopyin_min` and `sooptcopyin_report` take the minimum check and the
reported length back.  `valsize` is a constant per job (the copy is a byte
loop), the jobs sweeping an empty value, one short of the buffer, the
buffer, and one past it, with `minlen` symbolic in `[0, len]`.  No bug
found.

Harness `setsockopt/sooptcopyout.c`, for `sooptcopyout()`, same file: the
copy-out of an option value for `getsockopt(2)` through `sogetopt()` and
every `pr_ctloutput()`.  The caller hands a kernel buffer of `len` bytes;
the user controls `sopt_valsize`:

- the copy is only ever `min(len, sopt_valsize)` bytes, read from the
  kernel buffer, never past it (which would leak adjacent kernel memory to
  user space).
- `sopt_valsize` is set to what was copied.

The kernel buffer is a CBMC object of exactly `len` bytes, so the clamp is
the information-leak guard: the mutant `sooptcopyout_clamp`, which drops
the `min()`, is caught by an out-of-bounds read of the kernel buffer.  The
mutant `sooptcopyout_report` takes the reported length back.  No bug found.

Harness `setsockopt/sooptmcopy.c`, for `soopt_mcopyin()`, same file: the
copy of an option value from the user buffer (`sopt_val`, `sopt_valsize`
bytes) into an mbuf chain, on the IPv6
`pr_ctloutput()` path through `soopt_getm()`.  Each mbuf is copied in full
while the user buffer still has room (`sopt_valsize >= m_len`); the user
pointer advances by `m_len` and `sopt_valsize` shrinks by it.

- no copy runs past the user buffer or past any mbuf's storage.

The user buffer is a CBMC object of exactly `VALSIZE` bytes and each mbuf a
separate object, so a copy past either end is an out-of-bounds access.  The
room check is the guard: the mutant `mcopyin_guard`, which forces it true, is
caught by an out-of-bounds dereference of the user buffer once
`sopt_valsize` is exhausted.  The `soopt_mcopyout()` proofs were retired when
upstream removed the function (27dbfb9e7c5b).  `GEO` sweeps a
single mbuf, a two-mbuf chain, a chain with an empty mbuf, and an `MLEN`-full
mbuf; `VALSIZE` is sized to cover the chain, as `soopt_getm()` allocates.  No
bug found.

## execve(2): what is proven

Harness `exec/exec_args.c`, for the argument-string accounting of
`execve(2)`, `sys/kern/kern_exec.c`: `exec_args_add_arg()` and
`exec_args_add_env()` (through `exec_args_add_str()`) each copy one user
string into the string buffer against a running budget (`stringspace`) and
advance the end pointer.  `NADD` successive appends, a prefix of them args
and the rest envs (the order the caller uses), each string of any length,
against the contract:

- the budget never underflows and never grows past its start.
- the end pointer stays inside the buffer and tracks the consumed budget
  (`endp - begin_argv == start - stringspace`).
- a string that does not fit the budget is refused with `E2BIG` (a fault
  with its own error).

The buffer is a CBMC object of exactly the budget, so the accounting is
load-bearing: the mutant `exec_args_charge`, which drops the budget
decrement, is caught by an out-of-bounds write (the next copy is handed
the whole budget again).  Mutants `exec_args_endp` and `exec_args_e2big`
take the pointer advance and the error mapping back.  The budget is a
small constant per job (the accounting is integer reasoning, the same at
any size; the real `ARG_MAX` of 256K would need a 256K symbolic buffer
that runs the solver out of memory).  `copyinstr()` is modelled to return
a length no greater than the room it was given, as `copyinstr(9)`
guarantees.  No bug found.

## recvmsg(2): what is proven

Harness `recvmsg/recvmsg.c`, for the control-message copy-out of
`recvmsg(2)`, `sys/kern/uipc_syscalls.c`: `kern_recvit()` takes a chain of
control mbufs from `soreceive()` and copies them out to the user's
`msg_control` buffer one mbuf at a time while they fit, accumulating
`msg_controllen` and flagging `MSG_CTRUNC` when the chain does not fit.  A
chain of up to `NMBUF` mbufs of any length against a user buffer of `CLEN`
bytes, with the work before the loop modelled away (`getsock()` returns a
file, `soreceive()` the chain and no address, an empty iovec list):

- each mbuf is copied out only while it still fits, right after the
  previous one, and the copy never runs past the user buffer.
- `msg_controllen` is the exact number of bytes copied out.
- `MSG_CTRUNC` is set iff the chain did not all fit.

The user buffer is a CBMC object of exactly `CLEN` bytes, so the loop's
`len >= m->m_len` guard is load-bearing: the mutant `recvit_len`, which
drops the remaining-room decrement, is caught by an out-of-bounds write
past the user buffer.  Mutants `recvit_ctlbuf`, `recvit_report` and
`recvit_ctrunc` take the destination advance, the reported length and the
truncation flag back.  No bug found.

## TCP SYN cookie: what is proven

Harness `syncache/syncookie.c`, for the SYN cookie of
`sys/netinet/tcp_syncache.c`: `syncookie_generate()` packs a connection's
MSS, window scale and SACK state plus a MAC into the 32-bit initial
sequence number of a SYN-ACK, and `syncookie_expand()` unpacks the ACK the
peer echoes, checks the MAC and restores those values.  The pair must
round-trip:

- a cookie this host generated decodes to the same MSS table entry, the
  same window-scale table entry, and the same SACK flag.

The 3-bit `mss_idx` and `wscale_idx` index the eight-entry `tcp_sc_msstab`
and `tcp_sc_wstab`, so the decode is in bounds by construction, which CBMC
also checks.  `syncookie_mac()` (SIPHASH, a byte loop) is replaced by a
deterministic, multiplier-free model: the round-trip then turns only on
the kernel's own bit packing, which is what is proven, and the SAT back
end stays fast.  Mutants `syncookie_mss`, `syncookie_wscale` and
`syncookie_sack` take the index packing and the SACK flag back.  The MSS
and window scale are constants per job (the encode walks the index
tables), the jobs sweeping the table boundaries.  Not proven here: that a
forged ACK is rejected, which rests on the MAC's collision resistance, not
on this code's packing.  No bug found.

## m_copydata(): what is proven

Harness `mbuf/m_copydata.c`, for `m_copydata()`, `sys/kern/uipc_mbuf.c`:
copy `len` bytes from offset `off` of an mbuf chain into a flat buffer,
called all over the stack to pull packet bytes out of a chain.  Under the
caller's contract (its `KASSERT`s: `off`, `len >= 0` and `off + len`
within the chain):

- the skip loop lands on the mbuf holding `off`, charging `off` against
  each mbuf it passes.
- each per-mbuf copy is `min(m_len - off, len)` bytes, read only within
  that mbuf's data, never past it.
- exactly `len` bytes are delivered to the destination.

Each mbuf's data is a CBMC object of exactly its `m_len`, so a read even
one byte past a mbuf is an out-of-bounds read: the mutant
`mcopydata_count`, which copies the whole remaining `len` from a shorter
mbuf, is caught that way, and `mcopydata_skip`, which stops charging `off`
against the skipped mbufs, is caught by the `off` underflow blowing up the
count (a `KASSERT`).  The chain geometry (per-mbuf lengths, `off`, `len`)
is a constant per job -- a symbolic chain's split combinatorics blow up --
the jobs sweeping a copy inside the first mbuf, one starting mid-mbuf, one
spanning three mbufs, an empty copy at a boundary, and an offset skipping
two mbufs.  The mapped path is proven; the `M_EXTPG` branch is not
reached.  No bug found.

Harness `mbuf/m_pulldown.c`, for `m_pulldown()`, `sys/kern/uipc_mbuf2.c`:
make `len` bytes starting at offset `off` contiguous in one mbuf, gathering
a head piece from the mbuf holding `off` and a tail piece from the next.
Used by every protocol that parses a header spanning mbufs.  Real `struct
mbuf`s, so the storage bounds and `M_TRAILINGSPACE`/`M_LEADINGSPACE` are the
kernel's; `m_dup1()` and `m_get()` go through the UMA model.  Proven: the
head and tail gather copies stay within each mbuf's storage, and on a
non-NULL return the result mbuf holds `len` contiguous bytes at the returned
offset (`offp + len <= m_len <= M_SIZE`).  The mutant `mpulldown_tlen`,
which takes one byte too few for the tail piece, is caught by the result
holding fewer than `len` contiguous bytes.  Geometry is a constant per job:
already contiguous, a chop at a non-zero offset, and a head+tail gather,
with `len <= MLEN` so the single-mbuf allocation path is taken (the cluster
path is the same logic at a larger size).  No bug found.

Harness `mbuf/m_copym.c`, for `m_copym()`, `sys/kern/uipc_mbuf.c`: copy
`len` bytes at offset `off` of a chain into a freshly allocated chain, used
all over the stack to duplicate a run of packet data.  This covers the plain
path (non-external, non-header): each new mbuf is filled with `min(len,
m_len - off)` bytes.  The source mbufs are real `struct mbuf`s, each a
separate object so an over-read is caught; the fresh mbufs come through the
UMA model.  Proven: each per-mbuf copy stays within the source and the fresh
mbuf, and on success the copied chain's lengths sum to `len`.  The mutant
`mcopym_minlen`, copying the whole remaining `len` from a shorter source
mbuf, is caught by an out-of-bounds read in a geometry placing the source at
the `MLEN` tail.  Geometry is a constant per job: a copy inside the first
mbuf, one starting mid-mbuf, a three-mbuf span, and the tail case.  The
`M_EXT` and `M_PKTHDR` branches are not covered.  No bug found.

Harness `mbuf/m_append.c`, for `m_append()`, same file: append `len` bytes
of `cp` to the end of a chain, used across the stack to grow a packet.  It
fills the last mbuf's trailing space first (up to `M_TRAILINGSPACE`), then
allocates fresh mbufs for the remainder, `min(MLEN, remainder)` bytes each.
The source is a `LEN`-byte object and each mbuf a separate object; fresh
mbufs come through the UMA model.  Proven: every copy stays within the source
buffer and the destination mbuf, the trailing fill never exceeds the last
mbuf's storage, and on success (return 1) the chain's lengths grew by exactly
`LEN`.  The mutant `mappend_space`, which drops the `space > remainder` cap on
the trailing fill, is caught by an out-of-bounds read of the source buffer
(the fill then copies the whole trailing space, far more than `LEN`).
Geometry is a constant per job: a fit in the trailing space, a spill to a
fresh mbuf, a full last mbuf, and a two-mbuf destination spilling off the end.
No bug found.

Harness `mbuf/m_apply.c`, for `m_apply()`, same file: run a caller function
`f` over `len` bytes of a chain starting `off` bytes in, used by the checksum
and crypto paths to walk a run of packet data in place.  It skips to the mbuf
holding byte `off`, then hands `f` each sub-run `[m_data + off, +min(m_len -
off, len))`.  The chain is real `struct mbuf`s, each a separate object; `f`
is pinned to the harness callback, which checks the run it is handed lies
within the mbuf.  Proven, over the plain (non-`M_EXTPG`) path: each sub-run
stays within its mbuf's data and the runs cover exactly `len` bytes.  The
mutant `mapply_min`, handing `f` the whole remaining `len` from a shorter
mbuf, is caught by an out-of-bounds read in a geometry placing the mbuf at
the `MLEN` tail.  Geometry is a constant per job: a run inside the first
mbuf, one starting mid-mbuf, a three-mbuf span, a run reaching the last byte,
and the tail case.  The `M_EXTPG` path is not covered.  No bug found.

Harness `mbuf/m_getptr.c`, for `m_getptr()`, same file: find the mbuf and
in-mbuf offset of byte position `loc` in a chain, used by IPsec and the
multicast code to locate a split point.  Callers index `mtod(m) + *off` right
after, so the contract that matters is that a non-NULL return hands back an
offset within the returned mbuf (`0 <= *off <= m_len`) that locates exactly
byte `loc`.  The chain is real `struct mbuf`s; `loc` is nondeterministic, so
every position is covered.  Proven: a non-NULL return's offset is within the
returned mbuf and its storage, a mid-chain return's offset is strictly within
the mbuf (`off == m_len`, one past the data, only at the end of the chain),
and the skipped lengths plus the offset equal `loc`.  The mutant
`mgetptr_bound`, loosening the in-mbuf test from `m_len > loc` to `>=`, is
caught by a mid-chain offset landing one past the mbuf's data.  Geometry is a
constant per job: one mbuf, two mbufs, and a chain with an empty mbuf to step
over.  No bug found.

Harness `mbuf/m_copyback.c`, for `m_copyback()`, same file: the writing
counterpart, which puts `len` bytes at `off` into a chain, grows a mbuf
into its trailing room, and allocates fresh mbufs when `off` or `len`
runs past the end.  The first mbuf is a real `struct mbuf`, so its storage
bounds and `M_TRAILINGSPACE` are the kernel's, and `m_get()` allocates any
further mbufs through the UMA model (which may fail).  Proven:

- every write stays inside a mbuf's storage.
- a mbuf grows only within its trailing room, so no `m_len` ever exceeds
  `M_SIZE(m)` -- which a later reader trusting `m_len` would turn into an
  overread.
- a failed allocation stops the walk without a write past the end.

The mutant `mcopyback_grow`, which caps the growth by a huge value instead
of `M_TRAILINGSPACE`, is caught by the `m_len <= M_SIZE` invariant, and
`mcopyback_count`, which writes the whole remaining `len` into a shorter
mbuf, by an out-of-bounds write; both bite in a geometry placing the write
at the `MLEN` tail so the trailing-room cap binds.  Geometry is a constant
per job (a write inside the mbuf, one growing it into trailing room, two
allocating past the end, and the tail case).  No bug found.

Harness `mbuf/m_pullup.c`, for `m_pullup()`, same file: rearrange a chain
so its first `len` bytes are contiguous in the head, gathering them from
the following mbufs.  Every protocol parser calls it then reads `len`
bytes from the head, so the contract is load-bearing.  The chain is real
`struct mbuf`s (heap allocated, so `m_pullup()`'s `m_free()` of a consumed
mbuf is valid), `m_get()` goes through the UMA model (which may fail), and
`m_freem()` is modelled.  Proven:

- the gather stays within the head mbuf's storage and within each source
  mbuf, and no `m_len` ever exceeds `M_SIZE(m)`.
- on a non-NULL return the head holds at least `len` contiguous bytes.
- a request past `MHLEN` on the allocate path fails cleanly (`NULL`).

The mutant `mpullup_early`, which takes the "already contiguous" shortcut
unconditionally, is caught by the head then holding fewer than `len`
bytes.  Geometry is a constant per job: a pull already contiguous, a
two-mbuf pull in place, a three-mbuf gather, and a `> MHLEN` request.  The
free-space cap on the gather count is exercised by the proofs but not
mutation-checked: forcing the overshoot needs a head filled to the `MLEN`
tail, whose large-offset bounds check is too slow to run.  No bug found.

Harness `mbuf/m_split.c`, for `m_split()`, same file: split a chain in two
at byte offset `len0`, returning the tail.  This covers the plain path (no
`M_PKTHDR`, no external storage): the split mbuf's tail bytes are copied
into a fresh mbuf and the lengths divided.  Real `struct mbuf`s, so the
storage and the `M_ALIGN` placement are the kernel's.  Proven:

- the tail copy stays inside the split mbuf and the fresh mbuf.
- the split mbuf keeps exactly the bytes before the offset, the tail holds
  those after, and the two sum to the original (no byte lost or
  duplicated).
- no `m_len` exceeds its storage.

The mutants `msplit_remain` (tail one byte too long) and `msplit_mlen`
(split mbuf one byte too long) are caught by those exact-division
assertions.  Geometry is a constant per job: a split inside the first
mbuf, at a mbuf boundary (`remain == 0`), and inside a later mbuf.  The
`M_PKTHDR` and external-storage branches (`mb_dupcl`, the send-tag
reference, the recursive `remain > MHLEN` case) are a separate, heavier
proof and not covered here.  No bug found.

## IPv4 options: what is proven

Harness `ip/ip_options.c`, for `ip_dooptions()`, `sys/netinet/ip_options.c`:
the IPv4 options parser run on every received packet that carries options.
It walks the option area, trusting each option's length byte and advancing
by it, and for the record-route and timestamp options reads and writes at
an attacker-influenced pointer (`off`) into the option area.  The packet
is a `struct ip` followed by `OPTLEN` nondeterministic option bytes in one
object, so every `cp[...]` read and every `memcpy(cp + off, ...)` write is
bounds-checked against it:

- a length byte that would step the walk past the option area, and a
  record-route or timestamp pointer that would index past it, are refused
  by the loop's length and pointer checks.
- every option access stays within the option area, whatever opcodes,
  lengths and pointers the bytes encode.

The mutants `ip_optlen` (dropping the `optlen > cnt` check) and `ip_rroff`
(dropping the record-route pointer bound) are each caught by an
out-of-bounds write.  The interface, route and ICMP helpers the opcodes
reach are modelled; the route lookup returns a `struct in_ifaddr` as the
real nhop guarantees (a modelling gap there first showed a spurious
overread, since fixed).  `OPTLEN` is a constant per job (a symbolic length
ran the parser past the time budget); the jobs sweep the minimum and sizes
reaching the record-route and timestamp opcodes, up to 12 bytes -- the
full 40-byte area is too slow and adds no opcode.  No bug found.

Harness `ip/ip_fragment.c`, for `ip_fragment()`, `sys/netinet/ip_output.c`:
split an IPv4 packet too large for the outgoing MTU into fragments.  The
fragments it builds are collected off the original's `m_nextpkt` chain and
their `(ip_off, ip_len)` checked.  Proven: the fragments tile `[hlen,
ip_len)` exactly -- contiguous 8-byte-aligned offsets, each payload at most
the MTU payload, the More-Fragments bit set on every fragment but the last,
and together covering the whole payload.  The per-fragment mbuf helpers
(`m_gethdr` via the UMA model, `m_dup_pkthdr`, `m_copym`, `in_cksum`,
`ip_optcopy`) are modelled; the packet carries no options (`hlen = 20`) and
no delayed checksum.  The mutant `ip_fragment_last`, dropping the trim of
the final fragment to the remainder, is caught by the coverage check (an
over-long last fragment, with a spurious MF bit, breaks the tiling).
`ip_len` and `mtu` are constants per job (a symbolic length makes the
fragment loop unbounded); the jobs sweep an exact multiple of the fragment
payload, a remainder, and a two-fragment split.  No bug found.

Harness `ip/ip_optcopy.c`, for `ip_optcopy()`, same file: copy the "copied"
IP options from one header to another when building fragments (the real
copier the `ip_fragment` proof modelled away).  It walks the source options
and `bcopy()`s each `IPOPT_COPIED` one into the destination option area, then
pads to a 4-byte boundary.  Each header owns exactly `MAX_IPOPTLEN` option
bytes as a CBMC object, so a read or write past the area is an out-of-bounds
access.  Proven, for a well-formed source layout (as `ip_dooptions` leaves
it): every source read and destination write stays within the option area,
and the returned length is at most `MAX_IPOPTLEN`.  The mutant
`ip_optcopy_len`, copying one byte more than the option length, is caught by
an out-of-bounds write.  The source option length is a constant per job (4,
8, 40); the option data stays nondeterministic.  No bug found.

Harness `ip/icmp_input.c`, for `icmp_input()`, `sys/netinet/ip_icmp.c`: the
checks and actions on an ICMP message a peer sends (RFC 792).  The datagram
(an IP header without options and the message, every byte free) is one
mbuf whose bytes are an object of exactly `ip_len` bytes, so a read past
the message is a read out of bounds.  The message length is a constant per
job (4, 8, 16, 28, 36, 44); the sysctls that select the paths are free.
Proven:

- no read or write outside the message, on any path.
- an error (unreachable, time exceeded, parameter problem) reaches the
  protocol's ctlinput only with the quoted IP header (`ip_hl` at least 5)
  and 8 bytes of its payload in the message, contiguous to
  `ICMP_ADVLENPREF`, as the function's comment promises.
- the mbuf is consumed once; a message shorter than `ICMP_MINLEN` is
  dropped.

Eight mutants (`icmp_*` in run.sh) are caught.  `icmp_reflect()`, the
redirect gateway check, the rate limit, `rip_input()`, the routing calls
and the checksum are modelled.  Not covered: outer IP options
(`ip_stripoptions()` modelled for none), a chain that needs pulling up,
lengths 20 to 27 (cbmc bounds-checks the whole 20-byte `icmp_dun` union at
the timestamp reply's writes, a false alarm: the `ICMP_TSLEN` check keeps
them in the message), and the mask reply for 12 to 27 (the same).

One fix: with `net.inet.icmp.log_redirect` set, a redirect was logged
before its length was checked, reading the quoted `ip_dst` (offset 24) past
a message of 8 to 27 bytes.  It is logged now only when the message holds
the quoted header (`ICMP_ADVLENMIN`); the mutant `icmp_log` takes the fix
back.

| # | Bug | Fix | Status |
|---|---|---|---|
| 2 | `icmp_input()` reads past a short redirect to log it | [29267b0215ef](https://github.com/ocochard/freebsd-src/commit/29267b0215ef) | ready |

Report: [reports/net.md](reports/net.md).

Harness `ip/ip_reass.c`, for `ip_reass()`, `sys/netinet/ip_reass.c`: the
reassembly of a peer's IPv4 fragments (RFC 791).  Unlike IPv6, an overlap
is resolved by trimming: the new fragment's front against its
predecessor, each successor's front against the new one, or a covered
successor freed.  One fragment, its offset (0 to 64, a multiple of 8),
length (0 to 40) and MF bit symbolic, with offset or MF set as
`ip_input()` guarantees, goes into a queue of a concrete geometry per job:
none, `[0,16)` MF, `[0,16)` MF with `[32,48)` last, `[16,32)` MF, `[16,20)`
last.  Each fragment's payload is a typed object, so where an mbuf's data
starts in it, plus the offset the fragment was sent at, is the datagram
offset of its first byte.  Proven:

- a fragment of length 0, or with MF and a length not a multiple of 8, is
  dropped; so is one its predecessor covers, or one past the last
  fragment seen; the queue is left as it was.
- a queued fragment's `ip_off` and `ip_len` are where its data sits in the
  datagram and how much of it: every trim moves the header with the data,
  and stays within what the fragment carried; no trim empties a fragment.
- the queue stays sorted without overlap and covers exactly the bytes of
  the fragments accepted so far (checked byte by byte over `[0, 104)`).
- the datagram is handed up when the queue tiles `[0, next)` with MF clear
  on the last fragment, and only then: its pieces appended in order, each
  at its offset, `ip_len` the header plus `next`.
- `ipq_nfrags`, the global fragment count and the bucket count match the
  queue; every mbuf is queued, handed up or freed, once; every `ipq` is
  queued or freed, once.

Eighteen mutants, one per property (`reass_*` in run.sh), are caught.  No
bug found.  Models: the ipq zone by call replacement (it may fail, which
sends a first fragment through `ipq_reuse()`, here with no queue to
reuse), `m_adj()` as a front trim
of a one-mbuf fragment, `m_freem()`, `m_cat()` recording the order, the
callouts.  One hash bucket, by `V_ipq_hashsize` = 1: unlike `frag6.c`, the
bucket array is allocated, so no source edit is needed.  The five proofs
and the mutants run in under three minutes.  Not covered: ECN (Not-ECT
throughout), IP options, more than one queue, the 64 KB limit checks, the
per-packet fragment limit.  Observed, not a bug: `ipq_maxoff` is recorded
before the overlap and ECN checks, so a last fragment then dropped (only an
inconsistent or forged one can be covered by its predecessor) still fixes
the datagram's end, and the datagram can then only time out.

Harness `ip6/ip6_fragment.c`, for `ip6_fragment()`, `sys/netinet6/ip6_output.c`:
the IPv6 counterpart, splitting a packet into fragments of a given `fraglen`.
The fragments hang off the original's `m_nextpkt`; each fragment's
`ip6_frag` header (placed by the real, static `ip6_insertfraghdr()` in the
fragment mbuf's trailing space) and its `ip6_plen` are read back.  Proven:
the fragments tile `[hlen, tlen)` -- contiguous 8-byte-aligned offsets, each
payload at most `fraglen`, the More-Fragments bit set on every fragment but
the last and clear on the last, together covering the whole payload.  The
offset and MF bit are decoded exactly as `frag6_input()` does (mask the raw
offlg, then `ntohs`).  The per-fragment helpers (`m_gethdr` via the UMA
model, `m_dup_pkthdr`, `m_copym`, `m_cat`) are modelled.  The mutant
`ip6_fragment_last`, dropping the trim of the final fragment, is caught by
that fragment wrongly carrying the MF bit.  `tlen` and `fraglen` are
constants per job, the jobs sweeping an exact multiple and a remainder.  No
bug found.

## icmp6_notify_error(): a fix

Harness `ip6/icmp6_notify_error.c`, for `icmp6_notify_error()`,
`sys/netinet6/icmp6.c`: the walk of the extension headers an ICMPv6 error
quotes.  The chain is a cluster head and a plain mbuf split inside a type 0
routing header, so the routing branch's second `m_pullup()` relocates and
frees the head.  Proven: no read of the quoted headers touches a freed
mbuf.  `__m_pullup()` is modelled (its byte copy turned the cluster into a
symbolic array, 10^10 VCC terms; its copy is proven by the `mbuf/m_pullup.c`
jobs); the model keeps the free of the old head.  Slow (~15 min, 33G): one
job at a time under `SLOW=1`.

| # | Bug | Fix | Status |
|---|---|---|---|
| 1 | reading `rth->ip6r_nxt` after the second `m_pullup()` frees the head is a use-after-free | [c5a3d7922621](https://github.com/freebsd/freebsd-src/commit/c5a3d7922621) | committed upstream |

The mutant `icmp6_notify_uaf` drops the fix's re-derivation of `rth` after
the pullup and is caught by a read of the deallocated head.
Report: [reports/ip6.md](reports/ip6.md).

## sctp_validate_init_auth_params(): what is proven

Harness `sctp/init_auth.c`, for `sctp_validate_init_auth_params()`,
`sys/netinet/sctp_auth.c`: the walk of an INIT / INIT-ACK chunk's parameters
that checks the AUTH-related ones (RANDOM, HMAC list, chunk list, supported
extensions).  This runs before any association exists, so the parameters are
an unauthenticated peer's.  One parameter of type `PTYPE` and length `PLEN`
(both constant per job) sits in a `LEN`-byte packet, its content free;
`sctp_m_getptr`/`sctp_get_next_param` are the proven byte-copy, modelled as
the copy-into-the-caller-buffer case the length guards protect.  Proven: no
access outside the packet or the fixed stack buffers, the walk returns 0, -1
or -2, and a RANDOM parameter of the wrong length is rejected.  The jobs
sweep the four parameter types with the empty, one-entry and correct lengths.
Two mutants are caught: `init_random_len` (accepting a wrong-length RANDOM,
caught by the wrong-length-rejected property) and `init_advance` (not
advancing past a parameter, caught by the resulting infinite loop).  No bug
found.

Not covered: the over-long-parameter case of the `plen > sizeof(buffer)`
guards.  Those guards keep `sctp_m_getptr` from copying a parameter past a
260- or 512-byte stack buffer; a mutant removing one needs a parameter that
long, and the resulting ~260-byte symbolic copy plus the per-byte walk is
beyond CBMC here (no verdict in 28 minutes).  The proofs confirm the walk is
memory-safe for the parameter lengths they cover; the large-copy overflow is
left to review.

## ip6_nexthdr(): what is proven

Harness `ip6/nexthdr.c`, for `ip6_nexthdr()`, `sys/netinet6/ip6_input.c`:
read the extension or upper-layer header at an offset, report its Next
Header and return the offset just past it -- the skipper every IPv6
header-chain walk relies on.  The packet is one mbuf of exactly `LEN`
bytes, every byte free, so each `m_copydata` is bounds-checked; `PROTO`,
`OFF` and `LEN` are constant per job (fragment, AH, Hop-by-Hop fitting and
one byte short, encapsulated IPv6, and a terminal proto).  Proven: no read
outside the packet; the function returns -1 exactly when the fixed header
for the proto does not fit at the offset (or, for a fragment, it is not the
first fragment); and on success the returned offset is the offset plus that
header's size, the option/AH advance taken from the length byte as the code
does.  Three mutants (`nexthdr_fit`, dropping the fit check, caught by an
out-of-bounds read; `nexthdr_advance`, a wrong shift, caught by the wrong
returned offset; `nexthdr_frag_first`, dropping the non-first-fragment
check) are caught.  Hop-by-Hop stands for the Routing and Destination
cases, one shared switch arm.  No bug found.

## IPv6 option headers: what is proven

Harness `ip6/hopopts.c`, for `ip6_process_hopopts()` and
`ip6_unknown_opt()`, `sys/netinet6/ip6_input.c`, and harness `ip6/dest6.c`,
for `dest6_input()`, `sys/netinet6/dest6.c`: the option walks of the
Hop-by-Hop and Destination Options headers a peer sends (RFC 8200 sections
4.2 to 4.6, Router Alert RFC 2711).  The option bytes are free; the header
length is a constant per job, the two shortest (6 and 14 option bytes, 8
and 16 header bytes; the next takes minutes).  For dest6 the length byte
is free too, so a header longer than the mbuf sends `m_pullup()` to fail.
Proven:

- no read outside the option area, or the header.
- the mbuf consumed (freed or turned into an ICMPv6 error) exactly when
  the walk fails, otherwise handed back; dest6 returns the Next Header with
  the offset past the header.
- the outcome is that of a walk of the options as the RFC has it: Pad1 and
  PadN skipped; an unknown option acted on by its two top type bits (skip,
  discard, ICMPv6 Parameter Problem code 2 pointing at the option, the
  same unless the destination is multicast); in Hop-by-Hop, Jumbo refused,
  a Router Alert of length 2 reported and of another length an ICMPv6
  error at its length byte; an option the header has no room for dropped.

Eighteen mutants (`hop_*`, `dest6_*` in run.sh) are caught.  dest6 runs on
`ip6_unknown_opt()` modelled by what the hopopts proofs show of it.

One fix: `ip6_process_hopopts()` computed the ICMPv6 pointer as `erroff +
opt - opthead`, which forms `opt + 42`, a pointer past the option area,
before the subtraction brings it back: undefined in C, harmless as
compiled.  CBMC flags the pointer; `erroff + (opt - opthead)` computes the
same value.  The mutant `hop_ptr_ub` puts the old expression back.

| # | Bug | Fix | Status |
|---|---|---|---|
| 2 | `ip6_process_hopopts()` ICMPv6 pointer arithmetic past the option area | [7c3a9d63c24a](https://github.com/ocochard/freebsd-src/commit/7c3a9d63c24a) | ready (cleanup) |

Open question (`run.sh` question `hopopts_strict`): `dest6_input()` drops
an option whose data runs past the end of its header (`*(opt + 1) + 2 >
dstoptlen`); `ip6_process_hopopts()` has no such check, and accepts it for
PadN and skippable unknown options (counterexample, 6 option bytes: `01 02
46 85 01 46`, a PadN of 70 at the last 2 bytes).  Nothing is read past the
header either way; Linux drops it in both.  Report 3 in
[reports/ip6.md](reports/ip6.md).

## frag6_input(): what is proven

Harness `ip6/frag6.c`, for `frag6_input()`, `sys/netinet6/frag6.c`: the
reassembly of a peer's IPv6 fragments (RFC 8200 section 4.5).  One
fragment, its offset (0 to 64, a multiple of 8), length (0 to 40) and M bit
symbolic, goes into a queue of a concrete geometry per job: none, `[0,16)`
M, `[0,16)` M with `[32,48)` last, `[16,32)` last.  Proven:

- M set with a length not a multiple of 8, or an empty fragment: dropped;
  offset 0 with M clear (atomic, RFC 6946): handed up without its fragment
  header, the queue left alone.
- a fragment overlapping a queued one discards the whole datagram, every
  mbuf freed; an exact duplicate is dropped alone, the queue kept.
- otherwise it is queued, and the datagram is handed up exactly when the
  fragments tile `[0, P)` with M clear on the last, its payload length `P`.
- every queue stays sorted by offset without overlap, its `ip6q_nfrag` the
  list length; the bucket, packet and fragment counters match what is
  queued; every mbuf, `ip6q` and `ip6asfrag` is queued, handed up or freed,
  once.

Fifteen mutants, one per property (`frag6_*` in run.sh), are caught.  The
duplicate test in the block for the fragment after the new one is always
true (that fragment starts past the new one): an equivalent mutant, left
out.  Models: malloc/free by call replacement (kern.h's malloc hook cannot
fail an allocation: its NULL means "not mine"), `icmp6_error()` and
`m_freem()` free, `m_cat()` records, `m_adj()` and `m_demote_pkthdr()` do
nothing, `__m_pullup()` is not reached.  Not covered: ECN (Not-ECT
throughout), extension headers before the fragment header, a receive
interface (the ICMPv6 time-exceeded path of `frag6_freef()`), the 64 KB
limit checks, more than one queue.

What it took: the source is proven with its 1024 reassembly buckets cut to
one (run.sh seds `IP6REASS_NHASH_LOG2` to 0; the hash is modelled to return
0).  With the array cbmc folded no bucket field and explored every branch:
an empty queue took 82s of symbolic execution and a 17G formula, 1.7s with
one bucket.  A packet is a typed object (IPv6 header, fragment header,
payload) of fixed size, and `__m_pullup()` is defined: left undefined, its
result points anywhere and cbmc 6.11 stops in symbolic execution
(`l2_rename_rvalues case 'struct' not handled`).  The four proofs and the
mutants run in under a minute.  No bug found.  Observed, not a bug: a new
queue whose `ip6asfrag` allocation fails stays in the bucket empty until
`frag6_slowtimo()` expires it.

## TCP reassembly accounting: what is proven

Harness `tcp/reass.c`, for the reassembly helpers of
`sys/netinet/tcp_reass.c`: `tcp_reass_prepend()`, which splices a new
segment in front of a queued out-of-order segment and trims the overlap,
and `tcp_reass_append()`, which tacks one onto the end.  Each maintains a
queued segment's `(tqe_start, tqe_len)` over the TCP sequence space; a
wrong trim double-counts or loses bytes.  The sequence numbers and lengths
are symbolic, bounded so the trim arithmetic cannot wrap:

- after a prepend the segment starts at the new sequence and still ends
  where the two together reach -- the overlap is trimmed exactly once, so
  no byte of the sequence space is double-counted or lost.
- after an append the segment's length grew by exactly the appended length
  and its start is unchanged.

The mutants `reass_trimlen` (dropping the length trim) and `reass_overlap`
(trimming one byte too few) are caught by the end no longer being
preserved, and `reass_appendlen` by the length not growing fully.  `m_adj()`
is modelled (it only trims the mbuf, which the accounting does not read);
the per-CPU stat macros are compiled out.  No bug found.  (The IPv6
counterpart, `frag6_input()`, is proven as a whole function: see above.)

Harness `tcp/reass_fwd.c`, for `tcp_reass_merge_forward()`, same file: once
a segment `ent` is in the queue, this walks the segments after it and
coalesces every one `ent` overlaps forward -- freeing a segment `ent` fully
covers, trimming a partially overlapping one and merging it in.  This is
the multi-segment overlap resolution (the fragment-overlap bug class).  A
queue of `ent` plus a few successors of a concrete per-job geometry is
built (a symbolic queue's overlap combinatorics blow up):

- afterwards `ent` spans exactly up to the furthest merged end, the overlap
  trimmed exactly, so no sequence-space byte is double-counted or lost.
- no following segment still overlaps `ent`, and the queue stays sorted.

The mutant `reass_fwdtrim` (trimming one byte too few) and `reass_fwdconsume`
(not consuming a fully covered segment) are caught by `ent`'s span no longer
matching the expected merged end.  The geometries sweep a gap (no overlap),
a partial trim, a full consume, and two successors.  No bug found.

## sbcompress(): what is proven

Harness `sockbuf/sbcompress.c`, for `sbcompress()`,
`sys/kern/uipc_sockbuf.c`: appends an mbuf chain to a socket buffer's tail,
coalescing a small mbuf into the previous one's trailing space when it
fits, else linking it in.  Hit by every protocol's receive path.  The tail
and appended mbufs are real `struct mbuf`s, so the storage bounds and
`M_TRAILINGSPACE` are the kernel's; `sballoc()` runs for real.

- the coalesce copy stays within the tail mbuf's storage.
- `sb_ccc` grows by exactly the bytes appended, and the buffer's total
  walked matches `sb_ccc`: no byte lost or double-counted.

The mutant `sbcompress_room`, which drops the `m->m_len <=
M_TRAILINGSPACE(n)` guard, is caught by an out-of-bounds write (in a
geometry with the tail near `MLEN` so the trailing room is small), and
`sbcompress_ccc`, which skips the byte-count update, by `sb_ccc` not
matching.  Geometry is a constant per job: a coalescing appendee, a too-big
one (linked), and two appendees.  No bug found.

Harness `sockbuf/sbappendaddr.c`, for `sbappendaddr_locked()`, same file:
the datagram receive append used by UDP and Unix-domain datagram sockets.
It assembles a record of (sockaddr, optional data) and puts it on the
receive buffer if there is room.  The sockaddr-carrying mbuf is real, so
the address bcopy is bounds-checked against its storage; `sballoc()` and
the space check run for real.

- a record whose length exceeds the buffer's space is refused, leaving the
  byte count unchanged.
- an accepted record grows `sb_ccc` by exactly the address plus data
  length.
- the address copy stays within its mbuf.

The mutant `sbaddr_space`, which drops the `space > sbspace()` check, is
caught by an over-sized record being accepted past the high-water.  The
address and data lengths are a constant per job, bracketing the space bound:
a record that fits, one that just overflows, and one with no data.  No bug
found.

Harness `sockbuf/sbreserve.c`, for `sbreserve_locked_limit()`, same file:
the socket-buffer sizing behind `setsockopt(SO_RCVBUF/SO_SNDBUF)`.  A
requested byte count `cc` is capped against `BUF_MAX_ADJ(buf_max)` so that
`cc * sb_efficiency` cannot overflow, then the mbuf ceiling is set to
`min(cc * sb_efficiency, buf_max)`.  `cc` is a nondeterministic `u_long`
(the attacker-chosen value); `buf_max` is bounded by `SB_MAX`, the sysctl's
real ceiling, below where `BUF_MAX_ADJ`'s own `buf_max * MCLBYTES` would
overflow.  Proven: an accepted request has `cc` within the cap (so with
`--unsigned-overflow-check` the `cc * sb_efficiency` multiply does not
overflow), `sb_mbmax <= buf_max`, `sb_hiwat == cc`, and `sb_lowat <=
sb_hiwat`.  The mutant `sbreserve_cap`, which drops the cap, is caught by
`cc` no longer being within it.  `chgsbsize()` is modelled; `lim_cur()` is
reached only with a non-NULL thread, which the proof does not pass.  No bug
found.

Harness `sockbuf/sbcreatecontrol.c`, for `sbcreatecontrol()`, same file:
build a control-message (cmsg) mbuf of `size` payload bytes, used by the
socket layer to hand ancillary data (SCM_RIGHTS, SCM_CREDS, IPv6 options) to
`recvmsg(2)`.  It sizes the mbuf by `CMSG_SPACE(size)`, zeroes it, copies
`size` payload bytes in, and writes the cmsg header.  This covers the plain
path (`CMSG_SPACE(size) <= MLEN`), where the mbuf data area is a real MLEN
object.  Proven: the `CMSG_SPACE` zero and the `size`-byte payload copy stay
within the mbuf for a small payload (`sbctl_small`) and the largest that fits
MLEN (`sbctl_fit`).  The open question `sbctl_wrap` records a latent gap: for
a `size` where `_ALIGN(size)` overflows `u_int`, `CMSG_SPACE(size)` collapses
below MLEN and the mbuf is sized small, yet the payload `memcpy` still uses
the full `size`, writing past the mbuf.  No in-tree caller passes such a
`size` (the variable-size callers bound it to a packet or a control mbuf, or
pass `p == NULL` so the copy is skipped), so it is not reachable today;
`reports/socket.md` has
the analysis.

## mmap(2): what is proven

Harness `mmap/mmap_len.c`, for the length/offset validation of
`kern_mmap()`, `sys/vm/vm_mmap.c`: `mmap(2)` adds the page offset to the
requested length and rounds up to a page (`size = round_page(len +
pageoff)`), then guards the sum wrapping to zero (`if (len > size) return
ENOMEM`).  A wrapped `size` would map fewer pages than asked -- an overflow
bug class.  `len` and `pos` are nondeterministic, and the anonymous path is
driven; `vm_mmap_object()` is intercepted to observe the size handed to the
mapping.  Proven: if the request reaches the mapping, the size passed is at
least `len` and page-aligned, so a wrapped size never takes effect.  The
mutant `mmap_wrap`, dropping the `len > size` guard, is caught by the size
reaching the mapping being smaller than `len`.  No bug found.

Harness `mmap/mlock_len.c`, for the address/length validation of
`kern_mlock()`, same file: `mlock(2)` rounds `[addr, addr+len)` to pages and
guards the sum wrapping (`last < addr || end < addr`).  `addr` and `len` are
nondeterministic; `vm_map_wire()` is intercepted to observe the range.
Proven: the range reaching `vm_map_wire()` is always ordered (`end >=
start`) and page-aligned.  The mutant `mlock_wrap`, dropping the guard, is
caught by the range no longer being ordered.

This found a coverage gap: for `addr == 0` and a `len` in the last page of
the address space (e.g. `mlock(0, (size_t)-1)`), `round_page(addr + len)`
wraps to 0; the guard `end < addr` (0 < 0) misses it, `npages` becomes
`atop(0 - 0) == 0`, and `kern_mlock()` returns success having wired nothing
-- a silent no-op instead of locking or failing.  `kern_mmap()` catches the
equivalent wrap with an explicit `len > size` check; `kern_mlock()` has
none.  Not a memory-safety issue (the 0-length range is well-formed), a
contract violation; sent to the maintainers as a question.

## sysctl(2): what is proven

Harness `sysctl/old_user.c`, for `sysctl_old_user()`,
`sys/kern/kern_sysctl.c`: the copy-out helper every `sysctl(2)` read goes
through.  It copies a chunk of the result to the user buffer at the running
offset, clamped to the validated length, and accounts the total requested
in `oldidx`.  The user buffer is a CBMC object of exactly `validlen` bytes,
so a copy-out past it is an out-of-bounds write.  The chunk length, offset
and `validlen` are nondeterministic within a small bound.  Proven: the
copy-out stays within the validated buffer (`offset + len <= validlen`),
`oldidx` advances by the whole requested chunk length, and a non-empty
chunk that did not fully fit returns `ENOMEM`.  The mutant
`sysctl_old_clamp`, dropping the remaining-room clamp, is caught by an
out-of-bounds write past the user buffer.  No bug found.

Harness `sysctl/new_user.c`, for `sysctl_new_user()`, same file: the
copy-in helper every `sysctl(2)` write goes through, the companion to
`sysctl_old_user()`.  It reads a chunk of the user's `new` buffer at the
running offset into a kernel buffer, refusing `EINVAL` if the chunk does
not fit the remaining `new` length, and accounts it in `newidx`.  The user
buffer is a CBMC object of exactly `newlen` bytes.  Proven: a chunk past
the remaining length is refused with no read and `newidx` unchanged; an
accepted chunk's copy-in stays within the buffer (`offset + len <=
newlen`), and `newidx` advances by the chunk length, staying within
`newlen`.  The mutant `sysctl_new_fit`, dropping the remaining-length
check, is caught by an out-of-bounds read past the user buffer.  No bug
found.

## BPF program validation: what is proven

Harness `bpf/bpf_validate.c`, for `bpf_validate()`, `sys/net/bpf_filter.c`:
the check a classic-BPF program passes before `BIOCSETF` installs it and
`bpf_filter()` interprets it on every captured packet.  A program it accepts
must be safe to run: its jumps must stay within the instruction array (so the
interpreter's program counter never leaves it), its scratch-memory indices
must be `< BPF_MEMWORDS`, and it must end in a return.  The program is a
`LEN`-instruction CBMC object of nondeterministic fields, so `bpf_validate`'s
own reads of `f[i]` and `f[len - 1]` are bounds-checked.  Proven, for `LEN`
of one to four instructions: when the program is accepted every forward jump
target is a valid instruction index, every memory index is within
`BPF_MEMWORDS`, and the last instruction is a `BPF_RET`.  The mutant
`bpfval_jump`, loosening the jump bound by one (a target of `len - i - 1` is
let through), is caught by a jump that leaves the array; `bpfval_mem`,
dropping the memory-index check, by an index past `BPF_MEMWORDS`; and
`bpfval_ret`, dropping the trailing-return check, by an accepted program that
does not end in a return.  No bug found.

Harness `bpf/bpf_filter.c`, for `bpf_filter()`, same file: the interpreter
that `bpf_validate()` gates, run on every captured packet.  Its packet loads
(`BPF_LD` of a word, half or byte, by absolute or `X`-indexed offset) each
guard the access against `buflen` before reading `p[k]`; a wrong guard reads
past the packet and leaks adjacent memory into the accumulator.  The packet
is a `BUFLEN`-byte CBMC object, so an in-buffer load past it is an
out-of-bounds read.  A short program -- an `X` seed, the load under test, and
a return -- drives one load with a nondeterministic `X` and `k`; `buflen` is
non-zero, so the `m_xword`/`m_xhalf` mbuf fallback (taken only at `buflen ==
0`) is not the subject.  Proven, for each of the six loads (word/half/byte x
absolute/indexed): the read stays within the packet for any `X` and `k`,
including the unsigned `X + k` and `buflen - k` arithmetic the guards hinge
on.  The mutant `bpffilt_absw`, dropping the `k > buflen` clause of the
absolute-word guard, and `bpffilt_indb`, dropping the `X >= buflen - pc->k`
clause of the indexed-byte guard, are each caught by an out-of-bounds packet
read.  No bug found.

## SCTP AUTH parameters: what is proven

Harness `sctp/hmac_param.c`, for `sctp_verify_hmac_param()`,
`sys/netinet/sctp_auth.c`: the scan of a peer's HMAC-algorithm list, carried
in an INIT/INIT-ACK `SCTP_HMAC_LIST` parameter, for the mandatory SHA1.  The
caller derives `num_hmacs` from the parameter length `plen` as `(plen -
sizeof(*hmacs)) / sizeof(hmac_ids[0])`, then the scan reads `hmac_ids[0 ..
num_hmacs)`, which must stay within the `plen`-byte parameter buffer.  The
buffer is a `PLEN`-byte CBMC object; `PLEN` is a constant per job.  Proven,
for the smallest valid parameter (no ids), a few ids, and the full
`SCTP_PARAM_BUFFER_SIZE` buffer: the scan stays within the buffer.  The open
question `hmacparam_underflow` records the precondition the caller
establishes: `sctp_verify_auth_params()` breaks on `plen < sizeof(struct
sctp_paramhdr)` before computing `num_hmacs`, and since `sizeof(struct
sctp_paramhdr) == sizeof(*hmacs)`, `plen - sizeof(*hmacs)` never underflows;
a `plen` below that (which no caller passes) makes `num_hmacs` huge and the
scan runs off the buffer.  No bug found.

Harness `sctp/unpack_auth.c`, for `sctp_unpack_auth_chunks()`, same file:
unpack a peer's AUTH chunk-list parameter (from an INIT/INIT-ACK) into the
chklist bitmap, either a flat list of `num_chunks` bytes read one each or
(for `num_chunks > 32`) a fixed 32-byte bitfield.  The wire buffer is a CBMC
object of exactly the bytes the chosen form reads; the chklist is a real
`sctp_auth_chklist_t`.  Proven, for an empty list, a small flat list, the
32-byte boundary, and the bitfield form: every byte read stays within the
wire buffer, and every chunk type the unpack marks (through
`sctp_auth_add_chunk`, `list->chunks[chunk]` with a `uint8_t` index) indexes
the 256-entry array in bounds.  The mutant `unpackauth_over`, an off-by-one
in the flat-list loop bound, is caught by a read one byte past the wire
buffer.  `NUM_CHUNKS` is a constant per job.  No bug found.

Harness `sctp/pack_auth.c`, for `sctp_serialize_auth_chunks()` and
`sctp_pack_auth_chunks()`, same file: write the chklist bitmap out to a
caller buffer for an outgoing AUTH parameter.  `serialize` writes one byte
per set chunk (the caller gives room for up to 256); `pack` writes one byte
per set chunk when `num_chunks <= 32`, else a fixed 32-byte bitfield.  The
output buffer is a CBMC object of its contract size (256 for serialize, 32
for pack).  Proven: serialize's writes stay within the 256-byte buffer for
any bitmap; pack's writes stay within the 32-byte buffer, for a few set
chunks, the 32 boundary, and the bitfield case.  pack relies on the chklist
invariant `sctp_auth_add_chunk()` keeps (`num_chunks` == the set count): the
flat path is chosen by `num_chunks <= 32` and writes one byte per set chunk,
so the count must match.  The mutant `packauth_flat`, forcing the flat path
for a list with more than 32 set chunks, is caught by a write past the
32-byte buffer.  `NSET` (the set-chunk count) is a constant per job.  No bug
found.

Harness `sctp/add_hmacid.c`, for `sctp_auth_add_hmacid()`, same file: append
an HMAC algorithm id to the hmaclist, whose flexible `hmac[]` holds
`max_algo` entries.  The append writes `hmac[num_algo++]`, guarded by a full
check (`num_algo == max_algo`), so the write must stay within the `max_algo`
entries allocated.  The list is a CBMC object of exactly
`sizeof(sctp_hmaclist_t) + MAXALGO * sizeof(uint16_t)`; `num_algo` and the
existing ids are nondeterministic, so every fill level is covered.  Proven,
for the two-entry default (SHA1 + SHA256) and a deeper list: the append stays
within the `max_algo`-entry array.  The mutant `addhmac_full`, dropping the
full check, is caught by a write one past the array on a full list.
`MAXALGO` is a constant per job.  No bug found.

Harness `sctp/serialize_hmac.c`, for `sctp_serialize_hmaclist()`, same file:
write the local HMAC-id list out to a caller buffer for an outgoing
parameter.  It reads `hmac[0 .. num_algo)` and writes two bytes each.  The
read must stay within the `max_algo`-entry array and the write within the
`num_algo * 2` caller buffer.  The list and buffer are CBMC objects of
exactly their sizes; `num_algo` is nondeterministic.  Proven, for the
two-entry default and a deeper list: the reads stay within the array and the
writes within the buffer.  The open question `serhmac_noinv` records the list
invariant the reads rely on (`num_algo <= max_algo`, which
`sctp_auth_add_hmacid()` maintains): without it a `num_algo` past `max_algo`
reads and writes past the objects; no path produces such a list.  `MAXALGO`
is a constant per job.  No bug found.

Harness `sctp/asconf_addip.c`, for `sctp_process_asconf_add_ip()`,
`sys/netinet/sctp_asconf.c`: validate and act on one inbound ASCONF add-IP
parameter.  The parameter has been copied into a buffer of `aparam_length`
bytes; the function casts the inner address parameter to a fixed
`sctp_ipv4addr_param` / `sctp_ipv6addr_param` and reads the address out.  The
size checks (an `aparam_length` lower bound, `param_length + asconf-hdr ==
aparam_length`, and `param_length ==` the address-param size) must keep that
read within the buffer.  The parameter is a CBMC object of exactly `APLEN`
bytes; the address-add tail (`sctp_add_remote_addr` and the notify/timer/hb
calls) is stubbed via `--replace-calls`, so the proof is the
parse/validate/read core.  Proven, for the IPv4 (16-byte) and IPv6 (28-byte)
parameters: the address read stays within the buffer.  The mutant
`asconf_add4_sz`, dropping the `param_length ==
sizeof(struct sctp_ipv4addr_param)` check on a short (12-byte) parameter, is
caught by an out-of-bounds read of the buffer.  `PTYPE`/`APLEN` select the
parameter per job.  No bug found.

Harness `sctp/asconf_delset.c`, for `sctp_process_asconf_delete_ip()` and
`sctp_process_asconf_set_primary()`, same file: the other two of the ASCONF
add/delete/set-primary trio.  Each has the same validate-and-read-address
core as add-IP -- the same three size checks guarding the `sctp_ipv4addr_param`
/ `sctp_ipv6addr_param` cast read -- with a different act-on-it tail
(`sctp_del_remote_addr`, `sctp_set_primary_addr`, `sctp_cmpaddr`, the notify),
stubbed via `--replace-calls`; the address is pinned to a plain unicast value
so the flow reaches the stubbed tail rather than the error-response or
`nat_friendly` zero-address path.  Proven for both handlers, IPv4 and IPv6:
the address read stays within the `APLEN`-byte parameter.  The mutants
`asconf_del4_sz` and `asconf_setp4_sz`, each dropping the
`param_length == sizeof(struct sctp_ipv4addr_param)` check on a short
(12-byte) parameter, are caught by an out-of-bounds read.  No bug found.  The
copy that fills these buffers is `sctp_m_getptr`, proven below.

Harness `sctp/m_getptr.c`, for `sctp_m_getptr()`, `sys/netinet/sctputil.c`:
fetch `len` bytes at offset `off` of an mbuf chain, returning an in-place
pointer when the run is contiguous or copying it into the caller buffer when
it spans mbufs.  It is the copy behind every SCTP wire-parameter parse
(ASCONF, AUTH, INIT), so each per-mbuf copy must read within the mbuf and
write within the caller buffer.  The chain is real `struct mbuf`s, each a
separate object, and the caller buffer a `LEN`-byte object; the geometry and
`(off, len)` are concrete per job.  Proven, for a contiguous in-place fetch,
a two-mbuf span, a three-mbuf span, and a first mbuf at the `MLEN` tail: each
per-mbuf copy stays within the mbuf and the caller buffer.  The mutant
`sgetptr_min`, dropping the per-mbuf `min(SCTP_BUF_LEN(m) - off, len)` count,
is caught by a read past the mbuf at the tail geometry.  No bug found.  (This
is the copy lemma the ASCONF / AUTH parameter parsers rely on: they bound
`param_length` against their fixed buffer, then call `sctp_m_getptr` to fill
it.)

## VJ header decompression: what is proven

Harness `slcompress/uncompress.c`, for the `TYPE_UNCOMPRESSED_TCP` path of
`sl_uncompress_tcp_core()`, `sys/net/slcompress.c`: the Van Jacobson TCP/IP
header decompressor, reached from the SLIP/PPP and `ng_vjc` receive paths.
The uncompressed path reads the IP/TCP header length from the wire buffer
(`ip_hl`, then the grown length after adding `th_off`), guards it against the
buffer and the state's `MAX_HDR` store, and copies the header into the
per-connection cstate.  The wire buffer is a `BUFLEN`-byte CBMC object with
nondeterministic bytes (so `ip_hl` and `th_off` take any value), and the
cstate store is `MAX_HDR` bytes.  Proven: the header-length read, the
`th_off` read, and the `hlen`-byte copy all stay within the wire buffer and
the `MAX_HDR` store.  The mutant `slunc_buflen`, dropping the `hlen > buflen`
clause of the guard on the grown length, is caught by an out-of-bounds read
of the wire buffer in the header copy.  `BUFLEN` is a constant per job.  No
bug found.

Harness `slcompress/compress.c`, for the `TYPE_COMPRESSED_TCP` path of the
same function: it walks the compressed header with `cp`, reading 1 to 3 bytes
per changed field through the `DECODE` macros, and validates the consumed
length only afterward (`vjlen = cp - buf; if (buflen < 0) bad`).  The wire
buffer is a `BUFLEN`-byte object and the change mask is pinned per job (a
symbolic mask blows up the field branching).  The open question `slcmp_short`
records that for a buffer shorter than the mask's worst-case 16-byte walk,
the `DECODE` reads run past the buffer before that check.  The `ng_vjc`
caller pulls up `min(MAX_VJHEADER = 19, pkthdr.len)` bytes, which covers the
worst case only when `pkthdr.len >= 16`; a shorter compressed packet reads
past its valid data (and is tossed afterward).  `reports/net.md` has the
analysis.

## getgroups(2): what is proven

Harness `getgroups/getgroups.c`, for `sys_getgroups()`,
`sys/kern/kern_prot.c`: the syscall copies the credential's `cr_ngroups`
groups out to a user buffer sized by the `gidsetsize` argument, guarding
`gidsetsize < ngrp` with `EINVAL`.  `cr_groups` is a CBMC object of exactly
`cr_ngroups` entries and the user buffer one of exactly `gidsetsize` entries,
so a read or write past either is an out-of-bounds access; `gidsetsize` is
nondeterministic, so the guard is exercised over every requested size.
Proven: the copy-out reads within `cr_groups` and writes within the user
buffer.  The mutant `getgroups_size`, dropping the `gidsetsize < ngrp` guard,
is caught by a write past the user buffer when the caller's buffer is smaller
than the group count.  `NGROUPS` is a constant per job.  No bug found.

Harness `getgroups/setgroups.c`, for `sys_setgroups()`, same file: the
`setgroups(2)` syscall copies a user group array into a kernel buffer -- an
on-stack `smallgroups[CRED_SMALLGROUPS_NB]` for a small set, else a malloc'd
buffer -- before handing it to `kern_setgroups()` (stubbed here).  The
copy-in of `gidsetsize` entries must fit the chosen buffer.  The malloc model
sizes the buffer to the request, and the on-stack array is fixed, so a
copy-in past either is an out-of-bounds write; `gidsetsize` is
nondeterministic in `[0, NMAX]` with `NMAX` straddling `CRED_SMALLGROUPS_NB`
so both branches are covered.  Proven: the copy-in fits whichever buffer the
size branch chose.  The mutant `setgroups_small`, forcing the on-stack array
for a set larger than `CRED_SMALLGROUPS_NB`, is caught by a write past it.
No bug found.

## AH header massaging: two fixes

Harness `ipsec/ah_massage.c`, for `ah_massage_headers()`,
`sys/netipsec/xform_ah.c`: on input, AH zeroes the IP header fields and the
IPv4 options or IPv6 extension-header options that may change in transit
before computing the ICV (RFC 4302 3.3.3.1).  It runs before the ICV is
checked, on the bytes of anyone who sends to the SPI.  The packet is one
mbuf whose bytes are an object of exactly skip + 24 bytes (the AH header
and ICV `ah_input()` checked are there), every header byte free, none
validated before (as with `net.inet.ip.process_options=0`); skip is 24 or
28 for IPv4, 48 or 56 for IPv6, the IPv6 headers in the mbuf or, with
`ALLOC`, copied to a `malloc()`ed buffer of their size.  Proven, on the
fixed source:

- no access outside the packet or the copy.
- the mbuf freed exactly when an error is returned.
- for IPv4, on success, TTL, checksum and fragment fields zero, every
  option RFC 4302 A1 calls mutable zeroed, every immutable one (Security,
  Extended and Commercial Security, Router Alert, SDP) kept.

Six mutants (`ah4_*`, `ah6_*`) are caught.  The IPv4 jobs take 2 to 5
minutes: a `bcopy()` of up to 255 zero bytes at a free offset.  IPv6
option zeroing is not checked, only its bounds.

| # | Bug | Fix | Status |
|---|---|---|---|
| 1 | an IPv4 option whose length runs past the header is zeroed past it before the length is checked | [c1914b1be9ed](https://github.com/freebsd/freebsd-src/commit/c1914b1be9ed) | committed upstream |
| 2 | an IPv6 option's length byte is read one past the `malloc()`ed header copy | [337c01e48b77](https://github.com/freebsd/freebsd-src/commit/337c01e48b77) | committed upstream |

The IPv4 walk takes the options to be validated by `ip_dooptions()`, which
`process_options=0` turns off: then up to 255 bytes of zeros are written
from within the IP header, past the mbuf's storage for a packet in a plain
mbuf.  Report: [reports/ipsec.md](reports/ipsec.md).

## ipfw option rules: what is proven, one fix

Harness `ipfw/opts.c`, for `ipopts_match()` and `tcpopts_parse()`,
`sys/netpfil/ipfw/ip_fw2.c`: the IPv4 and TCP option walks behind the
`ipoptions`, `tcpoptions` and `tcpmss` rule options.  They read the
options before the stack validates them: on input pfil runs before
`ip_dooptions()` and `tcp_dooptions()`.  The header is an object of
exactly `ip_hl << 2` or `th_off << 2` bytes, as `ipfw_chk()` hands it,
every option byte free.  Proven, on the fixed source:

- no read past the header.
- `ipoptions`: an invalid or truncated option list (RFC 791 3.1, as
  `ip_dooptions()` reads it) never matches; a valid one matches as its
  LSRR, SSRR, RR and TS options say.
- `tcpoptions` and `tcpmss`: the bits are those of the options before the
  first malformed one, each with its RFC length (MSS 4, window scale 3,
  SACK permitted 2, SACK 2 + 8n, timestamps 10), and the MSS is the last
  valid MSS option's.

Thirteen mutants (`ipopts_*`, `tcpopts_*`) are caught.  The header length
is a constant per job, and the proof time grows fast with it: 16 IPv4
option bytes take 64 s, 20 take 20 minutes and 3 GB (`SLOW=1`); 12 TCP
option bytes take 10 s, 20 take 24 minutes (`SLOW=1`).  The full 40-byte
IPv4 option area (a 60-byte header, `ip_hl` 15) exhausts the 60 GB job
limit, so the worst case proven is a 20-byte area.  Not covered: the
layer 2 and pfil memory paths, where `ipfw_chk()` does not check that the
IPv4 header fits in the packet before `O_IPOPT` (an open question, in the
report).

| # | Bug | Fix | Status |
|---|---|---|---|
| 1 | `ipopts_match()` reads an option's length byte past the IPv4 header, and takes a length of 1 | [d85cb2fd7154](https://github.com/ocochard/freebsd-src/commit/d85cb2fd7154) | ready |

The ATF test `tests/sys/netpfil/ipfw/ipoptions.sh` fails on the old code
and passes with the fix (bhyve guest).  Report:
[reports/ipfw.md](reports/ipfw.md).

## pf packet normaliser: what is proven

Harness `pf/norm.c`, for the chunk walk and the fragment-reassembly
accounting of `sys/netpfil/pf/pf_norm.c`.

### SCTP chunk walk

For `pf_scan_sctp()`, `sys/netpfil/pf/pf_norm.c`:
the SCTP chunk walk pf runs on a packet before the firewall acts on it.
It reads each chunk header off the wire and advances by the chunk's own
length.  The contract is `pf_pull_hdr()`'s: a copy of a run of packet
bytes, or a failure when they are not there; it is modelled as that
bounds-checked copy (so a chunk header read, and an INIT chunk's
optimistic 24-byte read, can succeed past the length the IP header
claims, as they do with a longer mbuf).  The two multihome parameter
scanners it calls are modelled as "pass or drop"; they walk their own
parameters and belong to a proof of their own.  Proven, on the real
source:

- the walk terminates.  Every chunk advances the offset by at least its
  rounded length, from the "length includes the header, this must be at
  least 4" guard; the unwinding assertion holds only because of it, and
  dropping the guard (mutant `pf_sctp_chunklen`) loops forever on a
  zero-length chunk.
- on `PF_PASS`, the chunk-bundling rules hold: an INIT, INIT ACK or
  SHUTDOWN COMPLETE is the only chunk in the packet, and DATA is never
  bundled with ABORT (RFC 9260, RFC 4960 3.3.7).

Three mutants are caught (`run.sh pf`, seconds).  No bug.  The chunk
region length is a constant per job (28 bytes, room for the INIT read and
a second chunk); the exact tiling check is not asserted (`chunk_off` is
internal), so its removal is not among the mutants.

`pf_normalize_sctp()` is not a separate target: it has no option or chunk
buffer walk of its own.  Its only new arithmetic is the unsigned
`(tot_len - off - sizeof(struct sctphdr)) % 4` length check (no memory
access, the subtraction wraps but is defined), and its INIT-alone check is
the same invariant `pf_scan_sctp()` sets `pd->sctp_flags` for and the
`pf_sctp_init_alone` mutant already proves.  The rest is the scrub-ruleset
walk shared with `pf_normalize_ip/ip6()`, rule-matching correctness behind
the rule infrastructure, not the memory-safety class proven here.

`pf_normalize_tcp()` is the same: no option walk of its own (the option
scrub lives in `pf_normalize_tcp_stateful()` and `pf_normalize_mss()`,
covered above).  Its post-walk work is TCP-flag validation (which illegal
flag combinations to drop, an RFC question) and two header rewrites to
`pd->hdr.tcp`, a struct inside the descriptor, so in bounds; the one
non-obvious access, `*(u_int16_t *)(&th->th_ack + 1)`, lands on the
th_off/flags word within that struct.  The bulk is again the scrub-ruleset
walk.

### Fragment-reassembly accounting

For `pf_frent_index()` and `pf_frent_holes()`, same file: the bookkeeping
the reassembly queue keeps as fragments arrive.  Every fragment is filed
under one of `PF_FRAG_ENTRY_POINTS` (16) entry points by its offset, and
the queue tracks `fr_holes`, the number of gaps still to fill before the
packet is whole; `fr_holes` reaching zero is what lets pf reassemble it.
Both functions are small and self-contained; the full `pf_fillup_fragment()`
around them drives UMA, two RB-trees and mbuf trimming, out of CBMC's
reach, so the proofs take just the queue neighbours `pf_frent_holes()`
reads.  Proven, on the real source:

- `pf_frent_index()` lands in `[0, 15]` for every 16-bit offset and is
  monotone: a fragment at a higher offset never files under a lower entry
  point.  A wrong bucket strands a fragment where `pf_frent_previous()`
  will not find it; a divisor too small (mutant `pf_frent_index_div`)
  indexes `fr_firstoff[]` out of bounds.
- `pf_frent_holes()` returns the change a fragment makes to `fr_holes`, in
  `{-1, 0, 1}`, equal to (no left neighbour abutting, or not at offset 0)
  plus (more fragments follow, or a right neighbour does not abut) less
  one, under the non-overlap invariant the queue KASSERTs.  Each of the
  four closing conditions has a mutant (`pf_frent_prevabut`,
  `pf_frent_nextabut`, `pf_frent_mff`, `pf_frent_firstoff`); an off-by-one
  here reassembles a packet with a gap, or never reassembles a whole one.

Five mutants are caught (`run.sh pf`, seconds).  No bug.  The harness
builds the one or two queue neighbours only; the overlap trimming that
keeps the non-overlap invariant is proven separately, next.

### Overlap trimming

For the trimming in `pf_fillup_fragment()`, same file: when a new fragment
overlaps one already queued, the head overlap is cut off the new fragment
and each tail overlap is cut off the old ones, or an old fragment is
dropped when the new one fully covers it, so the queue stays a strictly
ordered, non-overlapping sequence.  That sequence is the invariant
`pf_frent_previous()` and `pf_join_fragment()` walk on.  The trim and the
inner `pf_frent_insert()`/`pf_frent_remove()`,
whose KASSERTs guard the non-overlap and `fr_firstoff[]` invariants on
every step, run on the real source; CBMC checks those KASSERTs and the
harness adds an end check that the final queue is ordered and
non-overlapping.  Proven, on the real source:

- after trimming and inserting a new fragment, the queue is a strictly
  ordered, non-overlapping sequence.  Three mutants are caught: not cutting
  the head overlap off the new fragment (`pf_trim_headcut`), not dropping a
  new fragment its predecessor fully covers (`pf_trim_headdrop`), and not
  advancing a tail-trimmed old fragment (`pf_trim_tailcut`) each leave an
  overlap the insert KASSERT or the end check rejects.

To stay in CBMC's reach the heavy context is modelled: `pf_find_fragment()`
hands back a pre-built two-fragment queue (so the first-fragment
`uma_zalloc()`/`RB_INSERT` branch is never entered), `m_adj()`/`m_freem()`
are no-ops since only the `(off, len)` accounting is modelled, and
`uma_zfree()` does not deallocate the static queue entries.  Two
pre-existing fragments is enough for a head cut, a tail cut and a
full-overlap drop in one queue; AF_INET is fixed, so the RFC 5722 IPv6
"discard the whole datagram on any overlap" path is not exercised here.
About two minutes and 4 GB a job (`run.sh pf`).

### Finding the predecessor

For `pf_frent_previous()`, same file: given a new fragment, it finds the
queued fragment the new one sorts behind, the one with the greatest offset
not past it (or NULL if the new fragment sorts before them all).  Rather
than walk the whole queue it jumps through the `fr_firstoff[]` entry points
to a fragment in the new one's entry point or the next non-empty one,
steps back if that overshoots, then walks forward to the closest.  Proven,
on the real source: the result is exactly the fragment a plain linear scan
of the queue would return.

The harness builds a three-fragment queue through the real
`pf_frent_insert()` (so `fr_firstoff[]` and `fr_entries[]` are what the
code maintains), picks a free probe offset, and asserts
`pf_frent_previous()` equals the scan's answer.  Three fragments are needed
so the entry-point jump, the one-step back and the forward walk all occur;
two left the forward walk's and the shortcut's distinguishing cases
unreachable (their mutants survived).  Two mutants are caught:
overshooting the back-step (`pf_prev_backstep`) and stopping the forward
walk one fragment early (`pf_prev_scan`).  The `TAILQ_LAST` shortcut's
`<=` has no mutant: weakening it to `<` is equivalent, as the fall-through
entry-point scan returns the same tail fragment when the probe offset
equals it.  No bug.

### Not proven here: pf_reassemble() and pf_join_fragment()

`pf_reassemble()` is the IPv4 driver of the above: it fills a `pf_frent`
from the IP header, calls `pf_fillup_fragment()` (proven), and once
`fr_holes` is zero joins the queue into one mbuf with `pf_join_fragment()`.
It is deliberately not a CBMC target.  Its one arithmetic risk is the
unsigned `fe_len = ntohs(ip_len) - (ip_hl << 2)`, which would wrap for a
packet whose claimed total length is below its header length; but the sole
caller, `pf_normalize_ip()`, drops such a packet first (`if (hlen >
ntohs(h->ip_len)) goto drop;`, `pf_norm.c`), and also rejects a misaligned
fragment and one past `IP_MAXPACKET` -- exactly the preconditions
`pf_fillup_fragment()` re-checks.  The rest of `pf_reassemble()` and all of
`pf_join_fragment()` is mbuf plumbing (`mtod`, `m_cat`, `m_tag_get`,
`pf_cksum_fixup`): modelling it all to reach a dozen lines of arithmetic
whose safety lives in the caller's guards, not in these functions, would
assert on the models rather than the source.  That guard belongs to
`pf_normalize_ip()`, which is itself left unproven: its length checks
(`hlen > ip_len`, the `IP_MAXPACKET` and 8-byte-alignment tests) are
shallow integer comparisons, and `pf_reassemble()` re-derives every value
it uses from the same packet header rather than trusting the caller's
locals, so proving the chain would exercise the empty-ruleset model path,
not a deep invariant.  The bulk of the function is the scrub-ruleset walk,
rule-matching correctness behind the rule infrastructure, not a
memory-safety property.

`pf_reassemble6()`, the IPv6 twin, is the same shape and is left out for
the same reason.  Its `fe_len = sizeof(struct ip6_hdr) + ntohs(ip6_plen) -
hdrlen` can wrap when `hdrlen` exceeds the header-plus-payload length, but
the wrap is unsigned-defined, not undefined, and `pf_fillup_fragment()`
then rejects the result: a wrap lands `fe_len` high, so `fe_off + fe_len >
IP_MAXPACKET` fires, and an exact zero is caught by the `fe_len == 0`
check.  Everything past that fill is mbuf plumbing (`m_getptr`,
`ip6_deletefraghdr`, `m_tag_get`) over the proven `pf_fillup_fragment()`.

### TCP option scan (in pf.c)

Harness `pf/tcpopt.c`, for `pf_find_tcpopt()`, `sys/netpfil/pf/pf.c`: the
one scanner pf uses to find a TCP option by kind (MSS, window scale, SACK
permitted).  It walks a `MAX_TCPOPTLEN` (40) byte buffer, skipping EOL and
NOP a byte at a time and every other option by its own length byte, and
returns the first option of the wanted kind at least `min_typelen` long.
The callers (`pf_normalize_mss()`, `pf_get_wscale()`, ...) then read a
fixed field past the returned pointer.  Proven, on the real source: every
byte read is inside the buffer, the walk terminates, and a match leaves
`min_typelen` bytes in the buffer so the caller's read of it is in bounds.

This found a bug (reports/pf.md #1, fixed in 9149acebc1a5): the pre-fix
advance `opt += MAX(opt[1], 2)` stepped the cursor up to 246 bytes past the
40-byte buffer on a crafted length byte, so the next `eoh - opt` was
out-of-bounds pointer arithmetic (UB; a CHERI trap).  The mutant
`pf_find_tcpopt_overrun` takes the fix's cap back out and the proof fails on
exactly that overshoot.  About 40 seconds a job.

The same overshoot was in every caller's `opt += opt[1]` re-advance, which
hands the out-of-bounds pointer back to `pf_find_tcpopt()`.  Two callers are
proven, each with `pf_find_tcpopt()` modelled by its proven contract (the
real one, nested in the caller's loop, blows the proof up past ten minutes):
`pf_normalize_mss()` in `pf_norm.c` (harness `pf/mss.c`) and `pf_get_wscale()`
in `pf.c` (harness `pf/wscale.c`, proving the `opt[2]` scale-byte read is in
bounds).  Each proof holds with the cap, and its mutant (`pf_mss_overrun`,
`pf_wscale_overrun`, the bare `opt += opt[1]`) fails on the overshoot (the
match at `opts + 17` advances to `opts + 48`, past the 40-byte buffer).  The
four other callers share the one-line fix and are not each given a harness:
their option walk is the same shape, and their reads (`opt[2]`, and the
timestamp walk's `opt[2]` and `opt[6]`, each four bytes) stay in bounds by
the same `pf_find_tcpopt()` contract, which leaves `min_typelen` bytes from
the match (`TCPOLEN_TIMESTAMP` = 10 covers `opt[6..9]`).  The bulk of
`pf_normalize_tcp_stateful()` beyond its walk is PAWS timestamp arithmetic
on connection state, a correctness question for RFC 1323, not the
memory-safety class proven here.

### IPv6 option walk (in pf.c)

Harness `pf/walk6.c`, for `pf_walk_option6()`: the walk of the options
inside an IPv6 Hop-by-Hop or Destination options header.  Proven: every
read is in bounds, the walk terminates (each option advances the cursor,
the PAD1 byte or `sizeof(ip6_opt)` plus the length field), and a
jumbo-payload length it accepts is at least `IPV6_MAXPACKET`.  Two mutants
are caught: a PAD1 that does not advance spins forever (`pf_walk_opt_pad1`,
the unwinding assertion), and dropping the short-jumbo check accepts a
jumbo length below `IPV6_MAXPACKET` (`pf_walk_opt_jumbo`).  `END`, the
option-area length, is a constant per job (16); `pf_pull_hdr()` is modelled
as its bounds-checked copy.

`pf_walk_header6()`, the extension-header chain walk around it, is not a
CBMC target.  Every read goes through `pf_pull_hdr()`, so its memory safety
is the model's, and its length and `PF_HDR_LIMIT` checks are correctness,
not bounds: the walk is already bounded by the packet length (each header
advances `pd->off` by at least its fixed size until the reads fall off the
end), so widening or dropping those checks leaves a proof with no caught
mutant.  The one memory-safety-relevant walk it drives, `pf_walk_option6()`,
is proven above.

### OS-fingerprint option walk (in pf_osfp.c)

Harness `pf/osfp.c`, for `pf_osfp_fingerprint_hdr()`,
`sys/netpfil/pf/pf_osfp.c`: the OS-fingerprint parser pf runs on a TCP SYN.
It has its own hand-rolled TCP option walk, older than and separate from the
unified `pf_find_tcpopt()`, reading the MSS, window-scale and timestamp
fields out of the option area.  Proven, on the real source: every option
read stays inside the pulled header buffer -- the type byte, the length byte
(guarded by `cnt >= 2`), and each recorded field (a `memcpy` of `optp[2..]`
under `optlen <= cnt` and `optlen >=` the option's length), and the walk
terminates.  Two mutants are caught: dropping the `cnt >= 2` check reads the
length byte past the options (`pf_osfp_cnt2`), and dropping the
`optlen > cnt` check advances the cursor off the end (`pf_osfp_optlen`).
The `MAX(optlen, 1)` paranoia step has no mutant: `optlen` is already at
least 2 for every non-NOP option and 1 for a NOP, so flooring it never
changes the advance.

`HLEN`, the option-area length, is a constant per job (16: every option type
and several iterations fit).  The walk's cost grows fast with it (the
symbolic `optp += optlen` advance over the iterations), so the full 40-byte
area is not swept, as the SCTP chunk walk fixes its region length for the
same reason.  `pf_osfp_find()` (the list match) and the address printers are
modelled away in this harness; they do not touch the option buffer.
`pf_osfp.c` includes cleanly, without the `<sys/bus.h>` wall below.

Harness `pf/osfpfind.c`, for `pf_osfp_find()` itself: it matches a parsed
fingerprint against the pfctl-loaded list, dividing and taking the remainder
of fingerprint fields (the window size by the MSS or MTU, a field by a
stored modulus).  Proven, on the real source: no division or remainder
divides by zero, each divisor guarded by a preceding zero test (or a sum
that cannot be zero).  CBMC does not generate division-by-zero checks by
default, so the job adds `--div-by-zero-check`; without it the divisions are
not even checked (an early version missed this, and a guard-removing mutant
wrongly passed).  Two mutants are caught: dropping the `f->_field == 0`
modulus guard (`pf_osfp_find_matchint`) and the `f->fp_wsize == 0` guard
(`pf_osfp_find_wsize`).  A nondet query is matched against NFP (2) nondet
fingerprints; `pf_osfp_find()` runs for real here.

`pf_osfp_match()`, the last osfp function, is not a target: it is pure
comparison logic.  It unpacks a packed OS id with `PF_OSFP_UNPACK` (constant
shifts of 20, 10 and 0 over a `u_int32_t`, no shift UB) and compares the
class/version/subtype against a list by integer equality; no division, no
array indexing, no buffer read.  A mutant would only change which entries
match, a correctness change with no catchable safety violation.

### Stateful TCP sequence-window check (in pf.c)

Harness `pf/tcptrack.c`, for `pf_tcp_track_full()`: the stateful TCP
sequence-window check (Guido van Rooij's algorithm) pf runs on every packet
of a tracked connection.  It is 32-bit sequence/ack/window arithmetic over
the connection state's two peers and the packet.  Proven, on the real
source: every window-scale shift (`win << sws`, `dst->max_win << dws`,
`MAXACKWINDOW << sws`) stays below the operand width, because `sws` and `dws`
come from `wscale & PF_WSCALE_MASK` (0x0f), at most 15; and the function is
memory-safe (it reads the packet header and the state peers through their
structs and writes only through the modelled helpers).  Two mutants are
caught: dropping the mask on the source scale (`pf_tcp_track_sws`) or the
destination scale (`pf_tcp_track_dws`) lets the scale reach 32 or more, an
undefined shift at those sites.

The sequence math wraps on purpose (modular sequence space), so the job runs
with `--no-signed-overflow-check`, as the kernel is built `-fwrapv`.  The six
side-effect helpers are modelled: `pf_change_proto_a()` and
`pf_set_protostate()` write the packet/state, `pf_send_tcp()` emits the RST
on a handshake mismatch, `getmicrouptime()` reads the clock,
`pf_normalize_tcp_init()`/`pf_normalize_tcp_stateful()` return pass or drop,
`pf_modulate_sack()` and `pf_get_wscale()` are proven elsewhere.  The one
excluded path is the deferred-modulator branch (`dst->seqdiff &&
!src->seqdiff`), whose body is a retry loop picking a random nonzero
`seqdiff` -- a liveness property of `arc4random()`, not arithmetic; the
harness assumes that branch away, and every other seqdiff combination and
all the sequence math after it are still exercised.

`pf_tcp_track_sloppy()`, its sloppy-mode sibling, is not a target: it is a
pure flag-to-state transition table.  It reads the TCP flags, sets the
connection and peer states through `pf_set_protostate()`, and picks a
`state->timeout`; there is no shift, no sequence arithmetic, no division,
and its one array access, `state->sns[PF_SN_LIMIT]`, is a constant in-bounds
index (`PF_SN_LIMIT` is 0 of `sns[PF_SN_MAX]`).  A mutant would only change
a state transition, a correctness change with no catchable safety
violation.

`pf.c` includes `<sys/bus.h>`, whose generated `device_if.h`/`bus_if.h`
kobj method wrappers the CBMC C frontend cannot parse ("member 'ops' not
found in struct kobj_ops").  `run.sh` writes those two headers as empty
stubs: no harness source calls a device or bus method, so nothing in them
is needed, and the stubs are what let any pf.c function be proven at all.

## A CBMC soundness bug to work around

CBMC 6.11.0 resolves a pointer to an array member of an array element at a
symbolic index wrongly, when the member is not at offset 0 of its struct.
`p = s[i].node; p[0]` is read and written as `s[0].node[i * sizeof(*s)]`,
an index past that member.  The read gives an unconstrained value, which
causes only spurious failures.  The write is lost, which can prove a false
property:

    struct u { uint64_t t; uint8_t node[8]; };
    unsigned long nondet_ulong(void);
    int main(void) {
    	struct u s[2]; unsigned long i = nondet_ulong();
    	__CPROVER_assume(i < 2);
    	s[0].node[0] = 0; s[1].node[0] = 0;
    	uint8_t *a = s[i].node;
    	a[0] = 5;
    	__CPROVER_assert(s[1].node[0] != 5, "write_lost");  /* SUCCESS */
    	return 0;
    }

`a[1]`, a member at offset 0, and `s[i].node[0]` written directly are all
handled correctly.  The cause is `get_subexpression_at_offset()`
(`src/util/pointer_offset_size.cpp`, unchanged on develop; reported as
[diffblue/cbmc#9391](https://github.com/diffblue/cbmc/issues/9391)): for an offset
`C + x` it takes the subexpression at the constant `C` (`s[0].node[0]`)
and, being an index 0, recurses into that inner array with `x`, assuming
`x` stays inside it.  The array and struct branches both do so, and the
`K * i + x` branch makes the same assumption one level down: a byte offset
`i * 8 + j * 4` into `uint32_t a[2][2]` becomes `a[i][j]`, past the row
for `j >= 2`.  The first is wrong even for a typed, in-bounds access; the
second only for a byte offset (`char *` arithmetic) that crosses a row or
member.  The patch proposed upstream fixes the first (try the outer element
`K * i` before the member at `C`) and records the second as KNOWNBUG tests:
fixing it costs the typed-index fast path that multi-dimensional code
relies on.
Harnesses index (`s[i].node[k]`) and never pass such a pointer; the uuid
harness met it.

## How it works

- The harness `#include`s the kernel source whole: the code proven is
  the kernel's own.  Kernel functions defined elsewhere are modelled in
  `model/kern.h` and the harness.
- Built as a module with `INVARIANTS` (so `KASSERT()`s are checked) and
  `SAN_NEEDS_INTERCEPTORS` (so atomics are model calls, not assembly).
- `run.sh` proves every proof, requires every mutant to fail, and
  reports open questions without failing.  It runs the longest jobs
  first, as many as fit in 70% of the memory at their last measured
  peak (`costs`), and reruns alone a job that ran out of memory.

Model choices CBMC 6.11 forced, each measured:

- indirect calls restricted to their real target
  (`--restrict-function-pointer`): unrestricted, a one-page proof timed
  out, restricted it takes 21 seconds;
- `vm_pager_has_page()`, `sf_buf_kva()`, `__curthread()`,
  `counter_u64_add()` and `refcount(9)` replaced by models
  (`--replace-calls`): a sizeless `pagertab[]`, integer-to-pointer
  casts, `%gs` reads and retry loops made CBMC crash or blow up;
- one object per page, fixed-size typed `malloc(9)` blocks: arrays of
  structures and input-sized objects cost tens of thousands of
  divisions and array reads;
- the send loop cut past the iterations the bounds need, and page
  release left out with mapped mbufs, where it cost over an hour.

A mutant puts an indirect call under `if (0)` rather than deleting it,
which would shift the call sites the restrictions name.  Never edit
`run.sh` while a run uses it: `sh` reads it as it goes.

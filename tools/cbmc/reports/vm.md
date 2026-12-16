# VM bug reports

Bugs found by the CBMC proofs under `tools/cbmc/sendfile`, in the VM
interface those proofs model, one report each.  Each names its fix by
commit subject, which is stable, and by hash on the `cbmc` branch, which
changes when the branch is rebased: look the hash up again before filing.

| # | Bug | Fix | Status |
|---|---|---|---|
| 1 | async `VOP_GETPAGES` skips the completion on its no-I/O exits | [30cc1670a2a4](https://github.com/ocochard/freebsd-src/commit/30cc1670a2a4) | confirmed by the developer (kib@) |
| 2 | `mlock(0, huge)` returns success locking nothing (round_page wrap) | (none) | question sent to the maintainers |

---

## 2. kern_mlock(): round_page(addr + len) wrap returns success locking nothing

**To:** markj@ / kib@ (vm)
**Subject:** kern_mlock(): round_page(addr+len) wrap returns success locking nothing

**What happens:** `mlock(0, (size_t)-1)` -- and any `mlock()` with a
page-aligned `addr` and a `len` in the last page of the address space --
returns 0 (success) while wiring no pages, instead of locking the range or
failing.

**Why:** `kern_mlock()` (`sys/vm/vm_mmap.c`) computes `last = addr + size`,
`start = trunc_page(addr)`, `end = round_page(last)`, then guards
`if (last < addr || end < addr) return (EINVAL)`.  For `addr == 0` and a
`len` in the top page, `last == len` does not wrap (so `last < addr` is
false), but `round_page(last)` wraps to 0; `end < addr` is `0 < 0`, false,
so the guard passes.  Then `npages = atop(end - start) = atop(0 - 0) = 0`,
which is not `> vm_page_max_user_wired`, and `vm_map_wire(map, 0, 0)` wires
nothing.  `kern_mlock()` returns 0.

Not a memory-safety issue -- the range handed to `vm_map_wire()` is a
well-formed 0-length range -- but a contract violation: a caller that trusts
the return value believes the memory is wired.  `kern_mmap()` catches the
equivalent `round_page` wrap with an explicit `if (len > size) return
(ENOMEM)`; `kern_mlock()` has no such check.

**Reachable:** `sys_mlock()` passes `uap->addr` and `uap->len` straight to
`kern_mlock()` unclamped.

**Sibling syscalls, checked by inspection -- `kern_mlock()` is the outlier:**
the other address-range syscalls in `vm_mmap.c` reject the `addr + len` wrap
correctly.  `kern_munmap()` and `kern_madvise()` validate with the shared
`vm_map_range_valid(map, start, end)`, which guards `if (end < start) return
(false)` and the map bounds.  `kern_mprotect()`, `kern_minherit()` and
`kern_msync()` round the *size* and then guard `if (addr + size < addr)
return (EINVAL)`.  Only `kern_mlock()` hand-rolls the check against the
rounded `end` and so misses the `addr == 0` case.  The fix is to use the
same pattern as the siblings (the `vm_map_range_valid` guard, or the
`kern_mmap` rounded-length check).

**Found by:** the property "the range reaching `vm_map_wire()` covers the
request", which fails for this input while the memory-safety property
(ordered, page-aligned range) holds (`tools/cbmc/mmap/mlock_len.c`).

**Fix:** none yet -- a question to the maintainers on whether to add the
`kern_mmap`-style rounded-length check.

**Draft message (to the user to send):**

    To: markj@, kib@
    Subject: kern_mlock(): return EINVAL when round_page(addr + len) wraps?

    I'm trying out CBMC on parts of the kernel and it found this:
    mlock(0, SIZE_MAX) returns 0 and wires nothing (16-CURRENT, as an
    unprivileged user); mlock(0, SIZE_MAX - PAGE_SIZE) gets ENOMEM.  In
    kern_mlock(), last = addr + size does not wrap, but end =
    round_page(last) does, to 0, so "end < addr" (0 < 0) misses it and
    npages = atop(end - start) = 0.  mlock.2 promises EINVAL for a range
    that wraps around zero; munmap/madvise (vm_map_range_valid()) and
    mprotect/minherit/msync catch the same wrap.  Should kern_mlock()
    check end < last (or use vm_map_range_valid()) and return EINVAL?

## 1. async VOP_GETPAGES skips the completion on its no-I/O exits

**Fix:** 30cc1670a2a4 "vm: Run the getpages completion on every requested
page"

**What happens:** `vnode_pager_generic_getpages()` run asynchronously
(`iodone != NULL`) must call the completion once, over every requested
page `m[0..count)`.  Four exits that read no disk break that:

- a run whose last page is already valid up to the end of the file:
  `--count` drops that page, I/O runs on the rest, and the completion
  covers only those; the dropped page is never unbusied or passed to the
  callback.
- a file system without `VOP_BMAP()` (`vnode_pager_input_old`) and a
  block smaller than a page (`vnode_pager_input_smlfs`): on success they
  return `VM_PAGER_OK` with no completion.
- a sparse-file hole (`bp->b_blkno == -1`): returns `VM_PAGER_OK` with no
  completion.

The only in-tree async caller is sendfile(2), which asks
`vm_pager_has_page()` first under the vnode lock, and runs on UFS, which
has `VOP_BMAP()`; so it reaches none of the four paths and nothing
crashes today.  But the interface is wrong against the confirmed
contract, and a future async caller would hang: sendfile does one
`refcount_acquire(&sfio->nios)` per `vm_pager_get_pages_async()` call and
`sendfile_iodone()` does one release per callback, so a skipped callback
leaves `nios` above zero and the request never completes (a doubled one
would underflow it).

**Why:** `count` is decremented only on the valid-last-page path; the
other three keep the full run but return without a callback.  The async
completion contract came in with the KPI change that added the `iodone`
argument; these no-I/O exits predate an async caller and were never
updated.

**The contract:** kib@, on the two open questions the proof left: "I
think that yes, the completion callback must be called for all pages."

**Fix:** for an async request, do not trim the valid last page (so the
full run flows to the one `done_async` completion), and call the callback
on the full run before returning from the three no-I/O exits.  The
failure returns of the two input loops still fall through to
`vnode_pager_local_getpages_async()`, which runs the callback on a
nonzero return, so they are left alone.

**Reproduce:** no in-tree caller reaches these paths, so there is no
userspace test; the CBMC proofs `pager_lastvalid`, `pager_nobmap` and
`pager_smlfs` hold with the fix, and the mutants `pager_lasttrim`,
`pager_oldnodone`, `pager_smlnodone` and `pager_holenodone`, which take
each part back, fail without it.

**Found by:** the property "on success the completion runs once, on the
whole run it was given", over a run of up to three pages, read-behind and
read-ahead asked for or not, with any block map, and over the no-I/O
exits (`tools/cbmc/sendfile/pager.c`).

**Fixes:** b0cd20172d85 ("A change to KPI of vm_pager_get_pages() and
underlying VOP_GETPAGES().")

# RFC 0033: What a hosted process is — identity in ring 3, isolation in a domain

| | |
|---|---|
| **Status** | ✅ **Accepted 2026-08-20** — all ten steps delivered and gated, each gate armed. A hosted process is a record in `bin/linuxd` bound one-to-one to a domain: a pid that survives an `execve`, descriptors that are capabilities the adapter holds, real files, pipes with blocking readers, `fork` by copying, `wait4` with the status the child chose, and a `/proc` that cannot leak what it has never seen. Drafted the same day, as the other half of architecture question **A6** |
| **Author(s)** | Tarun Kumar Kushwaha |
| **Subsystem** | userspace (`bin/linuxd`), kernel (`domain`, `vm` limits only), `abi` (one method, and only if a measurement asks for it) |
| **Milestone** | Phase 2 → **L1** ([RFC 0031](0031-linux-compatibility-as-an-adapter.md)'s application milestones): static binaries, BusyBox, shell utilities |
| **Depends on** | [RFC 0031](0031-linux-compatibility-as-an-adapter.md) (compatibility is an adapter; I1–I5), [RFC 0032](0032-a-supervisor-interface.md) (the supervisor interface the adapter holds), [RFC 0017](0017-process-management.md) (`SPAWN`/`GRANT`/`START`/`BIND`/`RELEASE`), [RFC 0016](0016-capability-in-a-reply.md) (a directory *is* a badged endpoint capability), [RFC 0030](0030-packages.md) (a manifest is the reviewable list of authority) |

---

## Summary

**A Linux process is a record in `bin/linuxd`, bound one-to-one to a Bhaskix domain.** The record
holds everything Linux means by "process" — pid, parent, credentials, working directory, descriptor
table, process group — and **none of it is authority**. The domain holds the address space, the
threads and the resource envelope, and *is* the isolation. Identity lives in ring 3 because identity
is a Linux concept; isolation lives in the nucleus because isolation is the product.

Four consequences follow, and each is a decision this RFC is asking for:

1. **One domain per hosted process.** A Linux thread is a Bhaskix thread in that domain, which is
   what `clone` already does.
2. **A pid is invented by the adapter and is not a domain id.** It survives `execve`, which changes
   the domain. Today `getpid` answers *domain + 1*, which is both a leak and a lie about lifetime;
   this RFC replaces it.
3. **A file descriptor is a capability the adapter holds and the process names by an integer.** The
   hosted process holds nothing, which is interface I3 unchanged.
4. **`execve` needs no new kernel mechanism; `fork` needs one only if a measurement says so.**

It also names three fixed tables that L1 walks straight into. `MAX_SPACES` is **12** with **7** in
use on a full boot; `MAX_DOMAINS` is **32** with **11** occupied; a CSpace is **64** slots, of which
the adapter has spent 20 (endpoint, two pages, console, sixteen futex wakes) and reserved 32 more by
RFC 0032's *slot = 32 + domain id* scheme, leaving **12**. So on today's numbers this machine holds
**five** concurrent hosted processes, and their adapter can hold **twelve** more capabilities of any
kind — for every open file, directory and socket of all of them. A BusyBox shell with a pipeline
exceeds both.

## Motivation

[RFC 0031](0031-linux-compatibility-as-an-adapter.md) §"Unresolved questions" asked it first, and
`architecture.md` §8 has carried it as the open half of **A6** since 2026-08-19:

> **What is a Linux process, in Bhaskix terms?** One domain per process, or one domain per
> *workload* with several hosted processes inside it? The second is cheaper and weaker; the first
> makes `fork` and `execve` expensive. Decided by whoever implements L1's `execve`, with a
> measurement.

Three things make it urgent rather than tidy.

**The decision is already being made by accident.** `bin/linuxd` keys its signal dispositions and
its futex sleepers by *domain id* (`DISPOSITIONS[32]`, `SLEEPERS[16]`), and the kernel hands it a
`Domain` capability per hosted domain at CSpace slot `32 + id`. That is one-domain-per-process
already, chosen by nobody, written down nowhere, and depended on by a `FORGET` message whose whole
job is to survive the reuse of a domain id. A model that arrived as a side effect of three steps of
plumbing deserves either a document or a change.

**L1 cannot start without it.** `execve`, pipes and a `/proc` subset are L1's named requirements.
Every one of them is a question about what a process *is*: what survives an exec, what two processes
share, what a process may know about itself. None can be built by guessing.

**The cost of guessing wrong is measured in a table, not in style.** If a hosted process is a
domain, the machine holds five of them. If it is not, two Linux processes share an address space and
one can read the other's memory — which keeps *"a compromised Linux application is not a compromised
system"* true while quietly making *"a compromised Linux application is not a compromised Linux
system"* false. This RFC would rather raise a constant than lose that sentence.

## Design

### The record, and the rule above it

```text
struct Process {                  // in bin/linuxd, ring 3
    pid, ppid, pgid, sid,         // Linux identity: numbers, invented here
    domain,                       // the Bhaskix domain: isolation, one-to-one
    generation,                   // the domain's generation, so a reused id is not this process
    credentials { uid, gid, ... },// Linux permission arithmetic, never Bhaskix authority
    cwd,                          // a directory capability the adapter holds (RFC 0016)
    root,                         // a directory capability: what `chroot` already means
    descriptors[],                // index -> (capability, offset, flags)
    children[], exit_status,      // for wait()
    dispositions, alt_stack,      // already here, moved in at RFC 0032 step 7
    futex_sleepers,               // already here, arrived at step 10
}
```

**The rule this whole design turns on: nothing in that record is authority.** A pid is a number a
program prints and compares. A uid is arithmetic for a permission check the adapter performs against
capabilities *it* holds. The only fields that confer anything are the capability handles — `cwd`,
`root`, `descriptors` — and those are held by the adapter, in the adapter's CSpace, where a hosted
process cannot name them. That is interface I3, unchanged and now load-bearing.

### One domain per hosted process

| Linux | Bhaskix |
|---|---|
| process | a domain |
| thread (`clone(CLONE_THREAD)`) | a thread in that domain — what `SPAWN_THREAD` already does |
| thread group | the domain — what `exit_group` already ends |
| address space | the domain's address space |
| `RLIMIT`-shaped limits | the domain's `ResourceEnvelope` |
| pid | **not** the domain id — see below |

The alternative — several hosted processes in one domain — is priced in the table below and refused
for one reason: two processes in one domain share a page table, so one can read the other's memory.
Linux's own isolation between processes is the thing an application expects, and a compatibility
layer that silently does not provide it is worse than one that refuses the workload.

### A pid is invented, and outlives its domain

`getpid` answers **domain + 1** today. Two things are wrong with it, and neither showed up while a
hosted program was a self-test that never called `execve`:

- **It leaks a Bhaskix identifier into a hosted program.** A hosted process learning which domain it
  is contradicts nothing yet — it cannot name a capability with it — but it hands a foothold to
  anything that later takes a domain id as an argument, and it is the kind of leak that is cheap to
  remove now and expensive to remove after software depends on the number.
- **It pins a pid to a domain lifetime.** `execve` replaces the image of a *running* process, and
  `START` refuses a domain that has any threads (`syscall.rs`: `threads_in_domain(target) != 0` →
  `SlotUnavailable`). So an exec must build a **new** domain — and if pid is domain id, the pid
  changes, which breaks `wait`, `$!`, job control and every shell that has ever been written.

So the adapter allocates pids from its own counter, monotonic and never reused within a boot, and
keeps `pid -> Process`. The domain id becomes an implementation detail of the record.

### `execve`, with no new kernel mechanism

```text
execve(path, argv, envp) from process P, in domain D:
  1. resolve `path` through P.cwd/P.root -- a capability the adapter holds
  2. read the image into a Memory object the adapter owns
  3. SPAWN a new domain D'                       (DomainControl, which the adapter must be granted)
  4. GRANT D' what the process is entitled to    (nothing, today: hosted processes hold nothing)
  5. PERSONALITY(D') = Linux                     (so its calls arrive as foreign)
  6. START(D', image)                            (RFC 0017's existing method)
  7. move the record: P.domain = D'; drop non-inheritable state (see below)
  8. end D                                       (the old image, its threads, its memory)
```

What survives, because Linux says so: **pid, ppid, pgid, sid, credentials, cwd, root, and every
descriptor without `CLOEXEC`.** What does not: memory, threads, tids, signal *handlers* (reset to
default — dispositions do not survive an exec), the alternate signal stack, and futex sleepers.

That list is the interesting part of this RFC, because it is exactly the state RFC 0032 spent ten
steps moving into ring 3. An exec is now a thing the adapter does to its own tables plus four
capability invocations. Nothing in the nucleus knows an exec happened.

**Two costs, stated before they are measured:** an exec builds an address space and loads an ELF
where Linux would reuse the page tables it has, and it consumes a domain slot and an address-space
slot for the moment both the old and new domains exist. The second is why step 3 of the
implementation plan below raises those limits before anything else.

### `fork`, staged, and the trigger for a kernel primitive written down

`fork` duplicates an address space. Bhaskix has copy-on-write in the fault path already — the boot
report says so — but nothing exposes "duplicate this space" as a capability operation, and
[RFC 0032](0032-a-supervisor-interface.md) deliberately added mechanism only when a step needed it.

**Stage 1 — fork by copying, through the interface that exists.** The adapter knows the parent's
mappings: it answers `mmap`, `munmap` and `mprotect`, so its own region bookkeeping *is* the region
list. For each region: `MAP_AT` in the child, then `COPY_IN` from the parent and `COPY_OUT` to the
child through a `Memory` object it owns. Correct, obvious, slow, and **measurable with the
instrument RFC 0031 already built**.

**Stage 2 — a generic `COPY_SPACE(source, destination)` supervisor method**, copy-on-write, added
only if stage 1's measurement is bad enough to justify it. It is generic by construction: nothing in
"duplicate an address space" is a Linux concept, which is the test RFC 0032 set for anything the
nucleus grows.

**The trigger is written down so it is not a judgement call later:** stage 2 begins when a hosted
`fork` of a process with a working set above **one megabyte** costs more than **ten times** what the
same fork costs on Linux on the same emulated machine, or when a real L2 workload spends more than
five per cent of its wall clock in `fork`. Whichever comes first, with the number in the record.

### Descriptors: a capability the adapter holds, an integer the process names

A directory or an open file is a **badged endpoint capability to the filesystem service**
([RFC 0016](0016-capability-in-a-reply.md)); a socket is a badged endpoint to `bin/tcpd`
([RFC 0027](0027-a-sockets-api-worth-the-name.md)). So a descriptor table is an array of capability
handles, held by the adapter, indexed by the small integers Linux uses.

- **`dup`/`dup2`** copy an index; they do not derive a capability.
- **Inheritance across `fork`** copies the indices; the child's row names the same capability. Where
  a right must narrow — a read-only inheritance, later — it is a `derive`, and the child's row names
  the derived one, which is what makes revocation transitive on the parent's.
- **`CLOEXEC`** is a flag on the row, honoured at step 7 of `execve`.
- **`close`** drops the adapter's handle, which is what makes the service's own bookkeeping right.

**The hosted process never sees a slot number**, and that is the whole of I3: fd 3 is an index into a
table in ring 3, not a CSpace slot. A hosted program that guesses an integer guesses an index into
its *own* row of a table it does not own.

**This is where the adapter's CSpace runs out**, and the number is in the motivation: 64 slots, of
which slot 0 is the endpoint, 1 and 2 are pages, 3 is the console, 4–19 are the futex pool, and
32–63 are reserved by the *base + domain id* scheme RFC 0032 step 3 chose. Twelve free slots is not
a descriptor table. The implementation plan replaces the fixed base+id scheme with an allocated one
and raises `CSPACE_SLOTS`, which costs one pointer per slot in a per-domain array.

### Pipes, and why they are not a kernel object

A pipe joins two hosted processes. Both are served by the same adapter, which already holds a
`Memory` object per hosted domain's needs and sixteen notifications it may signal. So a pipe is a
ring buffer in the adapter with two descriptor rows pointing at it, and a blocked reader is a
`BLOCK_ON` reply — the mechanism [RFC 0032](0032-a-supervisor-interface.md) step 10 built for
`futex`, used unchanged.

Nothing in the nucleus learns what a pipe is. That is the point: a pipe between two Linux processes
is a Linux concept, and the moment it becomes an `Endpoint` the kernel is holding state for a dialect
it does not interpret.

**The exception, written down now so it is not discovered later:** a pipe whose two ends are in
*different workloads*, or between a hosted process and a native program, is not this. That is an
endpoint, it is authority, and it is refused until an RFC asks for it.

### `wait`, and the death of a domain

`bin/sup` already does the whole of `waitpid`: `BIND` on a `Domain` capability asks to be signalled
with a notification the caller holds when that domain ends, and `RELEASE` reaps it. So the adapter
binds one of its notifications per hosted domain, a domain ending becomes a signal, and `wait4`
becomes a `BLOCK_ON` on that notification with the exit status taken from the record.

**And the ordering is not optional, which `bin/sup` learned first:** the bind must happen *before*
the `START`, because the kernel refuses a watch for an event that has already happened — a
short-lived child can be gone before its supervisor gets round to watching, and a bind afterwards
would be a wait that never ends. For `fork` that means the child's watch is established between
`SPAWN` and `START`, in that order, or a process that exits immediately is never reaped.

**The exit status is the adapter's**, because Linux's encoding of it — the low byte for a signal,
the high byte for a status, the core-dump bit — is Linux's. What the kernel reports is an `Ending`.

### `/proc`, narrowly

L1 wants a `/proc` subset. What it may contain is decided by one rule: **nothing that names a
Bhaskix object.** `self/`, `<pid>/`, `cmdline`, `environ`, `maps` (from the adapter's own region
list), `stat`, `status`, `fd/` as the adapter's indices. Not a domain id, not a capability slot, not
a physical address. A `/proc` that leaks the domain id would hand back exactly the identifier this
RFC removes from `getpid`.

### Credentials, and the sentence they must keep true

`uid`, `gid` and the supplementary set are numbers in the record. The adapter performs Linux's
permission arithmetic with them, and then performs the operation with **the capability it holds** —
so a hosted process that becomes uid 0 has changed a number in ring 3 and gained nothing. That is
RFC 0031's second thesis (*Linux UID 0 is not Bhaskix authority*) restated as an implementation
rule, and it is what its Test 3 arm will assert once a uid exists to test.

### Concurrency, failure, and `unsafe`

**Concurrency:** unchanged and deliberately boring. The adapter has one thread and answers one
request at a time, so every table here is `static mut` with the justification already written in
`bin/linuxd` — the kernel gives a server exactly one outstanding reply, so there is no second caller
inside these functions. The moment that stops being true — more than one adapter thread — every table
in this document needs a lock, and that is written here as the trigger.

**Failure:** out of domains, out of address spaces, out of CSpace slots and out of pids are all
`EAGAIN` or `EMFILE`/`ENFILE` — Linux answers a caller can act on. A hosted process that cannot
`fork` must be told, not stalled. Out of *memory* is the envelope's refusal, which is `ENOMEM`.

**`unsafe`:** none in the nucleus. In the adapter, the same two shapes that exist today: borrows of
its own single-threaded tables, and reads and writes of its own pages.

## Step 2's record (2026-08-20): the record exists, in fifteen host tests and no wiring

**`personality/src/process.rs`: 15 tests, zero `unsafe`, and nothing calls it.** A booting machine
behaves exactly as it did — which is the point of building the arithmetic before the plumbing, and
the reason this crate exists at all.

**Four decisions became code, and each is now a test rather than a paragraph.**

- **A pid is never a domain id and never reused within a boot.** Linux reuses pids because it wraps
  at `pid_max`; this hands out a fresh one until the counter would wrap and then answers `EAGAIN`. A
  reused pid is a `kill` delivered to whoever inherited the number, which is the oldest race in
  Unix, and a machine that has started four billion hosted processes can be rebooted.
- **Pids start at 2.** Zero is `wait`'s "any process in my group" and a `kill` target meaning the
  whole group; 1 is `init`, which this system does not have and should not pretend to be — a program
  that finds itself pid 1 may reasonably start reaping orphans.
- **A record is found by domain *and generation*.** A domain id is reused; a lookup by id alone
  would answer for whoever holds the slot now. This is the third place in this project to need that
  pairing, after the kernel's `FORGET` message and the thread-counter bug before it.
- **What survives an exec is a list, and the list is the test.** Pid, parent, group, session,
  credentials, working directory, root, and every descriptor without `FD_CLOEXEC`. The domain is the
  thing that changes.

**The exec sweep hands back what it closed, and that is a type telling the truth.** Each closed row
carried a handle the adapter holds a capability behind, so `Table::close_on_exec` takes a callback
rather than returning a count: an exec that dropped the rows silently would leak one capability per
closed descriptor for the life of the adapter, and this makes forgetting it a compile error rather
than a boot six weeks later.

**Orphans go to nobody, not to `init`.** Linux gives them to pid 1; inventing one here would be a
process that exists only to make a sentence true. A parent of zero means nothing will read that
status, and the adapter may drop the record — which is what `discard` refuses to do while a parent
is still there to read it.

**`Processes` is deliberately not `Copy`**, alone in this crate: a `Process` carries a whole
descriptor table, so the table is tens of kilobytes and a stray dereference would compile into a
memcpy of all of it on a machine whose kernel stack is sixty-four kilobytes. A build-time assertion
bounds the size, so a field added later is priced when it is written.

**Six of the fifteen tests were watched red** by deliberate edits: pids reused, the exit status
returned unshifted, a status collected twice, the generation check deleted, `wait(0)` read as "any
child", and the exec keeping its `CLOEXEC` descriptors. Each failed exactly the test that names it —
and the first three also failed *other* tests, which is what a table with real invariants does.

**What this step deliberately did not do:** signal dispositions are still `bin/linuxd`'s own table
keyed by domain rather than a field of this record. Moving them in is a later step; the reset that
an exec owes them is commented at the place it will go, because a handler surviving an exec would
call an address that is no longer code.

## Step 3's record (2026-08-20): four limits, a latent aliasing bug, and 269 KiB

**The machine holds twenty-five spare address spaces where it held five.** `MAX_SPACES` 12 → 32,
`MAX_DOMAINS` 32 → 64, `CSPACE_SLOTS` 64 → 128 — and a fourth this RFC had not counted:
`MAX_CAPABILITIES` 1,024 → 4,096, because **a descriptor is a capability in that arena**, and 64
descriptors across fifteen hosted processes is 960 of the thousand that existed. A ceiling found by
walking toward it rather than by being hit.

**The bill is printed on every boot rather than estimated here:**

```text
fixed tables   spaces 32 x 40B, domains 64 x 1736B, cspace 128 slots, arena 4096 x 40B
               -- 269 KiB of static kernel memory
```

Sizes and not counts, because `size_of` is what moves when a field is added to what a table holds —
the change most likely to make one of these expensive without anybody noticing. The line is gated
on being *said*, not on a threshold: a limit on static memory would be a gate on a linker's
arithmetic, but a report line that quietly stopped printing would take the pricing with it.

### The bug the raise would have introduced, and the assertion that will not let it back

`domain::LINUX_DOMAINS` — the bitmask the syscall entry reads once per call to decide whether a
domain's calls are foreign — was a **`u32`, masked with `% 32`**, sized by a coincidence with
`MAX_DOMAINS` rather than by construction. Raising the table to 64 without widening it would have
made **domain 33 alias domain 1**: a native domain's system calls read in Linux's dialect and
handed to the adapter, or a hosted domain's answered natively. The mask is a `u64` now, and a
`const` assertion refuses to build a table wider than the bits — verified by setting `MAX_DOMAINS`
to 128 and watching `assertion failed: MAX_DOMAINS <= u64::BITS` stop the build.

**The same shape existed in ring 3**, where `bin/linuxd` sized its signal-disposition table at 32
and indexed it `% 32`. Two hosted domains sharing a row of signal handlers is the same class of
fault with a worse blast radius. Both sides now read **one** constant — `abi::limits::MAX_DOMAINS`
— and the kernel asserts its own against it, because a constant that exists twice is a constant
that will disagree once.

### The adapter's handles are allocated now, and the kernel says where

`slot = 32 + domain id` needed no table on either side and reserved **half a CSpace against a
machine running two hosted programs**. Since a descriptor is a capability the adapter holds, that
reservation is exactly what L1 would have run out of.

The kernel takes the lowest free slot at or above a floor above its fixed grants, installs the
handle there, and sends a message — `HANDLE_METHOD`, `u64::MAX - 3`, beside `FORGET` — naming the
domain and the slot. Ordering is what makes it safe: the message is an ordinary call made by *the
hosted thread itself*, so it is answered before the foreign call that provoked it, and on a reused
domain the `FORGET` goes first so an adapter clearing its row does not clear the slot it is about
to be told. The old incarnation's slot is handed back before the new one is allocated — a stale
handle is authority over a domain that no longer exists.

**Armed** by having the kernel install the capability and *not* say where: the memory, clone and
futex self-tests all went red at once, which is what "this program can answer questions about
numbers and nothing else" looks like from the outside.

**Corrected 2026-10-16: that ordering is safe only for a domain the kernel made.** For a domain the
adapter makes itself — a `fork` child, an `execve` image — the adapter has admitted a record for it
*before* its first foreign call, under the slot's incarnation, which only `FORGET` moved. So when
the slot had held a handle before, the previous occupant's `FORGET` matched the **new** record:
it was ended as killed by signal 9, `discard` kept it for its parent, no parent was woken, and the
child's next call admitted it again as a parentless stranger. RFC 0090 step 7's fork probe found it:
the granted run hung in `wait4` on three boots of three, a trace read `note_exit` for a pid with
parent 0 one higher than `fork` had answered, and one ungranted child was collected as signal 9
where it had exited 13. Whether it hit depended on which slot the child drew, which is why every
earlier fork test passed. **Now the kernel tells the adapter at `SPAWN`**: it installs the handle
inside the adapter's own call and answers, in the same word as the id, where the handle is and
whether it replaced a predecessor's (`abi::adapter::spawned`). The adapter forgets the
predecessor there, before the child inherits anything or is admitted, so the child's first call
sends nothing, and the next occupant's `FORGET` is the one that forgets the child. And a `FORGET`
that reaps a record with a parent now wakes that parent, as an exit does.

### A fault of a known shape, seen once, and what its own instrument says about it

The first full suite after the raise produced a kernel fault in the `console=nucleus vfs=nucleus`
placement: a hosted thread reached ring 3 in **somebody else's address space**, faulting on an
instruction fetch at a garbage address. Fourteen repeats of that lane since — five immediately and
eight in a controlled run — have been clean, and it has not recurred in any other lane.

**It is a fault this project has met before and fixed.** On 2026-08-13 the cause was found in
`vm::install` — the address space was loaded before the thread recorded owning it, so a preemption
inside that window left `finish_switch` calling `enter_space(0)` and the previous `CR3` in place. The
fix (record before loading) was verified at **0 faults in 50 boots** against a prior rate of one in
ten, and an exit check was added at the paths back to ring 3.

> **Correction, 2026-08-20 (same day).** This section first said the tracker's *"the uncovered one is
> an exception return to user mode"* still stood, and that the capture pointed at that missing fourth
> check. **It is not missing.** `check_user_space(3)` is called from three places in `trap.rs` — the
> serviced page fault, the fault handed to the personality, and the faulting-domain end — and has
> been since RFC 0005 step 4. The tracker sentence was written before that and was read here as
> current. What follows is what the evidence actually supports.

**The capture says the check was clean while the thread was not, and that turned out to be a blind
spot in the check itself.** Its counter reads `exits to ring 3 with the wrong space: 0 (0 not
checked)` — all four instrumented paths clean — while the faulting thread was demonstrably in the
wrong space. Reading `check_user_space` explains it: it compares a thread's *recorded* root against
`CR3`, and when the recorded root is **zero** it returned **silently** — no counter, no trace. A
thread resumed with no space recorded is exactly what the switch replay showed, and exactly how
`enter_space(0)` leaves somebody else's `CR3` loaded. The instrument could not see the shape of the
fault it exists for.

**Both halves are closed now**, in a change of their own beside this step: a return to ring 3 by a
thread owning no address space is counted, traced with its site and thread, reported on every boot,
and **fails the boot**. So does a wrong space — which was printed in red and failed nothing, so a
detector that fired would have reported into an empty room. Armed: forcing every user return to look
rootless, and forcing every comparison to look wrong, each turned the boot red.

**What this step claims and does not claim.** It does not claim the raise caused it: the shape,
the counter and the recorded open gap all point elsewhere, and the rate is not what a new
deterministic breakage looks like. It does not claim the raise is innocent either: more concurrent
address spaces is more exposure to a wrong-`CR3` window, and that is an honest consequence of raising
the limit. What is written down is the observation, the evidence, and the next instrument — the
fourth exit check, on the exception return — which belongs to its own change with its own
verification rather than bolted onto this one.

### What did not move

The gate for the free count is **at least eight**, not "more than before": eight is a shell
pipeline's worth of hosted processes, and a future service quietly eating the headroom is caught
there rather than by the eleventh program faulting in a space that could not be installed. Armed by
putting `MAX_SPACES` back to 12 — `found 7 used and 5 free`, which is the sentence this step
exists to stop being true.

## Step 4's record (2026-08-20): a pid a coincidence cannot explain

**`bin/linuxd` holds the process table now, and `getpid` answers out of it.** The record built in
step 2 is wired: a hosted domain's first foreign call admits a process, `getpid` returns its pid,
and the kernel's `FORGET` — "this domain slot is somebody else now" — retires it.

**The gate is stronger than the one this RFC asked for.** "Two hosted processes have different
pids" would pass on almost anything; "neither equals a domain id" is a coincidence away from
meaningless, since both are small numbers. What is gated instead is a property the old scheme could
not have satisfied:

```text
linux pid      pid 2 in domain 2; pid 3 in domain 2;
               distinct pids across 2 hosted programs, 1 of which shared a domain slot
```

**Two programs ran in the same domain slot and were given different pids.** Under `pid = domain + 1`
they were both pid 3, because the number was a function of the slot. Both halves are demanded —
`distinct`, *and* at least one pair sharing a slot — because "distinct" alone would pass on a boot
where no two programs happened to share one, which is a property of the boot rather than of the
personality. **Armed** by putting `domain + 1` back: `REUSED pids across 2 hosted programs`.

**An arm that did *not* go red, reported rather than quietly dropped.** The adapter keeps an
incarnation counter per domain slot so that a stale record cannot be found after the slot is reused.
Removing the bump changed nothing any test could see — because the record is also *dropped* on
`FORGET`, and the drop always succeeds while no hosted process has a parent to read its status. The
counter is not decoration; it stops being unobservable the moment `discard` can refuse, which is the
moment `fork` gives a process a parent. Written at the code and here rather than left as a green
tick over an untested line.

**Two things this step deliberately leaves wrong**, because fixing either is a later step and
pretending otherwise would be worse:

- **`gettid` still answers the kernel's thread id plus one**, so a hosted process's main thread has
  a tid that is not its pid. Linux guarantees they are equal, and `tgkill(tgid, tid)` is where that
  matters. The fix belongs with the record's thread list, not here.
- **The exit status handed to a retiring record is `0`**, invented, because the `FORGET` message
  does not carry the domain's `Ending`. Nobody can read it — no hosted process has a parent — so it
  is a lie with no reader today and a bug the day `wait4` lands.

## Step 5's record (2026-08-20): a hosted program execs, and keeps its pid

**A hosted program called `execve` and became another program, in another domain, with the same
pid.** Three witnesses, none of which can produce another's answer:

```text
linux exec     a Linux program execed: its own domain ended and the program it became ran in another
linux exec     pid 3 kept across an exec: domain 2 became domain 3
execed pid 3                                    <- printed by the program that was exec'd
```

The kernel watched the execing domain's thread count reach zero. `bin/linuxd` reported, out of its
own page, which pid it kept and across which two domains. And the program that replaced it asked
`getpid` **in the new domain** and printed the answer. The gate demands that the last two name the
same number and that the two domains differ — which a pid derived from a domain could not satisfy,
and which is exactly why step 4 came first.

### The sequence, and the one line worth reading twice

```text
SPAWN        a domain          (DomainControl, granted at boot; the envelope allows sixteen)
PERSONALITY  Linux             (so its calls arrive at the adapter)
MAKE_SPACE                     (new — see below)
MAP_AT       code, stack       (read-execute and read-write, eagerly)
COPY_OUT     the image
SPAWN_THREAD at the entry
exec_into    the record        (same pid, new domain)
reply END_DOMAIN               (which is what ends the caller's domain)
```

**Nothing here can kill a domain**, and nothing needed to. RFC 0017 deliberately left "a supervisor
may kill its child" out, and RFC 0032 did not add it. What ends the old domain is the *reply*: the
caller is told to end, and the kernel does it to the thread that asked. An `execve` is therefore
the calling program's own last act — which is precisely what `execve` is.

### One kernel method this plan did not have

`MAKE_SPACE`, on a `Domain` capability. A freshly created domain has **no address space**: every
other way to get one is to be a thread inside the domain and have the kernel build it, and there is
no thread until the supervisor starts one — which it cannot do until the pages that thread will run
in exist. The circle is real, and one generic method breaks it. Nothing about "this domain needs an
address space" is a Linux concept, which is the test RFC 0032 set for anything the nucleus grows;
it is refused on a domain that already has one or that has threads, and it answers **nothing** — a
page-table root is a fact about the machine that no capability handed over.

### The narrowing this plan did not anticipate: there is one path

`execve` resolves **`/bin/execed`** and answers `ENOENT` for everything else. There is no file
surface yet — that is step 6 — so the program it execs is compiled into the adapter, forty-two
bytes of hand-assembly that ask their pid and print it. **A path with one answer is still a path**:
the argument is read out of the caller's memory through a capability, compared, and refused when it
does not match. What is *not* real yet is resolution, `argv`, `envp`, and anything an ELF loader
would do. Each is named here so that none of them is discovered later as a surprise.

> **All four are real as of 2026-08-30 — [RFC 0059](0059-an-execve-that-runs-a-program.md).** A
> hosted `execve` resolves a name in the directory the adapter holds, reads the file with
> `READ_INTO`, parses it with `bhaskix-elf`, maps each segment at its own protection and enters the
> program on an initial image carrying the `argv` and `envp` its parent chose. The paragraph above
> is kept rather than rewritten, because naming the four gaps is what made them a list to work
> through instead of a surprise — which is the only claim it was making.
>
> `/bin/execed` survives, and is now what it always was underneath: **a synthetic path the adapter
> answers itself**, as `/proc/self/*` is. It is kept because it is the exec that works on a machine
> with no filesystem service at all, which is four of this project's five boot lanes.

### Three mistakes, all of them arithmetic, all found by the instrument

- **The record was moved after its key was invalidated.** The first version bumped the old domain's
  incarnation *before* looking the record up, so the lookup missed, admitted a **fresh** record, and
  exec'd that — the new program printed a pid one higher than the program it replaced. The gate
  caught it as `kept='3 2 3', console says 'execed pid 4'`, which is the two-witness design doing
  the only job it has.
- **The exec record was written into the scratch area.** It sat at `REPORT_AT + 8 * 32`, which is
  where `copy_in` stages its bytes, so every copy after the exec overwrote it and the kernel printed
  the tail of a path as a pid (`pid 15 ... domain 750815947819084146`). It is past the scratch bound
  now, and placed *relative* to it so that moving one moves the other.
- **`drain_into` is named for its sink, not for consumption.** It reads from the object's beginning
  every time; a "fix" that assumed the previous read had consumed 256 bytes made the kernel print
  `mmap` record zero as a pid.

**Armed**, both halves: replying with a value instead of `END_DOMAIN` left the execing domain alive
and the self-test could not conclude; skipping `exec_into` gave the new program a fresh pid and the
gate named both numbers.

### What it cost

The adapter's `unsafe` budget rises 50 → 56 and **not one of those lines is in `execve`**: a domain
created, given an address space, mapped, filled and started, entirely through capability
invocations, dereferencing nothing. The kernel's rises 1,510 → 1,525, of which thirteen are the
exec *probe* — a hosted program has to be built by something not on the far side of the boundary it
tests — and two are the read of the adapter's record.

**`security.md` §1's T11 grows by one line**, as its own note said it would: the adapter holds
`DomainControl` now, so a compromise of it can create domains within its envelope and do to them
everything a supervisor can. A domain it creates is still **empty** — every authority it will ever
hold is one the adapter passes from what it holds, and there is no ambient root.

## Step 6's record (2026-08-20): a hosted program reads a real file

**A Linux program opened a file, read it, and printed what it read — and every byte came off a
filesystem.**

```text
linux domain   holds a directory now: hosted programs can open what is inside it and name
               nothing above it
linux file     a Linux program opened a file through the adapter's directory, read 40 of its 40
               bytes at descriptor 3, and printed them
only reachable through the subdirectory          <- the file's own contents, on the console
```

The gate demands the contents, not the count: that line is what the filesystem was built with and
nothing in the personality could invent it. The adapter's own account — which descriptor, how many
bytes, how big the file — sits beside it so that a boot where the bytes did not appear says *which*
call refused rather than leaving the next reader to guess.

**The chain has no kernel in it.** `open` is a message to `bin/vfsd` on a badged endpoint the
adapter holds; `read` is that service **lending the page of its own cache** the block is in,
read-only, which the adapter maps and copies straight into the hosted process's memory with
`COPY_OUT`. No round trip carries the bytes, the service never reads the file on anybody's behalf,
and the kernel has no idea a hosted program opened anything.

### What a hosted process's filesystem *is*

One directory capability, granted by the kernel when the filesystem service exists — which is after
the adapter starts, so it is installed into a live CSpace, the same way a hosted domain's handle is.
A hosted process can open what is inside that directory and **cannot name anything above it**,
because it holds nothing that names anything above it. That is `chroot` by construction rather than
by check, and it is RFC 0031's interface I3 in one grant.

`READ` and `DERIVE` and no `WRITE`: a hosted program opening a file for writing is told `EROFS`
rather than being lied to and finding out at the write.

### Descriptors, and the count that `dup` made necessary

A descriptor is a row in the process record naming a **slot in the adapter's CSpace**; the hosted
program sees a small integer and can name nothing else. Slots are allocated **downward from 127**
while the kernel allocates hosted-domain handles **upward from 24**, so the two cannot meet — a pair
of directions rather than two ranges, because a range is a number somebody changes on one side only.

`dup` gives two descriptors one open file, so `close` counts the rows that name a handle before
giving the capability back. That count is a new `Table::holders`, host-tested: closing the first of
two duplicates must not release what the second still names.

**Standard descriptors are installed when a process is admitted.** Without them the first file a
program opened became descriptor *zero* — its own standard input — which is the kind of wrong that
runs for a while and then reads a file when it meant to read a terminal.

### Five mistakes, and each one a boot

- **`INVOKE` where `CALL` was meant.** A directory is a badged *endpoint*, so opening a name is a
  message to a service, not an operation the kernel performs. Invoking it was refused with
  `InsufficientRights` — a refusal that says nothing about directories.
- **A writable mapping of a read-only page.** `ATTACH`'s second argument asks for one, and a page of
  the service's cache does not carry `WRITE`.
- **The lent page mapped over the adapter's own stack.** `0x1D00_0000` is eight pages of it,
  and `ATTACH` answers `SlotUnavailable` for every unusable address on purpose, so the refusal
  arrived as a `read` that returned `EFAULT`.
- **Three refusals answering one errno.** Four `open` paths and four `read` paths all answered
  `-2` or `-5`, and the record could not tell them apart — the fifth time this project has made that
  mistake. The record's second word is a *stage* now, and the hosted program still sees the one
  errno it can act on.
- **A general trace overwriting a specific one.** The stages were written, then a trace at the join
  overwrote them with a general answer, which is the same mistake at one remove.

### Two gates, and the one that could be silenced

The bright arm — the file's contents on the console — runs only where a filesystem service exists,
which is the **IOMMU lane**: the block endpoint is published only when the device is contained, so
four of the five placements have no filesystem at all and honestly skip.

**The skip was a hole and is now closed.** The first version skipped whenever the adapter held no
directory — so moving the grant to the wrong slot turned the gate *green* on the lane that was meant
to prove it. It now distinguishes: no filesystem service is a skip, a filesystem the adapter was not
given a directory to is a **failure**. Armed by moving the grant to slot 23, which now says exactly
that.

### What is not here

**`/proc/self/fd` is not built.** It needs `getdents64` and a synthetic directory, which is a second
kind of directory the adapter would have to *be* rather than hold. Named as a gap rather than
delivered quietly.

**A read past the first block answers zero**, because `MAP` lends one page — the protocol's
narrowing, not this personality's, and a file surface that reads a second block needs a method that
lends a second page. **Writing to a file is `EROFS`**, because the capability carries no `WRITE`.
**Inheritance across an exec** is implemented in the record and host-tested, and is *not* proven by
a boot gate: proving it needs the exec'd program to read an inherited descriptor, which is another
hand-assembled program.

## Step 7's record (2026-08-20): a pipe, and the reply shape it turned out to need

**Two hosted threads met through a pipe, and the reader blocked.**

```text
linux pipe     two hosted threads met through a pipe: the reader parked on an empty one,
               the writer woke it, and `through a pipe` crossed
through a pipe                                  <- printed by the reader, after waking
```

The parent makes a pipe, clones a thread, and reads while it is empty — so it must park, which the
kernel counts, because only a `BLOCK_ON` reply increments that counter and the only call in this
probe that can produce one is a read of an empty pipe. The child yields twice and writes; the parent
wakes with the bytes. **Armed both ways**: answering end of file instead of parking read
`ended true, a reader parked false`, and a writer that does not wake read `ended false, a reader
parked true` — the reader hung and its domain never ended.

**The writer can win, and a run where it did proves nothing.** One full suite failed with
`ended true, a reader parked false`: the child's write landed before the parent's read, so the pipe
was not empty when the parent looked and nobody parked. That is correct behaviour and no evidence
about blocking at all — the same shape the clone probe met on 2026-08-19 — so the test detects it,
says which attempt it was, and runs the rendezvous again rather than reporting it as either success
or failure. Four attempts, and four races is a failure with its own sentence.

**A pipe is a ring buffer in `bin/linuxd`.** Both ends belong to processes it serves, so joining
them needs no authority it does not hold; the moment a pipe became an `Endpoint` the kernel would be
holding state for a dialect it does not interpret. The arithmetic — what a short write means, when
an empty pipe is end of file rather than a wait, what a write to a pipe nobody reads answers — is
`personality::pipe`, eight host tests, zero `unsafe`, and it cannot block: it says *whether* a reader
must wait and the adapter decides *how*.

### `BLOCK_ON` needed a sibling, and the difference is one number

The mechanism from RFC 0032 step 10 parks the caller and answers **zero** when it wakes, which is
exactly what Linux's `futex` returns. A `read` answered zero has been told **end of file** — and a
shell pipeline whose reader is told that at its producer's first pause exits. So there is a second
shape, `BLOCK_ON_RETRY`: park, and when the wake comes **ask the same question again**. The adapter
answers the second time with the bytes that woke it.

The nucleus still does not know which calls resume with what — teaching it would be Linux knowledge
arriving by the back door. What it gained is a loop with a bound: sixteen parks for one call, after
which the caller is told `EAGAIN`, because an adapter waiting for a condition that never changes
would otherwise loop for ever.

**And the retry broke the boundary accounting, which is the third time that arithmetic has caught
this class of mistake.** A retried `read` asks the adapter twice for one foreign call, so the report
said `SOME UNCOUNTED`. The fault path and the frame retry are excluded by *method name*; this one
cannot be, because a retried `read` is the same number as the `read` — so the ask itself now says
whether it is a new call.

### One pool for parking, and one waiter per pipe

> **Changed 2026-12-25: any number of waiters per pipe.** Two forked readers are a second reader, so
> the case below did arise. A waiter is kept per parking slot now, and a pipe wakes all of its own.
> The same day the ends came to be counted across `fork` and `dup`, a writer to wait for room, and
> `poll` to sleep on a pipe.

A pipe reader takes a slot from the **same notification pool** a futex sleeper uses, marked with a
domain no hosted domain can have so a `futex(WAKE)` can never find it. Parking a thread is parking a
thread, and two pools would be two ways to get a wake-up wrong.

**One waiter per pipe**, which is what a pipe with one reader has. A second reader parking would
overwrite the first's slot and strand it — stated at the code rather than guarded, because nothing
here creates a second reader yet and a guard for a case that cannot arise is a guard nobody can
test.

**The wake comes after the bytes**, which is the ordering `notify::signal` keeps for the same
reason: a reader woken before the ring was written would find it empty, park again, and hold the
wake it was given. And a reader parked on a pipe whose **last writer closes** is woken to be told so,
or it waits for bytes nobody will write.

### The probe was assembled by a script

Three earlier hosted probes in `kernel/src/lib.rs` had a jump or a `lea` off by one, each costing a
boot: the offsets, the padding and the labels were counted by hand. This one is a script's output —
it lays the parent, the child and the message out, then patches its own branch displacements. The
array in the source is what that script printed.

## Step 8's record (2026-08-20): a fork that copies, and a register file that does not

**A hosted program forked, and its child ran in its own copy of its parent's memory.**

```text
linux fork     a Linux program forked: the child is pid 6, 8192 bytes of its parent's memory
               were copied into it a kilobyte at a time, and the child printed what its parent
               had written there
copied!                                         <- printed by the child, from its own page
```

The parent maps two pages, writes eight bytes into one of them, forks, and yields; the **child**
prints what is at that address in its own address space. A fork that made a domain and started a
thread but copied nothing prints zeros — armed exactly that way, and the gate went red.

**No new kernel mechanism.** `SPAWN`, `PERSONALITY`, `MAKE_SPACE`, `MAP_AT`, `COPY_IN`, `COPY_OUT`,
`SPAWN_THREAD` — every one of them already existed, and the fork is a hundred lines of ring 3 code
over them. The child's first instruction is a **trampoline** the adapter writes into a page of the
child's own memory: `xor eax, eax; movabs rcx, rip; jmp rcx`. That is what makes `fork` answer zero
in the child and the child's pid in the parent without the nucleus having to start a thread from a
register image.

### The measurement, and why it is not the argument this RFC expected

**8,192 bytes, two invocations per kilobyte.** The number the plan wanted was a *ratio* — how much
worse copying is than copy-on-write — and it is not the number that matters yet, because what step 8
actually found is that **a fork can only copy the regions the personality knows about**.

> **No longer true as of 2026-09-23**, and the paragraphs below are kept as the record of how the
> defect was found rather than as a statement of what `fork` does.
> [RFC 0084](0084-a-fork-the-kernel-copies.md) gives the copy to the kernel, which has the source's
> region map: a child inherits its parent's code and stack whoever mapped them, and the gate's byte
> count went from 8,192 to 16,384 — the four frames the probe's parent held, two of which the
> adapter has never seen. The reason this was not done sooner was measured on 2026-09-22 and was
> wrong: the expense is the crossing, not the megabytes.

The adapter knows a region because it answered the `mmap` that made it. A program the *kernel*
started by hand — every hosted probe in this tree — has code and a stack the adapter never saw, so a
fork of it copies neither. The probe had to be rewritten twice to learn this: the first version wrote
its marker into a kernel-mapped page and the record honestly said `0 bytes copied`; the second copied
the page but left the child jumping into code its space did not contain, and the fault counter went
up by one. The third maps a page, **writes its own forking routine into it eight bytes at a time**,
makes it executable, and jumps in.

So the trigger for stage 2 stands unfired, and the honest reason is that nothing here yet forks
anything big enough to argue about. The number to beat is recorded — two invocations per kilobyte —
and the workload that makes it matter is L2's.

### What a forked child does not get, and why it is not a detail

The child arrives with **`rax` zero, its parent's stack pointer, and its parent's instruction
pointer**. Every other register is empty. The parent's registers exist only in the CPU, and the entry
stub saves the caller-saved set alone — RFC 0032 step 8 recorded that narrowing and named its price:
*widening it means widening the hottest path in the system*.

A hand-written program survives that; a compiled one does not, because a Linux `syscall` preserves
the callee-saved registers and every caller relies on it. **So this is a fork that copies an address
space correctly and hands the child a register file it should not have to accept.** `fork` is an L2
requirement, and L2 is where that has to stop being true — by widening the entry stub and paying for
it on every system call, measured.

### Two mistakes, both bookkeeping, both caught by the machine

- **`mprotect` did not update the region list.** The child's copy was mapped with the protection the
  region was *created* with, so a page the parent had made executable arrived writable-and-not —
  and the child faulted on its first instruction, at `rip 0x5000001b`. The list follows the mapping
  now, and a host test says so.
- **The report line quoted the gate's marker.** Two arms that should have gone red stayed green,
  because the kernel printed `copied!` in its own sentence and the gate found it there. The marker
  is the *child's* to print, and the report no longer says it.

## Step 9's record (2026-08-20): a status a parent can read, and one `EFAULT` that was the kernel's

**A hosted parent forked, waited, and collected the number its child chose.**

```text
linux wait     a Linux program forked, its child ended, and the parent collected pid 8 with
               status word 0x700
s=7                                             <- printed by the parent, decoded itself
```

`0x700` is Linux's encoding of *exited, status 7*, and `s=7` is the parent shifting it back. The
byte the child put in its register travels into the record, through `wait4`, and out again — and a
`wait4` that invented a status prints `s=0`, which is what the record held before this step. **Armed
exactly that way**, and a second time by never waking a parked parent: `ended false, wait4 answered
-2`, the parent still asleep and its domain never ending.

### Without `BIND`, and the reason is better than the plan

This step was written as *"`wait4` on domain death, over `BIND` and the notification pool"* — the
adapter would watch each child domain die and learn of it by signal. It does not, because **a death
carries no status and the call that ends a process does**. `exit_group`'s argument is in a register
the adapter is holding at the moment it answers; a fault that kills a program names the signal in
the same place. So the status is recorded where it is *known*, and the death notification would have
added a second path that knew less.

What `BIND` is still for is written down rather than dropped: a hosted domain ended by **something
other than the adapter** — a supervisor killing it — is a death the adapter never serves and would
learn about only that way. Nothing does that yet, and the day something does is the trigger.

### The `EFAULT` that was the kernel's fault, not the program's

The parent's `wait4` collected the child and then answered `EFAULT`, and the probe printed nothing.
The cause was not in the personality: **`COPY_OUT` cannot write into a lazily mapped page**. A
supervisor writes through the kernel's own view of the frames, and a page a hosted program has
mapped but never touched *has* no frame — so writing `wait4`'s status word into a fresh buffer
failed, and would have failed identically for `pipe2`'s descriptor pair and every `read` into memory
the program had just allocated.

`copy_across` commits the page now, on **outward** copies only: a supervisor's write does exactly
what the program's own first write would have done. A *read* of an untouched page stays a read of
zeroes, because allocating a frame to prove that would turn an inspection into a change. The
mechanism is the fault handler's own body, refactored into a lookup and a body so that it can be
called for a space that is not the one `CR3` holds — and it added not one line of `unsafe`.

**Three of this project's own bugs were the same shape**: the lazily mapped `MAP_AT` that `COPY_OUT`
could not read at RFC 0032 step 4, the exec image copied into an eagerly mapped page because of it,
and this. The rule that emerges is worth keeping: *a supervisor's write to a domain is a write, and
a write commits*.

### What step 4 left wrong, and what is now right

- **The invented exit status is gone.** `exit_group` records what it was given; a fault that kills a
  program records `Signalled`, which `wait` encodes differently and a shell prints "Segmentation
  fault" from.
- **A record whose domain slot is reused** is retired as killed rather than as exited-zero, because
  something outside ended it and nobody can say with what.

~~**What is still not done**~~ **Done 2026-12-25** (`bin/linuxd` keeps the capability across the exec
and gives the domain back once it has ended; the paragraph below also undercounted it, because the
slot that ran out was the machine's own table of sixty-four): an exec'd or forked domain is not
*reaped* — its slot is held until the boot ends. `wait4` collects the **record**, which is what a parent reads; giving the domain's slot
back needs the adapter to hold the child's `Domain` capability after the exec, and it drops it. That
is a slot per exec, bounded by the envelope's sixteen, and it is named here rather than left for
somebody to find at the seventeenth.

## Step 10's record (2026-08-20): a `/proc` that cannot leak what it has never seen

**A hosted program read `/proc/self/status` and `/proc/self/maps` about itself**, and what it
printed is its own:

```text
Pid:	9
PPid:	0
0000000052000000-0000000052001000 rw-p 00000000 00:00 0
```

That last line is the page the program mapped a moment earlier — the personality's own region list,
written back in Linux's format to the program that made it. **Armed** by generating the line one
page off, and by sending `/proc` to the filesystem service instead of generating it: both went red.

### The leak test is a host test, and that is the point

A boot gate can only look for what somebody thought to forbid. The check that matters enumerates
what is **allowed**: `personality::proc`'s own test walks the generated text and fails on any field
name outside a list of five, and asserts that `maps` contains no path column — which is where a leak
would hide, and there is not one.

**The text is generated in a crate that has never seen a capability**, and that is the whole design
rather than tidiness. A file written where the capabilities are is one careless interpolation away
from publishing one; `personality::proc` cannot name a domain, a slot or a physical address because
it has no way to obtain any of them. Its `unsafe` budget is zero and its inputs are two integers and
a region list.

### What is in it, and what is deliberately not

`status` and `maps`, because they are what programs actually read about themselves: a runtime asks
`status` for its own pid when it cannot trust `getpid` across a `clone`, and every allocator, garbage
collector and crash handler walks `maps`. **`cmdline` and `environ` are absent** and answer `ENOENT`
— they wait on an `execve` that carries argv, which this personality does not have, and an empty file
would be a lie where a refusal is a fact a program can act on.

**Only `self`.** `/proc/<pid>/` of another process is a question about somebody else, and answering
it means deciding whether the asker may — a permission question this personality has no answer for
yet, and one that must be answered rather than assumed.

### One mistake, and it is the same one twice

`from_path` compared the **whole buffer** against a name. A path arrives as C sees it: the name, a
`NUL`, and whatever else was in that memory behind it — sixty-four bytes compared against six, which
never matched, so both opens were refused and the probe printed nothing. It stops at the `NUL` now,
and a test feeds it a path in exactly the shape it arrives in.

**And the report line was corrected to claim only what the kernel saw.** It said a program *read*
both files, on a boot where both opens had been refused; what the kernel can see is that a program
ran and ended, and what it read is on the console for the boot test to find.

## Alternatives considered

| Alternative | Why rejected | Would reconsider if |
|---|---|---|
| **One domain per *workload*, several Linux processes inside it** | Two processes in one domain share a page table, so one can read the other's memory. It keeps "a Linux compromise is not a system compromise" and quietly loses "a Linux compromise is not a compromise of every other Linux process", which is what an application actually expects. Cheaper in domain slots, and the slots are a constant | A workload whose processes are mutually trusting by construction *and* a measured slot shortage that raising the constants cannot fix |
| **pid = domain id** (what the code does today) | Breaks `execve`, which must change the domain because `START` refuses a domain with threads; leaks a Bhaskix identifier; and ties a Linux lifetime to a Bhaskix one | Never. The two lifetimes are genuinely different |
| **The descriptor table in the hosted domain's CSpace**, as capabilities it cannot name | More faithful in one sense, but it makes the nucleus hold per-fd state for a dialect it does not interpret — the exact thing RFC 0032 spent ten steps and a ratchet removing. It would also hand a hosted process CSpace slots, which is I3's line | A second personality wants the same mechanism, so it stops being Linux-shaped state |
| **A kernel `fork` primitive first** | It is mechanism added before a measurement, which is the mistake RFC 0032 avoided by adding methods only when a step needed one. Stage 1 is buildable today and produces the number | The staged trigger above fires |
| **`execve` in place, via a new `REPLACE_IMAGE` method** | It needs the kernel to tear down an address space *with the caller's own thread running in it*, which is a harder guarantee than "make a new domain and end the old one" for no gain the record cannot give | A measurement shows domain creation dominates exec cost, and the teardown can be shown safe |
| **A pipe as an `Endpoint`** | The kernel would hold state for a Linux concept; and endpoints are authority, where a pipe is a buffer | The two ends are in different workloads, which is a different feature and needs its own RFC |
| **One adapter per hosted workload** rather than one per machine | Would relieve the CSpace ceiling and shrink the blast radius of an adapter bug, at the cost of a table naming which service serves which domain on the hot path — which RFC 0032 refused with a trigger ("a second dialect") | The CSpace ceiling cannot be raised far enough, or the blast radius argument wins on its own |

## Impact on existing design documents

| Document | What becomes wrong |
|---|---|
| [architecture.md](../architecture.md) §8 | **A6**'s row says *what a hosted process is* stays open. If this is accepted it is closed, and A6 with it |
| [RFC 0031](0031-linux-compatibility-as-an-adapter.md) | Unresolved questions **1** (what a process is) and **2** (where the descriptor table lives) are answered here; **3** (does a hosted process ever get a notification) is still open and is restated below |
| [RFC 0005](0005-linux-abi-compatibility.md) | Its Tier 1 surface assumes a descriptor table without saying whose. This RFC says whose |
| [security.md](../security.md) §1 | **T11**'s note lists what the adapter holds. Files, directories and pipes join that list, and the note must say that an adapter compromise now reaches every hosted process's files — which is *more* than it reached on 2026-08-20 |
| [roadmap.md](../roadmap.md) | L1's row can name its prerequisites precisely once this is settled |
| `bin/linuxd`'s package manifest | The finding from RFC 0032 step 10 — the grammar cannot say *write-only* or *sixteen* — becomes pressing, because the list is about to grow |

## Security implications

**New authority: yes, and it is the adapter's.** To serve `execve` the adapter needs
`DomainControl` — the authority to create domains — and a directory capability to resolve paths
against. Today it holds one endpoint, three pages, a write-only console and sixteen notifications.
After L1 it holds the power to make domains and to reach a filesystem subtree. That is a real
increase and this RFC will not describe it as anything else: **a compromised adapter would reach
every hosted process's files and could create domains within its own envelope.** What it still could
not do is name a capability it was not given — no ambient root, no device, no memory outside what it
holds.

**Reachable without a capability: nothing new.** A hosted process still holds none and can name
none. Every number this RFC adds to a hosted process's world — pid, uid, fd — is an index or an
invention.

**New parsers for untrusted input: yes.** Paths, `argv`/`envp` vectors, and the ELF images an
`execve` loads. The ELF loader is already fuzzed (RFC 0005's campaign, 2026-08-13); the path and
argument decoders are new host-fuzz targets and are named in the testing plan.

**Scope movement:** none out. **T11** stays in scope and its note grows.

## Performance implications

Three numbers, none of which exists yet:

1. **`execve` cost**, split into domain creation, ELF load and record transfer. Compared against the
   same binary started by `bin/sup`, which is the native shape of the same act.
2. **`fork` by copying**, per megabyte of working set — the number that decides whether stage 2
   happens.
3. **The descriptor path**, one `read` through the adapter versus the same read by a native program
   through `bin/vfsd`: the containment cost for files, measured the way RFC 0031 measured it for
   system calls (the instrument is already there and already prints).

Raising `MAX_SPACES`, `MAX_DOMAINS` and `CSPACE_SLOTS` costs static kernel memory and nothing else:
an `AddressSpace` is three words plus a heap-allocated region map, a domain slot is a table entry,
and a CSpace slot is one `Option<SlotRef>`. The bill is arithmetic and belongs in the step that
raises them.

## Testing plan

- **Host:** the process table, pid allocation, descriptor inheritance and `CLOEXEC` semantics, the
  exec-survival list, and Linux's exit-status encoding are pure logic in `personality/` — host tests,
  zero `unsafe`, no QEMU.
- **QEMU:** one gate per act, each negative-armed. A hosted program that `execve`s and **keeps its
  pid**; a `fork` whose child sees its own memory change and the parent's not; a pipe that blocks a
  reader until a writer writes; a `wait` that returns the child's status; a process that cannot read
  another hosted process's memory (RFC 0031 Test 1, in the shape only two hosted processes can fund).
- **Real hardware:** nothing here needs it.
- **Fuzz:** the path decoder and the `argv`/`envp` vector reader, both host targets, both reading
  process-supplied pointers.

## Unresolved questions

1. **Does a hosted process ever get a `Notification`?** RFC 0031's question 3, still open. `epoll`
   wants one and this RFC does not need one, so it is deferred to whoever builds `epoll` — with the
   note that answering yes puts a Bhaskix concept inside the Linux boundary and should be argued,
   not slipped in.
2. **Sessions, controlling terminals and job control.** L1's shell utilities need `setsid` and
   `tcsetpgrp` to be *something*. The record has the fields; what a controlling terminal **is**, when
   the console is a capability and not a device file, is a question this RFC leaves open.
3. **How many adapters.** One per machine today. The CSpace ceiling and the blast radius both argue
   for more; the hot-path lookup argues for one. Decided by the first of those to bite.
4. **`vfork` and `posix_spawn`.** Both exist to avoid `fork`'s copy, which is stage 1's whole cost.
   If stage 2 lands, both become ordinary; if it does not, `posix_spawn` may be the cheaper thing to
   make fast.
5. **What a hosted process is told about CPUs and memory.** `sched_getaffinity` already answers four
   as a stated narrowing; `sysconf`, `/proc/meminfo` and `getrlimit` will each need the same
   decision, and the envelope is the honest source for all three.

## Implementation plan

Ordered so that each step is provable on its own, and front-loaded with the limits, because every
later step consumes them.

1. **This document**, plus the corrections it names in `architecture.md` §8, RFC 0031's unresolved
   list and the tracker. ✅ *Delivered 2026-08-20 — six documents, and two of them said something
   that had been quietly wrong for longer than this RFC has existed: RFC 0005's Tier 1 paragraph
   names `getpid`, `execve` and `wait4` without ever saying whose descriptor table or whose pid,
   and `roadmap.md`'s L1 row listed prerequisites that are all downstream of a decision nobody had
   taken. `security.md` §1's T11 states what an accepted RFC 0033 would add to the adapter's
   authority **before** it is added, which is the only time such a note is worth anything.*
2. **The record, host-tested, with nothing wired.** `personality/` grows a process table: pids,
   parents, groups, descriptors, the exec-survival list, the exit-status encoding. Pure logic, zero
   `unsafe`, no behaviour change on a booting machine. ✅ *Delivered 2026-08-20 — see the record
   below.*
3. **The three limits, raised and measured.** `MAX_SPACES` 12 → 32, `MAX_DOMAINS` 32 → 64,
   `CSPACE_SLOTS` 64 → 128, and the adapter's `base + domain id` slot scheme replaced by an
   allocated one. The bill printed in the boot report beside the counts that already print. Gated by
   the existing "each program in its own address space" check, extended to say how many are free.
   ✅ *Delivered 2026-08-20 — four limits, not three; see the record below.*
4. **`getpid` stops being the domain id.** The adapter allocates pids; the record maps them. One
   gate: two hosted processes have different pids and neither equals a domain id. ✅ *Delivered
   2026-08-20 — with a stronger gate than the one written here; see the record below.*
5. **`execve`**, end to end: `DomainControl` granted to the adapter, a path resolved, an image
   loaded, a new domain started, the record moved, the old domain ended. The gate is **pid
   stability** — a hosted program that execs and reports the same pid on both sides. ✅ *Delivered
   2026-08-20 — with one narrowing this plan did not anticipate and one kernel method it did not
   have; see the record below.*
6. **Descriptors and `/proc/self/fd`**, with `open`, `close`, `dup`, `read`, `write` on files, and
   inheritance across exec. ✅ *Delivered 2026-08-20 — without `/proc/self/fd`, which needs
   `getdents64` and a synthetic directory; see the record below.*
7. **Pipes**, and a blocked reader woken by a writer — `BLOCK_ON`, unchanged from step 10.
   ✅ *Delivered 2026-08-20 — `BLOCK_ON` turned out to need a sibling; see the record below.*
8. **`fork` by copying**, with the measurement that decides whether stage 2 exists. ✅ *Delivered
   2026-08-20 — and the measurement is not the number this plan expected to argue about; see the
   record below.*
9. **`wait4` on domain death**, over `BIND` and the notification pool. ✅ *Delivered 2026-08-20 —
   without `BIND`, and the reason is better than the plan; see the record below.*
10. **The `/proc` subset**, and the leak test: nothing in it names a Bhaskix object. ✅ *Delivered
    2026-08-20 — two files, and the leak test is a host test rather than a gate; see the record
    below.*

# Bhaskix

**An open-source, AI-native, enterprise operating system — built from scratch, from India.**

Bhaskix is not a Linux distribution. It is a new operating system built around its own kernel,
designed from the ground up with security, virtualization, scalability, and artificial intelligence
as core architectural principles rather than optional additions.

**A direction under consideration: run the Linux software ecosystem without being Linux.** Linux
has accumulated powerful security mechanisms around a mature traditional architecture; Bhaskix
explores what becomes possible when authority, isolation, service separation and device
containment are architectural primitives from the first line. Compatibility would be an *adapter
above* Bhaskix's own services — never a Linux kernel underneath, and never a reason to reproduce
Linux's kernel architecture inside Bhaskix. Two properties have to survive that path or it is not
worth having: Linux `root` is not Bhaskix authority, and a compromised Linux application is not a
compromised system. → [RFC 0031](docs/rfc/0031-linux-compatibility-as-an-adapter.md), a draft

> **A direction, not a commitment.** ~~Today it runs a static Go binary and nothing larger. No
> shell utility, web server or database has ever run here.~~ **Stale since 2026-08-27, corrected
> 2026-09-30:** a static BusyBox nobody here built runs its `echo` applet and its `sh`, gated on
> every boot -- and since 2026-10-31 that `sh` forks, so `uname -a` typed at it runs
> ([RFC 0096](docs/rfc/0096-a-fork-glibc-can-make.md)), a thread made glibc's way can be joined
> ([RFC 0097](docs/rfc/0097-threads-glibc-can-join.md)), and an exec'd program can read its own path
> ([RFC 0098](docs/rfc/0098-a-program-that-can-find-itself.md)), and the vfork Go starts a program with holds
> its parent as Linux's does ([RFC 0099](docs/rfc/0099-children-a-shell-and-go-can-start-and-hear-from.md)); ~~no web server or database has ever run here. The web server that will be tried first
> is named — a static Go `net/http` server under sixteen concurrent clients
> ([RFC 0086](docs/rfc/0086-the-motivating-workload.md)) — and it does not run yet.~~ **Since
> 2026-10-01 a static Go 1.27.1 `net/http` server runs** in a Linux domain and serves sixteen
> keep-alive clients — thirty seconds on every push and five minutes nightly, every response checked
> ([RFC 0086](docs/rfc/0086-the-motivating-workload.md)); no database has ever run here. The milestones
> are written down as [L1–L4](docs/roadmap.md#linux-compatibility--l1-to-l4), every one of them
> unmet, and nothing in this repository will say otherwise before a test proves it.

**Bhaskix** — from *bhāskara* (भास्कर), Sanskrit for "the light-maker", the sun; and the name of two
of India's great mathematician-astronomers. Bhāskara I (c. 600–680 CE) was the first person known to
have written Hindu-Arabic numerals with a circle for zero, and gave a rational approximation of the
sine function that stood for centuries. Bhāskara II (1114–1185) worked out results in what would
later be called calculus, five hundred years before Newton and Leibniz.

The `-ix` is the Unix lineage, the same suffix Minix and Linux carry.

**Created and developed by [Tarun Kumar Kushwaha](AUTHORS.md)** — original author and project lead.

> **Status: Phase 3 — enterprise features, from 2026-10-07.** Phases 1 and 2 are complete: M1
> through M6, M7 through M9 on top of them, and every Phase 2 bullet — Phase 2's self-hosting clause
> was moved to L2 rather than met, and stays in the gaps below.
>
> Boots on UEFI and BIOS. Every CPU exception produces a decoded diagnostic instead of a triple
> fault. A buddy physical allocator and a slab heap; address spaces with W^X by construction;
> demand paging and copy-on-write. Threads across four CPUs with per-CPU runqueues, a fair class
> and tickless idle. Ring 3, `SYSCALL`/`SYSRET`, and capabilities with transitive revocation.
> Synchronous IPC with badges, shared memory, notifications, and interrupts delivered to a domain.
> An IOMMU giving a device its own translations. A journalled, writable filesystem with a page
> cache. Process management that is capability-shaped rather than POSIX-shaped: no `fork`, no pid,
> no signals — a **supervisor in ring 3** creates a domain, grants it authority one piece at a time,
> starts a program in it, **ends it if it will not end itself**, and reaps it. Ending a running
> domain landed on 2026-09-15 ([RFC 0080](docs/rfc/0080-ending-a-domain-that-is-still-running.md));
> until then this sentence read "starts a program in it, and reaps it", and a supervisor that could
> not stop what it started was the gap.
>
> **And the POSIX shapes exist above that, not inside it** — which is the claim, not an exception to
> it. A hosted Linux process has a pid, can `fork`, and since 2026-09-15 can `kill`
> ([RFC 0079](docs/rfc/0079-a-signal-a-process-may-send-another.md)): all of it invented in ring 3
> by `bin/linuxd`, which decides who may signal whom from the **process tree** it maintains, because
> Linux uids are not authority here and a rule phrased in them would be a lie. The nucleus still has
> no pid and no signal.
>
> **And since 2026-09-21 a hosted process can *catch* one**
> ([RFC 0083](docs/rfc/0083-a-signal-a-process-can-catch.md)): it installs a `SIGTERM` handler and
> the handler runs — whether it signalled itself, or signalled a child going to sleep or to read a
> pipe nobody writes to. (Corrected 2026-09-28: this said the signal "arrived while it was parked";
> the probe sends it straight after the `fork`, so whether the child was already asleep is not
> ordered, and the line it prints now says so.) `SIGKILL` stays uncatchable in the arithmetic rather than by a check,
> a handler is not entered on top of itself, and a forked child inherits its parent's handlers as it
> does on Linux. **Two limits, stated because they are real.** Delivery happens at a system call or
> a fault and nowhere else, so a process that makes no calls does not receive its signal where Linux
> would deliver it at the next timer tick — the boot prints signals raised against signals delivered,
> so that gap is a number rather than a sentence. **That sentence was false until 2026-09-23**: the
> figure was printed only inside the gate's *failure* branch, so it had never appeared on a passing
> boot, and the gate's own condition does not include it — a boot could lose a delivery, stay green,
> and say nothing. It is printed on every boot now, and a mismatch prints a phrase a tool can count. And a defect filed the same day, twice seen and
> **open**, has a signal occasionally raised and never delivered at all; it is this work's own and
> `TRACKER.md` §3 says so.
>
> **And since 2026-09-23 a forked child gets its parent's memory**
> ([RFC 0084](docs/rfc/0084-a-fork-the-kernel-copies.md)) — all of it, where before it got only the
> part `bin/linuxd` happened to remember. The adapter copied the regions it had answered `mmap` for,
> so a child arrived without its parent's code and without its parent's stack; the kernel copies the
> address space now, one method on a domain capability, at 140 cycles a page against the 213,404 the
> supervisor's kilobyte-at-a-time path cost. The refusals are the interesting half: a region whose
> frames belong to a shared-memory object, or to a device, is **skipped and counted** rather than
> reproduced, because handing a child memory nobody granted it would be manufacturing authority
> rather than copying a space. A fork can now fail because a domain's memory envelope is full, which
> is correct and was not previously possible. And a **user-mode shell** that reaches all of it through
> capabilities it holds and nothing else — the block driver, the console, and the filesystem each
> run as services in their own domains, outside the kernel.
>
> **What is not here.** **This paragraph was stale on three counts until 2026-08-23**, and said so
> about things that had shipped four to six days earlier — IPv6, a sockets API and package
> management. All three are done: [RFC 0029](docs/rfc/0029-ipv6.md) landed IPv6 as a second address
> family on 2026-08-18 with both families measured on one boot, `bhaskix-sock` has been the sockets
> API since 2026-08-17, and packages install, run and remove at the shell with manifest-derived
> grants since 2026-08-19. Networking itself has been real since 2026-08-15: a virtio-net driver, a
> protocol service and a TCP service, each in its own domain, carry a byte stream both directions
> through rings the connecting *program* owns and hands over as capabilities, with the cost measured
> rather than argued about.
>
> What is genuinely not here: **no libc and no self-hosting** — no libc by design, since the roadmap's libc item
> was resolved into the Linux personality ([RFC 0005](docs/rfc/0005-linux-abi-compatibility.md), accepted as amended
> 2026-10-07), which runs Go
> binaries in ring 3 ~~but its file and socket tiers are not started~~ *(stale, corrected
> 2026-09-30: files and directories have been served since 2026-08-23 and UDP sockets since the
> same day)* — and ~~**TCP and `epoll` for hosted programs are not built**~~ *(TCP's server side
> since 2026-09-30: a hosted program listens, accepts and echoes a host client, gated)* ~~**`epoll`
> for hosted programs is not built**~~ *(built 2026-09-30, edge-triggered, gated by a probe served
> only through `epoll_wait`)* — ~~what stands between it and a real network server is now the Go
> server itself, which has not yet been run here~~ *(it runs and is gated, 2026-10-01; Go's
> signal-based preemption is refused, so it is preempted cooperatively only)*. **No cryptography at all**; a
> grep for eleven primitive names returns nothing, and where it will come from is a decision RFC
> that has not been adopted. **USB is a keyboard and nothing else** — no storage, no hubs, no USB 3
> — and a machine with no i8042 *and no IOMMU* still has no keyboard, because a bus master nothing
> translates for is refused rather than driven. The ELF
> loader has had its 24 hours of fuzzing, as of 2026-08-13, with no crash and no artifact.
>
> **It runs on physical hardware, and as of 2026-08-23 somebody has read what it printed there.** A
> Lenovo ThinkSystem SR550, booted from media mounted over its BMC: sixteen CPUs online of sixteen,
> 185,089 lock acquisitions checked with no ordering violation, no frame lost, and an RT wake
> latency whose **worst case was 1.532 µs against a 50 µs target** — a figure this project had only
> ever been able to record as unmet-under-emulation. The full 19,550-byte report is kept.
>
> It took three boots to get there, and the reason is worth the sentence: the machine has **two**
> serial ports and this kernel only ever probed one, so it spent two boots writing a report nobody
> could carry.
>
> ~~**What is still QEMU:** the IOMMU.~~ **Not since 2026-08-25.** That sentence said containment was
> an emulator claim because the IOMMU bring-up was gated on a virtio block device no real server
> has. [RFC 0049](docs/rfc/0049-every-unit-the-firmware-named.md) programs **all four units** on the
> SR550, measured there, and on 2026-09-06 an Intel X722 on that machine was given its own page
> table and domain. Containment is a claim about hardware now.
>
> **And as of 2026-09-06 it talks to a real network card**, which is further than "no NIC driver but
> virtio" and much less than networking. Following
> [RFC 0072](docs/rfc/0072-a-driver-for-the-nic-this-machine-has.md), on the SR550: the bus was
> walked and the four X722s named (`8086:37d1` at `b1:00.0-3`), one was contained by the IOMMU, reset
> through a register window the kernel mapped, given admin queues in memory the kernel allocated and
> addressed in the device's own translation — and it **answered a command, reporting firmware
> 3.10**. Every register offset came from Intel's public C620 datasheet, cited to its table; no
> driver source was read, so the licence question
> [RFC 0071](docs/rfc/0071-drivers-for-hardware-that-already-exists.md) raises never had to be
> answered. ~~**No packet has moved.** A receive queue needs the device's Host Memory Cache
> programmed first, and that is not written.~~ **Packets moved the next day** (this paragraph said
> otherwise until 2026-10-08): the X722 transmits and receives from ring 3 since 2026-09-07, and on
> 2026-09-13 a host on the machine's network pinged it and **it replied** — ARP and ICMP answered
> on physical hardware. An address from DHCP, an exchange this machine starts, and TCP have not
> run there yet.
>
> **And as of 2026-10-11 it boots there through its own loader with a measured boot the TPM
> vouches for** ([RFC 0089](docs/rfc/0089-a-boot-the-tpm-records.md)). `bhaskixboot.efi` measures
> the kernel and initrd through the firmware's TPM 2.0 and carries the event log to the kernel; the
> kernel finds the TPM through ACPI and grants one register page to `bin/tpmd`, which reads the PCRs
> itself and replays the log with the tree's own SHA-256. Read off the SR550: `log and TPM agree on
> PCRs 0-7, 9: 47 events replayed (sha256), in bin/tpmd over FIFO`. It took a second boot — the
> first was red, rightly, and found two defects, both fixed the same evening — and the TPM had to be
> switched from 1.2 to 2.0 first. ~~**It enforces nothing**: a changed kernel still boots, recorded;
> signing waits on key custody.~~ **Since 2026-10-29 the loader also checks a signature** over the
> kernel, the initrd and `boot.conf`, and with Secure Boot on refuses a set that fails it
> ([RFC 0091](docs/rfc/0091-a-boot-its-owner-signed.md)). Key custody is decided
> ([GOVERNANCE.md](GOVERNANCE.md) §5), but **the project's own keys do not exist yet**: the preview's
> loader trusts no key, the lead's key ceremony is prepared and rehearsed but not run, and the first
> signed release is the one after the preview. An owner can sign their own boot today —
> [the guide](docs/guide/secure-boot.md).
>
> **Since 2026-11-01 two more of Phase 3's rows have begun, each with its limit stated.** An
> **audit log** ([RFC 0101](docs/rfc/0101-a-log-that-cannot-be-quietly-edited.md)): every
> capability grant, derivation and revocation made through a system call, and every domain created
> or ended, is recorded in a hash chain `bin/auditd` keeps on the disk, a grant is refused when the
> log is full, and a host tool names any record edited since -- but nothing anchors the chain's
> head yet, so a log replaced whole is not detected. And **two boot slots**
> ([RFC 0100](docs/rfc/0100-an-update-that-cannot-go-back.md), steps 1 and 2 of 3): the loader
> boots from a second disk holding sets A and B, spends a trial's boot before taking it, and falls
> back when a set does not verify; and since 2026-11-03 a **rollback counter** in the TPM refuses a
> genuinely signed set older than the newest one booted as the active slot -- but nothing in the
> running system writes a slot yet, and a TPM whose owner has no password lets anything that can
> command it delete the counter.
>
> Nothing here should run anywhere that matters — see [SECURITY.md](SECURITY.md).
>
> **The design documents still have one author and no independent reviewers.** Phase 0's exit
> criterion asks for two people who did not write them, and that is genuinely unmet rather than
> quietly marked done.
>
> [TRACKER.md](TRACKER.md) is the single source of truth for what is *proven* versus what merely
> compiles, and it records the gaps rather than hiding them. This block is a summary of it; where
> they disagree, TRACKER wins. **[docs/progress.md](docs/progress.md)** is the chart of it — every
> RFC from draft to acceptance, generated, and gated so it cannot go stale.
>
> The design documents were written first, deliberately: kernel projects that begin with a clear
> architecture evolve; those that begin with code rewrite.

---

## Try it

```sh
tools/setup-dev.sh   # rust, qemu, limine, xorriso -- once
make demo            # builds it, boots it, hands you the shell
```

Two commands. You will watch the machine check itself — **every line of that
report is a claim it just tested** — and then land at a prompt:

```
bhaskix$ ls /
bhaskix$ cat etc/hostname
bhaskix$ caps
bhaskix$ pkg list
bhaskix$ dmesg
```

`Ctrl-A` then `x` to leave. It is an emulator with two disk images under
`build/`; nothing touches your machine. The writable one is kept from one demo
to the next, so what you install is still there next time (since 2026-10-30,
[RFC 0095](docs/rfc/0095-a-disk-that-keeps-what-was-written.md));
`make demo-fresh` starts from a new one.

`make demo` boots the machine the gates run against — two disks, a network, an
IOMMU containing them, a USB keyboard. `make run` boots a bare one instead: a
single read-only disk and no network, which starts faster and can do much less.

**The docs** — a knowledgebase of thirteen pages, where every command shown was
run and every output is a transcript of that run — start at
[docs/guide/](docs/guide/README.md):
- **Start here:** [What Bhaskix is](docs/guide/overview.md) and
  [Get started](docs/guide/get-started.md);
- **Install and run:** [Build from source](docs/guide/build-from-source.md) and
  [Run it on a real machine](docs/guide/real-hardware.md) — there is no
  installer, and that page says what a boot writes;
- **Use:** [The shell and packages](docs/guide/shell-and-packages.md) and
  [Linux programs](docs/guide/linux-programs.md);
- **Secure:** [The security model](docs/guide/security-model.md) and
  [Sign your own boot](docs/guide/secure-boot.md);
- **Understand, Develop, Help:** [How Bhaskix works](docs/guide/how-it-works.md),
  [Write a program](docs/guide/write-a-program.md),
  [Troubleshooting](docs/guide/troubleshooting.md) and
  [Questions and answers](docs/guide/faq.md).

**The first release** is a developer preview, `v0.1.0-preview`, planned for
**26 January 2027**: an ISO, Bhaskix's own UEFI loader, and a
[release note](docs/release-notes.md) that states the gaps as plainly as the
features. How it gets out the door is [docs/release-checklist.md](docs/release-checklist.md).

## Why another operating system

Every general-purpose operating system in production today was architected before containers,
before ubiquitous virtualization, before hardware memory-safety was practical, and before machine
learning could inform system decisions. Each has retrofitted these things well. None was designed
around them.

Bhaskix asks what an operating system looks like if those are assumptions rather than additions:

- **Capabilities instead of `root`.** There is no ambient authority. A component touches what it
  holds a capability for, and nothing else. Whole classes of privilege escalation stop being
  expressible. → [docs/security.md](docs/security.md)
- **Containers and VMs are the same primitive.** Both are *domains*. One scheduler, one accounting
  path, one isolation mechanism — no separate hypervisor codebase drifting out of sync.
  → [docs/architecture.md](docs/architecture.md)
- **Drivers are contained by default.** Every driver gets a capability to exactly one device, and its
  DMA is bounded by the IOMMU — even when compiled into the kernel.
  → [docs/driver-model.md](docs/driver-model.md)
- **The kernel is observable by construction.** Typed, causal, per-CPU telemetry of the kernel's own
  decisions — which is what makes AI-assisted operation possible, and what makes debugging bearable.
  → [docs/ai-native.md](docs/ai-native.md)
- **The model advises; the kernel decides.** AI policies rank options the kernel has already ruled
  legal, under a hard time budget, always with a working default underneath. Kill the AI daemon and
  the system keeps running. → [docs/ai-native.md](docs/ai-native.md)
- **Written in Rust.** Memory safety as a structural property, with every `unsafe` block justified,
  reviewed, and budgeted. → [docs/coding-style.md](docs/coding-style.md)

## Design documents

Read in this order:

| Document | What it covers |
|---|---|
| [docs/vision.md](docs/vision.md) | Why this project exists, and what success and failure look like |
| [docs/architecture.md](docs/architecture.md) | Nucleus, services, capabilities, domains, crate layout |
| [docs/memory.md](docs/memory.md) | Physical and virtual memory, kernel heap, DMA and IOMMU |
| [docs/scheduler.md](docs/scheduler.md) | Runqueues, scheduling classes, SMP balancing, context switch |
| [docs/security.md](docs/security.md) | Threat model — including what we explicitly do *not* defend against |
| [docs/driver-model.md](docs/driver-model.md) | Driver isolation, MMIO typing, enumeration, testing without hardware |
| [docs/ai-native.md](docs/ai-native.md) | Telemetry plane, policy hooks, where inference runs — and what we refuse to build |
| [docs/coding-style.md](docs/coding-style.md) | Engineering rules. Read before your first PR. |
| [docs/roadmap.md](docs/roadmap.md) | Milestones and their verifiable exit criteria |
| [docs/prior-art.md](docs/prior-art.md) | Neighbouring systems, dated and sourced — including where this project is behind |

## The book

***Mastering Bhaskix***, by Tarun Kumar Kushwaha — a worked account of building
this system, organised around the method rather than the module list. It lives in
this repository so that a change to the system and the change to the book that
describes it land together.

**Scoped, one chapter of thirty-six written.** Do not expect a book yet.

| | |
|---|---|
| [book/](book/) | What has been written. Today: one chapter, *What a capability is* |
| [docs/ebook-mastering-bhaskix.md](docs/ebook-mastering-bhaskix.md) | The scope and the full chapter plan — what each chapter may claim, and the evidence in this tree that carries it |

## Technical summary

| | |
|---|---|
| Language | Rust (`no_std`, edition 2024) + minimal assembly |
| Architecture | `x86_64` only. **AArch64 is Phase 5**, in the Embedded edition — this row said Phase 3 until 2026-08-20, which [roadmap.md](docs/roadmap.md) has never said. The portability boundary is enforced in CI: the crate dependency direction, and **where an architecture-specific instruction may appear** — every crate holding one declares an `asm_budget` with its reason. The `arch::Arch` trait is **deliberately not written** until a second implementation exists to keep it honest |
| Boot | UEFI via the Limine protocol, behind our own `Handoff` struct; native `bhaskixboot.efi` in Phase 2 |
| Kernel model | Capability-based nucleus with relocatable services |
| Isolation | Domains — containers and VMs are the same primitive |
| License | **Apache-2.0** — see [LICENSE](LICENSE) and [RFC 0001](docs/rfc/0001-license-apache-2.0.md) |

## Building

```sh
tools/setup-dev.sh      # rust toolchain, qemu, limine, xorriso, ovmf
make                    # build the kernel and a bootable ISO
make demo               # boot the full machine and use its shell
make run                # boot a bare machine in QEMU (BIOS)
make run-uefi           # boot it in QEMU (UEFI, via OVMF)
make test               # everything CI runs, and more -- about 43 minutes
```

**About 43 minutes on a quiet host**, measured three times on 2026-11-05 (42 min 35 s,
43 min 26 s, 42 min 24 s). The comment above said *about six minutes* from 2026-08-07, when it
was written, until it was timed again on 2026-11-05.

Builds on **stable Rust** — no nightly, no `#![feature]` anywhere in the tree
(see [docs/nightly-features.md](docs/nightly-features.md)). Verified with Rust
1.98.0, QEMU 4.2.1, and Limine 8.7.0.

`make test` runs, cheapest first, so a trivial mistake fails in seconds rather
than after a QEMU boot: `rustfmt`; `clippy` on both the freestanding and host
targets; ~~1,539~~ **1,548 host tests** (counted 2026-12-25; before that recounted 2026-11-11 from a `make test` run on the tree of RFC
0005's rule 2 test, where this line read 1,538 from 2026-11-05's run on
`72f181f`, RFC 0100 step 2, where this line still read 1,450 from 2026-10-29's
run on `0597e9a` and the website showed 1,515; 1,448 earlier that day on `7267ed9`, which the website showed while
this line still read 1,414 from `18985db`; 1,411 on 2026-10-20 on `61bb353`, 1,407 earlier that day on `a8c0df0`, and 1,339 from 2026-10-08, and 1,010, recounted 2026-08-24 from a
`make test-host` run, for six weeks; before
that this line said "346 host assertions" for months, carried forward uncounted,
and then **949 for a day after that count went stale**, which is the same
failure one recount later); the project-invariant gates (bootloader
containment, `unsafe` budgets with mandatory `// SAFETY:` justifications,
dependency direction, service placements, no vendor strings, SPDX headers);
BIOS, UEFI and IOMMU boot tests asserting on captured serial output across four
service placements, plus a run with the IOMMU turned off at the command line to
prove that escape hatch escapes; four modes of an **interactive shell test that
types at the machine** and reads what comes back; and a fault-injection run that
triggers six CPU exceptions and checks each is reported rather than
triple-faulting. Any `FAILED` the kernel prints fails the run, whether or not a
gate was looking for that particular one.

That is ~~**1,262 assertions**~~ ~~**2,716 assertions**~~ ~~**2,718 assertions**~~ ~~**2,760
assertions**~~ **2,811 assertions**, counted 2026-12-25 on the suite of the tree whose files outlive a child's close; 2,809, 2,795 and 2,780 were earlier that day, on the tree that stops a stuck QEMU, the tree whose pipes work and on the tree that reaps hosted processes; 2,760 was 2026-11-11's, on the suite of the tree that added RFC 0005's rule 2 test;
2,718 was 2026-11-06's, on the suite of `5930905` -- whose own table gate added two lines; 2,716 was all seven
full suites of 2026-11-05 before it, and 1,262 this line's from 2026-08-24, which nothing
recounted for ten weeks -- on a definition written down at last on 2026-08-24: every line a harness prints through its own success marker during
one `make test`, counted once per run — so a gate that answers on five
placements counts five times, because the suite executes it five times. Run it
yourself:

```
make test | sed 's/\x1b\[[0-9;]*m//g' | grep -cE '^ *ok +'
```

[TRACKER.md](TRACKER.md)'s suite cell counts ~~**2,664**~~ ~~**2,706**~~ **2,755** for the same runs, by a narrower rule it
states -- `ok ` at a line's very start -- which leaves out the lines `make gates` prints
indented: 52 on 2026-11-05, 54 since the table gate, 56 since the one that a stuck QEMU can be stopped. Both are right by their own rule; this one is the command above.

> This line said **"601 checks"** and had been stale since at least
> 2026-08-14, when [TRACKER.md](TRACKER.md) recorded that it no longer matched
> what a run printed and **declined to replace it** — on the grounds that
> nobody had written down what counts as a check. That refusal was right, and
> what was missing was the definition rather than the number. **1,262 is not a
> corrected 601**; it is a different measurement on a stated scale, and no
> growth should be read into the difference.

**A gate that has never been watched failing is not counted as a gate here.**
That is a standard for adding one, not a counting rule — it is not derivable
from any run, which is part of why the old number could not be reproduced. See
[TRACKER.md](TRACKER.md), which records the gates that turned out to prove
nothing and what was done about them.

## Contributing

Every line of Bhaskix is developed in public. Contributors from anywhere are welcome.

Right now the most valuable contribution is **review of the design documents** — particularly
[docs/security.md](docs/security.md) §1 (is the threat model honest?) and the open decisions in
[docs/architecture.md](docs/architecture.md) §8. Finding a flaw in a document costs an afternoon.
Finding the same flaw in Phase 3 costs a year.

**[docs/review-guide.md](docs/review-guide.md) is the packet for that**, and it sizes the ask
honestly: the design documents are about **44,000 words, roughly 3½ hours**. `TRACKER.md` and the
RFCs are evidence you may sample, *not* required reading — anyone who says otherwise is quoting a
number five times too large. A partial review that is honest about its scope is worth having. This
is release criterion **R6**, unmet since Phase 0, and it needs two people who did not write the
documents.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md).

**Found a security bug?** Do not open a public issue — see
[SECURITY.md](SECURITY.md). Note that Bhaskix is pre-alpha and documents its
unfinished work openly, so check what is already tracked as unimplemented
before reporting.

## Authors

Created and maintained by **Tarun Kumar Kushwaha** — original author and project lead.

See [AUTHORS.md](AUTHORS.md) for all contributors, and [CREDITS.md](CREDITS.md) for the people
whose support made the work possible.

## Prior art and acknowledgement

Bhaskix learns from work that came before it, and says so. seL4 for capability systems and the
discipline of proving what you claim. Linux for two decades of evidence about what scales and what
does not. Redox and the Rust OSDev community for showing that a Rust kernel is practical. Fuchsia
for taking capabilities into a general-purpose system. xv6 and the OSDev wiki for teaching most of
us how any of this works.

Originality is in the synthesis and in the execution, not in pretending to have invented the field.

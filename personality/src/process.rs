// SPDX-License-Identifier: Apache-2.0
//! What a hosted process **is**, as arithmetic.
//!
//! [RFC 0033](../../docs/rfc/0033-what-a-hosted-process-is.md): a Linux
//! process is a *record*, bound one-to-one to a Bhaskix domain. Identity —
//! pid, parent, group, session, credentials, descriptors — lives here, in
//! ring 3, because identity is a Linux concept. Isolation lives in the
//! domain, because isolation is the product.
//!
//! **Nothing in this module is authority, and that is the whole design.** A
//! pid is a number a program prints and compares. A uid is arithmetic for a
//! permission check the *adapter* performs, with capabilities the adapter
//! holds. The only fields that confer anything are handles — `cwd`, `root`,
//! and a descriptor's `handle` — and a handle here is a number this crate
//! cannot turn into a capability, has never seen a capability behind, and
//! could not invoke if it had. The same charter every module in this crate
//! keeps: the kernel calls in, a host test checks the answer.
//!
//! ## What this module is for
//!
//! Three things Linux specifies exactly and a translator gets subtly wrong:
//!
//! - **Which pid a process gets, and how long it keeps it.** A pid is *not*
//!   a domain id. `execve` must build a new domain — `START` refuses a
//!   domain that has threads — so a pid tied to a domain would change across
//!   an exec, and `wait`, `$!` and job control would all break on software
//!   that has depended on the opposite since 1971.
//! - **What survives an `execve`.** The list is short, it is not obvious, and
//!   every item on it is something a shell notices: the pid, the parent, the
//!   process group, the session, the credentials, the working directory, and
//!   every descriptor *without* `FD_CLOEXEC`. Signal handlers do not survive;
//!   the disposition resets to default, because the code the handler pointed
//!   at is gone.
//! - **How an exit status is encoded.** `wait` does not return a status; it
//!   returns a *word* with the status in one byte, the signal in another, and
//!   a core-dump bit between them. Every shell decodes it by hand.
//!
//! ## What this module deliberately is not
//!
//! It does not create domains, load images, resolve paths, or know what a
//! capability is. Those are the adapter's, and they are the half that cannot
//! be tested on a host — which is why the split is here.

use crate::file::Table;

/// Linux `errno` values this module returns, negated at the register.
pub mod errno {
    /// No such process.
    pub const ESRCH: i64 = -3;
    /// No child processes.
    pub const ECHILD: i64 = -10;
    /// Try again — the resource this needs is a fixed table that is full.
    pub const EAGAIN: i64 = -11;
    /// Invalid argument.
    pub const EINVAL: i64 = -22;
    /// Operation not permitted.
    pub const EPERM: i64 = -1;
}

/// How many hosted processes one adapter tracks at once.
///
/// **Thirty-two, and the number is a consequence rather than a choice.** A
/// hosted process is a domain (RFC 0033), the kernel's domain table holds
/// `MAX_DOMAINS` of them, and that is thirty-two — shared with every service
/// on the machine, so the real ceiling is lower still and is the machine's,
/// not this table's. Sized to match rather than to guess, and a full table is
/// `EAGAIN`, which is what Linux answers a `fork` it cannot serve.
pub const MAX_PROCESSES: usize = 32;

// **The adapter keeps one domain capability per process** — RFC 0079 — and the
// slots for them are declared in the ABI as `adapter::DOMAIN_COUNT`. This
// crate does not depend on the ABI and mirrors its constants by hand, as
// `socket.rs` does; the kernel sees both and asserts they agree, so a change
// to either is a build failure rather than a process admitted with nowhere to
// keep the capability that can end it.

/// The first pid this personality hands out.
///
/// **Not 1, and not zero.** Zero is `wait`'s "any process in my group" and a
/// `kill` target meaning the whole group; 1 is `init`, which this system does
/// not have and should not pretend to be — a program that finds itself pid 1
/// may reasonably start reaping orphans and reading `/proc/1/`. Starting
/// above both means neither number is ever a hosted process, and a program
/// that special-cases them finds nothing to special-case.
pub const FIRST_PID: u32 = 2;

/// How many mapped regions one hosted process may have.
///
/// **Sixteen, and it is `fork` that made this table necessary.** Until step 8
/// the adapter answered `mmap` and forgot: the kernel held the mapping and
/// nothing needed a list. A fork has to *copy* an address space, and the only
/// thing that knows what is in one is whoever answered every `mmap` for it.
/// Sixteen is what a hand-written program and a small runtime both fit inside;
/// a seventeenth is `ENOMEM`, which is what Linux answers a mapping it cannot
/// make.
pub const MAX_REGIONS: usize = 16;

/// A page, which this module needs only to reason about where a region ends.
const PAGE: u64 = crate::memory::PAGE;

/// One mapped range of a hosted process's memory.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Region {
    /// Where it starts.
    pub at: u64,
    /// How many pages.
    pub pages: u64,
    /// The protection, in the kernel's own encoding — this crate does not
    /// interpret it, it carries it.
    pub protection: u64,
}

/// A hosted process's identity, and what it is entitled to keep.
#[derive(Clone, Copy, Debug)]
pub struct Process {
    /// What the program calls itself. Invented here; never a domain id.
    pub pid: u32,
    /// Its parent's pid, or zero once the parent has gone.
    pub ppid: u32,
    /// Its process group, for job control and for `kill(-pgid)`.
    pub pgid: u32,
    /// Its session.
    pub sid: u32,
    /// The Bhaskix domain this process *is*.
    pub domain: u32,
    /// The adapter slot holding a capability to that domain, or zero — RFC
    /// 0079.
    ///
    /// **Kept for one reason: so the process can be ended.** Before RFC 0079
    /// the adapter deleted each child's domain capability as soon as the child
    /// was built, so it named no running hosted process and could not have
    /// stopped one. Zero means none was kept, which a caller must treat as
    /// "cannot be signalled" rather than as slot zero — that slot is the
    /// console.
    pub domain_slot: u64,
    /// That domain's generation when it was bound.
    ///
    /// **A domain id is reused.** Without the generation, a record outliving
    /// its domain by one creation would name somebody else's program — the
    /// same mistake the kernel's `FORGET` message exists to prevent, and the
    /// same one that once let a thread outlive its domain and decrement its
    /// successor's counter.
    pub generation: u32,
    /// Linux's credentials: numbers, for Linux's own arithmetic.
    pub credentials: Credentials,
    /// Where this process's `brk` heap starts, or zero before it has one.
    ///
    /// **Drawn on the first `brk`, not at `execve`**, so a program that never
    /// calls it -- every probe in this machine's self-tests -- pays nothing.
    pub brk_base: u64,
    /// Where its break currently sits. Between [`Self::brk_base`] and
    /// `brk_base + BRK_BYTES`.
    pub brk_current: u64,
    /// Where this process's next `mmap` lands.
    ///
    /// **Per process, and drawn rather than shared** — `security.md` §1 gap 3.
    /// It used to be one global bump allocator for every hosted process at
    /// once, which meant two things: every layout was fixed, and each process's
    /// addresses were predictable from any other's. A base per record fixes
    /// both, and [`layout::base_from`] is the arithmetic.
    ///
    /// Zero means "not drawn yet" and the adapter fills it at admission; a
    /// record that reached `mmap` with zero would allocate from the bottom of
    /// the address space, so the adapter refuses rather than guessing.
    pub mmap_next: u64,
    /// The adapter's handle for the directory this process resolves relative
    /// paths against.
    pub cwd: u64,
    /// The adapter's handle for what this process may call `/`.
    ///
    /// A hosted process's root is a directory capability the adapter holds,
    /// which is what `chroot` already means here — there is no ambient root
    /// to fall back to, deliberately (RFC 0016 deleted it).
    pub root: u64,
    /// Its open descriptors.
    pub descriptors: Table,
    /// What is mapped in its address space, so that a `fork` can copy it.
    pub regions: [Option<Region>; MAX_REGIONS],
    /// What it is doing.
    pub state: State,
    /// What it was exec'd as -- RFC 0098 -- or `None` for a process this
    /// adapter did not exec, whose path it does not know and will not invent.
    pub image: Option<Image>,
    /// The signal its parent is sent when it ends -- RFC 0099: 17, `SIGCHLD`,
    /// for a `fork` or a vfork; the low byte of a `clone`'s flags otherwise;
    /// zero for a process nothing hosted started, which has no parent to tell.
    pub exit_signal: u8,
}

/// How long an exec'd path may be: `bin/linuxd`'s own `MAX_NAME`.
pub const IMAGE_PATH: usize = 64;

/// What a process was exec'd as -- RFC 0098: the path its `execve` named, and
/// where its own new stack holds its argument and environment strings, so that
/// `/proc/self/exe`, `cmdline` and `environ` answer from it.
///
/// **Addresses, not copies.** The strings are read from the process's memory
/// when asked for, between these bounds, as Linux reads `arg_start..arg_end`:
/// a program that rewrites its argv changes its `cmdline` here as it would
/// there, and the record stays small.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Image {
    path: [u8; IMAGE_PATH],
    length: u8,
    /// `[start, end)` of the argument strings, each `NUL`-terminated.
    pub arguments: (u64, u64),
    /// `[start, end)` of the environment strings, likewise.
    pub environment: (u64, u64),
}

impl Image {
    /// The record for a program exec'd from `path`, or `None` for a path that
    /// is empty or longer than [`IMAGE_PATH`] -- one this adapter could not
    /// have exec'd.
    #[must_use]
    pub fn new(path: &[u8], arguments: (u64, u64), environment: (u64, u64)) -> Option<Self> {
        if path.is_empty() || path.len() > IMAGE_PATH {
            return None;
        }
        let mut stored = [0u8; IMAGE_PATH];
        stored[..path.len()].copy_from_slice(path);
        Some(Self {
            path: stored,
            length: u8::try_from(path.len()).ok()?,
            arguments,
            environment,
        })
    }

    /// The path its `execve` named.
    #[must_use]
    pub fn path(&self) -> &[u8] {
        &self.path[..usize::from(self.length)]
    }
}

/// Linux's credentials.
///
/// **Numbers, and RFC 0031's second thesis restated as a struct.** A hosted
/// process that becomes uid 0 has changed a number in ring 3 and gained
/// nothing: the adapter still performs every operation with the capability it
/// holds, and holds no more than it did. Linux `root` is not Bhaskix
/// authority, and this is where that stops being a slogan.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Credentials {
    /// Real user id.
    pub uid: u32,
    /// Effective user id — what a permission check reads.
    pub euid: u32,
    /// Real group id.
    pub gid: u32,
    /// Effective group id.
    pub egid: u32,
}

/// What a process is doing, from the point of view of whoever waits for it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// Running, or blocked in a call. The distinction is the scheduler's.
    Live,
    /// Ended, and not yet waited for.
    ///
    /// **A zombie is not an oversight; it is the exit status waiting to be
    /// collected.** The domain is gone — the kernel reclaimed it — and what
    /// remains is this record, holding a number its parent is entitled to
    /// read exactly once.
    Zombie(Exit),
}

/// How a process ended, before Linux's encoding is applied to it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Exit {
    /// It called `exit_group`, with this status. Only the low byte survives
    /// into `wait`'s word, which is Linux's rule and not a narrowing here.
    Status(u8),
    /// A signal ended it.
    Signalled {
        /// Which signal.
        signal: u8,
        /// Whether a core would have been dumped, had this system dumped
        /// cores. It does not; the bit is carried because `wait` macros read
        /// it and a shell prints "(core dumped)" from it.
        core: bool,
    },
}

impl Exit {
    /// Linux's `wait` status word.
    ///
    /// **This encoding is not a formality.** Every shell decodes it by hand:
    /// `WIFEXITED` is `(w & 0x7f) == 0`, `WEXITSTATUS` is `(w >> 8) & 0xff`,
    /// `WIFSIGNALED` is the low seven bits being neither zero nor `0x7f`, and
    /// `WCOREDUMP` is bit seven. A translator that returned the status
    /// unshifted would have every `$?` in every script read zero.
    #[must_use]
    pub const fn to_wait_status(self) -> u32 {
        match self {
            Self::Status(status) => (status as u32) << 8,
            Self::Signalled { signal, core } => {
                (signal as u32 & 0x7f) | if core { 0x80 } else { 0 }
            }
        }
    }
}

impl Process {
    /// A new process, in a domain, with nothing open.
    #[must_use]
    pub const fn new(pid: u32, ppid: u32, domain: u32, generation: u32) -> Self {
        Self {
            pid,
            ppid,
            // Filled in by whoever kept the capability, if anyone did.
            domain_slot: 0,
            // Its own group and session until something says otherwise,
            // which is what a process started by nobody in particular is.
            pgid: pid,
            sid: pid,
            domain,
            generation,
            credentials: Credentials {
                uid: 0,
                euid: 0,
                gid: 0,
                egid: 0,
            },
            // Filled by the adapter at admission, from a drawn number. Zero
            // here rather than the floor, so a record that never got one is
            // visible as a refusal instead of quietly using a fixed address.
            mmap_next: 0,
            // Drawn on the first `brk`, not here -- a program that never calls
            // it pays nothing, and every probe in this machine is one.
            brk_base: 0,
            brk_current: 0,
            cwd: 0,
            root: 0,
            descriptors: Table::new(),
            regions: [None; MAX_REGIONS],
            state: State::Live,
            // Nothing exec'd it yet; a process the kernel started never has one.
            image: None,
            // Nobody hosted started it, so nobody is told when it ends.
            exit_signal: 0,
        }
    }

    /// Records a mapping this process now has.
    ///
    /// # Errors
    ///
    /// `ENOMEM` when the table is full, which is what Linux answers a mapping
    /// it cannot make.
    pub fn mapped(&mut self, region: Region) -> Result<(), i64> {
        let free = self
            .regions
            .iter()
            .position(Option::is_none)
            .ok_or(crate::memory::errno::ENOMEM)?;
        self.regions[free] = Some(region);
        Ok(())
    }

    /// A page this process has **not** mapped, at or above `from`.
    ///
    /// **Because a fork needs somewhere in the child to put its trampoline**,
    /// and a fixed address is only free until a program maps it. `bin/linuxd`
    /// used a constant and the comment beside it argued the address was out of
    /// the ranges `mmap` hands out — which is true of an `mmap` that asks for a
    /// *hint* and says nothing at all about `MAP_FIXED`, where the caller names
    /// the address. A hosted process that mapped that one page could not fork,
    /// and the `ENOMEM` it got back named nothing it could act on.
    ///
    /// Answers `None` when everything from `from` upward is taken, which cannot
    /// happen with sixteen regions and a 64-bit space but is not asserted away.
    ///
    /// **The regions are not sorted**, so this cannot walk them once. Each pass
    /// moves past the furthest end among those overlapping the candidate, which
    /// strictly increases the candidate and can therefore happen at most once
    /// per region.
    #[must_use]
    pub fn free_page(&self, from: u64) -> Option<u64> {
        let mut at = from;
        for _ in 0..=MAX_REGIONS {
            let mut moved = at;
            for region in self.regions.iter().flatten() {
                let end = region.at.checked_add(region.pages.checked_mul(PAGE)?)?;
                // Overlap against one page at `at`, which is all a trampoline
                // needs and all this promises.
                if region.at < at.checked_add(PAGE)? && at < end {
                    moved = moved.max(end);
                }
            }
            if moved == at {
                return Some(at);
            }
            at = moved;
        }
        None
    }

    /// Forgets a mapping, by its start address.
    ///
    /// **Whole regions only**, which is the same narrowing `mprotect` already
    /// carries: a partial unmap would split a region, and a list that could
    /// split is a list that needs merging too. A hosted program that unmaps
    /// part of a mapping is answered as though it unmapped none of it, and the
    /// address it named is what this looks for.
    pub fn unmapped(&mut self, at: u64) -> bool {
        let found = self
            .regions
            .iter()
            .position(|region| region.is_some_and(|region| region.at == at));
        match found {
            Some(index) => {
                self.regions[index] = None;
                true
            }
            None => false,
        }
    }

    /// Records that a mapping's protection has changed.
    ///
    /// **Whole regions only**, as [`Self::unmapped`]. Answers whether a region
    /// started there — a `mprotect` of something this list does not know about
    /// is not an error to the hosted program, it is a mapping the personality
    /// did not make.
    ///
    /// Without this a `fork` maps the child's copy with the protection the
    /// region was *created* with: a program that mapped a page writable, wrote
    /// code into it and made it executable would have a child whose copy is
    /// writable and not executable, and the child would fault on its first
    /// instruction. That is not hypothetical — it is what the fork probe did,
    /// at `rip 0x5000001b`.
    pub fn protected(&mut self, at: u64, protection: u64) -> bool {
        for region in self.regions.iter_mut().flatten() {
            if region.at == at {
                region.protection = protection;
                return true;
            }
        }
        false
    }

    /// How many pages this process has mapped, over every region.
    #[must_use]
    pub fn mapped_pages(&self) -> u64 {
        self.regions
            .iter()
            .flatten()
            .map(|region| region.pages)
            .sum()
    }

    /// Rewrites this record for a successful `execve`.
    ///
    /// **What survives is the list, and the list is the point.** The pid, the
    /// parent, the group, the session, the credentials, the working
    /// directory, the root, and every descriptor without `FD_CLOEXEC`. What
    /// does not survive is everything that named the old image: its memory,
    /// its threads, its signal *handlers* (the code they pointed at is gone,
    /// so the disposition resets to default), and its alternate signal stack.
    ///
    /// The new domain is an argument because building it is the adapter's
    /// work — this crate has no way to make one and no business knowing how.
    /// The old domain's teardown is likewise the adapter's; by the time this
    /// returns, the record names the new one.
    ///
    /// Signal dispositions are *not* a field of this record yet: they live in
    /// `bin/linuxd`'s own table, keyed by domain, and moving them in here is
    /// a later step. This function is where their reset belongs when they
    /// arrive, and the comment is here so that it is not forgotten — a
    /// handler surviving an exec would call an address that is no longer
    /// code.
    /// `released` is handed every descriptor the exec closes, because each
    /// carried a handle the adapter holds a capability behind and this crate
    /// cannot release one.
    pub fn exec_into(
        &mut self,
        domain: u32,
        generation: u32,
        base: u64,
        released: impl FnMut(crate::file::Entry, bool),
    ) -> usize {
        // **A new image gets a new layout**, which is where Linux randomises
        // too: `fork` copies and must not move anything, `execve` replaces and
        // is the moment a fresh draw costs nothing. Without this, a program
        // that learned its parent's layout — by crashing it, by reading
        // `/proc/self/maps`, by any of the ways a local attacker learns an
        // address — would keep that knowledge across the exec that was supposed
        // to be a new program.
        self.mmap_next = base;
        // **The capability to the old domain does not end the new one.** This
        // was carried across until 2026-12-25, so a `kill` of any process that
        // had exec'd -- every command a shell runs -- ended a domain already
        // gone, answered success, and left the program running. The adapter
        // sets the new one, as it does for a fork's child.
        self.domain_slot = 0;
        self.domain = domain;
        self.generation = generation;
        // **The old image's memory is not the new one's.** An exec replaces the
        // address space, so a region list carried across it would describe
        // mappings that no longer exist — and the first `fork` after an `exec`
        // would copy them.
        self.regions = [None; MAX_REGIONS];
        // **And the old image's heap is not the new one's either** -- the same
        // rule as the region list above, for the one mapping that list never
        // held. `bin/linuxd` maps the break only on a record's *first* `brk`
        // (`brk_base == 0`) and answers every later one from these two fields,
        // so carried across an exec they hand the new image the old image's
        // heap: an address in the old domain, which the new domain has no
        // region for.
        //
        // That is exactly how RFC 0068's demonstration broke. A static glibc
        // allocates its TLS block with `brk` and copies the TLS image into it
        // first thing, so the exec'd BusyBox's first store landed on a break
        // mapped in the domain it had just replaced -- `NotOurs`, a hosted fault
        // at `0x7030937d3828` in a `memcpy`, and no output. Found 2026-09-28
        // after running unnoticed since at least 2026-09-19, because no lane
        // in `make test` sets `bhaskix.busybox=1`.
        self.brk_base = 0;
        self.brk_current = 0;
        // **And what it was exec'd as is the new image's** -- RFC 0098. The
        // adapter sets it once the new image is built; until then there is
        // nothing true to say about the old one's path or its strings, which
        // were in the memory this exec replaced.
        self.image = None;
        self.descriptors.close_on_exec(released)
    }

    /// The child of a `fork`: a copy, with a new identity and a new domain.
    ///
    /// **The descriptor table is copied and the handles are shared**, which
    /// is Linux's rule: a forked child's descriptor 1 refers to the *same*
    /// open file, including its offset, and two processes writing to an
    /// inherited descriptor interleave rather than overwrite. What that means
    /// for the adapter is that the child's rows name the same capability, and
    /// that a narrower right — when one is wanted — is a *derivation*, so
    /// revoking the parent's takes the child's with it.
    #[must_use]
    pub fn fork_into(&self, pid: u32, domain: u32, generation: u32) -> Self {
        Self {
            pid,
            ppid: self.pid,
            // **Not inherited.** The parent's slot holds a capability to the
            // *parent's* domain; the child's is a different domain and its
            // slot is filled in by whoever kept a capability to it. Copying
            // this would give a child the power to end its parent, and the
            // authority rule in `may_signal` says descendants only.
            domain_slot: 0,
            pgid: self.pgid,
            sid: self.sid,
            // **The child inherits the parent's layout, deliberately.** `fork`
            // copies an address space, so a child whose `mmap` base differed
            // from its parent's would be a copy that is not a copy: a pointer
            // the parent computed before forking would name nothing in the
            // child. Linux re-randomises at `execve`, not at `fork`, and so
            // does this — see `exec_into`.
            mmap_next: self.mmap_next,
            domain,
            generation,
            credentials: self.credentials,
            brk_base: 0,
            brk_current: 0,
            cwd: self.cwd,
            root: self.root,
            descriptors: self.descriptors,
            // **The child's map is the parent's**, which is what makes a fork
            // a copy rather than a fresh start: the same addresses, the same
            // protections, and — once the adapter has copied the bytes — the
            // same contents.
            regions: self.regions,
            state: State::Live,
            // **The child is the same program**, with its strings at the same
            // addresses in its copy of the memory -- Linux's fork keeps both.
            image: self.image,
            // Set by whoever forked it, from the `clone` that asked.
            exit_signal: 0,
        }
    }
}

/// Every hosted process this adapter knows about.
///
/// Fixed, because this crate does not allocate. The table is the adapter's;
/// this type is the arithmetic over it, so that the parts that are easy to
/// get wrong — pid allocation, reparenting, reaping — are host-tested rather
/// than discovered in QEMU.
///
/// **Deliberately not `Copy`, unlike everything else in this crate.** A
/// descriptor table is two kilobytes and a process carries one, so this is
/// tens of kilobytes; a `Copy` on it would let a stray `let mine = *table`
/// compile into a memcpy of the whole thing on a system whose kernel stack is
/// sixty-four kilobytes. The adapter holds exactly one and reaches it by
/// reference. The size is asserted below rather than described.
#[derive(Debug)]
pub struct Processes {
    slots: [Option<Process>; MAX_PROCESSES],
    /// The next pid to hand out. Monotonic within a boot.
    next: u32,
}

impl Default for Processes {
    fn default() -> Self {
        Self::new()
    }
}

impl Processes {
    /// An empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_PROCESSES],
            next: FIRST_PID,
        }
    }

    /// Admits a process in `domain`, with `parent` as its parent pid.
    ///
    /// **Pids are never reused within a boot**, and that is a decision rather
    /// than an implementation detail: a reused pid is a `kill` delivered to
    /// whoever inherited the number, which is the oldest race in Unix. Linux
    /// reuses them because it wraps at `pid_max` after tens of thousands;
    /// this hands out a fresh one until the counter itself would wrap, and
    /// then refuses. A machine that has started four billion hosted processes
    /// can be rebooted.
    ///
    /// # Errors
    ///
    /// [`errno::EAGAIN`] when the table is full or the counter is exhausted —
    /// the answer Linux gives a `fork` it cannot serve, so a program that
    /// handles one handles this.
    pub fn admit(&mut self, parent: u32, domain: u32, generation: u32) -> Result<u32, i64> {
        let free = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(errno::EAGAIN)?;
        let pid = self.next;
        self.next = self.next.checked_add(1).ok_or(errno::EAGAIN)?;
        self.slots[free] = Some(Process::new(pid, parent, domain, generation));
        Ok(pid)
    }

    /// The pid the next [`admit`](Self::admit) will hand out, if it would
    /// succeed -- RFC 0096. A `fork` writes its child's tid, which is that
    /// pid, into the child's memory **before the child runs**, and admits the
    /// child only once it is built: so it asks first and admits after, with
    /// nothing in between that could take the number.
    #[must_use]
    pub fn next_pid(&self) -> Option<u32> {
        let free = self.slots.iter().any(Option::is_none);
        (free && self.next.checked_add(1).is_some()).then_some(self.next)
    }

    /// Draws a number from the pid space without admitting a process -- a
    /// thread's tid, RFC 0096. Drawn rather than invented so that no tid is
    /// ever a number some process has, or will be given.
    ///
    /// # Errors
    ///
    /// [`errno::EAGAIN`] when the counter is exhausted, as `admit` refuses.
    pub fn draw(&mut self) -> Result<u32, i64> {
        let drawn = self.next;
        self.next = self.next.checked_add(1).ok_or(errno::EAGAIN)?;
        Ok(drawn)
    }

    /// The process with this pid, if it is one this adapter serves.
    #[must_use]
    pub fn by_pid(&self, pid: u32) -> Option<&Process> {
        self.slots.iter().flatten().find(|p| p.pid == pid)
    }

    /// Whether `caller` may send a signal to `target` — RFC 0079.
    ///
    /// **The rule is the process tree, because uids are not available and
    /// inventing them is refused.** Linux answers this with real and effective
    /// uids; [RFC 0031](../docs/rfc/0031-linux-compatibility-as-an-adapter.md)
    /// is explicit that Linux UID 0 is not Bhaskix authority, so a rule phrased
    /// in uids would either lie about what it checks or invent an authority
    /// this system does not have.
    ///
    /// A caller may signal itself, any descendant of itself, and any member of
    /// its own process group. That is what job control needs and no more, and
    /// it is a property of a tree this adapter already maintains rather than a
    /// new table to keep in step.
    ///
    /// **A caller that is not a process this adapter serves may signal
    /// nothing.** There is no "unknown caller" case worth being generous
    /// about: every hosted syscall arrives with a domain this table can name.
    ///
    /// The walk upward is depth-limited. `ppid` is set at fork and cleared to
    /// zero when a parent goes, so a cycle should be impossible — and nothing
    /// asserts that, so a bound is cheaper than trusting it. A tree deeper than
    /// the table can hold cannot exist, so the limit costs nothing real.
    #[must_use]
    pub fn may_signal(&self, caller: u32, target: u32) -> bool {
        let (Some(from), Some(to)) = (self.by_pid(caller), self.by_pid(target)) else {
            return false;
        };
        if from.pid == to.pid || from.pgid == to.pgid {
            return true;
        }
        // Upward from the target: is the caller one of its ancestors?
        let mut at = to.ppid;
        for _ in 0..self.slots.len() {
            if at == 0 {
                return false;
            }
            if at == caller {
                return true;
            }
            let Some(parent) = self.by_pid(at) else {
                return false;
            };
            at = parent.ppid;
        }
        false
    }

    /// How many descriptors name what `like` names, in every live process.
    ///
    /// **`fork` is what makes one table's count wrong.** A child's table is a
    /// copy, naming the same files and sockets through the same capabilities,
    /// so [`Descriptors::holders`](crate::file::Table::holders) answers "is
    /// this the last" for one process and not for the machine. `bin/linuxd`
    /// asked it that way until 2026-12-25: a child closing a file it had
    /// inherited took it from its parent.
    ///
    /// A process that has ended holds nothing, whatever its record still says.
    #[must_use]
    pub fn holders(&self, like: &crate::file::Entry) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|process| process.state == State::Live)
            .map(|process| process.descriptors.holders(like))
            .sum()
    }

    /// The live members of a process group, written into `out`.
    ///
    /// **Written out rather than returned as an iterator**, because the caller
    /// ends them: a `kill(-pgid, sig)` that walked this table while `note_exit`
    /// changed it would be reading a list it was destroying. Gathering first
    /// and acting afterwards is the only order that is correct, so the shape
    /// that enforces it is the one exposed.
    ///
    /// Answers how many were written, which is at most `out.len()`.
    #[must_use]
    pub fn group_members(&self, pgid: u32, out: &mut [u32]) -> usize {
        let mut count = 0;
        for process in self.slots.iter().flatten() {
            if process.state != State::Live || process.pgid != pgid {
                continue;
            }
            let Some(slot) = out.get_mut(count) else {
                break;
            };
            *slot = process.pid;
            count += 1;
        }
        count
    }

    /// As [`Self::by_pid`], for changing it.
    pub fn by_pid_mut(&mut self, pid: u32) -> Option<&mut Process> {
        self.slots.iter_mut().flatten().find(|p| p.pid == pid)
    }

    /// The **live** process bound to this domain incarnation.
    ///
    /// Both halves are required, and the generation is the half that is easy
    /// to leave out: a domain id is reused, and a record found by id alone
    /// would answer for whoever holds the slot now. A zombie is also excluded
    /// — its domain is gone, so a domain id matching one is a coincidence,
    /// not an identity.
    #[must_use]
    pub fn by_domain(&self, domain: u32, generation: u32) -> Option<&Process> {
        self.slots
            .iter()
            .flatten()
            .find(|p| p.domain == domain && p.generation == generation && p.state == State::Live)
    }

    /// As [`Self::by_domain`], for changing it.
    pub fn by_domain_mut(&mut self, domain: u32, generation: u32) -> Option<&mut Process> {
        self.slots
            .iter_mut()
            .flatten()
            .find(|p| p.domain == domain && p.generation == generation && p.state == State::Live)
    }

    /// Records that a process has ended, and leaves it for its parent.
    ///
    /// The record becomes a zombie rather than disappearing, because the exit
    /// status belongs to the parent and nothing else knows it. Its children
    /// are reparented in the same step — see [`Self::reparent_children_of`]
    /// — because a child whose parent is a zombie has nobody to wait for it.
    ///
    /// # Errors
    ///
    /// [`errno::ESRCH`] if no live process has that pid.
    pub fn ended(&mut self, pid: u32, exit: Exit) -> Result<(), i64> {
        let process = self.by_pid_mut(pid).ok_or(errno::ESRCH)?;
        if process.state != State::Live {
            return Err(errno::ESRCH);
        }
        process.state = State::Zombie(exit);
        self.reparent_children_of(pid);
        Ok(())
    }

    /// Gives every child of `pid` to nobody, by setting its parent to zero.
    ///
    /// **Linux gives orphans to `init`; this system has no `init`, and
    /// inventing one to receive them would be a process that exists only to
    /// make a lie true.** A parent of zero means "nobody is waiting for
    /// this", and the adapter reaps such a process the moment it ends rather
    /// than keeping a status no one will read. Stated here because the
    /// alternative — a zombie nothing collects — is a leak with a Unix
    /// pedigree.
    pub fn reparent_children_of(&mut self, pid: u32) {
        for child in self.slots.iter_mut().flatten() {
            if child.ppid == pid {
                child.ppid = 0;
            }
        }
    }

    /// Collects a dead child's status, as `wait4` does.
    ///
    /// `pid` is the child asked for, or `WAIT_ANY` for "any of mine". Answers
    /// the child's pid and its status word, and **removes the record**: a
    /// status is collected exactly once, which is what makes a second `wait`
    /// return `ECHILD` rather than the same child twice.
    ///
    /// # Errors
    ///
    /// [`errno::ECHILD`] when the caller has no such child — including when
    /// it has no children at all, which is the same answer Linux gives.
    /// [`WouldBlock`](WaitOutcome::WouldBlock) is *not* an error: a caller
    /// with living children and nothing to collect must be told to wait, and
    /// telling it `ECHILD` would make every shell think its job had finished.
    pub fn collect(&mut self, parent: u32, pid: WaitFor) -> Result<WaitOutcome, i64> {
        let mut had_child = false;
        let mut found = None;
        for (index, slot) in self.slots.iter().enumerate() {
            let Some(child) = slot else { continue };
            if child.ppid != parent {
                continue;
            }
            let wanted = match pid {
                WaitFor::Any => true,
                WaitFor::Pid(pid) => child.pid == pid,
                WaitFor::Group(pgid) => child.pgid == pgid,
            };
            if !wanted {
                continue;
            }
            had_child = true;
            if let State::Zombie(exit) = child.state {
                found = Some((index, child.pid, exit));
                break;
            }
        }
        match found {
            Some((index, pid, exit)) => {
                self.slots[index] = None;
                Ok(WaitOutcome::Collected {
                    pid,
                    status: exit.to_wait_status(),
                })
            }
            None if had_child => Ok(WaitOutcome::WouldBlock),
            None => Err(errno::ECHILD),
        }
    }

    /// Drops a record whose status nobody will ever read.
    ///
    /// For a process whose parent is gone: there is no `init` to inherit it,
    /// so the adapter reaps it itself rather than holding a slot for a reader
    /// that does not exist.
    ///
    /// # Errors
    ///
    /// [`errno::EPERM`] if the process still has a parent — a status that
    /// belongs to somebody must not be thrown away.
    pub fn discard(&mut self, pid: u32) -> Result<(), i64> {
        let index = self
            .slots
            .iter()
            .position(|slot| slot.is_some_and(|p| p.pid == pid))
            .ok_or(errno::ESRCH)?;
        let process = self.slots[index].ok_or(errno::ESRCH)?;
        if process.ppid != 0 {
            return Err(errno::EPERM);
        }
        self.slots[index] = None;
        Ok(())
    }

    /// Clears `slot` from whichever record holds it, because the adapter has
    /// given it back.
    ///
    /// **A record left naming a slot that was given back names the next
    /// process to be put there**, and a `kill` of the one would end the other.
    pub fn forget_domain_slot(&mut self, slot: u64) {
        for process in self.slots.iter_mut().flatten() {
            if process.domain_slot == slot {
                process.domain_slot = 0;
            }
        }
    }

    /// How many records are held, live and zombie together.
    #[must_use]
    pub fn count(&self) -> usize {
        self.slots.iter().flatten().count()
    }
}

/// Which child a `wait4` is asking for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WaitFor {
    /// Any child of the caller — Linux's `-1`.
    Any,
    /// One named child.
    Pid(u32),
    /// Any child in a process group — Linux's negative pid.
    Group(u32),
}

impl WaitFor {
    /// Decodes `wait4`'s first argument, which packs three questions into one
    /// signed integer.
    ///
    /// **`0` is not "any", and the difference bites.** Linux reads `-1` as
    /// any child, a positive number as that child, `0` as any child in the
    /// caller's *own* group, and any other negative number as the group named
    /// by its absolute value. A translator that treated zero as "any" would
    /// answer a shell's group wait with the wrong child.
    #[must_use]
    pub const fn from_argument(argument: i64, caller_group: u32) -> Self {
        if argument == -1 {
            Self::Any
        } else if argument == 0 {
            Self::Group(caller_group)
        } else if argument < 0 {
            Self::Group(argument.unsigned_abs() as u32)
        } else {
            Self::Pid(argument as u32)
        }
    }
}

/// What a `wait4` found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WaitOutcome {
    /// A child had ended; here is its pid and Linux's status word.
    Collected {
        /// Which child.
        pid: u32,
        /// The word `wait`'s macros decode.
        status: u32,
    },
    /// The caller has children, and none has ended. A blocking `wait` sleeps
    /// here; `WNOHANG` answers zero.
    WouldBlock,
}

/// The table's size, bounded rather than discovered.
///
/// A `Process` carries a whole descriptor table, so this type is measured in
/// tens of kilobytes and the adapter must hold it in `static` storage. The
/// bound is a build failure, so that a field added to `Process` — or a raised
/// `MAX_DESCRIPTORS` — is priced when it is written rather than when a kernel
/// stack overflows.
const _: () = {
    assert!(core::mem::size_of::<Processes>() <= 128 * 1024);
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::{Entry, Kind};

    fn table_with(close_on_exec: bool) -> Table {
        let mut table = Table::new();
        table.install_standard(7);
        table
            .insert(
                Entry {
                    handle: 42,
                    inode: 7,
                    kind: Kind::File,
                    close_on_exec,
                    offset: 0,
                    size: 0,
                    readable: true,
                    writable: false,
                },
                0,
            )
            .expect("a fresh table has room");
        table
    }

    /// RFC 0079's rule, one clause at a time.
    ///
    /// The asymmetry is the part worth asserting: a parent may signal a child
    /// and a child may **not** signal its parent. A rule that walked the tree
    /// in either direction would read as "the same family" and would hand a
    /// compromised child the authority to end the shell that started it.
    #[test]
    fn a_process_may_signal_its_own_tree_and_nothing_else() {
        let mut table = Processes::new();
        let parent = table.admit(0, 3, 1).expect("room");
        let child = table.admit(parent, 4, 1).expect("room");
        let grandchild = table.admit(child, 5, 1).expect("room");
        let stranger = table.admit(0, 6, 1).expect("room");

        assert!(table.may_signal(parent, parent), "itself");
        assert!(table.may_signal(parent, child), "its child");
        assert!(table.may_signal(parent, grandchild), "its grandchild");

        // Upward is refused, which is the whole point of naming the rule
        // "descendants" rather than "relatives".
        assert!(!table.may_signal(child, parent), "its parent");
        assert!(!table.may_signal(grandchild, parent), "its grandparent");

        // Sideways is refused too: a stranger shares no ancestor and no group.
        assert!(!table.may_signal(stranger, parent));
        assert!(!table.may_signal(parent, stranger));
    }

    /// A group member that is not a descendant is still signallable, because
    /// that is what `kill(-pgid)` and job control are for.
    #[test]
    fn a_process_may_signal_its_own_group() {
        let mut table = Processes::new();
        let shell = table.admit(0, 3, 1).expect("room");
        let other = table.admit(0, 4, 1).expect("room");
        // Unrelated by descent: `admit` gives each its own group.
        assert!(!table.may_signal(shell, other));
        // Put them in one group, as `setpgid` would.
        let group = table.by_pid(shell).expect("live").pgid;
        table.by_pid_mut(other).expect("live").pgid = group;
        assert!(table.may_signal(shell, other), "a group member");
        assert!(table.may_signal(other, shell), "and symmetrically");
    }

    /// A page nobody has mapped is the one asked for.
    #[test]
    fn a_free_page_is_the_one_asked_for_when_nothing_is_there() {
        let table = Processes::new();
        let _ = table;
        let process = Process::new(1, 0, 3, 1);
        assert_eq!(process.free_page(0x3000_0000), Some(0x3000_0000));
    }

    /// A page somebody *has* mapped is not, and the answer clears the mapping
    /// rather than landing inside it.
    ///
    /// **This is the case that could not fork.** `bin/linuxd` put a fork's
    /// trampoline at a constant, a hosted program mapped that page with
    /// `MAP_FIXED`, and the fork answered `ENOMEM` for a reason no caller could
    /// act on.
    #[test]
    fn a_mapped_page_is_not_free_and_the_answer_clears_it() {
        let mut process = Process::new(1, 0, 3, 1);
        process
            .mapped(Region {
                at: 0x3000_0000,
                pages: 4,
                protection: 0,
            })
            .expect("room");
        assert_eq!(process.free_page(0x3000_0000), Some(0x3000_4000));
    }

    /// Regions are not sorted, so **one pass is not enough**: clearing the
    /// region that covers the candidate can land inside a region the pass had
    /// already looked at. What guards this is the outer loop, not the order.
    ///
    /// Armed by doing a single pass, which answers `0x3000_1000` — the middle
    /// of three mapped pages.
    #[test]
    fn a_free_page_clears_every_region_not_just_the_first() {
        let mut process = Process::new(1, 0, 3, 1);
        // Deliberately out of order: the second one is what a single pass over
        // the first would land inside.
        for (at, pages) in [(0x3000_1000, 1), (0x3000_0000, 1), (0x3000_2000, 1)] {
            process
                .mapped(Region {
                    at,
                    pages,
                    protection: 0,
                })
                .expect("room");
        }
        let found = process.free_page(0x3000_0000).expect("somewhere is free");
        assert_eq!(found, 0x3000_3000);
        assert!(
            !process
                .regions
                .iter()
                .flatten()
                .any(|region| region.at == found),
            "and it is not the start of one either"
        );
    }

    /// A region that ends at the candidate does not cover it.
    #[test]
    fn a_region_that_ends_where_the_search_starts_is_not_in_the_way() {
        let mut process = Process::new(1, 0, 3, 1);
        process
            .mapped(Region {
                at: 0x2FFF_F000,
                pages: 1,
                protection: 0,
            })
            .expect("room");
        assert_eq!(process.free_page(0x3000_0000), Some(0x3000_0000));
    }

    /// A group's members are gathered, and a process that has ended is not one.
    ///
    /// **The dead half is the half that matters.** `kill(-pgid)` ends every
    /// member it is given, so a zombie left in the list would be ended a second
    /// time — and by then its domain id names whoever took the slot.
    #[test]
    fn a_groups_members_are_its_live_ones() {
        let mut table = Processes::new();
        let shell = table.admit(0, 3, 1).expect("room");
        let first = table.admit(shell, 4, 1).expect("room");
        let second = table.admit(shell, 5, 1).expect("room");
        let stranger = table.admit(0, 6, 1).expect("room");
        let group = table.by_pid(shell).expect("live").pgid;
        for pid in [first, second] {
            table.by_pid_mut(pid).expect("live").pgid = group;
        }

        let mut out = [0u32; MAX_PROCESSES];
        let found = table.group_members(group, &mut out);
        assert_eq!(found, 3, "the shell and its two children");
        assert!(!out[..found].contains(&stranger), "and not the stranger");

        table.ended(first, Exit::Status(0)).expect("live");
        let found = table.group_members(group, &mut out);
        assert_eq!(found, 2, "a process that has ended is not a member");
        assert!(!out[..found].contains(&first));
    }

    /// The gathering never writes past what it was given.
    ///
    /// A caller sizes `out` by `MAX_PROCESSES` today; one that sizes it smaller
    /// must get a short answer rather than a panic or a stray write.
    #[test]
    fn gathering_a_group_stops_at_the_space_it_was_given() {
        let mut table = Processes::new();
        let shell = table.admit(0, 3, 1).expect("room");
        let group = table.by_pid(shell).expect("live").pgid;
        for domain in 4..8 {
            let pid = table.admit(shell, domain, 1).expect("room");
            table.by_pid_mut(pid).expect("live").pgid = group;
        }
        let mut out = [0u32; 2];
        assert_eq!(table.group_members(group, &mut out), 2);
    }

    /// A pid this adapter does not serve is refused, from either side.
    ///
    /// **Refused rather than trusted**: `may_signal` is the only thing between
    /// a hosted process and another's domain, so an unknown pid must not fall
    /// through to a permissive default.
    #[test]
    fn an_unknown_pid_may_neither_signal_nor_be_signalled() {
        let mut table = Processes::new();
        let live = table.admit(0, 3, 1).expect("room");
        let absent = 9999;
        assert!(
            table.by_pid(absent).is_none(),
            "the fixture means what it says"
        );
        assert!(!table.may_signal(live, absent));
        assert!(!table.may_signal(absent, live));
        assert!(!table.may_signal(absent, absent));
    }

    #[test]
    fn a_pid_is_never_a_domain_id_and_never_reused() {
        let mut table = Processes::new();
        let first = table.admit(0, 3, 1).expect("room");
        let second = table.admit(first, 4, 1).expect("room");
        assert_ne!(first, second);
        assert!(first >= FIRST_PID, "0 is wait's own, 1 is init's");
        // Ending and collecting the first must not let its number come back.
        table.ended(first, Exit::Status(0)).expect("it was live");
        // Its parent is nobody, so it is discarded rather than collected.
        table.discard(first).expect("nobody is waiting for it");
        let third = table.admit(second, 3, 2).expect("room");
        assert_ne!(
            third, first,
            "a reused pid is a kill delivered to a stranger"
        );
        assert_ne!(third, second);
    }

    #[test]
    fn a_fork_keeps_what_it_was_execd_as_and_an_exec_forgets_it() {
        // RFC 0098: the child is the same program at the same addresses; a new
        // image has said nothing yet about its own path or strings.
        let mut table = Processes::new();
        let pid = table.admit(0, 3, 1).expect("room");
        let image = Image::new(b"/hosted", (0x7000, 0x700e), (0x700e, 0x701f)).expect("fits");
        table.by_pid_mut(pid).expect("admitted").image = Some(image);
        let parent = *table.by_pid(pid).expect("admitted");
        let child = parent.fork_into(9, 4, 1);
        assert_eq!(child.image, Some(image));
        assert_eq!(
            child.image.map(|image| image.path().to_vec()),
            Some(b"/hosted".to_vec())
        );
        let mut execd = child;
        execd.exec_into(5, 1, 0x4000_0000, |_, _| {});
        assert_eq!(execd.image, None);
        // A process nobody exec'd starts with none, and a path that could not
        // have been exec'd makes none.
        assert_eq!(Process::new(1, 0, 3, 1).image, None);
        assert_eq!(Image::new(b"", (0, 0), (0, 0)), None);
        assert_eq!(Image::new(&[b'a'; IMAGE_PATH + 1], (0, 0), (0, 0)), None);
        assert!(Image::new(&[b'a'; IMAGE_PATH], (0, 0), (0, 0)).is_some());
    }

    #[test]
    fn the_pid_read_before_a_fork_is_the_one_it_is_admitted_with() {
        // RFC 0096: a fork writes its child's pid into the child before it
        // admits the child, so the number read first must be the number given.
        let mut table = Processes::new();
        let parent = table.admit(0, 3, 1).expect("room");
        let read = table.next_pid().expect("room");
        assert_eq!(table.admit(parent, 4, 1), Ok(read));
        // A full table has no next pid to read, as it has none to give.
        let mut full = Processes::new();
        for domain in 0..MAX_PROCESSES as u32 {
            full.admit(0, domain, 1).expect("room");
        }
        assert_eq!(full.next_pid(), None);
        assert_eq!(full.admit(0, 99, 1), Err(errno::EAGAIN));
    }

    #[test]
    fn a_drawn_tid_is_never_a_pid_given_before_or_after() {
        // RFC 0096: a thread's tid comes from the pid space, so no `kill` or
        // `tgkill` naming one can reach a process by mistake.
        let mut table = Processes::new();
        let pid = table.admit(0, 3, 1).expect("room");
        let tid = table.draw().expect("numbers left");
        let next = table.admit(pid, 4, 1).expect("room");
        assert_ne!(tid, pid);
        assert_ne!(tid, next);
        assert!(
            table.by_pid(tid).is_none(),
            "a drawn number names no process"
        );
    }

    #[test]
    fn a_record_is_found_by_domain_only_with_the_generation_that_bound_it() {
        let mut table = Processes::new();
        let pid = table.admit(0, 5, 1).expect("room");
        assert_eq!(table.by_domain(5, 1).map(|p| p.pid), Some(pid));
        assert_eq!(
            table.by_domain(5, 2).map(|p| p.pid),
            None,
            "a reused domain slot is not this process"
        );
    }

    #[test]
    fn exec_keeps_the_identity_and_closes_what_asked_to_be_closed() {
        let mut process = Process::new(9, 2, 3, 1);
        process.pgid = 4;
        process.sid = 5;
        process.cwd = 0xbeef;
        process.credentials.uid = 1000;
        process.descriptors = table_with(true);
        assert_eq!(process.descriptors.open_count(), 4);

        let closed = process.exec_into(11, 2, layout::base_from(99), |_, _| {});
        assert_eq!(closed, 1, "the exec must say what it closed");

        assert_eq!(
            process.pid, 9,
            "a pid survives an exec or every shell breaks"
        );
        assert_eq!(process.ppid, 2);
        assert_eq!(process.pgid, 4);
        assert_eq!(process.sid, 5);
        assert_eq!(process.cwd, 0xbeef);
        assert_eq!(process.credentials.uid, 1000);
        assert_eq!(process.domain, 11, "the domain is the thing that changed");
        assert_eq!(process.generation, 2);
        assert_eq!(
            process.descriptors.open_count(),
            3,
            "the CLOEXEC descriptor is gone and the three standard ones are not"
        );
    }

    #[test]
    fn a_descriptor_without_cloexec_crosses_an_exec() {
        let mut process = Process::new(9, 2, 3, 1);
        process.descriptors = table_with(false);
        let mut released = 0;
        process.exec_into(11, 2, layout::base_from(7), |_, _| released += 1);
        assert_eq!(released, 0);
        assert_eq!(process.descriptors.open_count(), 4);
        assert_eq!(process.descriptors.get(3).map(|e| e.handle), Some(42));
    }

    #[test]
    fn a_forked_child_inherits_the_map_it_will_be_given_copies_of() {
        let mut parent = Process::new(9, 2, 3, 1);
        parent
            .mapped(Region {
                at: 0x1000,
                pages: 2,
                protection: 2,
            })
            .expect("room");
        parent
            .mapped(Region {
                at: 0x8000,
                pages: 1,
                protection: 3,
            })
            .expect("room");
        assert_eq!(parent.mapped_pages(), 3);

        let child = parent.fork_into(10, 4, 1);
        assert_eq!(child.regions, parent.regions, "the same map, page for page");
        assert_eq!(child.mapped_pages(), 3);
    }

    #[test]
    fn an_exec_forgets_the_map_because_the_memory_is_gone() {
        let mut process = Process::new(9, 2, 3, 1);
        process
            .mapped(Region {
                at: 0x1000,
                pages: 4,
                protection: 2,
            })
            .expect("room");
        process.exec_into(11, 2, layout::base_from(1), |_, _| {});
        assert_eq!(
            process.mapped_pages(),
            0,
            "a fork after an exec would copy mappings that no longer exist"
        );
    }

    #[test]
    fn an_exec_does_not_hand_the_new_image_the_old_images_heap() {
        // The adapter maps a break only while `brk_base` is zero, so a record
        // that kept it across an exec answered the new image with an address in
        // the old domain. RFC 0068's BusyBox faulted on exactly that.
        let mut process = Process::new(9, 2, 3, 1);
        process.brk_base = 0x7030_937d_0000;
        process.brk_current = 0x7030_937d_4000;
        process.exec_into(11, 2, layout::base_from(1), |_, _| {});
        assert_eq!(
            (process.brk_base, process.brk_current),
            (0, 0),
            "the new image's first brk must map a break of its own"
        );
    }

    #[test]
    fn a_protection_change_follows_the_region_a_fork_will_copy() {
        let mut process = Process::new(9, 2, 3, 1);
        process
            .mapped(Region {
                at: 0x5000,
                pages: 1,
                protection: 2,
            })
            .expect("room");
        assert!(process.protected(0x5000, 3));
        assert_eq!(process.regions[0].expect("there").protection, 3);
        assert!(
            !process.protected(0x6000, 3),
            "a region this list does not know about is not one to change"
        );
    }

    #[test]
    fn unmapping_names_the_region_by_where_it_starts() {
        let mut process = Process::new(9, 2, 3, 1);
        for at in [0x1000, 0x2000] {
            process
                .mapped(Region {
                    at,
                    pages: 1,
                    protection: 2,
                })
                .expect("room");
        }
        assert!(process.unmapped(0x1000));
        assert!(!process.unmapped(0x1000), "twice is not a region");
        assert!(!process.unmapped(0x1800), "the middle of one is not one");
        assert_eq!(process.mapped_pages(), 1);
    }

    #[test]
    fn a_full_region_table_is_enomem_and_not_a_panic() {
        let mut process = Process::new(9, 2, 3, 1);
        for index in 0..MAX_REGIONS {
            process
                .mapped(Region {
                    at: 0x1000 * (index as u64 + 1),
                    pages: 1,
                    protection: 2,
                })
                .expect("room");
        }
        assert_eq!(
            process.mapped(Region {
                at: 0x9_0000,
                pages: 1,
                protection: 2
            }),
            Err(crate::memory::errno::ENOMEM)
        );
    }

    #[test]
    fn a_forked_child_shares_its_parents_open_files() {
        let mut parent = Process::new(9, 2, 3, 1);
        parent.descriptors = table_with(false);
        parent.cwd = 0x1234;
        let child = parent.fork_into(10, 4, 1);

        assert_eq!(child.ppid, 9);
        assert_eq!(child.pgid, parent.pgid, "a fork does not leave the group");
        assert_eq!(child.sid, parent.sid);
        assert_eq!(child.cwd, 0x1234);
        assert_eq!(
            child.descriptors.get(3).map(|e| e.handle),
            parent.descriptors.get(3).map(|e| e.handle),
            "an inherited descriptor names the same open file"
        );
    }

    /// A child's `close` is not the last one while its parent has the file.
    #[test]
    fn a_file_is_held_until_every_process_that_shares_it_lets_go() {
        let mut processes = Processes::new();
        let parent = processes.admit(0, 3, 1).expect("room");
        let child = processes.admit(parent, 4, 1).expect("room");
        let file = {
            let record = processes.by_pid_mut(parent).expect("admitted");
            record.descriptors = table_with(false);
            *record.descriptors.get(3).expect("the file")
        };
        let copy = processes
            .by_pid(parent)
            .expect("admitted")
            .fork_into(child, 4, 1);
        *processes.by_pid_mut(child).expect("admitted") = copy;
        assert_eq!(processes.holders(&file), 2);

        let record = processes.by_pid_mut(child).expect("admitted");
        record.descriptors.close(3).expect("open");
        assert_eq!(
            record.descriptors.holders(&file),
            0,
            "the child's own answer"
        );
        assert_eq!(processes.holders(&file), 1, "and the machine's");

        // One that has ended holds nothing, though its record keeps its rows.
        processes.ended(parent, Exit::Status(0)).expect("live");
        assert_eq!(processes.holders(&file), 0);
    }

    #[test]
    fn an_exit_status_is_encoded_the_way_a_shell_decodes_it() {
        // WIFEXITED, WEXITSTATUS.
        let word = Exit::Status(3).to_wait_status();
        assert_eq!(word & 0x7f, 0, "the low bits say it was not a signal");
        assert_eq!((word >> 8) & 0xff, 3);
        // WIFSIGNALED, WTERMSIG, WCOREDUMP.
        let word = Exit::Signalled {
            signal: 11,
            core: true,
        }
        .to_wait_status();
        assert_eq!(word & 0x7f, 11);
        assert_ne!(word & 0x7f, 0);
        assert_eq!(word & 0x80, 0x80);
        assert_eq!((word >> 8) & 0xff, 0);
    }

    #[test]
    fn a_status_is_collected_exactly_once() {
        let mut table = Processes::new();
        let parent = table.admit(0, 1, 1).expect("room");
        let child = table.admit(parent, 2, 1).expect("room");
        assert_eq!(
            table.collect(parent, WaitFor::Any),
            Ok(WaitOutcome::WouldBlock),
            "a living child is not ECHILD"
        );
        table.ended(child, Exit::Status(7)).expect("it was live");
        assert_eq!(
            table.collect(parent, WaitFor::Any),
            Ok(WaitOutcome::Collected {
                pid: child,
                status: 7 << 8
            })
        );
        assert_eq!(
            table.collect(parent, WaitFor::Any),
            Err(errno::ECHILD),
            "the second wait must not find the same child again"
        );
    }

    #[test]
    fn waiting_for_a_child_that_is_not_ours_is_echild() {
        let mut table = Processes::new();
        let parent = table.admit(0, 1, 1).expect("room");
        let other = table.admit(0, 2, 1).expect("room");
        let theirs = table.admit(other, 3, 1).expect("room");
        table.ended(theirs, Exit::Status(0)).expect("it was live");
        assert_eq!(table.collect(parent, WaitFor::Any), Err(errno::ECHILD));
        assert_eq!(
            table.collect(parent, WaitFor::Pid(theirs)),
            Err(errno::ECHILD)
        );
    }

    #[test]
    fn waiting_for_a_group_answers_only_that_group() {
        let mut table = Processes::new();
        let parent = table.admit(0, 1, 1).expect("room");
        let first = table.admit(parent, 2, 1).expect("room");
        let second = table.admit(parent, 3, 1).expect("room");
        table.by_pid_mut(second).expect("it is there").pgid = 99;
        table.ended(first, Exit::Status(1)).expect("live");
        table.ended(second, Exit::Status(2)).expect("live");

        assert_eq!(
            table.collect(parent, WaitFor::Group(99)),
            Ok(WaitOutcome::Collected {
                pid: second,
                status: 2 << 8
            })
        );
    }

    #[test]
    fn waits_first_argument_packs_three_questions() {
        assert_eq!(WaitFor::from_argument(-1, 7), WaitFor::Any);
        assert_eq!(WaitFor::from_argument(0, 7), WaitFor::Group(7));
        assert_eq!(WaitFor::from_argument(-42, 7), WaitFor::Group(42));
        assert_eq!(WaitFor::from_argument(42, 7), WaitFor::Pid(42));
    }

    #[test]
    fn an_orphans_parent_becomes_nobody_and_it_can_be_discarded() {
        let mut table = Processes::new();
        let parent = table.admit(0, 1, 1).expect("room");
        let child = table.admit(parent, 2, 1).expect("room");
        table.ended(parent, Exit::Status(0)).expect("live");
        assert_eq!(table.by_pid(child).map(|p| p.ppid), Some(0));

        // The parent itself has no parent, so nothing will ever read its
        // status and the adapter may drop it.
        table.discard(parent).expect("nobody is waiting");
        assert_eq!(table.by_pid(parent).map(|p| p.pid), None);

        // The child still has a status somebody might have wanted -- but its
        // parent is gone, so it too may be dropped once it ends.
        table.ended(child, Exit::Status(0)).expect("live");
        table.discard(child).expect("its parent is gone");
        assert_eq!(table.count(), 0);
    }

    #[test]
    fn a_live_process_cannot_be_discarded_out_from_under_its_parent() {
        let mut table = Processes::new();
        let parent = table.admit(0, 1, 1).expect("room");
        let child = table.admit(parent, 2, 1).expect("room");
        table.ended(child, Exit::Status(0)).expect("live");
        assert_eq!(
            table.discard(child),
            Err(errno::EPERM),
            "its parent is entitled to that status"
        );
    }

    #[test]
    fn the_table_costs_what_the_bound_says_and_the_number_is_written_down() {
        // Not a limit test -- a *statement*. A reader deciding where this
        // lives needs the number, and a reviewer needs it to move visibly.
        let bytes = core::mem::size_of::<Processes>();
        assert!(
            bytes > 32 * 1024,
            "if this got small, a descriptor table stopped being carried: {bytes}"
        );
        assert!(
            bytes <= 128 * 1024,
            "{bytes} bytes is a static, not a stack"
        );
    }

    #[test]
    fn a_full_table_is_eagain_and_not_a_panic() {
        let mut table = Processes::new();
        for _ in 0..MAX_PROCESSES {
            table.admit(0, 1, 1).expect("room");
        }
        assert_eq!(table.admit(0, 1, 1), Err(errno::EAGAIN));
    }

    #[test]
    fn ending_a_process_twice_is_refused() {
        let mut table = Processes::new();
        let pid = table.admit(0, 1, 1).expect("room");
        table.ended(pid, Exit::Status(0)).expect("live");
        assert_eq!(table.ended(pid, Exit::Status(0)), Err(errno::ESRCH));
    }
}

/// Where a hosted process's `mmap` allocations begin.
///
/// [security.md](../../docs/security.md) §1 gap 3, and the half of it that is
/// this personality's to fix.
///
/// # Why a hosted process gets this and a Bhaskix program does not
///
/// Bhaskix's own services are Rust and their per-program bases are **fixed on
/// purpose**: they were all at one address until 2026-08-13, which made a
/// debugger useless because a fault `rip` meant eight different instructions.
/// That decision stands. The software arriving under L1–L4 is C, and a hosted
/// process at a wholly predictable layout turns any bug in BusyBox or `curl`
/// into a reliable exploit rather than a crash. The domain still contains it —
/// but containment is the claim this project sells, and cheap exploitation of
/// the contained thing weakens the sale.
///
/// # What this randomises, and what it cannot
///
/// **The `mmap` region only.** The image itself is where its ELF says: the
/// loader refuses `ET_DYN`, deliberately, to keep relocation processing out of
/// the program loader, so a static non-PIE binary has one possible base and no
/// amount of policy here changes that. Randomising the image needs `ET_DYN`
/// accepted in ring 3, which is a separate decision with its own fuzz
/// obligation and belongs in an RFC rather than in this function.
///
/// So this is **partial** ASLR, and saying which part is the point: the heap
/// and every shared mapping move; the text does not, and neither does the
/// stack `bin/linuxd` gives a program it exec's (`EXEC_STACK_BASE`).
pub mod layout {
    /// The lowest address `mmap` may return.
    ///
    /// The same base the nucleus used before RFC 0032 moved the personality
    /// out, so a hosted program that reads `/proc/self/maps` sees the region it
    /// always saw, one window further along.
    pub const MMAP_FLOOR: u64 = 0x0000_7000_0000_0000;

    /// How many bits of the base are drawn.
    ///
    /// **Twenty-eight, page-granular**, which is what Linux gives `mmap` on
    /// `x86_64` and is a 1 TiB window — comfortably inside the 47-bit user half
    /// this kernel's four-level paging provides
    /// ([RFC 0025](../../docs/rfc/0025-four-level-paging-on-purpose.md)), and
    /// comfortably above the fixed addresses the adapter maps into a hosted
    /// domain for `execve` and `fork`.
    ///
    /// Stated as a number because "randomised" without a bit count is a claim
    /// nobody can check. Twenty-eight bits is not a defence against an attacker
    /// who can retry — nothing at this layer is — it is a defence against one
    /// who gets a single attempt at a fixed address.
    pub const BITS: u32 = 28;

    /// Page size, in bytes.
    const PAGE: u64 = 4096;

    /// The base a hosted process should use, given one drawn number.
    ///
    /// Page-aligned, inside the window, and a pure function of the draw — which
    /// is what lets the whole of this be tested on the host with no machine and
    /// no entropy source anywhere near it.
    #[must_use]
    pub const fn base_from(draw: u64) -> u64 {
        let slots = 1u64 << BITS;
        MMAP_FLOOR + (draw % slots) * PAGE
    }

    /// The highest base [`base_from`] can return.
    #[must_use]
    pub const fn ceiling() -> u64 {
        MMAP_FLOOR + ((1u64 << BITS) - 1) * PAGE
    }
}

#[cfg(test)]
mod aslr_tests {
    use super::{Process, layout};

    #[test]
    fn a_forked_child_keeps_its_parent_layout_and_an_exec_replaces_it() {
        let mut parent = Process::new(2, 1, 5, 1);
        parent.mmap_next = layout::base_from(0x1111);

        // `fork` copies an address space, so the child must land where the
        // parent's pointers already point. A child that moved would be a copy
        // that is not a copy.
        let child = parent.fork_into(3, 6, 1);
        assert_eq!(child.mmap_next, parent.mmap_next, "fork moved the layout");

        // `execve` replaces the image, and that is the moment to redraw --
        // otherwise an address learned from the old program survives into the
        // new one, which is the whole thing this defends against.
        let mut after = child;
        let fresh = layout::base_from(0x2222);
        after.exec_into(7, 2, fresh, |_, _| {});
        assert_eq!(after.mmap_next, fresh, "exec kept the old layout");
        assert_ne!(after.mmap_next, parent.mmap_next, "exec did not move it");
    }

    #[test]
    fn an_exec_does_not_carry_the_capability_to_the_domain_it_left() {
        let mut process = Process::new(2, 1, 5, 1);
        process.domain_slot = 40;
        process.exec_into(6, 1, 0x7000_0000_0000, |_, _| {});
        assert_eq!(process.domain_slot, 0);
    }

    #[test]
    fn a_slot_given_back_is_named_by_no_record() {
        let mut processes = super::Processes::new();
        let first = processes.admit(0, 3, 0).expect("room");
        let second = processes.admit(0, 4, 0).expect("room");
        for (pid, slot) in [(first, 40), (second, 41)] {
            processes.by_pid_mut(pid).expect("there").domain_slot = slot;
        }
        processes.forget_domain_slot(40);
        let slot = |pid| processes.by_pid(pid).expect("there").domain_slot;
        assert_eq!((slot(first), slot(second)), (0, 41));
    }

    #[test]
    fn a_record_that_was_never_given_a_base_is_visibly_unset() {
        // Zero rather than the floor, so an adapter that forgot to draw one is
        // a refusal the next `mmap` can see instead of a silent fixed address.
        let fresh = Process::new(2, 1, 5, 1);
        assert_eq!(fresh.mmap_next, 0);
        assert!(layout::base_from(0) > 0, "the floor is never zero");
    }
}

#[cfg(test)]
mod layout_tests {
    use super::layout;

    #[test]
    fn every_base_is_page_aligned_and_inside_the_window() {
        for draw in [0, 1, 4095, 4096, u64::MAX, u64::MAX / 3, 0x5eed_face] {
            let base = layout::base_from(draw);
            assert_eq!(base % 4096, 0, "draw {draw:#x} gave an unaligned base");
            assert!(
                base >= layout::MMAP_FLOOR,
                "draw {draw:#x} fell below the floor"
            );
            assert!(
                base <= layout::ceiling(),
                "draw {draw:#x} rose above the ceiling"
            );
        }
    }

    #[test]
    fn the_window_is_the_stated_size() {
        // A bit count that does not match the window it produces is the kind
        // of claim this comment exists to stop.
        assert_eq!(
            layout::ceiling() - layout::MMAP_FLOOR,
            ((1u64 << 28) - 1) * 4096
        );
        assert_eq!(layout::BITS, 28);
    }

    #[test]
    fn different_draws_give_different_bases() {
        // Not a randomness test -- it cannot be one, since `base_from` is a
        // pure function. It is the mapping being injective enough to carry the
        // entropy it is given, which is the part that would break silently if
        // somebody "simplified" the arithmetic.
        let mut seen = alloc_free_set();
        for draw in 0..1000u64 {
            let base = layout::base_from(draw * 7 + 3);
            assert!(seen.insert(base), "two draws collided at {base:#x}");
        }
    }

    /// A tiny set, because this crate is `no_std` and its tests run on the host
    /// without pulling `std` collections into the shipping build.
    fn alloc_free_set() -> std::collections::BTreeSet<u64> {
        std::collections::BTreeSet::new()
    }
}

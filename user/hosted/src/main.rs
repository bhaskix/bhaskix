// SPDX-License-Identifier: Apache-2.0
//! A Linux program, loaded off the filesystem by a hosted `execve`.
//!
//! [RFC 0059](../../docs/rfc/0059-an-execve-that-runs-a-program.md) step 6.
//! Everything this program does is a Linux system call answered by
//! `bin/linuxd`, and everything it prints is something no other part of the
//! machine could have invented:
//!
//! * **its arguments and environment**, which its parent chose and which had
//!   to survive being read out of one address space and written into another;
//! * **its pid**, which the adapter keeps across the exec and which the boot
//!   test checks against the adapter's own record of the same number;
//! * **whether the auxiliary vector is real**, which is the part most likely
//!   to be silently wrong — an `AT_RANDOM` pointing at nothing, or an
//!   `AT_PAGESZ` of zero, produce a program that runs and misbehaves rather
//!   than one that fails.
//!
//! It is deliberately not a shell, a libc, or anything with a runtime: what is
//! under test is the loader, and a program with a runtime would be testing the
//! runtime's opinion of the loader instead.

#![no_std]
#![no_main]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

/// Linux system call numbers, `x86_64`.
mod nr {
    /// `write(fd, buffer, count)`.
    pub const WRITE: u64 = 1;
    /// `getpid()`.
    pub const GETPID: u64 = 39;
    /// `exit_group(status)`.
    pub const EXIT_GROUP: u64 = 231;
    /// `open(path, flags, mode)`.
    pub const OPEN: u64 = 2;
    /// `close(fd)`.
    pub const CLOSE: u64 = 3;
    /// `read(fd, buffer, count)`.
    pub const READ: u64 = 0;
    /// `mkdir(path, mode)`.
    pub const MKDIR: u64 = 83;
    /// `unlink(path)`.
    pub const UNLINK: u64 = 87;
    /// `ftruncate(fd, length)`.
    pub const FTRUNCATE: u64 = 46;
    /// `execve(path, argv, envp)`.
    pub const EXECVE: u64 = 59;
    /// `readlink(path, buf, size)`.
    pub const READLINK: u64 = 89;
    /// `pipe(fds)`.
    pub const PIPE: u64 = 22;
    /// `nanosleep(request, remaining)`.
    pub const NANOSLEEP: u64 = 35;
    /// `clone(flags, stack, parent_tid, child_tid, tls)`.
    pub const CLONE: u64 = 56;
    /// `fork()`.
    pub const FORK: u64 = 57;
    /// `wait4(pid, status, options, rusage)`.
    pub const WAIT4: u64 = 61;
    /// `kill(pid, signal)`.
    pub const KILL: u64 = 62;
    /// `socket(family, type, protocol)`.
    pub const SOCKET: u64 = 41;
    /// `bind(fd, address, length)`.
    pub const BIND: u64 = 49;
}

/// `open` flags, from this machine's own headers.
mod open {
    /// Read only.
    pub const RDONLY: u64 = 0o0;
    /// Write only.
    pub const WRONLY: u64 = 0o1;
    /// Create if absent.
    ///
    /// **Used since RFC 0060 step 3.** This constant carried a note saying it
    /// was deliberately unused, because opening with it reddened the TCP
    /// inbound gate 5 boots of 5 on 2026-08-31 and which half of the system
    /// was at fault had never been established. Re-measured on 2026-09-13
    /// against a tree thirteen days newer: 0 red of 10, with the journal
    /// commit demonstrably happening on every one. The note is retired and
    /// the measurement that retired it is in TRACKER §3.
    pub const CREAT: u64 = 0o100;
    /// Close on `execve`.
    pub const CLOEXEC: u64 = 0o2_000_000;
    /// Truncate to nothing on open, which is what `>` means.
    pub const TRUNC: u64 = 0o1000;
}

/// Auxiliary-vector entry types this program checks.
mod auxv {
    /// End of vector.
    pub const NULL: u64 = 0;
    /// Page size in bytes.
    pub const PAGESZ: u64 = 6;
    /// Address of the program headers in this process's own space.
    pub const PHDR: u64 = 3;
    /// Size of one program-header entry.
    pub const PHENT: u64 = 4;
    /// How many program-header entries there are.
    pub const PHNUM: u64 = 5;
    /// The program's entry point.
    pub const ENTRY: u64 = 9;
    /// Sixteen bytes of startup entropy.
    pub const RANDOM: u64 = 25;
}

/// There is nothing to unwind and nothing that could print.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // SAFETY: an undefined instruction, deliberately. A program that panicked
    // has nothing correct left to do, and stopping is visible to the kernel
    // where carrying on would not be.
    unsafe { core::arch::asm!("ud2", options(noreturn)) }
}

/// One Linux system call.
fn syscall(number: u64, one: u64, two: u64, three: u64) -> u64 {
    syscall4(number, one, two, three, 0)
}

/// One Linux system call with a fourth argument, which goes in `r10`.
fn syscall4(number: u64, one: u64, two: u64, three: u64, four: u64) -> u64 {
    let result: u64;
    // SAFETY: the Linux `x86_64` convention — number in `rax`, arguments in
    // `rdi`, `rsi`, `rdx`, result in `rax`, and `rcx` and `r11` clobbered by
    // the instruction itself. Nothing here is dereferenced by this program;
    // the pointers it passes are its own and the adapter reads them through a
    // capability rather than through this address space.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") number => result,
            in("rdi") one,
            in("rsi") two,
            in("rdx") three,
            in("r10") four,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    result
}

/// Writes to standard output, and does not care whether it all went: this
/// program's whole output is one line and a short write would show as a
/// truncated line, which is a failure the boot test can see.
fn write(bytes: &[u8]) {
    let _ = syscall(nr::WRITE, 1, bytes.as_ptr() as u64, bytes.len() as u64);
}

/// A line assembled in one buffer, so it reaches the console as one write.
///
/// **Not several writes.** The console is shared with every other domain on
/// the machine, and a line built out of six writes is a line another domain
/// can print into the middle of — which is a flake in the boot test that has
/// nothing to do with what is being tested.
struct Line {
    bytes: [u8; 512],
    used: usize,
}

impl Line {
    const fn new() -> Self {
        Self {
            bytes: [0; 512],
            used: 0,
        }
    }

    /// Appends what fits. A line that overflows is truncated rather than
    /// wrapped, and the boot test's exact match is what notices.
    fn put(&mut self, bytes: &[u8]) {
        for byte in bytes {
            if self.used == self.bytes.len() {
                return;
            }
            self.bytes[self.used] = *byte;
            self.used += 1;
        }
    }

    /// Appends a decimal number.
    fn number(&mut self, mut value: u64) {
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        loop {
            at -= 1;
            digits[at] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 || at == 0 {
                break;
            }
        }
        self.put(&digits[at..]);
    }

    fn flush(&self) {
        write(&self.bytes[..self.used]);
    }
}

/// Reads the `u64` at `at`, which is inside the initial process image.
///
/// # Safety
///
/// `at` must be an eight-byte-aligned address inside the image the program was
/// entered on, or inside a string that image points at.
unsafe fn word(at: *const u64) -> u64 {
    // SAFETY: the caller's obligation, and every call site below walks the
    // image from `rsp` outwards using the counts the image itself carries —
    // which is what `_start` is given and what System V says is there.
    unsafe { core::ptr::read(at) }
}

/// The length of a NUL-terminated string, bounded so a missing NUL cannot run
/// this program off the end of its own address space.
///
/// # Safety
///
/// `at` must point at readable bytes.
unsafe fn length_of(at: *const u8) -> usize {
    let mut length = 0usize;
    while length < 256 {
        // SAFETY: the caller's obligation; bounded by the loop.
        if unsafe { core::ptr::read(at.add(length)) } == 0 {
            break;
        }
        length += 1;
    }
    length
}

/// Appends the string at `at`.
///
/// # Safety
///
/// As [`length_of`].
unsafe fn put_string(line: &mut Line, at: u64) {
    let pointer = at as *const u8;
    // SAFETY: the caller's obligation.
    let length = unsafe { length_of(pointer) };
    // SAFETY: `length` bytes were just found readable, ending before a NUL.
    let bytes = unsafe { core::slice::from_raw_parts(pointer, length) };
    line.put(bytes);
}

/// The program, entered on the initial process image `_start` found at `rsp`.
///
/// `stack` points at `argc`, which is what System V says `rsp` holds at entry
/// and what `bhaskix_personality::stack::Builder` lays out.
#[unsafe(no_mangle)]
extern "C" fn hosted_main(stack: *const u64) -> ! {
    let mut line = Line::new();
    line.put(b"hosted pid ");
    line.number(syscall(nr::GETPID, 0, 0, 0));

    // SAFETY: `stack` is the initial process image this program was entered
    // on. Every read below walks it using its own counts and terminators, in
    // the order System V defines: `argc`, then `argc` pointers, then a NULL,
    // then the environment to its NULL, then the auxiliary vector to
    // `AT_NULL`. A malformed image is exactly what this program exists to
    // detect, and the bounds that keep it from running away are the counts it
    // reads and `length_of`'s cap.
    let argc = unsafe { word(stack) };
    if argc == 1 {
        // Started by [`kill_a_program_that_execed`], as the program to kill.
        linger();
    }
    if argc == 2 {
        // Started by [`share_files_with_children`], only to have been exec'd.
        syscall(nr::EXIT_GROUP, 0, 0, 0);
    }
    let mut at = 1usize;

    line.put(b" args");
    for _ in 0..argc.min(16) {
        // SAFETY: inside `argc` pointers that follow `argc` itself.
        let pointer = unsafe { word(stack.add(at)) };
        at += 1;
        if pointer == 0 {
            break;
        }
        line.put(b" ");
        // SAFETY: a pointer the image gave, into its own strings block.
        unsafe { put_string(&mut line, pointer) };
    }
    // Step over whatever is left of `argv` and its terminating NULL.
    // SAFETY: as above; the image is NULL-terminated by construction.
    while unsafe { word(stack.add(at)) } != 0 {
        at += 1;
    }
    at += 1;

    line.put(b" env");
    loop {
        // SAFETY: inside the environment vector, which ends at a NULL.
        let pointer = unsafe { word(stack.add(at)) };
        at += 1;
        if pointer == 0 {
            break;
        }
        line.put(b" ");
        // SAFETY: a pointer the image gave, into its own strings block.
        unsafe { put_string(&mut line, pointer) };
    }

    // The auxiliary vector, which is where a wrong image hides. Reported as
    // one word, because what matters to the gate is whether it is *all* right.
    let mut pagesz = 0u64;
    let mut entry = 0u64;
    let mut random = 0u64;
    let mut phdr = 0u64;
    let mut phent = 0u64;
    let mut phnum = 0u64;
    loop {
        // SAFETY: inside the auxiliary vector, which ends at an `AT_NULL`
        // pair.
        let kind = unsafe { word(stack.add(at)) };
        // SAFETY: every auxv entry is a pair, so the value follows the type.
        let value = unsafe { word(stack.add(at + 1)) };
        at += 2;
        match kind {
            auxv::PAGESZ => pagesz = value,
            auxv::ENTRY => entry = value,
            auxv::RANDOM => random = value,
            auxv::PHDR => phdr = value,
            auxv::PHENT => phent = value,
            auxv::PHNUM => phnum = value,
            auxv::NULL => break,
            _ => {}
        }
    }
    // `AT_RANDOM` must point at sixteen bytes that are actually there and are
    // not all zero — a runtime seeds its hashing from them, and a pointer to a
    // page of zeroes is the failure that looks like success.
    let entropy = if random == 0 {
        0
    } else {
        // SAFETY: `AT_RANDOM` names sixteen bytes inside the initial image,
        // which is mapped read-write and was written by the loader.
        unsafe { word(random as *const u64) }
    };
    // **`AT_PHDR` is followed rather than merely counted.** A non-zero pointer
    // proves nothing; what a runtime does with it is walk the table, so this
    // walks the first entry and requires it to be a `PT_LOAD` — which is what
    // the first program header of this program is, and which a pointer at the
    // wrong address will not be. It is the one auxv field that can be wrong by
    // an amount too small to crash anything.
    let headers_found = phent == 56 && phnum >= 1 && phdr != 0 && {
        // SAFETY: `AT_PHDR` names the program header table in this process's
        // own space. This program's first segment maps the ELF header and that
        // table, so if the loader computed the address correctly the bytes are
        // mapped read-only and readable here. `p_type` is the first four bytes
        // of an ELF64 program header.
        let kind = unsafe { core::ptr::read(phdr as *const u32) };
        kind == 1 // PT_LOAD
    };
    line.put(
        if pagesz == 4096 && entry != 0 && entropy != 0 && headers_found {
            b" auxv ok".as_slice()
        } else {
            b" auxv BAD".as_slice()
        },
    );
    find_myself(&mut line);

    line.put(b"\n");
    line.flush();

    // RFC 0060: create a file, write to it, read it back, and refuse to write
    // where nothing may be written.
    write_and_read_back();

    // What a process that failed, ended or was killed leaves behind.
    refuse_and_leave_nothing();
    kill_a_program_that_execed();
    outlive_the_domain_table();
    share_files_with_children();
    pipe_between_processes();

    // **RFC 0068's demonstration: run a command through somebody else's
    // shell.** Everything below this line was built for it -- RFC 0059 made
    // `execve` resolve a real path, RFC 0064 took away the loader's window,
    // RFC 0065 took away the ten-block file, RFC 0069 made the filesystem the
    // disk's size, and RFC 0068's flag put 2,172,376 bytes of BusyBox on it.
    //
    // Harmless where BusyBox is not staged, which is every lane by default:
    // `execve` answers `ENOENT`, this returns, and the program exits as it
    // always did. A gate that asserted the output unconditionally would fail
    // four lanes for a file they were never given.
    exec_busybox();

    syscall(nr::EXIT_GROUP, 0, 0, 0);
    // `exit_group` does not return. If it somehow does, stopping here is the
    // only honest thing left.
    #[allow(clippy::empty_loop)]
    loop {}
}

/// **What this program was exec'd as, asked the three ways a program asks**
/// -- RFC 0098: `readlink("/proc/self/exe")`, and its `cmdline` and `environ`
/// read back. `bin/linuxd` exec'd it as `/hosted` with `hosted one two` and
/// `GREETING=namaste`, so each answer is known exactly, and the line says what
/// came back rather than whether it matched.
fn find_myself(line: &mut Line) {
    let mut path = [0u8; 64];
    let read = syscall(
        nr::READLINK,
        c"/proc/self/exe".as_ptr() as u64,
        path.as_mut_ptr() as u64,
        path.len() as u64,
    ) as i64;
    line.put(b" exe ");
    match usize::try_from(read) {
        Ok(length) if length <= path.len() => line.put(&path[..length]),
        _ => {
            line.put(b"errno ");
            line.number(read.unsigned_abs());
        }
    }
    line.put(
        if reads_back(b"/proc/self/cmdline\0", b"hosted\0one\0two\0") {
            b" cmdline ok".as_slice()
        } else {
            b" cmdline BAD".as_slice()
        },
    );
    line.put(
        if reads_back(b"/proc/self/environ\0", b"GREETING=namaste\0") {
            b" environ ok".as_slice()
        } else {
            b" environ BAD".as_slice()
        },
    );
}

/// Whether the file at `path` reads back as exactly `expected`, read to its
/// end however many calls that takes.
fn reads_back(path: &[u8], expected: &[u8]) -> bool {
    let descriptor = syscall(nr::OPEN, path.as_ptr() as u64, open::RDONLY, 0);
    if (descriptor as i64) < 0 {
        return false;
    }
    let mut buffer = [0u8; 64];
    let mut have = 0usize;
    while have < buffer.len() {
        let read = syscall(
            nr::READ,
            descriptor,
            buffer[have..].as_mut_ptr() as u64,
            (buffer.len() - have) as u64,
        ) as i64;
        let Ok(read) = usize::try_from(read) else {
            break;
        };
        if read == 0 {
            break;
        }
        have += read;
    }
    let _ = syscall(nr::CLOSE, descriptor, 0, 0);
    &buffer[..have] == expected
}

/// How many times each refusal below is asked for: more than the sixteen
/// children `bin/linuxd` may have alive at once, so a domain left behind by
/// each would refuse the rest.
const REFUSALS: u64 = 20;

/// **An `execve` or a `fork` that fails leaves nothing behind.**
///
/// Both make a domain before they can fail, and until 2026-12-25 neither ended
/// the domain it had made. Sixteen failures and no hosted program could start
/// another for the rest of the boot. The first sign was one CI boot whose
/// BusyBox could not fork.
///
/// The `execve` is of a file that is not a program. The `fork` is glibc's
/// `clone` with a tid word at an address nothing is mapped at, which this
/// system answers `EFAULT` once the child is built.
fn refuse_and_leave_nothing() {
    /// Text, so the ELF parser refuses it -- after the domain is made.
    const TEXT: &[u8] = b"/inner\0";
    /// `CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID | SIGCHLD`, as glibc's
    /// `fork` asks.
    const GLIBC_FORK: u64 = 0x0120_0011;
    /// Below every mapping a hosted program has.
    const NOWHERE: u64 = 0x1000;
    const ENOEXEC: u64 = 8;
    const EFAULT: u64 = 14;

    let argv = [TEXT.as_ptr() as u64, 0];
    let envp = [0u64];
    report_refusals(b"exec", ENOEXEC, || {
        syscall(
            nr::EXECVE,
            TEXT.as_ptr() as u64,
            argv.as_ptr() as u64,
            envp.as_ptr() as u64,
        )
    });
    report_refusals(b"fork", EFAULT, || {
        let made = syscall4(nr::CLONE, GLIBC_FORK, 0, 0, NOWHERE);
        if made == 0 {
            // A child that should not exist says nothing and goes.
            syscall(nr::EXIT_GROUP, 0, 0, 0);
        }
        made
    });
}

/// Asks [`REFUSALS`] times and says how many answered `expected`, and what the
/// first that did not said.
fn report_refusals(what: &[u8], expected: u64, ask: impl Fn() -> u64) {
    let mut line = Line::new();
    line.put(b"hosted failed ");
    line.put(what);
    for asked in 0..REFUSALS {
        let answer = ask();
        if answer != expected.wrapping_neg() {
            line.put(b" WRONG: number ");
            line.number(asked + 1);
            line.put(b" answered ");
            if (answer as i64) < 0 {
                line.put(b"errno ");
                line.number(answer.wrapping_neg());
            } else {
                line.number(answer);
            }
            line.put(b"\n");
            line.flush();
            return;
        }
    }
    line.put(b" ok: ");
    line.number(REFUSALS);
    line.put(b" in a row answered errno ");
    line.number(expected);
    line.put(b"\n");
    line.flush();
}

/// The descriptor [`linger`] is given by its parent, which reads the other end.
const LINGER_FD: u64 = 60;

/// The program [`kill_a_program_that_execed`] kills: says it is running, waits
/// a second, and says so again if nothing stopped it.
fn linger() -> ! {
    let up = *b"u";
    let _ = syscall(nr::WRITE, LINGER_FD, up.as_ptr() as u64, 1);
    let second = [1u64, 0];
    syscall(nr::NANOSLEEP, second.as_ptr() as u64, 0, 0);
    write(b"hosted linger STILL RUNNING after the kill that said it ended it\n");
    syscall(nr::EXIT_GROUP, 0, 0, 0);
    #[allow(clippy::empty_loop)]
    loop {}
}

/// **`kill` ends the program a process became, not the one it was.**
///
/// A shell's every child is a `fork` that then `execve`s, and an `execve` here
/// is a new domain. The adapter ends a process through a capability to its
/// domain, and until 2026-12-25 it kept the one from the `fork`: `kill`
/// answered success, `wait4` reported the signal, and the program ran on. So
/// the parent's two answers are not the test. The killed program is: it prints
/// a line a second later if it is still there to print it, and
/// `boot-test.sh` requires that line absent.
fn kill_a_program_that_execed() {
    const SELF: &[u8] = b"/hosted\0";
    const SIGKILL: u64 = 9;

    let mut line = Line::new();
    line.put(b"hosted kill exec ");
    let mut ends = [0u32; 2];
    if syscall(nr::PIPE, ends.as_mut_ptr() as u64, 0, 0) != 0 {
        line.put(b"WRONG: no pipe\n");
        line.flush();
        return;
    }
    let child = syscall(nr::FORK, 0, 0, 0);
    if child == 0 {
        let argv = [SELF.as_ptr() as u64, 0];
        let envp = [0u64];
        syscall(DUP2, u64::from(ends[1]), LINGER_FD, 0);
        let refused = syscall(
            nr::EXECVE,
            SELF.as_ptr() as u64,
            argv.as_ptr() as u64,
            envp.as_ptr() as u64,
        );
        // The parent waits for a byte either way, and prints the errno if this
        // was the one that came.
        let down = *b"x";
        syscall(nr::WRITE, u64::from(ends[1]), down.as_ptr() as u64, 1);
        syscall(nr::EXIT_GROUP, refused.wrapping_neg(), 0, 0);
    }
    if (child as i64) < 0 {
        line.put(b"WRONG: fork errno ");
        line.number(child.wrapping_neg());
        line.put(b"\n");
        line.flush();
        return;
    }
    // Its byte says the exec happened and the new program runs. This end of the
    // pipe stays open until then because the adapter did not count the child's
    // copy of a pipe's end when this was written; it has since 2026-12-25.
    let mut up = [0u8; 1];
    let read = syscall(nr::READ, u64::from(ends[0]), up.as_mut_ptr() as u64, 1);
    syscall(nr::CLOSE, u64::from(ends[0]), 0, 0);
    syscall(nr::CLOSE, u64::from(ends[1]), 0, 0);
    let killed = syscall(nr::KILL, child, SIGKILL, 0);
    let mut status = 0u32;
    let waited = syscall(nr::WAIT4, child, (&raw mut status) as u64, 0);
    if read == 1 && up[0] == b'u' && killed == 0 && waited == child {
        line.put(b"said: status ");
        line.number(u64::from(status));
    } else {
        line.put(b"WRONG: read ");
        line.number(read);
        line.put(b" kill ");
        line.number(killed);
        line.put(b" wait4 ");
        line.number(waited);
        line.put(b" status ");
        line.number(u64::from(status));
    }
    line.put(b"\n");
    line.flush();
}

/// `dup2(from, to)`.
const DUP2: u64 = 33;

/// Forks a child that runs `act` on the pipe's two ends and exits with what it
/// returns, **closing nothing**: a process that ends closes what it held, and
/// that is one of the things tested. Answers the child, or 0 if there is none.
fn fork_on_pipe(ends: [u32; 2], act: fn(u64, u64) -> u64) -> u64 {
    let child = syscall(nr::FORK, 0, 0, 0);
    if child == 0 {
        let status = act(u64::from(ends[0]), u64::from(ends[1]));
        syscall(nr::EXIT_GROUP, status, 0, 0);
    }
    if (child as i64) < 0 { 0 } else { child }
}

/// The exit status of `child`, or 255 if it did not exit.
fn status_of(child: u64) -> u64 {
    let mut status = 0u32;
    if syscall(nr::WAIT4, child, (&raw mut status) as u64, 0) != child || status & 0x7f != 0 {
        return 255;
    }
    u64::from(status >> 8)
}

/// Sleeps long enough for another process to have parked.
fn a_moment() {
    let fifty_ms = [0u64, 50_000_000];
    syscall(nr::NANOSLEEP, fifty_ms.as_ptr() as u64, 0, 0);
}

/// Whether `file`, open on `/inner`, can still be read.
fn still_reads(file: u64) -> bool {
    let mut byte = [0u8];
    syscall(nr::READ, file, byte.as_mut_ptr() as u64, 1) == 1
}

/// Forks a child that runs `act` and exits with what it answers.
fn fork_to(act: impl FnOnce() -> u64) -> u64 {
    let child = syscall(nr::FORK, 0, 0, 0);
    if child == 0 {
        syscall(nr::EXIT_GROUP, act(), 0, 0);
    }
    if (child as i64) < 0 { 0 } else { child }
}

/// A UDP socket bound to `port` of any address, or the `errno`.
fn bound_to(port: u16) -> Result<u64, u64> {
    let socket = syscall(nr::SOCKET, 2, 2, 0);
    if (socket as i64) < 0 {
        return Err(socket.wrapping_neg());
    }
    // `struct sockaddr_in`: the family, then the port, most significant first.
    let mut address = [0u8; 16];
    address[0] = 2;
    address[2..4].copy_from_slice(&port.to_be_bytes());
    let bound = syscall(nr::BIND, socket, address.as_ptr() as u64, 16);
    if bound == 0 {
        return Ok(socket);
    }
    syscall(nr::CLOSE, socket, 0, 0);
    Err(bound.wrapping_neg())
}

/// **A file stays open until every process sharing it has closed it.**
///
/// `fork` copies the descriptors and not what they name. `bin/linuxd` asked
/// only the process that was closing whether it was the last to hold a file,
/// so a child's `close` took the file from its parent, and a child that merely
/// ended took its parent's socket. Found by reading, 2026-12-25.
fn share_files_with_children() {
    const FILE: &[u8] = b"/inner\0";
    const PORT: u16 = 7791;
    const IN_USE: u64 = 98;
    /// More than `bin/linuxd` can hold open at once, in every process.
    const LEFT_OPEN: u64 = 40;

    let open_one = |flags| syscall(nr::OPEN, FILE.as_ptr() as u64, open::RDONLY | flags, 0);
    let mut line = Line::new();
    line.put(b"hosted shared ");
    let mut wrong = 0u64;

    // **Each has a file of its own**, opened after the last one's was closed:
    // with one between them the first to go wrong decided the rest.
    //
    // The parent's file, after a child: 1, closed it; 2, ended holding it; 128,
    // became another program, with the file marked to be closed when it did.
    for (number, flags) in [(1, 0), (2, 0), (128, open::CLOEXEC)] {
        let file = open_one(flags);
        let child = fork_to(|| match number {
            1 => syscall(nr::CLOSE, file, 0, 0),
            2 => 0,
            _ => {
                const SELF: &[u8] = b"/hosted\0";
                let argv = [SELF.as_ptr() as u64, SELF.as_ptr() as u64, 0];
                let envp = [0u64];
                syscall(
                    nr::EXECVE,
                    SELF.as_ptr() as u64,
                    argv.as_ptr() as u64,
                    envp.as_ptr() as u64,
                );
                1
            }
        });
        if status_of(child) != 0 || !still_reads(file) {
            wrong |= number;
        }
        syscall(nr::CLOSE, file, 0, 0);
    }

    // The child's, after its parent: 4, closed it; 8, put something else in its
    // place with `dup2`.
    for number in [4, 8] {
        let shared = open_one(0);
        let reads = fork_to(|| {
            a_moment();
            u64::from(!still_reads(shared))
        });
        if number == 8 {
            syscall(DUP2, 1, shared, 0);
        } else {
            syscall(nr::CLOSE, shared, 0, 0);
        }
        if status_of(reads) != 0 {
            wrong |= number;
        }
        if number == 8 {
            syscall(nr::CLOSE, shared, 0, 0);
        }
    }

    // 16: what a process leaves open when it ends is given back.
    for _ in 0..LEFT_OPEN {
        if status_of(fork_to(|| u64::from((open_one(0) as i64) < 0))) != 0 {
            wrong |= 16;
            break;
        }
    }

    // A socket, after a child: 32, closed it; 64, ended holding it. Its port is
    // still taken. Then the parent closes it, and the port is free.
    for (number, port) in [(32, PORT), (64, PORT + 1)] {
        let Ok(socket) = bound_to(port) else {
            wrong |= number;
            continue;
        };
        let child = fork_to(|| {
            if number == 32 {
                syscall(nr::CLOSE, socket, 0, 0)
            } else {
                0
            }
        });
        let kept = status_of(child) == 0 && bound_to(port) == Err(IN_USE);
        syscall(nr::CLOSE, socket, 0, 0);
        let again = bound_to(port);
        if let Ok(again) = again {
            syscall(nr::CLOSE, again, 0, 0);
        }
        if !kept || again.is_err() {
            wrong |= number;
        }
    }

    if wrong == 0 {
        line.put(b"ok: a file and a socket outlived a child's close, end and execve, ");
        line.number(LEFT_OPEN);
        line.put(b" left open were given back\n");
    } else {
        line.put(b"WRONG: arrangements ");
        line.number(wrong);
        line.put(
            b" (1 child closed, 2 ended, 128 execed; 4 parent closed, 8 dup2; 16 left open; socket: 32 closed, 64 ended)\n",
        );
    }
    line.flush();
}

/// How many bytes [`pipe_between_processes`] sends through one pipe: about ten
/// times what the adapter's ring holds, so its writer has to wait for room.
const PIPED: u64 = 5000;

/// Reads `from` to its end; answers how many bytes came and whether each was
/// the one that should have.
fn drain(from: u64) -> (u64, bool) {
    let mut bytes = [0u8; 200];
    let (mut total, mut right) = (0u64, true);
    loop {
        let read = syscall(nr::READ, from, bytes.as_mut_ptr() as u64, 200);
        if read == 0 || read > 200 {
            return (total, right && read == 0);
        }
        for byte in bytes.iter().take(read as usize) {
            right &= *byte == (total % 251) as u8;
            total += 1;
        }
    }
}

/// Writes the [`PIPED`] bytes [`drain`] expects. A `write` that takes nothing
/// is a failure and not a reason to ask again: Linux's never answers 0.
fn fill(to: u64) -> bool {
    let mut sent = 0u64;
    while sent < PIPED {
        let mut bytes = [0u8; 200];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = ((sent + index as u64) % 251) as u8;
        }
        let wrote = syscall(nr::WRITE, to, bytes.as_ptr() as u64, 200.min(PIPED - sent));
        if wrote == 0 || wrote > 200 {
            return false;
        }
        sent += wrote;
    }
    true
}

/// The monotonic clock, in whole seconds.
fn seconds() -> u64 {
    const CLOCK_GETTIME: u64 = 228;
    let mut now = [0u64; 2];
    syscall(CLOCK_GETTIME, 1, now.as_mut_ptr() as u64, 0);
    now[0]
}

/// Writes until a write is refused; answers the errno.
fn fill_for_ever(read: u64, write: u64) -> u64 {
    syscall(nr::CLOSE, read, 0, 0);
    let bytes = [0u8; 200];
    loop {
        let wrote = syscall(nr::WRITE, write, bytes.as_ptr() as u64, 200);
        if wrote == 0 || wrote > 200 {
            return wrote.wrapping_neg() & 0xff;
        }
    }
}

/// **A pipe between two processes, as a shell makes one.**
///
/// Until 2026-12-25 `bin/linuxd` did not count the copies of a pipe's ends that
/// `fork` and `dup2` make, so it closed the pipe when the shell closed its own,
/// and `echo a | while read l` delivered nothing. Six arrangements, each of
/// which stops in a different place if one rule is missing.
fn pipe_between_processes() {
    const EPIPE: u64 = 32;
    const SIGPIPE: u64 = 13;
    const RT_SIGACTION: u64 = 13;
    const POLL: u64 = 7;
    // Every child is collected whatever else went wrong: one left behind keeps
    // its place among the adapter's thirty-two processes.
    let mut line = Line::new();
    line.put(b"hosted pipes ");
    let mut wrong = 0u64;

    // 1: standard output is the pipe, the parent has closed its own end, and
    // the writer is slow. End of file only when the writer has ended.
    let mut ends = [0u32; 2];
    syscall(nr::PIPE, ends.as_mut_ptr() as u64, 0, 0);
    let writer = fork_on_pipe(ends, |read, write| {
        syscall(DUP2, write, 1, 0);
        syscall(nr::CLOSE, write, 0, 0);
        syscall(nr::CLOSE, read, 0, 0);
        a_moment();
        u64::from(!fill(1))
    });
    syscall(nr::CLOSE, u64::from(ends[1]), 0, 0);
    let first = drain(u64::from(ends[0]));
    if (first, status_of(writer)) != ((PIPED, true), 0) {
        wrong |= 1;
    }
    syscall(nr::CLOSE, u64::from(ends[0]), 0, 0);

    // 2: standard input is the pipe, and the reader is slow, so the writer
    // fills it and waits.
    syscall(nr::PIPE, ends.as_mut_ptr() as u64, 0, 0);
    let reader = fork_on_pipe(ends, |read, write| {
        syscall(DUP2, read, 0, 0);
        syscall(nr::CLOSE, read, 0, 0);
        syscall(nr::CLOSE, write, 0, 0);
        a_moment();
        u64::from(drain(0) != (PIPED, true))
    });
    syscall(nr::CLOSE, u64::from(ends[0]), 0, 0);
    let filled = fill(u64::from(ends[1]));
    syscall(nr::CLOSE, u64::from(ends[1]), 0, 0);
    if (filled, status_of(reader)) != (true, 0) {
        wrong |= 2;
    }

    // 3: two readers asleep on one pipe, and both are told it has ended.
    syscall(nr::PIPE, ends.as_mut_ptr() as u64, 0, 0);
    let wait_for_end = |read: u64, write: u64| {
        syscall(nr::CLOSE, write, 0, 0);
        u64::from(drain(read) != (0, true))
    };
    let pair = [
        fork_on_pipe(ends, wait_for_end),
        fork_on_pipe(ends, wait_for_end),
    ];
    a_moment();
    syscall(nr::CLOSE, u64::from(ends[1]), 0, 0);
    if pair.map(status_of) != [0, 0] {
        wrong |= 4;
    }
    syscall(nr::CLOSE, u64::from(ends[0]), 0, 0);

    // 4: a writer asleep on a full pipe is told when nobody is left to read:
    // by SIGPIPE, which ends it, or by EPIPE if it ignores that.
    syscall(nr::PIPE, ends.as_mut_ptr() as u64, 0, 0);
    let ended = fork_on_pipe(ends, fill_for_ever);
    let ignoring = fork_on_pipe(ends, |read, write| {
        // `struct sigaction`: SIG_IGN, no flags, no restorer, no mask.
        let ignore = [1u64, 0, 0, 0];
        syscall4(RT_SIGACTION, SIGPIPE, ignore.as_ptr() as u64, 0, 8);
        fill_for_ever(read, write)
    });
    a_moment();
    syscall(nr::CLOSE, u64::from(ends[0]), 0, 0);
    let mut signalled = 0u32;
    syscall(nr::WAIT4, ended, (&raw mut signalled) as u64, 0);
    if (u64::from(signalled), status_of(ignoring)) != (SIGPIPE, EPIPE) {
        wrong |= 8;
    }
    syscall(nr::CLOSE, u64::from(ends[1]), 0, 0);

    // 5: more pipes, one after another, than the adapter has. Each is left
    // for the child's exit to close.
    for _ in 0..20 {
        if syscall(nr::PIPE, ends.as_mut_ptr() as u64, 0, 0) != 0 {
            wrong |= 16;
            break;
        }
        let writer = fork_on_pipe(ends, |_, write| {
            let byte = [0u8];
            u64::from(syscall(nr::WRITE, write, byte.as_ptr() as u64, 1) != 1)
        });
        syscall(nr::CLOSE, u64::from(ends[1]), 0, 0);
        if (drain(u64::from(ends[0])), status_of(writer)) != ((1, true), 0) {
            wrong |= 16;
        }
        syscall(nr::CLOSE, u64::from(ends[0]), 0, 0);
    }

    // 6: `poll` sleeps on an empty pipe and wakes when it is written: with no
    // timeout, and with one far longer than the writer takes.
    for timeout in [u64::MAX, 20_000] {
        syscall(nr::PIPE, ends.as_mut_ptr() as u64, 0, 0);
        let writer = fork_on_pipe(ends, |_, write| {
            a_moment();
            let byte = [0u8];
            u64::from(syscall(nr::WRITE, write, byte.as_ptr() as u64, 1) != 1)
        });
        syscall(nr::CLOSE, u64::from(ends[1]), 0, 0);
        // `struct pollfd`: the descriptor, then `events` = POLLIN.
        let mut watched = [ends[0], 1u32];
        let started = seconds();
        let ready = syscall(POLL, watched.as_mut_ptr() as u64, 1, timeout);
        let early = seconds() - started < 10;
        let read = drain(u64::from(ends[0]));
        if (ready, early, read, status_of(writer)) != (1, true, (1, true), 0) {
            wrong |= 32;
        }
        syscall(nr::CLOSE, u64::from(ends[0]), 0, 0);
    }

    if wrong == 0 {
        line.put(b"ok: ");
        line.number(PIPED);
        line.put(
            b" bytes each way between processes, both sleepers woken, SIGPIPE and EPIPE told, poll woken, 20 in a row\n",
        );
    } else {
        line.put(b"WRONG: arrangements ");
        line.number(wrong);
        line.put(
            b" (1 output, 2 input, 4 two readers, 8 no reader, 16 many, 32 poll); the first read ",
        );
        line.number(first.0);
        line.put(b" bytes\n");
    }
    line.flush();
}

/// **More processes in one boot than the machine has domains.**
///
/// A domain that ends keeps its slot until its creator gives it back, and
/// `bin/linuxd` never did: at a BusyBox prompt the forty-fifth command was
/// refused, and so was everything after it. Sixty-four, one at a time, is the
/// whole domain table on its own.
fn outlive_the_domain_table() {
    const PROCESSES: u64 = 64;

    let mut line = Line::new();
    line.put(b"hosted many ");
    for number in 0..PROCESSES {
        let child = syscall(nr::FORK, 0, 0, 0);
        if child == 0 {
            syscall(nr::EXIT_GROUP, 0, 0, 0);
        }
        let mut status = 1u32;
        if (child as i64) < 0
            || syscall(nr::WAIT4, child, (&raw mut status) as u64, 0) != child
            || status != 0
        {
            line.put(b"WRONG: process ");
            line.number(number + 1);
            line.put(b" of ");
            line.number(PROCESSES);
            if (child as i64) < 0 {
                line.put(b" refused errno ");
                line.number(child.wrapping_neg());
            } else {
                line.put(b" was not collected, status ");
                line.number(u64::from(status));
            }
            line.put(b"\n");
            line.flush();
            return;
        }
    }
    line.put(b"ok: ");
    line.number(PROCESSES);
    line.put(b" processes forked, ended and collected one after another\n");
    line.flush();
}

/// Replaces this program with BusyBox, running one command.
///
/// Returns only if the `execve` failed, which on a machine without BusyBox
/// staged is what happens and is not an error: `/busybox` is put on the disk
/// only when the kernel is asked for it.
///
/// The argument vector is the interesting part. `busybox sh -c '/busybox echo
/// <text>'` proves three things in one line: BusyBox dispatches on `argv[1]` to
/// its **shell**, so the vector this kernel built is the one a foreign program
/// expected to read; that shell **parses** `argv[3]`, so what was reached is a
/// shell and not an applet; and the command it finds is a **path** rather than
/// a builtin, so the shell `execve`s it.
///
/// **Corrected 2026-10-30**: this said the shell `fork`s, `execve`s a child and
/// waits for it. Given a single command, `sh -c` replaces itself with it and
/// never forks -- `strace` of the pinned binary on the build host. A fork
/// would be glibc's `clone`, which this system refused until RFC 0096.
///
/// **Two commands since 2026-10-31, so the first forks** -- RFC 0096. The
/// shell runs the first in a child made by glibc's `fork()`, waits for it, and
/// runs the second; the two lines in that order are the fork, its `execve` and
/// its `wait4` all working. An earlier version ran `echo` as a builtin, which
/// proved the first two of the three things above.
fn exec_busybox() {
    const PATH: &[u8] = b"/busybox\0";
    const ARG0: &[u8] = b"busybox\0";
    const ARG1: &[u8] = b"sh\0";
    const ARG2: &[u8] = b"-c\0";
    const ARG3: &[u8] =
        b"/busybox echo bhaskix-busybox-first; /busybox echo bhaskix-busybox-forked\0";

    let argv = [
        ARG0.as_ptr() as u64,
        ARG1.as_ptr() as u64,
        ARG2.as_ptr() as u64,
        ARG3.as_ptr() as u64,
        0,
    ];
    let envp = [0u64];

    // **Said before the call, because a successful `execve` never comes back to
    // say anything.** The line below is flushed only on failure -- there is no
    // "here" to return to on success -- so the two outcomes that matter were
    // indistinguishable from the log: an `execve` that succeeded printed
    // nothing, and a function never reached printed nothing. The gate then read
    // `BusyBox was staged but the hosted execve of it produced no output` for
    // both, and separating them cost two boots. This line costs one print and
    // makes the attempt itself visible; where BusyBox is not staged the
    // `refused errno 2` below follows it, so both outcomes still read whole.
    let mut announce = Line::new();
    announce.put(b"hosted exec busybox attempting\n");
    announce.flush();
    let mut line = Line::new();
    line.put(b"hosted exec busybox ");
    let failed = syscall(
        nr::EXECVE,
        PATH.as_ptr() as u64,
        argv.as_ptr() as u64,
        envp.as_ptr() as u64,
    );
    // Reached only on failure: a successful `execve` never returns here,
    // because there is no here to return to.
    line.put(b"refused errno ");
    line.number(failed.wrapping_neg());
    line.put(b"\n");
    line.flush();
}

/// Bytes that exist only to make this program larger than the loader's window.
///
/// **RFC 0064 step 4, unblocked by RFC 0065.** The adapter's staging object is
/// sixteen pages and RFC 0064 made it a window the file streams through; proving
/// that needs a program bigger than the window, and storing one needed the
/// filesystem to stop capping every file at ten blocks. With both, the boot that
/// loads this is loading something neither the old loader nor the old filesystem
/// could handle.
///
/// A non-zero fill on purpose: zeroes would land in `.bss`, cost nothing in the
/// file, and leave the program exactly as small as before. `#[used]` so the
/// linker cannot decide this is unreachable and quietly undo the test.
///
/// **Sized to clear both limits and no further.** 64 KiB of padding makes the
/// program about 77 KB: past the 40,960-byte file limit RFC 0065 removed and
/// past the 65,536-byte loader window RFC 0064 removed, which is everything
/// this has to prove. It was 96 KiB for an afternoon, and every block of it is
/// a journal transaction the kernel runs at boot before anything else starts --
/// the `iommu-off` lane timed out once under the concurrent suite at that size.
/// A fixture large enough to demonstrate a limit is the right size; larger is
/// boot time spent on nothing.
#[used]
#[unsafe(no_mangle)]
static WIDER_THAN_THE_WINDOW: [u8; 64 * 1024] = [0x5a; 64 * 1024];

/// The whole of RFC 0060 from a hosted program's side: create, write, close,
/// reopen, read back — and be refused where nothing may be written.
///
/// **The prefix is `hosted tmp` and not `hosted write`, which is taken.**
/// RFC 0032 step 10's hand-assembled corpus program writes the literal
/// `hosted write ok\n` out of the adapter's console capability, and
/// `boot-test.sh` greps for exactly that. A second producer of the same bytes
/// would let that gate pass on the wrong program's output.
///
/// **The body is what proves it.** The gate matches on these exact bytes, and
/// no other part of this machine emits them: they exist only in this program's
/// `.rodata`, and the only way they can reach the console a second time is by
/// having gone out to a real file on the disk and come back. A gate that
/// asserted "the write returned a positive number" would pass on a write the
/// filesystem discarded.
///
/// **The refusal is the more important half.** A machine where a hosted
/// program can write under `/tmp` is the feature; a machine where it can write
/// anywhere else is a broken containment claim, and RFC 0031 I3 is what would
/// be broken. So the read-only root is attempted on every boot and the errno
/// is printed rather than assumed.
fn write_and_read_back() {
    const PATH: &[u8] = b"/tmp/hosted.txt\0";
    /// A file that **exists** under the read-only root and must never become
    /// writable.
    ///
    /// **The name has to be real, and an earlier draft's was not.** With a
    /// name that is not there, the open is refused for absence and the gate
    /// passes without ever testing writability -- which the arming caught:
    /// removing the adapter's `EROFS` guard left the probe printing `errno 2`
    /// and the gate saying it could not tell. `inner` is created under `sub`
    /// by the kernel on every machine that formats this disk.
    const SEALED: &[u8] = b"/inner\0";
    const BODY: &[u8] = b"a hosted process wrote this through a capability";

    // **The containment arm runs first, because it must not be skippable.**
    // Every failure path below returns early, so with this at the end an
    // unrelated short write would take the containment assertion with it and
    // the gate would report "did not say" for the one claim that matters most.
    // Watched: dropping the write silently made both arms red, and only one of
    // them was about the write.
    //
    // `open` for writing under the read-only root must answer `EROFS`, and
    // must do so without the filesystem service ever being asked -- the
    // adapter holds nothing there that could carry a write.
    let mut sealed = Line::new();
    sealed.put(b"hosted sealed ");
    let refused = syscall(nr::OPEN, SEALED.as_ptr() as u64, open::WRONLY, 0);
    if (refused as i64) < 0 {
        sealed.put(b"refused errno ");
        sealed.number(refused.wrapping_neg());
    } else {
        sealed.put(b"OPENED FOR WRITING, fd ");
        sealed.number(refused);
        syscall(nr::CLOSE, refused, 0, 0);
    }
    sealed.put(b"\n");
    sealed.flush();

    let mut line = Line::new();
    line.put(b"hosted tmp ");

    let fd = syscall(
        nr::OPEN,
        PATH.as_ptr() as u64,
        open::WRONLY | open::CREAT | open::TRUNC,
        0o644,
    );
    if (fd as i64) < 0 {
        line.put(b"open refused errno ");
        line.number(fd.wrapping_neg());
        line.put(b"\n");
        line.flush();
        return;
    }
    let wrote = syscall(nr::WRITE, fd, BODY.as_ptr() as u64, BODY.len() as u64);
    syscall(nr::CLOSE, fd, 0, 0);
    if (wrote as i64) != BODY.len() as i64 {
        line.put(b"wrote ");
        line.number(wrote);
        line.put(b" of ");
        line.number(BODY.len() as u64);
        line.put(b"\n");
        line.flush();
        return;
    }

    // **Reopened rather than rewound**, because a descriptor that never left
    // the adapter could be answered out of a record this program's own write
    // just updated. A second `open` resolves the name again and the bytes come
    // off the disk through the filesystem service.
    let back = syscall(nr::OPEN, PATH.as_ptr() as u64, open::RDONLY, 0);
    if (back as i64) < 0 {
        line.put(b"reopen refused errno ");
        line.number(back.wrapping_neg());
        line.put(b"\n");
        line.flush();
        return;
    }
    let mut buffer = [0u8; 64];
    let read = syscall(
        nr::READ,
        back,
        buffer.as_mut_ptr() as u64,
        buffer.len() as u64,
    );
    syscall(nr::CLOSE, back, 0, 0);
    if (read as i64) != BODY.len() as i64 {
        line.put(b"read back ");
        line.number(read);
        line.put(b" of ");
        line.number(BODY.len() as u64);
        line.put(b"\n");
        line.flush();
        return;
    }
    if &buffer[..BODY.len()] != BODY {
        line.put(b"read back the wrong bytes\n");
        line.flush();
        return;
    }
    line.put(b"ok: ");
    line.put(&buffer[..BODY.len()]);
    line.put(b"\n");
    line.flush();

    truncate_over_a_longer_file();
    truncate_where_it_cannot_be_honoured();
    write_past_one_chunk();
    change_the_directory();
}

/// More than one page in a single `write`, which is what says the adapter
/// loops.
///
/// **The number is the assertion.** `COPY_IN` moves at most one page and
/// `WRITE_FROM` takes at most one page, so 5,000 bytes cannot cross in one
/// round trip. A `write` that answers 5,000 has been through the loop at least
/// twice; one that answers 4,096 has not, which is the short write RFC 0060
/// decided against and which plenty of Linux software mishandles.
fn write_past_one_chunk() {
    const PATH: &[u8] = b"/tmp/bulk\0";

    let mut line = Line::new();
    line.put(b"hosted bulk ");
    let fd = syscall(
        nr::OPEN,
        PATH.as_ptr() as u64,
        open::WRONLY | open::CREAT | open::TRUNC,
        0o644,
    );
    if (fd as i64) < 0 {
        line.put(b"open refused errno ");
        line.number(fd.wrapping_neg());
        line.put(b"\n");
        line.flush();
        return;
    }
    let wrote = syscall(nr::WRITE, fd, BULK.as_ptr() as u64, BULK.len() as u64);
    syscall(nr::CLOSE, fd, 0, 0);
    if (wrote as i64) != BULK.len() as i64 {
        line.put(b"wrote ");
        line.number(wrote);
        line.put(b" of ");
        line.number(BULK.len() as u64);
        line.put(b"\n");
        line.flush();
        return;
    }
    // A count is not bytes on a disk. Reading the head back says the first
    // chunk is really there; the count says the second one went too.
    let back = syscall(nr::OPEN, PATH.as_ptr() as u64, open::RDONLY, 0);
    if (back as i64) < 0 {
        line.put(b"reopen refused errno ");
        line.number(back.wrapping_neg());
        line.put(b"\n");
        line.flush();
        return;
    }
    let mut head = [0u8; 32];
    let read = syscall(nr::READ, back, head.as_mut_ptr() as u64, head.len() as u64);
    syscall(nr::CLOSE, back, 0, 0);
    if (read as i64) != head.len() as i64 || head.iter().any(|byte| *byte != BULK_BYTE) {
        line.put(b"read back the wrong head\n");
        line.flush();
        return;
    }
    line.put(b"ok: ");
    line.number(wrote);
    line.put(b" bytes in one write, past the one-page chunk\n");
    line.flush();
}

/// The byte [`BULK`] is filled with, checked on the way back out.
const BULK_BYTE: u8 = 0x42;

/// A buffer larger than one page, so a `write` of it cannot be one round trip.
static BULK: [u8; 5000] = [BULK_BYTE; 5000];

/// RFC 0077, second pass: an `O_TRUNC` this system cannot honour is refused.
///
/// **Three places dropped the flag in silence** until 2026-09-14 — a file
/// under the read-only root, this process's own root directory, and a
/// generated `/proc` file. Each answered with a descriptor, which tells the
/// caller the file is now empty when it is not: exactly the wrong RFC 0077
/// was written to fix, one directory over.
///
/// The numbers are Linux's, measured on the build host rather than recalled:
/// `EROFS`, `EISDIR`, `EACCES`.
///
/// **The control arm is the point.** Each path is opened again *without*
/// `O_TRUNC` and must succeed — otherwise this gate would pass just as well
/// on a system that could not open those names at all, which is how a
/// containment check in this same file once passed on a file that did not
/// exist.
fn truncate_where_it_cannot_be_honoured() {
    /// A file in the read-only root, with bytes in it that have to survive.
    ///
    /// The same name the containment arms use, and for the same reason: this
    /// process's root is a capability to `sub/` on the disk, so `inner` is a
    /// file it can actually reach. A name that is not there answers `ENOENT`
    /// before any of this is consulted, and the gate would be measuring a
    /// spelling mistake.
    const SEALED: &[u8] = b"/inner\0";
    /// This process's own root, which is a directory.
    const ROOT: &[u8] = b"/\0";
    /// Generated by the adapter and stored nowhere.
    const GENERATED: &[u8] = b"/proc/self/status\0";
    /// A directory inside the *writable* one, where everything else about
    /// `O_TRUNC` works. The adapter skipped the flag here on the grounds that
    /// a directory has no blocks to free, which is true and is not the
    /// question the caller asked.
    const MADE: &[u8] = b"/tmp/emptied\0";

    let mut line = Line::new();
    line.put(b"hosted refuse ");

    if (syscall(nr::MKDIR, MADE.as_ptr() as u64, 0o755, 0) as i64) < 0 {
        line.put(b"could not make a directory to refuse\n");
        line.flush();
        return;
    }

    let cases: [(&[u8], u64, &[u8]); 4] = [
        (SEALED, 30, b"a read-only file"),
        (ROOT, 21, b"the root directory"),
        (GENERATED, 13, b"a generated file"),
        (MADE, 21, b"a writable directory"),
    ];
    for (path, wanted, what) in cases {
        let answered = syscall(
            nr::OPEN,
            path.as_ptr() as u64,
            open::RDONLY | open::TRUNC,
            0,
        );
        if (answered as i64) >= 0 {
            syscall(nr::CLOSE, answered, 0, 0);
            line.put(b"O_TRUNC ON ");
            line.put(what);
            line.put(b" WAS ACCEPTED\n");
            line.flush();
            return;
        }
        if answered.wrapping_neg() != wanted {
            line.put(what);
            line.put(b" answered errno ");
            line.number(answered.wrapping_neg());
            line.put(b", wanted ");
            line.number(wanted);
            line.put(b"\n");
            line.flush();
            return;
        }
    }

    // **And the file still has its bytes.** A refusal that emptied it on the
    // way out would be worse than the silence it replaced.
    let back = syscall(nr::OPEN, SEALED.as_ptr() as u64, open::RDONLY, 0);
    if (back as i64) < 0 {
        line.put(b"the read-only file could not be reopened\n");
        line.flush();
        return;
    }
    let mut buffer = [0u8; 64];
    let read = syscall(
        nr::READ,
        back,
        buffer.as_mut_ptr() as u64,
        buffer.len() as u64,
    );
    syscall(nr::CLOSE, back, 0, 0);
    if (read as i64) <= 0 {
        line.put(b"the read-only file is EMPTY after the refusal\n");
        line.flush();
        return;
    }

    for (path, _, what) in cases {
        let opened = syscall(nr::OPEN, path.as_ptr() as u64, open::RDONLY, 0);
        if (opened as i64) < 0 {
            line.put(what);
            line.put(b" cannot be opened at all, so the refusal proves nothing\n");
            line.flush();
            return;
        }
        syscall(nr::CLOSE, opened, 0, 0);
    }

    line.put(b"ok: EROFS, EISDIR, EACCES and EISDIR again, ");
    line.number(read);
    line.put(b" bytes still in the read-only file, all four open without it\n");
    line.flush();
}

/// RFC 0077: `> file` over a longer file leaves nothing of the longer one.
///
/// **The assertion is what is *not* there.** A truncate that frees nothing
/// looks identical from the write side -- the short body is written, the call
/// returns the right count -- and only shows up as the old tail surviving past
/// its end. So this writes a long body, reopens with `O_TRUNC`, writes a short
/// one, and reads back *more* than it wrote: the bytes past the short body must
/// be absent, not merely different.
fn truncate_over_a_longer_file() {
    const PATH: &[u8] = b"/tmp/trunc\0";
    const LONG: &[u8] = b"this is the longer body that truncation has to remove completely";
    const SHORT: &[u8] = b"short";

    let mut line = Line::new();
    line.put(b"hosted trunc ");

    let fd = syscall(
        nr::OPEN,
        PATH.as_ptr() as u64,
        open::WRONLY | open::CREAT,
        0o644,
    );
    if (fd as i64) < 0
        || syscall(nr::WRITE, fd, LONG.as_ptr() as u64, LONG.len() as u64) != LONG.len() as u64
    {
        line.put(b"could not write the long body\n");
        line.flush();
        return;
    }
    syscall(nr::CLOSE, fd, 0, 0);

    let over = syscall(
        nr::OPEN,
        PATH.as_ptr() as u64,
        open::WRONLY | open::TRUNC,
        0o644,
    );
    if (over as i64) < 0 {
        line.put(b"reopen with O_TRUNC refused errno ");
        line.number(over.wrapping_neg());
        line.put(b"\n");
        line.flush();
        return;
    }
    let wrote = syscall(nr::WRITE, over, SHORT.as_ptr() as u64, SHORT.len() as u64);
    syscall(nr::CLOSE, over, 0, 0);
    if wrote != SHORT.len() as u64 {
        line.put(b"short body did not go\n");
        line.flush();
        return;
    }

    let back = syscall(nr::OPEN, PATH.as_ptr() as u64, open::RDONLY, 0);
    if (back as i64) < 0 {
        line.put(b"reopen refused errno ");
        line.number(back.wrapping_neg());
        line.put(b"\n");
        line.flush();
        return;
    }
    let mut buffer = [0u8; 128];
    // Asks for far more than the short body, so a surviving tail is read
    // rather than left outside the window.
    let read = syscall(
        nr::READ,
        back,
        buffer.as_mut_ptr() as u64,
        buffer.len() as u64,
    );
    syscall(nr::CLOSE, back, 0, 0);
    if (read as i64) != SHORT.len() as i64 {
        line.put(b"read back ");
        line.number(read);
        line.put(b" bytes, wanted ");
        line.number(SHORT.len() as u64);
        line.put(b" -- the old body is still there\n");
        line.flush();
        return;
    }
    if &buffer[..SHORT.len()] != SHORT {
        line.put(b"read back the wrong bytes\n");
        line.flush();
        return;
    }
    // **And the same thing through `ftruncate`, because `O_TRUNC` proving the
    // service works does not prove the call a program actually holds does.**
    // A shell redirects with `O_TRUNC`; anything that keeps a descriptor and
    // empties it in place uses this one, and it is a different arm of the
    // adapter reaching the same method.
    let again = syscall(nr::OPEN, PATH.as_ptr() as u64, open::WRONLY, 0o644);
    if (again as i64) < 0 {
        line.put(b"reopen for ftruncate refused errno ");
        line.number(again.wrapping_neg());
        line.put(b"\n");
        line.flush();
        return;
    }
    if syscall(nr::WRITE, again, LONG.as_ptr() as u64, LONG.len() as u64) != LONG.len() as u64 {
        line.put(b"could not write the long body again\n");
        line.flush();
        return;
    }
    // A length this system cannot honour is refused rather than rounded to
    // zero: a program that asked to keep the first five bytes and got an empty
    // file is worse off than one told the call is unavailable.
    let refused = syscall(nr::FTRUNCATE, again, 5, 0);
    if (refused as i64) != -22 {
        line.put(b"ftruncate to a non-zero length answered ");
        line.number(refused.wrapping_neg());
        line.put(b", wanted EINVAL\n");
        line.flush();
        return;
    }
    if syscall(nr::FTRUNCATE, again, 0, 0) != 0 {
        line.put(b"ftruncate to zero was refused\n");
        line.flush();
        return;
    }
    syscall(nr::CLOSE, again, 0, 0);

    let after = syscall(nr::OPEN, PATH.as_ptr() as u64, open::RDONLY, 0);
    if (after as i64) < 0 {
        line.put(b"reopen after ftruncate refused\n");
        line.flush();
        return;
    }
    let mut empty = [0u8; 128];
    let left = syscall(
        nr::READ,
        after,
        empty.as_mut_ptr() as u64,
        empty.len() as u64,
    );
    syscall(nr::CLOSE, after, 0, 0);
    if left != 0 {
        line.put(b"ftruncate left ");
        line.number(left);
        line.put(b" bytes behind\n");
        line.flush();
        return;
    }

    line.put(b"ok: a longer body was emptied, ");
    line.number(read);
    line.put(b" bytes left and nothing past them; ftruncate emptied it again\n");
    line.flush();
}

/// RFC 0060 step 4: `mkdir` and `unlink` under the writable directory.
///
/// **The unlink is checked by trying to open what it removed**, not by its own
/// return value. A `REMOVE_AT` that answered `OK` and freed nothing would look
/// identical from here, and the file it left behind would be found by a later
/// boot rather than by this gate.
///
/// `mkdir` and `unlink` are the plain forms, not the `at` ones, because a
/// static BusyBox emits these numbers -- so this exercises the path `rm` and
/// `mkdir` actually take rather than the one a libc wrapper might.
fn change_the_directory() {
    const MADE: &[u8] = b"/tmp/made\0";
    const PATH: &[u8] = b"/tmp/hosted.txt\0";
    /// A file under the read-only root, which `unlink` must not remove.
    const SEALED: &[u8] = b"/inner\0";

    let mut line = Line::new();
    line.put(b"hosted change ");

    let made = syscall(nr::MKDIR, MADE.as_ptr() as u64, 0o755, 0);
    if (made as i64) < 0 {
        line.put(b"mkdir refused errno ");
        line.number(made.wrapping_neg());
        line.put(b"\n");
        line.flush();
        return;
    }
    let gone = syscall(nr::UNLINK, PATH.as_ptr() as u64, 0, 0);
    if (gone as i64) < 0 {
        line.put(b"unlink refused errno ");
        line.number(gone.wrapping_neg());
        line.put(b"\n");
        line.flush();
        return;
    }
    // What says the unlink was real: the name must no longer resolve.
    let after = syscall(nr::OPEN, PATH.as_ptr() as u64, open::RDONLY, 0);
    if (after as i64) >= 0 {
        syscall(nr::CLOSE, after, 0, 0);
        line.put(b"unlinked but STILL THERE\n");
        line.flush();
        return;
    }
    // And the read-only root keeps its own: an `unlink` there must be refused
    // for the same structural reason a write is.
    let sealed = syscall(nr::UNLINK, SEALED.as_ptr() as u64, 0, 0);
    if (sealed as i64) >= 0 {
        line.put(b"REMOVED A FILE FROM THE READ-ONLY ROOT\n");
        line.flush();
        return;
    }
    line.put(b"ok: made a directory, removed a file, and the root kept its own errno ");
    line.number(sealed.wrapping_neg());
    line.put(b"\n");
    line.flush();
}

// The System V entry stub. `rsp` points at the initial process image, and it
// must be read *before* anything else touches the stack — so the first
// instruction hands it to Rust and the second aligns what is left.
core::arch::global_asm!(
    ".pushsection .text._start,\"ax\",@progbits",
    ".globl _start",
    "_start:",
    "xor rbp, rbp",
    "mov rdi, rsp",
    "and rsp, -16",
    "call hosted_main",
    "ud2",
    ".popsection",
);

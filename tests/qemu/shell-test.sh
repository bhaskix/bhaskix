#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# M6-04 and M6-05, as an executable check: does the machine answer when it is
# typed at, and is the thing answering unprivileged?
#
# Every other test in this project reads what the kernel says. This one also
# *writes* to it, over the same serial line, and asserts on the replies. That
# is the whole point: the console gained an input path, and an input path can
# only be tested by using it.
#
#   tests/qemu/shell-test.sh
#
# The boot self-test already proves a byte can arrive by interrupt -- it uses
# the UART's loopback mode, so it needs nobody to type. This proves the rest of
# the chain that loopback cannot: a real byte from outside the machine, through
# the I/O APIC, the vector, the ring, a capability, an endpoint, a service, a
# reply, and back out again as the answer to a command typed at a program in
# ring 3.
#
# What the machine boots to is the *user-mode* shell, which reaches the console
# and the filesystem only through the two capabilities it was given. Passing
# `kernel` runs the same conversation against the ring 0 shell instead, which
# needs an image built with `shell=kernel` on the command line.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ISO="$REPO_ROOT/build/bhaskix.iso"
# Overridable so a caller can keep the serial output. The test prints it only
# when something fails, which is right for a gate and unhelpful when what you
# want is to see what the machine actually said.
LOG="${BHASKIX_SHELL_LOG:-$(mktemp)}"
# Longer than the boot tests', because this one waits for a whole boot *and*
# then holds a conversation with the machine, and every pause between typed
# lines is deliberate.
TIMEOUT="${SHELL_TEST_TIMEOUT:-240}"
MODE="${1:-user}"

# **Initialised here, at the top, and not half way down.** It used to be set to
# zero after the typing phase, which is *after* the only assertion in that phase
# -- so RFC 0051's input-statistics gate could print `FAIL` and set this, and
# have it wiped before anything read it. `make test` passed with that gate red
# on the `kernel` lane, and it took a boot being blamed on the wrong change to
# notice. A failure that cannot fail is worse than no test: it is a green tick
# over a broken thing.
status=0

# **A failure that CI can read without a token.**
#
# Job logs need admin rights on this repository and so do artifacts -- both
# answer 403 or 401 unauthenticated, which is why `TRACKER.md` carries "CI log
# access" as a standing limitation. **Annotations are different**: their text is
# readable by anyone, and `::error::` on stdout is how a step creates one.
#
# So every failed assertion emits its own text as an annotation, and
# `tools/ci-status.sh` prints them. A red run then says *which gate* failed
# rather than only which job -- the difference between "boot (bios, qemu64)
# failed" and the sentence naming the thing that went wrong. Run 446 of
# 2026-08-30 is why: a docs-only commit turned a boot lane red, the log was
# uploaded exactly so it could be read, and nobody without credentials could
# read it.
#
# Only under Actions, so local output is untouched. One line, ANSI stripped,
# because an annotation is a single line and colour codes in it are noise.
github_annotation() {
    [[ "${GITHUB_ACTIONS:-}" == "true" ]] || return 0
    local text
    text=$(printf '%s' "$*" | sed 's/\x1b\[[0-9;]*m//g' | tr '\n' ' ')
    printf '::error::%s\n' "$text"
}

fail() {
    printf '\033[1;31mFAIL\033[0m  %s\n' "$*" >&2
    github_annotation "$*"
}
# The lines a failing gate printed **under** its verdict, as annotations.
#
# A marker names a category and the first line names the fault; neither carries
# the numbers a gate prints beneath them to explain it. That cost a real
# specimen: `ci` run 450 caught the ring-station lost wakeup -- roughly a one in
# twelve hundred event, and the first ever seen off a developer's own host --
# and the `recent wakes: N landed, M not found, K contended` line that TRACKER
# §3 says would answer its open question *in one line* died with the runner.
# The `interactive shell` job uploads no artifact, and job logs and artifacts
# both need credentials (401 and 403, measured at `c6524ec`). Annotations do
# not.
#
# Deliberately generic rather than a rule about wait queues: any gate that
# prints indented detail under its verdict gets it carried out, so the next
# instrument somebody builds is readable on CI without being told about this
# function. Bounded, because an annotation flood is its own way of hiding an
# answer.
#
# ANSI is stripped **before** the indent is tested: the kernel writes the
# colour escape first and the spaces after it, so a pattern anchored at the
# start of the raw line matches nothing. Found by running it against a real
# report rather than by reading the format string.
#
# The indent is measured with `match`, **not** with an interval like
# `/^[ ]{15,}/`. That was the first spelling, and `mawk` -- which is `awk` on
# Debian and therefore on the CI runner -- does not implement interval
# expressions, so the pattern matched nothing at all and this function printed
# a confident silence. It was caught by running it against a fixture; reading
# it would not have.
annotate_failure_detail() {
    local marker="$1" line
    [[ "${GITHUB_ACTIONS:-}" == "true" ]] || return 0
    while IFS= read -r line; do
        github_annotation "$line"
    done < <(sed 's/\x1b\[[0-9;]*m//g' "$LOG" | tr -d '\r' | awk -v marker="$marker" '
        !seen && index($0, marker) { seen = 1; next }
        seen {
            first = match($0, /[^ \t]/)
            if (first > 15) { print; next }
            exit
        }
    ' | head -12)
}

pass() { printf '\033[1;32mok\033[0m    %s\n' "$*"; }

[[ -f "$ISO" ]] || { fail "$ISO not found -- run 'make iso' first"; exit 1; }


# The ring 0 shell is selected on the kernel command line, which is baked into
# the image, so testing it means building one. The default image is put back
# afterwards -- a test that left a non-default image behind would make every
# later test in the run answer a question nobody asked.
case "$MODE" in
kernel)
    cmdline="shell=kernel"
    ;;
disk)
    # The whole point of this mode: the filesystem is read off the block
    # device, so every file the shell touches -- including the shell itself,
    # which the kernel loaded before ring 3 existed -- came through the driver.
    cmdline="root=disk"
    ;;
*)
    cmdline=""
    ;;
esac

if [[ -n "$cmdline" ]]; then
    # Its own image, keyed on the mode, so two of these can run at once and
    # neither has to put the shared one back. See `boot-test.sh`.
    ISO="$REPO_ROOT/build/iso-shell-${MODE}.iso"
    # **An image already built is used as it is**, which is what lets
    # `tools/boot-on-ci-emulator.sh` run the `kernel` and `disk` modes at all.
    # Those two are the half of this job that has gone red on CI and could not
    # be reproduced, because they rebuild the image and the container carrying
    # CI's emulator carries no Rust toolchain.
    #
    # Putting one in would change the *compiler* as well as the emulator and
    # answer a different question -- that tool's own comment says so, and it is
    # right. So the host builds the image with the host's compiler and the
    # container runs only the emulator, which is the whole principle of the
    # exercise. `BHASKIX_ISO_PREBUILT` is how the caller says it has done that.
    if [[ -n "${BHASKIX_ISO_PREBUILT:-}" && -f "$BHASKIX_ISO_PREBUILT" ]]; then
        ISO="$BHASKIX_ISO_PREBUILT"
    else
    make -C "$REPO_ROOT" iso CMDLINE="$cmdline" \
        ISO="$ISO" ISO_ROOT="$REPO_ROOT/build/iso_root_shell_${MODE}" >/dev/null 2>&1 || {
        fail "could not build an image with $cmdline"
        exit 1
    }
    fi
    restore_image() { :; }
else
    restore_image() { :; }
fi

# **The whole filesystem, or say so.** `MAX_ROOT_IMAGE` bounds what the kernel
# will read off the block device, and `read_all` clamps to it in silence -- so
# an image one byte over loses its tail and the boot goes on with part of a
# filesystem. That is not a missing-image failure; it is whichever file lived
# in the tail going absent, and it surfaces as some later assertion about
# something unrelated.
#
# It cost a day on 2026-09-13: CI's image was 4,140 KiB against a 4,096 KiB
# bound, `hello.txt` was in the 44 KiB dropped, and this lane reported
# `vfs FAILED: a leading slash is accepted and means the same thing`. The same
# build here was 3,980 KiB and fitted, so it reproduced on no local machine and
# the hunt went to the emulator, the CPU count and the scheduler in turn.
#
# The kernel now says when the read was short. This makes it fatal here, and
# names the real cause instead of leaving it to be inferred from whichever file
# went missing.
check_root_is_whole() {
    if grep -qa "root           FAILED: the disk holds" "$LOG"; then
        fail "the root filesystem was truncated: $(grep -aoE 'root +FAILED:.{0,120}' "$LOG" | head -1)"
        status=1
    fi
}

# **Say which image this is booting, and how old it is** -- after the build
# above, not before it, so the time is the image that will actually boot.
#
# Only the lanes with a kernel command line build one; the rest boot whatever
# is in `build/`, and until 2026-08-23 said nothing about it. That silence cost
# an hour: a `make` running beside a suite left a torn image, this lane booted
# it, and the failure "reproduced" three times because all three runs booted
# the same wreckage. A reproduction that reuses a cached build is not a
# reproduction -- and the instrumented kernel that printed nothing should have
# said so, if anything had been reporting where the image came from.
#
# A modification time rather than a hash: what a reader needs is "is this older
# than my last build", which a clock answers at a glance and a digest does not.
printf '\033[2m      image %s, built %s\033[0m\n' \
    "${ISO#"$REPO_ROOT"/}" "$(date -r "$ISO" '+%H:%M:%S' 2>/dev/null || echo 'unknown')"

# What to type, once the prompt appears. `\r` rather than `\n`: a terminal
# sends a carriage return, and typing what a terminal actually sends is the
# point of this test.
#
# `nosuchcommand` is in the list on purpose. A shell that answered nothing at
# all would pass a test that only looked for command output it recognised.
if [[ "$MODE" == "kernel" ]]; then
    started="a shell. 'help' lists"
    prompt="bhaskix> "
    commands=$'help\r'$'ls /\r'$'cat etc/hostname\r'$'readelf bin/probe\r'$'lsblk\r'$'nosuchcommand\r'
else
    started="a user-mode shell. 'help' lists"
    prompt="bhaskix$ "
    # `caps` is the one that matters: it asks the kernel about a slot this
    # program was not given, and the refusal comes from the kernel rather than
    # from a service saying no.
    #
    # The four `open` lines are RFC 0015 step 4, and the order is the argument:
    # a name inside the directory held resolves; the same filesystem's other
    # names do not; a path is not a thing that can be asked for; and there is
    # no way to go up.
    #
    # `open inner` comes *last* of the four, and that is not cosmetic. A file
    # handle lives in one slot, so each `open` takes it from the one before --
    # and `inner` is the one whose page gets lent, so its handle has to still be
    # there when the lending is given back at the end.
    # `dmesg` pages, and the `q` on its own line is what gets out of it.
    #
    # It is a line of its own rather than glued to the next command, because the
    # pager consumes a whole chunk of type-ahead when it takes its key -- which
    # is what a pager is supposed to do, and which ate `caps` when the two were
    # sent together. The `q` line's echo never appears (the shell is in the
    # pager, not at a prompt), so the send loop waits out its ten seconds before
    # carrying on. That is the cost of testing a pager with a harness that paces
    # itself on echoes, and it is cheaper than not testing it.
    # `input` is RFC 0051's whole point: this shell holds capabilities and not
    # kernel statistics, so until 2026-08-27 it answered `input: not a command`
    # and a machine whose keyboard seemed dead had no way to say whether a key
    # had reached it.
    commands=$'help\r'$'dmesg\r'$'q\r'$'caps\r'$'input\r'$'map\r'$'open greeting\r'
    commands+=$'open sub/inner\r'$'open ..\r'$'open inner\r'$'ls /\r'$'cat etc/hostname\r'
    if [[ "$MODE" == "iommu" ]]; then
        # `ask` was called `lend` until 2026-08-21, when the name was found to
        # put this shell on the wrong side of its own transaction -- the block
        # service lends, this program borrows.
        #
        # `held` before `release` -- and **again after it**, since 2026-10-19.
        # Releasing unmaps the page, so a read of it faults, and since RFC 0017
        # step 1 a fault ends the domain. Until that day `held` read the address
        # whether or not anything was mapped there, so typing it after a
        # `release`, or after an `open` that failed, ended the shell. Now it
        # answers that nothing is lent, and the second `held` is the gate: the
        # old shell dies on it, and every check after it with the shell.
        commands+=$'ask\r'$'held\r'$'release\r'$'held\r'
        # RFC 0030 step 3: a package installed at the prompt, onto the
        # writable filesystem, out of an archive the boot image carries. The
        # same install twice, because the second answer -- already installed
        # -- proves the record was written and read back, not just printed.
        # (It proved that only from 2026-11-06. Until then `already installed`
        # was the package *directory's* answer, and an install that never
        # wrote its record got it too -- TRACKER section 3.)
        commands+=$'pkg install hello.bpk\r'$'pkg list\r'$'pkg install hello.bpk\r'
        # RFC 0030 step 4: the installed program runs with grants derived
        # from its manifest -- and the over-asker is refused whole before
        # any domain exists. `run` comes after `spawn`'s own arc so the one
        # child the envelope allows is free again.
        commands+=$'pkg install greedy.bpk\r'$'pkg run greedy\r'$'pkg run hello\r'
        # A torn install, made on purpose: `deep.bpk` verifies whole and its
        # payload is deeper than the installer places, which it learns only
        # after `/pkg/deep` exists -- the state a machine that dies mid-install
        # leaves. RFC 0030 says only the record claims an install; until
        # 2026-11-06 `pkg list` counted the directory, `pkg run` answered
        # `opening the record refused (1)`, and a second install `already
        # installed`. Each says what happened now, and `pkg remove` clears it.
        commands+=$'pkg install deep.bpk\r'$'pkg list\r'$'pkg run deep\r'$'pkg install deep.bpk\r'$'pkg remove deep\r'
        # RFC 0030 step 5: removal, and the ordering proof that can be seen
        # from outside -- after `pkg remove`, running refuses off the gone
        # record, and a REINSTALL succeeds, which no surviving dropping
        # would allow: a leftover directory or file would trip the EXISTS
        # refusal the second-install check above just proved works.
        commands+=$'pkg remove hello\r'$'pkg run hello\r'$'pkg install hello.bpk\r'$'pkg list\r'
        # RFC 0018 step 5, and only under `iommu` because that is the only mode
        # where there is a device behind the service. Without one the command
        # still answers -- "there is a service but no device behind it" -- which
        # is a different sentence and a different assertion.
        commands+=$'net\r'
    fi
    # RFC 0017 steps 4 to 6, asked for by a person rather than by a self-test.
    #
    # Twice, and **not** to see the second refused: `spawn` reaps the child it
    # made, which gives the budget back, so a second one succeeds and should.
    # What running it twice shows is that the reap actually released something
    # -- a `RELEASE` that quietly did nothing would leave the envelope full and
    # the second spawn refused, and one `spawn` could not tell the difference.
    #
    # Last, because a program started in it writes to the same console this
    # test is reading.
    commands+=$'spawn bin/probe\r'$'spawn bin/probe\r'
    # **`irq` last, after every wait for a program's ending** (2026-10-19).
    # The boot rings the shell's notification once so that `irq` has a wake to
    # report, and `spawn` and `pkg run` wait on that same notification for a
    # child's ending. Typed first, as it was until that day, `irq` took the
    # boot's ring and the waits after it were clean -- which hid that a wait
    # with the ring still pending took it for the ending: `pkg run hello`
    # announced `it ended cleanly` while the package was still writing, and
    # the two printed into one console line. Typed after them, every wait meets
    # the ring a newcomer's would, and `irq` reports it as set aside.
    commands+=$'irq\r'
    commands+=$'nosuchcommand\r'
fi

# A named pipe rather than a pipeline, for two reasons. QEMU does not exit
# when its stdin closes, so a pipeline would wait the whole timeout on every
# run -- pass or fail -- which is the coupling `boot-test.sh` had to remove
# once already. And holding the pipe open from this shell means the typing can
# be paced against what the machine has actually printed.
FIFO="$(mktemp -u)"
mkfifo "$FIFO"
# The log survives when the caller named it: they asked for it, so removing it
# on the way out would answer a different question.
# The machine is stopped on the way out, not left to its own timeout. Without
# this every run leaks a four-CPU virtual machine for the rest of `$TIMEOUT`,
# so the suite's shell tests overlap each other -- and once there were four
# modes they overlapped enough to fail one on a loaded box. A test that is
# slower because an earlier test is still running is a test measuring the wrong
# thing, and one that *fails* for it is worse.
stop_machine() {
    if [[ -n ${qemu:-} ]]; then
        kill "$qemu" 2>/dev/null || true
        wait "$qemu" 2>/dev/null || true
    fi
}

if [[ -n ${BHASKIX_SHELL_LOG:-} ]]; then
    trap 'stop_machine; rm -f "$FIFO"' EXIT
else
    trap 'stop_machine; rm -f "$LOG" "$FIFO"' EXIT
fi

# **A write into a machine that has gone fails; it does not end the lane.** The
# typing goes into a FIFO whose reader is QEMU, and once QEMU has exited a write
# raises SIGPIPE, which ended this script on the spot -- under the trap just
# above, which *removes the log* unless the caller named it, and before
# `cleanup_session` below could keep it. So a machine that died
# mid-conversation, the run most worth reading, left exit 141, no FAIL line and
# no serial log. Shown 2026-11-05 by killing QEMU three lines in;
# `busybox-test.sh` had lost a specimen the same way on 2026-09-30. Caught, the
# write fails with EPIPE instead, and the lane goes on to the checks that say
# what the session held. **Caught, not ignored**, for the reason
# `busybox-test.sh` gives: an ignored signal is inherited by every program the
# lane starts, and changes what their pipelines answer.
trap ':' PIPE

# The domain's disk is written to now, so it is rebuilt before every run.
# A fixture a test mutates is a fixture whose next run starts somewhere nobody
# chose, and this one carries the marker other checks look for in sector zero.
rm -f "$REPO_ROOT/build/domain-disk.img"
make -C "$REPO_ROOT" build/domain-disk.img >/dev/null 2>&1 || true

# And the SATA disk, for the same reason and since RFC 0046 step 6: the AHCI
# driver now *writes* to it -- a pattern into its last sector, read back to
# prove the write happened. Sector zero carries the marker the read gate checks,
# and leaving a mutated fixture in place would mean the next run starts wherever
# the last one left it.
rm -f "$REPO_ROOT/build/sata-disk.img"
make -C "$REPO_ROOT" build/sata-disk.img >/dev/null 2>&1 || true

echo "booting and typing at it, up to ${TIMEOUT}s..."

# With a unit, the same flags RFC 0012's boot test uses. The block *service*
# only answers where one contains the device -- without it the driver cannot
# read a sector, so it exits rather than serving, which is the refusal working
# and is why RFC 0016 step 2's demonstration needs this mode to exist.
#
# **The device list is `devices.sh`'s, not this file's.** It was this file's,
# and it was missing the network device that `boot-test.sh` had: the shell
# reported holding no network capability, correctly, on a machine with no
# network, while the boot log two directories away said networking worked. Both
# were true. Neither was checkable against the other.
# shellcheck source=tests/qemu/devices.sh
source "$REPO_ROOT/tests/qemu/devices.sh"
source "$REPO_ROOT/tests/qemu/readings.sh"

if [[ "$MODE" == "iommu" ]]; then
    qemu_device_list full yes
else
    # **No network without a unit, and that is a choice rather than drift.**
    # Without an IOMMU the driver has no address to give the device and stops at
    # the handshake, so a NIC here would be hardware nothing can drive -- paid
    # for in boot time by a test about the shell and the filesystem. The boot
    # test asserts that refusal; this one has no business re-asserting it.
    #
    # The difference is written here, in one file, next to the other profile.
    # That is the whole distinction between a decision and a divergence.
    qemu_device_list disks
fi

# **Stamped before the machine starts, for the reason `boot-test.sh` gives.**
# This lane has gone red in CI once (run 324) without reproducing locally, and
# how much of its budget a *passing* run uses was never measured -- so nobody
# could say whether it was near the limit or nowhere near it.
SHELL_STARTED_MS=$(date +%s%3N)
PROMPT_MS=0
timeout -k 10 "$TIMEOUT" qemu-system-x86_64 \
    -M "$MACHINE" -cpu "${QEMU_CPU:-max}" -smp "${QEMU_SMP:-4}" -m 256M \
    "${IOMMU_ARGS[@]}" \
    -drive "file=$REPO_ROOT/build/initrd.tar,format=raw,if=none,id=disk0,readonly=on" \
    -drive "file=$REPO_ROOT/build/domain-disk.img,format=raw,if=none,id=disk1" \
    "${VIRTIO_ARGS[@]}" \
    -no-reboot -cdrom "$ISO" -boot d -serial stdio -display none \
    < "$FIFO" > "$LOG" 2>&1 &
qemu=$!

# Opening for writing blocks until QEMU opens the read end, which is a useful
# synchronisation point in itself.
exec 3> "$FIFO"

# Waits for `$1` to appear in the log. Returns non-zero if it never does, or if
# the machine stopped waiting for it.
await() {
    local marker="$1" waited=0
    while ! grep -qF -- "$marker" "$LOG" 2>/dev/null; do
        kill -0 "$qemu" 2>/dev/null || return 1
        sleep 0.25
        waited=$((waited + 1))
        [[ $waited -gt $((TIMEOUT * 4)) ]] && return 1
    done
    return 0
}

# Bytes typed before the shell exists are not lost -- they queue in the UART --
# but a test that raced would fail differently on a loaded machine.
# The banner, then the prompt, and the prompt is the one that matters.
#
# The banner is printed *before* the shell reaches its read; the prompt is
# printed from inside the loop that reads. Typing on the banner races the gap
# between them, and the first line is the one that loses -- which failed as
# "'bhaskix$ help' never appeared" on a loaded host, with every later command
# echoing correctly because by then the shell was reading.
if await "$started" && await "$prompt"; then
    # Time to the prompt, not to the end of the conversation: the typing after
    # this is paced by the machine's own replies, so folding it in would
    # measure the test rather than the boot.
    PROMPT_MS=$(( $(date +%s%3N) - SHELL_STARTED_MS ))
    first=1
    while IFS= read -r -d $'\r' line; do
        # A machine that has gone stops the typing, rather than every line
        # left failing to write (see `trap ':' PIPE` above).
        kill -0 "$qemu" 2>/dev/null || break
        printf '%s\r' "$line" >&3

        # Paced by the machine, not by a clock.
        #
        # Every line is sent and then waited for, and the wait is for *this
        # line's echo*. Sending on a fixed interval assumed each command
        # finished inside it, which is true on an idle host and not on a busy
        # one -- three different checks have failed that way, each looking like
        # a different bug and all of them being this.
        #
        # The first line is also resent while it goes unanswered. The prompt is
        # printed before the shell reaches its read, and since RFC 0013 step 4
        # printing it is a round trip to another address space, so the gap
        # between "the prompt is in the log" and "the shell is reading" is
        # wide. Later lines are never resent: the bytes queue in the UART, and
        # a resent command would run twice.
        tries=0
        until grep -qF -- "$prompt$line" "$LOG" 2>/dev/null; do
            kill -0 "$qemu" 2>/dev/null || break
            ((tries += 1))
            ((tries > 40)) && break
            sleep 0.25
            if ((first)) && ((tries % 4 == 0)); then
                printf '%s\r' "$line" >&3
            fi
        done
        first=0
    done <<< "$commands"
    # The last command's reply is the signal that everything before it landed.
    await "nosuchcommand: not a command"

    # **RFC 0051: the ring 3 shell can ask what arrived, and the serial column
    # must have moved.** A gate that accepted zero would pass on a machine where
    # nothing worked -- and this harness types every command above over the
    # serial line, so by the time `input` ran those bytes were counted.
    #
    # `grep -E` and not `await`, which matches fixed strings: the count depends
    # on how much has been typed and changes whenever a command is added to the
    # list, so the number cannot be written down here. What must be true is that
    # it is not zero. Placed after the line above, which is what proves the
    # whole command list ran.
    #
    # **The pattern depends on which shell this lane runs**, because the two
    # print the count differently: `bin/sh` writes `serial N bytes` and the
    # kernel's writes `serial N (0 dropped)`. Written for the first only, this
    # could never match on the `kernel` lane -- and did not, silently, because
    # of the second bug fixed here.
    if [[ "$MODE" == "kernel" ]]; then
        counted='serial +[1-9][0-9]*'
        whose="the kernel shell"
    else
        counted='serial +[1-9][0-9]* bytes'
        whose="the ring 3 shell"
    fi
    if grep -qE "$counted" "$LOG" 2>/dev/null; then
        pass "$whose asked what arrived, and the serial column had moved"
    else
        fail "$whose's input command did not report serial bytes it demonstrably received"
        status=1
    fi
    sleep 0.5
fi

# Reported, never asserted -- a wall-clock threshold here would be a test of
# whichever machine ran it, which is the objection `boot-test.sh` makes to
# performance budgets and means as much on this lane.
if [[ $PROMPT_MS -gt 0 ]]; then
    shell_elapsed="$((PROMPT_MS / 1000)).$(printf '%03d' $((PROMPT_MS % 1000)))"
    shell_pct=$(( PROMPT_MS / (TIMEOUT * 10) ))
    if [[ $shell_pct -ge 50 ]]; then
        printf '\033[1;33mnote\033[0m  reached the prompt in %ss, which is %s%% of the %ss budget -- close enough to the limit to be worth saying\n' \
            "$shell_elapsed" "$shell_pct" "$TIMEOUT"
    else
        printf '\033[2mnote\033[0m  reached the prompt in %ss, %s%% of the %ss budget\n' \
            "$shell_elapsed" "$shell_pct" "$TIMEOUT"
    fi
    [[ -n ${GITHUB_ACTIONS:-} ]] && \
        echo "::notice title=Shell budget::reached the prompt in ${shell_elapsed}s, ${shell_pct}% of the ${TIMEOUT}s budget"
else
    printf '\033[1;33mnote\033[0m  the prompt was never reached, after %ss of a %ss budget\n' \
        "$(( ($(date +%s%3N) - SHELL_STARTED_MS) / 1000 ))" "$TIMEOUT"
fi

exec 3>&-
kill "$qemu" 2>/dev/null
wait "$qemu" 2>/dev/null

# Everything before the shell started is the boot self-test, which runs the
# same commands with no console input at all. Asserting against the whole log
# would therefore pass with the console input path entirely broken -- which is
# not a hypothetical: it did, when the wake-up was removed to check that this
# test could fail. Only the conversation counts.
SESSION="$(mktemp)"
# **The log survives a failing run, named or not** -- the same change
# `boot-test.sh` got on 2026-08-25, and for the same reason: deleting the
# record of a failure at the moment it becomes worth having is how three
# separate intermittents this week went undiagnosed. It earned itself within
# the hour there, and this harness went red the same evening with its log
# already gone.
cleanup_session() {
    local outcome=$?
    rm -f "$FIFO" "$SESSION"
    if [[ -n ${BHASKIX_SHELL_LOG:-} ]]; then
        :
    elif [[ $outcome -ne 0 ]]; then
        printf '\033[2mnote\033[0m  the serial log of this failing run is kept at %s\n' "$LOG" >&2
    else
        rm -f "$LOG"
    fi
}
trap cleanup_session EXIT
sed -n "/$started/,\$p" "$LOG" > "$SESSION"

# Each check is a *reply* to something typed, not an echo of it. The shell
# echoes what arrives, so asserting on "help" alone would pass even if nothing
# ran it.
if [[ "$MODE" == "kernel" ]]; then
    checks=(
        "the shell started:a shell\. .help. lists"
        "the prompt appeared:bhaskix> "
        "a typed command was echoed and run:bhaskix> help"
        "help listed its commands:readelf <path>"
        "ls read the filesystem:hello.txt"
        "cat read a file's contents:^bhaskix.?$"
        "readelf parsed the user program:entry 0x10000000, 3 segments"
        "an unknown command was refused:nosuchcommand: not a command"
    )
else
    checks=(
        "the user-mode shell started:a user-mode shell"
        "the prompt appeared:bhaskix[$] "
        "a typed command was echoed and run:bhaskix[$] help"
        "help listed its commands:caps              what this program is allowed to do"
        # RFC 0042. `dmesg` must reproduce the **beginning** of the boot
        # report -- the part that scrolls off a framebuffer and that neither
        # hardware boot could recover.
        #
        # This is checked against `$SESSION`, which is only the conversation
        # after the shell started; the boot report itself is excluded from it
        # for the reason the comment above `SESSION` gives. So this line can
        # only be here because `dmesg` replayed it, and it is the *first* thing
        # the kernel prints -- a weaker check for any output at all would pass
        # on a command that printed the last line it could still see.
        "dmesg replayed the start of the boot report:An open-source, AI-native, enterprise operating system"
        # The line the milestone is about. Two capabilities work; a slot this
        # program was never given is refused by the kernel, before any service
        # is reached -- and it says so in different words.
        "the console capability works:0  console   reachable"
        "the filesystem capability works:1  files     reachable"
        "a slot it was not given is refused:2 +[(]nothing[)] no authority"
        # RFC 0013 step 6: a program maps memory it holds, at an address of its
        # own choosing, and writes to it -- the first thing a driver in a
        # domain needs, since its rings are memory it holds and cannot fill in
        # without seeing.
        "a program maps memory it holds:3 +memory rw +mapped and holds what was written"
        # The same object, through a weaker capability. A refusal here is about
        # the *right* and not about the lookup, which is why the two
        # capabilities name one object.
        "a writable mapping is refused where only reading was granted:4 +memory ro +refused a writable mapping"
        # A page of *hardware*, reached from ring 3 through a capability and
        # nothing else. 15 is acknowledge|driver|features-ok|driver-ok: the
        # device agreeing that a driver brought it up, which is a value only a
        # mapping that reaches the hardware could return.
        "a program reads device registers through a capability:5 +device ro +status 15"
        "device registers cannot be written without the right:5 +device rw +refused a writable mapping"
        # The last link a driver in a domain needs: woken in ring 3 by a
        # notification, holding no vector and no way to reach an interrupt
        # controller. 45324 is 0xb10c, the badge the kernel signalled with.
        "a program in ring 3 is woken by a notification:6 +signal rd +woke with badge 45324"
        "a notification is a signal and not a queue:6 +signal rd +nothing left after taking it"
        "taking from a notification needs the right to:7 +signal wr +refused a take"
        # RFC 0070. Slot 7 is `derive(root, WRITE, 0)` -- it may signal, and
        # its badge is zero. `SIGNAL` has always refused that; `ARM` did not,
        # so the kernel answered OK, the timer fired on time, and the refusal
        # happened inside the timer interrupt where no caller is left to hear
        # it. The program is told its deadline is armed and nothing ever wakes.
        # **Watched failing first**: against the tree before the fix this line
        # read `ARMED A DEADLINE THAT RINGS NOBODY`.
        "a deadline that could ring nobody is refused where it is armed:7 +signal wr +refused a deadline that could ring nobody"
        # RFC 0016 step 1, from a program in ring 3. Slot 1's badge is what the
        # filesystem service uses to tell its callers apart, and until this was
        # fixed the holder could choose it. Both derivations are asked for in
        # one line because either alone proves nothing: the same badge with
        # weaker rights must work (delegation), and a different badge must not
        # (forgery). A kernel that refused both would read identically here to
        # one that refused neither.
        "a program cannot rename itself:1 +badge +can be passed on, and cannot be changed by its holder"
        "ls read the filesystem through IPC:hello.txt"
        "cat read a file through IPC:^bhaskix.?$"
        # RFC 0017 steps 4 to 6 from ring 3. **The child's own line is the
        # assertion.** That a domain was made proves `SPAWN`; that the program
        # in it printed proves the `GRANT` reached it -- and a started program
        # holding nothing is indistinguishable from one that never started, so
        # "started" and "ended" would both appear against a broken grant.
        # Watched failing by removing the grant: the two survive, this one goes.
        "a program the shell started said so through a capability it was given:^spawned, hello"
        "the shell made a domain and was told when it ended:it ended: reason 1"
        "an unknown command was refused:nosuchcommand: not a command"
    )
    # RFC 0016 step 2, and it only exists where there is a service to ask: two
    # programs in ring 3, one handing the other a capability. Four lines,
    # because each is a different rule and the mechanism is only worth having
    # if all four hold.
    if [[ "$MODE" == "iommu" ]]; then
        pkg_checks=(
            "the package verified before anything was written:verified   hello 0.1.0"
            "the install completed and said where:installed.*\\/pkg\\/hello"
            "the installed set lists it:pkg list"
            "a second install was refused by the record:already installed"
            "the over-asking manifest was refused whole:asks for authority this shell does not hold"
            "the installed program ran with its manifest's grants:running.*hello"
            "the installed program spoke through the granted console:namaste from an installed package"
            "the run was watched to its end:it ended cleanly"
            "the package was removed:removed.*hello"
            "a removed program will not run:pkg: not installed"
            "a package the installer cannot place said its install did not finish:the install did not finish -- no record was written"
            "the torn install is listed as unfinished, and how to clear it:deep +unfinished -- 'pkg remove deep' clears it"
            "the listing counts it apart from what is installed:(^|[^0-9])2 installed, 1 unfinished"
            "running a torn install says it did not finish:pkg: deep did not finish installing -- 'pkg remove deep' clears it"
            "installing over a torn install says so, not that it is installed:pkg: an install of deep did not finish -- 'pkg remove deep' clears it"
            "remove cleared the torn install:removed.*deep"
            # Not followed by a comma: the torn install's listing above reads
            # `2 installed, 1 unfinished`, which would otherwise satisfy this
            # by itself -- and a remove that left deep behind would read so.
            "reinstall after remove succeeded, so nothing survived:(^|[^0-9])2 installed($|[^,])"
            "the install said its price:payload bytes through the journal in [1-9][0-9]* writes, [1-9][0-9]* cycles"
            "the removal said its price:cycles through the journal"
        )
        for check in "${pkg_checks[@]}"; do
            checks+=("$check")
        done

        lend_checks=(
                # RFC 0015 step 4. The shell holds a capability to one directory --
                # `sub` -- and nothing naming the directory above it.
                "a directory is a capability:8 +directory +reachable"
                # What is *in* the directory held resolves, and the size comes from a
                # second invocation on the capability that came back rather than from
                # the lookup, so it is proof that the thing in the slot is the file.
                # A capability that outlived the directory it named. It resolves to
                # nothing rather than to whatever took the inode -- which is the bug
                # every filesystem with integer handles has had, and the check is here
                # before the step that can produce one for real.
                "a capability that outlived its directory resolves to nothing:10 +stale dir +the directory it named is gone"
                "a name inside the directory held resolves:inner: a file of 40 bytes"
                # The line the step exists for. `greeting` is on the same filesystem,
                # one level up, and the kernel reads it at boot -- and this program
                # cannot reach it, with no check to forget: it holds nothing that names
                # the directory it is in. The answer is the same one a name that exists
                # nowhere gets.
                "a name outside the directory held is unreachable:greeting: no such name in this directory"
                # There is no path resolver, so a path is not a thing that can be
                # asked. Refused as a name, because that is what it is.
                "a path is not a name this system resolves:sub/inner: not a name this system resolves"
                # And no way upwards. A capability to a directory that answered `..`
                # would be a capability to its parent, and so to everything, one level
                # at a time.
                "there is no way up out of a directory:[.][.]: not a name this system resolves"

            # A server cannot choose where its answer lands. Nothing was
            # declared, so nothing may arrive -- and the *call still
            # succeeded*, which is what makes this a refusal of the handing
            # rather than of the request.
            "a server cannot put a capability where it was not invited:undeclared +nothing was handed over"
            # And having been invited: the page arrives, and what is read out
            # of it is the device's own vendor and identity. No service told
            # this program that number; it mapped the page and looked.
            "a service handed a capability to a program in another domain:13 lent +a service handed over a page, and it reads 1af4:1042"
            # Holding a capability is not being allowed to give it away. Asked
            # while the service is answering, because outside a request it
            # would be refused for having no caller instead -- a different
            # rule, which is what the first version of this accidentally
            # tested.
            "a service cannot pass on a capability it may only hold:forbidden +a service cannot pass on what it may only hold"
            # And what arrived is no stronger than what was held.
            "a handed capability is no stronger than its original:13 lent +refused a writable mapping"
            # RFC 0016 step 5. The service lends the page of its **own cache**
            # that a file's first block is in, read-only -- not its cache,
            # which holds other files' data and every piece of metadata it has
            # touched. Nothing copied the bytes here: no round trip carried
            # them and the service never read them on this program's behalf.
            "a service lends one page of its own cache:9 +lent +the service's own cache page, and it begins .only rea."
            "a lent page is no stronger than the service's own:11 lent page +refused a writable mapping"
            # And it still says what it said, after the service has answered
            # four more requests. A frame lent and then reused would read as
            # somebody else's block, with nothing to see -- which is why the
            # exhaustive form of this is on the host, at every eviction.
            "a lent page still holds what was lent:held +the lent page still begins .only rea."
            # RFC 0016's last open question: what ends a lending. The caller
            # says it is done, and the service does two things -- unpins the
            # frame, and revokes what it handed over.
            #
            # The count is the first half made visible: one page was lent, and
            # after the release none is. A service that answered without
            # unpinning would say one.
            "a lent page can be given back:release +given back, 0 pages still lent"
            # And the second half, which is the one that matters. A caller that
            # could still map what it has released could still read a frame the
            # service is now free to fill with another file's block -- the
            # disclosure the lending was careful about, arriving a moment late.
            #
            # Asked by mapping, not by reading: reading it would fault, and a
            # fault ends this domain.
            "a released page cannot be mapped again:released page +can no longer be mapped"
            # And `held` after the release says so, rather than reading the
            # unmapped page and ending the shell.
            "a page given back is not read again:held +nothing is lent"
        )
        for check in "${lend_checks[@]}"; do
            checks+=("$check")
        done

        # RFC 0018 step 5: a socket is a capability, and holding it is the whole
        # of having networking.
        #
        # The stale check is the one that matters. After `close` the capability
        # is *still a capability* -- the kernel resolves it and the endpoint is
        # still there -- and the service refuses it because the badge names a
        # generation that no longer exists. Without that, a holder who kept one
        # across a close would inherit whatever socket lands in the slot next.
        net_checks=(
            "a socket was handed back as a capability:bound a socket, handed back as a capability"
            "a held socket can send:sent a datagram through it"
            "a closed socket is gone, and its slot is not inherited:the closed socket is gone"
        )
        for check in "${net_checks[@]}"; do
            checks+=("$check")
        done
    fi

    if [[ "$MODE" == "disk" ]]; then
        # Asserted against the whole log, not the session: this one is a line
        # the kernel printed before the shell existed, and it is what makes
        # every check above a statement about the disk.
        if grep -qE "root +[0-9]+ KiB read from the block device" "$LOG"; then
            pass "the filesystem was read off the block device"
        else
            fail "the root filesystem did not come from the disk"
            status=1
        fi
    fi
fi


# **What the session *did* contain, said once, on the first miss.**
#
# A miss reported only what was absent, and absence has two causes that want
# opposite work: a shell that never replied, and a shell whose reply arrived
# **torn**. CI run 485 reported six markers "never appeared" -- including the
# first one and `dmesg` -- and nothing in the annotation could say whether the
# session was empty or full of split lines. One torn line fails one assertion;
# an empty session fails all of them, and the two look identical from here.
#
# The tear is not hypothetical: `TRACKER` §3 has it at about one boot in 25,
# splitting a line at an arbitrary offset -- after one byte, in the specimen
# collected on 2026-08-31. A `grep` for a marker cannot see a defect that
# splits the marker, which is the same trap the hosted-open gate fell into and
# is recorded there in those words.
#
# So: the size, the line count, and the tail. Once, because thirty annotations
# saying the same thing would bury the assertion that named the mode.
session_context_reported=""
report_session_context() {
    [[ -n "$session_context_reported" ]] && return 0
    session_context_reported="yes"
    local bytes lines
    bytes=$(wc -c <"$SESSION" 2>/dev/null || echo 0)
    lines=$(wc -l <"$SESSION" 2>/dev/null || echo 0)
    github_annotation "the session held $bytes bytes in $lines lines -- an empty one is a shell \
that never replied, a full one with a marker missing is a reply that arrived torn (TRACKER 3)"
    while IFS= read -r line; do
        github_annotation "session tail: $line"
    done < <(tail -6 "$SESSION" 2>/dev/null | tr -d '\r' | cut -c1-160)
}

# **Before the assertions, not after.** A truncated root makes some of them
# fail for a reason that has nothing to do with what they test, so this names
# the cause first and the symptoms read as symptoms.
check_root_is_whole

for check in "${checks[@]}"; do
    name="${check%%:*}"
    marker="${check#*:}"
    if grep -qE -- "$marker" "$SESSION"; then
        pass "$name"
    else
        fail "$name -- '$marker' never appeared"
        report_session_context
        status=1
    fi
done

# Nothing may have gone wrong on the way.
# **The line, not just the marker.** These four match anywhere in the log, and
# for years a hit said only *which word* was found -- so a red told you a boot
# went wrong and nothing about how. The offending line is what distinguishes a
# probe reporting `linux stack FAILED` from a `#GP` at `iretq`, and they want
# different work. Truncated, because a fault dump is long and the first line of
# it is the part that names the fault.
for marker in "KERNEL PANIC" "EXCEPTION" "FAILED" "unexpected interrupt on vector" \
    "BRING-UP STALLED"; do
    if grep -qF -- "$marker" "$LOG"; then
        fail "'$marker' in the log: $(grep -m1 -F -- "$marker" "$LOG" | tr -d '\r' | cut -c1-200)"
        annotate_failure_detail "$marker"
        status=1
    fi
done

# **Readings, pass or fail**, under a header naming the mode -- see
# `readings.sh`. Until 2026-09-30 this harness printed none, and
# `ci-readings.py` read only jobs named for boots, so the four shell boots of
# every CI run and the soak's ten shell runs a night were read by nobody.
echo
echo "readings of shell boot $MODE"
print_readings "$LOG"

restore_image

if [[ $status -ne 0 ]]; then
    echo "--- serial log ---" >&2
    cat "$LOG" >&2
fi

exit $status

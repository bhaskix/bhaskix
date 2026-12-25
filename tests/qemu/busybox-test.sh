#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Types at BusyBox's shell and asserts on its replies — RFC 0053's lane.
#
# # ~~THIS LANE FAILS TODAY, ON PURPOSE, AND IS NOT IN `make test`~~
#
# **It passes, and has been in `make test` since 2026-08-28** (`55ff91a`, RFC
# 0054: a hosted read that waits). This header kept saying otherwise for two
# months, until 2026-10-29. What follows is the record of how it failed before
# that, and why, kept because it is the reason the lane exists.
#
# It failed at one assertion — *"the reply came after BusyBox was done"* — and
# that was the true state of the machine rather than a broken test. A shell has
# to **wait** for a key, and `bin/linuxd` can only ask whether one is *already*
# waiting: `POLL_INPUT` answers "nothing yet", BusyBox gets `EAGAIN` and exits,
# and the line typed at it is answered by the Bhaskix shell that starts
# afterwards.
#
# Waiting properly means parking the caller and waking it when input arrives — a
# `BLOCK_ON` reply against a notification the console signals — which is RFC
# 0053's remaining work. **A blocking take is not the answer**: `TAKE_INPUT`
# blocks the *calling* thread, which is the adapter's only one, so it stops the
# whole personality until somebody types. This lane is what found that.
#
# ~~It is kept, and kept out of `make test`, because it is the thing that will say
# when the remaining work is done~~ -- it said so on 2026-08-28 -- and it had
# already earned its place twice: it found the blocking stall, and it caught its
# own first assertion passing while the wrong shell answered.
#
# # One unexplained run, recorded rather than forgotten
#
# On 2026-08-28 one run in eight abandoned the typed line mid-word: BusyBox
# echoed `echo` and then `^C`, which is what its line editor prints when a read
# comes back wrong, and read the rest as a fresh command. It has not recurred in
# the seven runs since.
#
# **The instrument that would have diagnosed it did not exist on that run.**
# Every way a park can be refused is counted in the nucleus, and a refusal
# answers `EAGAIN` -- which is exactly what would produce this. Those counters
# were printed with the other personality figures, which run before the console
# line is even claimed, so they could only ever have read zero. They are printed
# at the end of the interactive corpus now (`input park`), and every run since
# reports parks and **no** refusals. If this returns, that line is where to look
# first.
#
# # Why this is its own harness
#
# Every other lane types at the *Bhaskix* shell. This one types at a **hosted
# Linux program**, and the two cannot share a boot: a console has one keyboard,
# and RFC 0053 gives it to one domain at a time precisely so that "who is being
# typed at" has a single answer. So the machine is booted with `busybox=sh`,
# which runs the corpus as an interactive shell and grants its domain the
# console; the Bhaskix shell starts afterwards, once BusyBox has exited and the
# grant has gone back.
#
# **The last assertion is the one that proves the grant is temporary.** BusyBox
# reading is easy to demonstrate; the machine still reaching its own prompt
# afterwards is what says the keyboard was returned rather than taken.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LOG="${BHASKIX_BUSYBOX_LOG:-$(mktemp)}"
FIFO="$(mktemp -u)"
TIMEOUT="${BUSYBOX_TEST_TIMEOUT:-240}"
# This lane's own image, so it neither rewrites the shared one nor has to put it
# back -- and so it can run beside the other lanes. See `boot-test.sh`.
ISO="${BHASKIX_ISO:-$REPO_ROOT/build/busybox.iso}"

status=0
pass() { printf '\033[1;32mok\033[0m    %s\n' "$*"; }
fail() { printf '\033[1;31mFAIL\033[0m  %s\n' "$*" >&2; }
# Every way this lane fails ends here, so the one file that can say *why* is
# always named.
say_where_the_log_is() {
    printf '\033[2mnote\033[0m  the serial log of this failing run is kept at %s\n' "$LOG" >&2
}

cleanup() {
    exec 3>&- 2>/dev/null || true
    [[ -n "${qemu:-}" ]] && kill "$qemu" 2>/dev/null
    rm -f "$FIFO"
    # **Nothing to put back since 2026-09-02.** This built the shared image with
    # `busybox=sh` and restored it here, so a lane that died between the two
    # left a command line no other lane wants -- and, worse, no other lane could
    # run beside it. It builds its own image now, so cleanup has nothing to undo.
}
trap cleanup EXIT

# **A write into a machine that has gone fails; it does not end the lane.**
# Keystrokes go into a FIFO whose reader is QEMU, and once QEMU has exited a
# write raises SIGPIPE, which ended this script on the spot -- before the line
# that says where the serial log is. That is how TRACKER §3's "never granted the
# console" row lost its only specimen on 2026-09-30: the log was written and
# kept, and nobody was told where. Reproduced 2026-11-05 with a three-second
# timeout: the same two FAIL lines, exit 141, no path. Caught, the write fails
# with EPIPE instead, and the lane goes on to say what it saw.
#
# **Caught, not ignored.** `trap '' PIPE` was the first version, and an ignored
# signal is inherited by every program this lane starts: `seq 1 200000 | head
# -1` then printed `write error: Broken pipe` and returned 1 where it had
# returned 141, which under `pipefail` changes what a pipeline answers. A
# caught signal is reset to its default across `exec`, so `grep`, `head` and
# QEMU behave as they did. Measured 2026-11-05 on bash 5.0.17.
trap ':' PIPE

# ~~**`BUSYBOX_IN_IMAGE=1`, because it is no longer in the image by default.**
# The root filesystem is read into one contiguous allocation and the buddy
# allocator caps that at four megabytes; BusyBox is 2,121 KiB of it, and on
# 2026-09-13 that put the image over the ceiling on CI, where the read was
# clamped in silence. This is the lane that needs it, so this is the lane that
# asks for it.~~ **Corrected 2026-10-31: the flag was read by nothing.** The
# Makefile has no such variable; every image carries `bin/busybox` through
# `$(INITRD)`'s rule, and the lane that leaves it out is `httpd`'s, with
# `BUSYBOX_SRC= BUSYBOX=build/no-busybox`. This lane needs nothing extra.
if ! make -C "$REPO_ROOT" iso CMDLINE="busybox=sh" \
        ISO="$ISO" ISO_ROOT="$REPO_ROOT/build/iso_root_busybox" >/dev/null 2>&1; then
    fail "could not build an image with busybox=sh"
    exit 1
fi
printf '\033[2m      image %s, built %s\033[0m\n' \
    "${ISO#"$REPO_ROOT"/}" "$(date -r "$ISO" '+%H:%M:%S' 2>/dev/null || echo unknown)"

# shellcheck source=tests/qemu/devices.sh
source "$REPO_ROOT/tests/qemu/devices.sh"
qemu_device_list disks

mkfifo "$FIFO"
echo "booting with busybox=sh, up to ${TIMEOUT}s..."
timeout -k 10 "$TIMEOUT" qemu-system-x86_64 \
    -M "$MACHINE" -cpu "${QEMU_CPU:-max}" -smp "${QEMU_SMP:-4}" -m 256M \
    -drive "file=$REPO_ROOT/build/initrd.tar,format=raw,if=none,id=disk0,readonly=on" \
    -drive "file=$REPO_ROOT/build/domain-disk.img,format=raw,if=none,id=disk1" \
    "${VIRTIO_ARGS[@]}" \
    -no-reboot -cdrom "$ISO" -boot d -serial stdio -display none \
    < "$FIFO" > "$LOG" 2>&1 &
qemu=$!
exec 3> "$FIFO"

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

# `await` without the complaint: a pattern that never arrives is an answer here
# rather than a failure, because whether BusyBox asks for the cursor position
# depends on what it believes about the terminal.
await_quiet() {
    local tries=0
    while ((tries < 30)); do
        grep -qa -- "$1" "$LOG" 2>/dev/null && return 0
        sleep 0.5
        ((tries++))
    done
    return 1
}

# The grant first: if the keyboard was not handed over there is no point typing,
# and the failure is a different one worth naming.
if await "this domain was granted the console"; then
    pass "the BusyBox domain was granted the console"
else
    fail "the console was never granted -- nothing here could have been typed at"
    status=1
fi

# Then BusyBox's own prompt. Typing before it is printed races the gap between
# the banner and the read, which is the mistake shell-test.sh records having
# made and which fails as a first line that never echoes.
if await "/ #"; then
    pass "BusyBox's sh reached its prompt"
else
    fail "BusyBox's sh never reached a prompt"
    # Nothing below can pass without a prompt to type at, and the machine is
    # gone or about to be: `await` gives up when QEMU has exited or when
    # `TIMEOUT` has run out, and `TIMEOUT` is QEMU's own limit too. So stop
    # here and say where the log is, rather than type at nothing.
    say_where_the_log_is
    exit 1
fi

# **The assertion this lane exists for, and it must not be able to pass for the
# wrong reason.**
#
# `echo typed at busybox` is a command *both* shells understand. The first
# version of this check simply waited for the reply and passed -- on a run where
# BusyBox never read a byte, exited, and the **Bhaskix** shell answered the line
# instead. The log said `bhaskix$ echo typed at busybox` and the lane called it
# a success.
#
# So the reply must arrive **while BusyBox still holds the console**, which is
# before the corpus prints its summary and long before the Bhaskix shell greets
# anybody. Position is what tells the two apart, and nothing else here can.
# ~~**No `p` in this line, and that is a measured working-around of the program
# rather than a stylistic choice.** This BusyBox binary does not put byte 0x70
# from its standard input into the line it is building~~ -- **wrong about whose
# fault it was, found 2026-10-02.** The delivery path was proved correct then
# and still is; what dropped the `p` was the adapter. It answered `TCGETS`
# with success and wrote nothing, so glibc's `tcgetattr` handed BusyBox
# whatever its own buffer held as the terminal settings, and that buffer had
# 0x70 in `VEOF`: a typed `p` was Ctrl-D. The same garbage with a space in
# `VINTR` made a typed space Ctrl-C under load, which is TRACKER §3's "typed
# keystroke never reached BusyBox". The adapter now reports all-zero settings
# (`personality::file::console_termios`).
#
# **So the line carries `p`s on purpose.** Any byte in a special-character
# slot drops one of them deterministically, which makes this lane the guard
# against that coming back.
# **Answer the cursor-position report first, because this harness is the
# terminal.** Once `poll` was answered (RFC 0055), BusyBox's line editor began
# doing the handshake a terminal is expected to complete: it writes `ESC [ 6 n`
# and waits to be told the cursor's row and column. Nothing replied, so the next
# thing typed was consumed as the reply and the command never arrived -- which
# presents as "BusyBox never saw what was typed" and is really "the terminal did
# not answer a question it was asked".
#
# Conditional, because typing this when nothing asked for it would put five
# stray bytes on the command line. Row 1, column 3, which is where the cursor
# actually is after `/ # `.
if await_quiet $'\033\[6n'; then
    printf '\033[1;3R' >&3
    sleep 1
fi

printf 'echo keyed at busybox pqp\r' >&3
if await "keyed at busybox pqp"; then
    replied=$(grep -an 'keyed at busybox pqp' "$LOG" | head -1 | cut -d: -f1)
    # **Nothing had prompted `bhaskix` yet**, which is what says BusyBox
    # answered and not the shell that starts after it.
    #
    # `echo` is a command *both* shells understand, so the reply alone proves
    # nothing: the first version of this assertion passed on a run where
    # BusyBox never read a byte, exited, and the Bhaskix shell ran the line --
    # the log said `bhaskix$ echo typed at busybox` and the lane called it a
    # success.
    #
    # Comparing against the corpus summary was the second attempt and was wrong
    # for a subtler reason: this runs the moment the reply appears, while
    # BusyBox is still alive, so the interactive corpus has not printed its
    # summary yet and the only one in the log is the *earlier* non-interactive
    # pass. The check compared against a line printed long before anything was
    # typed and failed a passing machine.
    #
    # A prompt that has not happened cannot be raced: the Bhaskix shell greets
    # and prompts before it can echo anything, so if no `bhaskix` prompt
    # precedes the reply, it was not the one that answered.
    greeted=$(head -n "$replied" "$LOG" | grep -acE 'bhaskix[$>] ' || true)
    if [[ -n "$replied" && "$greeted" -eq 0 ]]; then
        pass "a hosted program read a line typed at the machine and ran it"
    else
        fail "the Bhaskix shell had already prompted, so it answered and BusyBox did not"
        status=1
    fi
else
    fail "BusyBox never saw what was typed at it"
    status=1
fi

# **And a second line, typed after a pause, as a person types** (2026-10-19).
#
# The kernel put the interactive `sh` down two seconds after starting it -- the
# corpus's own bound, which this mode shared -- so a person who read the first
# answer before typing the next line met a shell that was already gone: it was
# retired at its second prompt, parked in `poll` for a key, with no `exit_group`
# among its last sixty-four calls. The line above was typed at once and fit
# inside the two seconds, and from outside a retirement looks like `exit`. So
# this waits longer than that, answers the second prompt's cursor question --
# counted, because the first one is still in the log -- and requires BusyBox,
# not the shell after it, to answer.
sleep 4
for _ in $(seq 1 40); do
    [[ $(grep -ao $'\033\\[6n' "$LOG" 2>/dev/null | wc -l) -ge 2 ]] && break
    sleep 0.25
done
if [[ $(grep -ao $'\033\\[6n' "$LOG" 2>/dev/null | wc -l) -ge 2 ]]; then
    printf '\033[1;3R' >&3
    sleep 1
fi
printf 'echo still at busybox qrq\r' >&3
if await "still at busybox qrq"; then
    replied=$(grep -an 'still at busybox qrq' "$LOG" | head -1 | cut -d: -f1)
    greeted=$(head -n "$replied" "$LOG" | grep -acE 'bhaskix[$>] ' || true)
    if [[ -n "$replied" && "$greeted" -eq 0 ]]; then
        pass "BusyBox's sh was still there after a pause, and ran a second line"
    else
        fail "the second line was answered by the Bhaskix shell: BusyBox's sh had ended without being told to"
        status=1
    fi
else
    fail "nothing answered a second line typed after a pause"
    status=1
fi

# **And it was never told a lie about `poll`** -- RFC 0055.
#
# Asserted after the typing rather than before, because the interesting calls
# are the ones a shell makes *while reading a line*: BusyBox polled once per
# keystroke and printed this once per keystroke. A machine that answers `poll`
# says nothing here at all.
if grep -aq 'poll: Function not implemented' "$LOG"; then
    fail "BusyBox was told poll is not implemented, once per keystroke"
    status=1
else
    pass "poll was answered, so nothing complained about it"
fi

# **A command that is not a builtin** -- RFC 0096 (2026-10-31). `/ # uname -a`
# answered `sh: can't fork: Function not implemented` until then: its trace of
# 2026-10-20 showed `clone` (56), glibc's `fork()`, which this system refused.
# The same command is typed here and must print this machine's `uname` answer.
#
# The answer is counted before and after, because `await` would also be
# satisfied by a line that merely contained it -- and BusyBox asks where the
# cursor is at a new prompt, which is answered first or the command is read as
# the reply (the note on the second line above).
#
# **Plain `uname`, not `/busybox uname`**, and that was found rather than
# planned: this lane's shell runs before the machine has a disk, and on a
# machine with no IOMMU, so there is no `/busybox` to exec -- typed, it answers
# `sh: /busybox: not found` (where it used to answer `can't fork`). A bare name
# is BusyBox's own applet, which needs no file. The two-command `sh -c` from the
# disk is the `iommu` boot lane's, which has one.
cursor_asked() { grep -ao $'\033\\[6n' "$LOG" 2>/dev/null | wc -l; }
answered=$(cursor_asked)
(( answered > 2 )) && answered=2
reply_if_asked() {
    local tries=0
    while ((tries < 12)); do
        if (( $(cursor_asked) > answered )); then
            printf '\033[1;3R' >&3
            answered=$((answered + 1))
            sleep 1
            return 0
        fi
        sleep 0.25
        ((tries++))
    done
    return 1
}
uname_line='Linux bhaskix 3\.2\.0-bhaskix .*x86_64'
uname_count() { grep -acE "$uname_line" "$LOG" 2>/dev/null; }
await_more() {
    local before="$1" tries=0
    while ((tries < 120)); do
        (( $(uname_count) > before )) && return 0
        kill -0 "$qemu" 2>/dev/null || return 1
        sleep 0.25
        ((tries++))
    done
    return 1
}
reply_if_asked || true
before=$(uname_count)
forks_refused=$(grep -ac "can't fork" "$LOG")
printf 'uname -a\r' >&3
if await_more "$before" && (( $(grep -ac "can't fork" "$LOG") == forks_refused )); then
    pass "BusyBox's sh forked and ran a command that is not a builtin: $(grep -aoE "$uname_line" "$LOG" | tail -1 | cut -c1-60)..."
else
    fail "a typed uname -a printed no uname line -- the shell could not fork, or its child did not run"
    grep -aE "can't fork|not found|uname" "$LOG" | tail -3 | sed 's/^/      /'
    status=1
fi
reply_if_asked || true

# **A pipeline** (2026-12-25), which carried nothing until `bin/linuxd` counted
# the copies of a pipe's ends that `fork` and `dup2` make. The writer is slower
# than the reader, so the reader has to wait: BusyBox's `read` does that in
# `poll`. The answer is spelled so that the typed line does not contain it.
printf 'uname | while read l; do echo piped-$l; done\r' >&3
if await "piped-Linux"; then
    pass "BusyBox's sh piped one command into another"
else
    fail "a typed pipeline delivered nothing: $(grep -aE 'write error|Broken pipe' "$LOG" | tail -1)"
    status=1
fi
reply_if_asked || true

# And give it back. `exit` ends the shell, its domain ends, and the grant is
# released with it -- which the next assertion is what checks.
printf 'exit\r' >&3
if await "Nothing left to do at this milestone"; then
    pass "the machine finished booting after BusyBox exited, so the keyboard came back"
else
    fail "the boot did not finish -- the grant may not have been released"
    status=1
fi

# **And the two-source park was actually used** -- RFC 0057.
#
# The reply shape is otherwise invisible: a boot where the adapter never asked
# for it and one where the nucleus ignored it look identical from outside, and
# both would only mean the machine waited longer. BusyBox's line editor polls
# standard input with a positive timeout, so a passing lane must show at least
# one park that named a deadline as well as a notification.
#
# **Placed after the boot has finished, and that is not a detail.** The line is
# printed when the interactive corpus ends -- which is when BusyBox exits -- so
# asserting it before typing `exit` was reading a line that had not been written
# yet.
#
# `0 deadlines left armed` rides along as an end-of-boot leak check. It is not
# what would catch a missing disarm in the nucleus: with one timed park on this
# lane the deadline usually fires on its own, so there is nothing left to take
# back either way. What proves the take-back is the `two sources` gate, on the
# primitive both paths use.
if grep -qaE 'input park +[0-9]+ parked on the console, [1-9][0-9]* of them with a deadline as well; none refused, 0 deadlines left armed' "$LOG"; then
    pass "a timed poll parked on the keystroke and the deadline together"
else
    fail "no park named two wake sources: $(grep -aoE 'input park.*' "$LOG" | head -1)"
    status=1
fi

exec 3>&-
wait "$qemu" 2>/dev/null

if [[ $status -ne 0 ]]; then
    say_where_the_log_is
    exit 1
fi
echo
echo "  BusyBox answered what was typed at it"

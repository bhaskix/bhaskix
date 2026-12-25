#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Every QEMU a script starts can be stopped, whatever state it is in.
#
# `timeout` sends `SIGTERM`, which QEMU answers by shutting down -- and QEMU
# 4.2.1 can deadlock doing it. On 2026-12-25 one did, in the release-keys lane:
# the firmware had answered, the lane asked it to stop, and the whole suite sat
# behind it for 38 minutes. `timeout -k 10` follows with `SIGKILL` ten seconds
# later, both at the limit and when the script itself kills the `timeout`.
#
# Usage: check-qemu-stops.sh [--self-test | file...]
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || exit 1

# A line that runs QEMU: the name, then an argument or a continuation. Prose
# and `command -v` name it without either. `exec` is a person's own machine --
# `make demo` -- with nobody waiting for it to end but them.
offenders() {
    grep -nHE '(^|[^-/[:alnum:]])qemu-system-x86_64 +(-[A-Za-z]|"\$|\\$)' "$@" \
        | grep -vE '^[^:]+:[0-9]+:[[:space:]]*(#|exec )' \
        | grep -vE 'timeout -k [0-9]+ +"?[^ ].* qemu-system-x86_64'
}

if [[ "${1:-}" == "--self-test" ]]; then
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    # shellcheck disable=SC2016 # the text of a script, not an expansion
    printf '%s\n' '# qemu-system-x86_64 -M q35, in prose' 'command -v qemu-system-x86_64 >/dev/null' \
        'timeout -k 10 "$TIMEOUT" qemu-system-x86_64 \' 'exec qemu-system-x86_64 \' > "$work/good.sh"
    # shellcheck disable=SC2016
    printf '%s\n' 'timeout "$TIMEOUT" qemu-system-x86_64 \' 'qemu-system-x86_64 -M q35 &' \
        '    timeout "$limit" qemu-system-x86_64 "$@" &' > "$work/bad.sh"
    if [[ -n "$(offenders "$work/good.sh")" ]] || [[ "$(offenders "$work/bad.sh" | wc -l)" -ne 3 ]]; then
        printf '  \033[1;31mFAIL\033[0m  check-qemu-stops cannot tell a QEMU that can be stopped from one that cannot\n'
        exit 1
    fi
    printf '  \033[1;32mok\033[0m    a QEMU started without a forced stop is refused, three ways\n'
    exit 0
fi

mapfile -t files < <(git ls-files 'tests/qemu/*.sh' 'tools/*.sh' | grep -vF 'tools/check-qemu-stops.sh')
found="$(offenders "${@:-${files[@]}}")"
if [[ -n "$found" ]]; then
    printf '  \033[1;31mFAIL\033[0m  a script starts a QEMU it may not be able to stop:\n%s\n' "$found"
    printf '        Start it with: timeout -k 10 "$TIMEOUT" qemu-system-x86_64\n'
    exit 1
fi
printf '  \033[1;32mok\033[0m    every QEMU a script starts is stopped by force if it will not stop when asked\n'

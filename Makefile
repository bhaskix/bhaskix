# SPDX-License-Identifier: Apache-2.0
#
# Bhaskix build system.
#
#   make            build the kernel and a bootable ISO
#   make run        boot it in QEMU (BIOS)
#   make run-uefi   boot it in QEMU (UEFI, via OVMF)
#   make test       everything CI runs: host tests, boot tests, and all gates
#
# Requires the toolchain installed by tools/setup-dev.sh.

SHELL := /bin/bash
.DEFAULT_GOAL := all

CARGO        ?= cargo
QEMU         ?= qemu-system-x86_64
PROFILE      ?= release
TARGET       := x86_64-unknown-none
HOST_TARGET  := x86_64-unknown-linux-gnu

KERNEL       := target/$(TARGET)/$(PROFILE)/bhaskix
ISO          := build/bhaskix.iso
ISO_ROOT     := build/iso_root
INITRD       := build/initrd.tar
# A second disk, for the block driver that runs in a domain. Its own device and
# its own image: two drivers on one device would be a disaster, and a domain
# driver reading the *kernel's* disk would not show that it had read anything
# the kernel did not hand it.
DOMAIN_DISK  := build/domain-disk.img
# RFC 0046 step 4. A disk on the *AHCI* controller, so `IDENTIFY DEVICE` and
# later `READ DMA EXT` have a subject that is not the boot CD -- q35 puts the
# CD on that controller too, and an ATAPI device aborts IDENTIFY DEVICE by
# specification. Its own file with its own first sector, so a read that returned
# the wrong disk's bytes is visible rather than plausible.
SATA_DISK    := build/sata-disk.img
# An image in the new on-disk format, carried *inside* the archive -- which is
# what makes RFC 0015 step 3's "beside the archive" literal. The machine mounts
# both and reads a file from each.
FS_IMAGE     := build/fs.img
MKFS         := target/$(HOST_TARGET)/release/mkfs
# The image assembler (RFC 0030 step 2): the initrd as a function of the
# package set. Built like mkfs -- a host binary behind a feature.
MKIMAGE      := target/$(HOST_TARGET)/release/mkimage
PACKAGES     := $(wildcard packages/*.manifest.in)
INITRD_DIR   := initrd
INITRD_ROOT  := build/initrd_root
LIMINE_DIR   := boot/limine/limine

# The ring 3 probe: a real program, built separately from the kernel and put
# into the initrd for the kernel to find, parse and load. It is not a workspace
# member — it needs its own code-generation settings, which a member cannot
# have (see user/probe/Cargo.toml).
PROBE_DIR    := user/probe
PROBE        := $(PROBE_DIR)/target/$(TARGET)/release/probe
# RFC 0059: the program a hosted `execve` loads off the filesystem. A Linux
# program, not a Bhaskix one -- it makes no Bhaskix system call and holds no
# capability, which is what makes what it prints evidence about the adapter.
HOSTED_DIR   := user/hosted
HOSTED       := $(HOSTED_DIR)/target/$(TARGET)/release/hosted
SHELL_DIR    := user/shell
VFSD_DIR     := user/vfsd
CONSOLED_DIR := user/consoled
BLKD_DIR     := user/blkd
AHCID_DIR    := user/ahcid
TPMD_DIR     := user/tpmd
NETD_DIR     := user/netd
IPD_DIR      := user/ipd
DHCPD_DIR    := user/dhcp
UDP6_DIR     := user/udp6
TCPD_DIR     := user/tcpd
LINUXD_DIR   := user/linuxd
TCPC_DIR     := user/tcpc
TRACED_DIR   := user/traced
AUDITD_DIR   := user/auditd
FSD_DIR      := user/fsd
SUP_DIR      := user/sup
# RFC 0030 step 3's demonstration payload: built like every user program,
# shipped as a .bpk rather than a line in the image.
HELLO_DIR    := user/hello
HELLO        := $(HELLO_DIR)/target/$(TARGET)/release/hello
HELLO_BPK    := build/hello.bpk
# RFC 0005 step 7: the Tier 0 corpus. A real static Go binary, carried into
# the image and loaded by the kernel's own ELF loader into a Linux-tagged
# domain. ~~Built with the toolchain on this machine~~ -- **built with the one
# pinned Go** since 2026-10-01 (RFC 0086 step 5): `tools/fetch-go.sh` fetches
# it into `build/toolchain` and checks its sha256, and the version is read from
# that script so it is written in one place. A machine that cannot fetch it
# still builds everything else, and the boot test says the corpus is absent
# rather than failing -- the posture this had when `go` was whatever was on
# the PATH, which gave the build host go 1.13.8 and CI go 1.24.13.
GO_VERSION   := $(shell sed -n 's/^VERSION=//p' tools/fetch-go.sh)
GO           := build/toolchain/go$(GO_VERSION)/bin/go
# Fetched inside each recipe that needs it, and quiet: a failure is the
# recipe's to report. `GOTOOLCHAIN=local` so `go` never fetches another
# toolchain on its own because a `go.mod` asked for one.
GO_FETCH     := tools/fetch-go.sh >/dev/null
GO_ENV       := GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64
GO_HELLO     := build/go-hello
# The L1 corpus: a real static BusyBox, the first program in this project's
# history that somebody else wrote, built by somebody else, for Linux. *Statically
# linked* -- a dynamic one would need the interpreter L2 is about, and would fail
# for that reason rather than for anything this adapter does. Absent is
# reported, not fatal, exactly as the Go corpus is.
#
# **Pinned since 2026-10-29** (`tools/fetch-busybox.sh`): Ubuntu's plain-amd64
# `busybox-static`, checked against its sha256. ~~Taken from the build machine
# if it has one~~ -- until CI's runner moved to 26.04, whose `/bin/busybox` is an
# x86-64-v3 build that trapped under Bhaskix at its first AVX instruction, and all
# six boot lanes went red (run 874) -- it runs since RFC 0094 step 4 enabled AVX
# (2026-10-31), on a CPU that has it, and `make test-busybox-v3` boots it; the
# corpus stays pinned to the plain build so every lane, `qemu64` included, runs
# one known binary. `BUSYBOX_SRC=/path` stages another static
# one instead; `BUSYBOX_SRC=` stages none, as the release does.
BUSYBOX_SRC  := pinned
BUSYBOX      := build/busybox
# **The Go corpus is out of the image unless asked for, and the reason is a
# hard ceiling rather than taste.** The root filesystem is read into *one
# contiguous allocation*, and the buddy allocator's `MAX_ORDER` of 10 caps that
# at four megabytes exactly (`MAX_ROOT_IMAGE`). The image was 3,980 KiB here and
# ~4,140 KiB on CI -- the same source, because the toolchains differ -- so on
# 2026-09-13 it crossed that ceiling there, the read was clamped in silence, and
# the lane failed as `vfs FAILED: a leading slash is accepted and means the same
# thing` about a file that had been in the dropped 44 KiB.
#
# **BusyBox was the first candidate and is the wrong one.** It is larger (2,121
# KiB against 788), but `boot-test.sh` asserts `hi from sh` on every lane with no
# skip arm -- that is RFC 0068's L1 proof, and taking it out silently retires it.
# The Go corpus has no gate of its own, so this is the member that can go without
# anything ceasing to be proven.
#
# `make iso GO_CORPUS_IN_IMAGE=1` puts it back.
GO_CORPUS_IN_IMAGE ?= 0
# **A stamp, because `make` cannot see a variable.** The image's *contents* now
# depend on `GO_CORPUS_IN_IMAGE`, and nothing in the dependency graph changes when
# it does -- so flipping it left `initrd.tar` untouched and handed the caller
# the previous build. The first version of this shipped that trap and the
# BusyBox lane caught it immediately, booting an image with no BusyBox in it
# and reporting that its shell never reached a prompt.
#
# The stamp records the value; the image depends on the stamp; changing the
# value rewrites the stamp and the image rebuilds. A silently wrong image is
# exactly what this whole change is about not doing.
GO_CORPUS_STAMP := build/.go-corpus-in-image
$(GO_CORPUS_STAMP): FORCE
	@mkdir -p $(dir $@)
	@printf '%s' '$(GO_CORPUS_IN_IMAGE)' | cmp -s - $@ 2>/dev/null || printf '%s' '$(GO_CORPUS_IN_IMAGE)' > $@
FORCE:
.PHONY: FORCE

# RFC 0086 step 5: **the motivating workload's server**, `corpus/httpd`, built
# with the pinned Go. 5.8 MB, so it is in no image unless asked: only the HTTP
# lane asks (`tests/qemu/http-test.sh`), and it builds its own ramdisk and ISO
# under its own names so the shared `build/initrd.tar` never carries it. The
# stamp is `GO_CORPUS_STAMP`'s, for the same reason.
HTTPD          := build/httpd
HTTPD_IN_IMAGE ?= 0
HTTPD_STAMP    := build/.httpd-in-image
$(HTTPD_STAMP): FORCE
	@mkdir -p $(dir $@)
	@printf '%s' '$(HTTPD_IN_IMAGE)' | cmp -s - $@ 2>/dev/null || printf '%s' '$(HTTPD_IN_IMAGE)' > $@
ifeq ($(HTTPD_IN_IMAGE),1)
HTTPD_DEP      := $(HTTPD)
HTTPD_FILE     := --file bin/httpd=$(HTTPD)
else
HTTPD_DEP      :=
HTTPD_FILE     :=
endif

ifeq ($(GO_CORPUS_IN_IMAGE),1)
GO_CORPUS_DEP   := $(GO_HELLO)
GO_CORPUS_FILE  := --file bin/go-hello=$(GO_HELLO)
else
GO_CORPUS_DEP   :=
GO_CORPUS_FILE  :=
endif
GREEDY_BPK   := build/greedy.bpk
DEEP_BPK     := build/deep.bpk
USER_SHELL   := $(SHELL_DIR)/target/$(TARGET)/release/shell
USER_SUP     := $(SUP_DIR)/target/$(TARGET)/release/sup
USER_VFSD    := $(VFSD_DIR)/target/$(TARGET)/release/vfsd
USER_CONSOLED := $(CONSOLED_DIR)/target/$(TARGET)/release/consoled
USER_BLKD    := $(BLKD_DIR)/target/$(TARGET)/release/blkd
USER_AHCID   := $(AHCID_DIR)/target/$(TARGET)/release/ahcid
USER_TPMD    := $(TPMD_DIR)/target/$(TARGET)/release/tpmd
USER_NETD    := $(NETD_DIR)/target/$(TARGET)/release/netd
USER_IPD     := $(IPD_DIR)/target/$(TARGET)/release/ipd
USER_DHCPD   := $(DHCPD_DIR)/target/$(TARGET)/release/dhcp
USER_UDP6    := $(UDP6_DIR)/target/$(TARGET)/release/udp6
USER_TCPD    := $(TCPD_DIR)/target/$(TARGET)/release/tcpd
USER_LINUXD  := $(LINUXD_DIR)/target/$(TARGET)/release/linuxd
USER_TCPC    := $(TCPC_DIR)/target/$(TARGET)/release/tcpc
USER_TRACED  := $(TRACED_DIR)/target/$(TARGET)/release/traced
USER_AUDITD  := $(AUDITD_DIR)/target/$(TARGET)/release/auditd
BOOTEFI_DIR  := boot/bhaskixboot
BOOTEFI      := $(BOOTEFI_DIR)/target/x86_64-unknown-uefi/release/bhaskixboot.efi
USER_FSD     := $(FSD_DIR)/target/$(TARGET)/release/fsd
# `RUSTFLAGS` in the environment *replaces* the workspace's `.cargo/config.toml`
# flags rather than adding to them, which is exactly what is wanted here: the
# kernel's PIC/kernel-code-model settings are wrong for a user program linked
# at a fixed low address.
PROBE_FLAGS  := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(PROBE_DIR)/link.ld
HOSTED_FLAGS := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(HOSTED_DIR)/link.ld
SHELL_FLAGS  := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(SHELL_DIR)/link.ld
VFSD_FLAGS   := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(VFSD_DIR)/link.ld
# The supervisor, which RFC 0017 question 2 asked for: same shape as the rest,
# its own linker script because it says where it goes.
SUP_FLAGS    := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(SUP_DIR)/link.ld
CONSOLED_FLAGS := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(CONSOLED_DIR)/link.ld
BLKD_FLAGS   := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(BLKD_DIR)/link.ld
AHCID_FLAGS  := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(AHCID_DIR)/link.ld
TPMD_FLAGS   := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(TPMD_DIR)/link.ld
NETD_FLAGS   := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(NETD_DIR)/link.ld
IPD_FLAGS    := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(IPD_DIR)/link.ld
DHCPD_FLAGS  := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(DHCPD_DIR)/link.ld
UDP6_FLAGS   := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(UDP6_DIR)/link.ld
TCPD_FLAGS   := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(TCPD_DIR)/link.ld
LINUXD_FLAGS := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(LINUXD_DIR)/link.ld
TCPC_FLAGS   := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(TCPC_DIR)/link.ld
TRACED_FLAGS := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(TRACED_DIR)/link.ld
AUDITD_FLAGS := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(AUDITD_DIR)/link.ld
FSD_FLAGS    := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(FSD_DIR)/link.ld

# 256 MiB is comfortably more than the kernel needs and small enough that the
# memory-map output stays readable.
QEMU_MEM     ?= 256M

# QEMU's default `qemu64` model predates x2APIC (2008) and SMEP, so it does not
# represent any machine Bhaskix targets. `max` exposes everything the host and
# TCG can offer, which is what a modern kernel should be developed against.
# Override to qemu64 to exercise the degraded no-x2APIC path.
QEMU_CPU     ?= max

# Kernel command line baked into the image. Used by the fault-injection tests
# to select which exception to trigger; empty for a normal boot.
CMDLINE      ?=

# The kernel command line is baked into the ISO, so the ISO has to depend on
# it. It did not, and the consequence was quiet: `make iso CMDLINE=...` with an
# unchanged kernel left the *previous* image in place, so every fault-injection
# case after the first booted the case before it. Different subsets failed on
# different runs, which reads as flakiness rather than as a stale artefact.
#
# The stamp is rewritten only when the value actually changes, so this forces a
# rebuild exactly when it should and never otherwise.
CMDLINE_STAMP := build/.cmdline
# The initial ramdisk, attached as a disk as well as loaded as a module. The
# same bytes in both places is deliberate: a test that reads the disk knows
# exactly what must come back, because the kernel already parsed it from
# somewhere else.
#
# `readonly=on` is not decoration. The kernel only reads this image, and QEMU's
# default is an *exclusive write lock* on the file — so two runs that overlap
# by a second, which is every `make test` on a loaded machine, fight over it
# and the loser starts with no disk. Read-only takes a shared lock instead.
QEMU_DISK    := -drive file=$(INITRD),format=raw,if=none,id=disk0,readonly=on \
                -device virtio-blk-pci,drive=disk0

QEMU_COMMON  := -M q35 -cpu $(QEMU_CPU) -m $(QEMU_MEM) -no-reboot -no-shutdown $(QEMU_DISK)

# OVMF ships as a CODE/VARS pair that must be size-matched -- a 4 MB CODE with
# a 2 MB VARS is rejected by the firmware, not by QEMU. Selected as a pair for
# the same reason tests/qemu/boot-test.sh does: searching independently finds a
# CODE on distributions that ship only the 4 MB layout, finds no VARS, and
# hands QEMU a nonexistent file.
OVMF_DIR     := $(dir $(firstword $(wildcard /usr/share/OVMF/OVMF_CODE_4M.fd \
                                             /usr/share/OVMF/OVMF_CODE.fd \
                                             /usr/share/edk2/ovmf/OVMF_CODE.fd)))
OVMF_SUFFIX  := $(if $(wildcard /usr/share/OVMF/OVMF_CODE_4M.fd),_4M,)
OVMF_CODE    := $(firstword $(wildcard $(OVMF_DIR)OVMF_CODE$(OVMF_SUFFIX).fd))
OVMF_VARS    := $(firstword $(wildcard $(OVMF_DIR)OVMF_VARS$(OVMF_SUFFIX).fd))

.PHONY: FORCE all kernel iso demo demo-fresh test-busybox-v3 check-fpstate-hw run run-uefi release-dist release-finish ceremony-kit progress test test-host test-boot test-boot-uefi test-boot-uefi-qemu64 test-boot-iommu test-keyboard \
        test-boot-iommu-off test-boot-qemu64 test-boot-native test-boot-native-full test-boot-native-tpm \
        test-boot-native-tpm-tis test-boot-secureboot test-release-keys test-ahci-foreign test-disk-keeps test-audit-stall test-boot-slots test-boot-rollback test-placements mkfs bootsign audit-verify test-shell test-faults test-usb-keyboard test-lacp test-bond test-http fmt clippy gates hooks clean distclean help

all: iso

# --- build ---------------------------------------------------------------

kernel:
	$(CARGO) build --profile $(PROFILE) --target $(TARGET)

iso: $(ISO)

# Eight sectors, with something in the first that only this disk has. The
# domain driver reads sector 0 and reports what it found, and the kernel asks
# the block *service* for the same sector and compares -- so a driver that
# returned zeroes, or the other disk's bytes, is visible rather than plausible.
# Eight rather than one because a device with a single sector has no sector a
# test can be wrong about.
$(MKFS): $(wildcard fs/src/*.rs) $(wildcard fs/src/bin/*.rs) fs/Cargo.toml
	$(CARGO) build --release --target $(HOST_TARGET) -p bhaskix-fs --features tool
	@echo "built $@"

$(MKIMAGE): $(wildcard pkg/src/*.rs) $(wildcard pkg/src/bin/*.rs) pkg/Cargo.toml
	$(CARGO) build --release --target $(HOST_TARGET) -p bhaskix-pkg --features tool
	@echo "built $@"

# The audit log's host verifier, RFC 0101 step 3: recomputes every chain under
# a kept disk image's `/audit` and names the first entry that breaks one.
AUDIT_VERIFY := target/$(HOST_TARGET)/release/audit-verify
audit-verify:
	$(CARGO) build --release --target $(HOST_TARGET) -p bhaskix-auditlog --features tool --bin audit-verify
	@echo "built $(AUDIT_VERIFY)"

# The boot signer, RFC 0091 step 2: `bootsign keygen`, `sign` and `show`. A host
# program behind `bhaskix-bootsig`'s `tool` feature, for mkimage's reason, and
# so the loader, which links the crate without it, never carries the signer.
BOOTSIGN     := target/$(HOST_TARGET)/release/bootsign
bootsign:
	$(CARGO) build --release --target $(HOST_TARGET) -p bhaskix-bootsig --features tool --bin bootsign
	@echo "built $(BOOTSIGN)"

# The image, with one file whose contents nothing else on the machine has. A
# format that reads back its own zeroes would look identical to one that works.
$(FS_IMAGE): $(MKFS) $(INITRD_DIR)/etc/hostname
	@mkdir -p $(dir $@)
	@printf 'a file in a filesystem this kernel defined\n' > build/fs-greeting.txt
	@printf 'only reachable through the subdirectory\n' > build/fs-inner.txt
	@./$(MKFS) $@ 32 greeting=build/fs-greeting.txt hostname=$(INITRD_DIR)/etc/hostname \
	    sub/inner=build/fs-inner.txt

# 256 KiB, where it used to be one page. Large enough to hold a filesystem in
# this kernel's own format, which is what RFC 0016 step 3 needs: until now the
# journal has only ever been exercised against an array in memory, and a disk
# with room for one block could not change that.
#
# Regenerated by the test scripts before every run, because the disk is now
# *written to*. A fixture a test mutates is a fixture whose next run starts
# somewhere nobody chose.
$(DOMAIN_DISK):
	@mkdir -p $(dir $@)
	@printf 'BHASKIX-DOMAIN-DISK-SECTOR-0' > $@
# 4 MiB since 2026-09-04, 1 MiB since 2026-09-01, 256 KiB before. RFC 0065 let
# a file exceed ten blocks, and RFC 0064's gate needs a program larger than the
# loader's 64 KiB window to mean anything -- `bin/hosted` is 109,760 bytes. On
# the 256 KiB disk that program and a package install did not both fit, and the
# install failed with `no space` rather than anything about itself. The disk
# is a fixture, so its size is a test's business and not a design limit.
#
# **4 MiB is RFC 0068 step 1**: BusyBox is 2,172,376 bytes and did not fit in
# 1 MiB, which was the one number stopping a hosted `sh` from running a command.
# The rest of the margin is the filesystem's own metadata and the room a package
# install needs, which is the same reason the last raise left one.
#
# Costs little on a boot that does not stage BusyBox: the kernel writes only
# the filesystem's metadata (thirteen blocks of a thousand, RFC 0069 -- this
# said "a fixed 128 blocks" until 2026-10-30), and `dd` writes sparse zeroes.
#
# **The marker is what lets a boot format this disk at all** (RFC 0095). A disk
# carrying it is formatted on its first boot and kept on every boot after; a
# disk carrying neither it nor this system's filesystem is never written.
	@dd if=/dev/zero bs=1 count=4194276 >> $@ 2>/dev/null
	@echo "built $@"

# The AHCI disk. Same size and shape as the domain disk and a **different first
# sector**, which is the whole point: step 5 reads sector zero through the AHCI
# driver, and a gate that accepted either disk's bytes would pass a driver that
# read the wrong device.
$(SATA_DISK):
	@mkdir -p $(dir $@)
	@printf 'BHASKIX-SATA-DISK-SECTOR-0' > $@
	@dd if=/dev/zero bs=1 count=262118 >> $@ 2>/dev/null
	@echo "built $@"

# Depends on the phony `kernel` target directly, so the image is rebuilt every
# time rather than when make believes the ELF changed. Regenerating costs under
# a second; testing a stale image costs an afternoon of chasing a bug that was
# already fixed. In kernel work that trade is not close.
$(CMDLINE_STAMP): FORCE
	@mkdir -p $(dir $@)
	@printf '%s\n' '$(CMDLINE)' | cmp -s - $@ || printf '%s\n' '$(CMDLINE)' > $@

FORCE:

# The initial ramdisk. `ustar` explicitly rather than whatever the local tar
# defaults to: GNU tar emits its own extensions for long names and large
# files, and the kernel's parser implements the documented format rather than
# one vendor's superset. Sorted, so the archive is byte-identical for the same
# inputs and a rebuild does not change the image for no reason.
# RFC 0030 step 2: the image is a function of the package set. The cp list
# that lived here through fourteen programs retired on 2026-08-18; each
# program's payload path and its authority now live in packages/*.manifest.in,
# and mkimage stages, hashes, verifies with the machine's own parsers, and
# drives the same tar flags this rule always trusted. Assembled twice and
# byte-compared every build: determinism is a gate, not a hope.
$(INITRD): $(MKIMAGE) $(shell find $(INITRD_DIR) packages -type f 2>/dev/null | sort) $(PROBE) $(USER_SHELL) $(USER_VFSD) $(USER_CONSOLED) $(USER_BLKD) $(USER_AHCID) $(USER_TPMD) $(USER_NETD) $(USER_IPD) $(USER_DHCPD) $(USER_UDP6) $(USER_TCPD) $(USER_LINUXD) $(USER_TCPC) $(USER_TRACED) $(USER_AUDITD) $(USER_FSD) $(USER_SUP) $(FS_IMAGE) $(HELLO_BPK) $(GREEDY_BPK) $(DEEP_BPK) $(BUSYBOX) $(GO_CORPUS_DEP) $(HOSTED) $(GO_CORPUS_STAMP) $(HTTPD_DEP) $(HTTPD_STAMP)
	@mkdir -p $(dir $@)
	./$(MKIMAGE) $@ $(INITRD_ROOT) --root . --static $(INITRD_DIR) \
	    --file fs.img=$(FS_IMAGE) \
	    --file hello.bpk=$(HELLO_BPK) \
	    --file greedy.bpk=$(GREEDY_BPK) \
	    --file deep.bpk=$(DEEP_BPK) \
	    $(GO_CORPUS_FILE) \
	    $(HTTPD_FILE) \
	    --file bin/hosted=$(HOSTED) \
	    --file bin/busybox=$(BUSYBOX) \
	    \
	    $(foreach manifest,$(PACKAGES),--package $(manifest))
	./$(MKIMAGE) $@.again $(INITRD_ROOT).again --root . --static $(INITRD_DIR) \
	    --file fs.img=$(FS_IMAGE) \
	    --file hello.bpk=$(HELLO_BPK) \
	    --file greedy.bpk=$(GREEDY_BPK) \
	    --file deep.bpk=$(DEEP_BPK) \
	    $(GO_CORPUS_FILE) \
	    $(HTTPD_FILE) \
	    --file bin/hosted=$(HOSTED) \
	    --file bin/busybox=$(BUSYBOX) \
	    $(foreach manifest,$(PACKAGES),--package $(manifest))
	cmp $@ $@.again
	@rm -rf $@.again $(INITRD_ROOT).again
	@echo "built $@ ($$(stat -c%s $@) bytes, byte-identical twice)"

# Built through a staging directory rather than into `initrd/`, so that a
# compiled artefact never lands in a source tree that is under version control.
$(HOSTED): $(HOSTED_DIR)/src/main.rs $(HOSTED_DIR)/link.ld $(HOSTED_DIR)/Cargo.toml
	cd $(HOSTED_DIR) && RUSTFLAGS="$(HOSTED_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)

$(PROBE): $(PROBE_DIR)/src/main.rs $(PROBE_DIR)/link.ld $(PROBE_DIR)/Cargo.toml
	cd $(PROBE_DIR) && RUSTFLAGS="$(PROBE_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

# The user-mode shell. Depends on the ABI crate as well as its own source: the
# ABI is compiled into both sides of the boundary, so a change there changes
# the program as surely as a change here.
$(USER_SHELL): $(SHELL_DIR)/src/main.rs $(SHELL_DIR)/link.ld $(SHELL_DIR)/Cargo.toml \
               $(wildcard abi/src/*.rs) $(wildcard pkg/src/*.rs)
	cd $(SHELL_DIR) && RUSTFLAGS="$(SHELL_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

$(USER_SUP): $(SUP_DIR)/src/main.rs $(SUP_DIR)/link.ld $(SUP_DIR)/Cargo.toml \
             $(wildcard abi/src/*.rs)
	cd $(SUP_DIR) && RUSTFLAGS="$(SUP_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

HELLO_FLAGS := -C relocation-model=static -C code-model=small \
                -C link-arg=-T$(CURDIR)/$(HELLO_DIR)/link.ld
$(HELLO): $(HELLO_DIR)/src/main.rs $(HELLO_DIR)/link.ld $(HELLO_DIR)/Cargo.toml \
             $(wildcard abi/src/*.rs)
	cd $(HELLO_DIR) && RUSTFLAGS="$(HELLO_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

# The Go corpus program. `-ldflags -s -w` strips it: the loader does not
# read symbols and the image does not need 400 KiB of them.
# The BusyBox corpus, copied rather than built: this is deliberately somebody
# else's binary, unmodified, so that what it asks for is not a thing this
# project chose.
#
# The fetch script is a prerequisite so that moving the pin re-stages, and a
# tree holding a copy from before the pin re-stages once.
$(BUSYBOX): tools/fetch-busybox.sh
	@mkdir -p $(dir $@)
	@src="$(BUSYBOX_SRC)"; \
	if [ "$$src" = pinned ]; then \
	    src="$$(tools/fetch-busybox.sh)" || src=; \
	fi; \
	if [ -n "$$src" ]; then \
	    cp "$$src" $@ && echo "staged $@ from $$src ($$(stat -c%s $@) bytes)"; \
	else \
	    : > $@; \
	    echo "no static busybox staged: $@ left empty, the corpus gate will say so"; \
	fi

$(GO_HELLO): corpus/hello.go tools/fetch-go.sh
	@mkdir -p $(dir $@)
	@if $(GO_FETCH); then \
	    $(GO_ENV) $(GO) build -ldflags '-s -w' \
	        -o $@ corpus/hello.go && echo "built $@ ($$(stat -c%s $@) bytes, $$($(GO) env GOVERSION))"; \
	else \
	    : > $@; \
	    echo "no go toolchain: $@ left empty, the corpus gate will say so"; \
	fi

# **Refused rather than left empty**, unlike the Go corpus above: nothing
# builds this except a lane that is about to run it, and an empty `bin/httpd`
# would reach the kernel as a program that made no calls.
$(HTTPD): corpus/httpd/main.go corpus/httpd/go.mod tools/fetch-go.sh
	@mkdir -p $(dir $@)
	@$(GO_FETCH) || { echo "no pinned Go toolchain: $@ cannot be built (tools/fetch-go.sh)"; exit 1; }
	cd corpus/httpd && $(GO_ENV) $(CURDIR)/$(GO) build -trimpath -ldflags '-s -w' \
	    -o $(CURDIR)/$@ .
	@echo "built $@ ($$(stat -c%s $@) bytes, $$($(GO) env GOVERSION))"

# The demonstration package, emitted and verified by the same tool and the
# same parsers the installer uses.
$(HELLO_BPK): $(MKIMAGE) $(HELLO) packages/demo/hello.manifest.in
	./$(MKIMAGE) --bpk $@ build/bpk_stage --root . \
	    --package packages/demo/hello.manifest.in

# The over-asker, RFC 0030 step 4: the same binary under a manifest that
# asks for more than the shell holds, so the refusal can be gated.
$(GREEDY_BPK): $(MKIMAGE) $(HELLO) packages/demo/greedy.manifest.in
	./$(MKIMAGE) --bpk $@ build/bpk_stage_greedy --root . \
	    --package packages/demo/greedy.manifest.in

# The install that cannot finish (TRACKER section 3, 2026-11-06): verified
# whole, and its one payload three components deep, which the shell's
# installer refuses only after the package's directory exists -- so a torn
# install, and what each `pkg` command says about it, is a gate.
$(DEEP_BPK): $(MKIMAGE) $(HELLO) packages/demo/deep.manifest.in
	./$(MKIMAGE) --bpk $@ build/bpk_stage_deep --root . \
	    --package packages/demo/deep.manifest.in

# The filesystem service as a program, for the domain placement. Rebuilt when
# the service crate changes too: the same crate is compiled into the kernel for
# the nucleus placement, and the two must be the same code or the claim this
# program exists to make is not being made.
$(USER_VFSD): $(VFSD_DIR)/src/main.rs $(VFSD_DIR)/link.ld $(VFSD_DIR)/Cargo.toml \
              $(wildcard abi/src/*.rs) $(wildcard services/vfs/src/*.rs) \
              $(wildcard service/src/*.rs) $(wildcard service-domain/src/*.rs)
	cd $(VFSD_DIR) && RUSTFLAGS="$(VFSD_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

# The console service as a program, for the domain placement.
$(USER_CONSOLED): $(CONSOLED_DIR)/src/main.rs $(CONSOLED_DIR)/link.ld $(CONSOLED_DIR)/Cargo.toml \
              $(wildcard abi/src/*.rs) $(wildcard services/console/src/*.rs) \
              $(wildcard service/src/*.rs) $(wildcard service-domain/src/*.rs)
	cd $(CONSOLED_DIR) && RUSTFLAGS="$(CONSOLED_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

# The block driver as a program. It shares no code with the kernel's driver --
# only the specification -- so its dependencies are the ABI and nothing else.
$(USER_BLKD): $(BLKD_DIR)/src/main.rs $(BLKD_DIR)/link.ld $(BLKD_DIR)/Cargo.toml \
              $(wildcard abi/src/*.rs) $(wildcard device/src/*.rs)
	cd $(BLKD_DIR) && RUSTFLAGS="$(BLKD_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

# The AHCI driver as a program. RFC 0046 step 3b, and the one user program here
# that **does** share a crate with the kernel -- `bhaskix-ahci`, which holds the
# register arithmetic and the bring-up order. Deliberately: a user crate is its
# own workspace and so outside `cargo test --workspace`, and logic written in
# `bin/ahcid` would have no host test at all.
$(USER_AHCID): $(AHCID_DIR)/src/main.rs $(AHCID_DIR)/link.ld $(AHCID_DIR)/Cargo.toml \
               $(wildcard abi/src/*.rs) $(wildcard ahci/src/*.rs)
	cd $(AHCID_DIR) && RUSTFLAGS="$(AHCID_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

# The TPM 2.0 service as a program, RFC 0089 step 5c -- `bin/ahcid`'s shape:
# the command bytes, the response parser and the CRB order live in
# `bhaskix-tpm`, which the host tests reach, and this is the register access.
$(USER_TPMD): $(TPMD_DIR)/src/main.rs $(TPMD_DIR)/link.ld $(TPMD_DIR)/Cargo.toml \
              $(wildcard abi/src/*.rs) $(wildcard tpm/src/*.rs) $(wildcard tcglog/src/*.rs) \
              $(wildcard pkg/src/*.rs) $(wildcard ustar/src/*.rs)
	cd $(TPMD_DIR) && RUSTFLAGS="$(TPMD_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

# The network driver as a program. RFC 0018 step 2. Like the block driver it
# shares no code with anything in the kernel -- and unlike it, there is no
# kernel driver for this device class at all. It does not depend on
# `bhaskix-net`: the parsers live in the domain that has no device.
$(USER_NETD): $(NETD_DIR)/src/main.rs $(NETD_DIR)/link.ld $(NETD_DIR)/Cargo.toml \
              $(wildcard abi/src/*.rs) $(wildcard device/src/*.rs) \
              $(wildcard i40e/src/*.rs)
	cd $(NETD_DIR) && RUSTFLAGS="$(NETD_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

# The protocol service. RFC 0018 step 3. It depends on the ABI alone -- there
# is no device to drive and, at this step, no protocol to parse.
$(USER_IPD): $(IPD_DIR)/src/main.rs $(IPD_DIR)/link.ld $(IPD_DIR)/Cargo.toml \
             $(wildcard abi/src/*.rs) $(wildcard net/src/*.rs)
	cd $(IPD_DIR) && RUSTFLAGS="$(IPD_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

# The DHCP client. RFC 0018 step 6, and a program rather than a shell command
# because it needs a socket and a page and should hold a socket and a page.
$(USER_DHCPD): $(DHCPD_DIR)/src/main.rs $(DHCPD_DIR)/link.ld $(DHCPD_DIR)/Cargo.toml \
               $(wildcard abi/src/*.rs) $(wildcard net/src/*.rs) $(wildcard sock/src/*.rs)
	cd $(DHCPD_DIR) && RUSTFLAGS="$(DHCPD_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

# RFC 0029 step 4's live proof: one v6 datagram to loopback and back,
# through the socket capabilities and nothing else.
$(USER_UDP6): $(UDP6_DIR)/src/main.rs $(UDP6_DIR)/link.ld $(UDP6_DIR)/Cargo.toml \
               $(wildcard abi/src/*.rs) $(wildcard sock/src/*.rs)
	cd $(UDP6_DIR) && RUSTFLAGS="$(UDP6_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

# The TCP service. RFC 0020 step 4: a third network domain, holding two rings
# to ipd, an endpoint, a timer, and no device. It depends on `bhaskix-rand`
# as well as the protocol code, because the initial sequence number's secret
# is drawn at start -- and on a machine that cannot supply one it refuses to
# serve, which is RFC 0021's policy with this program as the caller.
$(USER_TCPD): $(TCPD_DIR)/src/main.rs $(TCPD_DIR)/link.ld $(TCPD_DIR)/Cargo.toml \
              $(wildcard abi/src/*.rs) $(wildcard net/src/*.rs) $(wildcard net/src/tcp/*.rs) \
              $(wildcard rand/src/*.rs)
	cd $(TCPD_DIR) && RUSTFLAGS="$(TCPD_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

# The Linux personality, in a domain of its own -- RFC 0032 step 3. It depends
# on `personality/` as well as the ABI, because the half of the translation
# that needs no machine was kept in that crate while the rest of it was in the
# kernel, and this is what that separation was for: the move changes where the
# code runs and not what it says.
# Every source file, not `main.rs` alone: until 2026-09-30 a change to
# `stream.rs` alone rebuilt nothing, and a boot tested the previous adapter.
$(USER_LINUXD): $(wildcard $(LINUXD_DIR)/src/*.rs) $(LINUXD_DIR)/link.ld $(LINUXD_DIR)/Cargo.toml \
              $(wildcard abi/src/*.rs) $(wildcard personality/src/*.rs) \
              $(wildcard elf/src/*.rs) $(wildcard rand/src/*.rs) $(wildcard sock/src/*.rs)
	cd $(LINUXD_DIR) && RUSTFLAGS="$(LINUXD_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

# The TCP demonstration client -- the first program to open a connection the
# way every program will: rings it owns, handed across CONNECT (RFC 0022
# step 4). Only the ABI: what it demonstrates is the exchange, and an
# exchange that needed protocol code on the client side would be the wrong
# exchange.
$(USER_TCPC): $(TCPC_DIR)/src/main.rs $(TCPC_DIR)/link.ld $(TCPC_DIR)/Cargo.toml \
              $(wildcard abi/src/*.rs) $(wildcard sock/src/*.rs)
	cd $(TCPC_DIR) && RUSTFLAGS="$(TCPC_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"


# The telemetry reader -- RFC 0026 steps 3 and 4. The ABI for the calls, and
# the telemetry crate for everything about the bytes: the same registry the
# kernel hashed into the ring headers, so a mismatched build refuses to
# decode instead of misreading structurally.
$(USER_TRACED): $(TRACED_DIR)/src/main.rs $(TRACED_DIR)/link.ld $(TRACED_DIR)/Cargo.toml \
              $(wildcard abi/src/*.rs) $(wildcard telemetry/src/*.rs)
	cd $(TRACED_DIR) && RUSTFLAGS="$(TRACED_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

# The audit log's reader -- RFC 0101 step 2. The ring's layout from the
# telemetry crate the kernel writes it through, and the chain from
# `bhaskix-auditlog`, the one the host verifier recomputes.
$(USER_AUDITD): $(AUDITD_DIR)/src/main.rs $(AUDITD_DIR)/link.ld $(AUDITD_DIR)/Cargo.toml \
              $(wildcard abi/src/*.rs) $(wildcard telemetry/src/*.rs) \
              $(wildcard auditlog/src/*.rs) $(wildcard sha256/src/*.rs)
	cd $(AUDITD_DIR) && RUSTFLAGS="$(AUDITD_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"


# The native UEFI loader -- RFC 0028 step 1. Its own target and its own
# linker convention (PE, efi_main), so its own cargo invocation; no RUSTFLAGS
# because the uefi target's defaults are the convention.
#
# **Every source it is built from, not just `main.rs`** (2026-10-08). This rule
# was written when the loader was one file, and kept naming only that file
# after it grew four modules and four path dependencies -- so a change to
# `serial.rs`, or to the ELF parser it shares with the kernel, left `make`
# booting the previous loader. Found when a new gate failed against a binary
# older than the source it was testing. CI builds from nothing and was never
# affected; a local `make test` could be.
$(BOOTEFI): $(wildcard $(BOOTEFI_DIR)/src/*.rs) $(BOOTEFI_DIR)/Cargo.toml \
            $(wildcard boot/handoff/src/*.rs) $(wildcard elf/src/*.rs) \
            $(wildcard rand/src/*.rs) $(wildcard tcglog/src/*.rs) \
            $(wildcard bootsig/src/*.rs) $(wildcard bootsig/src/*/*.rs) $(wildcard sha256/src/*.rs) \
            $(wildcard slotdisk/src/*.rs) \
            $(BOOTEFI_DIR)/build.rs tests/keys/bootsig-TEST-KEY.public
	cd $(BOOTEFI_DIR) && $(CARGO) build --release --target x86_64-unknown-uefi
	@echo "built $@"

# The filesystem as a program. It depends on `fs/` as well as the ABI, because
# unlike the block driver this *is* the same code the kernel runs -- so a
# change to the format rebuilds both, and the two can never be reading
# different filesystems.
$(USER_FSD): $(FSD_DIR)/src/main.rs $(FSD_DIR)/link.ld $(FSD_DIR)/Cargo.toml \
             $(wildcard abi/src/*.rs) $(wildcard fs/src/*.rs)
	cd $(FSD_DIR) && RUSTFLAGS="$(FSD_FLAGS)" \
	    $(CARGO) build --release --target $(TARGET)
	@echo "built $@"

$(ISO): kernel boot/limine.conf $(CMDLINE_STAMP) $(INITRD) $(DOMAIN_DISK) $(SATA_DISK) | $(LIMINE_DIR)
	@rm -rf $(ISO_ROOT)
	@mkdir -p $(ISO_ROOT)/boot/limine $(ISO_ROOT)/EFI/BOOT
	cp $(KERNEL) $(ISO_ROOT)/boot/bhaskix
	cp $(INITRD) $(ISO_ROOT)/boot/initrd.tar
	sed 's|^    cmdline:.*|    cmdline: $(CMDLINE)|' boot/limine.conf \
	    > $(ISO_ROOT)/boot/limine/limine.conf
	cp $(LIMINE_DIR)/limine-bios.sys \
	   $(LIMINE_DIR)/limine-bios-cd.bin \
	   $(LIMINE_DIR)/limine-uefi-cd.bin $(ISO_ROOT)/boot/limine/
	cp $(LIMINE_DIR)/BOOTX64.EFI $(LIMINE_DIR)/BOOTIA32.EFI $(ISO_ROOT)/EFI/BOOT/
	xorriso -as mkisofs -quiet \
	    -b boot/limine/limine-bios-cd.bin \
	    -no-emul-boot -boot-load-size 4 -boot-info-table \
	    --efi-boot boot/limine/limine-uefi-cd.bin \
	    -efi-boot-part --efi-boot-image --protective-msdos-label \
	    $(ISO_ROOT) -o $@
	$(LIMINE_DIR)/limine bios-install $@ 2>/dev/null
	@echo "built $@"

$(LIMINE_DIR):
	@echo "Limine is missing. Run tools/setup-dev.sh" >&2; exit 1

# --- release -------------------------------------------------------------

# A release's files, built and checked in dist/ (docs/release-checklist.md):
# the ISO with the Go server in and BusyBox out, the native loader, Go's licence,
# and SHA256SUMS over the two binaries. `.github/workflows/release.yml` runs it on
# a pushed tag; run it here to rehearse. With TAG, the tag must name the version
# both Cargo.toml files carry.
#
# **Both BusyBox variables, not one**: `$(BUSYBOX)`'s rule has no prerequisites,
# so in a tree that already holds a copy, emptying BUSYBOX_SRC alone changes
# nothing and the old binary ships. The script reads the ISO back and refuses
# one that carries it.
RELEASE_ISO  := build/release.iso
# **The release's loader is its own build** (RFC 0091 step 5), never the
# lanes' `$(BOOTEFI)`: those trust the published test key, and building the
# release's keys into the same file would leave the lanes booting the wrong one.
# `none` -- no key -- is the preview's, the project lead's decision of
# 2026-10-29; a release with keys names their public files here (step 6).
# `tools/release-dist.sh` refuses any loader holding the test key.
RELEASE_BOOT_KEYS  ?= none
RELEASE_LOADER_DIR := build/release-loader
RELEASE_LOADER     := $(RELEASE_LOADER_DIR)/x86_64-unknown-uefi/release/bhaskixboot.efi
release-dist:
	$(MAKE) iso HTTPD_IN_IMAGE=1 BUSYBOX_SRC= BUSYBOX=build/no-busybox CMDLINE= \
	    INITRD=build/initrd-release.tar INITRD_ROOT=build/initrd_root_release \
	    ISO=$(RELEASE_ISO) ISO_ROOT=build/iso_root_release
	cd $(BOOTEFI_DIR) && BHASKIX_BOOT_KEYS=$(RELEASE_BOOT_KEYS) \
	    CARGO_TARGET_DIR=$(CURDIR)/$(RELEASE_LOADER_DIR) \
	    $(CARGO) build --release --target x86_64-unknown-uefi
	RELEASE_BOOT_KEYS=$(RELEASE_BOOT_KEYS) \
	    tools/release-dist.sh $(RELEASE_ISO) $(RELEASE_LOADER) build/toolchain/go$(GO_VERSION)/LICENSE dist $(TAG)

# **What the offline machine signed, taken back and checked** (RFC 0091 step
# 6). `make release-dist` with release keys writes dist/to-sign/; the lead signs
# it with `tools/release-keys.sh sign` (docs/release-keys.md) and brings SIGNED
# back. This verifies both signatures against the committed public halves in
# boot/keys/, checks the signed loader is the one built here, and assembles.
# The removable medium for that ceremony: bootsign, the script, the procedure,
# and the one package a fresh Ubuntu 26.04 LTS install lacks, pinned.
ceremony-kit: bootsign
	tools/ceremony-kit.sh $(or $(KIT),build/ceremony-kit)

release-finish: bootsign
	@[ -n "$(SIGNED)" ] || { echo "release-finish: SIGNED=DIR names what tools/release-keys.sh sign wrote"; exit 2; }
	tools/release-finish.sh dist $(SIGNED) $(or $(RELEASE_PUBLIC),boot/keys)

# --- run -----------------------------------------------------------------

# The front door: boots the machine the gates run against and hands you its
# shell. `run` below is a *bare* machine -- one read-only disk, no network, no
# IOMMU -- which boots faster and can do almost nothing, so it is not what a
# newcomer should meet first.
demo: $(ISO)
	@tools/demo.sh

# The demo keeps its writable disk from one run to the next (RFC 0095); this
# one starts from a new disk, as every demo did until 2026-10-30.
demo-fresh: $(ISO)
	@DEMO_FRESH=1 tools/demo.sh

run: $(ISO)
	$(QEMU) $(QEMU_COMMON) -cdrom $(ISO) -boot d -serial stdio

run-uefi: $(ISO)
	@test -n "$(OVMF_CODE)" -a -n "$(OVMF_VARS)" || \
	    { echo "no complete OVMF CODE/VARS pair; install the 'ovmf' package" >&2; exit 1; }
	@echo "firmware: $(notdir $(OVMF_CODE)) + $(notdir $(OVMF_VARS))"
	@mkdir -p build
	@cp $(OVMF_VARS) build/OVMF_VARS.fd
	$(QEMU) $(QEMU_COMMON) \
	    -drive if=pflash,unit=0,format=raw,readonly=on,file=$(OVMF_CODE) \
	    -drive if=pflash,unit=1,format=raw,file=build/OVMF_VARS.fd \
	    -cdrom $(ISO) -boot d -serial stdio

# --- test ----------------------------------------------------------------

# Everything CI runs. Ordered cheapest-first so a trivial mistake fails in
# seconds rather than after a QEMU boot.
# **Serial, and it must stay serial until the image stops being shared.**
#
# `make -j4 test` looks obviously right -- the lanes were given per-lane ports on
# 2026-08-31 precisely so they could run together -- and it fails in 140 seconds
# with `the machine did not finish booting within 120s (gave up after 0.255s)`,
# which is not a timeout but a boot from an image being rewritten underneath it.
# The log shows `xorriso` running while another lane boots.
#
# The ports were necessary and are not sufficient. `test-placements` runs
# `$(MAKE) iso` **four times**, once per placement pair, rebuilding
# `build/bhaskix.iso` in place and booting from it; `test-busybox` does the same
# with a different command line and puts the image back afterwards. Under `-j`
# those rebuilds race every other lane's boot.
#
# **Four of those targets were given their own image on 2026-09-02** --
# `test-placements`, `test-busybox`, `boot-test.sh iommu-off` and
# `shell-test.sh` -- which removes the fragile half of the pattern regardless of
# `-j`: each built the shared image with its own command line and *put it back
# afterwards*, so a lane that died in between left a command line no other lane
# wanted. There is nothing to put back now.
#
# **And the second reason it was not parallel-safe was already written down in
# `devices.sh`, which said so better than the guess it replaced.** That file
# records the exact signature: "Two harnesses booting at once both open this
# file, the second is refused, and the failure arrives as `the machine did not
# finish booting` 0.25 s in -- which reads as a hung kernel and is a held file."
# QEMU takes a write lock on a drive, the disk copies are named for the lane,
# and `BHASKIX_LANE` defaults to the *mode* -- so `test-placements`, which runs
# `boot-test.sh bios`, collided with `test-boot`, which is also `bios`. That
# file's own comment says it: "Two runs of the same mode still collide."
#
# So `test-placements` names its lane, and the earlier diagnosis -- that the
# recursive `$(MAKE) iso` was rewriting shared artifacts under a running lane --
# was a guess from seeing `xorriso` in the log. Isolating the image was still
# worth doing for its own reasons; it was not what blocked `-j`.
#
# **With both fixed, the host is what blocks it here.** `-j4` and `-j2` both
# reach a genuine `gave up after 120.1s` -- a real timeout, not the 0.25 s lock
# signature -- because a lane wants four vCPUs and this machine has eight cores.
# Two lanes plus the host's own work is enough to push a boot past its budget.
# That is a property of the machine rather than of the suite: somewhere with
# more cores may manage `-j2`, and the fixtures no longer stand in the way.
# Measured 2026-09-02: serial 590 s, `-j2` failed at 460 s, `-j4` at 341 s.
#
# **`QEMU_SMP=8 make test` is the knob for hunting a concurrency defect**, and it
# is what found two of them on 2026-09-02. Every lane takes `QEMU_SMP`; the
# default is four. The socket reclaim failed 2 boots in 10 at eight and about 1
# in 15 at four, which is most of why it took three days -- and the nine probes
# that could be spawned into untagged domains were found from a specimen the
# same setting produced. The whole suite passes at eight as of 2026-09-02, on a
# host with eight cores, in one clean run.
#
# Serial is about 590 s here and the parallel prize is real -- but a suite that
# fails for a reason that has nothing to do with the code is worse than a slow
# one, and `gave up after 0.255s` says nothing about an image at all.
test: fmt clippy test-host check-fpstate-hw gates test-boot test-boot-uefi test-boot-iommu test-boot-iommu-off \
      test-boot-qemu64 test-boot-uefi-qemu64 test-boot-native test-boot-native-full test-boot-native-tpm \
      test-boot-native-tpm-tis test-boot-secureboot test-release-keys test-placements test-shell \
      test-ahci-foreign test-disk-keeps test-audit-stall test-boot-slots test-boot-rollback test-keyboard test-usb-keyboard test-busybox test-bond test-lacp \
      test-faults test-http
	@echo
	@echo "  all checks passed"

# Host unit tests. The overridden --target is what takes these off the
# freestanding target and onto something that can run a test harness.
#
# `--workspace` and not a list. The list was a list until RFC 0013 step 3 moved
# `ustar` and `vfs` out of the kernel into a crate of their own -- and their
# tests, including the archive mutation harness, quietly stopped running,
# because a crate that is not named is a crate that is not tested and nothing
# says so. Twenty-two assertions were missing from the suite for a day.
#
# The shim is excluded because it is a freestanding binary with its own panic
# handler, which collides with the test harness's. That is a reason, and it is
# the only entry here that needs one.
# The progress chart, drawn from `TRACKER.md` and the RFC headers.
#
# `TRACKER.md` stays the source of truth and is four thousand lines of prose;
# this is the view of it that a person can read in one screen. Run it whenever
# the tracker changes -- `make gates` fails when it is stale.
progress:
	@tools/progress.py

test-host:
	$(CARGO) test --target $(HOST_TARGET) --workspace --exclude bhaskix-boot-shim

# RFC 0094 step 3: every floating-point image `fpstate::check` accepts is one
# the processor loads -- two million near-boundary images, each loaded by the
# real `FXRSTOR`/`XRSTOR` on this machine. A crate of its own, outside `fuzz/`,
# whose `unsafe` budget is zero by rule. A refused load kills the run with
# `SIGSEGV`, which is the failure this exists to catch.
check-fpstate-hw:
	$(CARGO) run --release -q --target $(HOST_TARGET) --manifest-path tools/fpstate-hw/Cargo.toml

# Every service that has two placements, in both of them, every build.
#
# RFC 0013's testing plan asks for exactly this, and it is the only thing that
# stops the placement nobody is running from rotting: the code for it is
# compiled out, so nothing else would notice. The placement comes from the
# environment rather than from `services.toml` -- a test that edited the file
# it is testing would not be testing it.
#
# Two boots, not two builds. A build proves it compiles; only a boot proves the
# service answers, and the whole claim is that it answers the same either way.
test-placements:
	@for console in nucleus domain; do \
	  for vfs in nucleus domain; do \
	    echo "  console=$$console vfs=$$vfs"; \
	    BHASKIX_PLACEMENT_CONSOLE=$$console BHASKIX_PLACEMENT_VFS=$$vfs \
	        $(MAKE) --no-print-directory iso ISO=build/placements.iso \
	        ISO_ROOT=build/iso_root_placements >/dev/null || exit 1; \
	    BHASKIX_PLACEMENT_CONSOLE=$$console BHASKIX_PLACEMENT_VFS=$$vfs \
	        BHASKIX_ISO=$(CURDIR)/build/placements.iso BHASKIX_LANE=placements \
	        tests/qemu/boot-test.sh bios || exit 1; \
	  done; \
	done

# Typed at with a keyboard rather than a serial line (RFC 0037). Every other
# harness here reaches the shell through the UART, which is exactly why console
# input could be UART-only for so long without a single test noticing.
test-keyboard: $(ISO)
	tests/qemu/keyboard-test.sh

# Types at a *hosted* shell -- RFC 0053's gate, made passable by RFC 0054.
#
# Its own harness and not a case in `test-shell`, because the two cannot share
# a boot: a console has one keyboard, and the input grant gives it to one
# domain at a time precisely so that "who is being typed at" has a single
# answer. This one boots with `busybox=sh`, and puts the image back afterwards.
test-busybox: $(ISO)
	tests/qemu/busybox-test.sh

# Two guests on one wire -- RFC 0074 step 5, and the only lane that boots a
# pair.
#
# LACP cannot be tested against QEMU's user-mode network at all: its gateway
# answers ARP, ICMP and DHCP and knows nothing about 802.3ad, and a protocol
# whose whole content is what a *partner* says needs one. So this lane joins
# two Bhaskix guests with a socket netdev and asks each what its machine
# believes. Like `test-busybox` it builds the image it needs -- one told to wait
# for the bond rather than glance at it -- and puts the default back afterwards.
test-lacp: $(ISO)
	tests/qemu/lacp-test.sh

# A bond with a member taken away underneath it -- RFC 0074 step 4.
#
# The only lane that changes the machine while it is running: it reaches in over
# QEMU's monitor and takes the first port's link down, which is the one thing a
# gate inside the guest cannot arrange for itself. Like `test-lacp` it builds
# the image it needs -- one told to wait for the failover rather than glance at
# the bond -- and puts the default back afterwards.
# RFC 0086 step 5, and RFC 0005 step 10's gate: a static Go `net/http` server
# in a Linux domain, sixteen keep-alive clients from the host, every body
# checked. The lane builds its own image with the server in it, so it depends
# on nothing but the sources `make iso` already follows.
#
# ~~Not in `make test` and not in CI~~ -- out from 2026-10-01 while the server
# corrupted its own memory, and back the same day in the change that found why:
# the kernel refused every `MADV_DONTNEED` (TRACKER §3). Thirty seconds here
# and in CI; three hundred in the nightly soak.
HTTP_SECONDS ?= 30
test-http:
	tests/qemu/http-test.sh $(HTTP_SECONDS)

test-bond: $(ISO)
	tests/qemu/bond-test.sh

test-boot: $(ISO)
	tests/qemu/boot-test.sh bios

test-boot-uefi: $(ISO)
	tests/qemu/boot-test.sh uefi

# The same boot with an IOMMU present. RFC 0012's discovery path is otherwise
# unreachable: a machine without one has no DMAR table, so every run would
# exercise only the absent case -- which is how the "NO IOMMU" line managed to
# be a constant for a milestone.
test-boot-iommu: $(ISO)
	tests/qemu/boot-test.sh iommu

# The same machine with a SATA disk that is **not** the project's test disk
# (2026-10-30): bin/ahcid must read it and write nothing. It used to write a
# pattern into the last sector of any disk it could read -- on a real machine,
# where a GPT disk keeps its backup header. The lane checks the report and
# compares the disk's last sector before and after.
test-ahci-foreign: $(ISO)
	BHASKIX_SATA_FOREIGN=1 BHASKIX_LANE=ahci-foreign tests/qemu/boot-test.sh iommu

# RFC 0095: the domain disk is formatted only when it carries the project's
# marker. Four boots -- a marked disk formatted and a package installed; the
# same file again under `boot-test.sh`, every gate it applies passing on the
# kept disk; a third time, the package still listed and running; and a disk
# that is not the project's, whose sha256 must not change. Every other lane
# starts from a fresh marked disk, so none of them can see any of this.
# Its logs kept in build/ on a failure, as CI keeps them: a boot 1 that failed
# once on 2026-11-01 left nothing to read (TRACKER §3).
test-disk-keeps: $(ISO) audit-verify
	BHASKIX_KEEP_LOGS=build/disk-keeps-logs tests/qemu/disk-keeps-test.sh

# RFC 0101 step 3: the audit log fails closed, and only where it should. Its
# own image (`bhaskix.fault=audit-stall`) and its own lane, because a full log
# refuses the grants the rest of the boot's gates depend on.
test-audit-stall: $(ISO)
	BHASKIX_KEEP_LOGS=build/audit-stall-logs tests/qemu/audit-stall-test.sh

# RFC 0094 step 5: an image carrying Ubuntu's x86-64-v3 BusyBox -- the build
# that turned CI run 874 red -- booted to show it runs now that AVX is enabled.
# **Not in `make test`**, because this host's QEMU 4.2.1 offers no AVX and runs
# the v3 binary anyway, so here the lane can only say it skipped. CI's `max`
# cells judge it on QEMU 10.2.1, and locally so does
# `BHASKIX_ISO=build/iso-v3.iso tools/boot-on-ci-emulator.sh bios` after this.
test-busybox-v3:
	tests/qemu/busybox-v3-test.sh bios

# RFC 0041 step 7, and the counterpart to `test-keyboard`.
#
# A separate target and a separate machine, because the two keyboards cannot be
# tested on one: QEMU delivers a key to a single keyboard, and with a USB
# keyboard present that is the USB one. `test-keyboard` therefore keeps the
# `disks` profile, which has no USB, and this one takes `usb`, which does.
test-usb-keyboard: $(ISO)
	tests/qemu/usb-keyboard-test.sh

# RFC 0012's escape hatch, on a machine that has a unit to refuse -- turning
# off an IOMMU that is not there proves nothing. The script builds an image
# with `iommu=off` and puts the default back, the same way the shell test does
# for `shell=kernel`.
#
# It is in `test` rather than left to a human because this is the flag that
# gets reached for on the machine that is already going wrong, and finding out
# then that it never worked is the worst possible time.
test-boot-iommu-off: $(ISO)
	tests/qemu/boot-test.sh iommu-off

# The dark machine: no RDRAND, no SMEP/SMAP, xAPIC only. CI has booted it
# since the APIC matrix existed, but the local suite never did -- which is
# exactly how its lanes stayed red from 2026-08-14 to 2026-08-16 while every
# local run was green, invisible behind the CI-log-access blocker. One
# placement here, BIOS, because the dark arms being tested are CPU-model
# facts and the firmware axis is already covered above.
test-boot-qemu64: $(ISO)
	QEMU_CPU=qemu64 tests/qemu/boot-test.sh bios

# **The fourth corner of CI's matrix, which this list was missing.**
#
# CI runs `firmware x cpu` = {bios, uefi} x {qemu64, max}, four lanes. This file
# ran three of them: `test-boot` and `test-boot-uefi` take the default `max`,
# and `test-boot-qemu64` above covers *bios* only. `uefi` on `qemu64` was tested
# by nobody locally and by CI on every push -- so "make test passed" could not
# speak for the lane, and on 2026-08-31 it repeatedly did not: run 489 went red
# there on a change whose author had a green suite in hand.
#
# `make test` is meant to *be* the CI list. A lane CI runs and this does not is
# the same defect as a gate nobody runs, one level up.
test-boot-uefi-qemu64: $(ISO)
	QEMU_CPU=qemu64 tests/qemu/boot-test.sh uefi

# RFC 0028's graduated lane: the native loader under OVMF. Its gate list is
# the honest statement of how far sovereignty has come, and it grows a check
# per implemented step until it runs what the Limine lanes run.
test-boot-native: $(BOOTEFI) $(ISO) bootsign
	tests/qemu/native-boot-test.sh

# RFC 0028 step 7's closing claim, executable: the native loader answers the
# SAME gate list as every Limine lane -- boot-test.sh with only the boot
# media changed. The loader-specific lane above keeps what this one cannot
# express (payload checksums, the slide policy, the negative arm); this one
# holds bhaskixboot to everything the incumbent is held to.
test-boot-native-full: $(BOOTEFI) $(ISO) bootsign
	tests/qemu/boot-test.sh native

# RFC 0100 step 1: the native loader booting from an A/B slot disk -- a trial
# spent and ended, a damaged slot refused and the other booted in the same boot,
# a damaged record not believed, and no slot disk read from the ESP as before.
test-boot-slots: $(BOOTEFI) $(ISO) bootsign
	BHASKIX_KEEP_LOGS=build/slot-boot-logs tests/qemu/slot-boot-test.sh

# RFC 0100 step 2: the rollback counter in an emulated TPM whose state outlives
# each boot -- created on the first boot with a slot disk, moved only by a set
# marked good, locked every boot and the lock proven, and a genuinely signed
# older set refused, from a slot or from the ESP. Needs docker for
# `tools/swtpm.sh`, and says `skip` without it, as the TPM lanes do.
test-boot-rollback: $(BOOTEFI) $(ISO) bootsign
	BHASKIX_KEEP_LOGS=build/slot-rollback-logs tests/qemu/slot-rollback-test.sh

# RFC 0089: the native lane with a TPM 2.0 attached, through the emulator
# `tools/swtpm.sh` runs in a container. In `make test` since step 2 gave it
# something to assert -- the loader's measurements -- and it says `skip` on a
# machine with no usable docker, as the native lanes do without OVMF. CI runs
# it from step 7.
test-boot-native-tpm: $(BOOTEFI) $(ISO) bootsign
	BHASKIX_TPM=1 tests/qemu/native-boot-test.sh

# The same lane with the TPM on the FIFO interface, TIS -- RFC 0089 step 5d,
# because a discrete TPM, such as a server's, usually speaks it. Every TPM
# gate the CRB lane holds, plus the interface `bin/tpmd` found.
test-boot-native-tpm-tis: $(BOOTEFI) $(ISO) bootsign
	BHASKIX_TPM=1 BHASKIX_TPM_INTERFACE=tis tests/qemu/native-boot-test.sh

# RFC 0091 step 5: the native loader under OVMF's Secure Boot build, both links
# at once -- an unsigned loader refused by the firmware, a signed one verifying
# a signed boot set, and a changed kernel refused and handed back to the boot
# manager. Needs `sbsign` (sbsigntool) and a snakeoil-enrolled OVMF; says `skip`
# without them, unless BHASKIX_REQUIRE=1, as CI sets.
test-boot-secureboot: $(BOOTEFI) $(ISO) bootsign
	tests/qemu/secureboot-test.sh

# RFC 0091 step 6, rehearsed: the key ceremony with throwaway keys, in Ubuntu
# 26.04 -- the offline machine's -- natively or in a pinned container, then five
# boots under Secure Boot with the rehearsal CA in `db`: a leaf's loader, a
# rotated leaf's, the leaf in `dbx`, the loader's hash in `dbx`, and a stranger's.
# And the release recipe's check on what the ceremony signed. $(ISO) for the
# kernel and initrd it builds; $(BOOTEFI) for the loader that is not the one.
test-release-keys: $(BOOTEFI) $(ISO) bootsign
	tests/qemu/release-keys-test.sh


# Types at the machine over the serial line and asserts on the replies. The
# only tests here that write to the kernel rather than only reading from it,
# which is the only way to test an input path.
#
# Both shells, because both are supported: the user-mode one the machine boots
# to, and the ring 0 one `shell=kernel` selects. The second rebuilds the image
# with that on the command line and puts the default back afterwards.
test-shell: $(ISO)
	tests/qemu/shell-test.sh user
	tests/qemu/shell-test.sh kernel
	tests/qemu/shell-test.sh disk
	tests/qemu/shell-test.sh iommu

# Boots the same image many times. Not part of `test`: it is minutes rather than
# seconds, and what it is for is the class of bug a single run cannot see -- one
# that depends on where a timer tick lands. Every other target here boots once,
# which is enough for a fault that is always there and useless for one that is
# not.
#
# Two bugs this project shipped would have been caught by running it: the IPC
# rendezvous stall of M6-08, and the `sched::exit` lock ordering of RFC 0017
# step 6, which passed every gate in the single run that verified it and hung
# the shell about three times in ten.
.PHONY: soak soak-boot soak-shell soak-http
soak: soak-boot soak-shell soak-http

# Does it come up, repeatedly.
soak-boot: $(ISO)
	tests/qemu/soak-test.sh $(SOAK_RUNS) $(SOAK_JOBS)

# Does it *answer*, repeatedly -- which is a different question, and the one
# that would have caught the kernel tearing the shell's banner in half. One at
# a time on purpose: the shell test writes to the domain disk.
soak-shell: $(ISO)
	tests/qemu/soak-shell.sh $(SOAK_SHELL_RUNS) $(SOAK_SHELL_MODE)

# Does it *serve*, for as long as WL1 says: five minutes, sixteen clients.
soak-http:
	tests/qemu/http-test.sh 300

SOAK_RUNS ?= 40
SOAK_JOBS ?= 2
SOAK_SHELL_RUNS ?= 10
SOAK_SHELL_MODE ?= user

# Rebuilds the image per fault, so it must not run in parallel with the boot
# tests -- hence its own target rather than a boot-test flag.
test-faults:
	tests/qemu/fault-test.sh

fmt:
	$(CARGO) fmt --all --check
	cd $(PROBE_DIR) && $(CARGO) fmt --all --check
	cd $(HOSTED_DIR) && $(CARGO) fmt --all --check
	cd $(SHELL_DIR) && $(CARGO) fmt --all --check
	cd $(VFSD_DIR) && $(CARGO) fmt --all --check
	cd $(LINUXD_DIR) && $(CARGO) fmt --all --check
	cd $(UDP6_DIR) && $(CARGO) fmt --all --check
	cd $(HELLO_DIR) && $(CARGO) fmt --all --check
	cd $(CONSOLED_DIR) && $(CARGO) fmt --all --check
	cd $(BLKD_DIR) && $(CARGO) fmt --all --check
	cd $(AHCID_DIR) && $(CARGO) fmt --all --check
	cd $(TPMD_DIR) && $(CARGO) fmt --all --check
	cd $(NETD_DIR) && $(CARGO) fmt --all --check
	cd $(IPD_DIR) && $(CARGO) fmt --all --check
	cd $(DHCPD_DIR) && $(CARGO) fmt --all --check
	cd $(TCPD_DIR) && $(CARGO) fmt --all --check
	cd $(TCPC_DIR) && $(CARGO) fmt --all --check
	cd $(TRACED_DIR) && $(CARGO) fmt --all --check
	cd $(AUDITD_DIR) && $(CARGO) fmt --all --check
	cd $(BOOTEFI_DIR) && $(CARGO) fmt --all --check
	cd $(FSD_DIR) && $(CARGO) fmt --all --check
	cd $(SUP_DIR) && $(CARGO) fmt --all --check

# Two passes, because they cover different things. `--all-targets` cannot be
# used on the freestanding target: it would try to build the test harness,
# which needs std, and the resulting wall of errors hides real ones.
clippy:
	$(CARGO) clippy --profile $(PROFILE) --target $(TARGET) --lib --bins -- -D warnings
	$(CARGO) clippy --target $(HOST_TARGET) --all-targets \
	    --workspace --exclude bhaskix-boot-shim -- -D warnings
	cd $(PROBE_DIR) && RUSTFLAGS="$(PROBE_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(HOSTED_DIR) && RUSTFLAGS="$(HOSTED_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(SHELL_DIR) && RUSTFLAGS="$(SHELL_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(VFSD_DIR) && RUSTFLAGS="$(VFSD_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(CONSOLED_DIR) && RUSTFLAGS="$(CONSOLED_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(BLKD_DIR) && RUSTFLAGS="$(BLKD_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(AHCID_DIR) && RUSTFLAGS="$(AHCID_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(TPMD_DIR) && RUSTFLAGS="$(TPMD_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(NETD_DIR) && RUSTFLAGS="$(NETD_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(IPD_DIR) && RUSTFLAGS="$(IPD_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(DHCPD_DIR) && RUSTFLAGS="$(DHCPD_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(TCPD_DIR) && RUSTFLAGS="$(TCPD_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(TCPC_DIR) && RUSTFLAGS="$(TCPC_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(TRACED_DIR) && RUSTFLAGS="$(TRACED_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(AUDITD_DIR) && RUSTFLAGS="$(AUDITD_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(BOOTEFI_DIR) && $(CARGO) clippy --release --target x86_64-unknown-uefi -- -D warnings
	cd $(SUP_DIR) && RUSTFLAGS="$(SUP_FLAGS)" \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(LINUXD_DIR) && \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(UDP6_DIR) && \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(FSD_DIR) && \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings
	cd $(HELLO_DIR) && \
	    $(CARGO) clippy --release --target $(TARGET) -- -D warnings

# Installs the git hooks that refuse an AI-vendor attribution before the commit
# object exists. `gates` checks that this has been run, so a fresh clone that
# skips it gets a red build rather than a silent hole.
#
# core.hooksPath rather than copies into .git/hooks: a copy is a snapshot that
# stops tracking the file it came from, and the hook that matters is the one in
# the tree everyone pulls.
hooks:
	@git config core.hooksPath tools/git-hooks
	@chmod +x tools/git-hooks/pre-commit tools/git-hooks/commit-msg
	@printf '  \033[1;32mok\033[0m    git hooks installed (pre-commit, commit-msg)\n'

# The project-specific invariants from docs/. Each one is cheap and catches a
# class of mistake that review reliably misses.
gates:
	tools/check-containment.sh
# A defect row's status cell still agrees with its own body.
#
# The table carries the status twice, and the two drift: on 2026-09-05 two of
# the five rows reading `OPEN` had bodies announcing their own closure, one of
# them for four days. A reader who trusts the cell hunts a fixed defect; one who
# trusts the body stops hunting a live one. Prose has no gate; this one does.
	@tools/check-defect-status.py \
	    || { printf '  \033[1;31mFAIL\033[0m  a defect row contradicts itself\n'; exit 1; }
# The progress chart still matches the tracker it is drawn from.
#
# `docs/progress.md` is generated, and a generated file that nobody
# regenerates is a document that quietly stops being true -- which is the
# failure three documents hit on 2026-08-25, when they went on stating a limit
# a boot report had already discharged. Prose has no gate; this one does.
	@tools/progress.py --check \
	    && printf '  \033[1;32mok\033[0m    the progress chart matches the tracker\n' \
	    || { printf '  \033[1;31mFAIL\033[0m  the progress chart is stale -- run `make progress`\n'; exit 1; }
# The image builder still builds. It is behind a feature because the workspace
# targets a machine with no `std`, and a tool nobody compiles is a tool that
# has already stopped compiling.
	@$(CARGO) build --quiet --target $(HOST_TARGET) -p bhaskix-fs --features tool \
	    && printf '  \033[1;32mok\033[0m    the filesystem image builder still builds\n' \
	    || { echo "  FAIL  the filesystem image builder does not build"; exit 1; }
	@$(CARGO) build --quiet --target $(HOST_TARGET) -p bhaskix-pkg --features tool \
	    && printf '  \033[1;32mok\033[0m    the package image assembler still builds\n' \
	    || { echo "  FAIL  the package image assembler does not build"; exit 1; }
	@$(CARGO) build --quiet --target $(HOST_TARGET) -p bhaskix-bootsig --features tool --bin bootsign \
	    && printf '  \033[1;32mok\033[0m    the boot signer still builds\n' \
	    || { echo "  FAIL  the boot signer does not build"; exit 1; }
	@$(CARGO) build --quiet --target $(HOST_TARGET) -p bhaskix-auditlog --features tool --bin audit-verify \
	    && printf '  \033[1;32mok\033[0m    the audit log verifier still builds\n' \
	    || { echo "  FAIL  the audit log verifier does not build"; exit 1; }
# No signing secret is tracked -- GOVERNANCE.md section 5's promise, a gate
# since RFC 0091 step 6 (2026-10-29), before the first release key exists. And
# watched refusing each kind, in throwaway repositories, so nothing key-shaped
# is ever committed to show it.
	tools/check-no-secret-keys.py --self-test
	tools/check-no-secret-keys.py
# Every script that fetches from outside names its component, and NOTICE names
# it too -- NOTICE listed Limine alone while the release ISO carried Go's
# runtime, until 2026-10-29. And watched refusing, in throwaway repositories.
	tools/check-notice.py --self-test
	tools/check-notice.py
# The nucleus names no vector or x87 register outside its save and restore --
# RFC 0094 step 0. The property the switch path rests on: a user thread's
# floating-point state stays in the registers, untouched, while the kernel runs,
# and only because the kernel's own code never uses them. Disassembled, so a
# dependency or a compiler that started to would fail here, not in a program.
	tools/check-vector-registers.py --self-test
	@$(MAKE) --no-print-directory kernel >/dev/null
	tools/check-vector-registers.py $(KERNEL)
	tools/check-unsafe-budget.py --self-test
	tools/check-unsafe-budget.py
	tools/check-instruction-containment.py
# Every return to ring 3 hands a program its own registers or zeroes -- never
# the kernel's. `enter_ring3` set only `rdi` and `rsi`, the compiler put `cs` in
# `rdx` at three of its inlined sites, and a program entered there started with
# `rdx = 0x23`, which glibc registered as an exit handler and RFC 0068's BusyBox
# called on the way out. Found 2026-09-28. And watched refusing one: the fixture
# zeroes twelve of the thirteen registers and must be refused, naming the
# thirteenth.
	tools/check-ring3-entry.py
	@if tools/check-ring3-entry.py --root tests/fixtures/ring3-entry > /dev/null; then \
	    printf '  \033[1;31mFAIL\033[0m  the ring-3 entry gate accepted a return that leaves r15 unset\n'; exit 1; \
	else \
	    printf '  \033[1;32mok\033[0m    the ring-3 entry gate refuses a return that leaves a register unset\n'; \
	fi
# Every read of "which CPU is this" in the kernel says why a migration cannot
# split it -- the shape found eight times on 2026-09-28 (see the tool's
# header). And watched refusing: the fixture holds one justified read and one
# bare one, and the gate must name the bare one.
	tools/check-cpu-reads.py
	@if tools/check-cpu-reads.py --root tests/fixtures/cpu-reads > /dev/null; then \
	    printf '  \033[1;31mFAIL\033[0m  the CPU-read gate accepted a read with no justification\n'; exit 1; \
	else \
	    printf '  \033[1;32mok\033[0m    the CPU-read gate refuses a read with no justification\n'; \
	fi
# Every line a ring-3 program writes fits in one console run -- `bin/sup`'s
# 329-byte report line was split by a kernel print on 2026-09-29 (see the
# tool's header). And watched refusing a line of that length.
	tools/check-console-lines.py
	@if tools/check-console-lines.py --root tests/fixtures/console-lines > /dev/null; then \
	    printf '  \033[1;31mFAIL\033[0m  the console-line gate accepted a line past one run\n'; exit 1; \
	else \
	    printf '  \033[1;32mok\033[0m    the console-line gate refuses a line past one run\n'; \
	fi
	tools/check-doc-versions.py
# Every shell command a document puts after a prompt is one the shell has. The
# README and `make demo` told newcomers to type `ps`, which the user-mode shell
# never had -- found 2026-10-19 by booting the release ISO as a stranger would.
# And watched refusing a guide wrong five ways, all five named.
	tools/check-guides.py
	@mkdir -p build
	@if tools/check-guides.py --only tests/fixtures/guides/wrong.md >build/guides-fixture.log 2>&1; then \
	    printf '  \033[1;31mFAIL\033[0m  the guides check accepted a guide wrong five ways\n'; exit 1; \
	elif [ "$$(grep -c 'wrong.md:' build/guides-fixture.log)" != 5 ]; then \
	    printf '  \033[1;31mFAIL\033[0m  the guides check named %s of the fixture'"'"'s five faults\n' \
	        "$$(grep -c 'wrong.md:' build/guides-fixture.log)"; exit 1; \
	else \
	    printf '  \033[1;32mok\033[0m    the guides check refuses a guide wrong five ways\n'; \
	fi
# A table row has no more cells than its table has columns. GitHub drops a
# row's extra cells without a word, and a `|` left unescaped -- in a code span
# too -- makes one: on 2026-11-05 eight rows were hiding text that way, 9,548
# characters of TRACKER's status table and 30,890 of one defect row, its status
# among them. Watched refusing the fixture's one wide row and nothing else in it.
	tools/check-md-tables.py
	@mkdir -p build
	@if tools/check-md-tables.py --only tests/fixtures/md-tables/wide.md >build/md-tables-fixture.log 2>&1; then \
	    printf '  \033[1;31mFAIL\033[0m  the table check accepted a row wider than its table\n'; exit 1; \
	elif [ "$$(grep -c 'FAIL' build/md-tables-fixture.log)" != 1 ] || ! grep -q 'wide.md:11:' build/md-tables-fixture.log; then \
	    printf '  \033[1;31mFAIL\033[0m  the table check did not name the fixture'"'"'s one wide row, and only it\n'; exit 1; \
	else \
	    printf '  \033[1;32mok\033[0m    the table check refuses a row wider than its table, and only that row\n'; \
	fi
# And watched refusing one. `architecture.md` §7 claimed for a year that
# architecture-specific instructions appear only in `arch/` while nothing checked
# it; the fixture is a crate holding one instruction and declaring no budget,
# which is the shape that claim was wrong in. Its own source also mentions `asm!`
# in a comment, so accepting it would prove the counter reads prose.
	@mkdir -p build
	@if tools/check-instruction-containment.py --root tests/fixtures/instructions \
	        >build/instructions-fixture.log 2>&1; then \
	    echo "  FAIL  the instruction check accepted an undeclared instruction"; \
	    exit 1; \
	elif ! grep -q "no asm_budget declared" build/instructions-fixture.log; then \
	    echo "  FAIL  the instruction check rejected the fixture for the wrong reason:"; \
	    cat build/instructions-fixture.log; \
	    exit 1; \
	else \
	    printf '  \033[1;32mok\033[0m    the instruction check rejects an undeclared instruction\n'; \
	fi
	tools/check-deps.py
# What is pushed is the index, not the working tree, and the suite builds the
# working tree. On 2026-08-22 two files were declared in a committed lib.rs and
# never added: every local build passed and the pushed tree did not compile, for
# three commits. This is the cheap half of that check.
	tools/check-tracked-modules.py
# Every fuzz target still compiles. `fuzz/` is its own workspace, so nothing
# else in this file builds it -- and on 2026-08-18 RFC 0029's renames broke two
# targets, which then ran zero executions for three days while the project went
# on describing itself as having a fuzz target on every untrusted parser. This
# is `cargo check`, not a campaign: proving a target builds is a second warm and
# catches the whole class.
	tools/check-fuzz-targets.sh
	tools/check-one-machine.sh
# A QEMU that will not stop when asked is stopped by force. One deadlocked in
# its own shutdown on 2026-12-25 and held the whole suite for 38 minutes.
	tools/check-qemu-stops.sh --self-test
	tools/check-qemu-stops.sh
# And watched refusing one, against a fixture that is wrong on purpose. The
# real harnesses are correct, so the only way to see this go red is to keep a
# wrong one -- making a real harness wrong to watch it fail is a change somebody
# forgets to undo.
	@mkdir -p build
	@if tools/check-one-machine.sh tests/fixtures/qemu >build/one-machine-fixture.log 2>&1; then \
	    echo "  FAIL  the machine check accepted a harness building its own device list"; \
	    exit 1; \
	elif ! grep -q "builds its own device list" build/one-machine-fixture.log; then \
	    echo "  FAIL  the machine check rejected the fixture for the wrong reason:"; \
	    cat build/one-machine-fixture.log; \
	    exit 1; \
	else \
	    printf '  \033[1;32mok\033[0m    the machine check rejects a harness with its own device list\n'; \
	fi
	tools/check-placements.sh
# The placement check has to be watched failing or it is worth nothing, so the
# negative fixture runs immediately after it: a service that reaches into the
# kernel, which must be rejected, and rejected for *that* reason rather than
# for any of the ordinary reasons a build does not work.
	@if tools/check-placements.sh tests/fixtures/placement/services.toml \
	        >build/placement-fixture.log 2>&1; then \
	    echo "  FAIL  the placement check accepted a service that calls into the kernel"; \
	    exit 1; \
	elif ! grep -q "reaches bhaskix-kernel" build/placement-fixture.log; then \
	    echo "  FAIL  the placement check rejected the fixture for the wrong reason:"; \
	    cat build/placement-fixture.log; \
	    exit 1; \
	else \
	    printf '  \033[1;32mok\033[0m    the placement check rejects a service that calls into the kernel\n'; \
	fi
# Register blocks that are wrong about themselves must not build.
#
# A compile-time layout check is only worth having if somebody has watched it
# reject something, and it cannot be tested from inside the crate: a test that
# fails to compile fails the build it is part of. So the fixtures are separate
# crates, excluded from the workspace, and the assertion is that `cargo build`
# fails *and says why* -- a build that failed for an unrelated reason would
# otherwise read as the check working.
	@for kind in overlap:"two registers overlap" overrun:"a register leaves the block"; do \
	    name=$${kind%%:*}; want=$${kind#*:}; \
	    if $(CARGO) build --quiet --manifest-path tests/fixtures/registers/$$name/Cargo.toml \
	            >build/registers-$$name.log 2>&1; then \
	        echo "  FAIL  a register block that is wrong about itself compiled ($$name)"; \
	        exit 1; \
	    elif ! grep -q "$$want" build/registers-$$name.log; then \
	        echo "  FAIL  the $$name fixture failed to build for the wrong reason:"; \
	        tail -20 build/registers-$$name.log; \
	        exit 1; \
	    else \
	        printf '  \033[1;32mok\033[0m    a register block that %s does not compile\n' \
	            "$$(test $$name = overlap && echo overlaps || echo overruns)"; \
	    fi; \
	done

# And a table that is wrong about itself rather than about a dependency: a
# service listed twice and a placement that is not a placement. Both must be
# reported, not just the first -- a check that stops at the first thing it
# finds reports the shape of its own control flow rather than of the mistakes.
	@if tools/check-placements.sh tests/fixtures/placement/malformed.toml \
	        >build/placement-malformed.log 2>&1; then \
	    echo "  FAIL  the placement check accepted a malformed table"; \
	    exit 1; \
	elif ! grep -q "is neither nucleus nor domain" build/placement-malformed.log \
	        || ! grep -q "listed twice" build/placement-malformed.log; then \
	    echo "  FAIL  the placement check missed one of the two faults in the malformed table:"; \
	    cat build/placement-malformed.log; \
	    exit 1; \
	else \
	    printf '  \033[1;32mok\033[0m    the placement check reports both faults in a malformed table\n'; \
	fi
# **And what it did not check**, because a green `gates` has twice been read as
# a green tree and is not one.
#
# `gates` is the fast target and therefore the one usually run; `fmt`, `clippy`,
# `test-host` and the boot lanes are its *siblings* under `test`, not its
# children. `main` was red for three separate clippy errors nobody noticed
# because of exactly this, and §6's table claimed `clippy -D warnings` had been
# active since M1 -- true of CI, and not of the command a developer types.
#
# Moving them in here was considered on 2026-08-24 and refused for a good
# reason: it would widen a developer-facing gate as a side effect of an
# unrelated change, and `gates` earns its place by being quick. So it stays
# quick and stops implying otherwise.
	@printf '\n  \033[2mnote\033[0m  gates checks invariants only. It does not run `cargo fmt --check`,\n'
	@printf '        `cargo clippy`, the host tests, or any boot lane -- `make test` runs\n'
	@printf '        all of them, and CI runs `make test`.\n'

# Builds the filesystem image tool, for a developer who wants an image.
mkfs:
	$(CARGO) build --release --target $(HOST_TARGET) -p bhaskix-fs --features tool
	@echo "built target/$(HOST_TARGET)/release/mkfs"

# --- housekeeping --------------------------------------------------------

clean:
	$(CARGO) clean
	cd $(PROBE_DIR) && $(CARGO) clean
	cd $(HOSTED_DIR) && $(CARGO) clean
	cd $(SHELL_DIR) && $(CARGO) clean
	cd $(VFSD_DIR) && $(CARGO) clean
	cd $(CONSOLED_DIR) && $(CARGO) clean
	cd $(BLKD_DIR) && $(CARGO) clean
	cd $(AHCID_DIR) && $(CARGO) clean
	cd $(TPMD_DIR) && $(CARGO) clean
	cd $(NETD_DIR) && $(CARGO) clean
	cd $(IPD_DIR) && $(CARGO) clean
	cd $(DHCPD_DIR) && $(CARGO) clean
	cd $(TCPD_DIR) && $(CARGO) clean
	cd $(TCPC_DIR) && $(CARGO) clean
	cd $(FSD_DIR) && $(CARGO) clean
	rm -rf build

distclean: clean
	rm -rf $(LIMINE_DIR)

help:
	@sed -n '3,12p' Makefile | sed 's/^# \?//'

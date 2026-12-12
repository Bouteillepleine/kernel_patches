#!/usr/bin/env bash
#
# Apply the VPNHide in-tree backend (kpatch) to a kernel tree. ONE copy, called
# by every builder -- same reasoning as apply_nomount_stack.sh.
#
# WHAT THIS IS. soranerai/vpnhide_next_backend ships kpatch/, a CONFIG_VPNHIDE
# driver under security/vpnhide/ plus kpatch/scripts/apply.sh, which vendors the
# driver into a kernel tree and then injects ~25 call sites across net/.
# Injection is STRUCTURAL -- inject_modern.py locates each target function by
# name and requires its anchor to appear exactly once inside that function's
# span -- so there is no `patch`, no fuzz, and no .rej to triage.
#
# WHY IT CAN GO LAST. It touches net/ and kernel/bpf/syscall.c and nothing else:
# no fs/, no security/selinux/, no kernel/core_hook.c. Our own corpus reaches
# net/ only in net/ipv4/tcp_* (BBRv3) and net/unix/af_unix.c, so the
# intersection with NoMount, the _ghost/_hook/_pathhide cloaks, susfs and BBRv3
# is EMPTY. That is why this stage needs no re-anchoring surgery in either
# direction and is sequenced after susfs rather than woven into it.
#
# That emptiness is an assertion, not a hope: assert_vpnhide_sites.py fails the
# build if a vpnhide_ call turns up in a function this repo has not looked at,
# which is also how we find out that upstream added a hook.
#
# WHAT WE CHANGE ON TOP. harden_vpnhide_node.py closes the control node: mode
# 0666 -> 0600 and a capability gate on open(). Upstream leaves /dev/vpnhide
# world-readable with no check on .read, and the read handler renders the live
# policy -- target UIDs, per-app hook masks, the interface names being hidden.
# A target app that can read that learns it is being lied to, which is worse
# than not hiding at all. Read that script's header before touching it.
#
# STILL AN ORACLE, AND NOT ONE WE CAN CLOSE HERE: the driver registers
# MODNAME "vpnhide_ctrl", so /dev/vpnhide_ctrl is a fixed path and stat(2)
# on it answers "this kernel carries VPNHide" to any app, whatever the mode
# bits are. Closing that means a configurable or derived node name upstream,
# in both the driver and the daemon and vpnhide_ctl that open it by that
# literal path. verify warns; it does not fail, because failing would only
# mean we never ship the feature.
#
# USERSPACE. The driver is INERT on its own: it needs soranerai's daemon to push
# policy over VH_SET_POLICY, and the LSPosed app for the framework-API half.
# We ship the kernel; the user installs those. A build with OP_VPNHIDE=true and
# no daemon hides nothing -- say so in the release notes, because "VPNHide: on"
# in a build list reads as "it works".
#
# ENV CONTRACT:
#   COMMON_KERNEL_FOLDER   kernel source root (net/, security/, ...)  [required]
#   ANDROID_VERSION        android12..android17   [required for apply/verify]
#   KERNEL_VER             5.10|5.15|6.1|6.6|6.12  [optional; cross-checked
#                          against COMMON_KERNEL_FOLDER/Makefile and, if it
#                          disagrees, the run FAILS rather than guessing]
#   GITHUB_WORKSPACE       scratch for the backend clone               [apply]
#   VPNHIDE_REF            backend branch/tag/SHA, default main        [apply]
#   VPNHIDE_REPO           override the clone URL                     [apply]
#   VPNHIDE_DEFCONFIG      defconfig basename, default gki_defconfig
#   KERNEL_CONFIG_FILE     generated .config to assert against, if any
#   GITHUB_ENV             to export VHVER                   [record-version]
#
# Usage: apply_vpnhide.sh apply
#        apply_vpnhide.sh verify
#        apply_vpnhide.sh record-version
#        apply_vpnhide.sh assert-config    (after the defconfig step)
set -euo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
    echo "usage: $0 <apply|verify|record-version|assert-config>" >&2
    exit 2
}

die() { echo "::error::apply_vpnhide: $*" >&2; exit 1; }

need() {
    local v
    for v in "$@"; do
        [ -n "${!v:-}" ] || die "$v is not set"
    done
}

# The eight KMIs kpatch/scripts/apply.sh routes to inject_modern.py. Its `*)`
# arm dies on anything else, so this check exists only to name OUR config
# instead of making the user read a shell trace from a vendored script.
MODERN_KMIS="android12-5.10 android13-5.10 android13-5.15 android14-5.15 \
android14-6.1 android15-6.6 android16-6.12 android17-6.18"

KV=""
KMI=""

resolve_kmi() {
    local mk="$COMMON_KERNEL_FOLDER/Makefile" v p k
    [ -f "$mk" ] || die "no $mk -- COMMON_KERNEL_FOLDER is not a kernel tree"
    v="$(sed -n 's/^VERSION[[:space:]]*=[[:space:]]*\([0-9]\+\).*/\1/p' "$mk" | head -n1)"
    p="$(sed -n 's/^PATCHLEVEL[[:space:]]*=[[:space:]]*\([0-9]\+\).*/\1/p' "$mk" | head -n1)"
    [ -n "$v" ] && [ -n "$p" ] || die "cannot read VERSION/PATCHLEVEL from $mk"
    KV="$v.$p"
    if [ -n "${KERNEL_VER:-}" ] && [ "$KERNEL_VER" != "$KV" ]; then
        die "KERNEL_VER='$KERNEL_VER' but $mk says '$KV'. One of them is wrong, and the KMI the injector is selected by is built from it."
    fi
    need ANDROID_VERSION
    KMI="${ANDROID_VERSION}-${KV}"
    for k in $MODERN_KMIS; do
        if [ "$k" = "$KMI" ]; then
            echo "vpnhide KMI: $KMI (android_version='$ANDROID_VERSION', kernel $KV from $mk)"
            return 0
        fi
    done
    die "KMI '$KMI' is not one of the profiles kpatch injects structurally ($MODERN_KMIS). The device config pairs android_version='$ANDROID_VERSION' with kernel $KV; one of the two is wrong, or this tree needs a profile upstream does not have yet. Refusing to pick a neighbouring profile -- the hook sites differ per family."
}

defconfig_path() {
    echo "$COMMON_KERNEL_FOLDER/arch/arm64/configs/${VPNHIDE_DEFCONFIG:-gki_defconfig}"
}

has() { # has <file> <fixed-string>
    grep -qF -- "$2" "$1" 2>/dev/null
}

# ---------------------------------------------------------------------------
# apply
# ---------------------------------------------------------------------------
clone_backend() {
    need GITHUB_WORKSPACE
    local url="${VPNHIDE_REPO:-https://github.com/soranerai/vpnhide_next_backend}"
    local ref="${VPNHIDE_REF:-main}"
    local dst="$GITHUB_WORKSPACE/vpnhide_next_backend"

    if [ -d "$dst/.git" ]; then
        echo "vpnhide: reusing $dst"
    else
        rm -rf "$dst"
        # Full clone, not --depth 1: VPNHIDE_REF is allowed to be a SHA so a
        # build can be pinned, and a shallow clone of a branch cannot check one
        # out. Stale refs are the other half of this -- a *_ref naming a branch
        # the remote has since pruned fails here, loudly, rather than three
        # stages later with a confusing diagnostic.
        git clone --quiet "$url" "$dst" || die "cannot clone $url"
    fi
    git -C "$dst" fetch --quiet --all --tags ||
        die "cannot fetch $url -- refusing to build from whatever this clone already had"
    # origin/<ref> FIRST, and this is not a detail. `fetch` updates origin/main;
    # it does not move the local main. So on a runner that reused a clone from
    # an earlier build, `checkout --detach main` resolves the STALE local
    # branch and the build silently carries an old revision while the log
    # prints the ref the user asked for. Only fall back to the bare name, which
    # is what a tag or a SHA needs.
    local resolved=""
    if git -C "$dst" rev-parse --verify --quiet "origin/$ref^{commit}" >/dev/null; then
        resolved="origin/$ref"
    elif git -C "$dst" rev-parse --verify --quiet "$ref^{commit}" >/dev/null; then
        resolved="$ref"
    else
        die "VPNHIDE_REF='$ref' does not exist in $url (branch pruned, tag gone, or a typo)"
    fi
    git -C "$dst" checkout --quiet --detach "$resolved" ||
        die "cannot check out '$resolved' in $dst"
    VH_SHA="$(git -C "$dst" rev-parse --short=12 HEAD)"
    VH_DIR="$dst"
    echo "vpnhide: $url @ $ref = $VH_SHA"
}

do_apply() {
    need COMMON_KERNEL_FOLDER
    resolve_kmi
    clone_backend

    local apply="$VH_DIR/kpatch/scripts/apply.sh"
    [ -f "$apply" ] || die "$apply is missing -- the backend layout changed, or VPNHIDE_REF points at a revision without kpatch/"
    command -v python3 >/dev/null 2>&1 || die "python3 is not on PATH and both injectors are python"

    # apply.sh copies security/vpnhide/ + include/linux/vpnhide.h, probes the
    # tree for sock_from_file() arity and the fib_rule uid_range ABI, then runs
    # inject_modern.py. It is idempotent: every insertion checks for its own
    # marker first.
    bash "$apply" "$COMMON_KERNEL_FOLDER" "$KMI" ||
        die "kpatch apply.sh failed for $KMI -- an anchor was absent or ambiguous. That is the injector refusing to guess, NOT a transient failure: read its error, it names the file and function."

    python3 "$SELF_DIR/harden_vpnhide_node.py" "$COMMON_KERNEL_FOLDER" ||
        die "the control-node hardening did not apply"

    local dc
    dc="$(defconfig_path)"
    [ -f "$dc" ] || die "no defconfig at $dc"
    if ! grep -qx 'CONFIG_VPNHIDE=y' "$dc"; then
        sed -i '/^CONFIG_VPNHIDE[ =]/d' "$dc"
        echo 'CONFIG_VPNHIDE=y' >>"$dc"
        echo "   defconfig: CONFIG_VPNHIDE=y appended to $(basename "$dc")"
    else
        echo "   defconfig: CONFIG_VPNHIDE=y already set"
    fi

    do_verify
}

# ---------------------------------------------------------------------------
# verify
# ---------------------------------------------------------------------------
do_verify() {
    need COMMON_KERNEL_FOLDER
    local d="$COMMON_KERNEL_FOLDER" core f
    core="$d/security/vpnhide/core.c"

    for f in security/vpnhide/core.c security/vpnhide/hook_fs.c \
        security/vpnhide/hook_netlink.c security/vpnhide/hook_socket.c \
        security/vpnhide/Kconfig security/vpnhide/Makefile \
        include/linux/vpnhide.h; do
        [ -f "$d/$f" ] || die "vpnhide: $f is missing -- apply.sh did not vendor the driver"
    done

    has "$d/security/Kconfig" 'source "security/vpnhide/Kconfig"' ||
        die "vpnhide: security/Kconfig does not source security/vpnhide/Kconfig, so CONFIG_VPNHIDE cannot be set and every guard compiles out"
    has "$d/security/Makefile" 'CONFIG_VPNHIDE' ||
        die "vpnhide: security/Makefile does not build vpnhide/ -- the driver is in the tree and not in the kernel"

    local dc
    dc="$(defconfig_path)"
    grep -qx 'CONFIG_VPNHIDE=y' "$dc" ||
        die "vpnhide: CONFIG_VPNHIDE=y is not in $(basename "$dc"). Every injected site is inside #ifdef CONFIG_VPNHIDE, so without it the build is green and hides nothing."

    # Hardening postconditions. Asserted here and not only at apply time
    # because `verify` is what the standalone verify workflow runs.
    if grep -qE '\.mode[[:space:]]*=[[:space:]]*0(666|644|660)' "$core"; then
        die "vpnhide: the control node is still group- or world-accessible. harden_vpnhide_node.py did not run, or upstream re-introduced the mode."
    fi
    has "$core" 'if (!capable(CAP_NET_ADMIN) &&' ||
        die "vpnhide: vpnhide_dev_open() is not gated. .read renders the live policy -- target UIDs, per-app hook masks, the hidden interface names -- and upstream checks nothing on that path."
    echo "   hardening: node mode tightened and open() gated"

    python3 "$SELF_DIR/assert_vpnhide_sites.py" "$d" ||
        die "vpnhide: a hook is not in the function it belongs to, or a load-bearing site is missing"

    # A warning, deliberately not a failure -- see the header.
    if has "$core" 'misc_register'; then
        echo "::warning::apply_vpnhide: the driver registers a fixed node name (/dev/vpnhide_ctrl, from MODNAME). stat(2) on it answers 'this kernel carries VPNHide' to any app regardless of the mode bits; closing that needs a derived node name in both the driver and the daemon."
    fi

    echo "vpnhide: verified"
}

do_record_version() {
    need GITHUB_ENV
    local v="unknown"
    if [ -n "${VH_SHA:-}" ]; then
        v="$VH_SHA"
    elif [ -d "${GITHUB_WORKSPACE:-}/vpnhide_next_backend/.git" ]; then
        v="$(git -C "$GITHUB_WORKSPACE/vpnhide_next_backend" rev-parse --short=12 HEAD)"
    fi
    echo "VHVER=$v" >>"$GITHUB_ENV"
    echo "vpnhide version: $v"
}

do_assert_config() {
    need COMMON_KERNEL_FOLDER
    local c
    for c in "${KERNEL_CONFIG_FILE:-}" "$COMMON_KERNEL_FOLDER/out/.config" \
        "$COMMON_KERNEL_FOLDER/.config" "${OUT_DIR:-}/.config"; do
        if [ -n "$c" ] && [ -f "$c" ]; then
            grep -qx 'CONFIG_VPNHIDE=y' "$c" ||
                die "CONFIG_VPNHIDE=y is not in $c -- the defconfig set it and the generated config dropped it, which means a dependency in security/vpnhide/Kconfig is unmet"
            echo "  config: CONFIG_VPNHIDE=y in $c"
            return 0
        fi
    done
    die "no .config found (tried KERNEL_CONFIG_FILE, $COMMON_KERNEL_FOLDER/out/.config, $COMMON_KERNEL_FOLDER/.config) -- cannot assert CONFIG_VPNHIDE"
}

[ $# -ge 1 ] || usage
case "$1" in
apply) do_apply ;;
verify) do_verify ;;
record-version) do_record_version ;;
assert-config) do_assert_config ;;
*) usage ;;
esac

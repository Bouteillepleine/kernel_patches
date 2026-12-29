#!/usr/bin/env bash
#
# Patch susfs4ksu's kernel side into a tree that may already carry NoMount.
# ONE copy, called by every builder -- same reasoning as apply_nomount_stack.sh.
#
# WHY THIS EXISTS. susfs4ksu rebases 50_add_susfs_in_gki-*.patch onto one GKI
# sublevel at a time, and OnePlus trees are not that sublevel. On top of that,
# NoMount has already inserted lines inside the very functions susfs patches --
# fs/namei.c, fs/open.c, fs/stat.c, fs/proc/base.c, fs/proc/task_mmu.c -- so a
# hunk's context no longer matches even though no line susfs anchors on has
# changed. Both are absorbed by susfs_patch_surgery.py, which re-anchors a
# rejected hunk by the content it ADDS rather than by its @@ line numbers.
#
# The alternative -- a hand-written kernel_fix variant per tree shape -- works
# but needs a new file for every sublevel and every manifest family. Those
# kernel_fix_* variants were superseded by this and have been deleted.
#
# security/selinux/selinuxfs.c: the enable patch removes the manager's own
# context, access and status handlers and counts on SUSFS's, so they stay in and
# fix_susfs_selinuxfs.py joins them with NoMount's sel_poison_ctx().
#
# A reject the surgery cannot resolve is a HARD FAILURE. Half-applied hiding
# compiles, boots, and lies about what it hides.
#
# A hunk that is MISSING from the patch rejects nothing and so passes every
# check above. susfs regenerated the android16-6.12 patch against a mainline
# rollup loop and lost its Case 4 sus_map guard that way; the build stayed
# green and /proc/<pid>/smaps_rollup kept counting a hidden mapping on the
# contended path. Those are REPAIRS in susfs_patch_surgery.py: unconditional,
# printed as "repaired:", and each decides for itself whether this tree wants
# it, so it stands down again when upstream ships the hunk.
#
# WHICH REJECTS ARE EXPECTED is recorded here, per KMI, and a reject that is
# NOT on the list fails the build with the hunk printed. Without that the
# surgery runs on hunks nobody has looked at, and an upstream susfs change
# arriving as "7 hunks reconciled, build green" is indistinguishable from the
# state we are actually in. The KSU half of this stack already refuses that
# (EXPECTED_SUKISU_REJECTS in the SukiSu builder's configs/apply_susfs_patches.sh
# plus its "Unexpected KernelSU-side .rej" gate); the kernel half had none.
#
# The list is an ALLOWED SET, not an exact one: devices inside one KMI sit on
# different sublevels and reject slightly differently, so an entry that does not
# fire is reported as a plain line and never as a warning -- it fires on some
# other device of the same KMI. Seeded from the SukiSu builder's 26-job
# patch-matrix run against susfs v2.3.0, which covers 26 of its 82 configs; an
# unsampled sublevel that drifts now stops the build instead of being reconciled
# unseen, and the error says what to add.
#
# SUBCOMMANDS. The SukiSu builder cannot use one shot: its own
# configs/apply_susfs_patches.sh applies the kernel patch as part of doing the
# SukiSU-driver side, so the tree side has to run either side of it.
#   prepare   copy susfs's sources in, reconcile the patch, and write the
#             reconciled patch BACK over $SUSFS_FOLDER's copy, because the
#             caller that applies it re-derives that path for itself.
#   apply     apply the reconciled patch at fuzz 0.
#   verify    the post-apply fixups and every assertion, including that each
#             guard sits in the function it belongs to.
#   all       prepare + apply + verify in one process, on a PRIVATE copy of the
#             patch -- so a persistent susfs checkout is left pristine. This is
#             the default and what a builder with no fixer of its own wants.

# ENV CONTRACT:
#   COMMON_KERNEL_FOLDER   kernel source root (fs/, security/, ...)   [required]
#   SUSFS_FOLDER           susfs4ksu checkout                        [required]
#   KSU_FOLDER             KernelSU tree (for the wiring assertions)  [required]
#   ANDROID_VER KERNEL_VER used to pick the patch when SUSFS_KERNEL_BRANCH is unset
#   SUSFS_KERNEL_BRANCH    overrides that, e.g. gki-android16-6.12
#   GITHUB_ENV             optional; SUSVER is exported there when set
set -euo pipefail

die() { echo "::error::apply_susfs_kernel: $*" >&2; exit 1; }
note() { echo "   $*"; }

CMD="${1:-all}"
case "$CMD" in
all | prepare | apply | verify) ;;
*) echo "usage: $0 [all|prepare|apply|verify]" >&2; exit 2 ;;
esac

for v in COMMON_KERNEL_FOLDER SUSFS_FOLDER KSU_FOLDER; do
    [ -n "${!v:-}" ] || die "$v is not set"
done
[ -d "$COMMON_KERNEL_FOLDER/fs" ] || die "COMMON_KERNEL_FOLDER=$COMMON_KERNEL_FOLDER has no fs/"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SURGERY="$HERE/susfs_patch_surgery.py"
GUARDS="$HERE/assert_guard_sites.py"
# Files a KMI carries a hand port of, in place of susfs's hunks for them: 6.18
# rewrote fs/namespace.c's mount-id allocation (IDA -> mnt_id_xa) and its list
# types, so even the hunks that still apply there do not compile.
PORTS="$HERE/../common/_susfs/${ANDROID_VER:-}-${KERNEL_VER:-}"
[ -f "$PORTS/ported_from" ] || PORTS=""
[ -f "$SURGERY" ] || die "$SURGERY is missing"
[ -f "$GUARDS" ] || die "$GUARDS is missing"

BRANCH="${SUSFS_KERNEL_BRANCH:-gki-${ANDROID_VER:?}-${KERNEL_VER:?}}"
SRC_PATCH="$SUSFS_FOLDER/kernel_patches/50_add_susfs_in_${BRANCH}.patch"
[ -f "$SRC_PATCH" ] || {
    echo "::error::apply_susfs_kernel: no kernel patch for $BRANCH"
    find "$SUSFS_FOLDER/kernel_patches" -maxdepth 1 -name '50_add_susfs_in_*.patch' | sort
    exit 1
}

cd "$COMMON_KERNEL_FOLDER"

# ---------------------------------------------------------------------------
# The expected-reject record. One line per hunk: <file:hunk> then why it
# rejects -- what the hunk IS and what it lands on top of, because that is what
# you need to know when one of them changes.
# ---------------------------------------------------------------------------
expected_rejects() {
    # Common to every KMI: susfs and NoMount guard the same statement here.
    cat <<'EOT'
fs/proc/base.c:4            the sus_map skip in proc_map_files_readdir(); pathhide_mapfiles skips at the same `if (!vma->vm_file) continue;`
fs/proc/task_mmu.c:3        the sus_kstat/OPEN_REDIRECT spoof in show_map_vma(); the hookless engine overrides dev/ino at the same statement
fs/proc/task_mmu.c:4        the sus_map guard at the head of show_smap(); pathhide renames that body to ph_show_smap() on 5.10-6.1, and Android's VMA-padding rework moved the statement susfs anchors on
fs/proc/task_mmu.c:5        the show_smaps_rollup() bypass; same loop pathhide walks, and the padding rework renamed its guard
EOT
    case "${ANDROID_VER}-${KERNEL_VER}" in
    android12-5.10) cat <<'EOT'
fs/namei.c:21               OPEN_REDIRECT in do_o_path(); ghost_o_path.patch guards the same `if (!error) {`
fs/stat.c:5                 the su-compat filename declaration in vfs_statx(); ghost_statx declares ghost_hidden_path() on the same anchor
fs/stat.c:6                 the su-compat preamble at vfs_statx()'s retry: label
EOT
        ;;
    android13-5.15) cat <<'EOT'
fs/Makefile:1               obj-$(CONFIG_KSU_SUSFS) += susfs.o; the hookless engine added its own obj line in the same region
fs/namei.c:18               OPEN_REDIRECT in do_o_path(); ghost_o_path.patch guards the same `if (!error) {`
fs/namespace.c:1            the susfs extern block; anchored on includes that move by sublevel
fs/open.c:1                 the susfs declarations; ghost_access/ghost_open/ghost_truncate sit in the same include region
fs/proc/task_mmu.c:1        the susfs extern block; anchored on includes that move by sublevel
fs/stat.c:4                 the su-compat preamble in vfs_statx(); ghost_statx declares ghost_hidden_path() on the same anchor
fs/stat.c:5                 the su-compat filename declaration in vfs_statx()
mm/memory.c:1               the SUS_MAP include; anchored on includes that move by sublevel
EOT
        ;;
    android14-6.1) cat <<'EOT'
fs/Makefile:1               obj-$(CONFIG_KSU_SUSFS) += susfs.o; the hookless engine added its own obj line in the same region
fs/exec.c:1                 the susfs_def.h include; anchored on #include <linux/dma-buf.h>, which older sublevels do not carry
fs/namei.c:18               OPEN_REDIRECT in do_o_path(); ghost_o_path.patch guards the same `if (!error) {`
fs/namespace.c:1            the susfs extern block; anchored on includes that move by sublevel
fs/proc/base.c:1            the susfs_def.h include; anchored on #include <uapi/linux/lsm.h>, which older sublevels do not carry
fs/stat.c:4                 the su-compat preamble in vfs_statx(); ghost_statx declares ghost_hidden_path() on the same anchor
EOT
        ;;
    android15-6.6) cat <<'EOT'
fs/exec.c:1                 the susfs_def.h include; anchored on #include <linux/dma-buf.h>, which older sublevels do not carry
fs/namei.c:18               OPEN_REDIRECT in do_o_path(); ghost_o_path.patch guards the same `if (!error) {`
fs/proc/base.c:1            the susfs_def.h include; anchored on #include <uapi/linux/lsm.h>, which older sublevels do not carry
fs/stat.c:4                 the su-compat preamble in vfs_statx(); ghost_statx declares ghost_hidden_path() on the same anchor
EOT
        ;;
    android16-6.12) cat <<'EOT'
fs/exec.c:1                 the susfs_def.h include; anchored on #include <linux/dma-buf.h>, which older sublevels do not carry
fs/namei.c:18               OPEN_REDIRECT in do_o_path(); ghost_o_path.patch guards the same `if (!error) {`
fs/proc/base.c:1            the susfs_def.h include; anchored on #include <uapi/linux/lsm.h>, which older sublevels do not carry
fs/proc/task_mmu.c:6        the show_smaps_rollup() bypass label; folded in with hunk #5
fs/stat.c:6                 the su-compat preamble in vfs_statx(); ghost_statx declares ghost_hidden_path() on the same anchor
security/selinux/hooks.c:1  the susfs extern block; anchored on #define SELINUX_INODE_INIT_XATTRS 1
EOT
        ;;
    android17-6.18) cat <<'EOT'
fs/Makefile:1               the susfs.o line; 6.18's obj-y list ends in file_attr.o
fs/namei.c:3                found_sus_path in lookup_one_qstr_excl(); 6.18 declares dir bare and assigns it later
fs/namei.c:5                the sus_path retry in lookup_one_qstr_excl(); 6.18 moved the -ENOENT/-EEXIST checks into it under found:
fs/namei.c:8                the sus_path drop in lookup_fast()'s ref-walk branch; 6.18 d_revalidate() takes the parent inode and name
fs/namei.c:18               OPEN_REDIRECT in do_o_path(); ghost_o_path.patch guards the same `if (!error) {`
fs/namei.c:22               OPEN_REDIRECT in vfs_readlink(); 6.18 readlink_copy() takes a length and cached links return early
fs/open.c:2                 the susfs extern block; anchored after access_override_creds(), which 6.18 rewrote
fs/readdir.c:5              buf.sb in old_readdir; every 6.18 readdir syscall tests fd_empty(f), not !fd_file(f)
fs/readdir.c:6              the sb member of getdents_callback; 6.18 struct linux_dirent context drifted
fs/readdir.c:7              filldir()'s inode declaration; 6.18 adds `unsigned int flags = d_type;`
fs/readdir.c:8              filldir()'s sus_path skip; 6.18 tests FILLDIR_FLAG_NOINTR before signal_pending()
fs/readdir.c:9              buf.sb in getdents; fd_empty(f)
fs/readdir.c:10             the sb member of getdents_callback64; context drifted
fs/readdir.c:11             filldir64()'s inode declaration; `unsigned int flags = d_type;`
fs/readdir.c:12             filldir64()'s sus_path skip; FILLDIR_FLAG_NOINTR
fs/readdir.c:13             buf.sb in getdents64; fd_empty(f)
fs/readdir.c:17             buf.sb in compat old_readdir; fd_empty(f)
fs/readdir.c:18             the sb member of compat_getdents_callback; context drifted
fs/readdir.c:19             compat_filldir()'s inode declaration; `unsigned int flags = d_type;`
fs/readdir.c:20             compat_filldir()'s sus_path skip; FILLDIR_FLAG_NOINTR
fs/readdir.c:21             buf.sb in compat getdents; fd_empty(f)
fs/stat.c:1                 the susfs include and extern block; 6.18 includes trace/events/timestamp.h
fs/stat.c:2                 sus_kstat in vfs_getattr_nosec(); 6.18 checks ->getattr()'s result, then does bdev_statx()
fs/stat.c:3                 the init.rc fstat hook in vfs_fstat(); 6.18 returns vfs_getattr() directly
fs/stat.c:4                 the sus_kstat mnt_id spoof in vfs_statx_path(); 6.18 takes a const path
fs/stat.c:6                 the su-compat preamble in vfs_statx(); 6.18 has statx_lookup_flags()
mm/memory.c:2               the sus_map stop in __access_remote_vm(); 6.18 declares struct folio there
scripts/kallsyms.c:1        the symbol-hide flag; 6.15 dropped --absolute-percpu, which it anchors on
scripts/kallsyms.c:3        the --ksu-susfs-symbol-hide option; same
scripts/link-vmlinux.sh:1   the --ksu-susfs-symbol-hide flag; same
security/selinux/hooks.c:1  the susfs extern block; anchored on #define SELINUX_INODE_INIT_XATTRS 1
EOT
        ;;
    *) die "no expected-reject record for ${ANDROID_VER:-?}-${KERNEL_VER:-?}" ;;
    esac
}

gate() { # gate <patch> <rejects...>
    local patch="$1" allowed unknown="" unused="" r spec
    shift
    allowed="$(expected_rejects | awk 'NF && $1 !~ /^#/ { print $1 }')"
    [ -n "$allowed" ] || die "the expected-reject record came back empty"
    for r in "$@"; do
        grep -qxF -- "$r" <<< "$allowed" || unknown="$unknown $r"
    done
    if [ -n "$unknown" ]; then
        echo "::error::apply_susfs_kernel: susfs hunks reject on ${ANDROID_VER}-${KERNEL_VER} that this stack has no record of:$unknown"
        echo "susfs4ksu has changed shape, or this tree has. Read the hunks below, decide where each"
        echo "one belongs, and add it to expected_rejects() in scripts/apply_susfs_kernel.sh with a"
        echo "reason -- or give it a named rule in scripts/susfs_patch_surgery.py if it needs placing"
        echo "by content rather than by context."
        python3 -I "$SURGERY" --show "$patch" . $unknown
        exit 1
    fi
    while read -r spec _; do
        [ -n "$spec" ] || continue
        printf '%s\n' "$@" | grep -qxF -- "$spec" || unused="$unused $spec"
    done <<< "$allowed"
    [ -z "$unused" ] || note "on record but clean here (another sublevel of this KMI rejects them):$unused"
}

# Each port names the fingerprint of the susfs hunks it was made from. When
# susfs changes them the port is stale, and building it would ship the old
# behaviour under the new version, so that stops the build instead.
drop_ported() { # drop_ported <patch>
    local patch="$1" want file have stale="" drops=()
    while read -r want file; do
        case "$want" in '' | '#'*) continue ;; esac
        [ -f "$PORTS/$file.patch" ] || die "$PORTS/ported_from names $file but there is no $file.patch"
        have="$(python3 -I "$SURGERY" --fingerprint "$file" "$patch")"
        [ "$have" = "$want" ] || stale="$stale $file"
        drops+=(--drop "$file")
    done < "$PORTS/ported_from"
    if [ -n "$stale" ]; then
        echo "::error::apply_susfs_kernel: susfs changed its hunks for:$stale since common/_susfs/$(basename "$PORTS") was ported."
        echo "Re-port them from $(basename "$SRC_PATCH") and update the fingerprints in ported_from:"
        for file in $stale; do echo "  $(python3 -I "$SURGERY" --fingerprint "$file" "$patch")  $file"; done
        exit 1
    fi
    python3 -I "$SURGERY" --drop-only "${drops[@]}" "$patch" . >/dev/null
    note "hand ports in place of susfs's hunks: $(awk '$1 !~ /^#/ && NF { printf "%s ", $2 }' "$PORTS/ported_from")"
}

apply_ports() {
    local want file
    while read -r want file; do
        case "$want" in '' | '#'*) continue ;; esac
        patch -p1 -F0 --forward < "$PORTS/$file.patch" >/dev/null ||
            die "hand port $file.patch does not apply at fuzz 0"
    done < "$PORTS/ported_from"
}

do_prepare() { # do_prepare <patch-to-reconcile>
    local patch="$1" rejects sublevel
    sublevel="$(grep -m1 '^SUBLEVEL' Makefile | tr -d ' ' || true)"
    note "tree: ${ANDROID_VER:-?}-${KERNEL_VER:-?} ${sublevel:-SUBLEVEL=?}  patch: $(basename "$SRC_PATCH") ($BRANCH)"

    rejects="$(patch -p1 -F0 --forward --dry-run < "$patch" 2>&1 |
        awk '/^checking file/{f=$3} /Hunk #[0-9]+ FAILED/{n=$2; gsub("#","",n); print f":"n}')" || true
    if [ -n "$rejects" ]; then
        note "hunks that do not fit this tree:"
        printf '%s\n' "$rejects" | sed 's/^/     /'
    else
        note "the patch fits as-is; nothing to reconcile"
    fi

    gate "$patch" $rejects
    python3 -I "$SURGERY" "$patch" . $rejects

    if ! patch -p1 -F0 --forward --dry-run < "$patch" >/dev/null 2>&1; then
        echo "::error::apply_susfs_kernel: the patch still rejects after reconciliation"
        echo "The hunk numbers below are positions in the RECONCILED patch, not in"
        echo "$(basename "$SRC_PATCH"): reconciliation drops hunks and that renumbers"
        echo "the rest, so #N here is the Nth surviving hunk of that file. Count @@"
        echo "headers in the original to find it."
        patch -p1 -F0 --forward --dry-run < "$patch" 2>&1 | grep -E '^(checking file|Hunk .*FAILED)' || true
        exit 1
    fi
}

do_apply() { # do_apply <reconciled-patch>
    local left
    # susfs's own sources go in with the patch, not before it: `prepare` has to
    # dry-run against the tree the caller will apply to, and a caller with its
    # own fixer copies them itself.
    cp "$SUSFS_FOLDER/kernel_patches/fs/"*.c fs/
    cp "$SUSFS_FOLDER/kernel_patches/include/linux/"*.h include/linux/
    patch -p1 -F0 --forward < "$1" >/dev/null
    find . -name '*.orig' -delete
    left="$(find . -name '*.rej' | sort)"
    [ -z "$left" ] || die "rejects left: $(echo "$left" | tr '\n' ' ')"
}

do_verify() {
    local tm=fs/proc/task_mmu.c before SUSVER SH SL f n=0 edited

    # OPEN_REDIRECT calls VMA_PAD_START() and __fold_filemap_fixup_entry(), which
    # only exist on GKI branches carrying Google's page-size-migration work.
    before="$(md5sum "$tm" | cut -d' ' -f1)"
    # Where it exists, a redirected library needs both or its lines overlap.
    grep -rqs 'define VMA_PAD_START' include/linux/ ||
        sed -i -E 's@^([[:blank:]]{3,})end = VMA_PAD_START\(vma\);[[:blank:]]*$@\1end = vma->vm_end;@' "$tm"
    grep -rqs '__fold_filemap_fixup_entry(' include/linux/ ||
        sed -i -E '/^[[:blank:]]{3,}__fold_filemap_fixup_entry\(/d' "$tm"
    # ...and returns early on __VM_NO_COMPAT, which 6.18 removed along with the
    # stock check that block mirrors.
    if ! grep -rqs 'define __VM_NO_COMPAT' include/ arch/arm64/include/; then
        sed -i '/^\t\t\t\tif (flags & __VM_NO_COMPAT) {$/,/^\t\t\t\t}$/d' "$tm"
        ! grep -q '__VM_NO_COMPAT' "$tm" || die "could not drop the __VM_NO_COMPAT test from $tm"
    fi
    [ "$before" = "$(md5sum "$tm" | cut -d' ' -f1)" ] ||
        note "neutralised OPEN_REDIRECT VMA_PAD_START/__fold/__VM_NO_COMPAT references in $tm"

    # 6.18 split the cred half of task_security_struct out as
    # cred_security_struct, which selinux_cred() now returns. susfs's copy of
    # selinux_lsm_setattr() still declares the old type; the fields are the same.
    if grep -q 'struct cred_security_struct \*selinux_cred(' security/selinux/include/objsec.h 2>/dev/null &&
        grep -q '^static int susfs_selinux_lsm_setattr(' security/selinux/hooks.c; then
        sed -i '/^static int susfs_selinux_lsm_setattr(/,/^}/s/^\tstruct task_security_struct \*tsec;$/\tstruct cred_security_struct *tsec;/' security/selinux/hooks.c
        awk '/^static int susfs_selinux_lsm_setattr\(/{f=1} f&&/struct task_security_struct/{bad=1} f&&/^}/{f=0} END{exit bad}' security/selinux/hooks.c ||
            die "susfs_selinux_lsm_setattr() still uses task_security_struct"
        note "susfs_selinux_lsm_setattr(): tsec is a cred_security_struct on this tree"
    fi

    # 6.18 renumbered LOOKUP_*: susfs's ND_FLAGS_LOOKUP_LAST became LOOKUP_NO_MAGICLINKS.
    python3 -I "$HERE/fix_susfs_nd_flags.py" . || die "ND_FLAGS_LOOKUP_LAST collides with LOOKUP_*"

    # The susfs preinit hooks in fs/exec.c are for KSU trees without their own.
    if grep -q '#ifndef KSU_NO_PREINIT' fs/exec.c && ! grep -q '^#define KSU_NO_PREINIT' fs/exec.c; then
        if grep -rqs 'ksu_setup_preinit_file' "$KSU_FOLDER/kernel"; then
            note "the KSU tree provides preinit; leaving the susfs preinit hooks enabled"
        else
            sed -i '0,/^#ifdef CONFIG_KSU_SUSFS$/s//#ifndef KSU_NO_PREINIT\n#define KSU_NO_PREINIT\n#endif\n&/' fs/exec.c
            grep -q '^#define KSU_NO_PREINIT$' fs/exec.c || die "could not define KSU_NO_PREINIT in fs/exec.c"
            note "defined KSU_NO_PREINIT; this KSU tree has no preinit"
        fi
    fi

    # The enable patch rewrites my_setprocattr()'s signature in the KSU tree and
    # drops __nocfi from it. NoMount's _hook family put its timing probe in that
    # function and its verifier locates the function by `__nocfi .*setprocattr`, so
    # without this the probe is still there and still correct while `verify` reports
    # it as missing. Restoring the qualifier is also right on its own terms: the
    # function is reached through a patched LSM slot, which is an indirect call.
    SH="$KSU_FOLDER/kernel/feature/selinux_hide.c"
    if [ -f "$SH" ] && grep -q 'ksu_probe_ctx' "$SH" && ! grep -q '__nocfi .*setprocattr' "$SH"; then
        sed -i -E 's/^((static )?int )(my_setprocattr\(const char)/\1__nocfi \3/' "$SH"
        grep -q '__nocfi .*my_setprocattr' "$SH" ||
            die "could not restore __nocfi on my_setprocattr() in $SH"
        note "restored __nocfi on my_setprocattr(); the enable patch had rewritten its signature"
    fi

    # The enable patch reads strncpy()'s return value, a pointer, as a length, so
    # every file name in the su log came out empty.
    SL="$KSU_FOLDER/kernel/sulog/event.c"
    if grep -qs '^    ret = strncpy(dst, filename, dst_len);$' "$SL"; then
        sed -i 's/^    ret = strncpy(dst, filename, dst_len);$/    strncpy(dst, filename, dst_len);\n    ret = strnlen(filename, dst_len);/' "$SL"
        note "su log: the file name length comes from strnlen()"
    fi
    ! grep -qsE '= *strncpy\(' "$SL" || die "$SL still takes a length from strncpy()"
    if [ "$KERNEL_VER" != 6.18 ] && [ -f "$KSU_FOLDER/kernel/feature/sucompat.c" ]; then
        python3 -I "$HERE/fix_susfs_sulog.py" "$KSU_FOLDER" || die "could not repair the su log"
    fi

    # ---- assertions ---------------------------------------------------------
    edited="$(awk '/^\+\+\+ b\//{f=substr($2,3)} /^@@/&&f{print f; f=""}' "$SRC_PATCH")"
    # BakaSU and FinaSU answer selinuxfs themselves, so their builders take its hunks out of the patch.
    if grep -qx 'security/selinux/selinuxfs\.c' <<< "$edited"; then
        python3 -I "$HERE/fix_susfs_selinuxfs.py" . "$KSU_FOLDER" || die "the SELinux hiding is not wired up"
    else
        ! grep -qE 'fake_status|susfs_sel_write' security/selinux/selinuxfs.c || die "SUSFS selinuxfs hunks are in, but not in its patch"
        SH="$KSU_FOLDER/kernel/feature/selinux_hide.c"
        if grep -qs '^void initialize_fake_status(' "$SH" && ! grep -q '^static void initialize_fake_status(' "$SH"; then
            die "the KSU tree counts on SUSFS's selinuxfs.c, and the patch has none"
        fi
    fi
    # Every guard in the function it belongs to -- the symbol checks below prove a
    # hunk was not DROPPED, and cannot see one that was placed in the wrong body.
    python3 -I "$GUARDS" .
    # The symbols are in SUSFS's own files too, so ask each file its patch edits.
    while read -r f; do
        grep -qsi susfs "$f" || die "$f has none of the SUSFS edits"
        n=$((n + 1))
    done <<< "$edited"
    [ "$n" -ge 10 ] || die "read only $n file names from $SRC_PATCH"
    grep -q 'obj-$(CONFIG_KSU_SUSFS) += susfs.o' fs/Makefile || die "fs/Makefile does not build susfs.o"
    grep -q 'susfs_init[[:space:]]*();' "$KSU_FOLDER/kernel/core/init.c" || die "susfs_init() is not called from the KSU tree"
    if awk '/^enum clear_refs_types \{/{f=1} f&&/CONFIG_KSU_SUSFS/{bad=1} f&&/^\};/{f=0} END{exit !bad}' "$tm"; then
        die "a susfs guard landed inside enum clear_refs_types in $tm"
    fi

    SUSVER="$(grep '#define SUSFS_VERSION' include/linux/susfs.h | awk -F'"' '{print $2}')"
    [ -n "$SUSVER" ] || die "could not read SUSFS_VERSION from include/linux/susfs.h"
    [ -z "${GITHUB_ENV:-}" ] || echo "SUSVER=$SUSVER" >> "$GITHUB_ENV"
    echo "✅ SUSFS $SUSVER patched into ${ANDROID_VER:-?}-${KERNEL_VER:-?}"
}

case "$CMD" in
prepare | apply)
    [ -z "$PORTS" ] || die "${ANDROID_VER}-${KERNEL_VER} carries hand ports, which only the all mode applies"
    ;;
esac

case "$CMD" in
prepare)
    # Reconcile in place: the caller applies the patch itself and re-derives
    # this path, so it has to see the reconciled version.
    do_prepare "$SRC_PATCH"
    note "reconciled patch written back to $SRC_PATCH"
    ;;
apply)
    do_apply "$SRC_PATCH"
    ;;
verify)
    do_verify
    ;;
all)
    # Private copy: a persistent susfs checkout stays pristine.
    WORK="$(mktemp -d)"
    trap 'rm -rf "$WORK"' EXIT
    cp "$SRC_PATCH" "$WORK/50_add.patch"
    [ -z "$PORTS" ] || drop_ported "$WORK/50_add.patch"
    do_prepare "$WORK/50_add.patch"
    do_apply "$WORK/50_add.patch"
    [ -z "$PORTS" ] || apply_ports
    do_verify
    ;;
esac

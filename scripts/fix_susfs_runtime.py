#!/usr/bin/env python3
"""fix_susfs_runtime.py <common kernel dir> [KernelSU dir]

Repairs that need the tree as SUSFS left it, for every manager:
- the susfs_show_* copies in fs/proc_namespace.c get the ghost_hidden_mount() guard
- 6.12+: hidden mounts get unique ids of their own, so mount lists skip nothing
- 6.12+: the unlock watch uses an event these kernels deliver
- KernelSU unmounts modules before it marks the process as unmounted
- fdinfo: a path that is too long no longer crashes, and no mount id of a hidden mount
A tree without SUSFS is left alone. A shape it does not know is an error.
"""
import os, re, sys

C = sys.argv[1]
KSU = sys.argv[2] if len(sys.argv) > 2 else ""


def die(m):
    sys.exit("::error::fix_susfs_runtime: " + m)


def read(p):
    return open(p, encoding="utf-8", errors="surrogateescape").read() if os.path.exists(p) else ""


def write(p, s):
    open(p, "w", encoding="utf-8", errors="surrogateescape").write(s)


def show_guards():
    p = C + "/fs/proc_namespace.c"
    s = read(p)
    if not re.search(r"^static int susfs_show_\w+\(", s, re.M):
        return
    if "ghost_hidden_mount(" not in s:
        print("susfs_show_*: no ghost guard on this tree")
        return
    for fn in ("susfs_show_vfsmnt", "susfs_show_mountinfo", "susfs_show_vfsstat"):
        m = re.search(r"^static int " + fn + r"\(.*?^}\n", s, re.S | re.M)
        if not m:
            die(fn + "() is gone from fs/proc_namespace.c")
        b = m[0]
        if "ghost_hidden_mount(mnt)" in b:
            continue
        n, c = re.subn(r"(\tif \(r->mnt_id >= DEFAULT_KSU_MNT_ID\)\n\t\treturn (?:0|SEQ_SKIP);\n)",
                       r"\1\t{\n\t\textern bool ghost_hidden_mount(struct vfsmount *mnt);\n\n"
                       r"\t\tif (ghost_hidden_mount(mnt))\n\t\t\treturn SEQ_SKIP;\n\t}\n", b)
        if c != 1:
            die("cannot place the mount guard in " + fn + "()")
        s = s.replace(b, n)
    write(p, s)
    print("susfs_show_*: mount guard in place")


def mount_ids():
    p = C + "/fs/namespace.c"
    s = read(p)
    if "sus_mnt_id_ctr" not in s:
        return
    n, c = re.subn(r"= (?:atomic64_read\(&mnt_id_ctr\)|READ_ONCE\(mnt_id_ctr\)) \+ (atomic64_inc_return\(&sus_mnt_id_ctr\);)",
                   r"= \1", s)
    n, i = re.subn(r"(static atomic64_t sus_mnt_id_ctr = ATOMIC64_INIT\()0\);", r"\g<1>1ULL << 40);", n)
    # the comments describe the old sum
    n = re.sub(r"^\t\t// - Do not inc the original mnt_id_ctr, instead, we do\n(?:\t\t//.*\n)+",
               "\t\t// - Do not inc the original mnt_id_ctr, these ids have a range of their own\n", n, flags=re.M)
    if (c, i) == (0, 0) and "ATOMIC64_INIT(1ULL << 40)" in s:
        return
    if (c, i) != (2, 1):
        die("the ids of hidden mounts are allocated in a new way (%d, %d)" % (c, i))
    write(p, n)
    print("hidden mounts: unique ids from a range of their own")


def unlock_watch():
    mk = read(C + "/Makefile")
    ver = tuple(int(re.search(r"^%s *= *(\d+)" % k, mk, re.M)[1]) for k in ("VERSION", "PATCHLEVEL"))
    p = C + "/fs/susfs.c"
    s = read(p)
    if ver < (6, 12) or "susfs_watch_dir_data_media_0" not in s:
        return
    old = ".mask = (FS_EVENT_ON_CHILD | FS_ISDIR | FS_OPEN_PERM)"
    if s.count(old) == 1:
        write(p, s.replace(old, old.replace("FS_OPEN_PERM", "FS_OPEN")))
        print("unlock watch: FS_OPEN")
    elif "FS_OPEN_PERM" in s:
        die("the unlock watch in fs/susfs.c has a new shape")


MARK = "susfs_set_current_proc_umounted();"


def umount_order():
    if not KSU or "susfs_set_current_proc_umounted" not in read(C + "/include/linux/susfs.h") + read(C + "/include/linux/susfs_def.h"):
        return
    p = KSU + "/kernel/hook/setuid_hook.c"
    s = read(p)
    m = re.search(r"^static int handle_zygote_setresuid\(.*?^}\n", s, re.S | re.M)
    if m and "ksu_handle_umount(" in m[0]:
        b = m[0]
        call = re.search(r"^([ \t]*)ksu_handle_umount\([^;]*;\n", b, re.M)
        if MARK not in b[:call.start()] and MARK in b[call.end():]:
            return
        n, c = re.subn(r"^[ \t]*" + re.escape(MARK) + r"\n(?=[ \t]*goto do_umount;\n)", "", b, flags=re.M)
        if not c or MARK in n or n.count("goto do_umount;") != c:
            die("handle_zygote_setresuid() has a new shape, check the unmount order")
        n = n.replace(call[0], call[0] + call[1] + MARK + "\n")
        write(p, s.replace(b, n))
        print("umount: the process is marked after its modules are unmounted")
        return
    m = re.search(r"^int ksu_handle_umount\(.*?^}\n", read(KSU + "/kernel/feature/kernel_umount.c"), re.S | re.M)
    if m and MARK in m[0] and 0 <= m[0].rfind("try_umount(") < m[0].index(MARK):
        return
    if any(MARK in read(os.path.join(d, f)) for d, _, fs in os.walk(KSU + "/kernel") for f in fs if f.endswith(".c")):
        die("no known place marks the process as unmounted")


PATH_ON, PATH_OFF = "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n", "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"


def body(s, name, where):
    m = re.search(r"^(?:static |struct |int )[^\n;{}]*\b" + name + r"\((?:[^;{}]*)\)\n\{.*?^\}\n", s, re.S | re.M)
    if not m:
        die("%s() is not in %s" % (name, where))
    return m[0]


def sub(b, old, new, what, n=1, rx=False):
    c = len(re.findall(old, b, re.S | re.M)) if rx else b.count(old)
    if c != n:
        die("%s has a new shape (%d of %d)" % (what, c, n))
    return re.sub(old, new, b, flags=re.S | re.M) if rx else b.replace(old, new)


def fdinfo():
    p = C + "/fs/proc/fd.c"
    s = read(p)
    if "\t\t\tif (!dpath) {\n" in s:
        b = body(s, "seq_show", "fs/proc/fd.c")
        n = sub(b, "if (!dpath) {", "if (IS_ERR_OR_NULL(dpath)) {", "seq_show()")
        n = sub(n, "\t\t\tint mnt_id = real_mount(file->f_path.mnt)->mnt_id;\n",
                "\t\t\tint mnt_id = susfs_get_non_sus_mnt_id_from_mnt(real_mount(file->f_path.mnt));\n", "seq_show()")
        m = re.search(r"\t\t\tseq_printf\(m, (\"[^;]*?),\n\t+\(long long\)file->f_pos, f_flags,\n\t+susfs_get_non_sus_mnt_id_from_mnt\(mnt\),\n[^;]*;\n", n)
        if not m:
            die("seq_show() has a new shape")
        n = sub(n, "out_kfree:\n\t\t\tkfree(pathname);\n\t\t\tgoto orig_flow;\n",
                "out_kfree:\n\t\t\tkfree(pathname);\n" + m[0].replace("d_backing_inode(path.dentry)", "file_inode(file)") +
                "\t\t\tgoto bypass_orig_flow;\n", "seq_show()")
        write(p, s.replace(b, n))
        print("fdinfo: long paths and mount ids")
    elif "susfs_get_non_sus_mnt_id_from_mnt" in s and "IS_ERR_OR_NULL(dpath)" not in s:
        die("seq_show() in fs/proc/fd.c has a new shape")
    p = C + "/fs/notify/fdinfo.c"
    s = read(p)
    if "if (!dpath) {" in s:
        write(p, sub(s, "if (!dpath) {", "if (IS_ERR_OR_NULL(dpath)) {", "inotify_fdinfo()"))
    left = [f for d, _, fs in os.walk(C + "/fs") for f in fs if f.endswith(".c") and re.search(r"if \(!dpath\)", read(os.path.join(d, f)))]
    if left:
        die("d_path() result is not tested for an error in " + " ".join(left))


show_guards()
mount_ids()
unlock_watch()
umount_order()
if "susfs_is_inode_sus_path" in read(C + "/fs/susfs.c"):
    fdinfo()

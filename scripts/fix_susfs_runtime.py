#!/usr/bin/env python3
"""fix_susfs_runtime.py <common kernel dir> [KernelSU dir]

Repairs that need the tree as SUSFS left it, for every manager:
- the susfs_show_* copies in fs/proc_namespace.c get the ghost_hidden_mount() guard
- 6.12+: hidden mounts get unique ids of their own, so mount lists skip nothing
- 6.12+: the unlock watch uses an event these kernels deliver
- KernelSU unmounts modules before it marks the process as unmounted
- common/_susfs/marks.patch: hidden paths, sus_kstat, redirects and sus_map keep
  working after the kernel freed the inode, and an app sees its own Android/data folder
- a hidden name is answered with an empty dentry of its own, which never reaches the
  file system, and open() checks the name after the file system looked it up too
- a path below a hidden file is answered like one below a missing name
- folder listings are filtered by name where the inode number says nothing
- fdinfo: a path that is too long no longer crashes, and no mount id of a hidden mount
- sus_kstat shows the mount id the reader has, mountinfo no id of a hidden mount
- pagemap and smaps_rollup: a sus_map mapping looks like a hole, also after a pause
- a copy of an early root mount gives its mount id back
A tree without SUSFS is left alone. A shape it does not know is an error.
"""
import os, re, subprocess, sys

C = sys.argv[1]
KSU = sys.argv[2] if len(sys.argv) > 2 else ""


def die(m):
    sys.exit("::error::fix_susfs_runtime: " + m)


def read(p):
    return open(p, encoding="utf-8", errors="surrogateescape").read() if os.path.exists(p) else ""


def write(p, s):
    open(p, "w", encoding="utf-8", errors="surrogateescape").write(s)


def want(s, name, where):
    """SUSFS is in the tree, so a missing name means it was renamed, not absent."""
    if name not in s:
        die("%s has no %s, check the repairs against this SUSFS" % (where, name))


def version():
    mk = read(C + "/Makefile")
    return tuple(int(re.search(r"^%s *= *(\d+)" % k, mk, re.M)[1]) for k in ("VERSION", "PATCHLEVEL"))


def show_guards():
    p = C + "/fs/proc_namespace.c"
    s = read(p)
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
    if version() < (6, 12):
        return
    want(s, "sus_mnt_id_ctr", "fs/namespace.c")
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


def unshared_flag():
    """A copy of a mount root unshared early takes a normal id, but kept the flag that says never free it."""
    p = C + "/fs/namespace.c"
    s = read(p)
    f = "VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT"
    want(s, f, "fs/namespace.c")
    b = body(s, "clone_mnt", "fs/namespace.c")
    if "mnt_flags &= ~" + f not in b:
        a = "\tif (unlikely(is_mnt_ksu_unshared))\n\t\tmnt->mnt.mnt_flags |= " + f + ";\n"
        s = s.replace(b, sub(b, a, "\tmnt->mnt.mnt_flags &= ~" + f + ";\n" + a, "clone_mnt()"))
        write(p, s)
        print("mount ids: a copy of an early root mount gives its id back")


def unlock_watch():
    p = C + "/fs/susfs.c"
    s = read(p)
    if version() < (6, 12):
        return
    want(s, "susfs_watch_dir_data_media_0", "fs/susfs.c")
    old = ".mask = (FS_EVENT_ON_CHILD | FS_ISDIR | FS_OPEN_PERM)"
    if s.count(old) == 1:
        write(p, s.replace(old, old.replace("FS_OPEN_PERM", "FS_OPEN")))
        print("unlock watch: FS_OPEN")
    elif "FS_OPEN_PERM" in s:
        die("the unlock watch in fs/susfs.c has a new shape")


MARK = "susfs_set_current_proc_umounted();"


def umount_order():
    if not KSU:
        return
    want(read(C + "/include/linux/susfs.h") + read(C + "/include/linux/susfs_def.h"), "susfs_set_current_proc_umounted", "include/linux/susfs*.h")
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


# susfs_is_inode_sus_path() before and since SUSFS of 2026-12-31. marks.patch is cut against the new one.
ROOT_OLD = "\tif (uid < 10000) {\n\t\treturn false;\n\t}\n\n\tif (!inode->i_mapping) {\n"
ROOT_NEW = """	// Make sure we target for user apps only.
	if (uid < 10000)
		return false;

	// Make sure root allowed apps can always see the sus paths.
	if (!current->seccomp.mode)
		return false;

	if (!inode->i_mapping) {
"""
ROOT_SEES = """	/* no seccomp filter: an app with root, it sees everything */
	if (!current->seccomp.mode)
		return false;

"""


def marks():
    s = read(C + "/fs/susfs.c")
    if "susfs_restore_mark(" in s:
        return
    old = s.count(ROOT_OLD) == 1
    if old:
        write(C + "/fs/susfs.c", s.replace(ROOT_OLD, ROOT_NEW))
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common", "_susfs", "marks.patch")
    r = subprocess.run(["patch", "-p1", "-F0", "--forward", "--no-backup-if-mismatch", "-d", C, "-i", os.path.abspath(p)],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if r.returncode:
        die("common/_susfs/marks.patch does not fit fs/susfs.c of this SUSFS\n" + r.stdout + r.stderr)
    if old:
        # that SUSFS hides them from every app, with or without a seccomp filter
        s = sub(read(C + "/fs/susfs.c"), ROOT_SEES, "", "susfs_is_inode_sus_path_for()")
        write(C + "/fs/susfs.c", sub(s, " || !current->seccomp.mode ||", " ||", "susfs_is_dirent_sus_path()"))
    print("marks: kept in a table when the inode leaves memory")


HIDDEN = "susfs_is_inode_sus_path(dentry->d_inode)"

ABSENT = PATH_ON + """/*
 * What a lookup gets for a hidden name: a negative dentry of its own. It is not
 * hashed and the file system never sees it, so it cannot meet a real file and
 * the real entry keeps its one dentry. may_create() refuses it by its name.
 */
static struct dentry *susfs_absent_dentry(struct dentry *dir)
{
	struct dentry *dentry = d_alloc(dir, &susfs_fake_qstr_name);

	if (!dentry)
		return ERR_PTR(-ENOMEM);
	spin_lock(&dentry->d_lock);
	dentry->d_flags &= ~(DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE | DCACHE_OP_DELETE);
	spin_unlock(&dentry->d_lock);
	return dentry;
}
""" + PATH_OFF + "\n"

# the error an open() of a hidden name gets, the one of a name that is not there
OPEN_ERR = "create_error ? create_error : (open_flag & O_CREAT) ? -EACCES : -ENOENT"


def namei():
    p = C + "/fs/namei.c"
    s = read(p)
    if "susfs_absent_dentry(" in s:
        return
    want(s, "susfs_fake_qstr_name", "fs/namei.c")

    b = body(s, "lookup_dcache", "fs/namei.c")
    n = sub(b, "\t\tdput(dentry);\n\t\treturn NULL;\n", "\t\tdput(dentry);\n\t\treturn susfs_absent_dentry(dir);\n", "lookup_dcache()")
    head = s[:s.index(b)]
    if head.endswith(" */\n"):
        head = head[:head.rindex("\n/*") + 1]
    s = head + ABSENT + s[len(head):].replace(b, n)

    fn = "lookup_one_qstr_excl" if "lookup_one_qstr_excl(" in s else "__lookup_hash"
    b = body(s, fn, "fs/namei.c")
    n = sub(b, re.escape(PATH_ON) + r"\tbool found_sus_path = false;\n" + re.escape(PATH_OFF), "", fn + "()", rx=True)
    n = sub(n, PATH_ON + "retry:\n" + PATH_OFF, "", fn + "()")
    n = sub(n, " && !found_sus_path", "", fn + "()")
    n = sub(n, r"(susfs_is_inode_sus_path\(dentry->d_inode\)\)\s*\{\n).*?\t\tgoto retry;\n",
            r"\1\t\tdput(dentry);\n\t\tdentry = susfs_absent_dentry(base);\n", fn + "()", rx=True)
    s = s.replace(b, n)

    b = body(s, "__lookup_slow", "fs/namei.c")
    n = sub(b, r"\tbool found_sus_path = false;\n(\tbool is_nd_flags_lookup_last = [^\n]*\n)(?:\tDECLARE_WAIT_QUEUE_HEAD_ONSTACK\(fake_wq\);\n)?",
            r"\1", "__lookup_slow()", rx=True)
    n = sub(n, PATH_ON + "retry:\n" + PATH_OFF, "", "__lookup_slow()")
    n = sub(n, re.escape(PATH_ON) + r"\t+if \(found_sus_path\) \{\n[^#]*?goto retry;\n\t+\}\n" + re.escape(PATH_OFF), "", "__lookup_slow()", rx=True)
    n = sub(n, " && !found_sus_path", "", "__lookup_slow()")
    n = sub(n, r"(susfs_is_inode_sus_path\(dentry->d_inode\)\)\s*\{\n).*?\t\tgoto retry;\n",
            r"\1\t\tdput(dentry);\n\t\treturn susfs_absent_dentry(dir);\n", "__lookup_slow()", rx=True)
    s = s.replace(b, n)

    b = body(s, "lookup_open", "fs/namei.c")
    n = sub(b, r"(\tbool found_sus_path = false;\n)\tbool is_nd_state_open_last = [^\n]*\n", r"\1", "lookup_open()", rx=True)
    n = sub(n, re.escape(PATH_ON) + r"\tif \(is_nd_state_open_last &&.*?" + re.escape(PATH_OFF), "", "lookup_open()", rx=True)
    n = sub(n, re.escape(PATH_ON) + r"\t+if \(found_sus_path\) \{\n[^#]*?goto skip_orig_flow;\n\t+\}\n" + re.escape(PATH_OFF), "", "lookup_open()", rx=True)
    n = sub(n, PATH_ON + "skip_orig_flow:\n" + PATH_OFF, "", "lookup_open()")
    n = sub(n, "\tif (dentry->d_inode) {\n\t\t/* Cached positive dentry: will open in f_op->open */\n\t\treturn dentry;\n",
            "\tif (dentry->d_inode) {\n" + PATH_ON + "\t\tfound_sus_path = " + HIDDEN + ";\n\t\tif (!found_sus_path)\n" + PATH_OFF +
            "\t\t/* Cached positive dentry: will open in f_op->open */\n\t\treturn dentry;\n", "lookup_open()")
    n = sub(n, "\tif (create_error)\n\t\topen_flag &= ~O_CREAT;\n",
            "\tif (create_error)\n\t\topen_flag &= ~O_CREAT;\n" + PATH_ON + "\tif (found_sus_path) {\n\t\terror = " + OPEN_ERR +
            ";\n\t\tgoto out_dput;\n\t}\n" + PATH_OFF, "lookup_open()")
    n = sub(n, "\t\t\tdentry = ERR_PTR(create_error);\n\t\treturn dentry;\n",
            "\t\t\tdentry = ERR_PTR(create_error);\n" + PATH_ON +
            "\t\tif (!IS_ERR(dentry) && !(file->f_mode & FMODE_OPENED) &&\n\t\t\tdentry->d_inode && " + HIDDEN +
            ")\n\t\t{\n\t\t\tdput(dentry);\n\t\t\tdentry = ERR_PTR(" + OPEN_ERR + ");\n\t\t}\n" + PATH_OFF + "\t\treturn dentry;\n", "lookup_open()")
    n = sub(n, "\t/* Negative dentry, just create the file */\n",
            PATH_ON + "\tif (dentry->d_inode && " + HIDDEN + ") {\n\t\terror = " + OPEN_ERR + ";\n\t\tgoto out_dput;\n\t}\n" + PATH_OFF +
            "\n\t/* Negative dentry, just create the file */\n", "lookup_open()")
    s = s.replace(b, n)

    b = body(s, "may_create", "fs/namei.c")
    n = sub(b, r"^\treturn (inode_permission\([^;]*\));\n\}\n",
            PATH_ON + r"\tif (unlikely(child->d_name.name[0] == '/')) {\n\t\tint error = \1;\n\n\t\treturn error ? error : -EACCES;\n\t}\n" + PATH_OFF +
            r"\treturn \1;\n}\n", "may_create()", rx=True)
    s = s.replace(b, n)
    # "hidden/x" of a hidden file: a missing name answers ENOENT, not ENOTDIR
    b = body(s, "link_path_walk", "fs/namei.c")
    n = sub(b, r"(if \(unlikely\(!d_can_lookup\(nd->path\.dentry\)\)\) \{\n(?:(?!^\t\t\}).)*?)(\t\t\treturn -ENOTDIR;\n)",
            r"\1" + PATH_ON + "\t\t\tif (nd->path.dentry->d_inode &&\n\t\t\t\tsusfs_is_inode_sus_path(nd->path.dentry->d_inode))\n"
            "\t\t\t\treturn -ENOENT;\n" + PATH_OFF + r"\2", "link_path_walk()", rx=True)
    s = s.replace(b, n)
    # 6.18 walks nd->pathname, and the redirect leaves it on the name it frees
    if re.search(r"^\tconst char \*pathname;$", s, re.M) and "= old_name;" in s:
        s = sub(s, "\t\tnd->name = old_name;\n", "\t\tnd->name = old_name;\n\t\tnd->pathname = old_name->name;\n", "path_openat()")
        print("open_redirect: a second try walks the asked name")
    if re.search(r"found_sus_path = true|, &susfs_fake_qstr_name, &", s):
        die("fs/namei.c still looks up the fake name")

    # 5.10 takes the folder number -1 for "no redirect", an app can pass it with an absolute path
    n = s.count("old_dfd != -1")
    if n:
        if n != 3 or "ND_ROOT_PRESET" in s or "LOOKUP_ROOT" not in s:
            die("the redirect in fs/namei.c tests the folder number in a new way (%d)" % n)
        s = s.replace("(likely(!error) && old_dfd != -1)", "(likely(!error) && !(flags & LOOKUP_ROOT))")
        s = s.replace("old_dfd != -1 &&", "!(flags & LOOKUP_ROOT) &&")
        print("open_redirect: a folder number of -1 is redirected too")
    write(p, s)
    print("hidden names: empty dentry of their own, open() checks after the lookup")


def readdir():
    p = C + "/fs/readdir.c"
    s = read(p)
    if "susfs_is_dirent_sus_path(" in s:
        return
    want(s, "susfs_is_inode_sus_path", "fs/readdir.c")
    s = sub(s, "extern __attribute__((hot)) bool susfs_is_inode_sus_path(struct inode *inode);\n",
            "extern bool susfs_is_dirent_sus_path(struct dentry *dir, const char *name, int len, u64 ino);\n", "fs/readdir.c")
    s = sub(s, "\tstruct super_block *sb;\n", "\tstruct dentry *dir;\n", "fs/readdir.c", 5)
    s = sub(s, r"\tbuf\.sb = (f\.file|fd_file\(f\))->f_inode->i_sb;\n", r"\tbuf.dir = \1->f_path.dentry;\n", "fs/readdir.c", 5, True)
    s = sub(s, PATH_ON + "\tstruct inode *inode;\n" + PATH_OFF, "", "fs/readdir.c", 5)
    s = sub(s, r"\tinode = ilookup\(buf->sb, ino\);\n\tif \(!inode\) \{\n\t\tgoto orig_flow;\n\t\}\n"
               r"\tif \(susfs_is_inode_sus_path\(inode\)\) \{\n\t\tiput\(inode\);\n\t\treturn (true|0);\n\t\}\n\tiput\(inode\);\norig_flow:\n",
            r"\tif (susfs_is_dirent_sus_path(buf->dir, name, namlen, ino))\n\t\treturn \1;\n", "fs/readdir.c", 5, True)
    write(p, s)
    print("folder listings: filtered by name")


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


def kstat_mnt_id():
    p = C + "/fs/stat.c"
    s = read(p)
    line = "stat->mnt_id = susfs_get_non_sus_mnt_id_from_mnt(real_mount("
    if line in s:
        return
    want(s, "STATX_SUS_KSTAT", "fs/stat.c")
    s = sub(s, r"(\tif \(stat->result_mask & \(STATX_SUS_KSTAT_FUSE \| STATX_SUS_KSTAT\)\) \{\n\t\tstat->result_mask &= [^\n]*\n)"
               r"(?=(?:(?!^\}).)*?real_mount\((path(?:\.|->)mnt)\)->mnt_id;)",
            r"\1\t\t" + line + r"\2));\n", "the sus_kstat branch of statx()", rx=True)
    if "extern int susfs_get_non_sus_mnt_id_from_mnt(" not in s:
        s = sub(s, r"^(extern bool susfs_is_inode_sus_kstat\([^\n]*\n)", r"\1extern int susfs_get_non_sus_mnt_id_from_mnt(struct mount *orig_mnt);\n",
                "fs/stat.c", rx=True)
    write(p, s)
    print("sus_kstat: mount id of the reader")


def mountinfo():
    p = C + "/fs/proc_namespace.c"
    s = read(p)
    want(s, "susfs_show_mountinfo(", "fs/proc_namespace.c")
    if "susfs_get_non_sus_mnt_id_from_mnt(r->mnt_parent)" not in s:
        b = body(s, "susfs_show_mountinfo", "fs/proc_namespace.c")
        n = sub(b, "r->mnt_id, r->mnt_parent->mnt_id,", "r->mnt_id, susfs_get_non_sus_mnt_id_from_mnt(r->mnt_parent),", "susfs_show_mountinfo()")
        n = sub(n, "\tif (IS_MNT_SHARED(r))\n", "\tif (IS_MNT_SHARED(r) && r->mnt_group_id < DEFAULT_KSU_MNT_GROUP_ID)\n", "susfs_show_mountinfo()")
        n = sub(n, "\tif (IS_MNT_SLAVE(r)) {\n", "\tif (IS_MNT_SLAVE(r) && r->mnt_master->mnt_group_id < DEFAULT_KSU_MNT_GROUP_ID) {\n", "susfs_show_mountinfo()")
        n = sub(n, "if (dom && dom != master)", "if (dom && dom != master && dom < DEFAULT_KSU_MNT_GROUP_ID)", "susfs_show_mountinfo()")
        n = "extern int susfs_get_non_sus_mnt_id_from_mnt(struct mount *orig_mnt);\n" + n
        write(p, s.replace(b, n))
        print("mountinfo: no ids of hidden mounts")
    p = C + "/fs/namespace.c"
    s = read(p)
    if version() < (6, 12):
        return
    want(s, "susfs_get_non_sus_mnt_id_unique_from_mnt(struct mount", "fs/namespace.c")
    if not re.search(r"statmount_mnt_basic\([^{]*\{(?:(?!^\}).)*susfs_", s, re.S | re.M):
        b = body(s, "statmount_mnt_basic", "fs/namespace.c")
        n = sub(b, "->mnt_master->mnt_group_id : 0;\n}\n", """->mnt_master->mnt_group_id : 0;
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
	if (susfs_is_current_proc_umounted()) {
		extern int susfs_get_non_sus_mnt_id_from_mnt(struct mount *orig_mnt);
		extern u64 susfs_get_non_sus_mnt_id_unique_from_mnt(struct mount *orig_mnt);

		s->sm.mnt_parent_id = susfs_get_non_sus_mnt_id_unique_from_mnt(m->mnt_parent);
		s->sm.mnt_parent_id_old = susfs_get_non_sus_mnt_id_from_mnt(m->mnt_parent);
		if (s->sm.mnt_peer_group >= DEFAULT_KSU_MNT_GROUP_ID)
			s->sm.mnt_peer_group = 0;
		if (s->sm.mnt_master >= DEFAULT_KSU_MNT_GROUP_ID)
			s->sm.mnt_master = 0;
	}
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
}
""", "statmount_mnt_basic()")
        write(p, s.replace(b, n))
        print("statmount: no ids of hidden mounts")


def pagemap():
    p = C + "/fs/proc/task_mmu.c"
    s = read(p)
    want(s, "SUSFS_IS_INODE_SUS_MAP", "fs/proc/task_mmu.c")
    b = body(s, "pagemap_pmd_range", "fs/proc/task_mmu.c")
    if "SUSFS_IS_INODE_SUS_MAP" not in b:
        skip = ("#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n\tif (%s->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(%s->vm_file)))\n"
                "\t\treturn %s;\n#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n")
        hole = skip % ("vma", "vma", "pagemap_pte_hole(addr, end, -1, walk)")
        a = "\tif (vma->vm_file && pathhide_match_file(vma->vm_file))\n"
        if a in b:
            n = sub(b, a, hole + a, "pagemap_pmd_range()")
        else:
            a = "#ifdef CONFIG_TRANSPARENT_HUGEPAGE\n"
            i = b.find(a)
            if i < 0 or "pmd_trans_huge_lock" not in b[i:i + 120]:
                die("pagemap_pmd_range() has a new shape")
            n = b[:i] + hole + b[i:]
        s = s.replace(b, n)
        b = body(s, "pagemap_read", "fs/proc/task_mmu.c")
        on, off = "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n", "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
        n = sub(b, re.escape(on) + r"[^#]*" + re.escape(off), "", "pagemap_read()", 3, True)
        if "bypass_orig_flow" in n:
            die("pagemap_read() has a new shape")
        s = s.replace(b, n)
        if "static int pagemap_scan_test_walk(" in s:
            b = body(s, "pagemap_scan_test_walk", "fs/proc/task_mmu.c")
            i = b.find("\n\n") + 2
            if "\tstruct vm_area_struct *vma = walk->vma;\n" not in b[:i]:
                die("pagemap_scan_test_walk() has a new shape")
            s = s.replace(b, b[:i] + skip % ("vma", "vma", "1") + "\n" + b[i:])
        write(p, s)
        print("pagemap: a sus_map mapping looks like a hole")


def rollup():
    """After a pause of the lock, 6.6 and 6.12 count the next mapping without asking."""
    p = C + "/fs/proc/task_mmu.c"
    s = read(p)
    b = body(s, "show_smaps_rollup", "fs/proc/task_mmu.c")
    a = "\t\t\t/* Case 1 and 2 above */\n\t\t\tif (vma->vm_start >= last_vma_end) {\n"
    n = ("#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
         "\t\t\t\tif (vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n\t\t\t\t\tcontinue;\n"
         "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n")
    if a in b and a + n not in b:
        write(p, s.replace(b, sub(b, a, a + n, "show_smaps_rollup()")))
        print("smaps_rollup: a sus_map mapping stays out after a pause")


if not read(C + "/fs/susfs.c"):
    print("no SUSFS in this tree")
    sys.exit(0)
want(read(C + "/fs/susfs.c"), "susfs_is_inode_sus_path", "fs/susfs.c")
show_guards()
mount_ids()
unshared_flag()
unlock_watch()
umount_order()
marks()
namei()
readdir()
fdinfo()
kstat_mnt_id()
mountinfo()
pagemap()
rollup()

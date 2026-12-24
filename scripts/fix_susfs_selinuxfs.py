#!/usr/bin/env python3
"""Join SUSFS's /sys/fs/selinux handlers with NoMount's sel_poison_ctx().

usage: fix_susfs_selinuxfs.py <common kernel dir> <KernelSU tree>

"Hide SELinux modification" answers context, access and status from these
handlers. The four names NoMount hides are poisoned in them too, before the
parse, so they cost what an unknown name costs with the switch on or off.
"""
import re, sys


def die(m):
    sys.exit("::error::fix_susfs_selinuxfs: " + m)


p = sys.argv[1] + "/security/selinux/selinuxfs.c"
s = open(p).read()
hide = open(sys.argv[2] + "/kernel/feature/selinux_hide.c").read()
ARGS = {"susfs_sel_write_context": ["buf"], "susfs_sel_write_access": ["scon", "tcon"]}


def body(name):
    m = re.search(r"^static (?:ssize_t|int) " + name + r"\([^;{]*\)\s*\{.*?^\}\n", s, re.S | re.M)
    if not m:
        die(name + "() is not in security/selinux/selinuxfs.c")
    return m[0]


if "static bool sel_poison_ctx(" in s:
    for fn, args in ARGS.items():
        b = body(fn)
        if "sel_poison_ctx(" in b:
            continue
        n, c = re.subn(r"^(\tlength = susfs_security_context_(?:str_)?to_sid\((?:state, )?%s, )" % args[0],
                       "".join("\tsel_poison_ctx(%s);\n" % a for a in args) + r"\n\1", b, flags=re.M)
        if c != 1:
            die(fn + "() has a new shape")
        s = s.replace(b, n)
    for fn, args in ARGS.items():
        b = body(fn)
        for a in args:
            i, j = b.find("sel_poison_ctx(%s);" % a), b.find("susfs_security_context_")
            if not 0 <= i < j:
                die("%s() parses %s before sel_poison_ctx()" % (fn, a))
    open(p, "w").write(s)

for node in ("context", "access"):
    b = body("handle_sel_write_" + node)
    if "ksu_selinux_hide_running" not in b or "return susfs_sel_write_%s(" % node not in b or "return sel_write_%s(" % node not in b:
        die("handle_sel_write_%s() does not follow the switch" % node)
    if not re.search(r"\[SEL_%s\] = handle_sel_write_%s," % (node.upper(), node), s):
        die("write_op[] does not call handle_sel_write_%s()" % node)
b = body("sel_open_handle_status")
if "ksu_selinux_hide_running" not in b or "fake_status" not in b or "initialize_fake_status()" not in b:
    die("the status page does not follow the switch")
for d in (r"^bool ksu_selinux_hide_running\b", r"^struct page \*fake_status\b", r"^void initialize_fake_status\(",
          r"^DEFINE_STATIC_KEY_FALSE\(fake_status_initialize_key\);", r"^    static_key_enable\(&fake_status_initialize_key\.key\);"):
    if not re.search(d, hide, re.M):
        die("selinux_hide.c of this KSU tree has no " + d)
print("   selinuxfs: context, access and status follow the switch")

#!/usr/bin/env python3
"""Repair SUSFS's /sys/fs/selinux answers for apps.

usage: fix_susfs_selinuxfs.py <common kernel dir> <KernelSU tree>

"Hide SELinux modification" answers context, access and status from these
handlers. The four names NoMount hides are poisoned in them too, before the
parse, so they cost what an unknown name costs with the switch on or off.

The access answers come from backup_sepolicy, the copy KernelSU takes before its
first rule. SUSFS keeps a table of changed rules, and that loses every permission
a type gets through an attribute.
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

p = sys.argv[1] + "/security/selinux/ss/services.c"
s = open(p).read()
m = re.search(r"^void susfs_security_compute_av_user\(.*?^}\n", s, re.S | re.M)
if not m:
    die("susfs_security_compute_av_user() is not in security/selinux/ss/services.c")
if "susfs_stock_policydb(" not in s:
    b = m[0]
    for old, new in (
        ("\t/* permissive domain? */\n", "\tpolicydb = susfs_stock_policydb(policydb, scontext->type);\n\n\t/* permissive domain? */\n"),
        ("\tif (unlikely(!tclass)) {\n", "\tif (tcontext->type > policydb->p_types.nprim)\n\t\tpolicydb = &policy->policydb;\n\n\tif (unlikely(!tclass)) {\n"),
        ("\tsusfs_spoof_avd_allowed_rcu(scontext->type, tcontext->type, tclass, &avd->allowed);\n", ""),
    ):
        if b.count(old) != 1:
            die("susfs_security_compute_av_user() has a new shape")
        b = b.replace(old, new)
    s = s[:m.start()] + """extern struct selinux_policy *backup_sepolicy;

/* The policy without root's rules. A policy loaded later has no root types: use it as it is. */
static struct policydb *susfs_stock_policydb(struct policydb *live, u32 stype)
{
	struct selinux_policy *stock = READ_ONCE(backup_sepolicy);

	if (IS_ERR_OR_NULL(stock) || stype > stock->policydb.p_types.nprim ||
	    live->p_types.nprim <= stock->policydb.p_types.nprim)
		return live;
	return &stock->policydb;
}

""" + b + s[m.end():]
    open(p, "w").write(s)

# Apps read the copy under RCU, so unpublish it before it is freed.
m = re.search(r"^void ksu_selinux_hide_drop_backup_if_unused\(.*?^}", hide, re.S | re.M)
if not m:
    die("selinux_hide.c has no ksu_selinux_hide_drop_backup_if_unused()")
if "synchronize_rcu();" not in m[0]:
    b, c = re.subn(r"^( +)sidtab_destroy\(backup_sepolicy->sidtab\);\n +kfree\(backup_sepolicy->sidtab\);\n"
                   r" +ksu_destroy_sepolicy\(backup_sepolicy\);\n +backup_sepolicy = NULL;\n",
                   r"\1struct selinux_policy *old = backup_sepolicy;\n\1WRITE_ONCE(backup_sepolicy, NULL);\n"
                   r"\1synchronize_rcu();\n\1sidtab_destroy(old->sidtab);\n\1kfree(old->sidtab);\n"
                   r"\1ksu_destroy_sepolicy(old);\n", m[0], flags=re.M)
    if c != 1:
        die("ksu_selinux_hide_drop_backup_if_unused() has a new shape")
    open(sys.argv[2] + "/kernel/feature/selinux_hide.c", "w").write(hide[:m.start()] + b + hide[m.end():])
print("   selinuxfs: context, access and status follow the switch, access answers from the stock policy")

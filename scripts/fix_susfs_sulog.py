#!/usr/bin/env python3
"""Make the su log record the app that asked for root.

Until 2026-12-31 the SUSFS enable patch took the event after the escape and after the path
was rewritten, so every entry said UID 0, and it leaked the event when argv was empty.

usage: fix_susfs_sulog.py <KernelSU tree>
"""
import re, sys

p = sys.argv[1] + "/kernel/feature/sucompat.c"
s = open(p).read()
m = re.search(r"^int ksu_handle_execveat_sucompat\(.*?^}\n", s, re.M | re.S)
if not m or "ksu_sulog_capture_sucompat" not in m[0]:
    print("   su log: this KSU tree does not log here")
    sys.exit(0)
f = m[0]
cap = re.search(r"^[ \t]*pending_sucompat = ksu_sulog_capture_sucompat\([^;]*;\n\n?", f, re.M)
esc = re.search(r"^[ \t]*ret = (?:current_euid\(\)\.val \? )?escape_with_root_profile\(\)(?: : 0)?;\n", f, re.M)
if not cap or not esc:
    sys.exit("::error::fix_susfs_sulog: ksu_handle_execveat_sucompat() changed shape")
if cap.start() < esc.start() and f[esc.end():].lstrip().startswith("ksu_sulog_emit_pending("):
    print("   su log: susfs takes the event before the escape itself")
    sys.exit(0)
if cap.start() > esc.start():
    f = f[:esc.start()] + cap[0].rstrip("\n") + "\n" + f[esc.start():cap.start()] + f[cap.end():]
f, n = re.subn(r'(?<!GFP_KERNEL\);\n)(^[ \t]*)(return -EINVAL;\n[ \t]*}\n\s*ksu_sulog_emit_pending\()',
               r"\1ksu_sulog_emit_pending(pending_sucompat, ret, GFP_KERNEL);\n\1\2", f, flags=re.M)
if n != 1 and f.count("ksu_sulog_emit_pending(") != 2:
    sys.exit("::error::fix_susfs_sulog: no empty argv return before the emit")
open(p, "w").write(s[:m.start()] + f + s[m.end():])
print("   su log: the event is taken before the escape")

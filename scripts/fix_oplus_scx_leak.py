#!/usr/bin/env python3
"""Free the sched_ext_entity that OnePlus' 6.1 sched_ext backport leaks.

scx_pre_fork() kmallocs p->scx for every new task and the published source never
frees it, so each fork or thread leaks one kmalloc-256 object. The stock kernel
does free it, in sched_ext_free() and scx_cancel_fork(); this puts both back.

6.1 only: OnePlus' 6.6 source has the same file, but the HMBIRD patch deletes it
and needs it untouched. No-ops on trees without sched_ext or that already free it.
"""

import io
import os
import re
import sys

ALLOC = re.compile(r"p->scx = k[mz]alloc\(")
FREE = "\tkfree(p->scx);\n\tp->scx = NULL;\n"

CANCEL = re.compile(
    r"(void scx_cancel_fork\(struct task_struct \*p\)\n\{\n)"
    r"\tif \(scx_enabled\(\)\)\n"
    r"(\t\tscx_ops_disable_task\(p\);\n"
    r"\tpercpu_up_read\(&scx_fork_rwsem\);\n)"
    r"\}\n"
)
RELEASE = re.compile(
    r"(void sched_ext_free\(struct task_struct \*p\)\n\{\n"
    r"\tunsigned long flags;\n\n?)"
    r"(\tspin_lock_irqsave\(&scx_tasks_lock, flags\);\n"
    r"\tlist_del_init\(&p->scx->tasks_node\);\n"
    r"(?:(?!^\}).*\n)*?"
    r"\t\ttask_rq_unlock\(rq, p, &rf\);\n\t\}\n)"
    r"\}\n",
    re.M,
)


def main():
    tree = os.environ.get("COMMON_KERNEL_FOLDER", "")
    if not tree or not os.path.isdir(os.path.join(tree, "kernel", "sched")):
        print("::error::fix_oplus_scx_leak: COMMON_KERNEL_FOLDER=%r is not a kernel tree" % tree)
        return 1

    mk = io.open(os.path.join(tree, "Makefile"), encoding="utf-8").read()
    if not re.search(r"^VERSION = 6\nPATCHLEVEL = 1\n", mk, re.M):
        print("scx leak: not a 6.1 tree, nothing to do")
        return 0
    path = os.path.join(tree, "kernel", "sched", "ext.c")
    if not os.path.isfile(path):
        print("scx leak: no kernel/sched/ext.c, nothing to do")
        return 0
    s = io.open(path, encoding="utf-8", newline="").read()
    if not ALLOC.search(s):
        print("scx leak: entity is not allocated per task, nothing to do")
        return 0
    if "kfree(p->scx)" in s:
        print("scx leak: already freed, nothing to do")
        return 0

    s, a = CANCEL.subn(lambda m: m[1] + "\tif (scx_enabled() && p->scx)\n" + m[2] + FREE + "}\n", s)
    s, b = RELEASE.subn(lambda m: m[1] + "\tif (!p->scx)\n\t\treturn;\n\n" + m[2] + FREE + "}\n", s)
    if (a, b) != (1, 1):
        print("::error::fix_oplus_scx_leak: unknown ext.c layout (cancel=%d free=%d)" % (a, b))
        return 1
    io.open(path, "w", encoding="utf-8", newline="").write(s)
    print("scx leak: p->scx is now freed with the task")
    return 0


if __name__ == "__main__":
    sys.exit(main())

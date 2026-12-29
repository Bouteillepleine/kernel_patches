#!/usr/bin/env python3
"""Verify a bore_6.12.patch + bore_612_surgery.py application.

Two checks that matter, after the 5.10 lesson that `patch -F3` can apply a hunk
into the wrong place with zero rejects:

  1. every BORE hook sits inside the function that must call it
  2. no identifier declared ONLY in a !CONFIG_SCHED_BORE branch is referenced
     from live code (this is what catches the normalized_sysctl_sched_base_slice
     class of break, which costs a 39s build to discover otherwise)

usage: verify_bore_612.py <patched-tree-root>
"""
import re, sys, pathlib

root = pathlib.Path(sys.argv[1])
FUNC = re.compile(r"^[A-Za-z_][A-Za-z0-9_ \t\*\(\),]*\(")

# (file, hook text, one of the enclosing functions it is allowed to sit in)
SITES = [
    ("kernel/fork.c",            "task_fork_bore(p, current, clone_flags",   ["copy_process"]),
    ("kernel/fork.c",            "p_bore(tsk) = NULL;",                      ["dup_task_struct"]),
    ("kernel/fork.c",            "sched_bore_free(tsk);",                    ["free_task"]),
    ("kernel/fork.c",            "list_add_tail_rcu(&p->sibling",            ["copy_process"]),
    ("kernel/exit.c",            "list_del_rcu(&p->sibling);",               ["__unhash_process"]),
    ("kernel/sched/core.c",      "sched_bore_init();",                       ["sched_init"]),
    ("kernel/sched/core.c",      "int prio = bore_set_prio(p, p->static_prio - MAX_RT_PRIO);",       ["set_load_weight"]),
    ("kernel/sched/fair.c",      "update_curr_bore(task_of(curr), delta_exec)", ["update_curr"]),
    ("kernel/sched/fair.c",      "bore_futex_waiting(task_of(curr))",        ["__pick_eevdf", "pick_eevdf"]),
    ("kernel/sched/fair.c",      "bore_futex_waiting(task_of(se))",          ["place_entity"]),
    ("kernel/sched/fair.c",      "u64 slice = sysctl_sched_base_slice;",     ["set_protect_slice"]),
    ("kernel/sched/fair.c",      "bore_credit_ns(task_of(se))",              ["place_entity"]),
    ("kernel/sched/fair.c",      "do_preempt_weight(cfs_rq, pse, se)",       ["check_preempt_wakeup_fair"]),
    ("kernel/sched/fair.c",      "if (bore_sleep_is_voluntary(p))",          ["dequeue_task_fair"]),
    ("kernel/sched/fair.c",      "restart_burst_bore(p);",                   ["dequeue_task_fair"]),
    ("kernel/sched/fair.c",      "restart_burst_rescale_deadline_bore(curr);", ["yield_task_fair"]),
    ("kernel/sched/core.c",      "load_weight_of_prio_bore(prio, &lw);",     ["set_load_weight"]),
    ("kernel/sched/core.c",      "load_weight_of_prio_bore(bore_set_prio(p, prio - MAX_RT_PRIO), &lw);", ["rt_mutex_setprio"]),
    ("kernel/futex/waitwake.c",  "bctx->futex_waiting = true;",              ["futex_wait_queue"]),
    ("kernel/sched/fair.c",      "limit >>= 1;",                             ["entity_lag"]),
    ("kernel/sched/fair.c",      "set_load_weight(p, true);",                ["switched_to_fair"]),
    ("kernel/futex/waitwake.c",  "bctx->futex_waiting = false;",             ["futex_wait_queue"]),
]

CODE = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.S)

def code_only(text):
    """Blank comments and literals, keep the line numbers."""
    return CODE.sub(lambda m: " " + "\n" * m.group(0).count("\n"), text)

def enclosing(lines, idx):
    depth = 0
    for i in range(idx, -1, -1):
        s = lines[i]
        if s.startswith("}"):
            depth += 1
        elif FUNC.match(s) and not s.rstrip().endswith(";") and not s.startswith("#"):
            if depth == 0:
                return s
            depth -= 1
    return None

problems, checked = [], 0
for rel, needle, allowed in SITES:
    fp = root / rel
    if not fp.is_file():
        problems.append(f"{rel}: missing"); continue
    lines = code_only(fp.read_text(encoding="utf-8", errors="replace")).split("\n")
    hits = [i for i, l in enumerate(lines) if needle in l]
    if not hits:
        # set_protect_slice only exists on the run-to-parity trees
        if needle.startswith("u64 slice ="):
            print(f"  skip  {rel}: no set_protect_slice in this tree"); continue
        if allowed == ["rt_mutex_setprio"]:
            m = re.search(r"^void rt_mutex_setprio\(.*?^\}", "\n".join(lines), re.S | re.M)
            if m and "reweight_task" not in m.group(0):
                print(f"  skip  {rel}: no reweight in rt_mutex_setprio in this tree"); continue
        problems.append(f"{rel}: hook not found: {needle!r}"); continue
    stray = [enc for i in hits for enc in [enclosing(lines, i) or ""]
             if not any(a + "(" in enc or enc.strip().startswith(a) for a in allowed)]
    if stray:
        problems.append(f"{rel}: {needle!r} is not inside {'/'.join(allowed)}() "
                        f"- found in {(stray[0] or '<file scope>').strip()[:60]!r}")
    else:
        checked += 1

# ---- dead-branch identifiers (CONFIG_SCHED_BORE taken as defined)
FDECL = re.compile(r"^(?:static\s+|extern\s+)?(?:__read_mostly\s+)?(?:const\s+)?"
                   r"(?:unsigned\s+|signed\s+)?(?:u8|u16|u32|u64|int|uint|long|bool|void|char)"
                   r"\s+\**([A-Za-z_][A-Za-z0-9_]*)\s*(?:[=;\[]|\()")
for rel in sorted({s[0] for s in SITES} | {"kernel/sched/sched.h", "kernel/sched/debug.c"}):
    fp = root / rel
    if not fp.is_file(): continue
    live, dead, stack = [], [], []
    for line in fp.read_text(encoding="utf-8", errors="replace").split("\n"):
        st = line.strip()
        if re.match(r"#\s*if(n?def)?\b", st):
            on = None
            if re.match(r"#\s*ifdef\s+CONFIG_SCHED_BORE\b", st): on = True
            elif re.match(r"#\s*ifndef\s+CONFIG_SCHED_BORE\b", st): on = False
            elif re.match(r"#\s*if\s*!\s*defined\s*\(\s*CONFIG_SCHED_BORE\s*\)", st): on = False
            elif re.match(r"#\s*if\s+defined\s*\(\s*CONFIG_SCHED_BORE\s*\)", st): on = True
            stack.append(on); continue
        if re.match(r"#\s*elif\b", st):
            continue
        if re.match(r"#\s*else\b", st):
            if stack and stack[-1] is not None: stack[-1] = not stack[-1]
            continue
        if re.match(r"#\s*endif\b", st):
            if stack: stack.pop()
            continue
        (dead if False in stack else live).append(line)
    def fdecls(ls):
        return {m.group(1) for l in ls for m in [FDECL.match(l)] if m}
    only_dead = fdecls(dead) - fdecls(live)
    live_txt = "\n".join(live)
    for ident in sorted(only_dead):
        if re.search(r"\b" + re.escape(ident) + r"\b", live_txt):
            problems.append(f"{rel}: {ident!r} is declared only in a "
                            "!CONFIG_SCHED_BORE branch but referenced from live code")

# ---- comment integrity: an insert that landed inside /* */ gives 0 rejects and
# a compile error about prose. The enclosing-function check cannot see it.
for rel in sorted({s[0] for s in SITES}):
    fp = root / rel
    if not fp.is_file(): continue
    txt, i, inc = fp.read_text(encoding="utf-8", errors="replace"), 0, False
    while i < len(txt) - 1:
        two = txt[i:i+2]
        if not inc and two == "//":
            j = txt.find("\n", i); i = len(txt) if j < 0 else j; continue
        if not inc and two == "/*": inc = True; i += 2; continue
        if inc and two == "*/": inc = False; i += 2; continue
        i += 1
    if inc:
        problems.append(f"{rel}: ends inside an unterminated block comment - "
                        "an insert almost certainly landed inside /* */")
print(f"verify: {checked} hook sites confirmed")
if problems:
    print(f"verify: {len(problems)} PROBLEM(S)")
    for p in problems: print("  - " + p)
    sys.exit(1)
print("verify: OK")

#!/usr/bin/env python3
"""Post-patch surgery for experimental/bore_6.12.patch.

Four transforms that cannot live in the patch because their context varies
across the OnePlus 6.12 trees. Run from the kernel source root AFTER applying
bore_6.12.patch. Idempotent; exits non-zero if a transform cannot be placed.

  --dormant   additionally ship BORE compiled-in but inactive
"""
import argparse, re, sys, pathlib

FAIR = pathlib.Path("kernel/sched/fair.c")
CORE = pathlib.Path("kernel/sched/core.c")
BORE = pathlib.Path("kernel/sched/bore.c")
SCHED_H = pathlib.Path("include/linux/sched.h")
BORE_H = pathlib.Path("include/linux/sched/bore.h")
SLOT = 8

GUARD_BODY = """ {
#ifdef CONFIG_SCHED_BORE
\t\tif (static_branch_likely(&sched_bore_key)) {
\t\t\tif ((static_branch_likely(&sched_burst_protect_slice_cond_key) ||
\t\t\t     static_branch_unlikely(&sched_burst_protect_slice_prefer_key)) &&
\t\t\t    (!entity_is_task(curr) || !bore_futex_waiting(task_of(curr))))
\t\t\t\treturn curr;
\t\t} else
#endif /* CONFIG_SCHED_BORE */
\t\t\treturn curr;
\t}
"""

# Both EEVDF shapes present across the 11 trees. The newer trees carry GKI's
# run-to-parity rework (__pick_eevdf(cfs_rq, bool protect)); the older ones keep
# the guard inline in pick_eevdf(). Same replacement body either way.
GUARD_RE = re.compile(
    r"\n\tif \((?:sched_feat\(RUN_TO_PARITY\) && curr|curr && protect)"
    r" && protect_slice\(curr\)\)\n\t\treturn curr;\n")

def in_block_comment(text):
    """True if the text ends inside an unterminated /* */ - the signature of an
    insert that landed inside a comment."""
    i, inc = 0, False
    while i < len(text) - 1:
        two = text[i:i+2]
        if not inc and two == "//":
            j = text.find("\n", i); i = len(text) if j < 0 else j; continue
        if not inc and two == "/*": inc = True; i += 2; continue
        if inc and two == "*/": inc = False; i += 2; continue
        i += 1
    return inc

def fail(msg):
    sys.stderr.write(f"bore-surgery: ERROR: {msg}\n"); sys.exit(1)

def protect_slice(text):
    """set_protect_slice() reads normalized_sysctl_sched_base_slice, which the
    patch #ifdefs away under CONFIG_SCHED_BORE. Without this the build dies in
    ~39s with 'use of undeclared identifier'. Only the trees carrying GKI's
    run-to-parity rework have set_protect_slice() at all."""
    live  = "\tu64 slice = normalized_sysctl_sched_base_slice;"
    fixed = "\tu64 slice = sysctl_sched_base_slice;"
    if fixed in text and live not in text:
        return text, "already applied"
    if live in text:
        if text.count(live) != 1:
            fail(f"set_protect_slice: {text.count(live)} base-slice reads, expected 1")
        return text.replace(live, fixed, 1), "applied"
    # Absent. Legitimate only when this tree has no set_protect_slice(), leaving
    # the identifier as the dead-branch declaration and nothing else.
    # The invariant that actually matters: no LIVE reference may survive, because
    # the declaration sits in the !CONFIG_SCHED_BORE branch. Older trees carry a
    # set_protect_slice(se) that only stashes vlag and never reads the base slice.
    refs = text.count("normalized_sysctl_sched_base_slice")
    decl = re.search(r"^static unsigned int normalized_sysctl_sched_base_slice\s*=",
                     text, re.M)
    if refs == 1 and decl:
        return text, "not needed (no base-slice read in this tree)"
    fail(f"{refs} reference(s) to normalized_sysctl_sched_base_slice and no "
         "recognised base-slice read - a live one will not compile under BORE")

def pick_guard(text):
    if "bore_futex_waiting(task_of(curr))" in text:
        return text, "already applied"
    n = len(GUARD_RE.findall(text))
    if n != 1:
        fail(f"pick guard: expected exactly 1 run-to-parity return site, found {n}")
    m = GUARD_RE.search(text)
    head = m.group(0).split("\n")[1].rstrip()      # the `if (...)` line itself
    return text[:m.start()] + "\n" + head + GUARD_BODY + text[m.end():], "applied"

UPDATE_CURR_ANCHOR = "\tif (entity_is_task(curr)) {\n"

def update_curr_hook(text):
    """Upstream places update_curr_bore() beside `update_curr_task(p, delta_exec)`,
    which only 2 of the 11 OnePlus 6.12 trees have. On the other 9 that context is
    absent and `patch -F3` drops the block INTO the fair_server block comment that
    follows - 0 rejects, then 'use of undeclared identifier behalf'. Anchored
    insert instead, using task_of(curr) so it needs no local p."""
    if "update_curr_bore(task_of(curr), delta_exec);" in text:
        return text, "already applied"
    if text.count(UPDATE_CURR_ANCHOR) != 1:
        fail(f"update_curr hook: {text.count(UPDATE_CURR_ANCHOR)} entity_is_task(curr) "
             "anchors in fair.c, expected exactly 1")
    block = (UPDATE_CURR_ANCHOR +
             "#ifdef CONFIG_SCHED_BORE\n"
             "\t\tupdate_curr_bore(task_of(curr), delta_exec);\n"
             "#endif /* CONFIG_SCHED_BORE */\n")
    return text.replace(UPDATE_CURR_ANCHOR, block, 1), "applied"

BOOST_ANCHOR = ("\t\t\tlw.weight = scale_load(sched_prio_to_weight[prio - MAX_RT_PRIO]);\n"
                "\t\t\tlw.inv_weight = sched_prio_to_wmult[prio - MAX_RT_PRIO];\n")
BOOST_CALL = "load_weight_of_prio_bore(bore_set_prio(p, prio - MAX_RT_PRIO), &lw);"

def boost_weight(text):
    """rt_mutex_setprio() reweights a fair task from the plain nice level when a
    PI boost starts or ends, which drops the BORE score from its weight."""
    m = re.search(r"^void rt_mutex_setprio\(struct task_struct \*p.*?^\}", text, re.S | re.M)
    if not m:
        fail("rt_mutex_setprio() not found in core.c")
    body = m.group(0)
    if BOOST_CALL in body:
        return text, "already applied"
    if "reweight_task" not in body:
        return text, "not needed (no reweight in this tree)"
    if body.count("reweight_task") != 1 or body.count(BOOST_ANCHOR) != 1:
        fail("rt_mutex_setprio() reweights in a form this script does not know")
    new = body.replace(BOOST_ANCHOR, BOOST_ANCHOR +
                       "#ifdef CONFIG_SCHED_BORE\n"
                       f"\t\t\t{BOOST_CALL}\n"
                       "#endif /* CONFIG_SCHED_BORE */\n")
    return text[:m.start()] + new + text[m.end():], "applied"

def dormant(text):
    """sched_bore=0 alone is NOT enough: every hot path gates on the static key,
    which is DEFINE_STATIC_KEY_TRUE and only flipped by a sysctl write."""
    out, notes = text, []
    for old, new, what in (
        ("DEFINE_STATIC_KEY_TRUE(sched_bore_key);",
         "DEFINE_STATIC_KEY_FALSE(sched_bore_key);", "static key"),
        ("u8   __read_mostly sched_bore                   = 1;",
         "u8   __read_mostly sched_bore                   = 0;", "sched_bore"),
    ):
        if new in out and old not in out:
            notes.append(f"{what} already dormant"); continue
        if out.count(old) != 1:
            fail(f"dormant: expected 1 occurrence of the {what} initialiser, got {out.count(old)}")
        out = out.replace(old, new, 1); notes.append(f"{what} -> dormant")
    return out, "; ".join(notes)

def kabi_slot():
    """p_bore() casts task_struct.__kabi_reserved8, which still compiles after ACK
    puts a field there (slot 3 went to user_dumpable in 2026-09). Require a plain
    reserve, exactly once."""
    if f"__kabi_reserved{SLOT})" not in BORE_H.read_text(encoding="utf-8"):
        fail(f"{BORE_H}: p_bore() is not on slot {SLOT} - stale bore_6.12.patch")
    m = re.search(r"^struct task_struct \{\n(.*?)^\};", SCHED_H.read_text(encoding="utf-8"), re.S | re.M)
    if not m:
        fail(f"struct task_struct not found in {SCHED_H}")
    body = m.group(1)
    plain = re.findall(rf"^[ \t]*ANDROID_KABI_RESERVE\({SLOT}\);[ \t]*$", body, re.M)
    used = re.findall(rf"ANDROID_KABI_USE2?\(\s*{SLOT}\s*,", body)
    if len(plain) != 1 or used:
        fail(f"task_struct slot {SLOT}: {len(plain)} plain reserve(s), {len(used)} use(s) - not free")
    return f"slot {SLOT} free"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dormant", action="store_true")
    a = ap.parse_args()
    for f in (FAIR, CORE, BORE, SCHED_H, BORE_H):
        if not f.is_file():
            fail(f"{f} not found - run from the kernel source root")
    print(f"bore-surgery: task_struct kabi:  {kabi_slot()}")

    t = FAIR.read_text(encoding="utf-8")
    t, s1 = protect_slice(t)
    t, s2 = pick_guard(t)
    t, s4 = update_curr_hook(t)
    if in_block_comment(t):
        fail("fair.c ends inside a block comment after surgery - an insert landed wrong")
    FAIR.write_text(t, encoding="utf-8")
    print(f"bore-surgery: set_protect_slice: {s1}")
    print(f"bore-surgery: pick-eevdf guard:  {s2}")
    print(f"bore-surgery: update_curr hook:  {s4}")

    c = CORE.read_text(encoding="utf-8")
    c, s5 = boost_weight(c)
    CORE.write_text(c, encoding="utf-8")
    print(f"bore-surgery: PI boost weight:   {s5}")

    if a.dormant:
        b = BORE.read_text(encoding="utf-8")
        b, s3 = dormant(b)
        BORE.write_text(b, encoding="utf-8")
        print(f"bore-surgery: dormant:           {s3}")

if __name__ == "__main__":
    main()

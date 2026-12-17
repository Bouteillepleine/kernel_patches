#!/usr/bin/env python3
"""Post-patch checks for experimental/bore_6.18.patch.

The 6.18 patch carries every hook but one. What is left:

  - put p_bore() on the highest free task_struct KABI reserve, or refuse the build
  - insert the wakeup-preempt weight hook in the form the tree's
    check_preempt_wakeup_fair() uses (6.18.21 do_preempt_short, or the
    preempt_action rework ACK took later; -F3 misplaces a fixed hunk silently)
  - --dormant   additionally ship BORE compiled-in but inactive

Run from the kernel source root AFTER applying bore_6.18.patch. Idempotent.
"""
import argparse, re, sys, pathlib

BORE = pathlib.Path("kernel/sched/bore.c")
SCHED_H = pathlib.Path("include/linux/sched.h")
BORE_H = pathlib.Path("include/linux/sched/bore.h")
FAIR = pathlib.Path("kernel/sched/fair.c")
P_BORE = re.compile(r"__kabi_reserved(\d+)\)")

def fail(msg):
    sys.stderr.write(f"bore-surgery: ERROR: {msg}\n"); sys.exit(1)

def kabi_slot():
    """p_bore() casts a raw task_struct.__kabi_reserved<N>, which still compiles after
    ACK puts a field there (6.12 lost slot 3 to user_dumpable that way). Point it at
    the highest plain reserve; ACK backports take reserves from the low end."""
    m = re.search(r"^struct task_struct \{\n(.*?)^\};", SCHED_H.read_text(encoding="utf-8"), re.S | re.M)
    if not m:
        fail(f"struct task_struct not found in {SCHED_H}")
    body = m.group(1)
    if re.search(r"\bstruct bore_ctx\s+bore;", body):
        fail("task_struct embeds struct bore_ctx - upstream sched.h hunk leaked in, CRCs would churn")
    plain = [int(n) for n in re.findall(r"^[ \t]*ANDROID_KABI_RESERVE\((\d+)\);[ \t]*$", body, re.M)]
    used = {int(n) for n in re.findall(r"ANDROID_KABI_(?:USE2?|REPLACE)\(\s*(\d+)\s*,", body)}
    free = sorted(n for n in set(plain) if plain.count(n) == 1 and n not in used)
    if not free:
        fail(f"task_struct: no free KABI reserve (plain {sorted(plain)}, used {sorted(used)})")
    h = BORE_H.read_text(encoding="utf-8")
    cur = P_BORE.findall(h)
    if len(cur) != 1:
        fail(f"{BORE_H}: expected one p_bore() __kabi_reserved cast, got {len(cur)} - stale bore_6.18.patch")
    cur, slot = int(cur[0]), free[-1]
    if cur in free:
        slot = cur
    else:
        BORE_H.write_text(P_BORE.sub(f"__kabi_reserved{slot})", h), encoding="utf-8")
    return f"slot {slot} free" + ("" if slot == cur else f" (p_bore moved from slot {cur})")

PREEMPT_COMMENT = (
    "#ifdef CONFIG_SCHED_BORE\n"
    "\t/*\n"
    "\t * Likewise, if @p is heavier than current (under BORE: more\n"
    "\t * interactive), per kernel.sched_burst_protect_slice_lv, override\n"
    "\t * current's slice protection to allow preemption.\n"
    "\t */\n")
PREEMPT_FORMS = (
    ("do_preempt_short",
     re.compile(r"^\tdo_preempt_short = sched_feat\(PREEMPT_SHORT\) && \(pse->slice < se->slice\);\n\n", re.M),
     PREEMPT_COMMENT +
     "\tif (!do_preempt_short && do_preempt_weight(cfs_rq, pse, se))\n"
     "\t\tdo_preempt_short = true;\n"
     "#endif /* CONFIG_SCHED_BORE */\n\n"),
    ("preempt_action",
     re.compile(r"^\tif \(sched_feat\(PREEMPT_SHORT\) && \(pse->slice < se->slice\)\) \{\n"
                r"\t\tpreempt_action = PREEMPT_WAKEUP_SHORT;\n\t\tgoto pick;\n\t\}\n\n", re.M),
     PREEMPT_COMMENT +
     "\tif (do_preempt_weight(cfs_rq, pse, se)) {\n"
     "\t\tpreempt_action = PREEMPT_WAKEUP_SHORT;\n"
     "\t\tgoto pick;\n"
     "\t}\n"
     "#endif\n\n"),
)

def preempt_hook(text):
    m = re.search(r"^static void check_preempt_wakeup_fair\(.*?^\}\n", text, re.S | re.M)
    if not m:
        fail("check_preempt_wakeup_fair() not found in fair.c")
    body = m.group(0)
    hits = [(name, rx.findall(body), block) for name, rx, block in PREEMPT_FORMS]
    found = [(name, n, block) for name, n, block in hits if len(n) == 1]
    if len(found) != 1 or any(len(n) > 1 for _, n, _ in hits):
        fail("wakeup preempt: neither the do_preempt_short nor the preempt_action "
             "PREEMPT_SHORT anchor found exactly once in check_preempt_wakeup_fair()")
    name, _, block = found[0]
    if "do_preempt_weight(cfs_rq, pse, se)" in body:
        if block not in body:
            fail(f"wakeup preempt: a do_preempt_weight() call is already there, not in the {name} form")
        return text, f"{name} form already present"
    rx = dict((n, r) for n, r, _ in PREEMPT_FORMS)[name]
    new = rx.sub(lambda a: a.group(0) + block, body, count=1)
    return text[:m.start()] + new + text[m.end():], f"{name} form inserted"

def dormant(text):
    """sched_bore=0 alone is enough at boot (sched_bore_init() disables the key),
    but flip the key too so a dormant build never runs a hot path before init."""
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

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dormant", action="store_true")
    a = ap.parse_args()
    for f in (BORE, SCHED_H, BORE_H, FAIR):
        if not f.is_file():
            fail(f"{f} not found - run from the kernel source root")
    print(f"bore-surgery: task_struct kabi:  {kabi_slot()}")
    t, s = preempt_hook(FAIR.read_text(encoding="utf-8"))
    FAIR.write_text(t, encoding="utf-8")
    print(f"bore-surgery: wakeup preempt:    {s}")
    if a.dormant:
        b, s = dormant(BORE.read_text(encoding="utf-8"))
        BORE.write_text(b, encoding="utf-8")
        print(f"bore-surgery: dormant:           {s}")

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Post-patch checks for experimental/bore_6.18.patch.

The 6.18 patch carries every hook itself (one GKI tree, applies at -F0), so
unlike 6.12 there is nothing to re-anchor. What is left:

  - put p_bore() on the highest free task_struct KABI reserve, or refuse the build
  - --dormant   additionally ship BORE compiled-in but inactive

Run from the kernel source root AFTER applying bore_6.18.patch. Idempotent.
"""
import argparse, re, sys, pathlib

BORE = pathlib.Path("kernel/sched/bore.c")
SCHED_H = pathlib.Path("include/linux/sched.h")
BORE_H = pathlib.Path("include/linux/sched/bore.h")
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
    for f in (BORE, SCHED_H, BORE_H):
        if not f.is_file():
            fail(f"{f} not found - run from the kernel source root")
    print(f"bore-surgery: task_struct kabi:  {kabi_slot()}")
    if a.dormant:
        b, s = dormant(BORE.read_text(encoding="utf-8"))
        BORE.write_text(b, encoding="utf-8")
        print(f"bore-surgery: dormant:           {s}")

if __name__ == "__main__":
    main()

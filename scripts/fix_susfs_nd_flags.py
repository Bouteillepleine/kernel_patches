#!/usr/bin/env python3
"""Keep susfs's private nd->flags bit off the tree's LOOKUP_* flags.

usage: fix_susfs_nd_flags.py <common-kernel-root>

susfs_def.h ORs ND_FLAGS_LOOKUP_LAST (0x2000000, bit 25) into nd->flags in
walk_component(). Up to 6.12 the LOOKUP_* flags end at bit 22. 6.18 renumbered
them to BIT(n) and bit 25 is LOOKUP_NO_MAGICLINKS, so with SUS_PATH on every
/proc/<pid>/{fd/*,exe,cwd,root,ns/*} walk fails with -ELOOP and the device
hangs at the boot logo. On a collision the marker moves to the lowest bit no
LOOKUP_* flag uses; it is private to susfs, so any free bit works.
"""
import re
import sys
from pathlib import Path

DEF_RE = re.compile(r"^#define\s+(LOOKUP_\w+)\s+(BIT\((\d+)\)|0x[0-9a-fA-F]+|\d+)(?=\s|$)", re.M)
ND_RE = re.compile(r"^(#define\s+ND_FLAGS_LOOKUP_LAST\s+)(\S+)", re.M)


def lookup_flags(namei: str) -> dict:
    return {m.group(1): (1 << int(m.group(3))) if m.group(3) else int(m.group(2), 0) for m in DEF_RE.finditer(namei)}


def main() -> int:
    root = Path(sys.argv[1])
    namei = (root / "include/linux/namei.h").read_text()
    susfs_def = root / "include/linux/susfs_def.h"
    text = susfs_def.read_text()

    m = ND_RE.search(text)
    if not m:
        print("   susfs_def.h defines no ND_FLAGS_LOOKUP_LAST; nothing to check")
        return 0
    flags = lookup_flags(namei)
    if not {"LOOKUP_FOLLOW", "LOOKUP_NO_MAGICLINKS"} <= flags.keys():
        print("::error::fix_susfs_nd_flags: could not read the LOOKUP_* flags from include/linux/namei.h")
        return 1
    used = 0
    for v in flags.values():
        used |= v
    cur = int(m.group(2), 0)
    if not cur & used:
        print(f"   ND_FLAGS_LOOKUP_LAST {cur:#x} is clear of LOOKUP_* ({used:#x})")
        return 0

    new = next(1 << b for b in range(32) if not used & (1 << b))
    text = text[: m.start(2)] + f"{new:#x}" + text[m.end(2) :]
    susfs_def.write_text(text)
    m = ND_RE.search(text)
    if int(m.group(2), 0) & used:
        print("::error::fix_susfs_nd_flags: ND_FLAGS_LOOKUP_LAST still overlaps LOOKUP_*")
        return 1
    print(f"   ND_FLAGS_LOOKUP_LAST {cur:#x} -> {new:#x}: {cur:#x} is a LOOKUP_* flag on this tree ({used:#x})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

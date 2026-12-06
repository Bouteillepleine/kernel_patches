#!/usr/bin/env python3
"""Reconcile susfs4ksu's kernel-side patch with the tree being built.

usage: susfs_patch_surgery.py [--drop <file>]... <patch> <tree-root> [<file:hunk> ...]
       susfs_patch_surgery.py --show <patch> <tree-root> <file:hunk> ...

--drop removes every hunk of that file from the patch: the tree keeps its own
version (selinuxfs.c, where the KSU side and NoMount already own the hiding).
Each <file:hunk> is a hunk `patch --dry-run` rejected. A rejected hunk is
dropped from the patch and its additions re-inserted into the tree. Two kinds
of drift are absorbed:

  * sublevel drift: susfs rebases the patch onto one GKI sublevel at a time,
    so a hunk's context may not exist on the sublevel being built. Those are
    handled by content-matched rules that know where the code belongs.
  * foreign insertions: a patch stack applied before susfs (NoMount) adds lines
    inside the same functions, which breaks the hunk's context without changing
    any line susfs anchors on. Purely additive hunks are re-applied by walking
    their context lines in order and skipping over the foreign lines.

Hunks are recognised by the content they add, never by @@ line numbers, which
every rebase renumbers. A reject with no resolution is a hard failure.

Each reject is resolved by the strongest mechanism that fits, and the mechanism
is printed with the hunk: [rule] a named placement that knows the function the
guard belongs in, [decl] an include or extern block put after the last #include,
[walk] the context walk, which is a search and is therefore the last resort.
WHICH rejects are expected at all is not decided here -- apply_susfs.sh holds
that record per KMI and fails the build on a reject it has never seen.
"""
import io
import re
import sys


def split_patch(text):
    out, pre, path, hunks, cur = [], [], None, [], None

    def flush():
        if path is not None:
            if cur:
                hunks.append(cur)
            out.append([pre, path, hunks])

    for line in text.split('\n'):
        if line.startswith('diff --git '):
            flush()
            pre, path, hunks, cur = [line], None, [], None
        elif line.startswith('+++ b/') and path is None:
            path = line[6:]
            pre.append(line)
        elif line.startswith('@@'):
            if cur:
                hunks.append(cur)
            cur = [line]
        elif cur is not None:
            cur.append(line)
        else:
            pre.append(line)
    flush()
    return out


def join_patch(sections):
    chunks = []
    for pre, _path, hunks in sections:
        chunks.append('\n'.join(pre))
        for h in hunks:
            chunks.append('\n'.join(h))
    return '\n'.join(chunks)


def body_lines(hunk):
    return [l for l in hunk[1:] if not l.startswith('\\')]


def added(hunk):
    return '\n'.join(l[1:] for l in body_lines(hunk) if l.startswith('+'))


def added_runs(hunk):
    runs, cur = [], []
    for l in body_lines(hunk):
        if l.startswith('+'):
            cur.append(l[1:])
        elif cur:
            runs.append('\n'.join(cur))
            cur = []
    if cur:
        runs.append('\n'.join(cur))
    return runs


def has_deletions(hunk):
    return any(l.startswith('-') and l[1:].strip() for l in body_lines(hunk))


def patch_supplies(sections, path, marker):
    """True when a hunk still in the patch adds marker to path.

    Read off the patch, never off the tree: this runs before the patch is
    applied, so a hunk that is about to add marker has left no trace in the tree
    yet. A hunk that survived the reject pass is going to apply, so anything
    inserting the same lines now would leave it with nothing to apply.
    """
    for sec in sections:
        if sec[1] == path and any(marker in added(h) for h in sec[2]):
            return True
    return False


def read(path):
    return io.open(path, encoding='utf-8').read()


def write(path, s):
    io.open(path, 'w', encoding='utf-8').write(s)


GUARD_MAP = '#ifdef CONFIG_KSU_SUSFS_SUS_MAP'
ENDIF_MAP = '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP'


def function_span(s, name):
    m = re.search(r'^[^\n;]*\b' + re.escape(name) + r'\s*\([^;{}]*\)\s*\n\{\n', s, re.M)
    if not m:
        return None
    start = m.end()
    end = s.find('\n}\n', start)
    if end < 0:
        return None
    return start, end + 1


# A declaration at the top of a function body: one statement-terminated line
# that opens with a TYPE. The type keyword is the whole discriminator -- no
# statement can start with one, so `struct mem_size_stats mss;` and
# `struct vm_area_struct *vma = get_data_vma(v);` match while the first real
# statement does not, whether that is `memset(&mss, 0, sizeof(mss));` on
# 5.10-6.1 or `if (!vma_data_pages(vma))` on 6.6/6.12. `\b` is what keeps
# `long_running_call();` and `bool_check(x);` out. `extern` has to be among the
# prefixes: NoMount declares its helpers block-scoped, and an `extern bool
# ghost_hidden_path(...)` that does not read as a declaration is how a guard
# ends up above it. The terminating `;` is not required on the matched line
# either, because an initialiser may wrap -- pathhide's `bool ph_hidden =
# vma->vm_file &&` is two lines -- so body_decl_end() tracks the continuation.
#
# An earlier version forbade parens anywhere in the line, which read as "no
# call" but actually excluded every declaration with a computed initialiser --
# so OnePlus's 5.10/5.15 show_smap(), which opens with two get_*_vma(v) calls,
# looked like it began with a statement and the rule declined on 5 of the 26
# matrix targets. Anchoring on the end of the declaration block rather than on
# the statement after it is what makes one rule fit all five kernel versions:
# susfs puts its guard in the same place on every one of them, and the
# statement it happens to precede is the part that moves.
DECL_RE = re.compile(
    r'^[ \t]+(?:const\s+|volatile\s+|register\s+|static\s+|extern\s+)*'
    r'(?:struct|union|enum|unsigned|signed|char|short|int|long|float|double|bool|'
    r'void|u8|u16|u32|u64|s8|s16|s32|s64|[A-Za-z_][A-Za-z0-9_]*_t)\b')

PP_RE = re.compile(r'^[ \t]*#\s*(if|ifdef|ifndef|else|elif|endif)\b')


def body_decl_end(lines):
    """Where susfs's guard belongs: (index, indent) of the first line of a
    function body that is neither blank, nor a top-of-body declaration, nor the
    preprocessor scaffolding around one. None when the body opens with a
    statement, so the caller declines rather than guessing.

    The preprocessor part is not cosmetic. OnePlus's 5.10/5.15/6.1 show_smap()
    declares `char buf[256]` inside `#if defined(CONFIG_CONT_PTE_HUGEPAGE)`,
    so stopping at the `#if` put the guard above a declaration -- statement
    first, declaration after, on any tree that sets that config -- and took the
    `#if` line's indent, which is none, so the guard came out flush left. Walk
    through the scaffolding and take the indent from the declarations instead.
    """
    ind, seen, cont = None, False, False
    for i, l in enumerate(lines):
        if not l.strip() or PP_RE.match(l):
            continue
        if cont:
            cont = not l.rstrip().endswith(';')
            continue
        if DECL_RE.match(l):
            ind, seen = indent_of(l), True
            cont = not l.rstrip().endswith(';')
            continue
        return (i, ind if ind is not None else indent_of(l)) if seen else None
    return None


def indent_of(line):
    return re.match(r'^[ \t]*', line).group(0)


def insert_after_include(path, marker, anchors, block):
    s = read(path)
    if marker in s:
        return 'already present'
    for anchor in anchors:
        if s.count(anchor) == 1:
            write(path, s.replace(anchor, anchor + block, 1))
            return 'inserted after ' + anchor.strip()
    return None


def insert_exec_include(tree):
    return insert_after_include(
        tree + '/fs/exec.c', 'susfs_def.h',
        ['#include <linux/ksm.h>\n', '#include <linux/rseq.h>\n'],
        '#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs_def.h>\n#endif\n')


def insert_memory_include(tree):
    return insert_after_include(
        tree + '/mm/memory.c', 'susfs_def.h',
        ['#include <linux/vmalloc.h>\n', '#include <linux/mm.h>\n'],
        GUARD_MAP + '\n#include <linux/susfs_def.h>\n' + ENDIF_MAP + '\n')


def insert_show_smap_guard(tree):
    path = tree + '/fs/proc/task_mmu.c'
    s = read(path)
    # ph_show_smap() first: NoMount's pathhide renames the real body to that on
    # 5.10/5.15/6.1 and leaves a guard-and-tail-call wrapper under the original
    # name. susfs's guard belongs in the body. Taking show_smap() there would
    # find a wrapper whose first line is already a statement, so the rule
    # declined and the context walk placed the guard instead -- correctly, but
    # on 12 of the 26 matrix targets and without saying which function it chose.
    span = function_span(s, 'ph_show_smap') or function_span(s, 'show_smap')
    if not span:
        return None
    a, b = span
    lines = s[a:b].split('\n')
    if any('SUSFS_IS_INODE_SUS_MAP' in l for l in lines):
        return 'already present'
    at = body_decl_end(lines)
    if at is None:
        return None
    i, ind = at
    block = ([] if not lines[i - 1].strip() else ['']) + [
             GUARD_MAP,
             ind + 'if (vma->vm_file) {',
             ind + '\tif (SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))',
             ind + '\t\treturn 0;',
             ind + '}',
             ENDIF_MAP,
             '']
    lines = lines[:i] + block + lines[i:]
    write(path, s[:a] + '\n'.join(lines) + s[b:])
    return 'inserted after the declarations of %s()' % (
        'ph_show_smap' if function_span(s, 'ph_show_smap') else 'show_smap')


def insert_map_files_readdir_skip(tree):
    """The sus_map skip in proc_map_files_readdir(). Byte-identical shape on all
    five kernel versions; it rejects on every one of them because NoMount's
    pathhide_mapfiles patch puts its own skip at the same statement."""
    path = tree + '/fs/proc/base.c'
    s = read(path)
    span = function_span(s, 'proc_map_files_readdir')
    if not span:
        return None
    a, b = span
    lines = s[a:b].split('\n')
    if any('SUSFS_IS_INODE_SUS_MAP' in l for l in lines):
        return 'already present'
    hits = [i for i, l in enumerate(lines)
            if re.match(r'^[ \t]+if \(!vma->vm_file\)$', l)
            and i + 1 < len(lines) and lines[i + 1].strip() == 'continue;']
    if len(hits) != 1:
        return None
    i, ind = hits[0], indent_of(lines[hits[0]])
    block = [GUARD_MAP,
             ind + 'if (SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))',
             ind + '\tcontinue;',
             ENDIF_MAP]
    lines = lines[:i + 2] + block + lines[i + 2:]
    write(path, s[:a] + '\n'.join(lines) + s[b:])
    return 'inserted the sus_map skip in proc_map_files_readdir()'


# android16-6.12-2026-09 (6.12.92) backported the per-VMA-lock reader and susfs
# regenerated its patch against it: guard and label are separate hunks, the
# guard right after the loop's IS_ERR() check. pathhide's guard sits directly
# below that check, so only the guard hunk rejects -- each rule places only what
# its own hunk adds. (index of the IS_ERR block's `}`, of the
# `last_vma_end = vma->vm_end;` the label goes above), or None.
def rollup_lockctx(lines):
    heads = [i for i, l in enumerate(lines) if l == '\twhile (vma) {']
    if len(heads) != 1 or lines[heads[0] + 1] != '\t\tif (IS_ERR(vma)) {':
        return None
    h = heads[0]
    e = next((i for i in range(h + 2, min(h + 8, len(lines))) if lines[i] == '\t\t}'), None)
    if e is None:
        return None
    g = next((i for i in range(e + 1, min(e + 40, len(lines)))
              if re.match(r'^\t+smap_gather_stats\(priv, vma, &mss\);$', lines[i])), None)
    if g is None:
        return None
    t = next((i for i in range(g + 1, min(g + 6, len(lines)))
              if lines[i] == '\t\tlast_vma_end = vma->vm_end;'), None)
    return (e, t) if t is not None else None


def insert_rollup_label(tree):
    path = tree + '/fs/proc/task_mmu.c'
    s = read(path)
    span = function_span(s, 'show_smaps_rollup')
    if not span:
        return None
    a, b = span
    lines = s[a:b].split('\n')
    lc = rollup_lockctx(lines)
    if lc is None:
        return insert_rollup_bypass(tree)
    if any('bypass_orig_flow:' in l for l in lines):
        return 'already present'
    lines[lc[1]:lc[1]] = [GUARD_MAP, 'bypass_orig_flow:', ENDIF_MAP]
    write(path, s[:a] + '\n'.join(lines) + s[b:])
    return 'inserted the bypass label after the gather in show_smaps_rollup()'


def insert_rollup_bypass(tree):
    path = tree + '/fs/proc/task_mmu.c'
    s = read(path)
    span = function_span(s, 'show_smaps_rollup')
    if not span:
        return None
    a, b = span
    lines = s[a:b].split('\n')
    lc = rollup_lockctx(lines)
    if lc is not None:
        if any('goto bypass_orig_flow;' in l for l in lines):
            return 'already present'
        e = lc[0]
        g = next(i for i in range(e + 1, len(lines)) if 'smap_gather_stats' in lines[i])
        at = body_decl_end(lines[e + 1:g])
        ins = e + 1 + (at[0] if at else 0)
        while lines[ins] == '':
            ins += 1
        ind = at[1] if at else '\t\t'
        lines[ins:ins] = [GUARD_MAP,
                          ind + 'if (vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))',
                          ind + '\tgoto bypass_orig_flow;',
                          ENDIF_MAP, '']
        write(path, s[:a] + '\n'.join(lines) + s[b:])
        return 'inserted after the IS_ERR() check at the show_smaps_rollup() loop head'
    if any('bypass_orig_flow' in l for l in lines):
        return 'already present'
    heads = [i for i, l in enumerate(lines) if l in ('\tdo {', '\tfor (vma = priv->mm->mmap; vma;) {')]
    if len(heads) != 1:
        return None
    h = heads[0]
    g = next((i for i in range(h + 1, min(h + 14, len(lines)))
              if re.match(r'^\t+smap_gather_stats\(vma, &mss, 0\);$', lines[i])), None)
    if g is None:
        return None
    # Not the loop head itself: a stack applied before susfs opens this block
    # with its own declarations -- pathhide puts `extern bool
    # pathhide_match_file` and a `bool ph_hidden = ...` there -- and a guard
    # above them makes both declarations-after-statement while the goto jumps
    # over an initialiser. Enter after the leading declarations instead; when
    # the loop opens with a statement, body_decl_end() says so and h + 1 stands.
    at = body_decl_end(lines[h + 1:g])
    ins = h + 1 + (at[0] if at else 0)
    # Loop-body indent: the declarations sit at it, whereas lines[g] may be
    # nested one deeper inside a guard pathhide wrapped around the gather call.
    ind = at[1] if at else indent_of(lines[g])
    label = [GUARD_MAP, 'bypass_orig_flow:', ENDIF_MAP]
    guard = [GUARD_MAP,
             ind + 'if (vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))',
             ind + '\tgoto bypass_orig_flow;',
             ENDIF_MAP]
    # The label sits after `ins`, so inserting it first keeps that index valid.
    lines = lines[:g + 1] + label + lines[g + 1:]
    lines = lines[:ins] + guard + lines[ins:]
    write(path, s[:a] + '\n'.join(lines) + s[b:])
    return 'inserted after the declarations at the show_smaps_rollup() loop head'


def guard_rollup_case4(tree):
    """Guard the Case 4 gather in show_smaps_rollup() against sus_map.

    susfs guards show_smaps_rollup() in two places: the loop head, handled by
    insert_rollup_bypass(), and the Case 4 re-gather taken when the mmap lock
    was contended and the vma grew past last_vma_end. Without the second one a
    hidden mapping's pages still reach the rollup totals on the contended path,
    while /proc/<pid>/smaps hides it -- a discrepancy an oracle can read.

    This one is NOT reject-driven, because on android16-6.12 the hunk is not in
    the patch at all to be rejected: susfs regenerated that patch against a
    mainline-shaped rollup loop (`smap_gather_stats(priv, vma, &mss)`) and the
    Case 4 hunk was dropped in the process. gki-android15-6.6 and
    gki-android14-6.1 still carry it, so there it applies or rejects normally
    and this is a no-op -- which is also what happens the day 6.12 gets it back.
    """
    path = tree + '/fs/proc/task_mmu.c'
    s = read(path)
    span = function_span(s, 'show_smaps_rollup')
    if not span:
        return None
    a, b = span
    lines = s[a:b].split('\n')
    # No bypass label means susfs put no sus_map guard in this function at all
    # -- SUS_MAP is off, or the hunks never arrived -- and a lone Case 4 guard
    # would be a change susfs did not ask for.
    if not any('bypass_orig_flow' in l for l in lines):
        return None
    # The negated form is what Case 4 uses; the loop-head guard is positive, so
    # this does not mistake one for the other.
    if any('!(SUSFS_IS_INODE_SUS_MAP(' in l for l in lines):
        return 'already present'
    hits = [i for i, l in enumerate(lines)
            if re.match(r'^[ \t]+smap_gather_stats\(vma, &mss, last_vma_end\);$', l)]
    if len(hits) != 1:
        return None
    i = hits[0]
    ind = indent_of(lines[i])
    # Only the braced shape, which is 6.6/6.12: `if (vma->vm_end > last_vma_end)
    # {` with the gather and the last_vma_end update inside. 6.1 writes the if
    # braceless and susfs adds the braces inside its own #ifdef; that tree gets
    # the guard from the patch, so a braceless variant here would be code that
    # never runs. Say so instead of guessing.
    body = [lines[i]]
    if i + 1 < len(lines) and lines[i + 1] == ind + 'last_vma_end = vma->vm_end;':
        body.append(lines[i + 1])
    if not lines[i - 1].rstrip().endswith('{') or len(body) != 2:
        print('::warning::susfs surgery: show_smaps_rollup() Case 4 has an '
              'unexpected shape, leaving it unguarded')
        return None
    block = [GUARD_MAP,
             ind + 'if (!vma->vm_file || !(SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))) {'] \
            + ['\t' + l for l in body] \
            + [ind + '}',
               '#else'] + body + [ENDIF_MAP]
    lines = lines[:i] + block + lines[i + len(body):]
    write(path, s[:a] + '\n'.join(lines) + s[b:])
    return 'guarded the Case 4 gather in show_smaps_rollup()'


def insert_top_declarations(tree, path, hunk):
    runs = added_runs(hunk)
    if not runs or has_deletions(hunk):
        return None
    for r in runs:
        for l in r.split('\n'):
            if l.strip() and not re.match(r'^(#|extern |/\*|\s*\*|//)', l):
                return None
    fpath = tree + '/' + path
    text = read(fpath)
    if all(r in text for r in runs):
        return 'already present'
    lines = text.split('\n')
    last = None
    for i, l in enumerate(lines):
        if l.startswith('#include'):
            last = i
        elif re.match(r'^[A-Za-z_]', l) and not l.startswith('extern '):
            break
    if last is None:
        return None
    block = '\n'.join(runs)
    lines = lines[:last + 1] + [block] + lines[last + 1:]
    write(fpath, '\n'.join(lines))
    return 'declarations placed after the last #include (line %d)' % (last + 1)


RULES = [
    ('fs/exec.c', '#include <linux/susfs_def.h>', insert_exec_include),
    ('mm/memory.c', '#include <linux/susfs_def.h>', insert_memory_include),
    ('fs/proc/task_mmu.c', 'SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n\t\t\treturn 0;', insert_show_smap_guard),
    ('fs/proc/task_mmu.c', 'goto bypass_orig_flow;', insert_rollup_bypass),
    ('fs/proc/task_mmu.c', 'bypass_orig_flow:', insert_rollup_label),
    ('fs/proc/task_mmu.c', '!(SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file))))', guard_rollup_case4),
    ('fs/proc/base.c', 'SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n\t\t\tcontinue;',
     insert_map_files_readdir_skip),
]

# Placements no reject can trigger, because the hunk is missing from the patch
# rather than misplaced in it. They run on every build, after the rejects, and
# each one decides for itself whether this tree wants it -- so a repair retires
# itself the moment susfs ships the hunk again, and the RULES entry above takes
# over if that hunk then rejects.
#
# Carrying the marker is what makes "the moment susfs ships the hunk again"
# detectable here rather than one dry-run too late. A repair whose hunk is still
# in the patch must not run: that hunk applies afterwards. Letting each repair
# decide from the tree alone failed every android15-6.6 leg of run 41484771860 --
# the Case 4 hunk applies cleanly there, so no reject dropped it, and the repair
# inserted the guard underneath it and left the hunk with nothing to apply. 6.12
# was unaffected only because susfs regenerated that patch without the hunk.
REPAIRS = [
    ('fs/proc/task_mmu.c',
     '!(SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file))))',
     guard_rollup_case4),
]

# susfs eb82180 (2026-12-05) loops over ksu_susfs_prefixes in scripts/kallsyms.c
# is_ignored_symbol() with a `p` that only 5.10-6.1 declare there; on 6.6/6.12
# HOSTCC scripts/kallsyms dies on an undeclared identifier. The loop declares
# its own `p` when neither the tree nor the patch does, so this stands down the
# day upstream adds the declaration.
KALLSYMS_LOOP = 'for (p = ksu_susfs_prefixes; *p; p++)'
KALLSYMS_P_RE = re.compile(r'\bconst\s+char\s*\*\s*(?:const\s+)?\*\s*p\s*[;=]')


def declare_kallsyms_p(sections, tree):
    path = tree + '/scripts/kallsyms.c'
    try:
        s = read(path)
    except IOError:
        return None
    span = function_span(s, 'is_ignored_symbol')
    if span is None or KALLSYMS_P_RE.search(s[span[0]:span[1]]):
        return None
    secs = [sec for sec in sections if sec[1] == 'scripts/kallsyms.c']
    if any(KALLSYMS_P_RE.search(added(h)) for sec in secs for h in sec[2]):
        return None
    fixed = KALLSYMS_LOOP.replace('for (p', 'for (const char * const *p', 1)
    n = 0
    for sec in secs:
        for h in sec[2]:
            for i, l in enumerate(h):
                if l.startswith('+') and KALLSYMS_LOOP in l:
                    h[i] = l.replace(KALLSYMS_LOOP, fixed)
                    n += 1
    # A reject re-applied by the walk is already in the tree, not the patch.
    body = s[span[0]:span[1]]
    if KALLSYMS_LOOP in body:
        write(path, s[:span[0]] + body.replace(KALLSYMS_LOOP, fixed) + s[span[1]:])
        n += 1
    if not n:
        return None
    return 'scripts/kallsyms.c: is_ignored_symbol() declares no p; the ksu_susfs_prefixes loop now does'


WINDOW = 80


# Context lines at either END of a hunk are allowed not to match: sublevel drift
# routinely moves the line just above or just below the region susfs anchors on.
# Interior context is never allowed to miss.
EDGE = 2


# ...and EDGE alone is not a placement proof. A six-context hunk -- which is the
# shape of most of them -- has four lines inside the EDGE bands, so "interior
# context all matched" can mean two matched lines out of six, which is placement
# by @@ line number wearing a verification badge. Every hunk reconciled by the
# walk so far carries nctx >= 6, so requiring a majority costs nothing real and
# turns the small hunks from "two lines agreed" into a claim worth printing.
def walk_floor(nctx):
    return max(3, nctx - 2 * EDGE) if nctx >= 3 else nctx


def walk_from(lines, body, start):
    out, i, pending = lines[:start], start, []
    nctx = sum(1 for l in body if not l.startswith('+') and not l.startswith('-'))
    seen = matched = 0
    for l in body:
        if l.startswith('+'):
            pending.append(l[1:])
            continue
        if l.startswith('-'):
            if i >= len(lines) or lines[i].strip():
                return None, lines[i] if i < len(lines) else '<eof>'
            i += 1
            continue
        c = l[1:] if l.startswith(' ') else l
        seen += 1
        if pending:
            out.extend(pending)
            pending = []
        j = next((k for k in range(i, min(i + WINDOW, len(lines))) if lines[k] == c), None)
        if j is None:
            if seen <= EDGE or seen > nctx - EDGE:
                continue
            return None, c
        matched += 1
        out.extend(lines[i:j + 1])
        i = j + 1
    if matched < walk_floor(nctx):
        return None, 'only %d of %d context lines matched (need %d)' % (
            matched, nctx, walk_floor(nctx))
    out.extend(pending)
    out.extend(lines[i:])
    return out, None


def reapply_additive(tree, path, hunk):
    if has_deletions(hunk):
        return None
    fpath = tree + '/' + path
    text = read(fpath)
    lines = text.split('\n')
    runs = added_runs(hunk)
    if runs and all(r in text for r in runs):
        return 'already present'
    body = body_lines(hunk)
    ctx = [l[1:] if l.startswith(' ') else l for l in body if not l.startswith('+') and not l.startswith('-')]
    if not ctx:
        return None
    old_start = int(re.match(r'@@ -(\d+)', hunk[0]).group(1)) - 1
    cands = []
    for k, c in enumerate(ctx):
        if len(c.strip()) < 8:
            continue
        cands = sorted((i for i, l in enumerate(lines) if l == c), key=lambda i: abs(i - (old_start + k)))
        if cands:
            break
    if not cands:
        print('   context miss: %s anchor: %r' % (path, ctx[0]))
        return None
    miss = None
    for cand in cands:
        cur = cand
        for n, c in reversed(list(enumerate(ctx[:k]))):
            j = next((m for m in range(cur - 1, max(cur - WINDOW, -1), -1) if lines[m] == c), None)
            if j is None:
                if n < EDGE:
                    continue
                cur = None
                break
            cur = j
        if cur is None:
            miss = miss or ctx[0]
            continue
        out, miss_line = walk_from(lines, body, cur)
        if out is None:
            miss = miss or miss_line
            continue
        new = '\n'.join(out)
        if not all(r in new for r in runs):
            continue
        write(fpath, new)
        return 'additions re-applied in context order from line %d' % (cur + 1)
    print('   context miss: %s near line %d: %r' % (path, cands[0] + 1, miss))
    return None


def show(patch_path, specs):
    """Print the named hunks. Used by apply_susfs.sh to say what a reject it has
    no record of actually consists of, instead of only naming it."""
    wanted = set()
    for spec in specs:
        f, _, n = spec.rpartition(':')
        wanted.add((f, int(n)))
    for _pre, path, hunks in split_patch(read(patch_path)):
        for idx, hunk in enumerate(hunks, 1):
            if (path, idx) in wanted:
                print('----- %s hunk #%d' % (path, idx))
                print('\n'.join(hunk))
    return 0


def main():
    args, drop, showing = [], set(), False
    it = iter(sys.argv[1:])
    for a in it:
        if a == '--drop':
            drop.add(next(it, ''))
        elif a == '--show':
            showing = True
        else:
            args.append(a)
    if len(args) < 2:
        sys.exit(__doc__)
    patch_path, tree = args[0], args[1].rstrip('/')
    if showing:
        return show(patch_path, args[2:])
    wanted = set()
    for spec in args[2:]:
        f, _, n = spec.rpartition(':')
        wanted.add((f, int(n)))

    sections = split_patch(read(patch_path))
    done, failed = [], []

    for sec in sections:
        _pre, path, hunks = sec
        keep = []
        if path in drop:
            done.append('%s -> all %d hunk(s) dropped, this tree keeps its own' % (path, len(hunks)))
            sec[2] = keep
            continue
        for idx, hunk in enumerate(hunks, 1):
            if (path, idx) not in wanted:
                keep.append(hunk)
                continue
            content = added(hunk)
            seen, note, how, missed = set(), None, 'rule', []
            for p, marker, fn in RULES:
                if p == path and marker in content and fn not in seen:
                    seen.add(fn)
                    n = fn(tree)
                    if n is None:
                        note = None
                        missed.append(fn.__name__)
                        break
                    # A second rule on the same hunk finding the first one's work
                    # must not overwrite the note that says what was placed.
                    if note in (None, 'already present'):
                        note = n
            # Declarations before the walk. An #include or an extern block has
            # exactly one correct home -- after the last #include -- and placing
            # it there is a proof, not a search; running the walk first meant
            # fs/exec.c, fs/proc/base.c and security/selinux/hooks.c had their
            # include hunks placed by context walk on 23 of the 26 matrix jobs
            # when a deterministic rule covered all of them.
            if note is None:
                note, how = insert_top_declarations(tree, path, hunk), 'decl'
            if note is None:
                note, how = reapply_additive(tree, path, hunk), 'walk'
            # A named rule that no longer fits is a defect in the rule, and the
            # walk silently covering for it is how it stays hidden: the show_smap
            # rule missed on 12 of 26 jobs and nothing said so.
            #
            # Only a fall to [walk] is worth saying. [decl] is not a weaker
            # mechanism -- insert_exec_include is a specialisation of it, and an
            # include has one correct home either way -- and a code-placement
            # hunk can never reach [decl], since it only accepts hunks whose
            # every added line is a directive, extern or comment. Warning on
            # that fired on every 6.6 build for an outcome that was right.
            if note is not None and missed and how == 'walk':
                print('::warning::susfs surgery: %s hunk #%d fell back to %s because '
                      '%s no longer fits this tree' % (path, idx, how, ', '.join(missed)))
            if note is None:
                why = 'has deletions, cannot be re-applied' if has_deletions(hunk) else 'its context was not found in the tree'
                failed.append('%s hunk #%d: %s' % (path, idx, why))
                keep.append(hunk)
                continue
            done.append('%s hunk #%d -> [%s] %s' % (path, idx, how, note))
        sec[2] = keep

    repaired = []
    for path, marker, fn in REPAIRS:
        if patch_supplies(sections, path, marker):
            continue
        note = fn(tree)
        if note is not None and note != 'already present':
            repaired.append(note)
    note = declare_kallsyms_p(sections, tree)
    if note is not None:
        repaired.append(note)

    for line in done:
        print('   reconciled: ' + line)
    for line in repaired:
        print('   repaired: ' + line)
    for line in failed:
        print('   UNRESOLVED: ' + line)

    if failed:
        return 1

    write(patch_path, join_patch(sections))
    return 0


if __name__ == '__main__':
    sys.exit(main())

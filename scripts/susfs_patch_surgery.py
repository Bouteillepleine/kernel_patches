#!/usr/bin/env python3
"""Reconcile susfs4ksu's kernel-side patch with the tree being built.

usage: susfs_patch_surgery.py [--drop <file>]... <patch> <tree-root> [<file:hunk> ...]
       susfs_patch_surgery.py --show <patch> <tree-root> <file:hunk> ...
       susfs_patch_surgery.py --fingerprint <file> <patch>
       susfs_patch_surgery.py --drop-only --drop <file>... <patch> <tree-root>

--drop removes every hunk of that file from the patch: the tree keeps its own
version (selinuxfs.c on 6.18 and for BakaSU).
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
import hashlib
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


def header_function(hunk):
    m = re.match(r'@@ [^@]* @@ ?[^(]*?\b([A-Za-z_]\w*)\s*\(', hunk[0])
    return m.group(1) if m else None


# A hunk adding only local declarations has one home: the end of the
# declaration block of the function its @@ header names. 6.18's
# lookup_one_qstr_excl() declares `dir` bare and assigns it later, so the
# context `struct inode *dir = base->d_inode;` is gone while the function stays.
def insert_local_declarations(tree, path, hunk):
    runs = added_runs(hunk)
    if not runs or has_deletions(hunk):
        return None
    block = '\n'.join(runs).split('\n')
    if not any(DECL_RE.match(l) for l in block):
        return None
    if any(l.strip() and not (PP_RE.match(l) or DECL_RE.match(l)) for l in block):
        return None
    name = header_function(hunk)
    fpath = tree + '/' + path
    s = read(fpath)
    span = function_span(s, name) if name else None
    if span is None:
        return None
    a, b = span
    if '\n'.join(block) in s[a:b]:
        return 'already present'
    # The header names whatever function precedes the hunk: readdir.c's
    # getdents_callback64 struct sits under SYSCALL_DEFINE3(getdents, ...),
    # which is also defined four more times. One definition, and most of the
    # hunk's own context inside it.
    if len(re.findall(r'^[^\n;]*\b' + re.escape(name) + r'\s*\([^;{}]*\)\s*\n\{\n', s, re.M)) != 1:
        return None
    lines = s[a:b].split('\n')
    ctx = [l[1:] for l in body_lines(hunk) if l.startswith(' ') and l[1:].strip()]
    if not ctx or 2 * sum(1 for c in ctx if c in lines) <= len(ctx):
        return None
    at = body_decl_end(lines)
    if at is None:
        return None
    i = at[0]
    while i > 0 and not lines[i - 1].strip():
        i -= 1
    lines = lines[:i] + block + lines[i:]
    write(fpath, s[:a] + '\n'.join(lines) + s[b:])
    return 'declarations placed at the end of those of %s()' % name


def fingerprint(hunk):
    return hashlib.sha256(added(hunk).encode()).hexdigest()[:16]


def place_in(tree, path, func, block, anchor, after=False):
    """Put block next to the one line of func() matching anchor."""
    fpath = tree + '/' + path
    s = read(fpath)
    span = function_span(s, func)
    if span is None:
        return None
    a, b = span
    lines = s[a:b].split('\n')
    hits = [i for i, l in enumerate(lines) if re.match(anchor, l)]
    if len(hits) != 1:
        return None
    i = hits[0] + (1 if after else 0)
    lines = lines[:i] + block.split('\n') + lines[i:]
    write(fpath, s[:a] + '\n'.join(lines) + s[b:])
    return '%s %s() line %d' % ('after' if after else 'before', func, hits[0] + 1)


# Hunks whose context is gone because the code around them was rewritten, not
# drifted -- android17-6.18 for all of them. Each placement was written against
# one version of the hunk and checks its fingerprint first: a hunk susfs has
# changed since is declined, so it rejects loudly instead of landing stale.

# 6.18 readlink_copy() takes a length, and cached symlinks return before the
# get_link() path, so the spoof goes in both. Not above the IOP_CACHED_LINK
# test: that would also answer readlink() on a redirected regular file, which
# returns -EINVAL everywhere else.
def place_vfs_readlink_spoof(tree, hunk):
    if fingerprint(hunk) != 'c11b7e97f8eb3d99':
        return None
    path = tree + '/fs/namei.c'
    s = read(path)
    span = function_span(s, 'vfs_readlink')
    if span is None:
        return None
    cached = ('\tif (inode->i_opflags & IOP_CACHED_LINK)\n'
              '\t\treturn readlink_copy(buffer, buflen, inode->i_link, inode->i_linklen);\n')
    if s[span[0]:span[1]].count(cached) != 1:
        return None
    s = s[:span[0]] + s[span[0]:span[1]].replace(cached,
        '\tif (inode->i_opflags & IOP_CACHED_LINK) {\n'
        '#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n'
        '\t\tif (SUSFS_IS_INODE_OPEN_REDIRECT(inode)) {\n'
        '\t\t\tres = susfs_open_redirect_spoof_vfs_readlink(inode, buffer, buflen);\n'
        '\t\t\tif (!res)\n'
        '\t\t\t\treturn res;\n'
        '\t\t}\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n'
        '\t\treturn readlink_copy(buffer, buflen, inode->i_link, inode->i_linklen);\n'
        '\t}\n') + s[span[1]:]
    write(path, s)
    n = place_in(tree, 'fs/namei.c', 'vfs_readlink', added_runs(hunk)[0],
                 r'^\tres = readlink_copy\(buffer, buflen, link, strlen\(link\)\);$')
    return None if n is None else 'in the cached-link branch and ' + n


# 6.18 vfs_getattr_nosec() no longer returns ->getattr() directly: it checks the
# result, fills generically otherwise, then does bdev_statx(). The marking
# block goes in verbatim; the spoof moves after the if/else, which is where
# both of 6.12's spoof sites ended up.
def place_getattr_nosec_kstat(tree, hunk):
    if fingerprint(hunk) != '9661b2bc1ff419df':
        return None
    path = tree + '/fs/stat.c'
    s = read(path)
    span = function_span(s, 'vfs_getattr_nosec')
    if span is None:
        return None
    body = s[span[0]:span[1]]
    tail = '\t\tgeneric_fillattr(idmap, request_mask, inode, stat);\n\t}\n'
    if body.count('\tif (inode->i_op->getattr) {\n') != 1 or body.count(tail) != 1:
        return None
    # The mark is kept in locals, as keep_kstat_mark() does on the older shape:
    # overlayfs and the NoMount engine fill *stat from another file and wipe it.
    decl = '\tstruct mnt_idmap *idmap;\n'
    if body.count(decl) != 1:
        return None
    body = body.replace(decl, decl +
        '#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n'
        '\tu32 sus;\n'
        '\tu64 sus_mnt_id;\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n')
    body = body.replace('\tif (inode->i_op->getattr) {\n',
                        added_runs(hunk)[0] + '\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n'
        '\tsus = stat->result_mask & (STATX_SUS_KSTAT | STATX_SUS_KSTAT_FUSE);\n'
        '\tsus_mnt_id = stat->mnt_id;\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n'
        '\tif (inode->i_op->getattr) {\n')
    body = body.replace(tail, tail +
        '#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n'
        '\tif (sus) {\n'
        '\t\tstat->result_mask |= sus;\n'
        '\t\tstat->mnt_id = sus_mnt_id;\n'
        '\t\tif (sus & STATX_SUS_KSTAT)\n'
        '\t\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT);\n'
        '\t\telse\n'
        '\t\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT_FUSE);\n'
        '\t}\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n')
    write(path, s[:span[0]] + body + s[span[1]:])
    return 'marked before ->getattr() and spoofed after it in vfs_getattr_nosec()'


# 6.18 vfs_fstat() returns vfs_getattr() directly.
def place_vfs_fstat_hook(tree, hunk):
    if fingerprint(hunk) != '3a2b5968c013352f':
        return None
    return place_in(tree, 'fs/stat.c', 'vfs_fstat',
        '#ifdef CONFIG_KSU_SUSFS\n'
        '\tif (static_branch_unlikely(&ksu_is_init_rc_hook_enabled)) {\n'
        '\t\tint error = vfs_getattr(&fd_file(f)->f_path, stat, STATX_BASIC_STATS, 0);\n\n'
        '\t\tksu_handle_vfs_fstat(fd, &stat->size);\n'
        '\t\treturn error;\n'
        '\t}\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS',
        r'^\treturn vfs_getattr\(&fd_file\(f\)->f_path, stat, STATX_BASIC_STATS, 0\);$')


# 6.15 dropped --absolute-percpu, which every kallsyms hunk anchors on.
def place_kallsyms_flag(tree, hunk):
    path = tree + '/scripts/kallsyms.c'
    s = read(path)
    if 'static int ksu_susfs_symbol_hide;' in s:
        return 'already present'
    usage = 'in.map > out.S\\n");'
    if s.count('\nstatic void usage(void)\n') != 1 or s.count(usage) != 1:
        return None
    s = s.replace('\nstatic void usage(void)\n', '\nstatic int ksu_susfs_symbol_hide;\n\nstatic void usage(void)\n', 1)
    s = s.replace(usage, '[--ksu-susfs-symbol-hide] ' + usage, 1)
    write(path, s)
    return 'declared before usage()'


def place_kallsyms_option(tree, hunk):
    return place_in(tree, 'scripts/kallsyms.c', 'main', added_runs(hunk)[0],
                    r'^\t+\{"all-symbols",', after=True)


def place_link_vmlinux_flag(tree, hunk):
    return place_in(tree, 'scripts/link-vmlinux.sh', 'kallsyms', added_runs(hunk)[0],
                    r'^\tinfo KSYMS ')


HUNK_RULES = [
    ('fs/namei.c', 'susfs_open_redirect_spoof_vfs_readlink', place_vfs_readlink_spoof),
    ('fs/stat.c', 'susfs_is_inode_sus_kstat(d_backing_inode(path->dentry), &is_fuse)', place_getattr_nosec_kstat),
    ('fs/stat.c', 'ksu_handle_vfs_fstat(fd, &stat->size);', place_vfs_fstat_hook),
    ('scripts/kallsyms.c', 'static int ksu_susfs_symbol_hide;', place_kallsyms_flag),
    ('scripts/kallsyms.c', '"ksu-susfs-symbol-hide"', place_kallsyms_option),
    ('scripts/link-vmlinux.sh', '--ksu-susfs-symbol-hide', place_link_vmlinux_flag),
]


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


# susfs makes mnt_find_id_at() return NULL for a KSU mount. m_start() resumes
# /proc/<pid>/mountinfo with it, so a read that ends there loses every later
# mount. The show handlers and do_listmount() skip KSU mounts themselves; only
# statmount(), through lookup_mnt_in_ns(), needs the check.
MNT_GUARD = """#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
	if (%s->mnt_id >= DEFAULT_KSU_MNT_ID &&
		susfs_is_current_proc_umounted())
		return NULL;
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
"""
MNT_FIND_RUN = MNT_GUARD % 'ret && ret'


def move_mnt_id_guard(sections, tree):
    hit = None
    for sec in sections:
        if sec[1] != 'fs/namespace.c':
            continue
        for h in sec[2]:
            if MNT_FIND_RUN in added(h) + '\n' and added(h).count('susfs_is_current_proc_umounted') == 1 \
                    and len(added_runs(h)) == 1 and not has_deletions(h):
                hit = (sec, h)
    path = tree + '/fs/namespace.c'
    s = read(path)
    span = function_span(s, 'mnt_find_id_at')
    # A reject re-applied by the walk is already in the tree, not the patch.
    placed = span is not None and MNT_FIND_RUN in s[span[0]:span[1]]
    if hit is None and not placed:
        return None
    if placed:
        s = s[:span[0]] + s[span[0]:span[1]].replace(MNT_FIND_RUN + '\n', '', 1) + s[span[1]:]
    span = function_span(s, 'lookup_mnt_in_ns')
    anchor = '\n\treturn &mnt->mnt;\n'
    if span is None or s[span[0]:span[1]].count(anchor) != 1:
        sys.exit('lookup_mnt_in_ns() is not where the sus_mount check can move to')
    s = s[:span[0]] + s[span[0]:span[1]].replace(anchor, '\n' + MNT_GUARD % 'mnt' + anchor) + s[span[1]:]
    write(path, s)
    if hit is not None:
        hit[0][2].remove(hit[1])
    return 'fs/namespace.c: the KSU mount check moved from mnt_find_id_at() to lookup_mnt_in_ns()'


# On 6.6 and newer susfs tests vma before anything has set it.
MEM_TEST = 'if (vma && vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))'
MEM_FIXED = MEM_TEST.replace('(vma &&', '((vma = vma_lookup(mm, addr)) &&', 1)


def look_up_remote_vma(sections, tree):
    n = 0
    for sec in sections:
        if sec[1] != 'mm/memory.c':
            continue
        for h in sec[2]:
            if 'get_user_page_vma_remote' not in added(h):
                continue
            for i, l in enumerate(h):
                if l.startswith('+') and MEM_TEST in l:
                    h[i] = l.replace(MEM_TEST, MEM_FIXED)
                    n += 1
    path = tree + '/mm/memory.c'
    s = read(path)
    span = function_span(s, '__access_remote_vm')
    if span is not None:
        body = s[span[0]:span[1]]
        if MEM_TEST in body and 'get_user_page_vma_remote' in body:
            write(path, s[:span[0]] + body.replace(MEM_TEST, MEM_FIXED) + s[span[1]:])
            n += 1
    if not n:
        return None
    return 'mm/memory.c: __access_remote_vm() looks the vma up before the sus_map test'


# __lookup_slow() hands one on-stack wait queue to two names. Waiters for the
# first one are never taken off it, so the fake name needs a queue of its own.
SLOW_DECL = '\tbool is_nd_flags_lookup_last = (flags & ND_FLAGS_LOOKUP_LAST);'
FAKE_ALLOC = 'd_alloc_parallel(dir, &susfs_fake_qstr_name, &wq)'
FAKE_FIXED = FAKE_ALLOC.replace('&wq', '&fake_wq')
FAKE_DECL = '\tDECLARE_WAIT_QUEUE_HEAD_ONSTACK(fake_wq);'


def split_fake_name_queue(sections, tree):
    path = tree + '/fs/namei.c'
    decl = calls = 0
    for sec in sections:
        if sec[1] != 'fs/namei.c':
            continue
        for h in sec[2]:
            if SLOW_DECL not in added(h) and 'found_sus_path = true;\n\t\tgoto retry;' not in added(h) \
                    and 'if (found_sus_path) {\n\t\t\t\t\tdentry = ' + FAKE_ALLOC not in added(h):
                continue
            for i, l in enumerate(h):
                if l == '+' + SLOW_DECL:
                    h[i:i + 1] = [l, '+' + FAKE_DECL]
                    m = re.match(r'(@@ -\S+ \+\d+,)(\d+)( @@.*)', h[0], re.S)
                    h[0] = m[1] + str(int(m[2]) + 1) + m[3]
                    decl += 1
                    break
            for i, l in enumerate(h):
                if l.startswith('+') and FAKE_ALLOC in l:
                    h[i] = l.replace(FAKE_ALLOC, FAKE_FIXED)
                    calls += 1
    s = read(path)
    span = function_span(s, '__lookup_slow')
    body = s[span[0]:span[1]]
    decl += body.count(SLOW_DECL)
    calls += body.count(FAKE_ALLOC)
    write(path, s[:span[0]] + body.replace(SLOW_DECL, SLOW_DECL + '\n' + FAKE_DECL)
          .replace(FAKE_ALLOC, FAKE_FIXED) + s[span[1]:])
    if not decl and not calls:
        return None
    if (decl, calls) != (1, 2):
        sys.exit('__lookup_slow() is not the shape the wait queue fix knows: %d %d' % (decl, calls))
    return 'fs/namei.c: __lookup_slow() has its own wait queue for the fake name'


# The sus_kstat mark sits in *stat while the file system fills it. overlayfs and
# the NoMount engine fill it from another file and wipe the mark, and with it
# the spoof. Keep the mark, and the mount id chosen with it, in locals.
KSTAT_CALL = '\t\tint err = inode->i_op->getattr('
KSTAT_DONE = '\t\tif (!err) {\n\t\t\tif (stat->result_mask & STATX_SUS_KSTAT) {'
KSTAT_SAVE = ('\t\tu32 sus = stat->result_mask & (STATX_SUS_KSTAT | STATX_SUS_KSTAT_FUSE);\n'
              '\t\tu64 sus_mnt_id = stat->mnt_id;\n')
KSTAT_BACK = ('\t\tif (!err) {\n\t\t\tif (sus) {\n\t\t\t\tstat->result_mask |= sus;\n'
              '\t\t\t\tstat->mnt_id = sus_mnt_id;\n\t\t\t}\n')


def keep_kstat_mark(sections, tree):
    def fix(text):
        return (text.replace(KSTAT_CALL, KSTAT_SAVE + KSTAT_CALL)
                .replace(KSTAT_DONE, KSTAT_BACK + KSTAT_DONE.split('\n', 1)[1]))

    n = 0
    for sec in sections:
        if sec[1] != 'fs/stat.c':
            continue
        for h in sec[2]:
            text = '\n'.join(h[1:])
            call, done = ('+' + x.replace('\n', '\n+') for x in (KSTAT_CALL, KSTAT_DONE))
            if call not in text:
                continue
            if text.count(call) != 1 or text.count(done) != 1:
                sys.exit('vfs_getattr_nosec() in the susfs patch is not the shape the sus_kstat fix knows')
            save = '+' + KSTAT_SAVE.rstrip('\n').replace('\n', '\n+') + '\n'
            back = '+' + KSTAT_BACK.rstrip('\n').replace('\n', '\n+') + '\n'
            fixed = text.replace(call, save + call).replace(done, back + done.split('\n', 1)[1])
            m = re.match(r'(@@ -\S+ \+\d+,)(\d+)( @@.*)', h[0], re.S)
            h[:] = [m[1] + str(int(m[2]) + fixed.count('\n') - text.count('\n')) + m[3]] + fixed.split('\n')
            n += 1
    # A reject re-applied by the walk is already in the tree, not the patch.
    path = tree + '/fs/stat.c'
    s = read(path)
    if KSTAT_CALL in s:
        if s.count(KSTAT_CALL) != 1 or s.count(KSTAT_DONE) != 1:
            sys.exit('vfs_getattr_nosec() is not the shape the sus_kstat fix knows')
        write(path, fix(s))
        n += 1
    if not n:
        return None
    return 'fs/stat.c: the sus_kstat mark is kept while the file system fills the stat'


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


# need[path][run] is how often the whole patch adds run to path. readdir.c adds
# the same buf.sb line to five syscalls; on 6.18 all five reject, and a bare
# `run in text` saw the first placed copy and dropped the other four.
def reapply_additive(tree, path, hunk, need):
    if has_deletions(hunk):
        return None
    fpath = tree + '/' + path
    text = read(fpath)
    lines = text.split('\n')
    runs = added_runs(hunk)
    if runs and all(text.count(r) >= need[path][r] for r in runs):
        return 'already present'
    body = body_lines(hunk)
    ctx = [l[1:] if l.startswith(' ') else l for l in body if not l.startswith('+') and not l.startswith('-')]
    if not ctx:
        return None
    old_start = int(re.match(r'@@ -(\d+)', hunk[0]).group(1)) - 1
    # The @@ header names the function the hunk sits in. readdir.c's five
    # syscalls share every context line susfs anchors on, so nearest-by-line-
    # number put compat_old_readdir's guard into getdents64 on 6.18. When the
    # tree has that header exactly once, matches inside its body come first.
    head = re.match(r'@@ [^@]* @@ ?(.*)', hunk[0]).group(1).rstrip()
    hits = [i for i, l in enumerate(lines) if len(head) >= 8 and l.startswith(head)]
    lo = hits[0] if len(hits) == 1 else None
    hi = next((j for j in range(lo + 1, len(lines)) if lines[j].startswith('}')), len(lines)) if lo is not None else None
    cands = []
    for k, c in enumerate(ctx):
        if len(c.strip()) < 8:
            continue
        key = lambda i: (lo is not None and not lo < i <= hi, abs(i - (old_start + k)))
        cands = sorted((i for i, l in enumerate(lines) if l == c), key=key)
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
    args, drop, showing, drop_only = [], set(), False, False
    it = iter(sys.argv[1:])
    for a in it:
        if a == '--drop':
            drop.add(next(it, ''))
        elif a == '--show':
            showing = True
        elif a == '--drop-only':
            drop_only = True
        elif a == '--fingerprint':
            # What a hand port was made from: the lines a file's hunks add and
            # remove, without @@ numbers or context, which every rebase moves.
            want = next(it, '')
            body = [l for sec in split_patch(read(next(it, ''))) if sec[1] == want
                    for h in sec[2] for l in body_lines(h) if l[:1] in ('+', '-')]
            print(hashlib.sha256('\n'.join(body).encode()).hexdigest() if body else '')
            return 0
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
    need = {}
    for _pre, path, hunks in sections:
        c = need.setdefault(path, {})
        for h in hunks:
            for r in added_runs(h):
                c[r] = c.get(r, 0) + 1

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
            if note is None and not missed:
                for p, marker, fn in HUNK_RULES:
                    if p == path and marker in content:
                        note = fn(tree, hunk)
                        if note is None:
                            missed.append(fn.__name__)
                        break
            # Declarations before the walk. An #include or an extern block has
            # exactly one correct home -- after the last #include -- and placing
            # it there is a proof, not a search; running the walk first meant
            # fs/exec.c, fs/proc/base.c and security/selinux/hooks.c had their
            # include hunks placed by context walk on 23 of the 26 matrix jobs
            # when a deterministic rule covered all of them.
            if note is None:
                note, how = insert_top_declarations(tree, path, hunk), 'decl'
            if note is None:
                note, how = reapply_additive(tree, path, hunk, need), 'walk'
            # Only once the walk has found no context: every KMI before 6.18
            # has its declaration-only rejects placed by the walk, and they stay so.
            if note is None:
                note, how = insert_local_declarations(tree, path, hunk), 'local'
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

    if drop_only:
        write(patch_path, join_patch(sections))
        return 0

    repaired = []
    for path, marker, fn in REPAIRS:
        if patch_supplies(sections, path, marker):
            continue
        note = fn(tree)
        if note is not None and note != 'already present':
            repaired.append(note)
    for fn in (declare_kallsyms_p, move_mnt_id_guard, look_up_remote_vma, split_fake_name_queue,
               keep_kstat_mark):
        note = fn(sections, tree)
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

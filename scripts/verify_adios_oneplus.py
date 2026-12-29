#!/usr/bin/env python3
"""Check the ADIOS patches against every kernel tree the OnePlus builders build.

For each common-kernel tree the builder manifests pin, this fetches the few
block-layer sources and headers that matter, applies the patch the builder
would pick (same routing, same `patch -F 3`), checks that the hooks land in
elevator_get_default(), Makefile and Kconfig, and checks every assumption the
compatibility block at the top of block/adios.c makes about that tree. No
kernel is built; it takes a few minutes.

usage: verify_adios_oneplus.py --builder DIR --patches DIR --work DIR
"""
import argparse, base64, collections, hashlib, http.client, json, os, re, shutil, subprocess, sys, tempfile, time
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

FILES = ['Makefile', 'block/Kconfig.iosched', 'block/Makefile', 'block/elevator.c', 'block/elevator.h',
         'include/linux/elevator.h', 'include/linux/blk-mq.h', 'include/linux/blk_types.h',
         'include/linux/blkdev.h', 'include/linux/sbitmap.h', 'lib/sbitmap.c', 'block/blk-mq.c',
         'block/blk-mq.h', 'block/blk-mq-sched.h', 'block/blk-mq-tag.h', 'include/linux/timer.h',
         'include/linux/hrtimer.h', 'block/blk-stat.h', 'include/linux/blk-cgroup.h', 'block/blk-cgroup.h',
         'include/uapi/linux/ioprio.h', 'include/linux/ioprio.h']
REQUIRED = ['Makefile', 'block/Makefile', 'block/elevator.c', 'block/blk-mq.c']
RETRY_FOR = 600  # seconds, for all downloads together


def fleet_from_builder(builder):
    configs, manifests = [], {}
    for dirpath, _, files in os.walk(builder):
        for f in files:
            p = os.path.join(dirpath, f)
            rel = os.path.relpath(p, builder)
            if rel.startswith('configs' + os.sep) and f.endswith('.json') and 'stock_config' not in rel:
                configs.append(p)
            elif rel.startswith('manifests' + os.sep) and f.endswith('.xml'):
                manifests[f] = p
    fleet = []
    for c in sorted(configs):
        try:
            cfg = json.load(open(c))
        except ValueError:
            continue
        mp = manifests.get(cfg.get('manifest'))
        if not mp:
            raise SystemExit(f"{c}: manifest {cfg.get('manifest')} not found")
        root = ET.parse(mp).getroot()
        remotes = {r.get('name'): r.get('fetch') for r in root.findall('remote')}
        d = root.find('default')
        dremote, drev = (d.get('remote'), d.get('revision')) if d is not None else (None, None)
        for proj in root.findall('project'):
            links = [l for l in proj.findall('linkfile') if l.get('dest') == 'kernel_platform/common']
            if proj.get('path') == 'kernel_platform/common' or links:
                fleet.append({'model': cfg.get('model'), 'soc': cfg.get('soc') or '', 'branch': cfg.get('branch') or '',
                              'remote': remotes.get(proj.get('remote') or dremote), 'name': proj.get('name'),
                              'rev': proj.get('revision') or drev, 'sub': links[0].get('src') if links else ''})
                break
        else:
            raise SystemExit(f"{mp}: no kernel_platform/common project")
    return fleet


def file_url(tree, path):
    remote, name, rev, sub = tree
    path = os.path.normpath(os.path.join(sub or '.', path))
    if 'github.com' in remote:
        owner = remote.rstrip('/').split('github.com/')[1]
        ref = rev if re.fullmatch(r'[0-9a-f]{40}', rev) else f'refs/heads/{rev}'
        return f'https://raw.githubusercontent.com/{owner}/{name}/{ref}/{path}', False
    return f'{remote.rstrip("/")}/{name}/+/{rev}/{path}?format=TEXT', True


def tree_id(tree):
    return hashlib.sha1('|'.join(tree).encode()).hexdigest()[:12]


def fetch(work, tree, path, give_up):
    """None, or why the file could not be downloaded. A 404 is not an error."""
    dst = os.path.join(work, tree_id(tree), path)
    if os.path.exists(dst) or os.path.exists(dst + '.404'):
        return None
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    url, b64 = file_url(tree, path)
    req = urllib.request.Request(url, headers={'User-Agent': 'kernel-patches-ci'})
    attempt = 0
    while True:
        wait = min(2 ** attempt, 60)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read()
            data = base64.b64decode(data) if b64 else data
            with open(dst, 'wb') as f:
                f.write(data)
            return None
        except urllib.error.HTTPError as e:
            if e.code == 404:
                open(dst + '.404', 'w').write(url)
                return None
            err = f'HTTP {e.code}'
            hint = e.headers.get('Retry-After') or ''
            if hint.isdigit():
                wait = max(wait, int(hint))
        except (OSError, http.client.HTTPException, ValueError) as e:
            err = f'{type(e).__name__}: {e}'
        attempt += 1
        if time.monotonic() + wait > give_up:
            return f'{path}: {err} after {attempt} tries'
        time.sleep(wait)


def fetch_all(work, trees):
    """{tree: [errors]}. Only two at a time from Google's server, where downloads failed at random."""
    give_up = time.monotonic() + RETRY_FOR
    errors = collections.defaultdict(list)
    with ThreadPoolExecutor(8) as github, ThreadPoolExecutor(2) as other:
        jobs = [(k, (github if 'github.com' in k[0] else other).submit(fetch, work, k, p, give_up))
                for k in trees for p in FILES]
        for k, job in jobs:
            if job.result():
                errors[k].append(job.result())
    return errors


class Tree:
    def __init__(self, work, tree):
        self.dir = os.path.join(work, tree_id(tree))

    def read(self, *paths):
        out = ''
        for p in paths:
            f = os.path.join(self.dir, p)
            if os.path.exists(f):
                out += open(f, errors='replace').read() + '\n'
        return out

    def version(self):
        mk = self.read('Makefile')
        return tuple(int(re.search(rf'(?m)^{n} = (\d+)', mk).group(1)) for n in ('VERSION', 'PATCHLEVEL', 'SUBLEVEL'))


def route(v, socs, branches):
    """The patch the builders' "Add ADIOS I/O Scheduler" step picks, or None when it skips."""
    k = f'{v[0]}.{v[1]}'
    if k == '6.1':
        full = '.'.join(map(str, v))
        mtk = any(s and ('mt' in s or 'dimensity' in s or 'mediatek' in s) for s in socs + branches)
        if full == '6.1.115' and mtk:
            return 'adios_ioscheduler_6.1_mt6989.patch'
        if full in ('6.1.57', '6.1.75'):
            return None
        return 'adios_ioscheduler_6.1.patch'
    if k in ('5.10', '5.15', '6.6', '6.12', '6.18'):
        return f'adios_ioscheduler_{k}.patch'
    return None


def body_of(src, name):
    m = re.search(rf'(?ms)^[^\n;]*\b{name}\s*\([^)]*\)\s*\n?\{{(.*?)^\}}', src)
    return m.group(1) if m else ''


def apply_check(t, patch_file):
    d = tempfile.mkdtemp(prefix='adios-verify-')
    try:
        for p in ('block/Kconfig.iosched', 'block/Makefile', 'block/elevator.c'):
            os.makedirs(os.path.join(d, os.path.dirname(p)), exist_ok=True)
            shutil.copy(os.path.join(t.dir, p), os.path.join(d, p))
        out = subprocess.run(['patch', '-p1', '--ignore-whitespace', '-F', '3', '-i', patch_file],
                             cwd=d, capture_output=True, text=True)
        drift = ', '.join(re.findall(r'with fuzz \d|offset -?\d+ lines?', out.stdout)) or 'none'
        if out.returncode != 0 or 'FAILED' in out.stdout:
            return {'apply': 'rejects'}, drift
        res = {}
        elv = open(os.path.join(d, 'block/elevator.c')).read()
        get_default = body_of(elv, 'elevator_get_default') or body_of(elv, 'elevator_set_default')
        if not all(s in get_default for s in ('CONFIG_MQ_IOSCHED_DEFAULT_ADIOS', '"adios"', 'mq-deadline')):
            res['hook placement'] = 'not inside the default elevator function'
        mk = open(os.path.join(d, 'block/Makefile')).read()
        kc = open(os.path.join(d, 'block/Kconfig.iosched')).read()
        if 'adios.o' not in mk or 'config MQ_IOSCHED_ADIOS\n' not in kc or 'config MQ_IOSCHED_DEFAULT_ADIOS\n' not in kc:
            res['makefile/kconfig'] = 'entries missing'
        return res, drift
    finally:
        shutil.rmtree(d)


GATES = {
    'blk_opf_t': r'< KERNEL_VERSION\((\d+), (\d+), (\d+)\)\ntypedef unsigned int blk_opf_t;',
    'blk_insert_t': r'< KERNEL_VERSION\((\d+), (\d+), (\d+)\)\ntypedef bool blk_insert_t;',
    'timer_shutdown_sync': r'< KERNEL_VERSION\((\d+), (\d+), (\d+)\)\n#define timer_shutdown_sync',
    'blk_stat_disable_accounting': r'< KERNEL_VERSION\((\d+), (\d+), (\d+)\)\n#define blk_stat_disable_accounting',
    'insert_merge_3arg': r'< KERNEL_VERSION\((\d+), (\d+), (\d+)\)\n#define adios_try_insert_merge\(q, rq, free\) \\\n\tblk_mq_sched_try_insert_merge\(q, rq\)\n',
    'bitmap_tags_embedded': r'< KERNEL_VERSION\((\d+), (\d+), (\d+)\)\n\treturn hctx->sched_tags->bitmap_tags;',
    'whole_queue_depth': r'unsigned int depth\)\n\{\n#if LINUX_VERSION_CODE < KERNEL_VERSION\((\d+), (\d+), (\d+)\)\n',
    'hctx_before_limit_depth': r'< KERNEL_VERSION\((\d+), (\d+), (\d+)\)\n\tstruct blk_mq_hw_ctx \*hctx = data->q->queue_hw_ctx\[0\];',
    'bio_blkcg_css': r'>= KERNEL_VERSION\((\d+), (\d+), (\d+)\)\n\treturn bio_blkcg_css\(bio\);',
    'QUEUE_FLAG_SQ_SCHED': r'>= KERNEL_VERSION\((\d+), (\d+), (\d+)\)\n\t/\* One dispatcher',
    'hrtimer_setup': r'< KERNEL_VERSION\((\d+), (\d+), (\d+)\)\nstatic inline void hrtimer_setup\(',
    'timer_container_of': r'< KERNEL_VERSION\((\d+), (\d+), (\d+)\)\n#define timer_container_of',
    'blk_mq_set_min_shallow_depth': r'< KERNEL_VERSION\((\d+), (\d+), (\d+)\)\nstatic inline void blk_mq_set_min_shallow_depth\(',
}


def gates_of(patch_file):
    """The version gates in the patch's block/adios.c, so a wrong gate fails here instead of on a phone."""
    src, f = [], False
    for line in open(patch_file).read().splitlines():
        if line.startswith('+++ b/block/adios.c'):
            f = True; continue
        if line.startswith('diff --git'):
            f = False
        if f and line.startswith('+'):
            src.append(line[1:])
    src = '\n'.join(src) + '\n'
    out = {}
    for name, pat in GATES.items():
        m = re.search(pat, src)
        if not m:
            raise SystemExit(f"{os.path.basename(patch_file)}: no {name} gate in block/adios.c; the compat "
                             f"block changed, update scripts/verify_adios_oneplus.py to match")
        out[name] = tuple(int(x) for x in m.groups()[:3])
    return out


def compat_check(t, v, g):
    """Every assumption the compatibility block in block/adios.c makes; mirror it when that block changes."""
    bad = {}

    def need(name, ok, why):
        if not ok:
            bad[name] = why

    def gate(name, present, since):
        if present != (v >= since):
            bad[name] = f"{'present' if present else 'absent'} on {'.'.join(map(str, v))}, " \
                        f"adios.c expects it from {'.'.join(map(str, since))} on"

    types = t.read('include/linux/blk_types.h')
    gate('blk_opf_t', bool(re.search(r'typedef[^;]*\bblk_opf_t;', types)), g['blk_opf_t'])
    gate('blk_insert_t', bool(re.search(r'\bblk_insert_t;', t.read('include/linux/blk-mq.h', 'block/blk-mq.h'))), g['blk_insert_t'])
    gate('timer_shutdown_sync', bool(re.search(r'\btimer_shutdown_sync\s*\(', t.read('include/linux/timer.h'))), g['timer_shutdown_sync'])
    gate('blk_stat_disable_accounting', bool(re.search(r'\bblk_stat_disable_accounting\s*\(', t.read('block/blk-stat.h'))), g['blk_stat_disable_accounting'])
    m = re.search(r'blk_mq_sched_try_insert_merge\s*\(([^)]*)\)', t.read('block/blk-mq-sched.h', 'block/blk-mq.h'))
    nargs = len(m.group(1).split(',')) if m else 0
    need('blk_mq_sched_try_insert_merge', nargs == (3 if v >= g['insert_merge_3arg'] else 2), f'{nargs} arguments')
    mq = t.read('block/blk-mq.c')
    gate('blk_mq_free_requests', bool(re.search(r'\bblk_mq_free_requests\s*\(', t.read('block/blk-mq.h', 'include/linux/blk-mq.h') + mq)), g['insert_merge_3arg'])
    tags = t.read('include/linux/blk-mq.h', 'block/blk-mq-tag.h')
    ptr, emb = bool(re.search(r'struct sbitmap_queue\s+\*bitmap_tags;', tags)), bool(re.search(r'struct sbitmap_queue\s+bitmap_tags;', tags))
    need('sched_tags->bitmap_tags', (emb and not ptr) if v >= g['bitmap_tags_embedded'] else (ptr and not emb),
         'pointer' if ptr else 'embedded' if emb else 'not found')
    blkdev = t.read('include/linux/blkdev.h')
    need('rotational test', re.search(r'#define\s+(BLK_FEAT_ROTATIONAL|blk_queue_nonrot)\b', blkdev) is not None,
         'neither BLK_FEAT_ROTATIONAL nor blk_queue_nonrot')
    if v >= g['bio_blkcg_css']:
        need('bio_blkcg_css', re.search(r'\bbio_blkcg_css\s*\(', t.read('block/blk-cgroup.h', 'include/linux/blk-cgroup.h')) is not None, 'missing')
    else:
        need('bio->bi_blkg', re.search(r'struct blkcg_gq\s+\*bi_blkg;', types) is not None, 'missing')
    if v >= g['QUEUE_FLAG_SQ_SCHED']:
        need('QUEUE_FLAG_SQ_SCHED', 'QUEUE_FLAG_SQ_SCHED' in blkdev, 'missing')
    sbh, sbc = t.read('include/linux/sbitmap.h'), t.read('lib/sbitmap.c')
    whole = 'allocate from the bitmap' in sbh or '__map_depth_with_shallow' in sbc
    word = 'from a single word' in sbh
    need('shallow_depth unit', whole if v >= g['whole_queue_depth'] else (word and not whole),
         'whole-queue' if whole else 'per-word' if word else 'unknown')
    alloc = body_of(mq, '__blk_mq_alloc_requests') or body_of(mq, '__blk_mq_alloc_request')
    calls = [x.start() for x in re.finditer(r'limit_depth\s*\(\s*data->cmd_flags', alloc)]
    seth = alloc.find('data->hctx = blk_mq_map_queue')
    if v >= g['hctx_before_limit_depth']:
        need('limit_depth after data->hctx', bool(calls) and seth != -1 and seth < calls[-1], 'called before hctx is set')
    else:
        need('queue_hw_ctx array', re.search(r'struct blk_mq_hw_ctx\s+\*\*queue_hw_ctx;', blkdev) is not None, 'not an array')
    if v < g['hrtimer_setup']:
        need('no hrtimer_setup', re.search(r'\bhrtimer_setup\s*\(', t.read('include/linux/hrtimer.h')) is None, 'tree has it')
    if v < g['timer_container_of']:
        need('no timer_container_of', 'timer_container_of' not in t.read('include/linux/timer.h'), 'tree has it')
    if v < g['blk_mq_set_min_shallow_depth']:
        need('no blk_mq_set_min_shallow_depth', 'blk_mq_set_min_shallow_depth(' not in t.read('block/blk-mq.h', 'include/linux/blk-mq.h') + mq, 'tree has it')
    elv = t.read('block/elevator.h', 'include/linux/elevator.h')

    def sig(op):
        m = re.search(rf'\(\*{op}\)\s*\(([^;]*)\);', elv)
        return re.sub(r'\s+', ' ', m.group(1)).strip() if m else ''
    need('insert_requests', ('blk_insert_t' in sig('insert_requests')) == (v >= g['blk_insert_t']), sig('insert_requests'))
    need('limit_depth', ('blk_opf_t' in sig('limit_depth')) == (v >= g['blk_opf_t']), sig('limit_depth'))
    need('bio_merge', sig('bio_merge').startswith('struct request_queue'), sig('bio_merge'))
    need('prepare_request', sig('prepare_request') == 'struct request *', sig('prepare_request'))
    want = 'elevator_queue' if v >= (6, 16, 4) else 'elevator_type'
    need('init_sched', sig('init_sched').replace(' ', '') == f'structrequest_queue*,struct{want}*', sig('init_sched'))
    want = 'request_queue' if v >= (6, 17, 3) else 'blk_mq_hw_ctx'
    need('depth_updated', sig('depth_updated').replace(' ', '') == f'struct{want}*', sig('depth_updated'))
    need('completed_request', sig('completed_request').replace(' ', '') == 'structrequest*,u64', sig('completed_request'))
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--builder', required=True)
    ap.add_argument('--patches', required=True)
    ap.add_argument('--work', required=True)
    a = ap.parse_args()

    fleet = fleet_from_builder(a.builder)
    trees = collections.OrderedDict()
    for x in fleet:
        key = (x['remote'], x['name'], x['rev'], x['sub'])
        e = trees.setdefault(key, {'models': [], 'socs': set(), 'branches': set()})
        e['models'].append(x['model']); e['socs'].add(x['soc']); e['branches'].add(x['branch'])
    print(f"{len(fleet)} configs -> {len(trees)} trees", flush=True)
    errors = fetch_all(a.work, trees)

    rows, failed = [], 0
    skipped = 0
    for key, e in trees.items():
        t = Tree(a.work, key)
        if errors.get(key):
            rows.append((key, e, None, None, {'download failed': '; '.join(errors[key])}, '')); failed += 1
            continue
        missing = [p for p in REQUIRED if not os.path.exists(os.path.join(t.dir, p))]
        if missing:
            rows.append((key, e, None, None, {'fetch': 'missing ' + ', '.join(missing)}, '')); failed += 1
            continue
        v = t.version()
        patch = route(v, sorted(e['socs']), sorted(e['branches']))
        if patch is None:
            own = f'adios_ioscheduler_{v[0]}.{v[1]}.patch'
            if v[:2] != (6, 1) and os.path.exists(os.path.join(a.patches, own)):
                rows.append((key, e, v, None, {'route': f'{own} exists but is not checked'}, '')); failed += 1
                continue
            skipped += 1
            rows.append((key, e, v, None, {}, 'skipped by the builder')); continue
        pf = os.path.abspath(os.path.join(a.patches, patch))
        if not os.path.exists(pf):
            rows.append((key, e, v, patch, {'patch': f'{patch} does not exist'}, '')); failed += 1
            continue
        bad, drift = apply_check(t, pf)
        bad.update(compat_check(t, v, gates_of(pf)))
        failed += bool(bad)
        rows.append((key, e, v, patch, bad, drift))

    lines = ['| kernel | tree | revision | patch | result | drift | configs |', '|---|---|---|---|---|---|---|']
    for key, e, v, patch, bad, drift in rows:
        ver = '.'.join(map(str, v)) if v else '?'
        res = '✅' if not bad else '❌ ' + '; '.join(f'{k}: {x}' for k, x in bad.items())
        if patch is None and not bad:
            res = '⏭️ ' + drift; drift = ''
        print(f"{'FAIL' if bad else 'ok  '} {ver:9} {key[1][:44]:44} {key[2][:40]:40} {patch or '-'}"
              + (f"  {bad}" if bad else ''))
        lines.append(f"| {ver} | {key[1]} | `{key[2][:16]}` | {(patch or '-').replace('adios_ioscheduler_', '').replace('.patch', '')} "
                     f"| {res} | {drift} | {', '.join(e['models'])} |")
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a') as f:
            f.write(f"### ADIOS on the OnePlus trees: {len(rows) - failed}/{len(rows)} clean\n\n" + '\n'.join(lines) + '\n')
    print(f"\n{len(rows) - failed - skipped}/{len(rows)} trees clean, {skipped} skipped, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()

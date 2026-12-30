#!/usr/bin/env python3
"""Run a builder's own patch steps on every kernel tree of its fleet, no build.

usage: ci_builder_steps.py <builder checkout> <kernel version> [work dir]
ONLY=<regex> limits it to matching models, JOBS=<n> sets the parallel trees.
A step that fails, is missing from the builder, or leaves a .rej fails the run.
"""
import glob, json, os, re, shutil, subprocess, sys, time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

import yaml

KP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
B, KV = os.path.abspath(sys.argv[1]), sys.argv[2]
WORK = os.path.abspath(sys.argv[3] if len(sys.argv) > 3 else "steps-work")
GH = "https://github.com/"
ACTION = {re.sub(r"^[^A-Za-z]+", "", s.get("name", "")): s
          for s in yaml.safe_load(open(B + "/.github/actions/build-kernel/action.yml"))["runs"]["steps"] if "run" in s}
# the root manager: the step that adds it, its own extra steps, the address the step clones, its folder
MANAGERS = [("Add KernelSU Next", ["Fix KSU SELinux symbol calls under CFI"], GH + "KernelSU-Next/KernelSU-Next", "KernelSU-Next"),
            ("Add SukiSU", [], "https://codeberg.org/shirkneko/SukiSU", "KernelSU"),
            ("Add BakaSU", [], GH + "Baka-SU/BakaSU", "KernelSU")]
# SukiSU's other homes for when Codeberg is down, in the builder's order, with a limit in seconds:
# its own server does not answer GitHub's runners
BACKUPS = {"https://codeberg.org/shirkneko/SukiSU": [("https://git.nya.shirkneko.top:20003/shirkneko/SukiSU", 60),
                                                     (GH + "SukiSU-Nova/SukiSU-Nova", 600)]}
ADD, OWN, KSU_URL, KSU_DIR = next((m for m in MANAGERS if m[0] in ACTION), MANAGERS[0])
HIDING = [ADD, *OWN, "Apply NoMount (hookless) Patch", "Record NoMount Version", "Verify NoMount stack", "Apply SUSFS",
          "Keep app seccomp filters when KSU grants root"]
STEPS = ["Clean Up ABI Protected Exports", "Fix OPlus duplicate exports", "Fix OPlus task_struct KABI slots",
         "Fix OPlus sched_ext leak", "Pin KABI type strings", "Fix MTK firmware dotdot exception",
         "Apply CVE backports", *HIDING, "Apply Other Patches", "Apply NTSync Patch", "Apply Unicode Fix Patch",
         "Apply BBRv3", "Add Droidspaces support", "Disable Vendor / Kernel Modules",
         "Apply CVE-2026-43499 rtmutex fix", "Embed module_overlay payloads", "Apply BORE scheduler",
         "Add ADIOS I/O Scheduler"]
EXTRA = ["Makefile", "include/linux/sched.h", "include/linux/mm_types.h", "kernel/sched/sched.h", "kernel/sched/ext.c",
         "kernel/module.c", "kernel/module/main.c", "drivers/regulator/Makefile", "fs/proc/task_mmu.c", "fs/proc/base.c",
         "fs/namei.c", "init/Kconfig", "kernel/sched/Makefile", "kernel/fork.c", "kernel/exit.c",
         "include/net/af_unix.h", "modules.bzl", "build.config.constants", "arch/arm64/configs/gki_defconfig",
         "drivers/Makefile", "drivers/Kconfig", "security/selinux/Makefile", "include/linux", "arch/arm64/include"]
SUSFS_BRANCH = {"5.10": "gki-android12-5.10", "5.15": "gki-android13-5.15", "6.1": "gki-android14-6.1",
                "6.6": "gki-android15-6.6"}.get(KV, "gki-android16-6.12")


def touched():
    files = set(EXTRA)
    for p in (glob.glob(KP + "/**/*.patch", recursive=True) + glob.glob(SRC + "/nm/hookless/patches/*.patch")
              + [f"{SRC}/susfs/kernel_patches/50_add_susfs_in_{SUSFS_BRANCH}.patch"]):
        if "/next/" in p:
            continue
        for l in open(p, errors="replace"):
            m = re.match(r"(?:\+\+\+|---) (?:[ab]/)?(\S+)", l)
            if m and m[1] != "/dev/null" and ".." not in m[1]:
                files.add(re.sub(r"^common/", "", m[1]))
    return files


def sources():
    """The root manager and SUSFS at the builder's pins, and NoMount: one download for all trees."""
    pins = json.load(open(B + "/.github/pins.json"))
    # a server that hangs is dropped after a minute, as in the builder
    os.environ.update(GIT_HTTP_LOW_SPEED_LIMIT="1000", GIT_HTTP_LOW_SPEED_TIME="60")
    for d, url, rev in (("ksu", KSU_URL, pins["ksu"]["sha"]),
                        ("susfs", "https://gitlab.com/simonpunk/susfs4ksu.git", pins["susfs"][SUSFS_BRANCH]),
                        ("nm", GH + "Bouteillepleine/NoMount-Suite.git", "main")):
        g = ["git", "-C", f"{SRC}/{d}"]
        # the manager counts its commits, so it needs the history
        depth = [] if d == "ksu" else ["--depth=1"]
        sh(["git", "init", "-q", f"{SRC}/{d}"], WORK)
        for i in range(4):
            for u, limit in [(url, 600), *BACKUPS.get(url, [])]:
                r = sh(["timeout", str(limit), *g, "fetch", "-q", *depth, u, rev], WORK)
                if r.returncode == 0:
                    break
                print(f"::warning::cannot fetch {u}: {' '.join(r.stderr[-200:].split()) or 'no answer'}", flush=True)
            if r.returncode == 0:
                print(f"{d} from {u}", flush=True)
                break
            time.sleep(15 * (i + 1))
        r = r if r.returncode else sh(g + ["checkout", "-q", "-B", "main", "FETCH_HEAD"], WORK)
        if r.returncode:
            sys.exit(f"::error::cannot fetch {url} at {rev}: {r.stderr[-300:]}")
    return pins["ksu"]["sha"]


def fleet():
    out = {}
    for f in sorted(glob.glob(B + "/configs/**/*.json", recursive=True)):
        c = json.load(open(f))
        if c["kernel_version"] != KV or not re.search(os.environ.get("ONLY", ""), c["model"]):
            continue
        t = ET.parse(glob.glob(f"{B}/manifests/**/{c['manifest']}", recursive=True)[0]).getroot()
        rem = {x.get("name"): x.get("fetch") for x in t.iter("remote")}
        d = t.find("default")
        d = d if d is not None else {}
        for p in t.iter("project"):
            links = [x.get("dest") or "" for x in p.iter("linkfile")]
            if re.search(r"(^|/)common$", p.get("path") or p.get("name")) or "kernel_platform/common" in links:
                url = rem[p.get("remote") or d.get("remote")].rstrip("/") + "/" + p.get("name")
                rev = p.get("revision") or d.get("revision")
                # configs that share a tree but take other branches in the steps are run too
                out.setdefault((url, rev, str(c["hmbird"]), c.get("kabi_pin") or "", c["blacklist_modules"]), c)
                break
        else:
            sys.exit(f"::error::no common kernel in {c['manifest']}")
    return out


def sh(cmd, cwd, **k):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, stdin=k.pop("stdin", subprocess.DEVNULL), **k)


def fetch(url, rev, files, d):
    os.makedirs(d)
    sh(["git", "init", "-q"], d)
    sh(["git", "remote", "add", "origin", url], d)
    for i in range(4):
        r = sh(["git", "fetch", "-q", "--depth=1", "--filter=blob:none", "origin", rev], d)
        if r.returncode == 0:
            sh(["git", "sparse-checkout", "set", "--no-cone"] + ["/" + f for f in sorted(files)], d)
            r = sh(["git", "checkout", "-q", "FETCH_HEAD"], d)
            if r.returncode == 0:
                shutil.rmtree(d + "/.git")
                return
        time.sleep(15 * (i + 1))
    raise RuntimeError("cannot fetch: " + r.stderr[-300:])


def run(item):
    (url, rev, *_), c = item
    m = c["model"]
    w = f"{WORK}/{m}"
    k = w + "/kernel_platform/common"
    log, bad = [], []
    try:
        fetch(url, rev, FILES, k)
        kp = w + "/kp"
        shutil.copytree(KP, kp, ignore=shutil.ignore_patterns(".git", ".verify", "steps-work", "ccache", os.path.basename(WORK)))
        os.makedirs(w + "/tmp")
        # some builders rewrite the SUSFS patch in place, and call scripts of their own
        shutil.copytree(SRC + "/susfs", w + "/susfs", ignore=shutil.ignore_patterns(".git"))
        for d in (".github", "configs", "patches"):
            if os.path.exists(f"{B}/{d}"):
                os.symlink(f"{B}/{d}", f"{w}/{d}")
        if not os.path.exists(k + "/modules.bzl"):
            open(k + "/modules.bzl", "w").close()
        sub = re.search(r"^SUBLEVEL *= *(\d+)", open(k + "/Makefile").read(), re.M)[1]
        rust = str(c["rust_build"]).lower()
        env = dict(os.environ, GITHUB_WORKSPACE=w, GITHUB_ENV=w + "/genv", GITHUB_OUTPUT=w + "/gout",
                   GITHUB_STEP_SUMMARY=w + "/gsum", RUNNER_TEMP=w + "/tmp",
                   KERNEL_PLATFORM_FOLDER=w + "/kernel_platform", COMMON_KERNEL_FOLDER=k, KERNEL_PATCHES_FOLDER=kp,
                   BOUTEILLE_KERNEL_PATCHES_FOLDER=kp, BOUTEILLE_BBR3_PATCHES_FOLDER=kp + "/common/bbrv3",
                   ADIOS_PATCHES_FOLDER=kp + "/experimental", KERNEL_VER=KV, TKERNEL_VER=f"{KV}.{sub}",
                   ANDROID_VER=c["android_version"], OP_MODEL=m, OP_SOC=c["soc"], OP_BRANCH=c["branch"],
                   OP_OS_VERSION=c["os_version"], OP_HMBIRD=str(c["hmbird"]).lower(), OP_OPT="false", OP_NTSYNC="true",
                   OP_UNICODE="true", OP_BBR3="true", OP_DS="true", OP_KABI_PIN=c.get("kabi_pin") or "",
                   OP_BLACKLIST_MODULES=c["blacklist_modules"], OP_RUST_BUILD=rust)
        # the steps clone from GitHub, git answers from the copies above
        env.update(OP_NMS="true", SUSFS_ON="true", NOMOUNT_REF=NM_REF, KSU_FOLDER=f"{w}/kernel_platform/{KSU_DIR}",
                   SUSFS_FOLDER=w + "/susfs", SUSFS_KERNEL_BRANCH=SUSFS_BRANCH, ARTIFACTS_FOLDER=w + "/tmp",
                   GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0=f"url.{SRC}/ksu.insteadOf",
                   GIT_CONFIG_VALUE_0=KSU_URL, GIT_CONFIG_KEY_1=f"url.{SRC}/nm.insteadOf",
                   GIT_CONFIG_VALUE_1=GH + "Bouteillepleine/NoMount-Suite.git")
        sh(["git", "init", "-q"], w + "/kernel_platform")
        for f in ("genv", "gout", "gsum"):
            open(f"{w}/{f}", "w").close()
        val = {"inputs.enable_bore": "true", "inputs.bore_default_on": "true", "inputs.enable_adios": "true",
               "env.KERNEL_VER": KV, "env.OP_RUST_BUILD": rust, "env.OP_MODEL": m,
               "env.OP_NMS": "true", "inputs.ksu_branch_or_hash": KSU_SHA}
        for n in STEPS:
            s = ACTION.get(n)
            if not s:
                bad.append(n + ": not in the builder")
                continue
            if n == "Pin KABI type strings" and not env["OP_KABI_PIN"]:
                continue
            if n.startswith("Fix MTK") and not (KV == "5.10" and c["soc"].startswith(("dimensity", "helio"))):
                continue
            if "rtmutex" in n and KV != "6.12":
                continue
            code = re.sub(r"\$\{\{\s*(.*?)\s*\}\}", lambda x: val.get(x[1], ""), s["run"])
            r = sh(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", code], w, env=env)
            if n == "Apply CVE backports" and r.returncode == 0:
                r = sh(["bash", kp + "/scripts/apply_fixes.sh"], w, env=env)
            v = f"{kp}/scripts/verify_bore_{KV.replace('.', '')}.py"  # the builders run it on 6.12 and 6.18 only
            if n == "Apply BORE scheduler" and r.returncode == 0 and os.path.exists(v):
                r = sh(["python3", "-I", v, k], w, env=env)
            log.append(f"##### {n} rc={r.returncode}\n{r.stdout}\n{r.stderr}")
            for l in open(w + "/genv"):
                if "=" in l:
                    a, b = l.rstrip("\n").split("=", 1)
                    env[a] = b
            rej = glob.glob(k + "/**/*.rej", recursive=True)
            if r.returncode or rej:
                bad.append(f"{n}: rc={r.returncode} rejects={[os.path.relpath(x, k) for x in rej]}")
                for x in rej:
                    os.remove(x)
    except Exception as e:
        bad.append(repr(e)[:400])
    shutil.rmtree(w, ignore_errors=True)
    if bad:
        print(f"::error::{m} ({url.rsplit('/', 1)[-1]}@{rev}): " + "; ".join(bad), flush=True)
        print("::group::" + m + " log\n" + "\n".join(log)[-20000:] + "\n::endgroup::", flush=True)
    else:
        print(f"  ok {m} ({url.rsplit('/', 1)[-1]}@{rev[:40]})", flush=True)
    return not bad


# the builders' CVE step reads these names only
left = [f for f in sorted(glob.glob(f"{KP}/common/cve/{KV}/*"))
        if not re.fullmatch(r"\d{4}-CVE-\d+-\d+(\.v\d+)?\.patch|markers", os.path.basename(f))]
if left:
    sys.exit("::error::not read by the CVE step: " + " ".join(os.path.relpath(f, KP) for f in left))
if os.path.exists(WORK):
    sys.exit(f"{WORK} already exists")
todo = fleet()
if not todo:
    sys.exit(f"::error::the builder has no {KV} config")
SRC = WORK + "/src"
os.makedirs(SRC)
KSU_SHA = sources()
NM_REF = sh(["git", "rev-parse", "HEAD"], SRC + "/nm").stdout.strip()
FILES = touched()
print(f"{KV}: {len(todo)} trees, {len(FILES)} files each", flush=True)
with ThreadPoolExecutor(int(os.environ.get("JOBS", 4))) as ex:
    ok = list(ex.map(run, todo.items()))
print(f"{KV}: {sum(ok)} ok, {ok.count(False)} failed")
sys.exit(0 if all(ok) else 1)

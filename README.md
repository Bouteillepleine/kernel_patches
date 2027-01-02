# kernel_patches

Patches and helper scripts for the NoMount OnePlus kernel builders. The builders clone `main` at build time (or the ref given in `patches_ref`), so a change here is live on the next build.

If these patches help you build your kernel, a ⭐ star on this repo helps other people find them. Telling a friend helps too. Thank you!

## Layout

| Path | What |
|---|---|
| `common/_ghost`, `common/_pathhide`, `common/_hook`, `common/_susfs` | NoMount cloak patches, applied by `scripts/apply_nomount_stack.sh` |
| `common/cve/<kmi>` | CVE backports per KMI |
| `common/kabi/<kmi>` | KABI slot fixes |
| `common/bbrv3` | BBRv3 |
| `common/droidspaces`, `common/ntsync` | Droidspaces and NTSync support |
| `common/*.patch` | Kernel tweaks (`opt` config flag), unicode and misc fixes |
| `oneplus/module_overlay` | Vendor module handling |
| `experimental` | BORE, ADIOS, vendor module blacklisting |
| `next/susfs_fix_patches/<set>` | KernelSU-Next fix sets, picked by `enable_patch.sha256`, then by SUSFS version |
| `oneplus/hmbird` | HMBIRD / fengchi patches (A16) |
| `kpm/core`, `kpm/module` | Fixes for [KPatch-Next-EXP](https://github.com/741afb7/KPatch-Next-EXP) and [its module](https://github.com/741afb7/KPatch-Next-Module-EXP), for the commits pinned in the OPlus builder |
| `scripts` | Apply, surgery and verify scripts called by the builders |
| `ccache` | ccache binary used by the builders |
| `ccache/ecs`, `.github/workflows/build-ccache.yml`, `ccache-ecs-*` releases | [ccache-ECS](https://github.com/cctv18/ccache-ECS) by cctv18 with our fixes, built from source for the builders |

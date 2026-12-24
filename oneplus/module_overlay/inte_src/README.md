# inte overlay source

Neutered `oplus_kernel_security_check.c` (OPlus kernel-integrity module, builds `inte.ko`).
Source ported from OnePlus mt6993 GPL release; two detection emits removed (ko-hash +
syscall-table events), all hashing preserved. Built per-KMI by the `build_inte_overlay`
path in `OnePlus-KsuNext_NMS/.github/actions/build-kernel`; the resulting `inte.ko` lands
in `../modules/` and is baked by the module_overlay patch.

## What inte actually does (OP15, 17.0.2.301)

Checked against the global (CPH2747) and CN (PLK110) firmware, plus a live OP15.

inte only reports. It never panics, kills or blocks anything. It does two things:

- a kprobe on `load_module` hashes every .ko loaded after boot and writes any
  name it doesn't know to `/proc/inte_ko`
- once an hour it hashes `sys_call_table` and logs a mismatch to `/proc/inte_systbl`

It's armed by `oplus_kohashprocess` (system + vendor), which runs once after
boot_completed. It hashes the stock modules in system_dlkm/vendor_dlkm, pushes
those hashes in and writes `/proc/inte_status`. Anything loaded before that
point is never checked.

The only reader is SecurityGuard (`com.oplus.securityguard`, or
`com.coloros.securityguard` on CN). It turns a non-empty inte_ko into KoRisk
(5001) and inte_systbl into SyscallRisk (5002). Apps reach this through
SandboxRuntime's `detectKoRisk()`, which returns an ECDSA-signed yes/no.
SELinux only lets system_server and priv_app read the proc nodes, so a normal
app can't look at them directly.

The stock allow list (Alipay, BankComm, JD, Damai) doesn't give anyone the
ko/syscall codes. The list can be pushed over RUS though, so that could change
any day.

CN and global are the same here: same daemon, same SELinux rules, same
SecurityGuard logic, byte-identical SandboxRuntime. There's no CN-only consumer.

On a real phone the whole chain sits idle: persist_hash is empty, the sampler
has never run and no app has registered with SandboxRuntime.

In-tree root (NoMount, KSU built in) never trips it anyway: nothing goes
through load_module and the syscall table is untouched. It only matters if you
insmod an out-of-tree module after boot.

So why ship the neutered copy? `/proc/inte_ko` stays empty whatever gets
loaded, so if a bank app is ever granted the ko check, `detectKoRisk()` signs
"clean". The proc nodes are still there, which is better than blacklisting
inte: missing nodes are a tell, and you also get "send boot status to inte
failed" in logcat.

Only built for 6.12. Boots fine to system, recovery and fastbootd.

`ref/inte.c` is the live version with detection still on, kept for reference only.
Nothing builds it. It includes the kernel's own `kernel/module/internal.h`.

Initial stable release of **ReVector**, a hardened downstream fork of [Vector](https://github.com/JingMatrix/Vector) incorporating [ReLSPosed](https://github.com/ThePedroo/ReLSPosed)'s hardening and additional mount-hiding improvements.

### 🛡️ Hardening
*   **Target-based injection hardening:** Uses the Zygisk companion to query `modules_config.db` directly, skipping binder/IPC communication and unloading the module for non-targeted processes (with multi-process package resolution via `app_data_dir`).
*   **`dex2oat` hardening & de-inlining:** Replaces `--inline-max-code-units=0` CLI flags with a `CompilerOptions` PLT hook (`_ZN3art15CompilerOptionsC1Ev`, including ARM EABI 32-bit return-value support) and skips `liboat_hook.so` injection for non-targeted apps, with ABX and Android 10 XML `packages.xml` parsing.
*   **Per-app `dex2oat` mount hiding:** Unmounts `/apex/.../dex2oat*` bind mounts inside each app's private slave mount namespace (with root companion fallback if SELinux denies `umount2` in `zygote`) so detectors cannot see `dex2oat32`/`dex2oat64` mounts in `/proc/self/mountinfo` or `stat()`.

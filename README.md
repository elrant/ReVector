<div align="center">

# ReVector Framework

**A hardened, high-performance ART hooking framework for modern Android**

[![Build](https://img.shields.io/github/actions/workflow/status/elrant/ReVector/core.yml?branch=master&event=push&logo=github&label=Build)](https://github.com/elrant/ReVector/actions/workflows/core.yml?query=event%3Apush+branch%3Amaster+is%3Acompleted)
[![Crowdin](https://img.shields.io/badge/Localization-Crowdin-blueviolet?logo=Crowdin)](https://crowdin.com/project/lsposed_jingmatrix)
[![Download](https://img.shields.io/github/v/release/elrant/ReVector?color=orange&logoColor=orange&label=Download&logo=DocuSign)](https://github.com/elrant/ReVector/releases/latest)
[![Total](https://shields.io/github/downloads/elrant/ReVector/total?logo=Bookmeter&label=Counts&logoColor=yellow&color=yellow)](https://github.com/elrant/ReVector/releases)

</div>

---

### Introduction

ReVector is a hardened fork of [Vector](https://github.com/JingMatrix/Vector) incorporating [ReLSPosed](https://github.com/ThePedroo/ReLSPosed)'s injection and `dex2oat` hardening.

Vector is a Zygisk module providing an ART hooking framework that maintains API consistency with the original Xposed. It is engineered on top of [LSPlant](https://github.com/JingMatrix/LSPlant) to deliver a stable, native-level instrumentation environment.

The framework allows modules to modify system and application behavior in-memory. Because no APK files are modified, changes are non-destructive, easily reversible via reboot, and compatible across various ROMs and Android versions.

---

### Compatibility

Vector supports devices running **Android 10 through Android 17 Beta**.

> [!TIP]
> This framework requires a recent installation of Magisk or KernelSU with Zygisk enabled.

---

### Installation

1. Download the latest release as a system module.
2. Install the module via your root manager (Magisk/KernelSU).
3. Ensure a Zygisk environment (e.g., [ReZygisk](https://github.com/PerformanC/ReZygisk), [NeoZygisk](https://github.com/JingMatrix/NeoZygisk)).
4. Reboot the device.
5. Access management settings via the system notification.

---

### Downloads

| Channel | Source |
| :--- | :--- |
| **Stable Releases** | [GitHub Releases](https://github.com/elrant/ReVector/releases) |
| **Canary (CI) Builds** | [GitHub Actions](https://github.com/elrant/ReVector/actions/workflows/core.yml?query=branch%3Amaster) |

> [!NOTE]
> Debug builds are recommended for users encountering issues or performing troubleshooting.
> We encourage users to test CI builds to help us identify bugs and accelerate development.

> [!CAUTION]
> GitHub requires users to be **logged in** to download CI artifacts.
>
> The link above is filtered to show only `master` branch builds.
> Please note that builds from Pull Requests (PRs) are often unstable and potentially unsafe (depending on the authors); we recommend staying on the `master` branch for verified builds, unless you are asked to help our debugging sessions.

---

### Support and Contribution

If you wish to help improve the project, please refer to the resources below.

*   **Localization:** Help translate the upstream project via [Crowdin](https://crowdin.com/project/lsposed_jingmatrix).

---

### Developer Resources

Vector supports both legacy and modern hooking standards to ensure broad module compatibility.

*   [Legacy Xposed API](https://api.xposed.info/)
*   [Modern libxposed API](https://github.com/JingMatrix/libxposed-api)
*   [Xposed Module Repository](https://github.com/Xposed-Modules-Repo)

> [!NOTE]
> Vector (and, by proxy, ReVector) supports the `libxposed` API via two git submodules: the [module API](./xposed/) and the [service API](./services/).
>
> A successful GitHub Actions build of the [master](https://github.com/elrant/ReVector/tree/master) branch indicates that Vector fully supports these APIs at those specific commits.
> Developers are suggested to check out the same commits as ReVector.

---

### Credits

This project is made possible by the following open-source contributions:

*   [Vector](https://github.com/JingMatrix/Vector): Upstream framework.
*   [ReLSPosed](https://github.com/ThePedroo/ReLSPosed): Injection and `dex2oat` hardening.
*   [Magisk](https://github.com/topjohnwu/Magisk/): The foundation of Android customization.
*   [LSPlant](https://github.com/JingMatrix/LSPlant): The core ART hooking engine.
*   [XposedBridge](https://github.com/rovo89/XposedBridge): The standard Xposed APIs.
*   [Dobby](https://github.com/JingMatrix/Dobby): Inline hooking implementation.
*   [LSPosed](https://github.com/LSPosed/LSPosed): Upstream source.
*   [EdXposed](https://github.com/ElderDrivers/EdXposed): Upstream source, before LSPosed.
*   [xz-embedded](https://github.com/tukaani-project/xz-embedded): Library decompression utilities.

<details>
<summary>Legacy and Historical Dependencies</summary>

- ~~[Riru](https://github.com/RikkaApps/Riru)~~
- ~~[SandHook](https://github.com/ganyao114/SandHook/)~~
- ~~[YAHFA](https://github.com/rk700/YAHFA)~~
- ~~[dexmaker](https://github.com/linkedin/dexmaker)~~
- ~~[DexBuilder](https://github.com/LSPosed/DexBuilder)~~
</details>

---

### License

Vector (and, by proxy, ReVector) is licensed under the [GNU General Public License v3](http://www.gnu.org/copyleft/gpl.html).

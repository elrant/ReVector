#include <dlfcn.h>
#include <stdlib.h>
#include <unistd.h>

#include <cstdint>
#include <lsplt.hpp>
#include <string>

#include "logging.h"

namespace {
#if defined(__arm__)
using CompilerOptionsCtor = void *(*)(void *);
#else
using CompilerOptionsCtor = void (*)(void *);
#endif

CompilerOptionsCtor old_CompilerOptions = nullptr;
}  // namespace

#if defined(__arm__)
extern "C" void *_ZN3art15CompilerOptionsC1Ev(void *self) {
#else
extern "C" void _ZN3art15CompilerOptionsC1Ev(void *self) {
#endif
    unsetenv("LD_PRELOAD");

    auto CompilerOptions =
        old_CompilerOptions
            ? old_CompilerOptions
            : reinterpret_cast<CompilerOptionsCtor>(
                  dlsym(RTLD_NEXT, "_ZN3art15CompilerOptionsC1Ev"));
    if (!CompilerOptions) {
        LOGE("Failed to find original CompilerOptions constructor: %s", dlerror());
#if defined(__arm__)
        return self;
#else
        return;
#endif
    }

    /* INFO: It updates the self structure */
#if defined(__arm__)
    void *ret = CompilerOptions(self);
#else
    CompilerOptions(self);
#endif

    /* INFO: Try to find the inline_max_code_units_ member via heuristics and set it to 0. It
               set to -1 by default, which means no limit. Setting it to 0 effectively disables
               inlining, which is what we want to allow modules to hook all methods.

       SOURCES:
        - https://android.googlesource.com/platform/art/+/refs/tags/android-16.0.0_r1/compiler/driver/compiler_options.h#391
    */
    auto *base = static_cast<uint8_t *>(self);
    for (size_t i = 0; i <= 10 * sizeof(void *); i += sizeof(void *)) {
        void **slot = reinterpret_cast<void **>(base + i);
        if (*slot != reinterpret_cast<void *>(-1)) continue;

        *slot = nullptr;
#if defined(__arm__)
        return ret;
#else
        return;
#endif
    }

    LOGE("Failed to find member with value -1 in CompilerOptions");
#if defined(__arm__)
    return ret;
#endif
}

__attribute__((constructor)) static void oat_hook_init() {
    dev_t dev = 0;
    ino_t inode = 0;

    for (const auto &info : lsplt::MapInfo::Scan()) {
        if (info.path.find("bin/dex2oat") != std::string::npos) {
            dev = info.dev;
            inode = info.inode;
            LOGD("Found target: %s (dev: %ju, inode: %ju)", info.path.data(),
                 static_cast<uintmax_t>(dev), static_cast<uintmax_t>(inode));
            break;
        }
    }

    if (!dev || !inode) {
        LOGE("Failed to find dex2oat memory map");
        return;
    }

    if (!lsplt::RegisterHook(dev, inode, "_ZN3art15CompilerOptionsC1Ev",
                             reinterpret_cast<void *>(_ZN3art15CompilerOptionsC1Ev),
                             reinterpret_cast<void **>(&old_CompilerOptions))) {
        LOGE("Failed to register PLT hook: _ZN3art15CompilerOptionsC1Ev");
        return;
    }

    if (!lsplt::CommitHook()) {
        LOGE("Failed to commit hook");
        return;
    }

    LOGD("Hook registered successfully");
}

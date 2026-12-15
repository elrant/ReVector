#include <common/config.h>
#include <common/logging.h>
#include <core/context.h>
#include <core/native_api.h>
#include <elf/elf_image.h>
#include <elf/symbol_cache.h>
#include <jni/jni_bridge.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <mutex>
#include <zygisk.hpp>

#include "ipc_bridge.h"

namespace vector::native::module {

static ssize_t write_all(int fd, const void *buf, size_t count) {
    const auto *p = static_cast<const uint8_t *>(buf);
    size_t written = 0;
    while (written < count) {
        ssize_t w = write(fd, p + written, count - written);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        written += static_cast<size_t>(w);
    }
    return static_cast<ssize_t>(written);
}

static ssize_t read_all(int fd, void *buf, size_t count) {
    auto *p = static_cast<uint8_t *>(buf);
    size_t read_bytes = 0;
    while (read_bytes < count) {
        ssize_t r = read(fd, p + read_bytes, count - read_bytes);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return static_cast<ssize_t>(read_bytes);  // EOF
        read_bytes += static_cast<size_t>(r);
    }
    return static_cast<ssize_t>(read_bytes);
}

constexpr const char *kDex2OatMountPaths[] = {
    "/apex/com.android.art/bin/dex2oat32",
    "/apex/com.android.art/bin/dex2oatd32",
    "/apex/com.android.art/bin/dex2oat64",
    "/apex/com.android.art/bin/dex2oatd64",
    "/apex/com.android.runtime/bin/dex2oat",
    "/apex/com.android.runtime/bin/dex2oatd",
    "/apex/com.android.runtime/bin/dex2oat64",
    "/apex/com.android.runtime/bin/dex2oatd64",
};

static bool unmount_dex2oat_in_current_ns(bool *perm_denied) {
    bool any_unmounted = false;
    if (perm_denied) *perm_denied = false;

    for (const char *path : kDex2OatMountPaths) {
        if (umount2(path, MNT_DETACH) == 0) {
            any_unmounted = true;
        } else if (errno == EACCES || errno == EPERM) {
            if (perm_denied) *perm_denied = true;
        }
    }
    return any_unmounted;
}

static void hide_dex2oat_mounts(zygisk::Api *api) {
    bool unshared = false;
    struct stat self_ns {}, init_ns {};
    if (stat("/proc/self/ns/mnt", &self_ns) == 0 && stat("/proc/1/ns/mnt", &init_ns) == 0 &&
        (self_ns.st_dev != init_ns.st_dev || self_ns.st_ino != init_ns.st_ino)) {
        unshared = true;
    } else if (unshare(CLONE_NEWNS) == 0) {
        if (mount(nullptr, "/", nullptr, MS_SLAVE | MS_REC, nullptr) == 0) {
            unshared = true;
        } else {
            LOGE("Failed to mark mount namespace as slave: {}", strerror(errno));
        }
    } else {
        LOGE("Failed to unshare mount namespace: {}", strerror(errno));
    }

    if (!unshared) return;

    bool perm_denied = false;
    unmount_dex2oat_in_current_ns(&perm_denied);
    if (!perm_denied) return;

    // Fallback to root companion if SELinux prevents zygote from calling umount2 directly.
    int ufd = api->connectCompanion();
    if (ufd < 0) {
        LOGE("Failed to connect to companion for dex2oat umount: {}", strerror(errno));
        return;
    }

    uint8_t req_type = 2;
    auto pid = static_cast<int32_t>(getpid());
    if (write_all(ufd, &req_type, sizeof(req_type)) == sizeof(req_type) &&
        write_all(ufd, &pid, sizeof(pid)) == sizeof(pid)) {
        uint8_t ack = 0;
        (void)read_all(ufd, &ack, sizeof(ack));
    }
    close(ufd);
}

// --- Process UID Constants ---
// Values used to identify special Android processes to avoid injection.
// https://android.googlesource.com/platform/system/core/+/master/libcutils/include/private/android_filesystem_config.h

// The range of UIDs used for isolated processes (e.g., web renderers, WebView).
constexpr int FIRST_ISOLATED_UID = 99000;
constexpr int LAST_ISOLATED_UID = 99999;

// The range of UIDs used for application zygotes, which are also not targets.
constexpr int FIRST_APP_ZYGOTE_ISOLATED_UID = 90000;
constexpr int LAST_APP_ZYGOTE_ISOLATED_UID = 98999;

// UID for the process responsible for creating shared RELRO files.
constexpr int SHARED_RELRO_UID = 1037;

// Android uses this to separate users. UID = AppID + UserID * 10000.
constexpr int PER_USER_RANGE = 100000;

// Defined via CMake generated marcos
constexpr uid_t kHostPackageUid = INJECTED_PACKAGE_UID;
const char *const kHostPackageName = INJECTED_PACKAGE_NAME;
const char *const kManagerPackageName = MANAGER_PACKAGE_NAME;
constexpr uid_t GID_INET = 3003;  // Android's Internet group ID.

enum RuntimeFlags : uint32_t {
    // Flags defined by NeoZygisk
    LATE_INJECT = 1 << 30,
};

// A simply ConfigBridge implemnetation holding obfuscation maps in memory
using obfuscation_map_t = std::map<std::string, std::string>;
class ConfigImpl : public ConfigBridge {
public:
    inline static void Init() { instance_ = std::make_unique<ConfigImpl>(); }

    virtual obfuscation_map_t &obfuscation_map() override { return obfuscation_map_; }

    virtual void obfuscation_map(obfuscation_map_t m) override { obfuscation_map_ = std::move(m); }

private:
    ConfigImpl() = default;

    friend std::unique_ptr<ConfigImpl> std::make_unique<ConfigImpl>();
    obfuscation_map_t obfuscation_map_;
};

/**
 * @class VectorModule
 * @brief The core implementation of the Zygisk module for the Vector framework.
 *
 * This class is the main entry point for Zygisk. It inherits from:
 * - zygisk::ModuleBase:      To receive lifecycle callbacks from the Zygisk loader.
 * - vector::native::Context: To gain the core injection capabilities (DEX loading, ART hooking)
 *                            from the 'native' library.
 *
 * It orchestrates the injection process by deciding which processes to target,
 * using the IPCBridge to fetch the framework from the manager service, and then
 * using the Context base to perform the actual injection.
 */
class VectorModule : public zygisk::ModuleBase, public vector::native::Context {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override;
    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override;
    void postAppSpecialize(const zygisk::AppSpecializeArgs *args) override;
    void preServerSpecialize(zygisk::ServerSpecializeArgs *args) override;
    void postServerSpecialize(const zygisk::ServerSpecializeArgs *args) override;

protected:
    /**
     * @brief Provides the concrete implementation for loading the framework DEX.
     *
     * This method is a pure virtual in the native::core::Context base class and
     * must be implemented here.
     * It uses an InMemoryDexClassLoader to load our framework into the target process.
     */
    void LoadDex(JNIEnv *env, PreloadedDex &&dex) override;

    /**
     * @brief Provides the concrete implementation for finding the Java entry
     * class.
     *
     * This method is also a pure virtual in the base class.
     * It uses the obfuscation map to determine the real entry class name and
     * finds it in the ClassLoader we created in LoadDex.
     */
    void SetupEntryClass(JNIEnv *env) override;

private:
    /**
     * @brief Encapsulates the logic for telling Zygisk whether to unload our library.
     *
     * If we don't inject into a process, we allow Zygisk to dlclose our .so.
     * Otherwise, we MUST prevent this.
     * @param unload True to allow unloading, false to prevent it.
     */
    void SetAllowUnload(bool unload);

    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;

    // --- ART Hooker Configuration ---
    const lsplant::InitInfo init_info_{
        .inline_hooker =
            [](auto target, auto replace) {
                void *backup = nullptr;
                return HookInline(target, replace, &backup) == 0 ? backup : nullptr;
            },
        .inline_unhooker = [](auto target) { return UnhookInline(target) == 0; },
        .art_symbol_resolver =
            [](auto symbol) { return ElfSymbolCache::GetArt()->getSymbAddress(symbol); },
        .art_symbol_prefix_resolver =
            [](auto symbol) { return ElfSymbolCache::GetArt()->getSymbPrefixFirstAddress(symbol); },
        .generated_class_name = "Vector_",
        .generated_source_name = "Dobby",
    };

    // State managed within the class instance for each forked process.
    bool should_inject_ = false;
    bool is_manager_app_ = false;
    bool should_ignore_ = false;
};

// =========================================================================================
// Implementation of VectorModule
// =========================================================================================

void VectorModule::LoadDex(JNIEnv *env, PreloadedDex &&dex) {
    LOGV("Loading framework DEX into memory (size: {}).", dex.size());

    // Get the system ClassLoader. This will be the parent of our new loader.
    auto classloader_class = lsplant::JNI_FindClass(env, "java/lang/ClassLoader");
    if (!classloader_class) {
        LOGE("Failed to find java.lang.ClassLoader");
        return;
    }
    auto getsyscl_mid = lsplant::JNI_GetStaticMethodID(
        env, classloader_class.get(), "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
    auto system_classloader =
        lsplant::JNI_CallStaticObjectMethod(env, classloader_class.get(), getsyscl_mid);
    if (!system_classloader) {
        LOGE("Failed to get SystemClassLoader");
        return;
    }

    // Create a Java ByteBuffer wrapping our in-memory DEX data.
    auto byte_buffer_class = lsplant::JNI_FindClass(env, "java/nio/ByteBuffer");
    if (!byte_buffer_class) {
        LOGE("Failed to find java.nio.ByteBuffer");
        return;
    }
    auto dex_buffer =
        lsplant::ScopedLocalRef(env, env->NewDirectByteBuffer(dex.data(), dex.size()));
    if (!dex_buffer) {
        LOGE("Failed to create DirectByteBuffer for DEX.");
        return;
    }

    // Create an InMemoryDexClassLoader instance.
    auto in_memory_cl_class = lsplant::JNI_FindClass(env, "dalvik/system/InMemoryDexClassLoader");
    if (!in_memory_cl_class) {
        LOGE("Failed to find InMemoryDexClassLoader.");
        return;
    }
    auto init_mid = lsplant::JNI_GetMethodID(env, in_memory_cl_class.get(), "<init>",
                                             "(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V");
    if (!init_mid) {
        LOGE("Failed to find InMemoryDexClassLoader constructor.");
        return;
    }

    auto new_cl =
        lsplant::ScopedLocalRef(env, env->NewObject(in_memory_cl_class.get(), init_mid,
                                                    dex_buffer.get(), system_classloader.get()));
    if (env->ExceptionCheck() || !new_cl) {
        LOGE("Failed to create InMemoryDexClassLoader instance.");
        env->ExceptionClear();
        return;
    }

    // Store a global reference to our new ClassLoader.
    inject_class_loader_ = env->NewGlobalRef(new_cl.get());
    LOGV("Framework ClassLoader created successfully.");
}

void VectorModule::SetupEntryClass(JNIEnv *env) {
    if (!inject_class_loader_) {
        LOGE("Cannot setup entry class: ClassLoader is null.");
        return;
    }

    // Use the obfuscation map from the config to get the real class name.
    const auto &obfs_map = ConfigBridge::GetInstance()->obfuscation_map();
    std::string entry_class_name;
    entry_class_name = obfs_map.at("org.matrix.vector.core.") + "Main";

    // We must find the class through our custom ClassLoader.
    auto entry_class = this->FindClassFromLoader(env, inject_class_loader_, entry_class_name);
    if (!entry_class) {
        LOGE("Failed to find entry class '{}' in the loaded DEX.", entry_class_name.c_str());
        return;
    }

    // Store a global reference to the entry class.
    entry_class_ = lsplant::JNI_NewGlobalRef(env, entry_class);
    LOGV("Framework entry class '{}' located.", entry_class_name.c_str());
}

void VectorModule::onLoad(zygisk::Api *api, JNIEnv *env) {
    this->api_ = api;
    this->env_ = env;

    // Create two singlton instances for classes Context and ConfigBridge
    instance_.reset(this);
    ConfigImpl::Init();
    LOGD("Vector Zygisk module loaded");
}

void VectorModule::preAppSpecialize(zygisk::AppSpecializeArgs *args) {
    // Reset state for this new process fork.
    should_inject_ = false;
    is_manager_app_ = false;
    should_ignore_ = false;

    // Skip non-app / WebView helper processes before touching mount namespaces,
    // the companion socket, or nice_name (which may be null for isolated/relro processes).
    const uid_t app_id = args->uid % PER_USER_RANGE;
    if (!args->app_data_dir || !args->nice_name ||
        (args->is_child_zygote && *args->is_child_zygote) ||
        (app_id >= FIRST_ISOLATED_UID && app_id <= LAST_ISOLATED_UID) ||
        (app_id >= FIRST_APP_ZYGOTE_ISOLATED_UID && app_id <= LAST_APP_ZYGOTE_ISOLATED_UID) ||
        app_id == SHARED_RELRO_UID) {
        should_ignore_ = true;
        return;
    }

    // Apps never execute dex2oat directly (only installd/artd in PID 1's mount namespace do),
    // so hide dex2oat bind mounts from regular user apps (AID_APP_START..AID_APP_END),
    // leaving system/webview/isolated mount namespaces untouched.
    if (app_id >= 10000 && app_id <= 19999) {
        hide_dex2oat_mounts(api_);
    }

    int cfd = api_->connectCompanion();
    if (cfd < 0) {
        LOGE("Failed to connect to companion: {}", strerror(errno));
        return;
    }

    uint8_t is_targeted = 1;

    const char *name = env_->GetStringUTFChars(args->nice_name, nullptr);
    if (!name) {
        LOGE("Failed to get process name");
        close(cfd);
        should_ignore_ = true;
        return;
    }

    // Resolve the package name from app_data_dir (e.g. /data/user/0/<pkg>) so multi-process
    // apps (pkg:service or custom android:process) still match scope.app_pkg_name.
    std::string pkg_name;
    if (args->app_data_dir) {
        const char *data_dir = env_->GetStringUTFChars(args->app_data_dir, nullptr);
        if (data_dir) {
            const char *slash = strrchr(data_dir, '/');
            if (slash && slash[1] != '\0') {
                pkg_name.assign(slash + 1);
            }
            env_->ReleaseStringUTFChars(args->app_data_dir, data_dir);
        }
    }
    if (pkg_name.empty()) {
        const char *colon = strchr(name, ':');
        pkg_name.assign(name, colon ? static_cast<size_t>(colon - name) : strlen(name));
    }

    uint8_t req_type = 1;
    auto name_len = static_cast<uint32_t>(pkg_name.size());
    auto scope_user_id = static_cast<int32_t>(args->uid / PER_USER_RANGE);

    if (write_all(cfd, &req_type, sizeof(req_type)) < 0 ||
        write_all(cfd, &name_len, sizeof(name_len)) < 0 ||
        write_all(cfd, pkg_name.data(), name_len) != static_cast<ssize_t>(name_len) ||
        write_all(cfd, &scope_user_id, sizeof(scope_user_id)) < 0) {
        LOGE("Failed to write to companion socket: {}", strerror(errno));
        env_->ReleaseStringUTFChars(args->nice_name, name);
        close(cfd);
        should_ignore_ = true;
        return;
    }

    // Read single-byte response: is_targeted
    uint8_t target_byte = 1;
    ssize_t r = read_all(cfd, &target_byte, sizeof(target_byte));
    if (r <= 0) {
        LOGE("Failed to read is_targeted from companion socket: {}", strerror(errno));
        env_->ReleaseStringUTFChars(args->nice_name, name);
        close(cfd);
        should_ignore_ = true;
        return;
    }

    is_targeted = target_byte;

    if (!is_targeted && strcmp(name, kHostPackageName) != 0 &&
        strcmp(name, kManagerPackageName) != 0 && pkg_name != kHostPackageName &&
        pkg_name != kManagerPackageName) {
        LOGD("Process {} (pkg {}) is not targeted by any module, skipping injection", name,
             pkg_name.c_str());
        env_->ReleaseStringUTFChars(args->nice_name, name);
        close(cfd);
        should_ignore_ = true;
        return;
    }

    env_->ReleaseStringUTFChars(args->nice_name, name);
    close(cfd);

    // --- Manager App Special Handling ---
    // We identify our manager app by a special UID and
    // grant it internet permissions by adding it to the INET group.
    if (args->uid == kHostPackageUid) {
        lsplant::JUTFString nice_name_str(env_, args->nice_name);
        if (nice_name_str.get() == std::string(kManagerPackageName)) {
            LOGI("Manager app detected. Granting internet permissions.");
            is_manager_app_ = true;

            // Add GID_INET to the GID list.
            int original_gids_count = env_->GetArrayLength(args->gids);
            jintArray new_gids = env_->NewIntArray(original_gids_count + 1);
            if (env_->ExceptionCheck()) {
                LOGE("Failed to create new GID array for manager.");
                env_->ExceptionClear();  // Clear exception to prevent a crash.
                return;
            }

            jint *gids_array = env_->GetIntArrayElements(args->gids, nullptr);
            env_->SetIntArrayRegion(new_gids, 0, original_gids_count, gids_array);
            env_->ReleaseIntArrayElements(args->gids, gids_array, JNI_ABORT);

            jint inet_gid = GID_INET;
            env_->SetIntArrayRegion(new_gids, original_gids_count, 1, &inet_gid);

            // The new array is only seen by the native specialization, which calls setgroups().
            // Once it returns, Zygote#forkAndSpecialize keeps using the array it passed in:
            //
            //   NetworkUtils.setAllowNetworkingForProcess(containsInetGid(gids));
            //
            // That flag lives in libnetd_client and gates the whole process: without it,
            // socket() and dns_open_proxy() fail with EPERM no matter which groups we really
            // belong to. So overwrite the first entry of the original array as well, to make
            // containsInetGid() see the INET group. Dropping this slot is harmless: the array
            // has no further use once specialization is done.
            if (original_gids_count > 0) {
                env_->SetIntArrayRegion(args->gids, 0, 1, &inet_gid);
            }

            args->nice_name = env_->NewStringUTF(INJECTED_PACKAGE_NAME);
            args->gids = new_gids;
        }
    }

    IPCBridge::GetInstance().Initialize(env_);

    // If we passed all checks, mark this process for injection.
    lsplant::JUTFString nice_name_str(env_, args->nice_name);
    should_inject_ = true;
    LOGV("Process '{}' (UID: {}) is marked for injection.", nice_name_str.get(), args->uid);
}

void VectorModule::postAppSpecialize(const zygisk::AppSpecializeArgs *args) {
    if (should_ignore_) {
        LOGD("Ignoring postAppSpecialize due to earlier skip (process not targeted)");
        SetAllowUnload(true);
        return;
    }

    if (!should_inject_) {
        SetAllowUnload(true);  // Not a target, allow module to be unloaded.
        return;
    }

    if (is_manager_app_) {
        args->nice_name = env_->NewStringUTF(kManagerPackageName);
    }

    // --- Framework Injection ---
    lsplant::JUTFString nice_name_str(env_, args->nice_name);
    LOGD("Asking the daemon about '{}'.", nice_name_str.get());

    auto &ipc_bridge = IPCBridge::GetInstance();
    auto binder = ipc_bridge.RequestAppBinder(env_, args->nice_name);
    if (!binder) {
        // Usually because nothing has it in scope, but the daemon may also not be up yet or have
        // registered this process already. Only it knows which, and it logs the reason itself.
        LOGD("Not injecting '{}': the daemon has no binder for it.", nice_name_str.get());
        SetAllowUnload(true);
        return;
    }

    // Fetch resources from the manager service.
    auto [dex_fd, dex_size] = ipc_bridge.FetchFrameworkDex(env_, binder.get());
    if (dex_fd < 0) {
        LOGE("Failed to fetch framework DEX for '{}'.", nice_name_str.get());
        SetAllowUnload(true);
        return;
    }

    auto obfs_map = ipc_bridge.FetchObfuscationMap(env_, binder.get());
    ConfigBridge::GetInstance()->obfuscation_map(std::move(obfs_map));

    {
        PreloadedDex dex(dex_fd, dex_size);
        this->LoadDex(env_, std::move(dex));
    }
    close(dex_fd);  // The FD is duplicated by mmap, we can close it now.

    // Initialize ART hooks via the native library.
    this->InitArtHooker(env_, init_info_);
    // Initialize JNI hooks via the native library.
    this->InitHooks(env_);
    // Find the Java entrypoint.
    this->SetupEntryClass(env_);

    // Hand off control to the Java side of the framework.
    bool entered = this->FindAndCall(
        env_, "forkCommon", "(ZZLjava/lang/String;Ljava/lang/String;Landroid/os/IBinder;)V",
        JNI_FALSE, JNI_FALSE, args->nice_name, args->app_data_dir, binder.get(), is_manager_app_);

    if (entered) {
        LOGV("Injected Vector framework into '{}'.", nice_name_str.get());
    } else {
        LOGE("Framework entry failed in '{}'; this process runs without Xposed.",
             nice_name_str.get());
    }
    // Unconditionally: the ART and JNI hooks were installed before the entry ran, and their
    // trampolines point into this library. Letting it be unloaded now would leave them dangling.
    SetAllowUnload(false);
}

void VectorModule::preServerSpecialize(zygisk::ServerSpecializeArgs *args) {
    // The system server is always a target for injection.
    should_inject_ = true;
    LOGI("System server process detected. Marking for injection.");

    // Initialize our IPC bridge singleton.
    IPCBridge::GetInstance().Initialize(env_);
}

void VectorModule::postServerSpecialize(const zygisk::ServerSpecializeArgs *args) {
    if (!should_inject_) {
        SetAllowUnload(true);
        return;
    }

    LOGD("Attempting injection into system_server.");

    // --- Device-Specific Workaround ---
    // Some ZTE devices require argv[0] to be explicitly set to "system_server"
    // for certain services to function correctly after modification.
    if (__system_property_find("ro.vendor.product.ztename")) {
        LOGV("Applying ZTE-specific workaround: setting argv[0] to system_server.");
        auto process_class = lsplant::ScopedLocalRef(env_, env_->FindClass("android/os/Process"));
        if (process_class) {
            auto set_argv0_mid =
                env_->GetStaticMethodID(process_class.get(), "setArgV0", "(Ljava/lang/String;)V");
            auto name_str = lsplant::ScopedLocalRef(env_, env_->NewStringUTF("system_server"));
            if (set_argv0_mid && name_str) {
                env_->CallStaticVoidMethod(process_class.get(), set_argv0_mid, name_str.get());
            }
        }
        if (env_->ExceptionCheck()) {
            LOGW("Exception occurred during ZTE workaround.");
            env_->ExceptionClear();
        }
    }

    // --- Framework Injection for System Server ---
    auto &ipc_bridge = IPCBridge::GetInstance();
    // NeoZygisk sets LATE_INJECT when it drove this specialization on a system_server that was
    // already serving. An implementation that says nothing is caught by the probe: a serving
    // system_server is what a late load always leaves behind, and what the daemon tests too.
    bool is_late_inject = (args->runtime_flags & RuntimeFlags::LATE_INJECT) != 0 ||
                          ipc_bridge.IsSystemServerRunning(env_);
    // The real `serial` service is registered by then, and a lookup returning it would be
    // indistinguishable from a successful rendezvous.
    std::string bridgeServiceName = is_late_inject ? "serial_vector" : "serial";
    auto system_binder = ipc_bridge.RequestSystemServerBinder(env_, bridgeServiceName);
    if (!system_binder) {
        LOGE("Failed to get system server IPC binder. Aborting injection.");
        SetAllowUnload(true);  // Allow unload on failure.
        return;
    }

    auto manager_binder =
        ipc_bridge.RequestManagerBinderFromSystemServer(env_, system_binder.get());

    // Use either the direct manager binder if available,
    // otherwise proxy through the system binder.
    jobject effective_binder = manager_binder ? manager_binder.get() : system_binder.get();

    auto [dex_fd, dex_size] = ipc_bridge.FetchFrameworkDex(env_, effective_binder);
    if (dex_fd < 0) {
        LOGE("Failed to fetch framework DEX for system_server.");
        SetAllowUnload(true);
        return;
    }

    auto obfs_map = ipc_bridge.FetchObfuscationMap(env_, effective_binder);
    ConfigBridge::GetInstance()->obfuscation_map(std::move(obfs_map));

    {
        PreloadedDex dex(dex_fd, dex_size);
        this->LoadDex(env_, std::move(dex));
    }
    close(dex_fd);

    ipc_bridge.HookBridge(env_);

    this->InitArtHooker(env_, init_info_);
    this->InitHooks(env_);
    this->SetupEntryClass(env_);

    auto system_name = lsplant::ScopedLocalRef(env_, env_->NewStringUTF("system"));
    bool entered = this->FindAndCall(
        env_, "forkCommon", "(ZZLjava/lang/String;Ljava/lang/String;Landroid/os/IBinder;)V",
        JNI_TRUE, is_late_inject, system_name.get(), nullptr, manager_binder.get(),
        is_manager_app_);

    if (entered) {
        LOGI("Injected Vector framework into system_server.");
    } else {
        LOGE("Framework entry failed in system_server; it runs without Xposed.");
    }
    // See postAppSpecialize: the hooks outlive a failed entry, so the library must stay.
    SetAllowUnload(false);
}

void VectorModule::SetAllowUnload(bool unload) {
    if (api_ && unload) {
        LOGD("Allowing Zygisk to unload module library.");
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);

        // Release the pointer from the unique_ptr's control. This prevents the
        // static unique_ptr's destructor from calling delete on our object, which
        // would cause a double-free when the Zygisk framework cleans up.
        if (instance_.release() != nullptr) {
            LOGD("Module context singleton released.");
        }
    } else {
        LOGD("Preventing Zygisk from unloading module library.");
    }
}

}  // namespace vector::native::module

namespace {

struct SqliteApi {
    typedef struct sqlite3 sqlite3;
    typedef struct sqlite3_stmt sqlite3_stmt;

    void *lib = nullptr;
    int (*open)(const char *, sqlite3 **) = nullptr;
    int (*open_v2)(const char *, sqlite3 **, int, const char *) = nullptr;
    int (*busy_timeout)(sqlite3 *, int) = nullptr;
    int (*prepare_v2)(sqlite3 *, const char *, int, sqlite3_stmt **, const char **) = nullptr;
    int (*bind_text)(sqlite3_stmt *, int, const char *, int, void (*)(void *)) = nullptr;
    int (*bind_int)(sqlite3_stmt *, int, int) = nullptr;
    int (*step)(sqlite3_stmt *) = nullptr;
    int (*finalize)(sqlite3_stmt *) = nullptr;
    int (*close)(sqlite3 *) = nullptr;

    bool valid() const {
        return lib && (open_v2 || open) && prepare_v2 && bind_text && bind_int && step &&
               finalize && close;
    }
};

// Keep libsqlite loaded for the lifetime of the companion process. Calling dlclose() on
// libsqlite.so from a short-lived companion worker thread unmaps it (and its dependencies)
// while thread-local pthread_key destructors still point into the unmapped text, causing
// SIGSEGV in pthread_key_clean_all() on thread exit.
const SqliteApi &get_sqlite_api() {
    static SqliteApi api;
    static std::once_flag init_flag;
    std::call_once(init_flag, []() {
        int flags = RTLD_NOW | RTLD_LOCAL;
#ifdef RTLD_NODELETE
        flags |= RTLD_NODELETE;
#endif
        api.lib = dlopen("libsqlite.so", flags);
        if (!api.lib) api.lib = dlopen("libsqlite3.so", flags);
        if (!api.lib) {
            LOGE("Failed to dlopen sqlite: {}", dlerror());
            return;
        }

        api.open = reinterpret_cast<decltype(api.open)>(dlsym(api.lib, "sqlite3_open"));
        api.open_v2 = reinterpret_cast<decltype(api.open_v2)>(dlsym(api.lib, "sqlite3_open_v2"));
        api.busy_timeout =
            reinterpret_cast<decltype(api.busy_timeout)>(dlsym(api.lib, "sqlite3_busy_timeout"));
        api.prepare_v2 =
            reinterpret_cast<decltype(api.prepare_v2)>(dlsym(api.lib, "sqlite3_prepare_v2"));
        api.bind_text =
            reinterpret_cast<decltype(api.bind_text)>(dlsym(api.lib, "sqlite3_bind_text"));
        api.bind_int = reinterpret_cast<decltype(api.bind_int)>(dlsym(api.lib, "sqlite3_bind_int"));
        api.step = reinterpret_cast<decltype(api.step)>(dlsym(api.lib, "sqlite3_step"));
        api.finalize = reinterpret_cast<decltype(api.finalize)>(dlsym(api.lib, "sqlite3_finalize"));
        api.close = reinterpret_cast<decltype(api.close)>(dlsym(api.lib, "sqlite3_close"));

        if (!api.valid()) {
            LOGE("Missing sqlite symbols");
        }
    });
    return api;
}

}  // namespace

static bool is_targeted_by_any_module(const char *package_name, int user_id) {
    const auto &sql_api = get_sqlite_api();
    if (!sql_api.valid()) {
        return false;
    }

    constexpr int kSqliteOpenReadOnly = 0x00000001;
    constexpr int kSqliteRow = 100;
    constexpr int kSqliteDone = 101;

    SqliteApi::sqlite3 *db = nullptr;
    const char *db_path = "/data/adb/lspd/config/modules_config.db";
    int rc = sql_api.open_v2 ? sql_api.open_v2(db_path, &db, kSqliteOpenReadOnly, nullptr)
                             : sql_api.open(db_path, &db);
    if (rc != 0 || db == nullptr) {
        LOGE("Failed to open sqlite db '{}' (rc={})", db_path, rc);
        if (db) sql_api.close(db);
        return false;
    }

    if (sql_api.busy_timeout) {
        sql_api.busy_timeout(db, 1000);
    }

    const char *sql =
        "SELECT 1 FROM scope INNER JOIN modules ON scope.mid = modules.mid "
        "WHERE scope.app_pkg_name = ? AND scope.user_id = ? AND modules.enabled = 1 "
        "UNION SELECT 1 FROM modules WHERE module_pkg_name = ? AND enabled = 1 LIMIT 1;";
    SqliteApi::sqlite3_stmt *stmt = nullptr;
    rc = sql_api.prepare_v2(db, sql, -1, &stmt, nullptr);
    if (rc != 0) {
        LOGE("Failed to prepare sqlite statement (rc={})", rc);
        sql_api.close(db);
        return false;
    }

    if (sql_api.bind_text(stmt, 1, package_name, static_cast<int>(strlen(package_name)), nullptr) !=
            0 ||
        sql_api.bind_int(stmt, 2, user_id) != 0 ||
        sql_api.bind_text(stmt, 3, package_name, static_cast<int>(strlen(package_name)), nullptr) !=
            0) {
        LOGE("Failed to bind sqlite parameters");
        sql_api.finalize(stmt);
        sql_api.close(db);
        return false;
    }

    int step_rc = sql_api.step(stmt);
    if (step_rc != kSqliteRow && step_rc != kSqliteDone) {
        LOGE("sqlite3_step failed for '{}' (user_id={}) with rc={}", package_name, user_id,
             step_rc);
    }
    bool targeted = (step_rc == kSqliteRow);
    sql_api.finalize(stmt);
    sql_api.close(db);
    return targeted;
}

void vector_companion(int lib_fd) {
#define CLEAN_EXIT()  \
    close(lib_fd);    \
    return

    uint8_t req_type = 0;
    if (vector::native::module::read_all(lib_fd, &req_type, sizeof(req_type)) != sizeof(req_type)) {
        LOGE("Failed to read request type from companion socket: {}", strerror(errno));
        CLEAN_EXIT();
    }

    if (req_type == 2) {
        int32_t target_pid = 0;
        if (vector::native::module::read_all(lib_fd, &target_pid, sizeof(target_pid)) !=
                sizeof(target_pid) ||
            target_pid <= 1) {
            LOGE("Failed to read valid target pid for dex2oat umount");
            CLEAN_EXIT();
        }

        pid_t child = fork();
        if (child == 0) {
            std::string target_ns_path = "/proc/" + std::to_string(target_pid) + "/ns/mnt";
            int target_ns = open(target_ns_path.c_str(), O_RDONLY | O_CLOEXEC);
            int init_ns = open("/proc/1/ns/mnt", O_RDONLY | O_CLOEXEC);
            if (target_ns >= 0 && init_ns >= 0) {
                struct stat target_st {}, init_st {};
                if (fstat(target_ns, &target_st) == 0 && fstat(init_ns, &init_st) == 0 &&
                    (target_st.st_dev != init_st.st_dev || target_st.st_ino != init_st.st_ino)) {
                    if (setns(target_ns, CLONE_NEWNS) == 0) {
                        vector::native::module::unmount_dex2oat_in_current_ns(nullptr);
                    } else {
                        LOGE("setns failed for pid {}: {}", target_pid, strerror(errno));
                    }
                }
            }
            if (target_ns >= 0) close(target_ns);
            if (init_ns >= 0) close(init_ns);
            _exit(0);
        } else if (child > 0) {
            int status = 0;
            waitpid(child, &status, 0);
        } else {
            LOGE("fork failed for dex2oat umount: {}", strerror(errno));
        }

        uint8_t ack = 1;
        (void)vector::native::module::write_all(lib_fd, &ack, sizeof(ack));
        CLEAN_EXIT();
    }

    if (req_type != 1) {
        LOGE("Unsupported request type: {}", req_type);
        CLEAN_EXIT();
    }

    uint32_t name_len = 0;
    if (vector::native::module::read_all(lib_fd, &name_len, sizeof(name_len)) != sizeof(name_len)) {
        LOGE("Failed to read name length from companion socket: {}", strerror(errno));
        CLEAN_EXIT();
    }

    if (name_len > 4096) {
        LOGE("Invalid name length: {}", name_len);
        CLEAN_EXIT();
    }

    std::string name;
    name.resize(name_len);
    if (vector::native::module::read_all(lib_fd, name.data(), name_len) !=
        static_cast<ssize_t>(name_len)) {
        LOGE("Failed to read name from companion socket: {}", strerror(errno));
        CLEAN_EXIT();
    }

    LOGD("Received request for package '{}'", name.c_str());

    int32_t user_id = 0;
    if (vector::native::module::read_all(lib_fd, &user_id, sizeof(user_id)) != sizeof(user_id)) {
        LOGE("Failed to read user id from companion socket: {}", strerror(errno));
        CLEAN_EXIT();
    }

    LOGD("Checking if package '{}' (user_id={}) is targeted by any module", name.c_str(), user_id);

    bool targeted = is_targeted_by_any_module(name.c_str(), user_id);
    uint8_t targeted_b = targeted ? 1 : 0;
    LOGD("Package '{}' (user_id={}) is {}targeted by any module", name.c_str(), user_id,
         targeted ? "" : "not ");
    if (vector::native::module::write_all(lib_fd, &targeted_b, sizeof(targeted_b)) < 0) {
        LOGE("Failed to write to companion socket: {}", strerror(errno));
    }

    CLEAN_EXIT();
#undef CLEAN_EXIT
}

// =========================================================================================
// Zygisk Module Registration
// =========================================================================================
REGISTER_ZYGISK_MODULE(vector::native::module::VectorModule);
REGISTER_ZYGISK_COMPANION(vector_companion);

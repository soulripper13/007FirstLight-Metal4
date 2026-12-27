#include "steam_bridge.h"
#include "pe_loader.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <string>
#include <vector>

namespace recomp {

namespace {

struct NativeSteamAPI {
    void* handle = nullptr;
    std::string loaded_path;
    bool loaded = false;
    bool initialized = false;

    bool (*RestartAppIfNecessary)(uint32_t app_id) = nullptr;
    int (*Internal_SteamAPI_Init)(const char* pszInternalCheckInterfaceVersions, char* pOutErrMsg) = nullptr;
    bool (*Init)() = nullptr;
    bool (*IsSteamRunning)() = nullptr;
    int32_t (*GetHSteamUser)() = nullptr;
    int32_t (*GetHSteamPipe)() = nullptr;
    void* (*Internal_FindOrCreateUserInterface)(int32_t hSteamUser, const char* pszVersion) = nullptr;
    void (*RunCallbacks)() = nullptr;
    void (*Shutdown)() = nullptr;
    void (*WriteMiniDump)(uint32_t, void*, uint32_t) = nullptr;
    void (*SetMiniDumpComment)(const char*) = nullptr;

    // Flat C API for ISteamApps (real Steamworks SDK exports on macOS ARM64)
    bool (*ISteamApps_BIsSubscribed)(void* self) = nullptr;
    bool (*ISteamApps_BIsLowViolence)(void* self) = nullptr;
    bool (*ISteamApps_BIsCybercafe)(void* self) = nullptr;
    bool (*ISteamApps_BIsVACBanned)(void* self) = nullptr;
    const char* (*ISteamApps_GetCurrentGameLanguage)(void* self) = nullptr;
    const char* (*ISteamApps_GetAvailableGameLanguages)(void* self) = nullptr;
    bool (*ISteamApps_BIsSubscribedApp)(void* self, uint32_t app_id) = nullptr;
    bool (*ISteamApps_BIsDlcInstalled)(void* self, uint32_t app_id) = nullptr;
    uint32_t (*ISteamApps_GetEarliestPurchaseUnixTime)(void* self, uint32_t app_id) = nullptr;
    bool (*ISteamApps_BIsSubscribedFromFreeWeekend)(void* self) = nullptr;
    int (*ISteamApps_GetDLCCount)(void* self) = nullptr;
    int (*ISteamApps_GetAppBuildId)(void* self) = nullptr;
    uint64_t (*ISteamApps_GetAppOwner)(void* self) = nullptr;
    const char* (*ISteamFriends_GetPersonaName)(void* self) = nullptr;

    // Flat C API for ISteamUser
    int32_t (*ISteamUser_GetHSteamUser)(void* self) = nullptr;
    bool (*ISteamUser_BLoggedOn)(void* self) = nullptr;
    uint64_t (*ISteamUser_GetSteamID)(void* self) = nullptr;
};

NativeSteamAPI& native_steam() {
    static NativeSteamAPI api;
    static bool probed = false;
    if (!probed) {
        probed = true;
        std::vector<std::string> candidates;
        if (const char* envp = std::getenv("STEAM_API_DYLIB")) {
            if (*envp) candidates.emplace_back(envp);
        }
        // Valve's official macOS libsteam_api.dylib uses @loader_path/libsteam_api.dylib (Contents/MacOS/)
        candidates.emplace_back("@executable_path/libsteam_api.dylib");
        candidates.emplace_back("./libsteam_api.dylib");
        candidates.emplace_back("@executable_path/../Frameworks/libsteam_api.dylib");
        candidates.emplace_back("/usr/local/lib/libsteam_api.dylib");
        candidates.emplace_back("/opt/homebrew/lib/libsteam_api.dylib");

        for (const auto& p : candidates) {
            if (void* h = ::dlopen(p.c_str(), RTLD_LAZY)) {
                api.handle = h;
                api.loaded_path = p;
                api.RestartAppIfNecessary = reinterpret_cast<bool (*)(uint32_t)>(::dlsym(h, "SteamAPI_RestartAppIfNecessary"));
                api.Internal_SteamAPI_Init = reinterpret_cast<int (*)(const char*, char*)>(::dlsym(h, "SteamInternal_SteamAPI_Init"));
                api.Init = reinterpret_cast<bool (*)()>(::dlsym(h, "SteamAPI_Init"));
                api.IsSteamRunning = reinterpret_cast<bool (*)()>(::dlsym(h, "SteamAPI_IsSteamRunning"));
                api.GetHSteamUser = reinterpret_cast<int32_t (*)()>(::dlsym(h, "SteamAPI_GetHSteamUser"));
                api.GetHSteamPipe = reinterpret_cast<int32_t (*)()>(::dlsym(h, "SteamAPI_GetHSteamPipe"));
                api.Internal_FindOrCreateUserInterface = reinterpret_cast<void* (*)(int32_t, const char*)>(::dlsym(h, "SteamInternal_FindOrCreateUserInterface"));
                api.RunCallbacks = reinterpret_cast<void (*)()>(::dlsym(h, "SteamAPI_RunCallbacks"));
                api.Shutdown = reinterpret_cast<void (*)()>(::dlsym(h, "SteamAPI_Shutdown"));
                api.WriteMiniDump = reinterpret_cast<void (*)(uint32_t, void*, uint32_t)>(::dlsym(h, "SteamAPI_WriteMiniDump"));
                api.SetMiniDumpComment = reinterpret_cast<void (*)(const char*)>(::dlsym(h, "SteamAPI_SetMiniDumpComment"));

                api.ISteamApps_BIsSubscribed = reinterpret_cast<bool (*)(void*)>(::dlsym(h, "SteamAPI_ISteamApps_BIsSubscribed"));
                api.ISteamApps_BIsLowViolence = reinterpret_cast<bool (*)(void*)>(::dlsym(h, "SteamAPI_ISteamApps_BIsLowViolence"));
                api.ISteamApps_BIsCybercafe = reinterpret_cast<bool (*)(void*)>(::dlsym(h, "SteamAPI_ISteamApps_BIsCybercafe"));
                api.ISteamApps_BIsVACBanned = reinterpret_cast<bool (*)(void*)>(::dlsym(h, "SteamAPI_ISteamApps_BIsVACBanned"));
                api.ISteamApps_GetCurrentGameLanguage = reinterpret_cast<const char* (*)(void*)>(::dlsym(h, "SteamAPI_ISteamApps_GetCurrentGameLanguage"));
                api.ISteamApps_GetAvailableGameLanguages = reinterpret_cast<const char* (*)(void*)>(::dlsym(h, "SteamAPI_ISteamApps_GetAvailableGameLanguages"));
                api.ISteamApps_BIsSubscribedApp = reinterpret_cast<bool (*)(void*, uint32_t)>(::dlsym(h, "SteamAPI_ISteamApps_BIsSubscribedApp"));
                api.ISteamApps_BIsDlcInstalled = reinterpret_cast<bool (*)(void*, uint32_t)>(::dlsym(h, "SteamAPI_ISteamApps_BIsDlcInstalled"));
                api.ISteamApps_GetEarliestPurchaseUnixTime = reinterpret_cast<uint32_t (*)(void*, uint32_t)>(::dlsym(h, "SteamAPI_ISteamApps_GetEarliestPurchaseUnixTime"));
                api.ISteamApps_BIsSubscribedFromFreeWeekend = reinterpret_cast<bool (*)(void*)>(::dlsym(h, "SteamAPI_ISteamApps_BIsSubscribedFromFreeWeekend"));
                api.ISteamApps_GetDLCCount = reinterpret_cast<int (*)(void*)>(::dlsym(h, "SteamAPI_ISteamApps_GetDLCCount"));
                api.ISteamApps_GetAppBuildId = reinterpret_cast<int (*)(void*)>(::dlsym(h, "SteamAPI_ISteamApps_GetAppBuildId"));
                api.ISteamApps_GetAppOwner = reinterpret_cast<uint64_t (*)(void*)>(::dlsym(h, "SteamAPI_ISteamApps_GetAppOwner"));
                api.ISteamFriends_GetPersonaName = reinterpret_cast<const char* (*)(void*)>(::dlsym(h, "SteamAPI_ISteamFriends_GetPersonaName"));

                api.ISteamUser_GetHSteamUser = reinterpret_cast<int32_t (*)(void*)>(::dlsym(h, "SteamAPI_ISteamUser_GetHSteamUser"));
                api.ISteamUser_BLoggedOn = reinterpret_cast<bool (*)(void*)>(::dlsym(h, "SteamAPI_ISteamUser_BLoggedOn"));
                api.ISteamUser_GetSteamID = reinterpret_cast<uint64_t (*)(void*)>(::dlsym(h, "SteamAPI_ISteamUser_GetSteamID"));

                api.loaded = (api.Init != nullptr || api.Internal_SteamAPI_Init != nullptr);
                if (api.loaded) {
                    std::fprintf(stderr, "[SteamBridge] Loaded native macOS Steamworks SDK: %s\n", p.c_str());
                    break;
                }
            }
        }
    }
    return api;
}

std::string read_cstr(uint64_t va, size_t max_len = 512) {
    if (!va) return {};
    const char* p = reinterpret_cast<const char*>(translate_va(va));
    size_t n = 0;
    while (n < max_len && p[n] != '\0') ++n;
    return std::string(p, n);
}

uint64_t create_generic_steam_proxy(void* native_ptr) {
    std::vector<ShimFunction> vtable(64, [](CpuContext* ctx) { ctx->rax = 0; });
    return allocate_com_vtable_object(native_ptr ? native_ptr : reinterpret_cast<void*>(1), vtable);
}

uint64_t create_steam_user_proxy(void* native_user) {
    std::vector<ShimFunction> vtable(64, [](CpuContext* ctx) { ctx->rax = 0; });
    vtable[0] = [](CpuContext* ctx) { // GetHSteamUser
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        ctx->rax = (s.loaded && s.initialized && p && s.ISteamUser_GetHSteamUser)
            ? static_cast<uint64_t>(static_cast<uint32_t>(s.ISteamUser_GetHSteamUser(p)))
            : 0ULL;
    };
    vtable[1] = [](CpuContext* ctx) { // BLoggedOn
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        ctx->rax = (s.loaded && s.initialized && p && s.ISteamUser_BLoggedOn)
            ? (s.ISteamUser_BLoggedOn(p) ? 1ULL : 0ULL)
            : 0ULL;
    };
    vtable[2] = [](CpuContext* ctx) { // GetSteamID(CSteamID* sret)
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        const uint64_t steam_id = (s.loaded && s.initialized && p && s.ISteamUser_GetSteamID)
            ? s.ISteamUser_GetSteamID(p)
            : 0ULL;
        const uint64_t sret_va = win64_arg(ctx, 1);
        if (sret_va) {
            mem_write64(ctx, sret_va, steam_id);
        }
        ctx->rax = sret_va;
    };
    return allocate_com_vtable_object(native_user, vtable, "ISteamUser");
}

uint64_t create_steam_apps_proxy(void* native_apps) {
    std::vector<ShimFunction> vtable(32, [](CpuContext* ctx) { ctx->rax = 0; });
    // Standard ISteamApps vtable slot layout (Steamworks SDK isteamapps.h) forwarding to real libsteam_api.dylib:
    vtable[0] = [](CpuContext* ctx) {
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        ctx->rax = (s.loaded && p && s.ISteamApps_BIsSubscribed)
            ? (s.ISteamApps_BIsSubscribed(p) ? 1ULL : 0ULL)
            : 0ULL;
    };
    vtable[1] = [](CpuContext* ctx) {
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        ctx->rax = (s.loaded && p && s.ISteamApps_BIsLowViolence) ? (s.ISteamApps_BIsLowViolence(p) ? 1ULL : 0ULL) : 0ULL;
    };
    vtable[2] = [](CpuContext* ctx) {
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        ctx->rax = (s.loaded && p && s.ISteamApps_BIsCybercafe) ? (s.ISteamApps_BIsCybercafe(p) ? 1ULL : 0ULL) : 0ULL;
    };
    vtable[3] = [](CpuContext* ctx) {
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        ctx->rax = (s.loaded && p && s.ISteamApps_BIsVACBanned) ? (s.ISteamApps_BIsVACBanned(p) ? 1ULL : 0ULL) : 0ULL;
    };
    vtable[4] = [](CpuContext* ctx) {
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        static const char kEn[] = "english";
        const char* lang = (s.loaded && p && s.ISteamApps_GetCurrentGameLanguage) ? s.ISteamApps_GetCurrentGameLanguage(p) : kEn;
        ctx->rax = reinterpret_cast<uint64_t>(lang ? lang : kEn);
    };
    vtable[5] = [](CpuContext* ctx) {
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        static const char kEn[] = "english";
        const char* langs = (s.loaded && p && s.ISteamApps_GetAvailableGameLanguages) ? s.ISteamApps_GetAvailableGameLanguages(p) : kEn;
        ctx->rax = reinterpret_cast<uint64_t>(langs ? langs : kEn);
    };
    vtable[6] = [](CpuContext* ctx) {
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        const uint32_t app_id = static_cast<uint32_t>(win64_arg(ctx, 1));
        ctx->rax = (s.loaded && p && s.ISteamApps_BIsSubscribedApp)
            ? (s.ISteamApps_BIsSubscribedApp(p, app_id) ? 1ULL : 0ULL)
            : 0ULL;
    };
    vtable[7] = [](CpuContext* ctx) {
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        const uint32_t app_id = static_cast<uint32_t>(win64_arg(ctx, 1));
        ctx->rax = (s.loaded && p && s.ISteamApps_BIsDlcInstalled) ? (s.ISteamApps_BIsDlcInstalled(p, app_id) ? 1ULL : 0ULL) : 0ULL;
    };
    vtable[8] = [](CpuContext* ctx) {
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        const uint32_t app_id = static_cast<uint32_t>(win64_arg(ctx, 1));
        ctx->rax = (s.loaded && p && s.ISteamApps_GetEarliestPurchaseUnixTime) ? s.ISteamApps_GetEarliestPurchaseUnixTime(p, app_id) : 0ULL;
    };
    vtable[9] = [](CpuContext* ctx) {
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        ctx->rax = (s.loaded && p && s.ISteamApps_BIsSubscribedFromFreeWeekend) ? (s.ISteamApps_BIsSubscribedFromFreeWeekend(p) ? 1ULL : 0ULL) : 0ULL;
    };
    vtable[10] = [](CpuContext* ctx) {
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        ctx->rax = (s.loaded && p && s.ISteamApps_GetDLCCount) ? static_cast<uint64_t>(s.ISteamApps_GetDLCCount(p)) : 0ULL;
    };
    vtable[19] = [](CpuContext* ctx) {
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        ctx->rax = (s.loaded && p && s.ISteamApps_GetAppOwner) ? s.ISteamApps_GetAppOwner(p) : 0ULL;
    };
    vtable[21] = [](CpuContext* ctx) {
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        ctx->rax = (s.loaded && p && s.ISteamApps_GetAppBuildId) ? static_cast<uint64_t>(s.ISteamApps_GetAppBuildId(p)) : 0ULL;
    };
    return allocate_com_vtable_object(native_apps, vtable);
}

uint64_t create_steam_friends_proxy(void* native_friends) {
    std::vector<ShimFunction> vtable(64, [](CpuContext* ctx) { ctx->rax = 0ULL; });
    vtable[0] = [](CpuContext* ctx) {
        auto& s = native_steam();
        void* p = com_self_impl(ctx);
        static const char kPlayer[] = "Player";
        const char* name = (s.loaded && p && s.ISteamFriends_GetPersonaName) ? s.ISteamFriends_GetPersonaName(p) : kPlayer;
        ctx->rax = reinterpret_cast<uint64_t>(name ? name : kPlayer);
    };
    return allocate_com_vtable_object(native_friends, vtable, "ISteamFriends");
}

void shim_SteamAPI_RestartAppIfNecessary(CpuContext* ctx) {
    const uint32_t app_id = static_cast<uint32_t>(win64_arg(ctx, 0));
    // The native recomp is already the process being launched. Asking Steam to
    // restart the Windows PE would route steam://run to a macOS-incompatible
    // executable and terminate this process before guest startup can continue.
    std::fprintf(stderr, "[SteamBridge] Skipping native restart request for app %u\n", app_id);
    ctx->rax = 0ULL;
}

void shim_SteamInternal_SteamAPI_Init(CpuContext* ctx) {
    // Report Steam's real result to the guest. A failure must stay a failure,
    // so that the game's own checks behave as they would on Windows.
    constexpr int kFailedGeneric = 1;
    constexpr int kNoSteamClient = 2;
    auto& s = native_steam();
    const uint64_t ver_va = win64_arg(ctx, 0);
    const uint64_t err_va = win64_arg(ctx, 1);
    const char* ver = ver_va ? reinterpret_cast<const char*>(translate_va(ver_va)) : nullptr;
    char err_buf[1024]{};
    int rc = kNoSteamClient;
    if (s.loaded && ver && s.Internal_SteamAPI_Init) {
        rc = s.Internal_SteamAPI_Init(ver, err_buf);
    } else if (s.loaded && s.Init) {
        rc = s.Init() ? 0 : kFailedGeneric;
    }
    s.initialized = rc == 0;
    std::fprintf(stderr, "[SteamBridge] SteamInternal_SteamAPI_Init rc=%d err=\"%s\"\n", rc, err_buf);
    if (rc != 0 && err_va) {
        std::strncpy(reinterpret_cast<char*>(translate_va(err_va)), err_buf, 1023);
    }
    ctx->rax = static_cast<uint64_t>(rc);
}

void shim_SteamAPI_IsSteamRunning(CpuContext* ctx) {
    auto& s = native_steam();
    ctx->rax = (s.loaded && s.IsSteamRunning && s.IsSteamRunning()) ? 1ULL : 0ULL;
}

void shim_SteamAPI_GetHSteamUser(CpuContext* ctx) {
    auto& s = native_steam();
    ctx->rax = (s.loaded && s.initialized && s.GetHSteamUser)
        ? static_cast<uint64_t>(s.GetHSteamUser())
        : 0ULL;
}

void shim_SteamInternal_FindOrCreateUserInterface(CpuContext* ctx) {
    auto& s = native_steam();
    const int32_t huser = static_cast<int32_t>(win64_arg(ctx, 0));
    const std::string ver = read_cstr(win64_arg(ctx, 1));
    void* native_iface = (s.loaded && s.initialized && s.Internal_FindOrCreateUserInterface)
        ? s.Internal_FindOrCreateUserInterface(huser, ver.c_str())
        : nullptr;

    if (ver.rfind("STEAMAPPS_INTERFACE_VERSION", 0) == 0) {
        ctx->rax = create_steam_apps_proxy(native_iface);
    } else if (ver.rfind("SteamFriends", 0) == 0) {
        ctx->rax = create_steam_friends_proxy(native_iface);
    } else if (ver.rfind("SteamUser", 0) == 0) {
        ctx->rax = create_steam_user_proxy(native_iface);
    } else {
        ctx->rax = create_generic_steam_proxy(native_iface);
    }

}

void shim_SteamInternal_ContextInit(CpuContext* ctx) {
    const uint64_t ctx_va = win64_arg(ctx, 0);
    if (ctx_va) {
        const uint64_t fn_va = mem_read64(ctx, ctx_va);
        const uint64_t counter = mem_read64(ctx, ctx_va + 8);
        const uint64_t out_va = ctx_va + 16;
        if (counter == 0) {
            mem_write64(ctx, ctx_va + 8, 1ULL);
            if (fn_va != 0) {
                const uint64_t saved_rcx = ctx->rcx;
                ctx->rcx = out_va;
                call_va(ctx, fn_va);
                ctx->rcx = saved_rcx;
            }
            if (mem_read64(ctx, out_va) == 0) {
                mem_write64(ctx, out_va, create_generic_steam_proxy(nullptr));
            }
        }
        ctx->rax = out_va;
    } else {
        ctx->rax = create_generic_steam_proxy(nullptr);
    }
}

void shim_SteamAPI_RunCallbacks(CpuContext* ctx) {
    auto& s = native_steam();
    if (s.loaded && s.RunCallbacks) s.RunCallbacks();
    ctx->rax = 0ULL;
}

void shim_SteamAPI_Shutdown(CpuContext* ctx) {
    auto& s = native_steam();
    if (s.loaded && s.Shutdown) s.Shutdown();
    ctx->rax = 0ULL;
}

void shim_SteamAPI_Noop(CpuContext* ctx) { ctx->rax = 0ULL; }

} // namespace

bool steam_bridge_is_native_loaded() {
    return native_steam().loaded;
}

const char* steam_bridge_loaded_path() {
    return native_steam().loaded_path.c_str();
}

void register_steam_bridge_shims() {
    register_shim("steam_api64.dll", "SteamAPI_RestartAppIfNecessary", &shim_SteamAPI_RestartAppIfNecessary);
    register_shim("steam_api64.dll", "SteamInternal_SteamAPI_Init", &shim_SteamInternal_SteamAPI_Init);
    register_shim("steam_api64.dll", "SteamAPI_IsSteamRunning", &shim_SteamAPI_IsSteamRunning);
    register_shim("steam_api64.dll", "SteamAPI_GetHSteamUser", &shim_SteamAPI_GetHSteamUser);
    register_shim("steam_api64.dll", "SteamInternal_FindOrCreateUserInterface", &shim_SteamInternal_FindOrCreateUserInterface);
    register_shim("steam_api64.dll", "SteamInternal_ContextInit", &shim_SteamInternal_ContextInit);
    register_shim("steam_api64.dll", "SteamAPI_RunCallbacks", &shim_SteamAPI_RunCallbacks);
    register_shim("steam_api64.dll", "SteamAPI_RegisterCallback", &shim_SteamAPI_Noop);
    register_shim("steam_api64.dll", "SteamAPI_UnregisterCallback", &shim_SteamAPI_Noop);
    register_shim("steam_api64.dll", "SteamAPI_RegisterCallResult", &shim_SteamAPI_Noop);
    register_shim("steam_api64.dll", "SteamAPI_UnregisterCallResult", &shim_SteamAPI_Noop);
    register_shim("steam_api64.dll", "SteamAPI_Shutdown", &shim_SteamAPI_Shutdown);
    register_shim("steam_api64.dll", "SteamAPI_WriteMiniDump", &shim_SteamAPI_Noop);
    register_shim("steam_api64.dll", "SteamAPI_SetMiniDumpComment", &shim_SteamAPI_Noop);
}

} // namespace recomp

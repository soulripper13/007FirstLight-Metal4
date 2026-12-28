#include "metal4_backend.h"
#include "pe_loader.hpp"
#include "recomp_runtime.hpp"

#include <csignal>
#include <cstdlib>
#include <execinfo.h>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace recomp {
void register_generated_functions();
void register_pe_imports();
} // namespace recomp

int main(int argc, char** argv) {
    const char* home = std::getenv("HOME");
    std::string pe_path = std::string(home ? home : ".") + "/Games/FirstLight-Demo/Retail/007FirstLight.exe";
    bool trace_calls = false;
    bool dry_run = false;
    bool window_demo = false;
    size_t compile_shaders_count = 0;
    size_t max_steps = 0; // 0 = unlimited (override with --max-steps N)

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--trace") {
            trace_calls = true;
        } else if (arg == "--dry-run") {
            dry_run = true;
        } else if (arg == "--window-demo") {
            window_demo = true;
        } else if (arg == "--compile-game-shaders") {
            compile_shaders_count = (i + 1 < argc && argv[i + 1][0] != '-') ? static_cast<size_t>(std::stoull(argv[++i])) : 32;
        } else if (arg == "--max-steps" && i + 1 < argc) {
            max_steps = static_cast<size_t>(std::stoull(argv[++i]));
        } else {
            pe_path = arg;
        }
    }

    if (compile_shaders_count > 0) {
        const auto caps = recomp::metal4_probe_and_init();
        const std::filesystem::path cache_path = std::filesystem::path(pe_path).parent_path() / "PipelineCache.bin";
        std::ifstream f(cache_path, std::ios::binary);
        if (!f) {
            std::cerr << "Could not open " << cache_path << "\n";
            return 1;
        }
        std::vector<uint8_t> buf(16 * 1024 * 1024);
        f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        buf.resize(static_cast<size_t>(f.gcount()));

        size_t pos = 0, translated = 0, compiled = 0;
        while (translated < compile_shaders_count && pos + 32 <= buf.size()) {
            if (std::memcmp(buf.data() + pos, "DXBC", 4) != 0) { ++pos; continue; }
            uint32_t sz = 0;
            std::memcpy(&sz, buf.data() + pos + 24, 4);
            if (sz < 32 || pos + sz > buf.size()) { pos += 4; continue; }
            auto res = recomp::metal4_translate_dxil_to_msl(buf.data() + pos, sz, nullptr);
            if (res.ok && res.dxil_detected) {
                ++translated;
                if (caps.metal4_supported && recomp::metal4_compile_shader_with_mtl4_compiler(buf.data() + pos, sz, nullptr)) {
                    ++compiled;
                }
            }
            pos += sz;
        }
        std::cout << "[PipelineCache] device=\"" << caps.device_name
                  << "\" dxil_translated=" << translated
                  << " mtl4_compiled=" << compiled << "\n";
        recomp::metal4_shutdown();
        return translated > 0 ? 0 : 1;
    }

    if (window_demo) {
        const auto caps = recomp::metal4_probe_and_init();
        std::cout << "[Metal4] Window demo on device=\"" << caps.device_name
                  << "\" supported=" << (caps.metal4_supported ? "yes" : "no") << "\n";
        const bool ok = recomp::metal4_run_window_demo(1280, 720, 0);
        recomp::metal4_shutdown();
        return ok ? 0 : 1;
    }

    recomp::LoadedPEInfo pe_info;
    std::string err;
    if (!recomp::load_pe_into_runtime(pe_path, pe_info, err)) {
        std::cerr << "PE load error: " << err << "\n";
        return 1;
    }

    const auto caps = recomp::metal4_probe_and_init();
    std::cout << "[Metal4] supported=" << (caps.metal4_supported ? "yes" : "no")
              << " device=\"" << caps.device_name << "\"\n";

    recomp::register_default_win32_shims();
    recomp::register_pe_imports();
    recomp::register_generated_functions();
    const size_t hooks = recomp::register_native_hooks();
    size_t metallib_fns = 0;
    recomp::metal4_load_precompiled_metallib("build/shaders_msl/007FirstLight.metallib", &metallib_fns);

    recomp::CpuContext ctx{};
    recomp::init_cpu_context(ctx, pe_info);
    ctx.trace_calls = trace_calls;
    ctx.max_call_steps = max_steps;

    struct sigaction sa{};
    sa.sa_sigaction = [](int sig, siginfo_t* info, void*) {
        std::fprintf(stderr, "\n[CRASH] sig=%d code=%d addr=%p\n",
                     sig, info ? info->si_code : 0, info ? info->si_addr : nullptr);
        void* frames[20];
        int n = ::backtrace(frames, 20);
        ::backtrace_symbols_fd(frames, n, 2);
        std::_Exit(128 + sig);
    };
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    ::sigaction(SIGSEGV, &sa, nullptr);
    ::sigaction(SIGBUS, &sa, nullptr);
    ::sigaction(SIGTRAP, &sa, nullptr);

    std::cout << "[Recomp] Registered " << recomp::registered_function_count()
              << " lifted functions (native_hooks=" << hooks
              << ", metallib_shaders=" << metallib_fns
              << "). TLS callbacks=" << pe_info.tls_callbacks.size()
              << " entry=0x" << std::hex << pe_info.entry_va << std::dec << "\n";

    if (dry_run) {
        return 0;
    }

    // The guest gets its own thread: it creates windows and blocks on its own
    // objects, while macOS needs the main thread free to run the event loop.
    const bool ran = recomp::metal4_run_with_event_loop([&] {
        try {
            // Invoke PE TLS callbacks with DLL_PROCESS_ATTACH (1).
            for (uint64_t cb : pe_info.tls_callbacks) {
                ctx.rcx = pe_info.image_base;
                ctx.rdx = 1; // DLL_PROCESS_ATTACH
                ctx.r8 = 0;
                recomp::call_va(&ctx, cb);
            }

            // Enter PE mainCRTStartup.
            recomp::call_va(&ctx, pe_info.entry_va);

            std::cout << "[Recomp] Entry returned RAX=0x" << std::hex << ctx.rax << std::dec
                      << " call_steps=" << ctx.call_steps
                      << " unimplemented_hits=" << recomp::unimplemented_hit_count() << "\n";
        } catch (const recomp::StepBudgetExceeded&) {
            std::cout << "[Recomp] Stopped cleanly at call_steps=" << ctx.call_steps
                      << " unimplemented_hits=" << recomp::unimplemented_hit_count() << "\n";
        }
    });
    if (!ran) {
        std::cerr << "Could not start the guest thread\n";
        return 1;
    }

    recomp::metal4_shutdown();
    recomp::teardown_runtime_memory();
    return 0;
}

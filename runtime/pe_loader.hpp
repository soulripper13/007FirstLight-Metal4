#pragma once

#include "recomp_runtime.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace recomp {

struct LoadedPEInfo {
    uint64_t image_base = 0;
    uint32_t size_of_image = 0;
    uint64_t entry_va = 0;
    std::vector<uint64_t> tls_callbacks;
};

bool load_pe_into_runtime(const std::string& pe_path, LoadedPEInfo& out_info, std::string& error_out);
void init_cpu_context(CpuContext& ctx, const LoadedPEInfo& pe_info, size_t stack_bytes = 2 * 1024 * 1024);
void teardown_runtime_memory();

// Location of the executable given to load_pe_into_runtime (empty before loading).
const std::string& game_exe_path();
const std::string& game_retail_dir();

// COM object trampoline helpers for D3D12 / DXGI C++ ABI methods in guest memory.
// The label defaults to the calling function and names the object in --trace output.
uint64_t allocate_com_vtable_object(void* native_impl, const std::vector<ShimFunction>& methods,
                                    const char* label = __builtin_FUNCTION());
uint64_t allocate_com_shared_vtable(const std::vector<ShimFunction>& methods,
                                    const char* label = __builtin_FUNCTION());
uint64_t allocate_com_object_with_vtable(void* native_impl, uint64_t vtable_va);
void* com_self_impl(CpuContext* ctx);

} // namespace recomp

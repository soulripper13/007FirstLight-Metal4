#include "recomp_runtime.hpp"

#include <cstring>
#include <iostream>

namespace recomp {

namespace {

// Native ARM64 override example for hot guest memset/memcpy/strlen style helpers.
// Any guest VA registered here supersedes its lifted x86-64 implementation cleanly.
void native_hook_fast_nop(CpuContext* ctx) {
    ctx->rax = 0;
}

} // namespace

size_t register_native_hooks() {
    size_t count = 0;
    // Register non-DRM engine hot-path hooks here as full-binary lifting expands.
    // Example placeholder hook slot (verified in recomp_smoke_test.cpp):
    constexpr uint64_t kHookSentinelVA = 0x14FFFF000ULL;
    register_function(kHookSentinelVA, &native_hook_fast_nop);
    ++count;
    return count;
}

} // namespace recomp

#include "pe_loader.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>
#include <unistd.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace recomp {

namespace {

template <typename T>
T read_le(const uint8_t* ptr) {
    T v{};
    std::memcpy(&v, ptr, sizeof(T));
    return v;
}

std::string lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string make_shim_key(const std::string& dll, const std::string& sym) {
    return lower_ascii(dll) + "!" + sym;
}

struct RuntimeState {
    GuestMemoryMap mem_map;
    std::vector<uint8_t> image_buffer;
    std::vector<uint8_t> stack_buffer;
    std::vector<uint8_t> teb_buffer;
    std::vector<uint8_t> peb_buffer;
    std::vector<uint8_t> tls_block_buffer;
    std::vector<uint64_t> tls_pointer_table;

    std::unordered_map<uint64_t, GuestFunction> functions;
    std::unordered_map<std::string, ShimFunction> shims;
    std::unordered_map<std::string, uint64_t> data_shims;
    std::unordered_map<uint64_t, std::pair<std::string, std::string>> iat_metadata;
    std::vector<ShimFunction> thunk_table;
    std::vector<std::unique_ptr<uint64_t[]>> com_allocations;

    uint64_t cfg_check_slot = 0;
    uint64_t cfg_dispatch_slot = 0;
    size_t unimplemented_hits = 0;
    std::mutex trace_mutex;
    std::mutex thunk_mutex;
    std::unordered_map<uint32_t, std::string> com_method_names;
    std::unordered_set<std::string> seen_trace_messages;
};

void log_trace_once(RuntimeState& st, const std::string& msg) {
    std::lock_guard<std::mutex> lock(st.trace_mutex);
    if (st.seen_trace_messages.insert(msg).second) {
        std::cerr << msg << "\n";
    }
}

RuntimeState& state() {
    static RuntimeState instance;
    return instance;
}

void cfg_dispatch_shim(CpuContext* ctx) {
    call_va(ctx, ctx->rax);
}

void cfg_check_shim(CpuContext*) {
    // Control Flow Guard check passes in recompiled execution.
}

} // namespace

GuestMemoryMap& guest_memory_map() {
    return state().mem_map;
}

void register_function(uint64_t va, GuestFunction fn) {
    state().functions[va] = fn;
}

void register_shim(const char* dll_name, const char* symbol_name, ShimFunction fn) {
    auto [it, inserted] = state().shims.try_emplace(make_shim_key(dll_name, symbol_name), fn);
    if (!inserted && it->second != fn) {
        std::fprintf(stderr, "[shim] %s!%s registered twice; the later one wins\n", dll_name, symbol_name);
        it->second = fn;
    }
}

void register_data_shim(const char* dll_name, const char* symbol_name, uint64_t data_va) {
    state().data_shims[make_shim_key(dll_name, symbol_name)] = data_va;
}

void register_iat_slot(uint64_t iat_va, const char* dll_name, const char* symbol_name) {
    auto& st = state();
    st.iat_metadata[iat_va] = {dll_name, symbol_name};

    // Write magic VA into the PE image IAT slot so indirect reads/calls through [iat_va] work too.
    if (st.mem_map.host_image && iat_va >= st.mem_map.image_base && iat_va < st.mem_map.image_end) {
        const auto key = make_shim_key(dll_name, symbol_name);
        const auto data_it = st.data_shims.find(key);
        if (data_it != st.data_shims.end()) {
            const uint64_t data_va = data_it->second;
            std::memcpy(st.mem_map.host_image + (iat_va - st.mem_map.image_base), &data_va, sizeof(data_va));
            return;
        }
        const auto shim_it = st.shims.find(key);
        if (shim_it != st.shims.end()) {
            const uint32_t idx = static_cast<uint32_t>(st.thunk_table.size());
            st.thunk_table.push_back(shim_it->second);
            const uint64_t thunk_va = kShimBaseVA + idx;
            std::memcpy(st.mem_map.host_image + (iat_va - st.mem_map.image_base), &thunk_va, sizeof(thunk_va));
        }
    }
}

void register_cfg_slots(uint64_t check_slot_va, uint64_t dispatch_slot_va) {
    auto& st = state();
    st.cfg_check_slot = check_slot_va;
    st.cfg_dispatch_slot = dispatch_slot_va;

    auto write_slot = [&](uint64_t slot_va, ShimFunction fn) {
        if (!slot_va || !st.mem_map.host_image) return;
        if (slot_va < st.mem_map.image_base || slot_va >= st.mem_map.image_end) return;
        const uint32_t idx = static_cast<uint32_t>(st.thunk_table.size());
        st.thunk_table.push_back(fn);
        const uint64_t thunk_va = kShimBaseVA + idx;
        std::memcpy(st.mem_map.host_image + (slot_va - st.mem_map.image_base), &thunk_va, sizeof(thunk_va));
    };
    write_slot(check_slot_va, &cfg_check_shim);
    write_slot(dispatch_slot_va, &cfg_dispatch_shim);
}

void call_guest(CpuContext* ctx, GuestFunction fn) {
    const uint64_t rsp_in = ctx->rsp;
    ctx->rsp -= 8;
    mem_write64(ctx, ctx->rsp, 0ULL); // Synthetic return address placeholder.
    fn(ctx);
    ctx->rsp += 8;
    if (ctx->rsp != rsp_in) {
        std::fprintf(stderr, "[BUG] call_guest(from=0x%llx) rsp mismatch: 0x%llx -> 0x%llx (delta=%lld)\n",
                     static_cast<unsigned long long>(ctx->current_guest_va),
                     static_cast<unsigned long long>(rsp_in),
                     static_cast<unsigned long long>(ctx->rsp),
                     static_cast<long long>(ctx->rsp - rsp_in));
    }
}

void call_guest(CpuContext* ctx, uint64_t va, GuestFunction fn) {
    const uint64_t previous_guest_va = ctx->current_guest_va;
    ctx->current_guest_va = va;
    call_guest(ctx, fn);
    ctx->current_guest_va = previous_guest_va;
}

void call_va(CpuContext* ctx, uint64_t va) {
    auto& st = state();
    if (va == 0) return;
    ctx->last_call_va = va;
    if (ctx->max_call_steps > 0 && ++ctx->call_steps > ctx->max_call_steps) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "[recomp] step budget exceeded at call_va 0x%llx; stopping trace safely.",
                      static_cast<unsigned long long>(va));
        log_trace_once(st, buf);
        throw StepBudgetExceeded{};
    }

    if (va >= kShimBaseVA && va < kShimEndVA) {
        const size_t idx = static_cast<size_t>(va - kShimBaseVA);
        ShimFunction fn = nullptr;
        std::string com_name;
        {
            std::lock_guard<std::mutex> lock(st.thunk_mutex);
            if (idx < st.thunk_table.size()) {
                fn = st.thunk_table[idx];
                if (ctx->trace_calls) {
                    const auto name = st.com_method_names.find(static_cast<uint32_t>(idx));
                    if (name != st.com_method_names.end()) {
                        com_name = name->second;
                    }
                }
            }
        }
        if (fn != nullptr) {
            ctx->rsp -= 8;
            mem_write64(ctx, ctx->rsp, 0ULL);
            fn(ctx);
            ctx->rsp += 8;
            if (ctx->trace_calls && !com_name.empty()) {
                char result[32];
                std::snprintf(result, sizeof(result), " -> 0x%llx", static_cast<unsigned long long>(ctx->rax));
                log_trace_once(st, "[com] " + com_name + result);
            }
            return;
        }
    }

    const auto it = st.functions.find(va);
    if (it != st.functions.end()) {
        const uint64_t rbx_before = ctx->rbx;
        const uint64_t rsp_before = ctx->rsp;
        call_guest(ctx, va, it->second);
        if ((rbx_before != 0 && ctx->rbx == 0) || ctx->rsp != rsp_before) {
            std::fprintf(stderr, "[BUG] call_va(0x%llx) rbx: 0x%llx->0x%llx rsp: 0x%llx->0x%llx (from 0x%llx)\n",
                         static_cast<unsigned long long>(va),
                         static_cast<unsigned long long>(rbx_before),
                         static_cast<unsigned long long>(ctx->rbx),
                         static_cast<unsigned long long>(rsp_before),
                         static_cast<unsigned long long>(ctx->rsp),
                         static_cast<unsigned long long>(ctx->current_guest_va));
        }
        return;
    }

    if (ctx->trace_calls) {
        char buf[96];
        std::snprintf(buf, sizeof(buf), "[recomp] unlifted target call_va 0x%llx", static_cast<unsigned long long>(va));
        log_trace_once(st, buf);
    }
    ctx->rax = 0;
}

void call_import(CpuContext* ctx, const char* dll_name, const char* symbol_name, uint64_t) {
    auto& st = state();
    if (ctx->max_call_steps > 0 && ++ctx->call_steps > ctx->max_call_steps) {
        char buf[192];
        std::snprintf(buf, sizeof(buf),
                      "[recomp] step budget exceeded at import %s!%s from 0x%llx; stopping trace safely.",
                      dll_name, symbol_name,
                      static_cast<unsigned long long>(ctx->current_guest_va));
        log_trace_once(st, buf);
        throw StepBudgetExceeded{};
    }
    const auto it = st.shims.find(make_shim_key(dll_name, symbol_name));
    if (it != st.shims.end()) {
        if (ctx->trace_calls) {
            log_trace_once(st, std::string("[recomp] import: ") + dll_name + "!" + symbol_name);
        }
        ctx->rsp -= 8;
        mem_write64(ctx, ctx->rsp, 0ULL);
        it->second(ctx);
        ctx->rsp += 8;
        return;
    }
    if (ctx->trace_calls) {
        log_trace_once(st, std::string("[recomp] unshimmed import: ") + dll_name + "!" + symbol_name);
    }
    ctx->rax = 0;
}

void tail_jump_va(CpuContext* ctx, uint64_t va) {
    auto& st = state();
    if (va == 0) return;
    if (ctx->max_call_steps > 0 && ++ctx->call_steps > ctx->max_call_steps) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "[recomp] step budget exceeded at tail jump 0x%llx; stopping trace safely.",
                      static_cast<unsigned long long>(va));
        log_trace_once(st, buf);
        throw StepBudgetExceeded{};
    }
    if (va >= kShimBaseVA && va < kShimEndVA) {
        const size_t idx = static_cast<size_t>(va - kShimBaseVA);
        ShimFunction fn = nullptr;
        {
            std::lock_guard<std::mutex> lock(st.thunk_mutex);
            if (idx < st.thunk_table.size()) {
                fn = st.thunk_table[idx];
            }
        }
        if (fn != nullptr) {
            fn(ctx);
            return;
        }
    }
    const auto it = st.functions.find(va);
    if (it != st.functions.end()) {
        if (va >= 0x14038f2c0ULL && va <= 0x140392000ULL) {
            std::fprintf(stderr, "[TRACE] tail_jump_va(0x%llx) from 0x%llx rsp=0x%llx\n",
                         static_cast<unsigned long long>(va),
                         static_cast<unsigned long long>(ctx->current_guest_va),
                         static_cast<unsigned long long>(ctx->rsp));
        }
        const uint64_t previous_guest_va = ctx->current_guest_va;
        ctx->current_guest_va = va;
        it->second(ctx);
        ctx->current_guest_va = previous_guest_va;
        return;
    }
    {
        char buf[96];
        std::snprintf(buf, sizeof(buf), "[recomp] unlifted tail_jump_va 0x%llx (from 0x%llx)",
                      static_cast<unsigned long long>(va),
                      static_cast<unsigned long long>(ctx->current_guest_va));
        log_trace_once(st, buf);
    }
    ctx->rax = 0;
}

void tail_import(CpuContext* ctx, const char* dll_name, const char* symbol_name, uint64_t) {
    auto& st = state();
    if (ctx->max_call_steps > 0 && ++ctx->call_steps > ctx->max_call_steps) {
        log_trace_once(st, std::string("[recomp] step budget exceeded at tail import ") + dll_name + "!" + symbol_name + "; stopping trace safely.");
        throw StepBudgetExceeded{};
    }
    const auto it = st.shims.find(make_shim_key(dll_name, symbol_name));
    if (it != st.shims.end()) {
        if (ctx->trace_calls) {
            log_trace_once(st, std::string("[recomp] tail import: ") + dll_name + "!" + symbol_name);
        }
        it->second(ctx);
        return;
    }
    if (ctx->trace_calls) {
        log_trace_once(st, std::string("[recomp] unshimmed tail import: ") + dll_name + "!" + symbol_name);
    }
    ctx->rax = 0;
}

void unimplemented_insn(CpuContext* ctx, uint64_t va, const char* mnemonic) {
    auto& st = state();
    st.unimplemented_hits += 1;
    if (ctx->trace_calls) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "[recomp] unimplemented at 0x%llx: %s", static_cast<unsigned long long>(va), mnemonic);
        log_trace_once(st, buf);
    }
}

size_t registered_function_count() {
    return state().functions.size();
}

size_t unimplemented_hit_count() {
    return state().unimplemented_hits;
}

namespace {
std::string g_game_exe_path;
std::string g_game_retail_dir;
} // namespace

const std::string& game_exe_path() { return g_game_exe_path; }
const std::string& game_retail_dir() { return g_game_retail_dir; }

bool load_pe_into_runtime(const std::string& pe_path, LoadedPEInfo& out_info, std::string& error_out) {
    const std::filesystem::path full_path = std::filesystem::absolute(pe_path).lexically_normal();
    g_game_exe_path = full_path.string();
    g_game_retail_dir = full_path.parent_path().string();
    std::ifstream file(pe_path, std::ios::binary | std::ios::ate);
    if (!file) {
        error_out = "Cannot open PE executable: " + pe_path;
        return false;
    }
    const std::streamsize fsize = file.tellg();
    std::vector<uint8_t> raw(static_cast<size_t>(fsize));
    file.seekg(0, std::ios::beg);
    if (!file.read(reinterpret_cast<char*>(raw.data()), fsize)) {
        error_out = "Failed to read PE executable.";
        return false;
    }

    if (raw.size() < 0x100 || raw[0] != 'M' || raw[1] != 'Z') {
        error_out = "Invalid MZ signature.";
        return false;
    }
    const uint32_t pe_off = read_le<uint32_t>(&raw[0x3C]);
    if (pe_off + 24 + 112 > raw.size() || std::memcmp(&raw[pe_off], "PE\0\0", 4) != 0) {
        error_out = "Invalid PE header.";
        return false;
    }

    const uint16_t num_sec = read_le<uint16_t>(&raw[pe_off + 6]);
    const uint16_t opt_size = read_le<uint16_t>(&raw[pe_off + 20]);
    const size_t opt_off = pe_off + 24;
    const uint32_t entry_rva = read_le<uint32_t>(&raw[opt_off + 16]);
    const uint64_t image_base = read_le<uint64_t>(&raw[opt_off + 24]);
    const uint32_t size_of_image = read_le<uint32_t>(&raw[opt_off + 56]);
    const uint32_t size_of_headers = read_le<uint32_t>(&raw[opt_off + 60]);

    auto& st = state();
    st.image_buffer.assign(size_of_image, 0);
    std::memcpy(st.image_buffer.data(), raw.data(), std::min<size_t>(size_of_headers, raw.size()));

    const size_t sec_off = opt_off + opt_size;
    for (uint16_t i = 0; i < num_sec; ++i) {
        const size_t s = sec_off + static_cast<size_t>(i) * 40;
        const uint32_t va = read_le<uint32_t>(&raw[s + 12]);
        const uint32_t rsz = read_le<uint32_t>(&raw[s + 16]);
        const uint32_t rptr = read_le<uint32_t>(&raw[s + 20]);
        if (rsz > 0 && rptr + rsz <= raw.size() && va + rsz <= st.image_buffer.size()) {
            std::memcpy(st.image_buffer.data() + va, raw.data() + rptr, rsz);
        }
    }

    st.mem_map.image_base = image_base;
    st.mem_map.image_end = image_base + size_of_image;
    st.mem_map.host_image = st.image_buffer.data();
    // Reserve the guest image VA range in host address space so host mmap/malloc
    // never returns an address inside [image_base, image_end) that translate_va would alias.
    if (void* guard = ::mmap(reinterpret_cast<void*>(image_base), size_of_image, PROT_NONE,
                             MAP_PRIVATE | MAP_ANON, -1, 0);
        guard != MAP_FAILED && guard != reinterpret_cast<void*>(image_base)) {
        ::munmap(guard, size_of_image);
    }
    {
        const uintptr_t ps = static_cast<uintptr_t>(::getpagesize());
        const uintptr_t raw_start = reinterpret_cast<uintptr_t>(st.image_buffer.data()) + 0x1000ULL;
        const uintptr_t raw_end = reinterpret_cast<uintptr_t>(st.image_buffer.data()) + 0x2bc2000ULL;
        const uintptr_t p_start = (raw_start + ps - 1) & ~(ps - 1);
        const uintptr_t p_end = raw_end & ~(ps - 1);
        if (p_end > p_start) {
            int rc = ::mprotect(reinterpret_cast<void*>(p_start), p_end - p_start, PROT_READ);
            std::fprintf(stderr, "[PE] mprotect(.text 0x%lx..0x%lx) = %d\n",
                         (unsigned long)p_start, (unsigned long)p_end, rc);
        }
    }

    out_info.image_base = image_base;
    out_info.size_of_image = size_of_image;
    out_info.entry_va = image_base + entry_rva;
    out_info.tls_callbacks.clear();

    // Initialize static TLS template and extract TLS callbacks.
    const size_t dd_off = opt_off + 112;
    const uint32_t tls_rva = read_le<uint32_t>(&raw[dd_off + 9 * 8]);
    const uint32_t tls_sz = read_le<uint32_t>(&raw[dd_off + 9 * 8 + 4]);
    if (tls_rva && tls_sz && tls_rva + 40 <= st.image_buffer.size()) {
        const uint8_t* tls_dir = st.image_buffer.data() + tls_rva;
        const uint64_t start_va = read_le<uint64_t>(tls_dir);
        const uint64_t end_va = read_le<uint64_t>(tls_dir + 8);
        const uint64_t index_va = read_le<uint64_t>(tls_dir + 16);
        const uint64_t cbs_va = read_le<uint64_t>(tls_dir + 24);
        const uint32_t zero_fill = read_le<uint32_t>(tls_dir + 32);

        const size_t raw_tls_len = (end_va > start_va) ? static_cast<size_t>(end_va - start_va) : 0;
        st.tls_block_buffer.assign(raw_tls_len + zero_fill + 64, 0);
        if (raw_tls_len > 0 && start_va >= image_base && end_va <= st.mem_map.image_end) {
            std::memcpy(st.tls_block_buffer.data(), translate_va(start_va), raw_tls_len);
        }
        if (index_va >= image_base && index_va + 4 <= st.mem_map.image_end) {
            const uint32_t zero_idx = 0;
            std::memcpy(translate_va(index_va), &zero_idx, sizeof(zero_idx));
        }

        if (cbs_va >= image_base && cbs_va < st.mem_map.image_end) {
            uint64_t p = cbs_va;
            while (p + 8 <= st.mem_map.image_end) {
                const uint64_t cb = mem_read64(nullptr, p);
                if (cb == 0) break;
                out_info.tls_callbacks.push_back(cb);
                p += 8;
            }
        }
    }

    return true;
}

void init_cpu_context(CpuContext& ctx, const LoadedPEInfo& pe_info, size_t stack_bytes) {
    auto& st = state();
    st.stack_buffer.assign(stack_bytes, 0);
    st.teb_buffer.assign(0x2000, 0);
    st.peb_buffer.assign(0x1000, 0);
    if (st.tls_block_buffer.empty()) {
        st.tls_block_buffer.assign(4096, 0);
    }
    st.tls_pointer_table.assign(16, 0);
    st.tls_pointer_table[0] = reinterpret_cast<uint64_t>(st.tls_block_buffer.data());

    const uint64_t stack_top = reinterpret_cast<uint64_t>(st.stack_buffer.data() + stack_bytes - 0x40);
    const uint64_t stack_base = reinterpret_cast<uint64_t>(st.stack_buffer.data() + stack_bytes);
    const uint64_t stack_limit = reinterpret_cast<uint64_t>(st.stack_buffer.data());
    const uint64_t teb_va = reinterpret_cast<uint64_t>(st.teb_buffer.data());
    const uint64_t peb_va = reinterpret_cast<uint64_t>(st.peb_buffer.data());
    const uint64_t tls_ptr = reinterpret_cast<uint64_t>(st.tls_pointer_table.data());

    std::memcpy(st.teb_buffer.data() + 0x08, &stack_base, 8);
    std::memcpy(st.teb_buffer.data() + 0x10, &stack_limit, 8);
    std::memcpy(st.teb_buffer.data() + 0x30, &teb_va, 8);
    std::memcpy(st.teb_buffer.data() + 0x58, &tls_ptr, 8);
    std::memcpy(st.teb_buffer.data() + 0x60, &peb_va, 8);
    std::memcpy(st.peb_buffer.data() + 0x10, &pe_info.image_base, 8);

    ctx = CpuContext{};
    ctx.rsp = stack_top;
    ctx.teb_addr = teb_va;
    ctx.peb_addr = peb_va;
}

void teardown_runtime_memory() {
    auto& st = state();
    st.image_buffer.clear();
    st.stack_buffer.clear();
    st.teb_buffer.clear();
    st.peb_buffer.clear();
    st.tls_block_buffer.clear();
    st.tls_pointer_table.clear();
    st.com_allocations.clear();
    st.mem_map = GuestMemoryMap{};
}

uint64_t allocate_com_shared_vtable(const std::vector<ShimFunction>& methods, const char* label) {
    auto& st = state();
    auto vtable = std::make_unique<uint64_t[]>(methods.size());
    const uint64_t vtable_va = reinterpret_cast<uint64_t>(vtable.get());
    {
        std::lock_guard<std::mutex> lock(st.thunk_mutex);
        for (size_t i = 0; i < methods.size(); ++i) {
            const uint32_t idx = static_cast<uint32_t>(st.thunk_table.size());
            st.thunk_table.push_back(methods[i]);
            st.com_method_names[idx] = std::string(label) + " method " + std::to_string(i);
            vtable[i] = kShimBaseVA + idx;
        }
        st.com_allocations.push_back(std::move(vtable));
    }
    return vtable_va;
}

uint64_t allocate_com_object_with_vtable(void* native_impl, uint64_t vtable_va) {
    auto& st = state();
    auto obj = std::make_unique<uint64_t[]>(4);
    obj[0] = vtable_va;
    obj[1] = reinterpret_cast<uint64_t>(native_impl);
    obj[2] = 0; // Room for PhysX userData at +0x10
    obj[3] = 0;
    const uint64_t obj_va = reinterpret_cast<uint64_t>(obj.get());
    {
        std::lock_guard<std::mutex> lock(st.thunk_mutex);
        st.com_allocations.push_back(std::move(obj));
    }
    return obj_va;
}

uint64_t allocate_com_vtable_object(void* native_impl, const std::vector<ShimFunction>& methods, const char* label) {
    return allocate_com_object_with_vtable(native_impl, allocate_com_shared_vtable(methods, label));
}

void* com_self_impl(CpuContext* ctx) {
    if (!ctx || !ctx->rcx) return nullptr;
    const uint64_t raw_ptr = mem_read64(ctx, ctx->rcx + 8);
    return reinterpret_cast<void*>(static_cast<uintptr_t>(raw_ptr));
}

} // namespace recomp

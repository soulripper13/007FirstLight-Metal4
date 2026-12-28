#include "input_audio_backend.h"
#include "metal4_backend.h"
#include "pe_loader.hpp"
#include "recomp_runtime.hpp"
#include "steam_bridge.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <execinfo.h>
#include <fcntl.h>
#include <filesystem>
#include <mach/mach_time.h>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <sched.h>
#include <string>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace recomp {

namespace {

constexpr uint64_t kInvalidHandleValue = 0xFFFFFFFFFFFFFFFFULL;
constexpr uint32_t kInvalidFileAttributes = 0xFFFFFFFFU;
constexpr uint32_t kErrorFileNotFound = 2;
constexpr uint32_t kErrorSuccess = 0;


struct WinEvent {
    std::mutex mtx;
    std::condition_variable cv;
    bool signaled = false;
    bool manual_reset = false;
};

struct WinSemaphore {
    std::mutex mtx;
    std::condition_variable cv;
    int32_t count = 0;
    int32_t max_count = 1;
};

struct WinMutex {
    std::mutex mtx;
    std::condition_variable cv;
    uint64_t owner_tid = 0;
    uint32_t lock_count = 0;
};

struct WinThread {
    std::thread worker;
    std::atomic<bool> done{false};
    uint32_t suspend_count = 0;
    std::mutex mtx;
    std::condition_variable cv;
    ~WinThread() {
        if (worker.joinable()) worker.detach();
    }
};

struct WinHandleEntry {
    enum class Kind { File, Event, Thread, Semaphore, Mutex } kind = Kind::Mutex;
    int fd = -1;
    std::string path;
    std::shared_ptr<WinEvent> event;
    std::shared_ptr<WinThread> thread;
    std::shared_ptr<WinSemaphore> sem;
    std::shared_ptr<WinMutex> mutex;
};

uint64_t current_host_tid() {
    uint64_t tid = 0;
    pthread_threadid_np(nullptr, &tid);
    return tid ? tid : 1ULL;
}

std::mutex g_shim_mutex;
std::vector<void*> g_heap_allocations;
std::unordered_map<void*, size_t> g_heap_sizes;
thread_local std::unordered_map<uint32_t, uint64_t> t_tls_slots;
std::unordered_map<uint64_t, std::shared_ptr<std::recursive_mutex>> g_srw_locks;
uint32_t g_next_tls_slot = 1;
uint32_t g_next_fls_slot = 1;
std::unordered_map<uint64_t, pthread_mutex_t*> g_crit_secs;
std::unordered_map<uint64_t, WinHandleEntry> g_handles;
uint64_t g_next_handle = 0x40001ULL;

uint64_t alloc_guest_zeroed(size_t bytes) {
    const size_t sz = std::max<size_t>(bytes, 16);
    void* ptr = std::calloc(1, sz);
    std::lock_guard<std::mutex> lock(g_shim_mutex);
    g_heap_allocations.push_back(ptr);
    g_heap_sizes[ptr] = sz;
    return reinterpret_cast<uint64_t>(ptr);
}

uint64_t realloc_guest_zeroed(uint64_t old_va, size_t bytes) {
    const size_t new_sz = std::max<size_t>(bytes, 16);
    void* new_ptr = std::calloc(1, new_sz);
    if (!new_ptr) return 0;
    std::lock_guard<std::mutex> lock(g_shim_mutex);
    if (old_va) {
        void* old_ptr = reinterpret_cast<void*>(static_cast<uintptr_t>(old_va));
        const auto it = g_heap_sizes.find(old_ptr);
        if (it != g_heap_sizes.end()) {
            std::memcpy(new_ptr, old_ptr, std::min(it->second, new_sz));
        }
    }
    g_heap_allocations.push_back(new_ptr);
    g_heap_sizes[new_ptr] = new_sz;
    return reinterpret_cast<uint64_t>(new_ptr);
}

std::string read_guest_cstr(CpuContext* ctx, uint64_t va, size_t max_len = 4096) {
    if (!va) return {};
    const char* p = reinterpret_cast<const char*>(translate_va(va));
    size_t len = 0;
    while (len < max_len && p[len] != '\0') ++len;
    return std::string(p, len);
}

std::string read_guest_wstr(CpuContext* ctx, uint64_t va, size_t max_len = 4096) {
    if (!va) return {};
    const uint16_t* p = reinterpret_cast<const uint16_t*>(translate_va(va));
    std::string out;
    for (size_t i = 0; i < max_len && p[i] != 0; ++i) {
        const uint16_t ch = p[i];
        out.push_back(ch < 128 ? static_cast<char>(ch) : '?');
    }
    return out;
}

std::string translate_windows_path(std::string path) {
    if (path.rfind("\\\\?\\", 0) == 0 || path.rfind("//?/", 0) == 0) {
        path = path.substr(4);
    }
    std::replace(path.begin(), path.end(), '\\', '/');
    if (path.empty()) return {};
    if (path[0] == '/') return path;
    // Strip Windows drive prefix like "C:/..." if pointing inside game dir, else resolve relative to Retail dir.
    if (path.size() >= 3 && path[1] == ':' && path[2] == '/') {
        const std::string rel = path.substr(3);
        const std::string candidate = game_retail_dir() + "/" + rel;
        if (std::filesystem::exists(candidate)) return candidate;
        return "/" + rel;
    }
    return game_retail_dir() + "/" + path;
}

uint64_t register_handle(WinHandleEntry entry) {
    std::lock_guard<std::mutex> lock(g_shim_mutex);
    const uint64_t h = g_next_handle++;
    g_handles[h] = std::move(entry);
    return h;
}

bool lookup_handle(uint64_t h, WinHandleEntry& out) {
    std::lock_guard<std::mutex> lock(g_shim_mutex);
    auto it = g_handles.find(h);
    if (it == g_handles.end()) return false;
    out = it->second;
    return true;
}

void shim_GetSystemTimeAsFileTime(CpuContext* ctx) {
    const uint64_t lpFileTime = win64_arg(ctx, 0);
    if (lpFileTime) {
        const auto now = std::chrono::system_clock::now().time_since_epoch();
        const uint64_t ticks = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(now).count() / 100
        ) + 116444736000000000ULL;
        mem_write32(ctx, lpFileTime, static_cast<uint32_t>(ticks & 0xFFFFFFFFULL));
        mem_write32(ctx, lpFileTime + 4, static_cast<uint32_t>(ticks >> 32));
    }
}

void shim_GetCurrentProcessId(CpuContext* ctx) {
    ctx->rax = 0x1007ULL;
}

void shim_GetCurrentThreadId(CpuContext* ctx) {
    uint64_t tid = 0;
    pthread_threadid_np(nullptr, &tid);
    ctx->rax = tid ? tid : 1ULL;
}

void shim_GetTickCount64(CpuContext* ctx) {
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()
    ).count();
    ctx->rax = static_cast<uint64_t>(ms);
}

void shim_QueryPerformanceCounter(CpuContext* ctx) {
    const uint64_t out_ptr = win64_arg(ctx, 0);
    if (out_ptr) {
        mem_write64(ctx, out_ptr, mach_absolute_time());
    }
    ctx->rax = 1;
}

void shim_QueryPerformanceFrequency(CpuContext* ctx) {
    const uint64_t out_ptr = win64_arg(ctx, 0);
    if (out_ptr) {
        mach_timebase_info_data_t info{};
        mach_timebase_info(&info);
        const uint64_t freq = (info.denom && info.numer)
            ? (1'000'000'000ULL * info.denom) / info.numer
            : 24'000'000ULL;
        mem_write64(ctx, out_ptr, freq);
    }
    ctx->rax = 1;
}

void shim_GetLastError(CpuContext* ctx) {
    ctx->rax = ctx->last_error;
}

void shim_SetLastError(CpuContext* ctx) {
    ctx->last_error = static_cast<uint32_t>(win64_arg(ctx, 0));
}

void shim_GetModuleHandleA(CpuContext* ctx) {
    const uint64_t name_va = win64_arg(ctx, 0);
    ctx->rax = (name_va == 0) ? guest_memory_map().image_base : 0x7FF000000000ULL;
}

void shim_GetModuleHandleW(CpuContext* ctx) {
    const uint64_t name_va = win64_arg(ctx, 0);
    ctx->rax = (name_va == 0) ? guest_memory_map().image_base : 0x7FF000000000ULL;
}

void shim_GetProcessHeap(CpuContext* ctx) {
    ctx->rax = 0x1A000001ULL;
}

void shim_HeapAlloc(CpuContext* ctx) {
    const uint64_t bytes = win64_arg(ctx, 2);
    ctx->rax = alloc_guest_zeroed(static_cast<size_t>(bytes));
}

void shim_HeapReAlloc(CpuContext* ctx) {
    const uint64_t old_ptr = win64_arg(ctx, 2);
    const uint64_t bytes = win64_arg(ctx, 3);
    ctx->rax = realloc_guest_zeroed(old_ptr, static_cast<size_t>(bytes));
}

void shim_HeapFree(CpuContext* ctx) {
    ctx->rax = 1;
}

void shim_VirtualAlloc(CpuContext* ctx) {
    const uint64_t addr = win64_arg(ctx, 0);
    const size_t size = std::max<size_t>(static_cast<size_t>(win64_arg(ctx, 1)), 4096);
    const uint32_t alloc_type = static_cast<uint32_t>(win64_arg(ctx, 2));
    constexpr uint32_t kMemCommit = 0x1000U;
    constexpr uint32_t kMemReserve = 0x2000U;
    const size_t page_sz = static_cast<size_t>(::getpagesize());
    const size_t aligned_sz = (size + page_sz - 1) & ~(page_sz - 1);

    // Commit pages inside an existing reserved range
    if (addr != 0 && (alloc_type & kMemCommit) && !(alloc_type & kMemReserve)) {
        const uintptr_t base = static_cast<uintptr_t>(addr) & ~(page_sz - 1);
        const size_t span = (static_cast<uintptr_t>(addr) + size - base + page_sz - 1) & ~(page_sz - 1);
        if (::mprotect(reinterpret_cast<void*>(base), span, PROT_READ | PROT_WRITE) == 0) {
            ctx->rax = addr;
        } else {
            std::fprintf(stderr, "[VirtualAlloc] mprotect(0x%lx, 0x%zx) FAILED errno=%d\n",
                         (unsigned long)base, span, errno);
            ctx->rax = 0;
        }
        return;
    }

    // Demand-paged RW on reserve too so 4KB-vs-16KB commit mismatches never SIGBUS.
    const int prot = PROT_READ | PROT_WRITE;
    const auto& gm = guest_memory_map();
    void* mapped = ::mmap(reinterpret_cast<void*>(0x200000000ULL), aligned_sz, prot, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (mapped != MAP_FAILED) {
        const uint64_t mva = reinterpret_cast<uint64_t>(mapped);
        if (mva < gm.image_end && mva + aligned_sz > gm.image_base) {
            void* mapped2 = ::mmap(reinterpret_cast<void*>(gm.image_end + 0x1000000ULL), aligned_sz, prot, MAP_PRIVATE | MAP_ANON, -1, 0);
            ::munmap(mapped, aligned_sz);
            mapped = mapped2;
        }
    }
    if (mapped == MAP_FAILED) {
        ctx->rax = 0;
        return;
    }
    ctx->rax = reinterpret_cast<uint64_t>(mapped);
}

void shim_VirtualFree(CpuContext* ctx) {
    ctx->rax = 1;
}

void shim_InitializeCriticalSectionAndSpinCount(CpuContext* ctx) {
    const uint64_t cs_va = win64_arg(ctx, 0);
    auto* mtx = new pthread_mutex_t();
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(mtx, &attr);
    pthread_mutexattr_destroy(&attr);
    {
        std::lock_guard<std::mutex> lock(g_shim_mutex);
        g_crit_secs[cs_va] = mtx;
    }
    ctx->rax = 1;
}

void shim_InitializeCriticalSection(CpuContext* ctx) {
    shim_InitializeCriticalSectionAndSpinCount(ctx);
}

void shim_EnterCriticalSection(CpuContext* ctx) {
    const uint64_t cs_va = win64_arg(ctx, 0);
    pthread_mutex_t* mtx = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_shim_mutex);
        auto it = g_crit_secs.find(cs_va);
        if (it != g_crit_secs.end()) mtx = it->second;
    }
    if (mtx) pthread_mutex_lock(mtx);
}

void shim_TryEnterCriticalSection(CpuContext* ctx) {
    const uint64_t cs_va = win64_arg(ctx, 0);
    pthread_mutex_t* mtx = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_shim_mutex);
        auto it = g_crit_secs.find(cs_va);
        if (it != g_crit_secs.end()) mtx = it->second;
    }
    if (!mtx) {
        ctx->rax = 1;
        return;
    }
    ctx->rax = (pthread_mutex_trylock(mtx) == 0) ? 1ULL : 0ULL;
}

void shim_LeaveCriticalSection(CpuContext* ctx) {
    const uint64_t cs_va = win64_arg(ctx, 0);
    pthread_mutex_t* mtx = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_shim_mutex);
        auto it = g_crit_secs.find(cs_va);
        if (it != g_crit_secs.end()) mtx = it->second;
    }
    if (mtx) pthread_mutex_unlock(mtx);
}

void shim_DeleteCriticalSection(CpuContext* ctx) {
    const uint64_t cs_va = win64_arg(ctx, 0);
    std::lock_guard<std::mutex> lock(g_shim_mutex);
    auto it = g_crit_secs.find(cs_va);
    if (it != g_crit_secs.end()) {
        pthread_mutex_destroy(it->second);
        delete it->second;
        g_crit_secs.erase(it);
    }
}

void shim_InitializeSListHead(CpuContext* ctx) {
    const uint64_t head_va = win64_arg(ctx, 0);
    if (head_va) {
        mem_write64(ctx, head_va, 0ULL);
        mem_write64(ctx, head_va + 8, 0ULL);
    }
}

void shim_TlsAlloc(CpuContext* ctx) {
    uint32_t slot = 0;
    {
        std::lock_guard<std::mutex> lock(g_shim_mutex);
        slot = g_next_tls_slot++;
    }
    t_tls_slots[slot] = 0;
    ctx->rax = slot;
}

void shim_TlsGetValue(CpuContext* ctx) {
    const uint32_t slot = static_cast<uint32_t>(win64_arg(ctx, 0));
    auto it = t_tls_slots.find(slot);
    ctx->rax = (it != t_tls_slots.end()) ? it->second : 0ULL;
}

void shim_TlsSetValue(CpuContext* ctx) {
    const uint32_t slot = static_cast<uint32_t>(win64_arg(ctx, 0));
    const uint64_t val = win64_arg(ctx, 1);
    t_tls_slots[slot] = val;
    ctx->rax = 1;
}

void shim_FlsAlloc(CpuContext* ctx) {
    uint32_t slot = 0;
    {
        std::lock_guard<std::mutex> lock(g_shim_mutex);
        slot = g_next_fls_slot++;
    }
    t_tls_slots[0x10000U + slot] = 0;
    ctx->rax = slot;
}

void shim_FlsGetValue(CpuContext* ctx) {
    const uint32_t slot = static_cast<uint32_t>(win64_arg(ctx, 0));
    auto it = t_tls_slots.find(0x10000U + slot);
    ctx->rax = (it != t_tls_slots.end()) ? it->second : 0ULL;
}

void shim_FlsSetValue(CpuContext* ctx) {
    const uint32_t slot = static_cast<uint32_t>(win64_arg(ctx, 0));
    const uint64_t val = win64_arg(ctx, 1);
    t_tls_slots[0x10000U + slot] = val;
    ctx->rax = 1;
}

void shim_EncodeDecodePointer(CpuContext* ctx) {
    ctx->rax = win64_arg(ctx, 0);
}

void shim_IsProcessorFeaturePresent(CpuContext* ctx) {
    const uint32_t feat = static_cast<uint32_t>(win64_arg(ctx, 0));
    ctx->rax = (feat <= 32 && feat != 23) ? 1ULL : 0ULL;
}

void shim_IsDebuggerPresent(CpuContext* ctx) {
    ctx->rax = 0;
}

void shim_GetStartupInfoW(CpuContext* ctx) {
    const uint64_t info_va = win64_arg(ctx, 0);
    if (info_va) {
        std::memset(translate_va(info_va), 0, 104);
        mem_write32(ctx, info_va, 104);
    }
}

void shim_GetCommandLineA(CpuContext* ctx) {
    static const char kCmd[] = "\"007FirstLight.exe\"";
    ctx->rax = reinterpret_cast<uint64_t>(kCmd);
}

void shim_GetCommandLineW(CpuContext* ctx) {
    static const uint16_t kCmdW[] = {'"', '0', '0', '7', 'F', 'i', 'r', 's', 't', 'L', 'i', 'g', 'h', 't', '.', 'e', 'x', 'e', '"', 0};
    ctx->rax = reinterpret_cast<uint64_t>(kCmdW);
}

void shim_GetStdHandle(CpuContext* ctx) {
    ctx->rax = 0x10ULL;
}

void shim_GetFileType(CpuContext* ctx) {
    ctx->rax = 2; // FILE_TYPE_CHAR
}

void shim_GetACP(CpuContext* ctx) {
    ctx->rax = 65001; // UTF-8
}

void shim_GetCPInfo(CpuContext* ctx) {
    const uint64_t cp_va = win64_arg(ctx, 1);
    if (cp_va) {
        std::memset(translate_va(cp_va), 0, 20);
        mem_write32(ctx, cp_va, 1);
    }
    ctx->rax = 1;
}

void shim_WideCharToMultiByte(CpuContext* ctx) {
    const uint64_t src_va = win64_arg(ctx, 2);
    const int src_len = static_cast<int>(win64_arg(ctx, 3));
    const uint64_t dst_va = win64_arg(ctx, 4);
    const int dst_cap = static_cast<int>(win64_arg(ctx, 5));
    if (!src_va) {
        ctx->rax = 0;
        return;
    }
    const std::string s = read_guest_wstr(ctx, src_va, src_len > 0 ? static_cast<size_t>(src_len) : 4096);
    const size_t needed = s.size() + (src_len < 0 ? 1 : 0);
    if (dst_va && dst_cap > 0) {
        const size_t to_copy = std::min<size_t>(s.size(), static_cast<size_t>(dst_cap));
        std::memcpy(translate_va(dst_va), s.data(), to_copy);
        if (src_len < 0 && to_copy < static_cast<size_t>(dst_cap)) {
            mem_write8(ctx, dst_va + to_copy, 0);
        }
    }
    ctx->rax = needed;
}

void shim_MultiByteToWideChar(CpuContext* ctx) {
    const uint64_t src_va = win64_arg(ctx, 2);
    const int src_len = static_cast<int>(win64_arg(ctx, 3));
    const uint64_t dst_va = win64_arg(ctx, 4);
    const int dst_cap = static_cast<int>(win64_arg(ctx, 5));
    if (!src_va) {
        ctx->rax = 0;
        return;
    }
    const std::string s = read_guest_cstr(ctx, src_va, src_len > 0 ? static_cast<size_t>(src_len) : 4096);
    const size_t needed = s.size() + (src_len < 0 ? 1 : 0);
    if (dst_va && dst_cap > 0) {
        const size_t to_copy = std::min<size_t>(s.size(), static_cast<size_t>(dst_cap));
        for (size_t i = 0; i < to_copy; ++i) {
            mem_write16(ctx, dst_va + i * 2, static_cast<uint8_t>(s[i]));
        }
        if (src_len < 0 && to_copy < static_cast<size_t>(dst_cap)) {
            mem_write16(ctx, dst_va + to_copy * 2, 0);
        }
    }
    ctx->rax = needed;
}

// --- Win32 File I/O shims (backed by macOS POSIX I/O) ---

void open_posix_file_common(CpuContext* ctx, const std::string& win_path, uint32_t desired_access, uint32_t creation_disp) {
    const std::string host_path = translate_windows_path(win_path);
    int flags = O_RDONLY;
    const bool want_write = (desired_access & 0x40000000U) != 0; // GENERIC_WRITE
    const bool want_read = (desired_access & 0x80000000U) != 0 || !want_write;
    if (want_write && want_read) flags = O_RDWR;
    else if (want_write) flags = O_WRONLY;

    // CREATE_NEW=1, CREATE_ALWAYS=2, OPEN_EXISTING=3, OPEN_ALWAYS=4, TRUNCATE_EXISTING=5
    if (creation_disp == 1) flags |= O_CREAT | O_EXCL;
    else if (creation_disp == 2) flags |= O_CREAT | O_TRUNC;
    else if (creation_disp == 4) flags |= O_CREAT;
    else if (creation_disp == 5) flags |= O_TRUNC;

    const int fd = ::open(host_path.c_str(), flags, 0644);
    if (fd < 0) {
        std::fprintf(stderr, "[FILE] open failed: win='%s' -> host='%s' (errno=%d, from=0x%llx)\n",
                     win_path.c_str(), host_path.c_str(), errno,
                     static_cast<unsigned long long>(ctx->current_guest_va));
        ctx->last_error = kErrorFileNotFound;
        ctx->rax = kInvalidHandleValue;
        return;
    }
    std::fprintf(stderr, "[FILE] open ok: win='%s' -> host='%s' (fd=%d)\n",
                 win_path.c_str(), host_path.c_str(), fd);
    ctx->last_error = kErrorSuccess;
    WinHandleEntry entry;
    entry.kind = WinHandleEntry::Kind::File;
    entry.fd = fd;
    entry.path = host_path;
    ctx->rax = register_handle(std::move(entry));
}

void shim_CreateFileW(CpuContext* ctx) {
    const std::string path = read_guest_wstr(ctx, win64_arg(ctx, 0));
    const uint32_t access = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint32_t disp = static_cast<uint32_t>(win64_arg(ctx, 4));
    open_posix_file_common(ctx, path, access, disp);
}

void shim_CreateFileA(CpuContext* ctx) {
    const std::string path = read_guest_cstr(ctx, win64_arg(ctx, 0));
    const uint32_t access = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint32_t disp = static_cast<uint32_t>(win64_arg(ctx, 4));
    open_posix_file_common(ctx, path, access, disp);
}

void shim_ReadFile(CpuContext* ctx) {
    const uint64_t h = win64_arg(ctx, 0);
    const uint64_t buf_va = win64_arg(ctx, 1);
    const uint32_t nbytes = static_cast<uint32_t>(win64_arg(ctx, 2));
    const uint64_t read_out_va = win64_arg(ctx, 3);
    WinHandleEntry entry;
    if (!lookup_handle(h, entry) || entry.kind != WinHandleEntry::Kind::File || entry.fd < 0 || !buf_va) {
        ctx->rax = 0;
        return;
    }
    const ssize_t got = ::read(entry.fd, translate_va(buf_va), nbytes);
    if (got < 0) {
        ctx->rax = 0;
        return;
    }
    if (read_out_va) {
        mem_write32(ctx, read_out_va, static_cast<uint32_t>(got));
    }
    ctx->rax = 1;
}

void shim_WriteFile(CpuContext* ctx) {
    const uint64_t h = win64_arg(ctx, 0);
    const uint64_t buf_va = win64_arg(ctx, 1);
    const uint32_t nbytes = static_cast<uint32_t>(win64_arg(ctx, 2));
    const uint64_t written_out_va = win64_arg(ctx, 3);
    WinHandleEntry entry;
    if (!lookup_handle(h, entry) || entry.kind != WinHandleEntry::Kind::File || entry.fd < 0 || !buf_va) {
        if (written_out_va) mem_write32(ctx, written_out_va, nbytes);
        ctx->rax = 1;
        return;
    }
    const ssize_t put = ::write(entry.fd, translate_va(buf_va), nbytes);
    if (put < 0) {
        ctx->rax = 0;
        return;
    }
    if (written_out_va) {
        mem_write32(ctx, written_out_va, static_cast<uint32_t>(put));
    }
    ctx->rax = 1;
}

void shim_SetFilePointer(CpuContext* ctx) {
    const uint64_t h = win64_arg(ctx, 0);
    const int32_t dist_lo = static_cast<int32_t>(win64_arg(ctx, 1));
    const uint64_t dist_hi_va = win64_arg(ctx, 2);
    const uint32_t method = static_cast<uint32_t>(win64_arg(ctx, 3));
    WinHandleEntry entry;
    if (!lookup_handle(h, entry) || entry.kind != WinHandleEntry::Kind::File || entry.fd < 0) {
        ctx->rax = 0xFFFFFFFFULL;
        return;
    }
    int64_t offset = dist_lo;
    if (dist_hi_va) {
        const int32_t hi = static_cast<int32_t>(mem_read32(ctx, dist_hi_va));
        offset = (static_cast<int64_t>(hi) << 32) | static_cast<uint32_t>(dist_lo);
    }
    const int whence = (method == 1) ? SEEK_CUR : (method == 2 ? SEEK_END : SEEK_SET);
    const off_t pos = ::lseek(entry.fd, offset, whence);
    if (pos < 0) {
        ctx->rax = 0xFFFFFFFFULL;
        return;
    }
    if (dist_hi_va) {
        mem_write32(ctx, dist_hi_va, static_cast<uint32_t>(static_cast<uint64_t>(pos) >> 32));
    }
    ctx->rax = static_cast<uint32_t>(pos & 0xFFFFFFFFULL);
}

void shim_SetFilePointerEx(CpuContext* ctx) {
    const uint64_t h = win64_arg(ctx, 0);
    const int64_t dist = static_cast<int64_t>(win64_arg(ctx, 1));
    const uint64_t new_pos_va = win64_arg(ctx, 2);
    const uint32_t method = static_cast<uint32_t>(win64_arg(ctx, 3));
    WinHandleEntry entry;
    if (!lookup_handle(h, entry) || entry.kind != WinHandleEntry::Kind::File || entry.fd < 0) {
        ctx->rax = 0;
        return;
    }
    const int whence = (method == 1) ? SEEK_CUR : (method == 2 ? SEEK_END : SEEK_SET);
    const off_t pos = ::lseek(entry.fd, dist, whence);
    if (pos < 0) {
        ctx->rax = 0;
        return;
    }
    if (new_pos_va) mem_write64(ctx, new_pos_va, static_cast<uint64_t>(pos));
    ctx->rax = 1;
}

void shim_GetFileSizeEx(CpuContext* ctx) {
    const uint64_t h = win64_arg(ctx, 0);
    const uint64_t out_va = win64_arg(ctx, 1);
    WinHandleEntry entry;
    if (!lookup_handle(h, entry) || entry.kind != WinHandleEntry::Kind::File || entry.fd < 0) {
        ctx->rax = 0;
        return;
    }
    struct stat st{};
    if (::fstat(entry.fd, &st) != 0) {
        ctx->rax = 0;
        return;
    }
    if (out_va) mem_write64(ctx, out_va, static_cast<uint64_t>(st.st_size));
    ctx->rax = 1;
}

void shim_GetFileAttributesCommon(CpuContext* ctx, const std::string& win_path) {
    const std::string host = translate_windows_path(win_path);
    struct stat st{};
    if (::stat(host.c_str(), &st) != 0) {
        std::fprintf(stderr, "[FILE] GetFileAttributes('%s' -> '%s') -> NOT_FOUND\n", win_path.c_str(), host.c_str());
        ctx->last_error = kErrorFileNotFound;
        ctx->rax = kInvalidFileAttributes;
        return;
    }
    std::fprintf(stderr, "[FILE] GetFileAttributes('%s' -> '%s') -> OK\n", win_path.c_str(), host.c_str());
    ctx->last_error = kErrorSuccess;
    ctx->rax = S_ISDIR(st.st_mode) ? 0x10ULL : 0x80ULL; // FILE_ATTRIBUTE_DIRECTORY / NORMAL
}

void shim_GetFileAttributesW(CpuContext* ctx) {
    shim_GetFileAttributesCommon(ctx, read_guest_wstr(ctx, win64_arg(ctx, 0)));
}

void shim_GetFileAttributesA(CpuContext* ctx) {
    shim_GetFileAttributesCommon(ctx, read_guest_cstr(ctx, win64_arg(ctx, 0)));
}

void shim_GetFileAttributesExW(CpuContext* ctx) {
    const std::string host = translate_windows_path(read_guest_wstr(ctx, win64_arg(ctx, 0)));
    const uint64_t info_va = win64_arg(ctx, 2);
    struct stat st{};
    if (::stat(host.c_str(), &st) != 0 || !info_va) {
        ctx->last_error = kErrorFileNotFound;
        ctx->rax = 0;
        return;
    }
    std::memset(translate_va(info_va), 0, 36);
    mem_write32(ctx, info_va, S_ISDIR(st.st_mode) ? 0x10U : 0x80U);
    mem_write32(ctx, info_va + 28, static_cast<uint32_t>(static_cast<uint64_t>(st.st_size) >> 32));
    mem_write32(ctx, info_va + 32, static_cast<uint32_t>(st.st_size & 0xFFFFFFFFULL));
    ctx->rax = 1;
}

void shim_GetFileInformationByHandleEx(CpuContext* ctx) {
    const uint64_t h = win64_arg(ctx, 0);
    const uint32_t info_class = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint64_t info_va = win64_arg(ctx, 2);
    const uint32_t buf_sz = static_cast<uint32_t>(win64_arg(ctx, 3));
    WinHandleEntry entry;
    if (!lookup_handle(h, entry) || entry.kind != WinHandleEntry::Kind::File || entry.fd < 0 || !info_va) {
        ctx->rax = 0;
        return;
    }
    struct stat st{};
    if (::fstat(entry.fd, &st) != 0) {
        ctx->rax = 0;
        return;
    }
    std::memset(translate_va(info_va), 0, buf_sz);
    // FileStandardInfo (1): AllocationSize (+0), EndOfFile (+8)
    if (info_class == 1 && buf_sz >= 16) {
        mem_write64(ctx, info_va, static_cast<uint64_t>(st.st_size));
        mem_write64(ctx, info_va + 8, static_cast<uint64_t>(st.st_size));
    }
    ctx->rax = 1;
}

void shim_CloseHandle(CpuContext* ctx) {
    const uint64_t h = win64_arg(ctx, 0);
    WinHandleEntry entry;
    {
        std::lock_guard<std::mutex> lock(g_shim_mutex);
        auto it = g_handles.find(h);
        if (it == g_handles.end()) {
            ctx->rax = 1;
            return;
        }
        entry = std::move(it->second);
        g_handles.erase(it);
    }
    if (entry.kind == WinHandleEntry::Kind::File && entry.fd >= 0) {
        ::close(entry.fd);
    } else if (entry.kind == WinHandleEntry::Kind::Thread && entry.thread && entry.thread->worker.joinable()) {
        entry.thread->worker.detach();
    }
    ctx->rax = 1;
}

// --- Win32 Threading & Synchronization shims ---

void shim_CreateEventCommon(CpuContext* ctx, bool manual_reset, bool initial_state) {
    auto ev = std::make_shared<WinEvent>();
    ev->manual_reset = manual_reset;
    ev->signaled = initial_state;
    WinHandleEntry entry;
    entry.kind = WinHandleEntry::Kind::Event;
    entry.event = std::move(ev);
    ctx->rax = register_handle(std::move(entry));
}

void shim_CreateEventW(CpuContext* ctx) {
    shim_CreateEventCommon(ctx, win64_arg(ctx, 1) != 0, win64_arg(ctx, 2) != 0);
}

void shim_CreateEventA(CpuContext* ctx) {
    shim_CreateEventCommon(ctx, win64_arg(ctx, 1) != 0, win64_arg(ctx, 2) != 0);
}

void shim_SetEvent(CpuContext* ctx) {
    WinHandleEntry entry;
    if (lookup_handle(win64_arg(ctx, 0), entry) && entry.event) {
        {
            std::lock_guard<std::mutex> lock(entry.event->mtx);
            entry.event->signaled = true;
        }
        entry.event->cv.notify_all();
    }
    ctx->rax = 1;
}

void shim_ResetEvent(CpuContext* ctx) {
    WinHandleEntry entry;
    if (lookup_handle(win64_arg(ctx, 0), entry) && entry.event) {
        std::lock_guard<std::mutex> lock(entry.event->mtx);
        entry.event->signaled = false;
    }
    ctx->rax = 1;
}

void shim_CreateThread(CpuContext* ctx) {
    const uint64_t start_va = win64_arg(ctx, 2);
    const uint64_t param = win64_arg(ctx, 3);
    const uint32_t creation_flags = static_cast<uint32_t>(win64_arg(ctx, 4));
    const uint64_t tid_out_va = win64_arg(ctx, 5);

    auto wt = std::make_shared<WinThread>();
    if ((creation_flags & 0x4U) != 0) { // CREATE_SUSPENDED
        wt->suspend_count = 1;
    }
    const uint64_t parent_teb = ctx->teb_addr;
    const uint64_t parent_peb = ctx->peb_addr;
    const bool trace = ctx->trace_calls;
    const size_t budget = ctx->max_call_steps;

    wt->worker = std::thread([wt, start_va, param, parent_teb, parent_peb, trace, budget]() {
        {
            std::unique_lock<std::mutex> lock(wt->mtx);
            wt->cv.wait(lock, [&] { return wt->suspend_count == 0; });
        }
        std::vector<uint8_t> stack(1024 * 1024, 0);
        std::vector<uint8_t> teb(4096, 0);
        std::vector<uint64_t> tls_ptrs(16, 0);
        std::vector<uint8_t> tls_block(4096, 0);
        if (parent_teb) {
            const uint64_t parent_tls_tbl = mem_read64(nullptr, parent_teb + 0x58);
            if (parent_tls_tbl) {
                const uint64_t parent_tls_blk = mem_read64(nullptr, parent_tls_tbl);
                if (parent_tls_blk) {
                    std::memcpy(tls_block.data(), reinterpret_cast<const void*>(static_cast<uintptr_t>(parent_tls_blk)), 4096);
                }
            }
        }
        tls_ptrs[0] = reinterpret_cast<uint64_t>(tls_block.data());
        const uint64_t stack_top = reinterpret_cast<uint64_t>(stack.data() + stack.size() - 0x40);
        const uint64_t stack_base = reinterpret_cast<uint64_t>(stack.data() + stack.size());
        const uint64_t stack_limit = reinterpret_cast<uint64_t>(stack.data());
        const uint64_t teb_va = reinterpret_cast<uint64_t>(teb.data());
        const uint64_t tls_va = reinterpret_cast<uint64_t>(tls_ptrs.data());
        std::memcpy(teb.data() + 0x08, &stack_base, 8);
        std::memcpy(teb.data() + 0x10, &stack_limit, 8);
        std::memcpy(teb.data() + 0x30, &teb_va, 8);
        std::memcpy(teb.data() + 0x58, &tls_va, 8);
        std::memcpy(teb.data() + 0x60, &parent_peb, 8);

        CpuContext tctx{};
        tctx.rsp = stack_top;
        tctx.teb_addr = teb_va;
        tctx.peb_addr = parent_peb;
        tctx.trace_calls = trace;
        tctx.max_call_steps = budget;
        tctx.rcx = param;
        try {
            if (start_va != 0) {
                call_va(&tctx, start_va);
            }
        } catch (const StepBudgetExceeded&) {
        }
        {
            std::lock_guard<std::mutex> lock(wt->mtx);
            wt->done.store(true);
        }
        wt->cv.notify_all();
    });

    WinHandleEntry entry;
    entry.kind = WinHandleEntry::Kind::Thread;
    entry.thread = wt;
    const uint64_t h = register_handle(std::move(entry));
    if (tid_out_va) {
        mem_write32(ctx, tid_out_va, static_cast<uint32_t>(h & 0xFFFFFFFFULL));
    }
    ctx->rax = h;
}

void shim_ResumeThread(CpuContext* ctx) {
    WinHandleEntry entry;
    if (!lookup_handle(win64_arg(ctx, 0), entry) || entry.kind != WinHandleEntry::Kind::Thread || !entry.thread) {
        ctx->rax = 0xFFFFFFFFULL;
        return;
    }
    uint32_t prev = 0;
    {
        std::lock_guard<std::mutex> lock(entry.thread->mtx);
        prev = entry.thread->suspend_count;
        if (entry.thread->suspend_count > 0) {
            --entry.thread->suspend_count;
        }
    }
    if (prev == 1) {
        entry.thread->cv.notify_all();
    }
    ctx->rax = prev;
}

void shim_SuspendThread(CpuContext* ctx) {
    ctx->rax = 0;
}

void shim_WaitForSingleObject(CpuContext* ctx) {
    const uint64_t h = win64_arg(ctx, 0);
    const uint32_t timeout_ms = static_cast<uint32_t>(win64_arg(ctx, 1));
    WinHandleEntry entry;
    if (!lookup_handle(h, entry)) {
        ctx->rax = 0; // WAIT_OBJECT_0
        return;
    }
    if (entry.kind == WinHandleEntry::Kind::Event && entry.event) {
        std::unique_lock<std::mutex> lock(entry.event->mtx);
        if (!entry.event->signaled) {
            if (timeout_ms == 0xFFFFFFFFU) {
                entry.event->cv.wait(lock, [&] { return entry.event->signaled; });
            } else {
                const bool ok = entry.event->cv.wait_for(
                    lock, std::chrono::milliseconds(timeout_ms), [&] { return entry.event->signaled; }
                );
                if (!ok) {
                    ctx->rax = 0x102ULL; // WAIT_TIMEOUT
                    return;
                }
            }
        }
        if (!entry.event->manual_reset) entry.event->signaled = false;
        ctx->rax = 0;
        return;
    }
    if (entry.kind == WinHandleEntry::Kind::Semaphore && entry.sem) {
        std::unique_lock<std::mutex> lock(entry.sem->mtx);
        if (entry.sem->count <= 0) {
            if (timeout_ms == 0xFFFFFFFFU) {
                entry.sem->cv.wait(lock, [&] { return entry.sem->count > 0; });
            } else {
                const bool ok = entry.sem->cv.wait_for(
                    lock, std::chrono::milliseconds(timeout_ms), [&] { return entry.sem->count > 0; }
                );
                if (!ok) {
                    ctx->rax = 0x102ULL; // WAIT_TIMEOUT
                    return;
                }
            }
        }
        entry.sem->count -= 1;
        ctx->rax = 0;
        return;
    }
    if (entry.kind == WinHandleEntry::Kind::Mutex && entry.mutex) {
        const uint64_t me = current_host_tid();
        std::unique_lock<std::mutex> lock(entry.mutex->mtx);
        auto can_acquire = [&] { return entry.mutex->lock_count == 0 || entry.mutex->owner_tid == me; };
        if (!can_acquire()) {
            if (timeout_ms == 0xFFFFFFFFU) {
                entry.mutex->cv.wait(lock, can_acquire);
            } else {
                const bool ok = entry.mutex->cv.wait_for(
                    lock, std::chrono::milliseconds(timeout_ms), can_acquire
                );
                if (!ok) {
                    ctx->rax = 0x102ULL; // WAIT_TIMEOUT
                    return;
                }
            }
        }
        entry.mutex->owner_tid = me;
        entry.mutex->lock_count += 1;
        ctx->rax = 0;
        return;
    }
    if (entry.kind == WinHandleEntry::Kind::Thread && entry.thread) {
        std::unique_lock<std::mutex> lock(entry.thread->mtx);
        if (!entry.thread->done.load()) {
            if (timeout_ms == 0xFFFFFFFFU) {
                entry.thread->cv.wait(lock, [&] { return entry.thread->done.load(); });
            } else {
                const bool ok = entry.thread->cv.wait_for(
                    lock, std::chrono::milliseconds(timeout_ms), [&] { return entry.thread->done.load(); }
                );
                if (!ok) {
                    ctx->rax = 0x102ULL;
                    return;
                }
            }
        }
        if (entry.thread->worker.joinable()) entry.thread->worker.join();
        ctx->rax = 0;
        return;
    }
    ctx->rax = 0;
}

// WaitForMultipleObjects(count, handles, waitAll, timeoutMs), by polling each handle.
// Unlike Windows, a wait-all takes the objects one at a time rather than atomically.
void shim_WaitForMultipleObjects(CpuContext* ctx) {
    constexpr uint32_t kInfinite = 0xFFFFFFFFU;
    constexpr uint64_t kWaitTimeout = 0x102ULL;
    const uint32_t count = static_cast<uint32_t>(win64_arg(ctx, 0));
    const uint64_t handles_va = win64_arg(ctx, 1);
    const bool wait_all = static_cast<uint32_t>(win64_arg(ctx, 2)) != 0;
    const uint32_t timeout_ms = static_cast<uint32_t>(win64_arg(ctx, 3));
    if (count == 0 || count > 64 || !handles_va) {
        ctx->last_error = 87; // ERROR_INVALID_PARAMETER
        ctx->rax = 0xFFFFFFFFULL; // WAIT_FAILED
        return;
    }
    const auto start = std::chrono::steady_clock::now();
    uint64_t taken = 0; // bit per handle already acquired by a wait-all
    const uint64_t all = count == 64 ? ~0ULL : (1ULL << count) - 1;
    for (;;) {
        for (uint32_t i = 0; i < count; ++i) {
            if (taken & (1ULL << i)) continue;
            CpuContext sub = *ctx;
            sub.rcx = mem_read64(ctx, handles_va + i * 8ULL);
            sub.rdx = 0;
            shim_WaitForSingleObject(&sub);
            if (sub.rax != 0) continue;
            if (!wait_all) {
                ctx->rax = i; // WAIT_OBJECT_0 + i
                return;
            }
            taken |= 1ULL << i;
        }
        if (wait_all && taken == all) {
            ctx->rax = 0;
            return;
        }
        if (timeout_ms != kInfinite &&
            std::chrono::steady_clock::now() - start >= std::chrono::milliseconds(timeout_ms)) {
            ctx->rax = kWaitTimeout;
            return;
        }
        std::this_thread::sleep_for(std::chrono::microseconds(200));
    }
}

void shim_Sleep(CpuContext* ctx) {
    const uint32_t ms = static_cast<uint32_t>(win64_arg(ctx, 0));
    if (ms > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(std::min<uint32_t>(ms, 50)));
    } else {
        sched_yield();
    }
}

void shim_SwitchToThread(CpuContext* ctx) {
    sched_yield();
    ctx->rax = 1;
}

// --- Win32 Windowing (USER32.dll -> CAMetalLayer) ---

void shim_RegisterClassExW(CpuContext* ctx) {
    ctx->rax = 0xC001ULL; // Valid non-zero ATOM
}

void shim_CreateWindowExW(CpuContext* ctx) {
    const std::string title = read_guest_wstr(ctx, win64_arg(ctx, 2));
    const int32_t w = static_cast<int32_t>(win64_arg(ctx, 6));
    const int32_t h = static_cast<int32_t>(win64_arg(ctx, 7));
    const uint32_t width = (w > 0 && w <= 8192) ? static_cast<uint32_t>(w) : 1280;
    const uint32_t height = (h > 0 && h <= 8192) ? static_cast<uint32_t>(h) : 720;
    const auto surf = metal4_create_window_surface(width, height, title.c_str());
    ctx->rax = surf.hwnd;
}

void shim_ShowWindow(CpuContext* ctx) { ctx->rax = 1; }
void shim_UpdateWindow(CpuContext* ctx) { ctx->rax = 1; }
void shim_PeekMessageW(CpuContext* ctx) { ctx->rax = 0; }

// --- DirectInput 8 (DINPUT8.dll) ---
// Minimal: creation succeeds, no game controllers are enumerated, and devices
// report nothing pressed. Keyboard and mouse input go through the USER32 shims.
uint64_t create_direct_input_device() {
    static uint64_t dummy = 0;
    std::vector<ShimFunction> vtable(32, [](CpuContext* c) { c->rax = 0; }); // DI_OK
    vtable[9] = [](CpuContext* c) { // GetDeviceState(cbData, lpvData)
        const size_t size = static_cast<size_t>(win64_arg(c, 1));
        const uint64_t data = win64_arg(c, 2);
        if (data && size <= 0x1000) std::memset(translate_va(data), 0, size);
        c->rax = 0;
    };
    vtable[10] = [](CpuContext* c) { // GetDeviceData(cbObject, rgdod, pdwInOut, flags)
        const uint64_t count = win64_arg(c, 3);
        if (count) mem_write32(c, count, 0);
        c->rax = 0;
    };
    return allocate_com_vtable_object(&dummy, vtable, "IDirectInputDevice8");
}

void shim_DirectInput8Create(CpuContext* ctx) {
    const uint64_t pp_out = win64_arg(ctx, 3);
    if (!pp_out) {
        ctx->rax = 0x80070057ULL; // E_INVALIDARG
        return;
    }
    static uint64_t dummy = 0;
    std::vector<ShimFunction> vtable(16, [](CpuContext* c) { c->rax = 0; }); // EnumDevices finds none
    vtable[3] = [](CpuContext* c) { // CreateDevice(rguid, ppDevice, outer)
        const uint64_t pp_device = win64_arg(c, 2);
        if (pp_device) mem_write64(c, pp_device, create_direct_input_device());
        c->rax = pp_device ? 0ULL : 0x80070057ULL;
    };
    mem_write64(ctx, pp_out, allocate_com_vtable_object(&dummy, vtable, "IDirectInput8"));
    ctx->rax = 0;
}
void shim_GetMessageW(CpuContext* ctx) { ctx->rax = 0; }
void shim_TranslateMessage(CpuContext* ctx) { ctx->rax = 1; }
void shim_DispatchMessageW(CpuContext* ctx) { ctx->rax = 0; }
void shim_DefWindowProcW(CpuContext* ctx) { ctx->rax = 0; }

void shim_GetClientRect(CpuContext* ctx) {
    const uint64_t rect_va = win64_arg(ctx, 1);
    if (rect_va) {
        mem_write32(ctx, rect_va + 0, 0);
        mem_write32(ctx, rect_va + 4, 0);
        mem_write32(ctx, rect_va + 8, 1280);
        mem_write32(ctx, rect_va + 12, 720);
    }
    ctx->rax = 1;
}

void shim_AdjustWindowRectEx(CpuContext* ctx) { ctx->rax = 1; }
void shim_SetWindowTextW(CpuContext* ctx) { ctx->rax = 1; }

void shim_GetSystemMetrics(CpuContext* ctx) {
    const int idx = static_cast<int>(win64_arg(ctx, 0));
    if (idx == 0) ctx->rax = 1920;      // SM_CXSCREEN
    else if (idx == 1) ctx->rax = 1080; // SM_CYSCREEN
    else ctx->rax = 0;
}

// --- DirectStorage (DSTORAGE.dll) COM Bridge ---

void dstorage_stub_ok(CpuContext* ctx) { ctx->rax = 0; }

uint64_t create_dstorage_file_com(const std::string& host_path) {
    auto* path_ptr = new std::string(host_path);
    auto get_file_info = [](CpuContext* ctx) {
        auto* p = static_cast<std::string*>(com_self_impl(ctx));
        const uint64_t info_va = win64_arg(ctx, 1);
        struct stat st{};
        if (p && info_va && ::stat(p->c_str(), &st) == 0) {
            std::memset(translate_va(info_va), 0, 52);
            mem_write32(ctx, info_va + 32, static_cast<uint32_t>(static_cast<uint64_t>(st.st_size) >> 32));
            mem_write32(ctx, info_va + 36, static_cast<uint32_t>(st.st_size & 0xFFFFFFFFULL));
            ctx->rax = 0;
            return;
        }
        ctx->rax = 0x80070002ULL;
    };
    std::vector<ShimFunction> vtable(8, &dstorage_stub_ok);
    vtable[4] = get_file_info;
    return allocate_com_vtable_object(path_ptr, vtable);
}

struct DStoragePendingRead {
    std::string host_path;
    uint64_t file_offset = 0;
    uint32_t size_bytes = 0;
    uint64_t dst_va = 0;
};
struct DStorageQueueState {
    std::vector<DStoragePendingRead> pending;
};

uint64_t create_dstorage_queue_com() {
    auto* q = new DStorageQueueState();
    auto enqueue_req = [](CpuContext* ctx) {
        auto* self = static_cast<DStorageQueueState*>(com_self_impl(ctx));
        const uint64_t req_va = win64_arg(ctx, 1);
        if (!self || !req_va) return;
        // DSTORAGE_REQUEST: Source.File.Source (+8), Offset (+16), Size (+24); Destination.Memory.Buffer (+32), Size (+40)
        const uint64_t file_com = mem_read64(ctx, req_va + 8);
        const uint64_t f_off = mem_read64(ctx, req_va + 16);
        const uint32_t f_sz = mem_read32(ctx, req_va + 24);
        const uint64_t dst_buf = mem_read64(ctx, req_va + 32);
        if (file_com && dst_buf && f_sz > 0) {
            auto* path_ptr = reinterpret_cast<std::string*>(static_cast<uintptr_t>(mem_read64(ctx, file_com + 8)));
            if (path_ptr) self->pending.push_back({*path_ptr, f_off, f_sz, dst_buf});
        }
    };
    auto submit = [](CpuContext* ctx) {
        auto* self = static_cast<DStorageQueueState*>(com_self_impl(ctx));
        if (!self) return;
        for (const auto& r : self->pending) {
            int fd = ::open(r.host_path.c_str(), O_RDONLY);
            if (fd >= 0) {
                ::pread(fd, translate_va(r.dst_va), r.size_bytes, static_cast<off_t>(r.file_offset));
                ::close(fd);
            }
        }
        self->pending.clear();
    };
    std::vector<ShimFunction> vtable(14, &dstorage_stub_ok);
    vtable[3] = enqueue_req;
    vtable[7] = submit;
    return allocate_com_vtable_object(q, vtable);
}

void dstorage_factory_open_file(CpuContext* ctx) {
    const std::string host = translate_windows_path(read_guest_wstr(ctx, win64_arg(ctx, 1)));
    const uint64_t pp_file = win64_arg(ctx, 3);
    if (!pp_file) {
        ctx->rax = 0x80070057ULL;
        return;
    }
    if (!std::filesystem::exists(host)) {
        ctx->rax = 0x80070002ULL; // HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)
        return;
    }
    mem_write64(ctx, pp_file, create_dstorage_file_com(host));
    ctx->rax = 0;
}

void dstorage_factory_create_queue(CpuContext* ctx) {
    const uint64_t pp_queue = win64_arg(ctx, 3);
    if (pp_queue) {
        mem_write64(ctx, pp_queue, create_dstorage_queue_com());
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void shim_DStorageGetFactory(CpuContext* ctx) {
    const uint64_t pp_factory = win64_arg(ctx, 1);
    if (!pp_factory) {
        ctx->rax = 0x80070057ULL;
        return;
    }
    auto* dummy = new uint64_t(1);
    std::vector<ShimFunction> vtable(10, &dstorage_stub_ok);
    vtable[3] = &dstorage_factory_create_queue;
    vtable[4] = &dstorage_factory_open_file;
    mem_write64(ctx, pp_factory, allocate_com_vtable_object(dummy, vtable));
    ctx->rax = 0;
}

// --- PhysX (PhysXFoundation_64 / PhysX_64 / PhysXCommon_64 / PhysXCooking_64) shims ---

uint64_t create_physx_object_stub(size_t slots = 128) {
    static std::mutex vt_mutex;
    static std::unordered_map<size_t, uint64_t> shared_vtables;
    uint64_t vt = 0;
    {
        std::lock_guard<std::mutex> lock(vt_mutex);
        auto it = shared_vtables.find(slots);
        if (it == shared_vtables.end()) {
            std::vector<ShimFunction> vtable(slots, [](CpuContext* ctx) { ctx->rax = 0; });
            vt = allocate_com_shared_vtable(vtable, "PxObjectStub");
            shared_vtables[slots] = vt;
        } else {
            vt = it->second;
        }
    }
    return allocate_com_object_with_vtable(reinterpret_cast<void*>(1), vt);
}

uint64_t g_px_foundation = 0;
uint64_t g_px_allocator = 0;
uint64_t g_px_physics = 0;
uint64_t g_px_cooking = 0;

// PxMaterial. Slot numbers are the ones the game calls on the object returned by
// PxPhysics slot 29 (createMaterial).
struct PxMaterialState {
    float static_friction = 0, dynamic_friction = 0, restitution = 0;
    uint16_t friction_combine = 0, restitution_combine = 0; // PxCombineMode::eAVERAGE
};

PxMaterialState* px_material(CpuContext* ctx) {
    return static_cast<PxMaterialState*>(com_self_impl(ctx));
}

void px_return_float(CpuContext* ctx, float value) {
    uint32_t bits = 0;
    std::memcpy(&bits, &value, 4);
    ctx->xmm[0] = {bits, 0, 0, 0};
}

float px_float_arg(CpuContext* ctx, int index) {
    const uint32_t bits = static_cast<uint32_t>(ctx->xmm[index].lo);
    float value = 0.0f;
    std::memcpy(&value, &bits, 4);
    return value;
}

// The game reads PxBase::mConcreteType, a uint16 at offset 8, to tell actors apart.
// That is the slot a shim object keeps its native pointer in, so store the type there.
uint64_t create_physx_actor_stub(uint16_t concrete_type, const char* label) {
    static const uint64_t shared_vt = [&]() {
        std::vector<ShimFunction> vtable(128, [](CpuContext* c) { c->rax = 0; });
        // vtable[4] (+0x20): PxBase::isKindOf(const char* name)
        vtable[4] = [](CpuContext* c) {
            const uint16_t ctype = static_cast<uint16_t>(reinterpret_cast<uintptr_t>(com_self_impl(c)));
            const std::string name = read_guest_cstr(c, win64_arg(c, 1));
            if (name == "PxBase" || name == "PxActor" || name == "PxRigidActor") {
                c->rax = 1;
            } else if (ctype == 5 && (name == "PxRigidBody" || name == "PxRigidDynamic")) {
                c->rax = 1;
            } else if (ctype == 6 && name == "PxRigidStatic") {
                c->rax = 1;
            } else {
                c->rax = 0;
            }
        };
        // getShapes(PxShape** userBuffer, PxU32 bufferSize, PxU32 startIndex)
        vtable[23] = [](CpuContext* c) {
            const uint64_t user_buf = win64_arg(c, 1);
            const uint32_t buf_sz = static_cast<uint32_t>(win64_arg(c, 2));
            if (user_buf && buf_sz > 0) {
                mem_write64(c, user_buf, create_physx_object_stub(128));
                c->rax = 1;
            } else {
                c->rax = 0;
            }
        };
        // getCMassLocalPose returns a PxTransform (quaternion x,y,z,w then position)
        // through a hidden pointer in RDX.
        vtable[27] = [](CpuContext* c) {
            const uint64_t result = win64_arg(c, 1);
            if (result) {
                const float identity[7] = {0, 0, 0, 1, 0, 0, 0};
                std::memcpy(translate_va(result), identity, sizeof(identity));
            }
            c->rax = result;
        };
        return allocate_com_shared_vtable(vtable, "PxActorStub");
    }();
    (void)label;
    return allocate_com_object_with_vtable(reinterpret_cast<void*>(static_cast<uintptr_t>(concrete_type)),
                                           shared_vt);
}

// createMaterial(staticFriction, dynamicFriction, restitution): floats in XMM1-XMM3.
void px_physics_create_material(CpuContext* ctx) {
    static std::mutex mutex;
    static std::vector<std::unique_ptr<PxMaterialState>> materials;
    auto state = std::make_unique<PxMaterialState>();
    state->static_friction = px_float_arg(ctx, 1);
    state->dynamic_friction = px_float_arg(ctx, 2);
    state->restitution = px_float_arg(ctx, 3);

    static const uint64_t shared_vt = [&]() {
        std::vector<ShimFunction> vtable(32, [](CpuContext* c) { c->rax = 0; });
        vtable[7] = [](CpuContext* c) { px_material(c)->dynamic_friction = px_float_arg(c, 1); };
        vtable[8] = [](CpuContext* c) { px_return_float(c, px_material(c)->dynamic_friction); };
        vtable[9] = [](CpuContext* c) { px_material(c)->static_friction = px_float_arg(c, 1); };
        vtable[10] = [](CpuContext* c) { px_return_float(c, px_material(c)->static_friction); };
        vtable[11] = [](CpuContext* c) { px_material(c)->restitution = px_float_arg(c, 1); };
        vtable[12] = [](CpuContext* c) { px_return_float(c, px_material(c)->restitution); };
        vtable[16] = [](CpuContext* c) { px_material(c)->restitution_combine = static_cast<uint16_t>(c->rdx); };
        vtable[17] = [](CpuContext* c) { c->rax = px_material(c)->restitution_combine; };
        vtable[18] = [](CpuContext* c) { px_material(c)->friction_combine = static_cast<uint16_t>(c->rdx); };
        vtable[19] = [](CpuContext* c) { c->rax = px_material(c)->friction_combine; };
        return allocate_com_shared_vtable(vtable, "PxMaterial");
    }();

    std::lock_guard<std::mutex> lock(mutex);
    ctx->rax = allocate_com_object_with_vtable(state.get(), shared_vt);
    materials.push_back(std::move(state));
}

void shim_PxGetAllocator(CpuContext* ctx) {
    if (!g_px_allocator) {
        auto* dummy = new uint64_t(1);
        std::vector<ShimFunction> vtable(8, [](CpuContext* c) { c->rax = 0; });
        // vtable[1] (+0x08): PxAllocatorCallback::allocate(size, typeName, filename, line)
        vtable[1] = [](CpuContext* c) {
            const size_t sz = static_cast<size_t>(win64_arg(c, 1));
            c->rax = alloc_guest_zeroed(sz ? sz : 16);
        };
        g_px_allocator = allocate_com_vtable_object(dummy, vtable, "PxAllocatorCallback");
    }
    ctx->rax = g_px_allocator;
}
void shim_PxCreateFoundation(CpuContext* ctx) {
    if (!g_px_foundation) {
        auto* dummy = new uint64_t(1);
        std::vector<ShimFunction> vtable(32, [](CpuContext* c) { c->rax = 0; });
        // vtable[4] (+0x20): PxFoundation::getAllocatorCallback()
        vtable[4] = &shim_PxGetAllocator;
        g_px_foundation = allocate_com_vtable_object(dummy, vtable, "PxFoundation");
    }
    ctx->rax = g_px_foundation;
}
void shim_PxCreateBasePhysics(CpuContext* ctx) {
    if (!g_px_physics) {
        static struct { float length; float speed; } g_px_tolerances_scale = {1.0f, 10.0f};
        auto* dummy = new uint64_t(1);
        std::vector<ShimFunction> vtable(64, [](CpuContext* c) { c->rax = 0; });
        vtable[2] = [](CpuContext* c) {
            if (!g_px_foundation) g_px_foundation = create_physx_object_stub();
            c->rax = g_px_foundation;
        };
        vtable[4] = [](CpuContext* c) {
            c->rax = reinterpret_cast<uint64_t>(&g_px_tolerances_scale);
        };
        vtable[6] = [](CpuContext* c) {
            static uint64_t s_px_insertion_cb = 0;
            if (!s_px_insertion_cb) s_px_insertion_cb = create_physx_object_stub(64);
            c->rax = s_px_insertion_cb;
        };
        vtable[17] = [](CpuContext* c) {
            static const uint64_t scene_vt = [&]() {
                std::vector<ShimFunction> vt(128, [](CpuContext* sc) { sc->rax = 0; });
                // vtable[4] (+0x20): PxBase::isKindOf(const char* name)
                vt[4] = [](CpuContext* sc) {
                    const std::string name = read_guest_cstr(sc, win64_arg(sc, 1));
                    sc->rax = (name == "PxScene" || name == "PxBase") ? 1ULL : 0ULL;
                };
                // vtable[6] (+0x30): returns sub-object (e.g. TaskManager / PvdSceneClient) with >= 33 slots
                vt[6] = [](CpuContext* sc) {
                    static uint64_t s_scene_sub = 0;
                    if (!s_scene_sub) s_scene_sub = create_physx_object_stub(64);
                    sc->rax = s_scene_sub;
                };
                // vtable[49] (+0x188): PxScene::simulate(elapsedTime, completionTask, ...)
                // Populate completionTask->mTm (+0x10) so PxBaseTask::removeReference doesn't deref null.
                vt[49] = [](CpuContext* sc) {
                    static uint64_t s_px_task_manager = 0;
                    if (!s_px_task_manager) s_px_task_manager = create_physx_object_stub(64);
                    const uint64_t completion_task = win64_arg(sc, 2);
                    if (completion_task && mem_read64(sc, completion_task + 16) == 0) {
                        mem_write64(sc, completion_task + 16, s_px_task_manager);
                    }
                    sc->rax = 0;
                };
                return allocate_com_shared_vtable(vt, "PxScene");
            }();
            c->rax = allocate_com_object_with_vtable(reinterpret_cast<void*>(1), scene_vt);
        };
        // createRigidStatic / createRigidDynamic: placeholder actors that accept
        // configuration and simulate nothing.
        vtable[20] = [](CpuContext* c) { c->rax = create_physx_actor_stub(6, "PxRigidStatic"); };
        vtable[21] = [](CpuContext* c) { c->rax = create_physx_actor_stub(5, "PxRigidDynamic"); };
        vtable[23] = [](CpuContext* c) { c->rax = create_physx_object_stub(128); }; // createShape
        vtable[29] = &px_physics_create_material;
        g_px_physics = allocate_com_vtable_object(dummy, vtable, "PxPhysics");
    }
    ctx->rax = g_px_physics;
}
void shim_PxCreateCooking(CpuContext* ctx) {
    if (!g_px_cooking) g_px_cooking = create_physx_object_stub();
    ctx->rax = g_px_cooking;
}
void shim_PxCreateCollection(CpuContext* ctx) {
    ctx->rax = create_physx_object_stub();
}
void shim_PxMutexGetSize(CpuContext* ctx) { ctx->rax = 64; }
void shim_PxStricmp(CpuContext* ctx) {
    const std::string a = read_guest_cstr(ctx, win64_arg(ctx, 0));
    const std::string b = read_guest_cstr(ctx, win64_arg(ctx, 1));
    ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(::strcasecmp(a.c_str(), b.c_str())));
}
void shim_PxNoopZero(CpuContext* ctx) { ctx->rax = 0; }

// --- Misc KERNEL32 / CRT / D3D12 shims ---

void shim_SetUnhandledExceptionFilter(CpuContext* ctx) { ctx->rax = 0; }

void shim_RtlCaptureContext(CpuContext* ctx) {
    const uint64_t out_va = win64_arg(ctx, 0);
    if (out_va) std::memset(translate_va(out_va), 0, 1232);
}

void shim_RtlLookupFunctionEntry(CpuContext* ctx) { ctx->rax = 0; }

// Host backtrace of the lifted functions on this thread; names encode guest addresses.
void print_guest_backtrace(const char* why) {
    void* frames[32];
    const int count = ::backtrace(frames, 32);
    std::fprintf(stderr, "[backtrace] %s\n", why);
    ::backtrace_symbols_fd(frames, count, 2);
}

// Exceptions are not unwound: execution simply continues after RaiseException, which
// is wrong for a C++ throw (code 0xE06D7363). Report it so it can be traced.
void shim_RaiseException(CpuContext* ctx) {
    std::fprintf(stderr, "[Win32] RaiseException(0x%llx) ignored\n",
                 static_cast<unsigned long long>(win64_arg(ctx, 0) & 0xFFFFFFFFULL));
    if (ctx->trace_calls) print_guest_backtrace("RaiseException");
    ctx->rax = 1;
}

void shim_ExitProcess(CpuContext* ctx) {
    const int exit_code = static_cast<int>(win64_arg(ctx, 0));
    std::fprintf(stderr, "[Win32] ExitProcess(%d) from=0x%llx last_call=0x%llx\n",
                 exit_code,
                 static_cast<unsigned long long>(ctx->current_guest_va),
                 static_cast<unsigned long long>(ctx->last_call_va));
    if (ctx->trace_calls && exit_code != 0) {
        print_guest_backtrace("ExitProcess");
        // RSI holds the rejected chunk when the guest allocator's usage check is what exits.
        const uint64_t mem = ctx->rsi + 0x10;
        std::lock_guard<std::mutex> lock(g_shim_mutex);
        uint64_t owner = 0, owner_size = 0;
        for (const auto& [ptr, size] : g_heap_sizes) {
            const uint64_t start = reinterpret_cast<uint64_t>(ptr);
            if (mem >= start && mem < start + size) { owner = start; owner_size = size; break; }
        }
        std::fprintf(stderr, "[exit] rsi=0x%llx rdi=0x%llx; rsi+0x10 is %s (block 0x%llx, %llu bytes)\n",
                     static_cast<unsigned long long>(ctx->rsi), static_cast<unsigned long long>(ctx->rdi),
                     owner ? "inside a runtime heap block" : "not a runtime heap block",
                     static_cast<unsigned long long>(owner), static_cast<unsigned long long>(owner_size));
        if (ctx->rsi > 0x10000 && ctx->rsi < 0x800000000000ULL) {
            std::fprintf(stderr, "[exit] chunk words: %016llx %016llx %016llx %016llx\n",
                         static_cast<unsigned long long>(mem_read64(ctx, ctx->rsi)),
                         static_cast<unsigned long long>(mem_read64(ctx, ctx->rsi + 8)),
                         static_cast<unsigned long long>(mem_read64(ctx, ctx->rsi + 16)),
                         static_cast<unsigned long long>(mem_read64(ctx, ctx->rsi + 24)));
        }
    }
    std::exit(exit_code);
}

void shim_GetProcAddress(CpuContext* ctx) { ctx->rax = 0; }
void shim_LoadLibraryExW(CpuContext* ctx) { ctx->rax = 0x7FF000000000ULL; }

void create_dxgi_factory(CpuContext* ctx, uint64_t pp_factory) {
    if (!pp_factory) {
        ctx->rax = 0x80070057ULL; // E_INVALIDARG
        return;
    }
    const uint64_t factory_va = metal4_create_dxgi_factory_com();
    mem_write64(ctx, pp_factory, factory_va);
    ctx->rax = factory_va ? 0ULL : 0x80004005ULL;
}

// CreateDXGIFactory/1(riid, ppFactory) and CreateDXGIFactory2(flags, riid, ppFactory)
void shim_CreateDXGIFactory1(CpuContext* ctx) { create_dxgi_factory(ctx, win64_arg(ctx, 1)); }
void shim_CreateDXGIFactory2(CpuContext* ctx) { create_dxgi_factory(ctx, win64_arg(ctx, 2)); }

void shim_D3D12CreateDevice(CpuContext* ctx) {
    const uint64_t pp_device = win64_arg(ctx, 3);
    if (pp_device) {
        const uint64_t obj_va = metal4_create_d3d12_device_com();
        mem_write64(ctx, pp_device, obj_va);
        ctx->rax = obj_va ? 0ULL : 0x80004005ULL;
    } else {
        ctx->rax = 0;
    }
}

void shim_D3D12SerializeVersionedRootSignature(CpuContext* ctx) {
    const uint64_t pp_blob = win64_arg(ctx, 1);
    if (pp_blob) {
        const uint32_t tag[4] = {0x52534947U, 1, 0, 0}; // "RSIG"
        mem_write64(ctx, pp_blob, metal4_create_d3d_blob_com(tag, sizeof(tag)));
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void shim_initterm(CpuContext* ctx) {
    const uint64_t first = win64_arg(ctx, 0);
    const uint64_t last = win64_arg(ctx, 1);
    for (uint64_t p = first; p < last; p += 8) {
        const uint64_t fn = mem_read64(ctx, p);
        if (fn != 0) {
            call_va(ctx, fn);
        }
    }
}

void shim_initterm_e(CpuContext* ctx) {
    const uint64_t first = win64_arg(ctx, 0);
    const uint64_t last = win64_arg(ctx, 1);
    for (uint64_t p = first; p < last; p += 8) {
        const uint64_t fn = mem_read64(ctx, p);
        if (fn != 0) {
            call_va(ctx, fn);
            if (static_cast<int32_t>(ctx->rax) != 0) {
                return;
            }
        }
    }
    ctx->rax = 0;
}

void shim_p_commode(CpuContext* ctx) {
    static int g_commode = 0;
    ctx->rax = reinterpret_cast<uint64_t>(&g_commode);
}

void shim_crt_errno(CpuContext* ctx) {
    static thread_local int t_errno = 0;
    ctx->rax = reinterpret_cast<uint64_t>(&t_errno);
}

void shim_p_fmode(CpuContext* ctx) {
    static int g_fmode = 0;
    ctx->rax = reinterpret_cast<uint64_t>(&g_fmode);
}

void shim_crt_malloc(CpuContext* ctx) {
    ctx->rax = alloc_guest_zeroed(static_cast<size_t>(win64_arg(ctx, 0)));
}

void shim_crt_calloc(CpuContext* ctx) {
    ctx->rax = alloc_guest_zeroed(static_cast<size_t>(win64_arg(ctx, 0) * win64_arg(ctx, 1)));
}

void shim_crt_realloc(CpuContext* ctx) {
    ctx->rax = realloc_guest_zeroed(win64_arg(ctx, 0), static_cast<size_t>(win64_arg(ctx, 1)));
}

void shim_crt_aligned_malloc(CpuContext* ctx) {
    const size_t size = std::max<size_t>(static_cast<size_t>(win64_arg(ctx, 0)), 16);
    size_t align = static_cast<size_t>(win64_arg(ctx, 1));
    if (align < sizeof(void*) || (align & (align - 1)) != 0) {
        align = 16;
    }
    void* ptr = nullptr;
    if (::posix_memalign(&ptr, align, size) == 0 && ptr) {
        std::memset(ptr, 0, size);
        std::lock_guard<std::mutex> lock(g_shim_mutex);
        g_heap_allocations.push_back(ptr);
        g_heap_sizes[ptr] = size;
        ctx->rax = reinterpret_cast<uint64_t>(ptr);
    } else {
        ctx->rax = 0;
    }
}

void shim_strcpy_s(CpuContext* ctx) {
    const uint64_t dst = win64_arg(ctx, 0);
    const size_t cap = static_cast<size_t>(win64_arg(ctx, 1));
    const uint64_t src = win64_arg(ctx, 2);
    if (dst && src && cap > 0) {
        const std::string s = read_guest_cstr(ctx, src, cap - 1);
        std::memcpy(translate_va(dst), s.data(), s.size());
        mem_write8(ctx, dst + s.size(), 0);
    }
    ctx->rax = 0;
}

void shim_CreateSemaphore(CpuContext* ctx) {
    const int32_t init_count = static_cast<int32_t>(win64_arg(ctx, 1));
    const int32_t max_count = std::max<int32_t>(1, static_cast<int32_t>(win64_arg(ctx, 2)));
    auto s = std::make_shared<WinSemaphore>();
    s->count = init_count;
    s->max_count = max_count;
    WinHandleEntry entry;
    entry.kind = WinHandleEntry::Kind::Semaphore;
    entry.sem = std::move(s);
    ctx->rax = register_handle(std::move(entry));
}

void shim_ReleaseSemaphore(CpuContext* ctx) {
    const uint64_t h = win64_arg(ctx, 0);
    const int32_t rel = static_cast<int32_t>(win64_arg(ctx, 1));
    const uint64_t prev_va = win64_arg(ctx, 2);
    WinHandleEntry entry;
    if (!lookup_handle(h, entry) || entry.kind != WinHandleEntry::Kind::Semaphore || !entry.sem || rel <= 0) {
        ctx->rax = 0;
        return;
    }
    {
        std::lock_guard<std::mutex> lock(entry.sem->mtx);
        const int32_t prev = entry.sem->count;
        if (prev + rel > entry.sem->max_count) {
            ctx->rax = 0;
            return;
        }
        entry.sem->count = prev + rel;
        if (prev_va) mem_write32(ctx, prev_va, static_cast<uint32_t>(prev));
    }
    entry.sem->cv.notify_all();
    ctx->rax = 1;
}

void shim_crt_noop_zero(CpuContext* ctx) { ctx->rax = 0; }
void shim_get_wide_winmain_command_line(CpuContext* ctx) { shim_GetCommandLineW(ctx); }

void shim_memset(CpuContext* ctx) {
    const uint64_t dst = win64_arg(ctx, 0);
    const int val = static_cast<int>(win64_arg(ctx, 1) & 0xFF);
    const size_t n = static_cast<size_t>(win64_arg(ctx, 2));
    if (dst && n > 0) std::memset(translate_va(dst), val, n);
    ctx->rax = dst;
}

void shim_memcpy(CpuContext* ctx) {
    const uint64_t dst = win64_arg(ctx, 0);
    const uint64_t src = win64_arg(ctx, 1);
    const size_t n = static_cast<size_t>(win64_arg(ctx, 2));
    if (dst >= 0x140001000ULL && dst < 0x142c00000ULL && n > 0) {
        std::fprintf(stderr, "[BUG shim_memcpy] dst=0x%llx (.text!) src=0x%llx n=%zu\n",
                     (unsigned long long)dst, (unsigned long long)src, n);
    }
    if (dst && src && n > 0) std::memmove(translate_va(dst), translate_va(src), n);
    ctx->rax = dst;
}

void shim_wcsstr(CpuContext* ctx) {
    const uint64_t hay_va = win64_arg(ctx, 0);
    const uint64_t needle_va = win64_arg(ctx, 1);
    if (!hay_va || !needle_va) {
        ctx->rax = 0;
        return;
    }
    const auto* hay = reinterpret_cast<const uint16_t*>(translate_va(hay_va));
    const auto* needle = reinterpret_cast<const uint16_t*>(translate_va(needle_va));
    if (needle[0] == 0) {
        ctx->rax = hay_va;
        return;
    }
    for (size_t i = 0; hay[i] != 0; ++i) {
        size_t j = 0;
        while (needle[j] != 0 && hay[i + j] == needle[j]) ++j;
        if (needle[j] == 0) {
            ctx->rax = hay_va + i * 2;
            return;
        }
    }
    ctx->rax = 0;
}

void shim_GetModuleFileNameA(CpuContext* ctx) {
    const uint64_t buf_va = win64_arg(ctx, 1);
    const size_t max_chars = static_cast<size_t>(win64_arg(ctx, 2));
    const char* exe = game_exe_path().c_str();
    const size_t len = std::strlen(exe);
    if (buf_va && max_chars > 0) {
        const size_t copy_len = std::min(len, max_chars - 1);
        std::memcpy(translate_va(buf_va), exe, copy_len);
        mem_write8(ctx, buf_va + copy_len, 0);
        ctx->rax = copy_len;
        return;
    }
    ctx->rax = 0;
}

void shim_GetModuleFileNameW(CpuContext* ctx) {
    const uint64_t buf_va = win64_arg(ctx, 1);
    const size_t max_chars = static_cast<size_t>(win64_arg(ctx, 2));
    const char* exe = game_exe_path().c_str();
    const size_t len = std::strlen(exe);
    if (buf_va && max_chars > 0) {
        const size_t copy_len = std::min(len, max_chars - 1);
        for (size_t i = 0; i < copy_len; ++i) {
            mem_write16(ctx, buf_va + i * 2, static_cast<uint16_t>(exe[i]));
        }
        mem_write16(ctx, buf_va + copy_len * 2, 0);
        ctx->rax = copy_len;
        return;
    }
    ctx->rax = 0;
}

void shim_CreateMutexW(CpuContext* ctx) {
    ctx->last_error = 0;
    const bool initial_owner = (win64_arg(ctx, 1) != 0);
    auto m = std::make_shared<WinMutex>();
    if (initial_owner) {
        m->owner_tid = current_host_tid();
        m->lock_count = 1;
    }
    WinHandleEntry entry;
    entry.kind = WinHandleEntry::Kind::Mutex;
    entry.mutex = std::move(m);
    ctx->rax = register_handle(std::move(entry));
}

void shim_ReleaseMutex(CpuContext* ctx) {
    WinHandleEntry entry;
    if (!lookup_handle(win64_arg(ctx, 0), entry) || entry.kind != WinHandleEntry::Kind::Mutex || !entry.mutex) {
        ctx->rax = 0;
        return;
    }
    const uint64_t me = current_host_tid();
    bool notify = false;
    {
        std::lock_guard<std::mutex> lock(entry.mutex->mtx);
        if (entry.mutex->owner_tid != me || entry.mutex->lock_count == 0) {
            ctx->rax = 0;
            return;
        }
        entry.mutex->lock_count -= 1;
        if (entry.mutex->lock_count == 0) {
            entry.mutex->owner_tid = 0;
            notify = true;
        }
    }
    if (notify) entry.mutex->cv.notify_one();
    ctx->rax = 1;
}

void shim_FindWindowW(CpuContext* ctx) { ctx->rax = 0; }
void shim_GetCurrentProcess(CpuContext* ctx) { ctx->rax = 0xFFFFFFFFFFFFFFFFULL; }
void shim_TerminateProcess(CpuContext* ctx) {
    const int exit_code = static_cast<int>(win64_arg(ctx, 1));
    std::fprintf(stderr, "[Win32] TerminateProcess(%d)\n", exit_code);
    std::exit(exit_code);
}
void shim_AcquireSRWLock(CpuContext* ctx) {
    const uint64_t lock_va = win64_arg(ctx, 0);
    if (!lock_va) return;
    std::shared_ptr<std::recursive_mutex> lock;
    {
        std::lock_guard<std::mutex> guard(g_shim_mutex);
        auto& entry = g_srw_locks[lock_va];
        if (!entry) entry = std::make_shared<std::recursive_mutex>();
        lock = entry;
    }
    lock->lock();
}
void shim_ReleaseSRWLock(CpuContext* ctx) {
    const uint64_t lock_va = win64_arg(ctx, 0);
    if (!lock_va) return;
    std::shared_ptr<std::recursive_mutex> lock;
    {
        std::lock_guard<std::mutex> guard(g_shim_mutex);
        const auto entry = g_srw_locks.find(lock_va);
        if (entry != g_srw_locks.end()) lock = entry->second;
    }
    if (lock) lock->unlock();
}
void shim_InitializeSRWLock(CpuContext* ctx) {
    const uint64_t lock_va = win64_arg(ctx, 0);
    if (!lock_va) return;
    std::lock_guard<std::mutex> guard(g_shim_mutex);
    auto& lock = g_srw_locks[lock_va];
    if (!lock) lock = std::make_shared<std::recursive_mutex>();
}
void shim_WakeAllConditionVariable(CpuContext*) {}
void shim_GetFileVersionInfoSizeA(CpuContext* ctx) { ctx->rax = 0; }

void shim_GetSystemInfo(CpuContext* ctx) {
    const uint64_t info_va = win64_arg(ctx, 0);
    if (info_va) {
        std::memset(translate_va(info_va), 0, 48);
        mem_write16(ctx, info_va + 0, 9); // PROCESSOR_ARCHITECTURE_AMD64
        mem_write32(ctx, info_va + 4, static_cast<uint32_t>(::getpagesize()));
        mem_write64(ctx, info_va + 8, 0x10000ULL);
        mem_write64(ctx, info_va + 16, 0x7FFFFFFEFFFFULL);
        const uint32_t ncpu = std::max<uint32_t>(1, std::thread::hardware_concurrency());
        mem_write64(ctx, info_va + 24, (1ULL << std::min<uint32_t>(ncpu, 63)) - 1ULL);
        mem_write32(ctx, info_va + 32, ncpu);
        mem_write32(ctx, info_va + 36, 8664);
        mem_write32(ctx, info_va + 40, 65536); // dwAllocationGranularity
    }
}

void shim_GetLogicalProcessorInformation(CpuContext* ctx) {
    const uint64_t out_len_va = win64_arg(ctx, 1);
    if (out_len_va) mem_write32(ctx, out_len_va, 0);
    ctx->last_error = 122;
    ctx->rax = 0;
}

void shim_GetProcessAffinityMask(CpuContext* ctx) {
    const uint64_t proc_va = win64_arg(ctx, 1);
    const uint64_t sys_va = win64_arg(ctx, 2);
    if (proc_va) mem_write64(ctx, proc_va, 0xFFULL);
    if (sys_va) mem_write64(ctx, sys_va, 0xFFULL);
    ctx->rax = 1;
}

void shim_SetProcessAffinityMask(CpuContext* ctx) { ctx->rax = 1; }
void shim_SleepConditionVariableSRW(CpuContext* ctx) { ctx->rax = 1; }
void shim_SetForegroundWindow(CpuContext* ctx) { ctx->rax = 1; }
void shim_DebugBreak(CpuContext*) {}

void shim_wcschr(CpuContext* ctx) {
    const uint64_t s_va = win64_arg(ctx, 0);
    const uint16_t ch = static_cast<uint16_t>(win64_arg(ctx, 1));
    if (!s_va) { ctx->rax = 0; return; }
    const auto* s = reinterpret_cast<const uint16_t*>(translate_va(s_va));
    for (size_t i = 0; ; ++i) {
        if (s[i] == ch) { ctx->rax = s_va + i * 2; return; }
        if (s[i] == 0) break;
    }
    ctx->rax = 0;
}

void shim_acrt_iob_func(CpuContext* ctx) {
    static uint64_t dummy_iob[3][8]{};
    const uint32_t idx = static_cast<uint32_t>(win64_arg(ctx, 0));
    ctx->rax = reinterpret_cast<uint64_t>(dummy_iob[idx < 3 ? idx : 0]);
}

void shim_atoi(CpuContext* ctx) {
    const std::string s = read_guest_cstr(ctx, win64_arg(ctx, 0));
    ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(std::atoi(s.c_str())));
}

void shim_atoll(CpuContext* ctx) {
    const std::string s = read_guest_cstr(ctx, win64_arg(ctx, 0));
    ctx->rax = static_cast<uint64_t>(std::atoll(s.c_str()));
}

void shim_strtol(CpuContext* ctx) {
    const uint64_t s_va = win64_arg(ctx, 0);
    const uint64_t end_va = win64_arg(ctx, 1);
    const int base = static_cast<int>(win64_arg(ctx, 2));
    const char* p = s_va ? reinterpret_cast<const char*>(translate_va(s_va)) : "";
    char* ep = nullptr;
    const long long val = std::strtoll(p, &ep, base);
    if (end_va && s_va && ep) mem_write64(ctx, end_va, s_va + static_cast<uint64_t>(ep - p));
    ctx->rax = static_cast<uint64_t>(val);
}

void shim_strtoul(CpuContext* ctx) {
    const uint64_t s_va = win64_arg(ctx, 0);
    const uint64_t end_va = win64_arg(ctx, 1);
    const int base = static_cast<int>(win64_arg(ctx, 2));
    const char* p = s_va ? reinterpret_cast<const char*>(translate_va(s_va)) : "";
    char* ep = nullptr;
    const unsigned long long val = std::strtoull(p, &ep, base);
    if (end_va && s_va && ep) mem_write64(ctx, end_va, s_va + static_cast<uint64_t>(ep - p));
    ctx->rax = static_cast<uint64_t>(val);
}

void shim_tolower(CpuContext* ctx) { ctx->rax = static_cast<uint64_t>(std::tolower(static_cast<unsigned char>(win64_arg(ctx, 0) & 0xFF))); }
void shim_toupper(CpuContext* ctx) { ctx->rax = static_cast<uint64_t>(std::toupper(static_cast<unsigned char>(win64_arg(ctx, 0) & 0xFF))); }
void shim_isalpha(CpuContext* ctx) { ctx->rax = std::isalpha(static_cast<unsigned char>(win64_arg(ctx, 0) & 0xFF)) ? 1ULL : 0ULL; }
void shim_isdigit(CpuContext* ctx) { ctx->rax = std::isdigit(static_cast<unsigned char>(win64_arg(ctx, 0) & 0xFF)) ? 1ULL : 0ULL; }
void shim_isxdigit(CpuContext* ctx) { ctx->rax = std::isxdigit(static_cast<unsigned char>(win64_arg(ctx, 0) & 0xFF)) ? 1ULL : 0ULL; }
void shim_isalnum(CpuContext* ctx) { ctx->rax = std::isalnum(static_cast<unsigned char>(win64_arg(ctx, 0) & 0xFF)) ? 1ULL : 0ULL; }
void shim_isspace(CpuContext* ctx) { ctx->rax = std::isspace(static_cast<unsigned char>(win64_arg(ctx, 0) & 0xFF)) ? 1ULL : 0ULL; }
void shim_islower(CpuContext* ctx) { ctx->rax = std::islower(static_cast<unsigned char>(win64_arg(ctx, 0) & 0xFF)) ? 1ULL : 0ULL; }
void shim_isupper(CpuContext* ctx) { ctx->rax = std::isupper(static_cast<unsigned char>(win64_arg(ctx, 0) & 0xFF)) ? 1ULL : 0ULL; }

void shim_strlen(CpuContext* ctx) {
    const uint64_t s = win64_arg(ctx, 0);
    ctx->rax = s ? std::strlen(reinterpret_cast<const char*>(translate_va(s))) : 0ULL;
}

void shim_wcslen(CpuContext* ctx) {
    const uint64_t s = win64_arg(ctx, 0);
    if (!s) { ctx->rax = 0; return; }
    const auto* p = reinterpret_cast<const uint16_t*>(translate_va(s));
    size_t n = 0;
    while (p[n] != 0) ++n;
    ctx->rax = n;
}

void shim_strcmp(CpuContext* ctx) {
    const std::string a = read_guest_cstr(ctx, win64_arg(ctx, 0));
    const std::string b = read_guest_cstr(ctx, win64_arg(ctx, 1));
    ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(std::strcmp(a.c_str(), b.c_str())));
}

void shim_strncmp(CpuContext* ctx) {
    const uint64_t a = win64_arg(ctx, 0);
    const uint64_t b = win64_arg(ctx, 1);
    const size_t n = static_cast<size_t>(win64_arg(ctx, 2));
    if (!a || !b || n == 0) { ctx->rax = 0; return; }
    ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(std::strncmp(
        reinterpret_cast<const char*>(translate_va(a)),
        reinterpret_cast<const char*>(translate_va(b)), n)));
}

void shim_stricmp(CpuContext* ctx) {
    const std::string a = read_guest_cstr(ctx, win64_arg(ctx, 0));
    const std::string b = read_guest_cstr(ctx, win64_arg(ctx, 1));
    ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(::strcasecmp(a.c_str(), b.c_str())));
}

void shim_strnicmp(CpuContext* ctx) {
    const uint64_t a = win64_arg(ctx, 0);
    const uint64_t b = win64_arg(ctx, 1);
    const size_t n = static_cast<size_t>(win64_arg(ctx, 2));
    if (!a || !b || n == 0) { ctx->rax = 0; return; }
    ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(::strncasecmp(
        reinterpret_cast<const char*>(translate_va(a)),
        reinterpret_cast<const char*>(translate_va(b)), n)));
}

void shim_wcsicmp(CpuContext* ctx) {
    const std::string a = read_guest_wstr(ctx, win64_arg(ctx, 0));
    const std::string b = read_guest_wstr(ctx, win64_arg(ctx, 1));
    ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(::strcasecmp(a.c_str(), b.c_str())));
}

void shim_wcsnicmp(CpuContext* ctx) {
    const std::string a = read_guest_wstr(ctx, win64_arg(ctx, 0));
    const std::string b = read_guest_wstr(ctx, win64_arg(ctx, 1));
    const size_t n = static_cast<size_t>(win64_arg(ctx, 2));
    ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(::strncasecmp(a.c_str(), b.c_str(), n)));
}

void shim_strcpy(CpuContext* ctx) {
    const uint64_t dst = win64_arg(ctx, 0);
    const uint64_t src = win64_arg(ctx, 1);
    if (dst && src) {
        const std::string s = read_guest_cstr(ctx, src);
        std::memcpy(translate_va(dst), s.data(), s.size() + 1);
    }
    ctx->rax = dst;
}

void shim_strncpy(CpuContext* ctx) {
    const uint64_t dst = win64_arg(ctx, 0);
    const uint64_t src = win64_arg(ctx, 1);
    const size_t n = static_cast<size_t>(win64_arg(ctx, 2));
    if (dst && src && n > 0) {
        std::strncpy(reinterpret_cast<char*>(translate_va(dst)), reinterpret_cast<const char*>(translate_va(src)), n);
    }
    ctx->rax = dst;
}

void shim_strncpy_s(CpuContext* ctx) {
    const uint64_t dst = win64_arg(ctx, 0);
    const size_t cap = static_cast<size_t>(win64_arg(ctx, 1));
    const uint64_t src = win64_arg(ctx, 2);
    const size_t count = static_cast<size_t>(win64_arg(ctx, 3));
    if (dst && src && cap > 0) {
        const size_t lim = std::min(cap - 1, count == static_cast<size_t>(-1) ? cap - 1 : count);
        const std::string s = read_guest_cstr(ctx, src, lim);
        std::memcpy(translate_va(dst), s.data(), s.size());
        mem_write8(ctx, dst + s.size(), 0);
    }
    ctx->rax = 0;
}

void shim_strcat_s(CpuContext* ctx) {
    const uint64_t dst = win64_arg(ctx, 0);
    const size_t cap = static_cast<size_t>(win64_arg(ctx, 1));
    const uint64_t src = win64_arg(ctx, 2);
    if (dst && src && cap > 0) {
        char* d = reinterpret_cast<char*>(translate_va(dst));
        const size_t cur = std::strlen(d);
        if (cur < cap - 1) {
            const std::string s = read_guest_cstr(ctx, src, cap - 1 - cur);
            std::memcpy(d + cur, s.data(), s.size());
            d[cur + s.size()] = '\0';
        }
    }
    ctx->rax = 0;
}

void shim_getcwd(CpuContext* ctx) {
    const uint64_t buf_va = win64_arg(ctx, 0);
    const int max_len = static_cast<int>(win64_arg(ctx, 1));
    const char* retail_dir = game_retail_dir().c_str();
    const size_t len = std::strlen(retail_dir);
    if (buf_va && max_len > 0) {
        const size_t copy_len = std::min<size_t>(len, static_cast<size_t>(max_len - 1));
        std::memcpy(translate_va(buf_va), retail_dir, copy_len);
        mem_write8(ctx, buf_va + copy_len, 0);
        ctx->rax = buf_va;
        return;
    }
    ctx->rax = 0;
}

std::string format_win64_printf(CpuContext* ctx, const std::string& fmt, uint64_t arglist_va) {
    std::string out;
    size_t arg_idx = 0;
    auto next_arg = [&]() -> uint64_t {
        if (!arglist_va) return 0ULL;
        return mem_read64(ctx, arglist_va + (arg_idx++) * 8ULL);
    };
    for (size_t i = 0; i < fmt.size(); ++i) {
        if (fmt[i] != '%' || i + 1 >= fmt.size()) {
            out.push_back(fmt[i]);
            continue;
        }
        ++i;
        if (fmt[i] == '%') {
            out.push_back('%');
            continue;
        }
        std::string spec = "%";
        while (i < fmt.size() && (fmt[i] == '-' || fmt[i] == '+' || fmt[i] == ' ' || fmt[i] == '#' || fmt[i] == '0')) {
            spec.push_back(fmt[i++]);
        }
        if (i < fmt.size() && fmt[i] == '*') {
            spec += std::to_string(static_cast<int>(next_arg()));
            ++i;
        } else {
            while (i < fmt.size() && std::isdigit(static_cast<unsigned char>(fmt[i]))) spec.push_back(fmt[i++]);
        }
        if (i < fmt.size() && fmt[i] == '.') {
            spec.push_back(fmt[i++]);
            if (i < fmt.size() && fmt[i] == '*') {
                spec += std::to_string(static_cast<int>(next_arg()));
                ++i;
            } else {
                while (i < fmt.size() && std::isdigit(static_cast<unsigned char>(fmt[i]))) spec.push_back(fmt[i++]);
            }
        }
        bool is_long = false;
        while (i < fmt.size() && (fmt[i] == 'l' || fmt[i] == 'h' || fmt[i] == 'z' || fmt[i] == 'I')) {
            if (fmt[i] == 'l' || fmt[i] == 'z' || fmt[i] == 'I') is_long = true;
            if (fmt[i] == 'I' && i + 2 < fmt.size() && fmt[i + 1] == '6' && fmt[i + 2] == '4') { i += 3; continue; }
            ++i;
        }
        if (i >= fmt.size()) break;
        const char conv = fmt[i];
        char tmp[128]{};
        if (conv == 's') {
            const uint64_t p = next_arg();
            out += p ? read_guest_cstr(ctx, p) : "(null)";
        } else if (conv == 'S') {
            const uint64_t p = next_arg();
            out += p ? read_guest_wstr(ctx, p) : "(null)";
        } else if (conv == 'c') {
            out.push_back(static_cast<char>(next_arg() & 0xFF));
        } else if (conv == 'd' || conv == 'i') {
            const uint64_t v = next_arg();
            std::snprintf(tmp, sizeof(tmp), (spec + (is_long ? "lld" : "d")).c_str(), is_long ? static_cast<long long>(v) : static_cast<int>(v));
            out += tmp;
        } else if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') {
            const uint64_t v = next_arg();
            std::string f = spec + (is_long ? "ll" : "");
            f.push_back(conv);
            if (is_long) std::snprintf(tmp, sizeof(tmp), f.c_str(), static_cast<unsigned long long>(v));
            else std::snprintf(tmp, sizeof(tmp), f.c_str(), static_cast<unsigned int>(v));
            out += tmp;
        } else if (conv == 'p') {
            std::snprintf(tmp, sizeof(tmp), "0x%llx", static_cast<unsigned long long>(next_arg()));
            out += tmp;
        } else if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G') {
            const uint64_t raw = next_arg();
            double dv = 0.0;
            std::memcpy(&dv, &raw, sizeof(dv));
            std::string f = spec;
            f.push_back(conv);
            std::snprintf(tmp, sizeof(tmp), f.c_str(), dv);
            out += tmp;
        } else {
            out.push_back(conv);
        }
    }
    return out;
}

void shim_stdio_common_vsprintf(CpuContext* ctx) {
    const uint64_t buf_va = win64_arg(ctx, 1);
    const size_t buf_cnt = static_cast<size_t>(win64_arg(ctx, 2));
    const std::string fmt = read_guest_cstr(ctx, win64_arg(ctx, 3));
    const uint64_t arglist = win64_arg(ctx, 5);
    const std::string res = format_win64_printf(ctx, fmt, arglist);
    if (buf_va && buf_cnt > 0) {
        const size_t n = std::min(res.size(), buf_cnt - 1);
        std::memcpy(translate_va(buf_va), res.data(), n);
        mem_write8(ctx, buf_va + n, 0);
    }
    ctx->rax = static_cast<uint64_t>(res.size());
}

void shim_stdio_common_vsnprintf_s(CpuContext* ctx) {
    const uint64_t buf_va = win64_arg(ctx, 1);
    const size_t buf_cnt = static_cast<size_t>(win64_arg(ctx, 2));
    const std::string fmt = read_guest_cstr(ctx, win64_arg(ctx, 4));
    const uint64_t arglist = win64_arg(ctx, 6);
    const std::string res = format_win64_printf(ctx, fmt, arglist);
    if (buf_va && buf_cnt > 0) {
        const size_t n = std::min(res.size(), buf_cnt - 1);
        std::memcpy(translate_va(buf_va), res.data(), n);
        mem_write8(ctx, buf_va + n, 0);
    }
    ctx->rax = static_cast<uint64_t>(res.size());
}

void shim_stdio_common_vswprintf(CpuContext* ctx) {
    const uint64_t buf_va = win64_arg(ctx, 1);
    const size_t buf_cnt = static_cast<size_t>(win64_arg(ctx, 2));
    const std::string fmt = read_guest_wstr(ctx, win64_arg(ctx, 3));
    const uint64_t arglist = win64_arg(ctx, 5);
    const std::string res = format_win64_printf(ctx, fmt, arglist);
    if (buf_va && buf_cnt > 0) {
        const size_t n = std::min(res.size(), buf_cnt - 1);
        for (size_t i = 0; i < n; ++i) mem_write16(ctx, buf_va + i * 2, static_cast<uint8_t>(res[i]));
        mem_write16(ctx, buf_va + n * 2, 0);
    }
    ctx->rax = static_cast<uint64_t>(res.size());
}

void shim_stdio_common_vfprintf(CpuContext* ctx) {
    const std::string fmt = read_guest_cstr(ctx, win64_arg(ctx, 2));
    const uint64_t arglist = win64_arg(ctx, 4);
    const std::string res = format_win64_printf(ctx, fmt, arglist);
    ctx->rax = static_cast<uint64_t>(res.size());
}

void shim_stdio_common_vsscanf(CpuContext* ctx) {
    const uint64_t buf_va = win64_arg(ctx, 1);
    const size_t buf_cnt = static_cast<size_t>(win64_arg(ctx, 2));
    const uint64_t fmt_va = win64_arg(ctx, 3);
    const uint64_t arglist = win64_arg(ctx, 5);
    if (!buf_va || !fmt_va) {
        ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(EOF));
        return;
    }
    const char* raw_buf = reinterpret_cast<const char*>(translate_va(buf_va));
    const size_t max_len = (buf_cnt == static_cast<size_t>(-1)) ? std::strlen(raw_buf) : ::strnlen(raw_buf, buf_cnt);
    const std::string buf(raw_buf, max_len);
    const std::string fmt = read_guest_cstr(ctx, fmt_va);

    size_t pos = 0;
    size_t fi = 0;
    size_t arg_idx = 0;
    int matched = 0;
    while (fi < fmt.size()) {
        if (std::isspace(static_cast<unsigned char>(fmt[fi]))) {
            while (fi < fmt.size() && std::isspace(static_cast<unsigned char>(fmt[fi]))) ++fi;
            while (pos < buf.size() && std::isspace(static_cast<unsigned char>(buf[pos]))) ++pos;
            continue;
        }
        if (fmt[fi] != '%') {
            if (pos >= buf.size() || buf[pos] != fmt[fi]) break;
            ++pos;
            ++fi;
            continue;
        }
        ++fi;
        if (fi < fmt.size() && fmt[fi] == '%') {
            if (pos >= buf.size() || buf[pos] != '%') break;
            ++pos;
            ++fi;
            continue;
        }
        std::string spec = "%";
        bool suppress = false;
        if (fi < fmt.size() && fmt[fi] == '*') {
            suppress = true;
            spec.push_back('*');
            ++fi;
        }
        while (fi < fmt.size() && std::isdigit(static_cast<unsigned char>(fmt[fi]))) {
            spec.push_back(fmt[fi++]);
        }
        bool is_long_long = false;
        if (fi + 2 < fmt.size() && fmt[fi] == 'I' && fmt[fi + 1] == '6' && fmt[fi + 2] == '4') {
            spec += "ll";
            fi += 3;
            is_long_long = true;
        } else if (fi + 1 < fmt.size() && fmt[fi] == 'l' && fmt[fi + 1] == 'l') {
            spec += "ll";
            fi += 2;
            is_long_long = true;
        } else if (fi < fmt.size() && (fmt[fi] == 'h' || fmt[fi] == 'l' || fmt[fi] == 'z' || fmt[fi] == 't' || fmt[fi] == 'j')) {
            spec.push_back(fmt[fi++]);
            if (fi < fmt.size() && fmt[fi] == fmt[fi - 1] && (fmt[fi] == 'h' || fmt[fi] == 'l')) {
                spec.push_back(fmt[fi++]);
            }
        }
        if (fi >= fmt.size()) break;
        const char conv = fmt[fi++];
        spec.push_back(conv);
        if (conv == '[') {
            if (fi < fmt.size() && fmt[fi] == '^') spec.push_back(fmt[fi++]);
            if (fi < fmt.size() && fmt[fi] == ']') spec.push_back(fmt[fi++]);
            while (fi < fmt.size() && fmt[fi] != ']') spec.push_back(fmt[fi++]);
            if (fi < fmt.size() && fmt[fi] == ']') spec.push_back(fmt[fi++]);
        }

        void* out_ptr = nullptr;
        if (!suppress) {
            const uint64_t ptr_va = arglist ? mem_read64(ctx, arglist + arg_idx * 8) : 0;
            ++arg_idx;
            if (!ptr_va) break;
            out_ptr = translate_va(ptr_va);
        }
        if (conv == 'n') {
            if (!suppress && out_ptr) {
                if (is_long_long) *reinterpret_cast<int64_t*>(out_ptr) = static_cast<int64_t>(pos);
                else *reinterpret_cast<int32_t*>(out_ptr) = static_cast<int32_t>(pos);
            }
            continue;
        }
        spec += "%n";
        int consumed = -1;
        const int rc = suppress
            ? std::sscanf(buf.c_str() + pos, spec.c_str(), &consumed)
            : std::sscanf(buf.c_str() + pos, spec.c_str(), out_ptr, &consumed);
        if (rc == EOF && matched == 0 && consumed < 0) {
            ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(EOF));
            return;
        }
        if (consumed < 0) break;
        pos += static_cast<size_t>(consumed);
        if (!suppress) ++matched;
    }
    ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(matched));
}

} // namespace

uint64_t create_win32_event_handle(bool manual_reset, bool initial_state) {
    auto ev = std::make_shared<WinEvent>();
    ev->manual_reset = manual_reset;
    ev->signaled = initial_state;
    WinHandleEntry entry;
    entry.kind = WinHandleEntry::Kind::Event;
    entry.event = std::move(ev);
    return register_handle(std::move(entry));
}

void signal_win32_event_handle(uint64_t handle) {
    if (!handle) return;
    WinHandleEntry entry;
    if (lookup_handle(handle, entry) && entry.event) {
        {
            std::lock_guard<std::mutex> lock(entry.event->mtx);
            entry.event->signaled = true;
        }
        entry.event->cv.notify_all();
    }
}

void register_default_win32_shims() {
    // KERNEL32 core, memory, sync, TLS
    register_shim("KERNEL32.dll", "GetSystemTimeAsFileTime", &shim_GetSystemTimeAsFileTime);
    register_shim("KERNEL32.dll", "GetCurrentProcessId", &shim_GetCurrentProcessId);
    register_shim("KERNEL32.dll", "GetCurrentThreadId", &shim_GetCurrentThreadId);
    register_shim("KERNEL32.dll", "GetTickCount", &shim_GetTickCount64);
    register_shim("KERNEL32.dll", "GetTickCount64", &shim_GetTickCount64);
    register_shim("KERNEL32.dll", "QueryPerformanceCounter", &shim_QueryPerformanceCounter);
    register_shim("KERNEL32.dll", "QueryPerformanceFrequency", &shim_QueryPerformanceFrequency);
    register_shim("KERNEL32.dll", "GetLastError", &shim_GetLastError);
    register_shim("KERNEL32.dll", "SetLastError", &shim_SetLastError);
    register_shim("KERNEL32.dll", "GetModuleHandleA", &shim_GetModuleHandleA);
    register_shim("KERNEL32.dll", "GetModuleHandleW", &shim_GetModuleHandleW);
    register_shim("KERNEL32.dll", "GetModuleHandleExW", &shim_GetModuleHandleW);
    register_shim("KERNEL32.dll", "GetProcessHeap", &shim_GetProcessHeap);
    register_shim("KERNEL32.dll", "HeapAlloc", &shim_HeapAlloc);
    register_shim("KERNEL32.dll", "HeapReAlloc", &shim_HeapReAlloc);
    register_shim("KERNEL32.dll", "HeapFree", &shim_HeapFree);
    register_shim("KERNEL32.dll", "VirtualAlloc", &shim_VirtualAlloc);
    register_shim("KERNEL32.dll", "VirtualFree", &shim_VirtualFree);
    register_shim("KERNEL32.dll", "GetSystemInfo", &shim_GetSystemInfo);
    register_shim("KERNEL32.dll", "GetLogicalProcessorInformation", &shim_GetLogicalProcessorInformation);
    register_shim("KERNEL32.dll", "GetProcessAffinityMask", &shim_GetProcessAffinityMask);
    register_shim("KERNEL32.dll", "SetProcessAffinityMask", &shim_SetProcessAffinityMask);
    register_shim("KERNEL32.dll", "SleepConditionVariableSRW", &shim_SleepConditionVariableSRW);
    register_shim("KERNEL32.dll", "DebugBreak", &shim_DebugBreak);
    register_shim("USER32.dll", "SetForegroundWindow", &shim_SetForegroundWindow);
    register_shim("KERNEL32.dll", "InitializeCriticalSection", &shim_InitializeCriticalSection);
    register_shim("KERNEL32.dll", "InitializeCriticalSectionAndSpinCount", &shim_InitializeCriticalSectionAndSpinCount);
    register_shim("KERNEL32.dll", "InitializeCriticalSectionEx", &shim_InitializeCriticalSectionAndSpinCount);
    register_shim("KERNEL32.dll", "EnterCriticalSection", &shim_EnterCriticalSection);
    register_shim("KERNEL32.dll", "TryEnterCriticalSection", &shim_TryEnterCriticalSection);
    register_shim("KERNEL32.dll", "LeaveCriticalSection", &shim_LeaveCriticalSection);
    register_shim("KERNEL32.dll", "DeleteCriticalSection", &shim_DeleteCriticalSection);
    register_shim("KERNEL32.dll", "InitializeSListHead", &shim_InitializeSListHead);
    register_shim("KERNEL32.dll", "TlsAlloc", &shim_TlsAlloc);
    register_shim("KERNEL32.dll", "TlsGetValue", &shim_TlsGetValue);
    register_shim("KERNEL32.dll", "TlsSetValue", &shim_TlsSetValue);
    register_shim("KERNEL32.dll", "FlsAlloc", &shim_FlsAlloc);
    register_shim("KERNEL32.dll", "FlsGetValue", &shim_FlsGetValue);
    register_shim("KERNEL32.dll", "FlsSetValue", &shim_FlsSetValue);
    register_shim("KERNEL32.dll", "EncodePointer", &shim_EncodeDecodePointer);
    register_shim("KERNEL32.dll", "DecodePointer", &shim_EncodeDecodePointer);
    register_shim("KERNEL32.dll", "IsProcessorFeaturePresent", &shim_IsProcessorFeaturePresent);
    register_shim("KERNEL32.dll", "IsDebuggerPresent", &shim_IsDebuggerPresent);
    register_shim("KERNEL32.dll", "GetStartupInfoW", &shim_GetStartupInfoW);
    register_shim("KERNEL32.dll", "GetCommandLineA", &shim_GetCommandLineA);
    register_shim("KERNEL32.dll", "GetCommandLineW", &shim_GetCommandLineW);
    register_shim("KERNEL32.dll", "GetStdHandle", &shim_GetStdHandle);
    register_shim("KERNEL32.dll", "GetFileType", &shim_GetFileType);
    register_shim("KERNEL32.dll", "GetACP", &shim_GetACP);
    register_shim("KERNEL32.dll", "GetCPInfo", &shim_GetCPInfo);
    register_shim("KERNEL32.dll", "WideCharToMultiByte", &shim_WideCharToMultiByte);
    register_shim("KERNEL32.dll", "MultiByteToWideChar", &shim_MultiByteToWideChar);
    register_shim("KERNEL32.dll", "SetUnhandledExceptionFilter", &shim_SetUnhandledExceptionFilter);
    register_shim("KERNEL32.dll", "RtlCaptureContext", &shim_RtlCaptureContext);
    register_shim("KERNEL32.dll", "RtlLookupFunctionEntry", &shim_RtlLookupFunctionEntry);
    register_shim("KERNEL32.dll", "ExitProcess", &shim_ExitProcess);
    register_shim("KERNEL32.dll", "GetProcAddress", &shim_GetProcAddress);
    register_shim("KERNEL32.dll", "LoadLibraryExW", &shim_LoadLibraryExW);
    register_shim("KERNEL32.dll", "GetModuleFileNameA", &shim_GetModuleFileNameA);
    register_shim("KERNEL32.dll", "GetModuleFileNameW", &shim_GetModuleFileNameW);
    register_shim("KERNEL32.dll", "CreateMutexW", &shim_CreateMutexW);
    register_shim("KERNEL32.dll", "CreateMutexA", &shim_CreateMutexW);
    register_shim("KERNEL32.dll", "ReleaseMutex", &shim_ReleaseMutex);
    register_shim("KERNEL32.dll", "GetCurrentProcess", &shim_GetCurrentProcess);
    register_shim("KERNEL32.dll", "TerminateProcess", &shim_TerminateProcess);
    register_shim("KERNEL32.dll", "InitializeSRWLock", &shim_InitializeSRWLock);
    register_shim("KERNEL32.dll", "AcquireSRWLockExclusive", &shim_AcquireSRWLock);
    register_shim("KERNEL32.dll", "CreateSemaphoreW", &shim_CreateSemaphore);
    register_shim("KERNEL32.dll", "CreateSemaphoreA", &shim_CreateSemaphore);
    register_shim("KERNEL32.dll", "ReleaseSemaphore", &shim_ReleaseSemaphore);
    register_shim("KERNEL32.dll", "ReleaseSRWLockExclusive", &shim_ReleaseSRWLock);
    register_shim("KERNEL32.dll", "AcquireSRWLockShared", &shim_AcquireSRWLock);
    register_shim("KERNEL32.dll", "ReleaseSRWLockShared", &shim_ReleaseSRWLock);
    register_shim("KERNEL32.dll", "WakeAllConditionVariable", &shim_WakeAllConditionVariable);

    // KERNEL32 File I/O
    register_shim("KERNEL32.dll", "CreateFileW", &shim_CreateFileW);
    register_shim("KERNEL32.dll", "CreateFileA", &shim_CreateFileA);
    register_shim("KERNEL32.dll", "ReadFile", &shim_ReadFile);
    register_shim("KERNEL32.dll", "WriteFile", &shim_WriteFile);
    register_shim("KERNEL32.dll", "CloseHandle", &shim_CloseHandle);
    register_shim("KERNEL32.dll", "SetFilePointer", &shim_SetFilePointer);
    register_shim("KERNEL32.dll", "SetFilePointerEx", &shim_SetFilePointerEx);
    register_shim("KERNEL32.dll", "GetFileSizeEx", &shim_GetFileSizeEx);
    register_shim("KERNEL32.dll", "GetFileAttributesW", &shim_GetFileAttributesW);
    register_shim("KERNEL32.dll", "GetFileAttributesA", &shim_GetFileAttributesA);
    register_shim("KERNEL32.dll", "GetFileAttributesExW", &shim_GetFileAttributesExW);
    register_shim("KERNEL32.dll", "GetFileInformationByHandleEx", &shim_GetFileInformationByHandleEx);

    // KERNEL32 Threading & Events
    register_shim("KERNEL32.dll", "CreateThread", &shim_CreateThread);
    register_shim("KERNEL32.dll", "ResumeThread", &shim_ResumeThread);
    register_shim("KERNEL32.dll", "SuspendThread", &shim_SuspendThread);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_beginthreadex", &shim_CreateThread);
    register_shim("ucrtbase.dll", "_beginthreadex", &shim_CreateThread);
    register_shim("msvcrt.dll", "_beginthreadex", &shim_CreateThread);
    register_shim("KERNEL32.dll", "CreateEventW", &shim_CreateEventW);
    register_shim("KERNEL32.dll", "CreateEventA", &shim_CreateEventA);
    register_shim("KERNEL32.dll", "SetEvent", &shim_SetEvent);
    register_shim("KERNEL32.dll", "ResetEvent", &shim_ResetEvent);
    register_shim("KERNEL32.dll", "WaitForSingleObject", &shim_WaitForSingleObject);
    register_shim("KERNEL32.dll", "WaitForSingleObjectEx", &shim_WaitForSingleObject);
    register_shim("KERNEL32.dll", "WaitForMultipleObjects", &shim_WaitForMultipleObjects);
    register_shim("KERNEL32.dll", "WaitForMultipleObjectsEx", &shim_WaitForMultipleObjects);
    register_shim("KERNEL32.dll", "Sleep", &shim_Sleep);
    register_shim("KERNEL32.dll", "SwitchToThread", &shim_SwitchToThread);

    // USER32 windowing -> CAMetalLayer
    register_shim("USER32.dll", "FindWindowW", &shim_FindWindowW);
    register_shim("USER32.dll", "RegisterClassExW", &shim_RegisterClassExW);
    register_shim("USER32.dll", "RegisterClassW", &shim_RegisterClassExW);
    register_shim("USER32.dll", "CreateWindowExW", &shim_CreateWindowExW);
    register_shim("USER32.dll", "ShowWindow", &shim_ShowWindow);
    register_shim("USER32.dll", "UpdateWindow", &shim_UpdateWindow);
    register_shim("DINPUT8.dll", "DirectInput8Create", &shim_DirectInput8Create);
    register_shim("KERNEL32.dll", "RaiseException", &shim_RaiseException);
    register_shim("USER32.dll", "PeekMessageW", &shim_PeekMessageW);
    register_shim("USER32.dll", "GetMessageW", &shim_GetMessageW);
    register_shim("USER32.dll", "TranslateMessage", &shim_TranslateMessage);
    register_shim("USER32.dll", "DispatchMessageW", &shim_DispatchMessageW);
    register_shim("USER32.dll", "DefWindowProcW", &shim_DefWindowProcW);
    register_shim("USER32.dll", "GetClientRect", &shim_GetClientRect);
    register_shim("USER32.dll", "GetWindowRect", &shim_GetClientRect);
    register_shim("USER32.dll", "AdjustWindowRectEx", &shim_AdjustWindowRectEx);
    register_shim("USER32.dll", "SetWindowTextW", &shim_SetWindowTextW);
    register_shim("USER32.dll", "GetSystemMetrics", &shim_GetSystemMetrics);

    register_shim("VERSION.dll", "GetFileVersionInfoSizeA", &shim_GetFileVersionInfoSizeA);

    // CRT / VCRUNTIME
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_initterm", &shim_initterm);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_initterm_e", &shim_initterm_e);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_get_wide_winmain_command_line", &shim_get_wide_winmain_command_line);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_set_invalid_parameter_handler", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_register_thread_local_exe_atexit_callback", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_register_onexit_function", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_set_app_type", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_configure_wide_argv", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_initialize_wide_environment", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_crt_atexit", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_errno", &shim_crt_errno);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "_set_fmode", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "__p__commode", &shim_p_commode);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "__p__fmode", &shim_p_fmode);
    register_shim("api-ms-win-crt-math-l1-1-0.dll", "__setusermatherr", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-locale-l1-1-0.dll", "_configthreadlocale", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-heap-l1-1-0.dll", "_set_new_mode", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-heap-l1-1-0.dll", "malloc", &shim_crt_malloc);
    register_shim("api-ms-win-crt-heap-l1-1-0.dll", "calloc", &shim_crt_calloc);
    register_shim("api-ms-win-crt-heap-l1-1-0.dll", "realloc", &shim_crt_realloc);
    register_shim("api-ms-win-crt-heap-l1-1-0.dll", "free", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-heap-l1-1-0.dll", "_aligned_malloc", &shim_crt_aligned_malloc);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "strcpy_s", &shim_strcpy_s);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "strcpy", &shim_strcpy);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "strncpy", &shim_strncpy);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "strncpy_s", &shim_strncpy_s);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "strcat_s", &shim_strcat_s);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "strlen", &shim_strlen);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "wcslen", &shim_wcslen);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "strcmp", &shim_strcmp);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "strncmp", &shim_strncmp);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "_stricmp", &shim_stricmp);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "_strnicmp", &shim_strnicmp);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "_wcsicmp", &shim_wcsicmp);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "_wcsnicmp", &shim_wcsnicmp);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "tolower", &shim_tolower);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "toupper", &shim_toupper);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "isalpha", &shim_isalpha);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "isdigit", &shim_isdigit);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "isxdigit", &shim_isxdigit);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "isalnum", &shim_isalnum);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "isspace", &shim_isspace);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "iswspace", &shim_isspace);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "islower", &shim_islower);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "isupper", &shim_isupper);

    register_shim("VCRUNTIME140.dll", "memset", &shim_memset);
    register_shim("VCRUNTIME140.dll", "memcpy", &shim_memcpy);
    register_shim("VCRUNTIME140.dll", "memmove", &shim_memcpy);
    register_shim("VCRUNTIME140.dll", "wcsstr", &shim_wcsstr);
    register_shim("VCRUNTIME140.dll", "wcschr", &shim_wcschr);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "__acrt_iob_func", &shim_acrt_iob_func);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "setvbuf", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "fflush", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "_getcwd", &shim_getcwd);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "__stdio_common_vsprintf", &shim_stdio_common_vsprintf);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "__stdio_common_vsprintf_s", &shim_stdio_common_vsprintf);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "__stdio_common_vsnprintf_s", &shim_stdio_common_vsnprintf_s);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "__stdio_common_vswprintf", &shim_stdio_common_vswprintf);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "__stdio_common_vswprintf_s", &shim_stdio_common_vswprintf);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "__stdio_common_vfprintf", &shim_stdio_common_vfprintf);
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "atoi", &shim_atoi);
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "atol", &shim_atoll);
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "atoll", &shim_atoll);
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "strtol", &shim_strtol);
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "_strtoi64", &shim_strtol);
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "strtoul", &shim_strtoul);
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "strtoull", &shim_strtoul);
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "_strtoui64", &shim_strtoul);
    register_shim("api-ms-win-crt-heap-l1-1-0.dll", "_aligned_free", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_initialize_onexit_table", &shim_crt_noop_zero);
    register_shim("VERSION.dll", "GetFileVersionInfoA", &shim_crt_noop_zero);
    register_shim("VERSION.dll", "VerQueryValueA", &shim_crt_noop_zero);
    register_shim("VCRUNTIME140.dll", "_set_purecall_handler", &shim_crt_noop_zero);

    // DirectStorage (Glacier 2 asset streaming)
    register_shim("DSTORAGE.dll", "DStorageGetFactory", &shim_DStorageGetFactory);

    // PhysX (Glacier 2 physics)
    register_shim("PhysXFoundation_64.dll", "PxCreateFoundation", &shim_PxCreateFoundation);
    register_shim("PhysXFoundation_64.dll", "PxGetFoundation", &shim_PxCreateFoundation);
    register_shim("PhysXFoundation_64.dll", "?getInstance@Foundation@shdfnd@physx@@SAAEAV123@XZ", &shim_PxCreateFoundation);
    register_shim("PhysXFoundation_64.dll", "?getAllocator@shdfnd@physx@@YAAEAVPxAllocatorCallback@2@XZ", &shim_PxGetAllocator);
    register_shim("PhysXFoundation_64.dll", "?getSize@MutexImpl@shdfnd@physx@@SAIXZ", &shim_PxMutexGetSize);
    register_shim("PhysXFoundation_64.dll", "??0MutexImpl@shdfnd@physx@@QEAA@XZ", &shim_PxNoopZero);
    register_shim("PhysXFoundation_64.dll", "??1MutexImpl@shdfnd@physx@@QEAA@XZ", &shim_PxNoopZero);
    register_shim("PhysXFoundation_64.dll", "?lock@MutexImpl@shdfnd@physx@@QEAAXXZ", &shim_PxNoopZero);
    register_shim("PhysXFoundation_64.dll", "?unlock@MutexImpl@shdfnd@physx@@QEAAXXZ", &shim_PxNoopZero);
    register_shim("PhysXFoundation_64.dll", "?incRefCount@Foundation@shdfnd@physx@@SAXXZ", &shim_PxNoopZero);
    register_shim("PhysXFoundation_64.dll", "?decRefCount@Foundation@shdfnd@physx@@SAXXZ", &shim_PxNoopZero);
    register_shim("PhysXFoundation_64.dll", "?error@Foundation@shdfnd@physx@@QEAAXW4Enum@PxErrorCode@3@PEBDH1ZZ", &shim_PxNoopZero);
    register_shim("PhysXFoundation_64.dll", "?stricmp@shdfnd@physx@@YAHPEBD0@Z", &shim_PxStricmp);

    register_shim("PhysX_64.dll", "PxCreateBasePhysics", &shim_PxCreateBasePhysics);
    register_shim("PhysX_64.dll", "PxGetPhysics", &shim_PxCreateBasePhysics);
    register_shim("PhysX_64.dll", "PxRegisterHeightFields", &shim_PxNoopZero);
    register_shim("PhysX_64.dll", "PxRegisterArticulations", &shim_PxNoopZero);
    register_shim("PhysX_64.dll", "PxRegisterArticulationsReducedCoordinate", &shim_PxNoopZero);
    register_shim("PhysX_64.dll", "PxRegisterPhysicsSerializers", &shim_PxNoopZero);
    register_shim("PhysX_64.dll", "PxUnregisterPhysicsSerializers", &shim_PxNoopZero);
    register_shim("PhysX_64.dll", "PxAddCollectionToPhysics", &shim_PxNoopZero);

    register_shim("PhysXCommon_64.dll", "?PxCreateCollection@@YAPEAVPxCollection@physx@@XZ", &shim_PxCreateCollection);
    register_shim("PhysXCooking_64.dll", "PxCreateCooking", &shim_PxCreateCooking);

    // D3D12 & DXGI bridged straight to Metal 4 backend
    register_shim("dxgi.dll", "CreateDXGIFactory", &shim_CreateDXGIFactory1);
    register_shim("dxgi.dll", "CreateDXGIFactory1", &shim_CreateDXGIFactory1);
    register_shim("dxgi.dll", "CreateDXGIFactory2", &shim_CreateDXGIFactory2);
    register_shim("d3d12.dll", "D3D12CreateDevice", &shim_D3D12CreateDevice);
    register_shim("d3d12.dll", "Ordinal_101", &shim_D3D12CreateDevice);
    register_shim("d3d12.dll", "D3D12SerializeVersionedRootSignature", &shim_D3D12SerializeVersionedRootSignature);
    register_shim("d3d12.dll", "D3D12SerializeRootSignature", &shim_D3D12SerializeVersionedRootSignature);

    // COM (ole32.dll), Winsock2 (WS2_32.dll), and CRT exit
    register_shim("ole32.dll", "CoInitialize", &shim_crt_noop_zero);
    register_shim("ole32.dll", "CoInitializeEx", &shim_crt_noop_zero);
    register_shim("ole32.dll", "CoUninitialize", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "exit", &shim_ExitProcess);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_exit", &shim_ExitProcess);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_cexit", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_c_exit", &shim_crt_noop_zero);

    register_shim("WS2_32.dll", "Ordinal_115", &shim_crt_noop_zero); // WSAStartup
    register_shim("WS2_32.dll", "Ordinal_116", &shim_crt_noop_zero); // WSACleanup
    register_shim("WS2_32.dll", "Ordinal_111", &shim_crt_noop_zero); // WSAGetLastError
    register_shim("WS2_32.dll", "Ordinal_3", &shim_crt_noop_zero);   // closesocket
    register_shim("WS2_32.dll", "Ordinal_23", [](CpuContext* ctx) { ctx->rax = 1ULL; }); // socket
    register_shim("WS2_32.dll", "Ordinal_57", [](CpuContext* ctx) { // gethostname
        const uint64_t buf = win64_arg(ctx, 0);
        const int cap = static_cast<int>(win64_arg(ctx, 1));
        if (buf && cap > 0) {
            const char* host = "localhost";
            const size_t n = std::min<size_t>(std::strlen(host), static_cast<size_t>(cap - 1));
            std::memcpy(translate_va(buf), host, n);
            mem_write8(ctx, buf + n, 0);
        }
        ctx->rax = 0;
    });
    register_shim("WS2_32.dll", "Ordinal_8", [](CpuContext* ctx) { ctx->rax = __builtin_bswap32(static_cast<uint32_t>(win64_arg(ctx, 0))); });  // htonl
    register_shim("WS2_32.dll", "Ordinal_9", [](CpuContext* ctx) { ctx->rax = __builtin_bswap16(static_cast<uint16_t>(win64_arg(ctx, 0))); });  // htons
    register_shim("WS2_32.dll", "Ordinal_14", [](CpuContext* ctx) { ctx->rax = __builtin_bswap16(static_cast<uint16_t>(win64_arg(ctx, 0))); }); // ntohs
    register_shim("WS2_32.dll", "Ordinal_15", [](CpuContext* ctx) { ctx->rax = __builtin_bswap32(static_cast<uint32_t>(win64_arg(ctx, 0))); }); // ntohl
    register_shim("WS2_32.dll", "Ordinal_52", [](CpuContext* ctx) { // gethostbyname
        static char h_name[] = "localhost";
        static uint8_t ip4[4] = {127, 0, 0, 1};
        static uint64_t addr_list[2] = {reinterpret_cast<uint64_t>(ip4), 0ULL};
        static uint64_t aliases[1] = {0ULL};
        struct WinHostent {
            uint64_t h_name_ptr;
            uint64_t h_aliases_ptr;
            int16_t h_addrtype;
            int16_t h_length;
            uint32_t pad;
            uint64_t h_addr_list_ptr;
        };
        static WinHostent he{
            reinterpret_cast<uint64_t>(h_name),
            reinterpret_cast<uint64_t>(aliases),
            2, // AF_INET
            4,
            0,
            reinterpret_cast<uint64_t>(addr_list),
        };
        ctx->rax = reinterpret_cast<uint64_t>(&he);
    });

    // Additional CRT string/memory/stdio & KERNEL32 directory/module shims
    register_shim("KERNEL32.dll", "GetModuleHandleExA", &shim_GetModuleHandleA);
    register_shim("KERNEL32.dll", "SetCurrentDirectoryW", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("KERNEL32.dll", "SetCurrentDirectoryA", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("VCRUNTIME140.dll", "memcmp", [](CpuContext* ctx) {
        const uint64_t a = win64_arg(ctx, 0), b = win64_arg(ctx, 1);
        const size_t n = static_cast<size_t>(win64_arg(ctx, 2));
        ctx->rax = (a && b && n > 0) ? static_cast<uint64_t>(static_cast<int64_t>(std::memcmp(translate_va(a), translate_va(b), n))) : 0ULL;
    });
    register_shim("VCRUNTIME140.dll", "memchr", [](CpuContext* ctx) {
        const uint64_t s = win64_arg(ctx, 0);
        const int ch = static_cast<int>(win64_arg(ctx, 1) & 0xFF);
        const size_t n = static_cast<size_t>(win64_arg(ctx, 2));
        if (!s || n == 0) { ctx->rax = 0; return; }
        const void* base = translate_va(s);
        const void* hit = std::memchr(base, ch, n);
        ctx->rax = hit ? (s + static_cast<uint64_t>(static_cast<const uint8_t*>(hit) - static_cast<const uint8_t*>(base))) : 0ULL;
    });
    register_shim("VCRUNTIME140.dll", "strchr", [](CpuContext* ctx) {
        const uint64_t s = win64_arg(ctx, 0);
        const int ch = static_cast<int>(win64_arg(ctx, 1) & 0xFF);
        if (!s) { ctx->rax = 0; return; }
        const char* base = reinterpret_cast<const char*>(translate_va(s));
        const char* hit = std::strchr(base, ch);
        ctx->rax = hit ? (s + static_cast<uint64_t>(hit - base)) : 0ULL;
    });
    register_shim("VCRUNTIME140.dll", "strrchr", [](CpuContext* ctx) {
        const uint64_t s = win64_arg(ctx, 0);
        const int ch = static_cast<int>(win64_arg(ctx, 1) & 0xFF);
        if (!s) { ctx->rax = 0; return; }
        const char* base = reinterpret_cast<const char*>(translate_va(s));
        const char* hit = std::strrchr(base, ch);
        ctx->rax = hit ? (s + static_cast<uint64_t>(hit - base)) : 0ULL;
    });
    register_shim("VCRUNTIME140.dll", "strstr", [](CpuContext* ctx) {
        const uint64_t hay = win64_arg(ctx, 0), ned = win64_arg(ctx, 1);
        if (!hay || !ned) { ctx->rax = 0; return; }
        const char* base = reinterpret_cast<const char*>(translate_va(hay));
        const char* hit = std::strstr(base, reinterpret_cast<const char*>(translate_va(ned)));
        ctx->rax = hit ? (hay + static_cast<uint64_t>(hit - base)) : 0ULL;
    });
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "strpbrk", [](CpuContext* ctx) {
        const uint64_t s = win64_arg(ctx, 0), accept = win64_arg(ctx, 1);
        if (!s || !accept) { ctx->rax = 0; return; }
        const char* base = reinterpret_cast<const char*>(translate_va(s));
        const char* hit = std::strpbrk(base, reinterpret_cast<const char*>(translate_va(accept)));
        ctx->rax = hit ? (s + static_cast<uint64_t>(hit - base)) : 0ULL;
    });
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "_memicmp", [](CpuContext* ctx) {
        const uint64_t a = win64_arg(ctx, 0), b = win64_arg(ctx, 1);
        const size_t n = static_cast<size_t>(win64_arg(ctx, 2));
        if (!a || !b || n == 0) { ctx->rax = 0; return; }
        ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(::strncasecmp(
            reinterpret_cast<const char*>(translate_va(a)),
            reinterpret_cast<const char*>(translate_va(b)), n)));
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "fopen", [](CpuContext* ctx) {
        const std::string path = translate_windows_path(read_guest_cstr(ctx, win64_arg(ctx, 0)));
        const std::string mode = read_guest_cstr(ctx, win64_arg(ctx, 1));
        FILE* f = std::fopen(path.c_str(), mode.empty() ? "rb" : mode.c_str());
        ctx->rax = reinterpret_cast<uint64_t>(f);
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "_wfopen", [](CpuContext* ctx) {
        const std::string path = translate_windows_path(read_guest_wstr(ctx, win64_arg(ctx, 0)));
        const std::string mode = read_guest_wstr(ctx, win64_arg(ctx, 1));
        FILE* f = std::fopen(path.c_str(), mode.empty() ? "rb" : mode.c_str());
        ctx->rax = reinterpret_cast<uint64_t>(f);
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "fclose", [](CpuContext* ctx) {
        FILE* f = reinterpret_cast<FILE*>(static_cast<uintptr_t>(win64_arg(ctx, 0)));
        ctx->rax = f ? static_cast<uint64_t>(static_cast<int64_t>(std::fclose(f))) : 0ULL;
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "fread", [](CpuContext* ctx) {
        const uint64_t dst = win64_arg(ctx, 0);
        const size_t sz = static_cast<size_t>(win64_arg(ctx, 1));
        const size_t cnt = static_cast<size_t>(win64_arg(ctx, 2));
        FILE* f = reinterpret_cast<FILE*>(static_cast<uintptr_t>(win64_arg(ctx, 3)));
        ctx->rax = (dst && f) ? static_cast<uint64_t>(std::fread(translate_va(dst), sz, cnt, f)) : 0ULL;
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "fwrite", [](CpuContext* ctx) {
        const uint64_t src = win64_arg(ctx, 0);
        const size_t sz = static_cast<size_t>(win64_arg(ctx, 1));
        const size_t cnt = static_cast<size_t>(win64_arg(ctx, 2));
        FILE* f = reinterpret_cast<FILE*>(static_cast<uintptr_t>(win64_arg(ctx, 3)));
        ctx->rax = (src && f) ? static_cast<uint64_t>(std::fwrite(translate_va(src), sz, cnt, f)) : 0ULL;
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "fseek", [](CpuContext* ctx) {
        FILE* f = reinterpret_cast<FILE*>(static_cast<uintptr_t>(win64_arg(ctx, 0)));
        const long off = static_cast<long>(static_cast<int64_t>(win64_arg(ctx, 1)));
        const int origin = static_cast<int>(win64_arg(ctx, 2));
        ctx->rax = f ? static_cast<uint64_t>(static_cast<int64_t>(std::fseek(f, off, origin))) : 0xFFFFFFFFFFFFFFFFULL;
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "ftell", [](CpuContext* ctx) {
        FILE* f = reinterpret_cast<FILE*>(static_cast<uintptr_t>(win64_arg(ctx, 0)));
        ctx->rax = f ? static_cast<uint64_t>(static_cast<int64_t>(std::ftell(f))) : 0xFFFFFFFFFFFFFFFFULL;
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "fgets", [](CpuContext* ctx) {
        const uint64_t buf = win64_arg(ctx, 0);
        const int n = static_cast<int>(win64_arg(ctx, 1));
        FILE* f = reinterpret_cast<FILE*>(static_cast<uintptr_t>(win64_arg(ctx, 2)));
        if (!buf || n <= 0 || !f) { ctx->rax = 0; return; }
        char* r = std::fgets(reinterpret_cast<char*>(translate_va(buf)), n, f);
        ctx->rax = r ? buf : 0ULL;
    });

    // OS version check, locale, MessageBox logging, and MSVC RTTI helper
    register_shim("KERNEL32.dll", "VerSetConditionMask", [](CpuContext* ctx) { ctx->rax = win64_arg(ctx, 0) | 1ULL; });
    register_shim("KERNEL32.dll", "VerifyVersionInfoA", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("KERNEL32.dll", "VerifyVersionInfoW", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("KERNEL32.dll", "GetUserDefaultUILanguage", [](CpuContext* ctx) { ctx->rax = 0x0409ULL; }); // en-US
    register_shim("USER32.dll", "MessageBoxW", [](CpuContext* ctx) {
        const std::string text = read_guest_wstr(ctx, win64_arg(ctx, 1));
        const std::string caption = read_guest_wstr(ctx, win64_arg(ctx, 2));
        std::fprintf(stderr, "[MessageBoxW] %s: %s\n", caption.c_str(), text.c_str());
        ctx->rax = 1ULL; // IDOK
    });
    register_shim("USER32.dll", "MessageBoxA", [](CpuContext* ctx) {
        const std::string text = read_guest_cstr(ctx, win64_arg(ctx, 1));
        const std::string caption = read_guest_cstr(ctx, win64_arg(ctx, 2));
        std::fprintf(stderr, "[MessageBoxA] %s: %s\n", caption.c_str(), text.c_str());
        ctx->rax = 1ULL; // IDOK
    });
    register_shim("VCRUNTIME140.dll", "__RTCastToVoid", [](CpuContext* ctx) {
        const uint64_t inptr = win64_arg(ctx, 0);
        if (!inptr) { ctx->rax = 0ULL; return; }
        const uint64_t vtable = mem_read64(ctx, inptr);
        const auto& gm = guest_memory_map();
        if (vtable < gm.image_base + 8 || vtable >= gm.image_end) {
            ctx->rax = inptr;
            return;
        }
        const uint64_t col_va = mem_read64(ctx, vtable - 8ULL);
        if (col_va < gm.image_base || col_va + 12ULL > gm.image_end) {
            ctx->rax = inptr;
            return;
        }
        const uint32_t sig = mem_read32(ctx, col_va);
        const uint32_t offset = mem_read32(ctx, col_va + 4ULL);
        const uint32_t cd_offset = mem_read32(ctx, col_va + 8ULL);
        if (sig != 1U) {
            ctx->rax = inptr;
            return;
        }
        uint64_t out = inptr - offset;
        if (cd_offset != 0U) {
            const int32_t disp = static_cast<int32_t>(mem_read32(ctx, inptr - cd_offset));
            out -= static_cast<int64_t>(disp);
        }
        ctx->rax = out;
    });

    // Windowing, input, DPI, monitor, and display shims (USER32 / GDI32 / IMM32 / WTSAPI32 / WINMM)
    register_shim("USER32.dll", "AdjustWindowRect", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("USER32.dll", "ClientToScreen", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("USER32.dll", "ScreenToClient", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("USER32.dll", "ClipCursor", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("USER32.dll", "EnumDisplayDevicesW", [](CpuContext* ctx) { ctx->rax = 0ULL; });
    register_shim("USER32.dll", "GetAsyncKeyState", [](CpuContext* ctx) { ctx->rax = static_cast<uint16_t>(input_get_async_key_state(static_cast<int>(win64_arg(ctx, 0)))); });
    register_shim("USER32.dll", "GetClassInfoExW", [](CpuContext* ctx) { ctx->rax = 0ULL; });
    register_shim("USER32.dll", "GetWindowInfo", [](CpuContext* ctx) {
        const uint64_t p = win64_arg(ctx, 1);
        if (p) { std::memset(translate_va(p), 0, 60); mem_write32(ctx, p, 60); mem_write32(ctx, p + 12, 1280); mem_write32(ctx, p + 16, 720); }
        ctx->rax = 1ULL;
    });
    register_shim("USER32.dll", "GetWindowPlacement", [](CpuContext* ctx) {
        const uint64_t p = win64_arg(ctx, 1);
        if (p) { std::memset(translate_va(p), 0, 44); mem_write32(ctx, p, 44); mem_write32(ctx, p + 8, 1); }
        ctx->rax = 1ULL;
    });
    register_shim("USER32.dll", "InvalidateRect", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("USER32.dll", "IsIconic", [](CpuContext* ctx) { ctx->rax = 0ULL; });
    register_shim("USER32.dll", "LoadIconW", [](CpuContext* ctx) { ctx->rax = 0x1001ULL; });
    register_shim("USER32.dll", "CreateIconIndirect", [](CpuContext* ctx) { ctx->rax = 0x1002ULL; });
    register_shim("USER32.dll", "GetIconInfo", [](CpuContext* ctx) { ctx->rax = 0ULL; });
    register_shim("USER32.dll", "MonitorFromWindow", [](CpuContext* ctx) { ctx->rax = 0x2001ULL; });
    register_shim("USER32.dll", "PostMessageW", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("USER32.dll", "PostQuitMessage", &shim_crt_noop_zero);
    register_shim("USER32.dll", "SetCursor", [](CpuContext* ctx) { ctx->rax = 0x1001ULL; });
    register_shim("USER32.dll", "SetCursorPos", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("USER32.dll", "SetProcessDPIAware", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("USER32.dll", "SetWindowLongA", [](CpuContext* ctx) { ctx->rax = 0ULL; });
    register_shim("USER32.dll", "SetWindowPos", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("USER32.dll", "wsprintfW", [](CpuContext* ctx) { ctx->rax = 0ULL; });
    register_shim("GDI32.dll", "GetStockObject", [](CpuContext* ctx) { ctx->rax = 0x3001ULL; });
    register_shim("IMM32.dll", "ImmAssociateContext", &shim_crt_noop_zero);
    register_shim("WINMM.dll", "timeBeginPeriod", &shim_crt_noop_zero);
    register_shim("WINMM.dll", "timeEndPeriod", &shim_crt_noop_zero);
    register_shim("WTSAPI32.dll", "WTSRegisterSessionNotification", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("WTSAPI32.dll", "WTSUnRegisterSessionNotification", [](CpuContext* ctx) { ctx->rax = 1ULL; });

    // KERNEL32 system info, InitOnce, memory, debug, library loading, and file search
    register_shim("KERNEL32.dll", "InitOnceBeginInitialize", [](CpuContext* ctx) {
        const uint64_t once = win64_arg(ctx, 0), flags = win64_arg(ctx, 1), pending = win64_arg(ctx, 2), out_ctx = win64_arg(ctx, 3);
        const uint64_t cur = once ? mem_read64(ctx, once) : 0ULL;
        const bool already = (cur & 2ULL) != 0;
        if (pending) mem_write32(ctx, pending, (!already && !(flags & 1ULL)) ? 1U : 0U);
        if (out_ctx && already) mem_write64(ctx, out_ctx, cur & ~3ULL);
        ctx->rax = 1ULL;
    });
    register_shim("KERNEL32.dll", "InitOnceComplete", [](CpuContext* ctx) {
        const uint64_t once = win64_arg(ctx, 0), user_ctx = win64_arg(ctx, 2);
        if (once) mem_write64(ctx, once, (user_ctx & ~3ULL) | 2ULL);
        ctx->rax = 1ULL;
    });
    register_shim("KERNEL32.dll", "GlobalMemoryStatusEx", [](CpuContext* ctx) {
        const uint64_t p = win64_arg(ctx, 0);
        if (p) {
            mem_write32(ctx, p + 4, 25); // dwMemoryLoad
            const uint64_t ram = 32ULL * 1024 * 1024 * 1024;
            mem_write64(ctx, p + 8, ram);  // ullTotalPhys
            mem_write64(ctx, p + 16, ram * 3 / 4); // ullAvailPhys
            mem_write64(ctx, p + 24, ram); // ullTotalPageFile
            mem_write64(ctx, p + 32, ram * 3 / 4);
            mem_write64(ctx, p + 40, 0x00007FFFFFFE0000ULL);
            mem_write64(ctx, p + 48, 0x00007FFFFFF00000ULL);
        }
        ctx->rax = 1ULL;
    });
    register_shim("KERNEL32.dll", "LoadLibraryA", &shim_LoadLibraryExW);
    register_shim("KERNEL32.dll", "LoadLibraryW", &shim_LoadLibraryExW);
    register_shim("KERNEL32.dll", "FreeLibrary", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("KERNEL32.dll", "LocalAlloc", [](CpuContext* ctx) { ctx->rax = alloc_guest_zeroed(static_cast<size_t>(win64_arg(ctx, 1))); });
    register_shim("KERNEL32.dll", "LocalFree", &shim_crt_noop_zero);
    register_shim("KERNEL32.dll", "OutputDebugStringA", [](CpuContext* ctx) {
        std::fprintf(stderr, "[Guest] %s\n", read_guest_cstr(ctx, win64_arg(ctx, 0)).c_str());
        ctx->rax = 0;
    });
    register_shim("KERNEL32.dll", "OutputDebugStringW", [](CpuContext* ctx) {
        std::fprintf(stderr, "[Guest] %s\n", read_guest_wstr(ctx, win64_arg(ctx, 0)).c_str());
        ctx->rax = 0;
    });
    register_shim("KERNEL32.dll", "SetErrorMode", &shim_crt_noop_zero);
    register_shim("KERNEL32.dll", "SetThreadPriority", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("KERNEL32.dll", "SleepEx", &shim_Sleep);
    register_shim("KERNEL32.dll", "GetEnvironmentVariableA", [](CpuContext* ctx) {
        const std::string key = read_guest_cstr(ctx, win64_arg(ctx, 0));
        const char* val = std::getenv(key.c_str());
        if (!val) { ctx->last_error = 203; ctx->rax = 0ULL; return; }
        const size_t len = std::strlen(val);
        const uint64_t dst = win64_arg(ctx, 1);
        const size_t cap = static_cast<size_t>(win64_arg(ctx, 2));
        if (dst && cap > len) { std::memcpy(translate_va(dst), val, len + 1); ctx->rax = len; }
        else { ctx->rax = len + 1; }
    });
    register_shim("KERNEL32.dll", "GetFullPathNameW", [](CpuContext* ctx) {
        const std::string p = translate_windows_path(read_guest_wstr(ctx, win64_arg(ctx, 0)));
        const uint32_t cap = static_cast<uint32_t>(win64_arg(ctx, 1));
        const uint64_t dst = win64_arg(ctx, 2);
        if (dst && cap > p.size()) {
            for (size_t i = 0; i < p.size(); ++i) mem_write16(ctx, dst + i * 2, static_cast<uint8_t>(p[i]));
            mem_write16(ctx, dst + p.size() * 2, 0);
            ctx->rax = p.size();
        } else { ctx->rax = p.size() + 1; }
    });
    register_shim("KERNEL32.dll", "GetSystemDirectoryW", [](CpuContext* ctx) { ctx->rax = 0ULL; });
    register_shim("KERNEL32.dll", "CreateDirectoryA", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("KERNEL32.dll", "DeleteFileW", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    struct FindState {
        std::vector<std::filesystem::directory_entry> entries;
        size_t index = 0;
    };
    static std::mutex s_find_mtx;
    static std::unordered_map<uint64_t, FindState> s_find_handles;
    static uint64_t s_next_find_handle = 0x500001ULL;

    struct FindHelpers {
        static bool match_wildcard(const char* pat, const char* str) {
            auto rec = [](auto& self, const char* p, const char* s) -> bool {
                while (*p) {
                    if (*p == '*') {
                        while (*p == '*') ++p;
                        if (!*p) return true;
                        while (*s) {
                            if (self(self, p, s)) return true;
                            ++s;
                        }
                        return false;
                    } else if (*p == '?') {
                        if (!*s) return false;
                        ++p; ++s;
                    } else {
                        if (std::tolower(static_cast<unsigned char>(*p)) != std::tolower(static_cast<unsigned char>(*s))) return false;
                        ++p; ++s;
                    }
                }
                return *s == '\0';
            };
            return rec(rec, pat, str);
        }
        static void fill_find_data(CpuContext* ctx, uint64_t data_va, const std::filesystem::directory_entry& e) {
            std::memset(translate_va(data_va), 0, 592);
            std::error_code ec;
            const bool is_dir = e.is_directory(ec);
            const uint32_t attrs = is_dir ? 0x10U : 0x80U;
            mem_write32(ctx, data_va + 0, attrs);
            if (!is_dir) {
                const uint64_t sz = e.file_size(ec);
                mem_write32(ctx, data_va + 0x1C, static_cast<uint32_t>(sz >> 32));
                mem_write32(ctx, data_va + 0x20, static_cast<uint32_t>(sz & 0xFFFFFFFFULL));
            }
            const std::string name = e.path().filename().string();
            const size_t n = std::min<size_t>(name.size(), 259);
            for (size_t i = 0; i < n; ++i) {
                mem_write16(ctx, data_va + 0x2C + i * 2, static_cast<uint8_t>(name[i]));
            }
            mem_write16(ctx, data_va + 0x2C + n * 2, 0);
        }
    };

    register_shim("KERNEL32.dll", "FindFirstFileW", [](CpuContext* ctx) {
        const std::string raw = read_guest_wstr(ctx, win64_arg(ctx, 0));
        const uint64_t data_va = win64_arg(ctx, 1);
        const std::string host = translate_windows_path(raw);
        std::filesystem::path hp(host);
        std::filesystem::path dir = hp.has_parent_path() ? hp.parent_path() : std::filesystem::path(".");
        std::string pat = hp.filename().string();
        if (pat.empty()) pat = "*";

        FindState fs;
        std::error_code ec;
        if (std::filesystem::is_directory(dir, ec)) {
            for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
                if (FindHelpers::match_wildcard(pat.c_str(), entry.path().filename().string().c_str())) {
                    fs.entries.push_back(entry);
                }
            }
        }
        std::fprintf(stderr, "[FILE] FindFirstFileW('%s' -> dir='%s', pat='%s') -> %zu matches\n",
                     raw.c_str(), dir.c_str(), pat.c_str(), fs.entries.size());
        if (fs.entries.empty() || !data_va) {
            ctx->last_error = kErrorFileNotFound;
            ctx->rax = kInvalidHandleValue;
            return;
        }
        FindHelpers::fill_find_data(ctx, data_va, fs.entries[0]);
        fs.index = 1;
        std::lock_guard<std::mutex> lock(s_find_mtx);
        const uint64_t h = s_next_find_handle++;
        s_find_handles[h] = std::move(fs);
        ctx->last_error = kErrorSuccess;
        ctx->rax = h;
    });
    register_shim("KERNEL32.dll", "FindNextFileW", [](CpuContext* ctx) {
        const uint64_t h = win64_arg(ctx, 0);
        const uint64_t data_va = win64_arg(ctx, 1);
        std::lock_guard<std::mutex> lock(s_find_mtx);
        auto it = s_find_handles.find(h);
        if (it == s_find_handles.end() || it->second.index >= it->second.entries.size() || !data_va) {
            ctx->last_error = 18; // ERROR_NO_MORE_FILES
            ctx->rax = 0ULL;
            return;
        }
        FindHelpers::fill_find_data(ctx, data_va, it->second.entries[it->second.index++]);
        ctx->last_error = kErrorSuccess;
        ctx->rax = 1ULL;
    });
    register_shim("KERNEL32.dll", "FindClose", [](CpuContext* ctx) {
        const uint64_t h = win64_arg(ctx, 0);
        std::lock_guard<std::mutex> lock(s_find_mtx);
        s_find_handles.erase(h);
        ctx->rax = 1ULL;
    });
    register_shim("KERNEL32.dll", "FormatMessageA", &shim_crt_noop_zero);
    register_shim("KERNEL32.dll", "FormatMessageW", &shim_crt_noop_zero);
    register_shim("KERNEL32.dll", "GetLogicalProcessorInformationEx", &shim_GetLogicalProcessorInformation);
    register_shim("KERNEL32.dll", "UnhandledExceptionFilter", &shim_crt_noop_zero);
    register_shim("KERNEL32.dll", "RtlVirtualUnwind", &shim_crt_noop_zero);

    // Registry, Shell, Version, ole32, and Vendor GPU/Controller SDK stubs (skip AMD AGS/NRD/PIX on Apple Silicon)
    register_shim("ADVAPI32.dll", "RegCloseKey", &shim_crt_noop_zero);
    register_shim("ADVAPI32.dll", "RegCreateKeyExA", [](CpuContext* ctx) { ctx->rax = 5ULL; });
    register_shim("ADVAPI32.dll", "RegQueryValueExA", [](CpuContext* ctx) { ctx->rax = 2ULL; });
    register_shim("ADVAPI32.dll", "RegSetValueExA", &shim_crt_noop_zero);
    register_shim("SHELL32.dll", "SHGetFolderPathW", [](CpuContext* ctx) { ctx->rax = 0x80004005ULL; });
    register_shim("SHELL32.dll", "SHGetKnownFolderPath", [](CpuContext* ctx) { ctx->rax = 0x80004005ULL; });
    register_shim("SHLWAPI.dll", "PathAppendW", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("VERSION.dll", "GetFileVersionInfoSizeW", &shim_crt_noop_zero);
    register_shim("VERSION.dll", "GetFileVersionInfoW", &shim_crt_noop_zero);
    register_shim("VERSION.dll", "VerQueryValueW", &shim_crt_noop_zero);
    register_shim("ole32.dll", "CoTaskMemFree", &shim_crt_noop_zero);
    register_shim("amd_ags_x64.dll", "agsGetVersionNumber", &shim_crt_noop_zero);
    register_shim("amd_ags_x64.dll", "agsInitialize", [](CpuContext* ctx) { ctx->rax = 1ULL; }); // AGS_FAILURE -> skip AMD AGS
    register_shim("amd_ags_x64.dll", "agsSetDisplayMode", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("NRD.dll", "CreateInstance", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("NRD.dll", "DestroyInstance", &shim_crt_noop_zero);
    register_shim("WinPixEventRuntime.dll", "PIXEventsReplaceBlock", &shim_crt_noop_zero);
    register_shim("WinPixEventRuntime.dll", "PIXGetThreadInfo", [](CpuContext* ctx) {
        static uint64_t s_pix_thread_info[4] = {};
        ctx->rax = reinterpret_cast<uint64_t>(s_pix_thread_info);
    });
    register_shim("WinPixEventRuntime.dll", "PIXNotifyWakeFromFenceSignal", &shim_crt_noop_zero);
    register_shim("libScePad.dll", "scePadTerminate", &shim_crt_noop_zero);

    // MSVCP140 concurrency + CRT math/string/env
    register_shim("MSVCP140.dll", "_Mtx_lock", &shim_crt_noop_zero);
    register_shim("MSVCP140.dll", "_Mtx_unlock", &shim_crt_noop_zero);
    register_shim("MSVCP140.dll", "_Cnd_broadcast", &shim_crt_noop_zero);
    register_shim("MSVCP140.dll", "_Cnd_wait", &shim_crt_noop_zero);
    register_shim("MSVCP140.dll", "_Thrd_id", &shim_GetCurrentThreadId);
    register_shim("MSVCP140.dll", "_Thrd_yield", &shim_SwitchToThread);
    register_shim("api-ms-win-crt-math-l1-1-0.dll", "sinf", [](CpuContext* ctx) {
        float x = 0.0f; uint32_t b = static_cast<uint32_t>(ctx->xmm[0].lo); std::memcpy(&x, &b, 4);
        float r = std::sin(x); std::memcpy(&b, &r, 4); ctx->xmm[0].lo = b;
    });
    register_shim("api-ms-win-crt-math-l1-1-0.dll", "acosf", [](CpuContext* ctx) {
        float x = 0.0f; uint32_t b = static_cast<uint32_t>(ctx->xmm[0].lo); std::memcpy(&x, &b, 4);
        float r = std::acos(x); std::memcpy(&b, &r, 4); ctx->xmm[0].lo = b;
    });
    register_shim("api-ms-win-crt-math-l1-1-0.dll", "expf", [](CpuContext* ctx) {
        float x = 0.0f; uint32_t b = static_cast<uint32_t>(ctx->xmm[0].lo); std::memcpy(&x, &b, 4);
        float r = std::exp(x); std::memcpy(&b, &r, 4); ctx->xmm[0].lo = b;
    });
    register_shim("api-ms-win-crt-environment-l1-1-0.dll", "getenv", [](CpuContext* ctx) {
        const std::string k = read_guest_cstr(ctx, win64_arg(ctx, 0));
        const char* v = std::getenv(k.c_str());
        ctx->rax = v ? reinterpret_cast<uint64_t>(v) : 0ULL;
    });
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "wcstombs", [](CpuContext* ctx) {
        const uint64_t dst = win64_arg(ctx, 0), src = win64_arg(ctx, 1);
        const size_t max_n = static_cast<size_t>(win64_arg(ctx, 2));
        const std::string s = read_guest_wstr(ctx, src);
        if (dst && max_n > 0) {
            const size_t n = std::min(s.size(), max_n);
            std::memcpy(translate_va(dst), s.data(), n);
            if (n < max_n) mem_write8(ctx, dst + n, 0);
            ctx->rax = n;
        } else { ctx->rax = s.size(); }
    });
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "wcscpy_s", [](CpuContext* ctx) {
        const uint64_t dst = win64_arg(ctx, 0), src = win64_arg(ctx, 2);
        const size_t cap = static_cast<size_t>(win64_arg(ctx, 1));
        if (dst && src && cap > 0) {
            const std::string s = read_guest_wstr(ctx, src, cap - 1);
            for (size_t i = 0; i < s.size(); ++i) mem_write16(ctx, dst + i * 2, static_cast<uint8_t>(s[i]));
            mem_write16(ctx, dst + s.size() * 2, 0);
        }
        ctx->rax = 0ULL;
    });
    register_shim("VCRUNTIME140.dll", "wcsrchr", [](CpuContext* ctx) {
        const uint64_t s_va = win64_arg(ctx, 0);
        const uint16_t ch = static_cast<uint16_t>(win64_arg(ctx, 1));
        if (!s_va) { ctx->rax = 0; return; }
        const auto* s = reinterpret_cast<const uint16_t*>(translate_va(s_va));
        uint64_t last = 0;
        for (size_t i = 0; ; ++i) {
            if (s[i] == ch) last = s_va + i * 2;
            if (s[i] == 0) break;
        }
        ctx->rax = last;
    });

    // Final 32 shims to reach 100% import coverage across all 2,053 lifted functions
    register_shim("CRYPT32.dll", "CertCloseStore", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("CRYPT32.dll", "CertFindCertificateInStore", &shim_crt_noop_zero);
    register_shim("CRYPT32.dll", "CertFreeCertificateContext", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("CRYPT32.dll", "CertGetNameStringW", &shim_crt_noop_zero);
    register_shim("CRYPT32.dll", "CryptMsgClose", [](CpuContext* ctx) { ctx->rax = 1ULL; });
    register_shim("CRYPT32.dll", "CryptMsgGetParam", &shim_crt_noop_zero);
    register_shim("CRYPT32.dll", "CryptQueryObject", &shim_crt_noop_zero);
    register_shim("WINTRUST.dll", "WinVerifyTrust", &shim_crt_noop_zero);
    register_shim("SHELL32.dll", "Ordinal_165", &shim_crt_noop_zero);
    register_shim("WS2_32.dll", "Ordinal_4", &shim_crt_noop_zero);  // connect
    register_shim("WS2_32.dll", "Ordinal_16", &shim_crt_noop_zero); // recv
    register_shim("WS2_32.dll", "Ordinal_19", &shim_crt_noop_zero); // send
    register_shim("WS2_32.dll", "Ordinal_22", &shim_crt_noop_zero); // shutdown
    register_shim("VCRUNTIME140.dll", "__current_exception", &shim_crt_noop_zero);
    register_shim("VCRUNTIME140.dll", "__current_exception_context", &shim_crt_noop_zero);
    register_shim("VCRUNTIME140.dll", "_purecall", &shim_crt_noop_zero);
    register_shim("MSVCP140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@P6AAEAV01@AEAV01@@Z@Z", [](CpuContext* ctx) { ctx->rax = win64_arg(ctx, 0); });
    register_shim("MSVCP140.dll", "?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ", &shim_crt_noop_zero);
    register_shim("MSVCP140.dll", "?_Throw_Cpp_error@std@@YAXH@Z", &shim_crt_noop_zero);
    register_shim("MSVCP140.dll", "?_Xbad_function_call@std@@YAXXZ", &shim_crt_noop_zero);
    register_shim("MSVCP140.dll", "?_Xlength_error@std@@YAXPEBD@Z", &shim_crt_noop_zero);
    register_shim("MSVCP140.dll", "?_Xout_of_range@std@@YAXPEBD@Z", &shim_crt_noop_zero);
    register_shim("MSVCP140.dll", "?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ", [](CpuContext* ctx) { ctx->rax = win64_arg(ctx, 0); });
    register_shim("MSVCP140.dll", "?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z", &shim_crt_noop_zero);
    register_shim("MSVCP140.dll", "?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z", [](CpuContext* ctx) { ctx->rax = win64_arg(ctx, 1) & 0xFFULL; });
    register_shim("MSVCP140.dll", "?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z", [](CpuContext* ctx) { ctx->rax = win64_arg(ctx, 2); });
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "_itoa_s", [](CpuContext* ctx) {
        const int val = static_cast<int>(win64_arg(ctx, 0));
        const uint64_t dst = win64_arg(ctx, 1);
        const size_t cap = static_cast<size_t>(win64_arg(ctx, 2));
        const int radix = static_cast<int>(win64_arg(ctx, 3));
        if (dst && cap > 1) {
            char tmp[64]{};
            if (radix == 16) std::snprintf(tmp, sizeof(tmp), "%x", static_cast<unsigned int>(val));
            else std::snprintf(tmp, sizeof(tmp), "%d", val);
            const size_t n = std::min(std::strlen(tmp), cap - 1);
            std::memcpy(translate_va(dst), tmp, n);
            mem_write8(ctx, dst + n, 0);
        }
        ctx->rax = 0ULL;
    });
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "strtok", [](CpuContext* ctx) {
        static thread_local uint64_t cur_va = 0;
        const uint64_t s_va = win64_arg(ctx, 0);
        const std::string delim = read_guest_cstr(ctx, win64_arg(ctx, 1));
        if (s_va) cur_va = s_va;
        if (!cur_va) { ctx->rax = 0; return; }
        char* p = reinterpret_cast<char*>(translate_va(cur_va));
        while (*p && delim.find(*p) != std::string::npos) { ++p; ++cur_va; }
        if (!*p) { cur_va = 0; ctx->rax = 0; return; }
        const uint64_t tok = cur_va;
        while (*p && delim.find(*p) == std::string::npos) { ++p; ++cur_va; }
        if (*p) { *p = '\0'; ++cur_va; } else { cur_va = 0; }
        ctx->rax = tok;
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "__stdio_common_vsscanf", &shim_stdio_common_vsscanf);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_invoke_watson", &shim_crt_noop_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "abort", &shim_ExitProcess);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "terminate", &shim_ExitProcess);

    extern void register_extended_win32_shims();
    register_extended_win32_shims();
    register_steam_bridge_shims();
}

} // namespace recomp

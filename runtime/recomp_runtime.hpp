#pragma once

#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <string>

namespace recomp {

struct alignas(32) XmmReg {
    uint64_t lo = 0;
    uint64_t hi = 0;
    uint64_t lo2 = 0;
    uint64_t hi2 = 0;
};

struct CpuContext {
    uint64_t rax = 0, rbx = 0, rcx = 0, rdx = 0;
    uint64_t rsi = 0, rdi = 0, rbp = 0, rsp = 0;
    uint64_t r8 = 0, r9 = 0, r10 = 0, r11 = 0;
    uint64_t r12 = 0, r13 = 0, r14 = 0, r15 = 0;
    XmmReg xmm[16]{};

    bool zf = false;
    bool cf = false;
    bool sf = false;
    bool of = false;
    bool pf = false;
    bool df = false;

    uint64_t teb_addr = 0;
    uint64_t peb_addr = 0;
    uint32_t last_error = 0;
    bool trace_calls = false;
    size_t call_steps = 0;
    size_t max_call_steps = 0; // 0 = unlimited
    uint64_t last_call_va = 0;
    uint64_t current_guest_va = 0;
};

using GuestFunction = void (*)(CpuContext*);
using ShimFunction = void (*)(CpuContext*);

inline constexpr uint64_t kShimBaseVA = 0x1F0000000ULL;
inline constexpr uint64_t kShimEndVA  = 0x1F1000000ULL;

// Guest PE memory translation state (populated by pe_loader).
struct GuestMemoryMap {
    uint64_t image_base = 0;
    uint64_t image_end = 0;
    uint8_t* host_image = nullptr;
};

GuestMemoryMap& guest_memory_map();

inline uint8_t* translate_va(uint64_t va) {
    const auto& m = guest_memory_map();
    if (va >= m.image_base && va < m.image_end && m.host_image != nullptr) {
        return m.host_image + (va - m.image_base);
    }
    return reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(va));
}

inline uint8_t mem_read8(CpuContext*, uint64_t va) {
    return *translate_va(va);
}
inline uint16_t mem_read16(CpuContext*, uint64_t va) {
    uint16_t v{};
    std::memcpy(&v, translate_va(va), sizeof(v));
    return v;
}
inline uint32_t mem_read32(CpuContext*, uint64_t va) {
    uint32_t v{};
    std::memcpy(&v, translate_va(va), sizeof(v));
    return v;
}
inline uint64_t mem_read64(CpuContext*, uint64_t va) {
    uint64_t v{};
    std::memcpy(&v, translate_va(va), sizeof(v));
    return v;
}

inline void mem_write8(CpuContext*, uint64_t va, uint8_t v) {
    *translate_va(va) = v;
}
inline void mem_write16(CpuContext*, uint64_t va, uint16_t v) {
    std::memcpy(translate_va(va), &v, sizeof(v));
}
inline void mem_write32(CpuContext*, uint64_t va, uint32_t v) {
    std::memcpy(translate_va(va), &v, sizeof(v));
}
inline void mem_write64(CpuContext*, uint64_t va, uint64_t v) {
    std::memcpy(translate_va(va), &v, sizeof(v));
}

inline uint64_t mem_read_sized(CpuContext* ctx, uint64_t va, int sz) {
    switch (sz) {
    case 1: return mem_read8(ctx, va);
    case 2: return mem_read16(ctx, va);
    case 4: return mem_read32(ctx, va);
    default: return mem_read64(ctx, va);
    }
}

inline void mem_write_sized(CpuContext* ctx, uint64_t va, uint64_t v, int sz) {
    switch (sz) {
    case 1: mem_write8(ctx, va, static_cast<uint8_t>(v)); break;
    case 2: mem_write16(ctx, va, static_cast<uint16_t>(v)); break;
    case 4: mem_write32(ctx, va, static_cast<uint32_t>(v)); break;
    default: mem_write64(ctx, va, v); break;
    }
}

inline uint64_t width_mask(int sz) {
    switch (sz) {
    case 1: return 0xFFULL;
    case 2: return 0xFFFFULL;
    case 4: return 0xFFFFFFFFULL;
    default: return 0xFFFFFFFFFFFFFFFFULL;
    }
}

inline uint64_t sign_bit(int sz) {
    switch (sz) {
    case 1: return 0x80ULL;
    case 2: return 0x8000ULL;
    case 4: return 0x80000000ULL;
    default: return 0x8000000000000000ULL;
    }
}

inline uint64_t alu_add(CpuContext* ctx, uint64_t a, uint64_t b, int sz) {
    const uint64_t mask = width_mask(sz);
    const uint64_t sbit = sign_bit(sz);
    a &= mask;
    b &= mask;
    const uint64_t r = (a + b) & mask;
    ctx->zf = (r == 0);
    ctx->sf = ((r & sbit) != 0);
    ctx->cf = (r < a);
    ctx->of = (((~(a ^ b) & (a ^ r)) & sbit) != 0);
    ctx->pf = (__builtin_parity(static_cast<unsigned int>(r & 0xFF)) == 0);
    return r;
}

inline uint64_t alu_sub(CpuContext* ctx, uint64_t a, uint64_t b, int sz) {
    const uint64_t mask = width_mask(sz);
    const uint64_t sbit = sign_bit(sz);
    a &= mask;
    b &= mask;
    const uint64_t r = (a - b) & mask;
    ctx->zf = (r == 0);
    ctx->sf = ((r & sbit) != 0);
    ctx->cf = (a < b);
    ctx->of = ((((a ^ b) & (a ^ r)) & sbit) != 0);
    ctx->pf = (__builtin_parity(static_cast<unsigned int>(r & 0xFF)) == 0);
    return r;
}

inline uint64_t alu_shl(CpuContext* ctx, uint64_t a, uint64_t count, int sz) {
    const uint64_t mask = width_mask(sz);
    const uint64_t sbit = sign_bit(sz);
    const unsigned int c = static_cast<unsigned int>(count & (sz == 8 ? 63U : 31U));
    a &= mask;
    if (c == 0) return a;
    const unsigned int bits = static_cast<unsigned int>(sz * 8);
    ctx->cf = ((a >> (bits - c)) & 1ULL) != 0;
    const uint64_t r = (a << c) & mask;
    ctx->zf = (r == 0);
    ctx->sf = ((r & sbit) != 0);
    ctx->of = (((r & sbit) != 0) != ctx->cf);
    return r;
}

inline uint64_t alu_shr(CpuContext* ctx, uint64_t a, uint64_t count, int sz) {
    const uint64_t mask = width_mask(sz);
    const uint64_t sbit = sign_bit(sz);
    const unsigned int c = static_cast<unsigned int>(count & (sz == 8 ? 63U : 31U));
    a &= mask;
    if (c == 0) return a;
    ctx->cf = ((a >> (c - 1)) & 1ULL) != 0;
    const uint64_t r = a >> c;
    ctx->zf = (r == 0);
    ctx->sf = ((r & sbit) != 0);
    ctx->of = ((a & sbit) != 0);
    return r;
}

inline uint64_t alu_sar(CpuContext* ctx, uint64_t a, uint64_t count, int sz) {
    const uint64_t mask = width_mask(sz);
    const uint64_t sbit = sign_bit(sz);
    const unsigned int c = static_cast<unsigned int>(count & (sz == 8 ? 63U : 31U));
    a &= mask;
    if (c == 0) return a;
    ctx->cf = ((a >> (c - 1)) & 1ULL) != 0;
    int64_t signed_a = 0;
    if (sz == 1) signed_a = static_cast<int8_t>(a);
    else if (sz == 2) signed_a = static_cast<int16_t>(a);
    else if (sz == 4) signed_a = static_cast<int32_t>(a);
    else signed_a = static_cast<int64_t>(a);
    const uint64_t r = static_cast<uint64_t>(signed_a >> c) & mask;
    ctx->zf = (r == 0);
    ctx->sf = ((r & sbit) != 0);
    ctx->of = false;
    return r;
}

inline uint64_t alu_imul(CpuContext* ctx, uint64_t a, uint64_t b, int sz) {
    const uint64_t mask = width_mask(sz);
    const uint64_t sbit = sign_bit(sz);
    const auto sx = [sz](uint64_t v) -> int64_t {
        if (sz == 1) return static_cast<int8_t>(v);
        if (sz == 2) return static_cast<int16_t>(v);
        if (sz == 4) return static_cast<int32_t>(v);
        return static_cast<int64_t>(v);
    };
    const __int128 prod = static_cast<__int128>(sx(a)) * static_cast<__int128>(sx(b));
    const uint64_t r = static_cast<uint64_t>(prod) & mask;
    const __int128 trunc_sx = static_cast<__int128>(sx(r));
    ctx->cf = (trunc_sx != prod);
    ctx->of = ctx->cf;
    ctx->zf = (r == 0);
    ctx->sf = ((r & sbit) != 0);
    return r;
}

inline void atomic_cmpxchg(CpuContext* ctx, uint64_t ea, uint64_t desired, int sz) {
    uint8_t* ptr = translate_va(ea);
    if (sz == 8) {
        auto* atom = reinterpret_cast<std::atomic<uint64_t>*>(ptr);
        uint64_t expected = ctx->rax;
        const bool ok = atom->compare_exchange_strong(expected, desired);
        ctx->zf = ok;
        if (!ok) ctx->rax = expected;
    } else if (sz == 4) {
        auto* atom = reinterpret_cast<std::atomic<uint32_t>*>(ptr);
        uint32_t expected = static_cast<uint32_t>(ctx->rax);
        const bool ok = atom->compare_exchange_strong(expected, static_cast<uint32_t>(desired));
        ctx->zf = ok;
        if (!ok) ctx->rax = expected;
    } else if (sz == 2) {
        uint16_t cur = mem_read16(ctx, ea);
        const uint16_t acc = static_cast<uint16_t>(ctx->rax);
        (void)alu_sub(ctx, acc, cur, 2);
        if (ctx->zf) mem_write16(ctx, ea, static_cast<uint16_t>(desired));
        else ctx->rax = (ctx->rax & ~0xFFFFULL) | cur;
    } else {
        uint8_t cur = mem_read8(ctx, ea);
        const uint8_t acc = static_cast<uint8_t>(ctx->rax);
        (void)alu_sub(ctx, acc, cur, 1);
        if (ctx->zf) mem_write8(ctx, ea, static_cast<uint8_t>(desired));
        else ctx->rax = (ctx->rax & ~0xFFULL) | cur;
    }
}

inline uint64_t pack_flags(const CpuContext* ctx) {
    uint64_t f = 0x202ULL;
    if (ctx->cf) f |= (1ULL << 0);
    if (ctx->pf) f |= (1ULL << 2);
    if (ctx->zf) f |= (1ULL << 6);
    if (ctx->sf) f |= (1ULL << 7);
    if (ctx->df) f |= (1ULL << 10);
    if (ctx->of) f |= (1ULL << 11);
    return f;
}

inline void unpack_flags(CpuContext* ctx, uint64_t f) {
    ctx->cf = (f & (1ULL << 0)) != 0;
    ctx->pf = (f & (1ULL << 2)) != 0;
    ctx->zf = (f & (1ULL << 6)) != 0;
    ctx->sf = (f & (1ULL << 7)) != 0;
    ctx->df = (f & (1ULL << 10)) != 0;
    ctx->of = (f & (1ULL << 11)) != 0;
}

inline void exec_cpuid(CpuContext* ctx) {
    const uint32_t leaf = static_cast<uint32_t>(ctx->rax);
    if (leaf == 0) {
        ctx->rax = 0x16ULL;
        ctx->rbx = 0x756E6547ULL; // "Genu"
        ctx->rdx = 0x49656E69ULL; // "ineI"
        ctx->rcx = 0x6C65746EULL; // "ntel"
    } else if (leaf == 1) {
        ctx->rax = 0x000A0650ULL;
        ctx->rbx = 0x00100800ULL;
        ctx->rcx = 0x7FFAFBBFULL; // SSE3..AVX..AESNI..POPCNT..OSXSAVE
        ctx->rdx = 0xBFEBFBFFULL; // SSE/SSE2/CMOV/FXSR
    } else if (leaf == 7) {
        ctx->rax = 0;
        ctx->rbx = 0x000029C7ULL; // AVX2/BMI1/BMI2
        ctx->rcx = 0;
        ctx->rdx = 0;
    } else {
        ctx->rax = 0x80000008ULL;
        ctx->rbx = 0;
        ctx->rcx = 0;
        ctx->rdx = 0;
    }
}

inline void exec_xgetbv(CpuContext* ctx) {
    const uint32_t xcr = static_cast<uint32_t>(ctx->rcx);
    if (xcr == 0) {
        // Report x87 (bit 0) | SSE (bit 1) | AVX (bit 2) enabled in XCR0.
        ctx->rax = 0x7ULL;
        ctx->rdx = 0ULL;
    } else {
        ctx->rax = 0ULL;
        ctx->rdx = 0ULL;
    }
}

inline void alu_mul(CpuContext* ctx, uint64_t src, int sz) {
    if (sz == 1) {
        const uint16_t prod = static_cast<uint16_t>(static_cast<uint8_t>(ctx->rax)) * static_cast<uint16_t>(static_cast<uint8_t>(src));
        ctx->rax = (ctx->rax & ~0xFFFFULL) | prod;
        ctx->cf = ctx->of = ((prod >> 8) != 0);
    } else if (sz == 2) {
        const uint32_t prod = static_cast<uint32_t>(static_cast<uint16_t>(ctx->rax)) * static_cast<uint32_t>(static_cast<uint16_t>(src));
        ctx->rax = (ctx->rax & ~0xFFFFULL) | (prod & 0xFFFFULL);
        ctx->rdx = (ctx->rdx & ~0xFFFFULL) | ((prod >> 16) & 0xFFFFULL);
        ctx->cf = ctx->of = ((prod >> 16) != 0);
    } else if (sz == 4) {
        const uint64_t prod = static_cast<uint64_t>(static_cast<uint32_t>(ctx->rax)) * static_cast<uint64_t>(static_cast<uint32_t>(src));
        ctx->rax = static_cast<uint32_t>(prod);
        ctx->rdx = static_cast<uint32_t>(prod >> 32);
        ctx->cf = ctx->of = ((prod >> 32) != 0);
    } else {
        const unsigned __int128 prod = static_cast<unsigned __int128>(ctx->rax) * static_cast<unsigned __int128>(src);
        ctx->rax = static_cast<uint64_t>(prod);
        ctx->rdx = static_cast<uint64_t>(prod >> 64);
        ctx->cf = ctx->of = ((prod >> 64) != 0);
    }
}

inline void alu_imul1(CpuContext* ctx, uint64_t src, int sz) {
    if (sz == 1) {
        const int16_t prod = static_cast<int16_t>(static_cast<int8_t>(ctx->rax)) * static_cast<int16_t>(static_cast<int8_t>(src));
        ctx->rax = (ctx->rax & ~0xFFFFULL) | static_cast<uint16_t>(prod);
        ctx->cf = ctx->of = (static_cast<int16_t>(static_cast<int8_t>(prod)) != prod);
    } else if (sz == 2) {
        const int32_t prod = static_cast<int32_t>(static_cast<int16_t>(ctx->rax)) * static_cast<int32_t>(static_cast<int16_t>(src));
        ctx->rax = (ctx->rax & ~0xFFFFULL) | (static_cast<uint32_t>(prod) & 0xFFFFULL);
        ctx->rdx = (ctx->rdx & ~0xFFFFULL) | ((static_cast<uint32_t>(prod) >> 16) & 0xFFFFULL);
        ctx->cf = ctx->of = (static_cast<int32_t>(static_cast<int16_t>(prod)) != prod);
    } else if (sz == 4) {
        const int64_t prod = static_cast<int64_t>(static_cast<int32_t>(ctx->rax)) * static_cast<int64_t>(static_cast<int32_t>(src));
        ctx->rax = static_cast<uint32_t>(prod);
        ctx->rdx = static_cast<uint32_t>(static_cast<uint64_t>(prod) >> 32);
        ctx->cf = ctx->of = (static_cast<int64_t>(static_cast<int32_t>(prod)) != prod);
    } else {
        const __int128 prod = static_cast<__int128>(static_cast<int64_t>(ctx->rax)) * static_cast<__int128>(static_cast<int64_t>(src));
        ctx->rax = static_cast<uint64_t>(prod);
        ctx->rdx = static_cast<uint64_t>(static_cast<unsigned __int128>(prod) >> 64);
        ctx->cf = ctx->of = (static_cast<__int128>(static_cast<int64_t>(ctx->rax)) != prod);
    }
}

inline void alu_div(CpuContext* ctx, uint64_t src, int sz) {
    if (sz == 1) {
        const uint8_t d = static_cast<uint8_t>(src);
        if (d == 0) return;
        const uint16_t num = static_cast<uint16_t>(ctx->rax);
        ctx->rax = (ctx->rax & ~0xFFFFULL) | (static_cast<uint16_t>(num % d) << 8) | static_cast<uint8_t>(num / d);
    } else if (sz == 2) {
        const uint16_t d = static_cast<uint16_t>(src);
        if (d == 0) return;
        const uint32_t num = (static_cast<uint32_t>(static_cast<uint16_t>(ctx->rdx)) << 16) | static_cast<uint16_t>(ctx->rax);
        ctx->rax = (ctx->rax & ~0xFFFFULL) | static_cast<uint16_t>(num / d);
        ctx->rdx = (ctx->rdx & ~0xFFFFULL) | static_cast<uint16_t>(num % d);
    } else if (sz == 4) {
        const uint32_t d = static_cast<uint32_t>(src);
        if (d == 0) return;
        const uint64_t num = (static_cast<uint64_t>(static_cast<uint32_t>(ctx->rdx)) << 32) | static_cast<uint32_t>(ctx->rax);
        ctx->rax = static_cast<uint32_t>(num / d);
        ctx->rdx = static_cast<uint32_t>(num % d);
    } else {
        if (src == 0) return;
        const unsigned __int128 num = (static_cast<unsigned __int128>(ctx->rdx) << 64) | ctx->rax;
        ctx->rax = static_cast<uint64_t>(num / src);
        ctx->rdx = static_cast<uint64_t>(num % src);
    }
}

inline void alu_idiv(CpuContext* ctx, uint64_t src, int sz) {
    if (sz == 1) {
        const int8_t d = static_cast<int8_t>(src);
        if (d == 0) return;
        const int16_t num = static_cast<int16_t>(ctx->rax);
        ctx->rax = (ctx->rax & ~0xFFFFULL) | (static_cast<uint16_t>(static_cast<uint8_t>(num % d)) << 8) | static_cast<uint8_t>(num / d);
    } else if (sz == 2) {
        const int16_t d = static_cast<int16_t>(src);
        if (d == 0) return;
        const int32_t num = static_cast<int32_t>((static_cast<uint32_t>(static_cast<uint16_t>(ctx->rdx)) << 16) | static_cast<uint16_t>(ctx->rax));
        ctx->rax = (ctx->rax & ~0xFFFFULL) | static_cast<uint16_t>(num / d);
        ctx->rdx = (ctx->rdx & ~0xFFFFULL) | static_cast<uint16_t>(num % d);
    } else if (sz == 4) {
        const int32_t d = static_cast<int32_t>(src);
        if (d == 0) return;
        const int64_t num = static_cast<int64_t>((static_cast<uint64_t>(static_cast<uint32_t>(ctx->rdx)) << 32) | static_cast<uint32_t>(ctx->rax));
        ctx->rax = static_cast<uint32_t>(static_cast<int32_t>(num / d));
        ctx->rdx = static_cast<uint32_t>(static_cast<int32_t>(num % d));
    } else {
        const int64_t d = static_cast<int64_t>(src);
        if (d == 0) return;
        const __int128 num = (static_cast<__int128>(static_cast<int64_t>(ctx->rdx)) << 64) | ctx->rax;
        ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(num / d));
        ctx->rdx = static_cast<uint64_t>(static_cast<int64_t>(num % d));
    }
}

inline uint64_t alu_rol(CpuContext* ctx, uint64_t a, uint64_t count, int sz) {
    const unsigned int bits = static_cast<unsigned int>(sz * 8);
    const unsigned int c = static_cast<unsigned int>(count & (sz == 8 ? 63U : 31U)) % bits;
    const uint64_t mask = width_mask(sz);
    a &= mask;
    if (c == 0) return a;
    const uint64_t r = ((a << c) | (a >> (bits - c))) & mask;
    ctx->cf = (r & 1ULL) != 0;
    return r;
}

inline uint64_t alu_ror(CpuContext* ctx, uint64_t a, uint64_t count, int sz) {
    const unsigned int bits = static_cast<unsigned int>(sz * 8);
    const unsigned int c = static_cast<unsigned int>(count & (sz == 8 ? 63U : 31U)) % bits;
    const uint64_t mask = width_mask(sz);
    a &= mask;
    if (c == 0) return a;
    const uint64_t r = ((a >> c) | (a << (bits - c))) & mask;
    ctx->cf = (r & sign_bit(sz)) != 0;
    return r;
}

inline uint64_t alu_bsf(CpuContext* ctx, uint64_t cur_dst, uint64_t src, int sz) {
    src &= width_mask(sz);
    if (src == 0) {
        ctx->zf = true;
        return cur_dst;
    }
    ctx->zf = false;
    return static_cast<uint64_t>(__builtin_ctzll(src));
}

inline uint64_t alu_bsr(CpuContext* ctx, uint64_t cur_dst, uint64_t src, int sz) {
    src &= width_mask(sz);
    if (src == 0) {
        ctx->zf = true;
        return cur_dst;
    }
    ctx->zf = false;
    return static_cast<uint64_t>(63 - __builtin_clzll(src));
}

inline uint64_t alu_tzcnt(CpuContext* ctx, uint64_t src, int sz) {
    src &= width_mask(sz);
    if (src == 0) {
        ctx->cf = true;
        ctx->zf = false;
        return static_cast<uint64_t>(sz * 8);
    }
    const uint64_t r = static_cast<uint64_t>(__builtin_ctzll(src));
    ctx->cf = false;
    ctx->zf = (r == 0);
    return r;
}

inline uint64_t alu_lzcnt(CpuContext* ctx, uint64_t src, int sz) {
    src &= width_mask(sz);
    if (src == 0) {
        ctx->cf = true;
        ctx->zf = false;
        return static_cast<uint64_t>(sz * 8);
    }
    const unsigned int lead = static_cast<unsigned int>(__builtin_clzll(src)) - static_cast<unsigned int>(64 - sz * 8);
    ctx->cf = false;
    ctx->zf = (lead == 0);
    return lead;
}

inline uint64_t alu_popcnt(CpuContext* ctx, uint64_t src, int sz) {
    src &= width_mask(sz);
    const uint64_t r = static_cast<uint64_t>(__builtin_popcountll(src));
    ctx->zf = (src == 0);
    ctx->cf = ctx->of = ctx->sf = ctx->pf = false;
    return r;
}

inline XmmReg xmm_read_mem128(CpuContext* ctx, uint64_t ea) {
    XmmReg r{};
    r.lo = mem_read64(ctx, ea);
    r.hi = mem_read64(ctx, ea + 8);
    return r;
}

inline XmmReg xmm_mulps(const XmmReg& a, const XmmReg& b) {
    float fa[4], fb[4], fr[4];
    std::memcpy(fa, &a.lo, 16);
    std::memcpy(fb, &b.lo, 16);
    for (int i = 0; i < 4; ++i) fr[i] = fa[i] * fb[i];
    XmmReg out{};
    std::memcpy(&out.lo, fr, 16);
    return out;
}

inline XmmReg xmm_addps(const XmmReg& a, const XmmReg& b) {
    float fa[4], fb[4], fr[4];
    std::memcpy(fa, &a.lo, 16);
    std::memcpy(fb, &b.lo, 16);
    for (int i = 0; i < 4; ++i) fr[i] = fa[i] + fb[i];
    XmmReg out{};
    std::memcpy(&out.lo, fr, 16);
    return out;
}

inline XmmReg xmm_subps(const XmmReg& a, const XmmReg& b) {
    float fa[4], fb[4], fr[4];
    std::memcpy(fa, &a.lo, 16);
    std::memcpy(fb, &b.lo, 16);
    for (int i = 0; i < 4; ++i) fr[i] = fa[i] - fb[i];
    XmmReg out{};
    std::memcpy(&out.lo, fr, 16);
    return out;
}

inline XmmReg xmm_pshufd(const XmmReg& src, uint8_t imm) {
    uint32_t s[4], d[4];
    std::memcpy(s, &src.lo, 16);
    for (int i = 0; i < 4; ++i) d[i] = s[(imm >> (i * 2)) & 3U];
    XmmReg out{};
    std::memcpy(&out.lo, d, 16);
    return out;
}

inline XmmReg xmm_pand(const XmmReg& a, const XmmReg& b) {
    XmmReg out{};
    out.lo = a.lo & b.lo;
    out.hi = a.hi & b.hi;
    return out;
}

inline XmmReg xmm_psrld(const XmmReg& a, uint64_t count) {
    uint32_t s[4], d[4];
    std::memcpy(s, &a.lo, 16);
    for (int i = 0; i < 4; ++i) d[i] = (count >= 32) ? 0U : (s[i] >> count);
    XmmReg out{};
    std::memcpy(&out.lo, d, 16);
    return out;
}

inline XmmReg xmm_paddd(const XmmReg& a, const XmmReg& b) {
    uint32_t ua[4], ub[4], ur[4];
    std::memcpy(ua, &a.lo, 16);
    std::memcpy(ub, &b.lo, 16);
    for (int i = 0; i < 4; ++i) ur[i] = ua[i] + ub[i];
    XmmReg out{};
    std::memcpy(&out.lo, ur, 16);
    return out;
}

// PSUBD / PACKSSDW / PACKUSWB. The 256-bit forms work on each 128-bit lane separately.
inline XmmReg xmm_psubd(const XmmReg& a, const XmmReg& b, bool is_256 = false) {
    uint32_t ua[8], ub[8], r[8] = {};
    std::memcpy(ua, &a.lo, 32);
    std::memcpy(ub, &b.lo, 32);
    for (int i = 0; i < (is_256 ? 8 : 4); ++i) r[i] = ua[i] - ub[i];
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_pcmpeqw(const XmmReg& a, const XmmReg& b, bool is_256 = false) {
    uint16_t ua[16], ub[16], r[16] = {};
    std::memcpy(ua, &a.lo, 32);
    std::memcpy(ub, &b.lo, 32);
    for (int i = 0; i < (is_256 ? 16 : 8); ++i) r[i] = ua[i] == ub[i] ? 0xFFFFU : 0U;
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_packssdw(const XmmReg& a, const XmmReg& b, bool is_256 = false) {
    int32_t sa[8], sb[8];
    int16_t r[16] = {};
    std::memcpy(sa, &a.lo, 32);
    std::memcpy(sb, &b.lo, 32);
    auto sat = [](int32_t v) { return static_cast<int16_t>(v < -32768 ? -32768 : v > 32767 ? 32767 : v); };
    for (int lane = 0; lane < (is_256 ? 2 : 1); ++lane) {
        for (int i = 0; i < 4; ++i) {
            r[lane * 8 + i] = sat(sa[lane * 4 + i]);
            r[lane * 8 + 4 + i] = sat(sb[lane * 4 + i]);
        }
    }
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_packuswb(const XmmReg& a, const XmmReg& b, bool is_256 = false) {
    int16_t sa[16], sb[16];
    uint8_t r[32] = {};
    std::memcpy(sa, &a.lo, 32);
    std::memcpy(sb, &b.lo, 32);
    auto sat = [](int16_t v) { return static_cast<uint8_t>(v < 0 ? 0 : v > 255 ? 255 : v); };
    for (int lane = 0; lane < (is_256 ? 2 : 1); ++lane) {
        for (int i = 0; i < 8; ++i) {
            r[lane * 16 + i] = sat(sa[lane * 8 + i]);
            r[lane * 16 + 8 + i] = sat(sb[lane * 8 + i]);
        }
    }
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

// ROUNDSS: rounds one float, keeps the other three from base. Immediate bit 2
// selects the current rounding mode, which is assumed to be nearest.
inline XmmReg xmm_roundss(const XmmReg& base, uint32_t src_bits, uint8_t imm) {
    float f = 0.0f;
    std::memcpy(&f, &src_bits, 4);
    float r = f;
    switch ((imm & 4U) ? 0U : (imm & 3U)) {
    case 0: r = __builtin_rintf(f); break;
    case 1: r = __builtin_floorf(f); break;
    case 2: r = __builtin_ceilf(f); break;
    case 3: r = __builtin_truncf(f); break;
    }
    uint32_t rb = 0;
    std::memcpy(&rb, &r, 4);
    return {(base.lo & 0xFFFFFFFF00000000ULL) | rb, base.hi, 0ULL, 0ULL};
}

// VCVTPS2PH: four (or eight) floats to half precision.
inline XmmReg xmm_cvtps2ph(const XmmReg& src, uint8_t imm, bool is_256 = false) {
    float f[8];
    uint16_t r[8] = {};
    std::memcpy(f, &src.lo, 32);
    const unsigned mode = (imm & 4U) ? 0U : (imm & 3U); // nearest, down, up, toward zero
    for (int i = 0; i < (is_256 ? 8 : 4); ++i) {
        const __fp16 h = static_cast<__fp16>(f[i]);
        uint16_t bits = 0;
        std::memcpy(&bits, &h, 2);
        const float back = static_cast<float>(h);
        const bool negative = (bits & 0x8000U) != 0;
        // Conversion rounded to nearest; step one unit if the directed mode needs it.
        if (mode == 1 && back > f[i]) bits = static_cast<uint16_t>(negative ? bits + 1 : bits - 1);
        if (mode == 2 && back < f[i]) bits = static_cast<uint16_t>(negative ? bits - 1 : bits + 1);
        if (mode == 3 && __builtin_fabsf(back) > __builtin_fabsf(f[i])) bits = static_cast<uint16_t>(bits - 1);
        r[i] = bits;
    }
    XmmReg out{};
    std::memcpy(&out.lo, r, 16);
    return out;
}

// VCVTPH2PS: four (or eight) half-precision floats to single precision.
inline XmmReg xmm_cvtph2ps(const XmmReg& src, bool is_256 = false) {
    uint16_t h[8];
    float r[8] = {};
    std::memcpy(h, &src.lo, 16);
    for (int i = 0; i < (is_256 ? 8 : 4); ++i) {
        __fp16 fp = 0;
        std::memcpy(&fp, &h[i], 2);
        r[i] = static_cast<float>(fp);
    }
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_rsqrtps(const XmmReg& a, bool is_256 = false) {
    float fa[8], r[8] = {};
    std::memcpy(fa, &a.lo, 32);
    for (int i = 0; i < (is_256 ? 8 : 4); ++i) r[i] = 1.0f / std::sqrt(fa[i]);
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_pslldq(const XmmReg& a, uint8_t imm, bool is_256 = false) {
    XmmReg out{};
    if (imm >= 16) return out;
    uint8_t src[32], dst[32] = {};
    std::memcpy(src, &a.lo, 32);
    for (int lane = 0; lane < (is_256 ? 2 : 1); ++lane) {
        for (int i = imm; i < 16; ++i) dst[lane * 16 + i] = src[lane * 16 + i - imm];
    }
    std::memcpy(&out.lo, dst, 32);
    return out;
}

inline XmmReg xmm_psrad(const XmmReg& a, uint64_t count, bool is_256 = false) {
    int32_t sa[8], r[8] = {};
    std::memcpy(sa, &a.lo, 32);
    const uint32_t sh = count >= 32 ? 31U : static_cast<uint32_t>(count);
    for (int i = 0; i < (is_256 ? 8 : 4); ++i) r[i] = sa[i] >> sh;
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_paddw(const XmmReg& a, const XmmReg& b, bool is_256 = false) {
    uint16_t ua[16], ub[16], r[16] = {};
    std::memcpy(ua, &a.lo, 32);
    std::memcpy(ub, &b.lo, 32);
    for (int i = 0; i < (is_256 ? 16 : 8); ++i) r[i] = static_cast<uint16_t>(ua[i] + ub[i]);
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_pcmpgtd(const XmmReg& a, const XmmReg& b, bool is_256 = false) {
    int32_t sa[8], sb[8];
    uint32_t r[8] = {};
    std::memcpy(sa, &a.lo, 32);
    std::memcpy(sb, &b.lo, 32);
    for (int i = 0; i < (is_256 ? 8 : 4); ++i) r[i] = (sa[i] > sb[i]) ? 0xFFFFFFFFU : 0U;
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_pminud(const XmmReg& a, const XmmReg& b, bool is_256 = false) {
    uint32_t ua[8], ub[8], r[8] = {};
    std::memcpy(ua, &a.lo, 32);
    std::memcpy(ub, &b.lo, 32);
    for (int i = 0; i < (is_256 ? 8 : 4); ++i) r[i] = ua[i] < ub[i] ? ua[i] : ub[i];
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_punpcklbw(const XmmReg& a, const XmmReg& b, bool is_256 = false) {
    uint8_t ua[32], ub[32], r[32] = {};
    std::memcpy(ua, &a.lo, 32);
    std::memcpy(ub, &b.lo, 32);
    for (int lane = 0; lane < (is_256 ? 2 : 1); ++lane) {
        for (int i = 0; i < 8; ++i) {
            r[lane * 16 + i * 2] = ua[lane * 16 + i];
            r[lane * 16 + i * 2 + 1] = ub[lane * 16 + i];
        }
    }
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_punpcklwd(const XmmReg& a, const XmmReg& b, bool is_256 = false) {
    uint16_t ua[16], ub[16], r[16] = {};
    std::memcpy(ua, &a.lo, 32);
    std::memcpy(ub, &b.lo, 32);
    for (int lane = 0; lane < (is_256 ? 2 : 1); ++lane) {
        for (int i = 0; i < 4; ++i) {
            r[lane * 8 + i * 2] = ua[lane * 8 + i];
            r[lane * 8 + i * 2 + 1] = ub[lane * 8 + i];
        }
    }
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_unpckhpd(const XmmReg& a, const XmmReg& b, bool is_256 = false) {
    XmmReg out{};
    out.lo = a.hi;
    out.hi = b.hi;
    if (is_256) {
        out.lo2 = a.hi2;
        out.hi2 = b.hi2;
    }
    return out;
}

inline XmmReg xmm_pshuflw(const XmmReg& a, uint8_t imm, bool is_256 = false) {
    uint16_t ua[16], r[16] = {};
    std::memcpy(ua, &a.lo, 32);
    for (int lane = 0; lane < (is_256 ? 2 : 1); ++lane) {
        for (int i = 0; i < 4; ++i) r[lane * 8 + i] = ua[lane * 8 + ((imm >> (i * 2)) & 3)];
        for (int i = 4; i < 8; ++i) r[lane * 8 + i] = ua[lane * 8 + i];
    }
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_pshufhw(const XmmReg& a, uint8_t imm, bool is_256 = false) {
    uint16_t ua[16], r[16] = {};
    std::memcpy(ua, &a.lo, 32);
    for (int lane = 0; lane < (is_256 ? 2 : 1); ++lane) {
        for (int i = 0; i < 4; ++i) r[lane * 8 + i] = ua[lane * 8 + i];
        for (int i = 4; i < 8; ++i) r[lane * 8 + i] = ua[lane * 8 + 4 + ((imm >> ((i - 4) * 2)) & 3)];
    }
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_blendps(const XmmReg& a, const XmmReg& b, uint8_t imm, bool is_256 = false) {
    uint32_t ua[8], ub[8], r[8] = {};
    std::memcpy(ua, &a.lo, 32);
    std::memcpy(ub, &b.lo, 32);
    for (int i = 0; i < (is_256 ? 8 : 4); ++i) r[i] = (imm & (1U << i)) ? ub[i] : ua[i];
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_pblendvb(const XmmReg& a, const XmmReg& b, const XmmReg& mask, bool is_256 = false) {
    uint8_t ua[32], ub[32], um[32], r[32] = {};
    std::memcpy(ua, &a.lo, 32);
    std::memcpy(ub, &b.lo, 32);
    std::memcpy(um, &mask.lo, 32);
    for (int i = 0; i < (is_256 ? 32 : 16); ++i) r[i] = (um[i] & 0x80U) ? ub[i] : ua[i];
    XmmReg out{};
    std::memcpy(&out.lo, r, 32);
    return out;
}

inline XmmReg xmm_shufpd(const XmmReg& a, const XmmReg& b, uint8_t imm, bool is_256 = false) {
    XmmReg out{};
    out.lo = (imm & 1U) ? a.hi : a.lo;
    out.hi = (imm & 2U) ? b.hi : b.lo;
    if (is_256) {
        out.lo2 = (imm & 4U) ? a.hi2 : a.lo2;
        out.hi2 = (imm & 8U) ? b.hi2 : b.lo2;
    }
    return out;
}

inline XmmReg xmm_paddq(const XmmReg& a, const XmmReg& b, bool is_256 = false) {
    XmmReg out{};
    out.lo = a.lo + b.lo;
    out.hi = a.hi + b.hi;
    if (is_256) {
        out.lo2 = a.lo2 + b.lo2;
        out.hi2 = a.hi2 + b.hi2;
    }
    return out;
}

inline XmmReg xmm_pmuludq(const XmmReg& a, const XmmReg& b, bool is_256 = false) {
    XmmReg out{};
    out.lo = static_cast<uint64_t>(static_cast<uint32_t>(a.lo)) * static_cast<uint64_t>(static_cast<uint32_t>(b.lo));
    out.hi = static_cast<uint64_t>(static_cast<uint32_t>(a.hi)) * static_cast<uint64_t>(static_cast<uint32_t>(b.hi));
    if (is_256) {
        out.lo2 = static_cast<uint64_t>(static_cast<uint32_t>(a.lo2)) * static_cast<uint64_t>(static_cast<uint32_t>(b.lo2));
        out.hi2 = static_cast<uint64_t>(static_cast<uint32_t>(a.hi2)) * static_cast<uint64_t>(static_cast<uint32_t>(b.hi2));
    }
    return out;
}

inline XmmReg xmm_read_mem256(CpuContext* ctx, uint64_t ea) {
    XmmReg r{};
    r.lo = mem_read64(ctx, ea);
    r.hi = mem_read64(ctx, ea + 8);
    r.lo2 = mem_read64(ctx, ea + 16);
    r.hi2 = mem_read64(ctx, ea + 24);
    return r;
}

inline XmmReg xmm_psrlq(const XmmReg& a, uint64_t count, bool is_256 = false) {
    XmmReg out{};
    if (count < 64) {
        out.lo = a.lo >> count;
        out.hi = a.hi >> count;
        if (is_256) {
            out.lo2 = a.lo2 >> count;
            out.hi2 = a.hi2 >> count;
        }
    }
    return out;
}

inline XmmReg xmm_psllq(const XmmReg& a, uint64_t count, bool is_256 = false) {
    XmmReg out{};
    if (count < 64) {
        out.lo = a.lo << count;
        out.hi = a.hi << count;
        if (is_256) {
            out.lo2 = a.lo2 << count;
            out.hi2 = a.hi2 << count;
        }
    }
    return out;
}

inline XmmReg xmm_cvtsi2sd(const XmmReg& base, int64_t val) {
    double d = static_cast<double>(val);
    uint64_t bits = 0;
    std::memcpy(&bits, &d, sizeof(bits));
    return {bits, base.hi, 0ULL, 0ULL};
}

inline XmmReg xmm_cvtsi2ss(const XmmReg& base, int64_t val) {
    float f = static_cast<float>(val);
    uint32_t bits = 0;
    std::memcpy(&bits, &f, sizeof(bits));
    return {(base.lo & 0xFFFFFFFF00000000ULL) | bits, base.hi, 0ULL, 0ULL};
}

inline int64_t xmm_cvttsd2si(const XmmReg& src) {
    double d = 0.0;
    std::memcpy(&d, &src.lo, sizeof(d));
    return static_cast<int64_t>(d);
}

inline int64_t xmm_cvttss2si(const XmmReg& src) {
    float f = 0.0f;
    uint32_t bits = static_cast<uint32_t>(src.lo);
    std::memcpy(&f, &bits, sizeof(f));
    return static_cast<int64_t>(f);
}

inline void exec_rdtsc(CpuContext* ctx) {
    const uint64_t tsc = __builtin_readcyclecounter();
    ctx->rax = tsc & 0xFFFFFFFFULL;
    ctx->rdx = tsc >> 32;
}

inline XmmReg xmm_cvtss2sd(const XmmReg& base, uint32_t src_bits) {
    float f = 0.0f;
    std::memcpy(&f, &src_bits, sizeof(f));
    double d = static_cast<double>(f);
    uint64_t dbits = 0;
    std::memcpy(&dbits, &d, sizeof(dbits));
    return {dbits, base.hi, 0ULL, 0ULL};
}

inline XmmReg xmm_cvtsd2ss(const XmmReg& base, uint64_t src_bits) {
    double d = 0.0;
    std::memcpy(&d, &src_bits, sizeof(d));
    float f = static_cast<float>(d);
    uint32_t fbits = 0;
    std::memcpy(&fbits, &f, sizeof(fbits));
    return {(base.lo & 0xFFFFFFFF00000000ULL) | fbits, base.hi, 0ULL, 0ULL};
}

inline XmmReg xmm_scalar_ss(const XmmReg& a, uint32_t b_bits, int op) {
    float fa = 0.0f, fb = 0.0f;
    uint32_t a_bits = static_cast<uint32_t>(a.lo);
    std::memcpy(&fa, &a_bits, 4);
    std::memcpy(&fb, &b_bits, 4);
    float fr = (op == 0) ? (fa + fb) : (op == 1 ? (fa - fb) : (op == 2 ? (fa * fb) : (fa / fb)));
    uint32_t r_bits = 0;
    std::memcpy(&r_bits, &fr, 4);
    return {(a.lo & 0xFFFFFFFF00000000ULL) | r_bits, a.hi, 0ULL, 0ULL};
}

inline XmmReg xmm_scalar_sd(const XmmReg& a, uint64_t b_bits, int op) {
    double da = 0.0, db = 0.0;
    std::memcpy(&da, &a.lo, 8);
    std::memcpy(&db, &b_bits, 8);
    double dr = (op == 0) ? (da + db) : (op == 1 ? (da - db) : (op == 2 ? (da * db) : (da / db)));
    uint64_t r_bits = 0;
    std::memcpy(&r_bits, &dr, 8);
    return {r_bits, a.hi, 0ULL, 0ULL};
}

inline void xmm_ucomiss(CpuContext* ctx, uint32_t a_bits, uint32_t b_bits) {
    float fa = 0.0f, fb = 0.0f;
    std::memcpy(&fa, &a_bits, 4);
    std::memcpy(&fb, &b_bits, 4);
    ctx->of = ctx->sf = false;
    if (fa != fa || fb != fb) { // NaN
        ctx->zf = ctx->pf = ctx->cf = true;
    } else if (fa > fb) {
        ctx->zf = ctx->pf = ctx->cf = false;
    } else if (fa < fb) {
        ctx->zf = ctx->pf = false;
        ctx->cf = true;
    } else {
        ctx->zf = true;
        ctx->pf = ctx->cf = false;
    }
}

inline void xmm_ucomisd(CpuContext* ctx, uint64_t a_bits, uint64_t b_bits) {
    double da = 0.0, db = 0.0;
    std::memcpy(&da, &a_bits, 8);
    std::memcpy(&db, &b_bits, 8);
    ctx->of = ctx->sf = false;
    if (da != da || db != db) {
        ctx->zf = ctx->pf = ctx->cf = true;
    } else if (da > db) {
        ctx->zf = ctx->pf = ctx->cf = false;
    } else if (da < db) {
        ctx->zf = ctx->pf = false;
        ctx->cf = true;
    } else {
        ctx->zf = true;
        ctx->pf = ctx->cf = false;
    }
}

inline XmmReg xmm_por(const XmmReg& a, const XmmReg& b) {
    return {a.lo | b.lo, a.hi | b.hi, 0ULL, 0ULL};
}

inline XmmReg xmm_pandn(const XmmReg& a, const XmmReg& b) {
    return {(~a.lo) & b.lo, (~a.hi) & b.hi, 0ULL, 0ULL};
}

inline XmmReg xmm_pcmpeqd(const XmmReg& a, const XmmReg& b) {
    uint32_t ua[4], ub[4], ur[4];
    std::memcpy(ua, &a.lo, 16);
    std::memcpy(ub, &b.lo, 16);
    for (int i = 0; i < 4; ++i) ur[i] = (ua[i] == ub[i]) ? 0xFFFFFFFFU : 0U;
    XmmReg out{};
    std::memcpy(&out.lo, ur, 16);
    return out;
}

inline XmmReg xmm_blendvps(const XmmReg& a, const XmmReg& b, const XmmReg& mask) {
    uint32_t ua[4], ub[4], um[4], ur[4];
    std::memcpy(ua, &a.lo, 16);
    std::memcpy(ub, &b.lo, 16);
    std::memcpy(um, &mask.lo, 16);
    for (int i = 0; i < 4; ++i) ur[i] = (um[i] & 0x80000000U) ? ub[i] : ua[i];
    XmmReg out{};
    std::memcpy(&out.lo, ur, 16);
    return out;
}

inline XmmReg xmm_cmpps(const XmmReg& a, const XmmReg& b, uint8_t pred) {
    float fa[4], fb[4];
    uint32_t ur[4];
    std::memcpy(fa, &a.lo, 16);
    std::memcpy(fb, &b.lo, 16);
    for (int i = 0; i < 4; ++i) {
        bool r = false;
        switch (pred & 7U) {
        case 0: r = (fa[i] == fb[i]); break;
        case 1: r = (fa[i] < fb[i]); break;
        case 2: r = (fa[i] <= fb[i]); break;
        case 3: r = (fa[i] != fa[i] || fb[i] != fb[i]); break;
        case 4: r = !(fa[i] == fb[i]); break;
        case 5: r = !(fa[i] < fb[i]); break;
        case 6: r = !(fa[i] <= fb[i]); break;
        case 7: r = !(fa[i] != fa[i] || fb[i] != fb[i]); break;
        }
        ur[i] = r ? 0xFFFFFFFFU : 0U;
    }
    XmmReg out{};
    std::memcpy(&out.lo, ur, 16);
    return out;
}

inline uint32_t xmm_extract_u32(const XmmReg& src, uint8_t lane) {
    uint32_t u[4];
    std::memcpy(u, &src.lo, 16);
    return u[lane & 3U];
}

inline XmmReg xmm_divps(const XmmReg& a, const XmmReg& b) {
    float fa[4], fb[4], fr[4];
    std::memcpy(fa, &a.lo, 16);
    std::memcpy(fb, &b.lo, 16);
    for (int i = 0; i < 4; ++i) fr[i] = fa[i] / fb[i];
    XmmReg out{};
    std::memcpy(&out.lo, fr, 16);
    return out;
}

inline XmmReg xmm_haddps(const XmmReg& a, const XmmReg& b) {
    float fa[4], fb[4], fr[4];
    std::memcpy(fa, &a.lo, 16);
    std::memcpy(fb, &b.lo, 16);
    fr[0] = fa[0] + fa[1];
    fr[1] = fa[2] + fa[3];
    fr[2] = fb[0] + fb[1];
    fr[3] = fb[2] + fb[3];
    XmmReg out{};
    std::memcpy(&out.lo, fr, 16);
    return out;
}

inline XmmReg xmm_unpcklps(const XmmReg& a, const XmmReg& b) {
    uint32_t ua[4], ub[4], ur[4];
    std::memcpy(ua, &a.lo, 16);
    std::memcpy(ub, &b.lo, 16);
    ur[0] = ua[0]; ur[1] = ub[0]; ur[2] = ua[1]; ur[3] = ub[1];
    XmmReg out{};
    std::memcpy(&out.lo, ur, 16);
    return out;
}

inline XmmReg xmm_sqrtps(const XmmReg& a) {
    float fa[4], fr[4];
    std::memcpy(fa, &a.lo, 16);
    for (int i = 0; i < 4; ++i) fr[i] = std::sqrt(fa[i]);
    XmmReg out{};
    std::memcpy(&out.lo, fr, 16);
    return out;
}

inline XmmReg xmm_sqrtss(const XmmReg& base, uint32_t src_bits) {
    float f = 0.0f;
    std::memcpy(&f, &src_bits, 4);
    float r = std::sqrt(f);
    uint32_t rb = 0;
    std::memcpy(&rb, &r, 4);
    return {(base.lo & 0xFFFFFFFF00000000ULL) | rb, base.hi, 0ULL, 0ULL};
}

inline XmmReg xmm_sqrtsd(const XmmReg& base, uint64_t src_bits) {
    double d = 0.0;
    std::memcpy(&d, &src_bits, 8);
    const double r = std::sqrt(d);
    uint64_t rb = 0;
    std::memcpy(&rb, &r, 8);
    return {rb, base.hi, 0ULL, 0ULL};
}

inline XmmReg xmm_minmax_ss(const XmmReg& a, uint32_t b_bits, bool is_max) {
    float fa = 0.0f, fb = 0.0f;
    uint32_t ab = static_cast<uint32_t>(a.lo);
    std::memcpy(&fa, &ab, 4);
    std::memcpy(&fb, &b_bits, 4);
    float r = is_max ? ((fa > fb) ? fa : fb) : ((fa < fb) ? fa : fb);
    uint32_t rb = 0;
    std::memcpy(&rb, &r, 4);
    return {(a.lo & 0xFFFFFFFF00000000ULL) | rb, a.hi, 0ULL, 0ULL};
}

inline XmmReg xmm_broadcastss(uint32_t bits, bool is_256) {
    const uint64_t pair = (static_cast<uint64_t>(bits) << 32) | bits;
    return is_256 ? XmmReg{pair, pair, pair, pair} : XmmReg{pair, pair, 0ULL, 0ULL};
}

inline void exec_rep_stos(CpuContext* ctx, int sz, bool rep) {
    uint64_t cnt = rep ? ctx->rcx : 1ULL;
    const int64_t step = ctx->df ? -sz : sz;
    while (cnt > 0) {
        mem_write_sized(ctx, ctx->rdi, ctx->rax, sz);
        ctx->rdi = static_cast<uint64_t>(static_cast<int64_t>(ctx->rdi) + step);
        --cnt;
    }
    if (rep) ctx->rcx = 0;
}

inline void exec_rep_movs(CpuContext* ctx, int sz, bool rep) {
    uint64_t cnt = rep ? ctx->rcx : 1ULL;
    const int64_t step = ctx->df ? -sz : sz;
    while (cnt > 0) {
        mem_write_sized(ctx, ctx->rdi, mem_read_sized(ctx, ctx->rsi, sz), sz);
        ctx->rsi = static_cast<uint64_t>(static_cast<int64_t>(ctx->rsi) + step);
        ctx->rdi = static_cast<uint64_t>(static_cast<int64_t>(ctx->rdi) + step);
        --cnt;
    }
    if (rep) ctx->rcx = 0;
}

inline void exec_repne_scas(CpuContext* ctx, int sz, bool repne, bool repe) {
    uint64_t cnt = (repne || repe) ? ctx->rcx : 1ULL;
    const int64_t step = ctx->df ? -sz : sz;
    const uint64_t needle = ctx->rax & width_mask(sz);
    while (cnt > 0) {
        const uint64_t val = mem_read_sized(ctx, ctx->rdi, sz);
        (void)alu_sub(ctx, needle, val, sz);
        ctx->rdi = static_cast<uint64_t>(static_cast<int64_t>(ctx->rdi) + step);
        --cnt;
        if (repne && ctx->zf) break;
        if (repe && !ctx->zf) break;
    }
    if (repne || repe) ctx->rcx = cnt;
}

inline XmmReg xmm_pd_op(const XmmReg& a, const XmmReg& b, int op) {
    double da[2], db[2], dr[2];
    std::memcpy(da, &a.lo, 16);
    std::memcpy(db, &b.lo, 16);
    for (int i = 0; i < 2; ++i) {
        dr[i] = (op == 0) ? (da[i] + db[i]) : (op == 1 ? (da[i] - db[i]) : (op == 2 ? (da[i] * db[i]) : (da[i] / db[i])));
    }
    XmmReg out{};
    std::memcpy(&out.lo, dr, 16);
    return out;
}

inline XmmReg xmm_mulpd(const XmmReg& a, const XmmReg& b) { return xmm_pd_op(a, b, 2); }
inline XmmReg xmm_addpd(const XmmReg& a, const XmmReg& b) { return xmm_pd_op(a, b, 0); }
inline XmmReg xmm_subpd(const XmmReg& a, const XmmReg& b) { return xmm_pd_op(a, b, 1); }
inline XmmReg xmm_divpd(const XmmReg& a, const XmmReg& b) { return xmm_pd_op(a, b, 3); }

inline XmmReg xmm_minmax_sd(const XmmReg& a, uint64_t b_bits, bool is_max) {
    double da = 0.0, db = 0.0;
    std::memcpy(&da, &a.lo, 8);
    std::memcpy(&db, &b_bits, 8);
    double r = is_max ? ((da > db) ? da : db) : ((da < db) ? da : db);
    uint64_t rb = 0;
    std::memcpy(&rb, &r, 8);
    return {rb, a.hi, 0ULL, 0ULL};
}

inline XmmReg xmm_cvtps2pd(const XmmReg& src) {
    float f[2];
    std::memcpy(f, &src.lo, 8);
    double d[2] = {static_cast<double>(f[0]), static_cast<double>(f[1])};
    XmmReg out{};
    std::memcpy(&out.lo, d, 16);
    return out;
}

inline XmmReg xmm_cvtpd2ps(const XmmReg& src) {
    double d[2];
    std::memcpy(d, &src.lo, 16);
    float f[4] = {static_cast<float>(d[0]), static_cast<float>(d[1]), 0.0f, 0.0f};
    XmmReg out{};
    std::memcpy(&out.lo, f, 16);
    return out;
}

inline XmmReg xmm_insertps(const XmmReg& dst, const XmmReg& src, uint8_t imm, bool src_is_mem) {
    uint32_t d[4], s[4];
    std::memcpy(d, &dst.lo, 16);
    std::memcpy(s, &src.lo, 16);
    const uint32_t val = src_is_mem ? s[0] : s[(imm >> 6) & 3U];
    d[(imm >> 4) & 3U] = val;
    for (int i = 0; i < 4; ++i) {
        if (imm & (1U << i)) d[i] = 0U;
    }
    XmmReg out{};
    std::memcpy(&out.lo, d, 16);
    return out;
}

inline XmmReg xmm_pinsrd(const XmmReg& dst, uint32_t val, uint8_t imm) {
    uint32_t d[4];
    std::memcpy(d, &dst.lo, 16);
    d[imm & 3U] = val;
    XmmReg out{};
    std::memcpy(&out.lo, d, 16);
    return out;
}

inline XmmReg xmm_unpckhps(const XmmReg& a, const XmmReg& b) {
    uint32_t ua[4], ub[4], ur[4];
    std::memcpy(ua, &a.lo, 16);
    std::memcpy(ub, &b.lo, 16);
    ur[0] = ua[2]; ur[1] = ub[2]; ur[2] = ua[3]; ur[3] = ub[3];
    XmmReg out{};
    std::memcpy(&out.lo, ur, 16);
    return out;
}

inline XmmReg xmm_unpcklpd(const XmmReg& a, const XmmReg& b) {
    return {a.lo, b.lo, 0ULL, 0ULL};
}

inline XmmReg xmm_punpckldq(const XmmReg& a, const XmmReg& b) {
    return xmm_unpcklps(a, b);
}

inline XmmReg xmm_pslld(const XmmReg& a, uint64_t count) {
    uint32_t s[4], d[4];
    std::memcpy(s, &a.lo, 16);
    for (int i = 0; i < 4; ++i) d[i] = (count >= 32) ? 0U : (s[i] << count);
    XmmReg out{};
    std::memcpy(&out.lo, d, 16);
    return out;
}

inline XmmReg xmm_psrldq(const XmmReg& a, uint8_t imm) {
    uint8_t s[16], d[16]{};
    std::memcpy(s, &a.lo, 16);
    if (imm < 16) {
        std::memcpy(d, s + imm, 16 - imm);
    }
    XmmReg out{};
    std::memcpy(&out.lo, d, 16);
    return out;
}

inline XmmReg xmm_pmulld(const XmmReg& a, const XmmReg& b) {
    int32_t ia[4], ib[4], ir[4];
    std::memcpy(ia, &a.lo, 16);
    std::memcpy(ib, &b.lo, 16);
    for (int i = 0; i < 4; ++i) ir[i] = static_cast<int32_t>(static_cast<int64_t>(ia[i]) * static_cast<int64_t>(ib[i]));
    XmmReg out{};
    std::memcpy(&out.lo, ir, 16);
    return out;
}

inline uint32_t xmm_movmskps(const XmmReg& a) {
    uint32_t u[4];
    std::memcpy(u, &a.lo, 16);
    uint32_t m = 0;
    for (int i = 0; i < 4; ++i) if (u[i] & 0x80000000U) m |= (1U << i);
    return m;
}

inline uint32_t xmm_movmskpd(const XmmReg& a) {
    uint32_t m = 0;
    if (a.lo & (1ULL << 63)) m |= 1U;
    if (a.hi & (1ULL << 63)) m |= 2U;
    return m;
}

inline uint32_t xmm_pmovmskb(const XmmReg& a) {
    uint8_t b[16];
    std::memcpy(b, &a.lo, 16);
    uint32_t m = 0;
    for (int i = 0; i < 16; ++i) if (b[i] & 0x80U) m |= (1U << i);
    return m;
}

inline uint16_t xmm_extract_u16(const XmmReg& a, uint8_t lane) {
    uint16_t u[8];
    std::memcpy(u, &a.lo, 16);
    return u[lane & 7U];
}

inline uint8_t xmm_extract_u8(const XmmReg& a, uint8_t lane) {
    uint8_t u[16];
    std::memcpy(u, &a.lo, 16);
    return u[lane & 15U];
}

inline XmmReg xmm_cvtdq2ps(const XmmReg& a) {
    int32_t ia[4];
    float fr[4];
    std::memcpy(ia, &a.lo, 16);
    for (int i = 0; i < 4; ++i) fr[i] = static_cast<float>(ia[i]);
    XmmReg out{};
    std::memcpy(&out.lo, fr, 16);
    return out;
}

inline XmmReg xmm_cvtdq2pd(const XmmReg& a) {
    int32_t ia[2];
    std::memcpy(ia, &a.lo, 8);
    double dr[2] = {static_cast<double>(ia[0]), static_cast<double>(ia[1])};
    XmmReg out{};
    std::memcpy(&out.lo, dr, 16);
    return out;
}

inline XmmReg xmm_cvttps2dq(const XmmReg& a) {
    float fa[4];
    int32_t ir[4];
    std::memcpy(fa, &a.lo, 16);
    for (int i = 0; i < 4; ++i) ir[i] = static_cast<int32_t>(fa[i]);
    XmmReg out{};
    std::memcpy(&out.lo, ir, 16);
    return out;
}

inline XmmReg xmm_pcmpeqb(const XmmReg& a, const XmmReg& b) {
    uint8_t ba[16], bb[16], br[16];
    std::memcpy(ba, &a.lo, 16);
    std::memcpy(bb, &b.lo, 16);
    for (int i = 0; i < 16; ++i) br[i] = (ba[i] == bb[i]) ? 0xFFU : 0U;
    XmmReg out{};
    std::memcpy(&out.lo, br, 16);
    return out;
}

inline XmmReg xmm_minps(const XmmReg& a, const XmmReg& b) {
    float fa[4], fb[4], fr[4];
    std::memcpy(fa, &a.lo, 16);
    std::memcpy(fb, &b.lo, 16);
    for (int i = 0; i < 4; ++i) fr[i] = (fa[i] < fb[i]) ? fa[i] : fb[i];
    XmmReg out{};
    std::memcpy(&out.lo, fr, 16);
    return out;
}

inline XmmReg xmm_maxps(const XmmReg& a, const XmmReg& b) {
    float fa[4], fb[4], fr[4];
    std::memcpy(fa, &a.lo, 16);
    std::memcpy(fb, &b.lo, 16);
    for (int i = 0; i < 4; ++i) fr[i] = (fa[i] > fb[i]) ? fa[i] : fb[i];
    XmmReg out{};
    std::memcpy(&out.lo, fr, 16);
    return out;
}

inline XmmReg xmm_cmppd(const XmmReg& a, const XmmReg& b, uint8_t pred) {
    double da[2], db[2];
    uint64_t ur[2];
    std::memcpy(da, &a.lo, 16);
    std::memcpy(db, &b.lo, 16);
    for (int i = 0; i < 2; ++i) {
        bool r = false;
        switch (pred & 7U) {
        case 0: r = (da[i] == db[i]); break;
        case 1: r = (da[i] < db[i]); break;
        case 2: r = (da[i] <= db[i]); break;
        case 3: r = (da[i] != da[i] || db[i] != db[i]); break;
        case 4: r = !(da[i] == db[i]); break;
        case 5: r = !(da[i] < db[i]); break;
        case 6: r = !(da[i] <= db[i]); break;
        case 7: r = !(da[i] != da[i] || db[i] != db[i]); break;
        }
        ur[i] = r ? 0xFFFFFFFFFFFFFFFFULL : 0ULL;
    }
    return {ur[0], ur[1], 0ULL, 0ULL};
}

inline XmmReg xmm_blendvpd(const XmmReg& a, const XmmReg& b, const XmmReg& mask) {
    return {(mask.lo & (1ULL << 63)) ? b.lo : a.lo, (mask.hi & (1ULL << 63)) ? b.hi : a.hi, 0ULL, 0ULL};
}

inline void exec_lodsb(CpuContext* ctx) {
    const uint8_t val = mem_read8(ctx, ctx->rsi);
    ctx->rax = (ctx->rax & ~0xFFULL) | val;
    ctx->rsi = static_cast<uint64_t>(static_cast<int64_t>(ctx->rsi) + (ctx->df ? -1 : 1));
}

inline void exec_cmps(CpuContext* ctx, int sz, bool repe, bool repne) {
    uint64_t cnt = (repe || repne) ? ctx->rcx : 1ULL;
    const int64_t step = ctx->df ? -sz : sz;
    while (cnt > 0) {
        const uint64_t a = mem_read_sized(ctx, ctx->rsi, sz);
        const uint64_t b = mem_read_sized(ctx, ctx->rdi, sz);
        (void)alu_sub(ctx, a, b, sz);
        ctx->rsi = static_cast<uint64_t>(static_cast<int64_t>(ctx->rsi) + step);
        ctx->rdi = static_cast<uint64_t>(static_cast<int64_t>(ctx->rdi) + step);
        --cnt;
        if (repe && !ctx->zf) break;
        if (repne && ctx->zf) break;
    }
    if (repe || repne) ctx->rcx = cnt;
}

inline XmmReg xmm_pinsrq(const XmmReg& dst, uint64_t val, uint8_t imm) {
    return (imm & 1U) ? XmmReg{dst.lo, val, 0ULL, 0ULL} : XmmReg{val, dst.hi, 0ULL, 0ULL};
}

inline XmmReg xmm_roundsd(const XmmReg& base, uint64_t src_bits, uint8_t mode) {
    double d = 0.0;
    std::memcpy(&d, &src_bits, 8);
    double r = d;
    switch (mode & 3U) {
    case 0: r = std::nearbyint(d); break;
    case 1: r = std::floor(d); break;
    case 2: r = std::ceil(d); break;
    case 3: r = std::trunc(d); break;
    }
    uint64_t rb = 0;
    std::memcpy(&rb, &r, 8);
    return {rb, base.hi, 0ULL, 0ULL};
}

inline XmmReg xmm_pcmpeqq(const XmmReg& a, const XmmReg& b) {
    return {(a.lo == b.lo) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL, (a.hi == b.hi) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL, 0ULL, 0ULL};
}

inline XmmReg xmm_rcpps(const XmmReg& a) {
    float fa[4], fr[4];
    std::memcpy(fa, &a.lo, 16);
    for (int i = 0; i < 4; ++i) fr[i] = (fa[i] != 0.0f) ? (1.0f / fa[i]) : 0.0f;
    XmmReg out{};
    std::memcpy(&out.lo, fr, 16);
    return out;
}

inline XmmReg xmm_shufps(const XmmReg& a, const XmmReg& b, uint8_t imm) {
    uint32_t ua[4], ub[4], ur[4];
    std::memcpy(ua, &a.lo, 16);
    std::memcpy(ub, &b.lo, 16);
    ur[0] = ua[(imm >> 0) & 3U];
    ur[1] = ua[(imm >> 2) & 3U];
    ur[2] = ub[(imm >> 4) & 3U];
    ur[3] = ub[(imm >> 6) & 3U];
    XmmReg out{};
    std::memcpy(&out.lo, ur, 16);
    return out;
}

inline uint64_t win64_arg(const CpuContext* ctx, int index) {
    switch (index) {
    case 0: return ctx->rcx;
    case 1: return ctx->rdx;
    case 2: return ctx->r8;
    case 3: return ctx->r9;
    default: {
        // After call pushes 8-byte return address + 32-byte shadow space -> +0x28 + (index-4)*8.
        return mem_read64(const_cast<CpuContext*>(ctx), ctx->rsp + 0x28ULL + static_cast<uint64_t>(index - 4) * 8ULL);
    }
    }
}

// Dispatch & shim registry implemented in runtime/pe_loader.cpp & shims_win32.cpp
void register_function(uint64_t va, GuestFunction fn);
void register_iat_slot(uint64_t iat_va, const char* dll_name, const char* symbol_name);
void register_cfg_slots(uint64_t check_slot_va, uint64_t dispatch_slot_va);
void register_shim(const char* dll_name, const char* symbol_name, ShimFunction fn);
void register_data_shim(const char* dll_name, const char* symbol_name, uint64_t data_va);
void register_default_win32_shims();
size_t register_native_hooks();

// Win32 event handle helpers shared with Metal 4 / DXGI bridges.
uint64_t create_win32_event_handle(bool manual_reset, bool initial_state);
void signal_win32_event_handle(uint64_t handle);

void call_guest(CpuContext* ctx, GuestFunction fn);
void call_va(CpuContext* ctx, uint64_t va);
void call_import(CpuContext* ctx, const char* dll_name, const char* symbol_name, uint64_t iat_va);
void tail_jump_va(CpuContext* ctx, uint64_t va);
void tail_import(CpuContext* ctx, const char* dll_name, const char* symbol_name, uint64_t iat_va);
void unimplemented_insn(CpuContext* ctx, uint64_t va, const char* mnemonic);

struct StepBudgetExceeded {};

size_t registered_function_count();
size_t unimplemented_hit_count();

} // namespace recomp

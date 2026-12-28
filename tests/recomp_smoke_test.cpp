#include "input_audio_backend.h"
#include "metal4_backend.h"
#include "pe_loader.hpp"
#include "recomp_runtime.hpp"

#include <atomic>
#include <cassert>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>

namespace {

std::atomic<uint64_t> g_thread_param_seen{0};

void test_guest_thread_entry(recomp::CpuContext* ctx) {
    g_thread_param_seen.store(ctx->rcx);
    ctx->rax = 0;
}

} // namespace

int main() {
    using namespace recomp;

    // 0. Packed subtract/pack, scalar round and half-float conversion
    {
        auto from = [](auto const& v) { XmmReg r{}; std::memcpy(&r.lo, v, sizeof(v)); return r; };
        const int32_t a[8] = {100000, -100000, 5, -5, 1, 2, 3, 4};
        const int32_t b[8] = {32767, -32768, 0, 7, 70000, -70000, 0, 1};
        int16_t p[16];
        XmmReg r = xmm_packssdw(from(a), from(b), true);
        std::memcpy(p, &r.lo, 32);
        const int16_t want_p[16] = {32767, -32768, 5, -5, 32767, -32768, 0, 7,
                                    1, 2, 3, 4, 32767, -32768, 0, 1};
        assert(std::memcmp(p, want_p, 32) == 0);
        assert(xmm_packssdw(from(a), from(b)).lo2 == 0);

        const int16_t wa[8] = {-1, 0, 255, 256, 1000, -1000, 7, 128};
        uint8_t q[16];
        r = xmm_packuswb(from(wa), from(wa));
        std::memcpy(q, &r.lo, 16);
        const uint8_t want_q[8] = {0, 0, 255, 255, 255, 0, 7, 128};
        assert(std::memcmp(q, want_q, 8) == 0 && std::memcmp(q + 8, want_q, 8) == 0);

        const uint16_t e1[8] = {1, 2, 3, 4, 5, 6, 7, 8}, e2[8] = {1, 0, 3, 0, 5, 0, 7, 0};
        r = xmm_pcmpeqw(from(e1), from(e2));
        assert(r.lo == 0x0000FFFF0000FFFFULL && r.hi == 0x0000FFFF0000FFFFULL && r.lo2 == 0);

        int32_t d[4];
        r = xmm_psubd(from(a), from(b));
        std::memcpy(d, &r.lo, 16);
        assert(d[0] == 67233 && d[1] == -67232 && d[2] == 5 && d[3] == -12);

        const float minus = -2.5f;
        uint32_t bits = 0;
        std::memcpy(&bits, &minus, 4);
        const XmmReg base{0x1111111122222222ULL, 3, 0, 0};
        const float want_r[4] = {-2.0f, -3.0f, -2.0f, -2.0f}; // nearest-even, down, up, zero
        for (uint8_t mode = 0; mode < 4; ++mode) {
            r = xmm_roundss(base, bits, mode);
            float got = 0.0f;
            std::memcpy(&got, &r.lo, 4);
            assert(got == want_r[mode] && (r.lo >> 32) == 0x11111111ULL && r.hi == 3);
        }

        // 1.0 + 2^-12 lies between half values 0x3C00 and 0x3C01.
        const float h_in[4] = {1.000244140625f, -1.000244140625f, 1.0f, 70000.0f};
        const uint64_t want_h[4] = {0x7C003C00BC003C00ULL,  // nearest
                                    0x7BFF3C00BC013C00ULL,  // down
                                    0x7C003C00BC003C01ULL,  // up
                                    0x7BFF3C00BC003C00ULL}; // toward zero
        for (uint8_t mode = 0; mode < 4; ++mode) {
            assert(xmm_cvtps2ph(from(h_in), mode).lo == want_h[mode]);
        }
    }

    {
        double nine = 9.0;
        uint64_t bits = 0;
        std::memcpy(&bits, &nine, 8);
        const XmmReg r = xmm_sqrtsd(XmmReg{0, 7, 0, 0}, bits);
        double got = 0.0;
        std::memcpy(&got, &r.lo, 8);
        assert(got == 3.0 && r.hi == 7);
    }

    {
        auto from = [](auto const& v) { XmmReg r{}; std::memcpy(&r.lo, v, sizeof(v)); return r; };
        const uint16_t h[4] = {0x3C00, 0xC000, 0x4200, 0x0000}; // 1.0, -2.0, 3.0, 0.0
        float f[4];
        XmmReg r = xmm_cvtph2ps(from(h));
        std::memcpy(f, &r.lo, 16);
        assert(f[0] == 1.0f && f[1] == -2.0f && f[2] == 3.0f && f[3] == 0.0f);

        const float rs_in[4] = {4.0f, 16.0f, 1.0f, 0.25f};
        r = xmm_rsqrtps(from(rs_in));
        std::memcpy(f, &r.lo, 16);
        assert(f[0] == 0.5f && f[1] == 0.25f && f[2] == 1.0f && f[3] == 2.0f);

        r = xmm_pslldq(XmmReg{0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL, 0, 0}, 4);
        assert(r.lo == 0x5566778800000000ULL && r.hi == 0xDDEEFF0011223344ULL);

        const int32_t sra_in[4] = {-16, 16, -1, 7};
        int32_t sra_out[4];
        r = xmm_psrad(from(sra_in), 2);
        std::memcpy(sra_out, &r.lo, 16);
        assert(sra_out[0] == -4 && sra_out[1] == 4 && sra_out[2] == -1 && sra_out[3] == 1);

        const uint16_t w1[8] = {1, 2, 3, 4, 5, 6, 7, 65535};
        const uint16_t w2[8] = {10, 20, 30, 40, 50, 60, 70, 2};
        uint16_t wout[8];
        r = xmm_paddw(from(w1), from(w2));
        std::memcpy(wout, &r.lo, 16);
        assert(wout[0] == 11 && wout[7] == 1);

        const int32_t g1[4] = {5, -1, 10, 3};
        const int32_t g2[4] = {4, -2, 10, 4};
        r = xmm_pcmpgtd(from(g1), from(g2));
        assert(r.lo == 0xFFFFFFFFFFFFFFFFULL && r.hi == 0ULL);

        const uint32_t u1[4] = {10, 0xFFFFFFFFU, 3, 0};
        const uint32_t u2[4] = {20, 5, 7, 1};
        uint32_t uout[4];
        r = xmm_pminud(from(u1), from(u2));
        std::memcpy(uout, &r.lo, 16);
        assert(uout[0] == 10 && uout[1] == 5 && uout[2] == 3 && uout[3] == 0);

        r = xmm_punpcklbw(XmmReg{0x0807060504030201ULL, 0, 0, 0}, XmmReg{0x1817161514131211ULL, 0, 0, 0});
        assert(r.lo == 0x1404130312021101ULL && r.hi == 0x1808170716061505ULL);

        r = xmm_punpcklwd(XmmReg{0x0004000300020001ULL, 0, 0, 0}, XmmReg{0x0014001300120011ULL, 0, 0, 0});
        assert(r.lo == 0x0012000200110001ULL && r.hi == 0x0014000400130003ULL);

        r = xmm_unpckhpd(XmmReg{1, 2, 3, 4}, XmmReg{10, 20, 30, 40}, true);
        assert(r.lo == 2 && r.hi == 20 && r.lo2 == 4 && r.hi2 == 40);

        r = xmm_pshuflw(XmmReg{0x0004000300020001ULL, 0x0008000700060005ULL, 0, 0}, 0x1B);
        assert(r.lo == 0x0001000200030004ULL && r.hi == 0x0008000700060005ULL);
        r = xmm_pshufhw(XmmReg{0x0004000300020001ULL, 0x0008000700060005ULL, 0, 0}, 0x1B);
        assert(r.lo == 0x0004000300020001ULL && r.hi == 0x0005000600070008ULL);

        const uint32_t ba[4] = {1, 2, 3, 4}, bb[4] = {10, 20, 30, 40};
        uint32_t bout[4];
        r = xmm_blendps(from(ba), from(bb), 0b0101);
        std::memcpy(bout, &r.lo, 16);
        assert(bout[0] == 10 && bout[1] == 2 && bout[2] == 30 && bout[3] == 4);

        r = xmm_pblendvb(XmmReg{0x1122334455667788ULL, 0, 0, 0}, XmmReg{0xAABBCCDDEEFF0011ULL, 0, 0, 0},
                         XmmReg{0x8000800080008000ULL, 0, 0, 0});
        assert(r.lo == 0xAA22CC44EE660088ULL);

        r = xmm_shufpd(XmmReg{1, 2, 3, 4}, XmmReg{10, 20, 30, 40}, 0b0110, true);
        assert(r.lo == 1 && r.hi == 20 && r.lo2 == 4 && r.hi2 == 30);
    }

    // 1. CPU, ALU, xgetbv, mul, and SSE/SIMD semantics verification
    {
        CpuContext ctx{};
        assert(alu_add(&ctx, 0xFFFF'FFFFULL, 1ULL, 4) == 0ULL);
        assert(ctx.zf && ctx.cf && !ctx.sf);

        assert(alu_sub(&ctx, 5ULL, 10ULL, 4) == 0xFFFF'FFFBULL);
        assert(ctx.cf && ctx.sf && !ctx.zf);

        assert(alu_imul(&ctx, static_cast<uint64_t>(-3LL), 7ULL, 8) == static_cast<uint64_t>(-21LL));
        assert(ctx.sf && !ctx.of);

        ctx.rcx = 0;
        exec_xgetbv(&ctx);
        assert(ctx.rax == 0x7ULL && ctx.rdx == 0ULL);

        ctx.rax = 0x100000000ULL;
        alu_mul(&ctx, 0x100000000ULL, 8);
        assert(ctx.rax == 0ULL && ctx.rdx == 1ULL && ctx.cf && ctx.of);

        XmmReg a{}, b{};
        float fa[4] = {1.0f, 2.0f, 3.0f, 4.0f};
        float fb[4] = {2.0f, 3.0f, 4.0f, 5.0f};
        std::memcpy(&a.lo, fa, 16);
        std::memcpy(&b.lo, fb, 16);

        XmmReg mulr = xmm_mulps(a, b);
        XmmReg addr = xmm_addps(a, b);
        XmmReg subr = xmm_subps(b, a);
        float fm[4], fp[4], fs[4];
        std::memcpy(fm, &mulr.lo, 16);
        std::memcpy(fp, &addr.lo, 16);
        std::memcpy(fs, &subr.lo, 16);
        assert(std::fabs(fm[0] - 2.0f) < 1e-6f && std::fabs(fm[3] - 20.0f) < 1e-6f);
        assert(std::fabs(fp[1] - 5.0f) < 1e-6f && std::fabs(fs[2] - 1.0f) < 1e-6f);

        XmmReg ia{}, ib{};
        uint32_t ua[4] = {0x10, 0x20, 0x30, 0x40};
        uint32_t ub[4] = {0x0F, 0xFF, 0x0F, 0xFF};
        std::memcpy(&ia.lo, ua, 16);
        std::memcpy(&ib.lo, ub, 16);
        XmmReg shuf = xmm_pshufd(ia, 0x1B); // reverse lanes: 3,2,1,0
        XmmReg anded = xmm_pand(ia, ib);
        XmmReg shifted = xmm_psrld(ia, 4);
        XmmReg added = xmm_paddd(ia, ib);
        uint32_t rshuf[4], randed[4], rshift[4], radd[4];
        std::memcpy(rshuf, &shuf.lo, 16);
        std::memcpy(randed, &anded.lo, 16);
        std::memcpy(rshift, &shifted.lo, 16);
        std::memcpy(radd, &added.lo, 16);
        assert(rshuf[0] == 0x40 && rshuf[3] == 0x10);
        assert(randed[0] == 0x00 && randed[1] == 0x20);
        assert(rshift[0] == 1 && rshift[3] == 4);
        assert(radd[0] == 0x1F && radd[3] == 0x13F);

        uint64_t slot = 42;
        ctx.rax = 42;
        atomic_cmpxchg(&ctx, reinterpret_cast<uint64_t>(&slot), 99, 8);
        assert(ctx.zf && slot == 99);

        // Bit manipulation, 1-op signed imul, rdtsc, AVX2 64-bit lanes & scalar FP
        assert(alu_bsf(&ctx, 0, 0x18ULL, 8) == 3 && !ctx.zf);
        assert(alu_bsr(&ctx, 0, 0x18ULL, 8) == 4 && !ctx.zf);
        assert(alu_tzcnt(&ctx, 0x20ULL, 8) == 5 && !ctx.cf);
        assert(alu_lzcnt(&ctx, 0x00000001ULL, 4) == 31 && !ctx.cf);
        assert(alu_popcnt(&ctx, 0xF0F0ULL, 8) == 8);
        ctx.rax = static_cast<uint64_t>(-4LL);
        alu_imul1(&ctx, 5ULL, 8);
        assert(ctx.rax == static_cast<uint64_t>(-20LL) && ctx.rdx == 0xFFFFFFFFFFFFFFFFULL);
        exec_rdtsc(&ctx);
        assert((ctx.rax | (ctx.rdx << 32)) > 0);

        XmmReg q1{10, 20, 30, 40}, q2{1, 2, 3, 4};
        XmmReg qs = xmm_paddq(q1, q2, true);
        assert(qs.lo == 11 && qs.hi == 22 && qs.lo2 == 33 && qs.hi2 == 44);
        XmmReg qm = xmm_pmuludq(q1, q2, true);
        assert(qm.lo == 10 && qm.hi == 40 && qm.lo2 == 90 && qm.hi2 == 160);
        XmmReg qr = xmm_psrlq(xmm_psllq(q1, 4, true), 4, true);
        assert(qr.lo == 10 && qr.hi2 == 40);

        XmmReg dval = xmm_cvtsi2sd(XmmReg{}, -42);
        assert(xmm_cvttsd2si(dval) == -42);
        XmmReg fval = xmm_cvtsd2ss(XmmReg{}, dval.lo);
        XmmReg fadd = xmm_scalar_ss(fval, static_cast<uint32_t>(fval.lo), 0);
        XmmReg dback = xmm_cvtss2sd(XmmReg{}, static_cast<uint32_t>(fadd.lo));
        assert(xmm_cvttsd2si(dback) == -84);
        xmm_ucomisd(&ctx, dback.lo, dval.lo);
        assert(ctx.cf && !ctx.zf);

        XmmReg cmp = xmm_cmpps(a, b, 2);
        assert(xmm_extract_u32(cmp, 0) == 0xFFFFFFFFU && xmm_extract_u32(cmp, 3) == 0xFFFFFFFFU);
        XmmReg eq = xmm_pcmpeqd(ia, ia);
        assert(xmm_extract_u32(eq, 2) == 0xFFFFFFFFU);
        XmmReg bl = xmm_blendvps(a, b, cmp);
        assert(xmm_extract_u32(bl, 1) == xmm_extract_u32(b, 1));
    }

    // 2. Metal 4 device + live offscreen MTL4RenderPassDescriptor + DXIL->MSL translation & MTL4Compiler
    const auto caps = metal4_probe_and_init();
    std::cout << "[Test] Metal 4 device=\"" << caps.device_name
              << "\" supported=" << (caps.metal4_supported ? "yes" : "no")
              << " queue=" << caps.has_command_queue
              << " alloc=" << caps.has_command_allocator
              << " compiler=" << caps.has_compiler
              << " argTable=" << caps.has_argument_table << "\n";

    // Build a synthetic DXBC container carrying a DXIL vertex chunk to verify parser + MSL translator
    std::vector<uint8_t> fake_dxbc(64, 0);
    std::memcpy(fake_dxbc.data(), "DXBC", 4);
    uint32_t chunk_count = 1;
    uint32_t chunk_off = 36;
    std::memcpy(fake_dxbc.data() + 28, &chunk_count, 4);
    std::memcpy(fake_dxbc.data() + 32, &chunk_off, 4);
    std::memcpy(fake_dxbc.data() + 36, "DXIL", 4);
    uint32_t chunk_len = 12;
    uint32_t prog_ver = (1U << 16) | 0x0060U; // vertex shader SM 6.0
    std::memcpy(fake_dxbc.data() + 40, &chunk_len, 4);
    std::memcpy(fake_dxbc.data() + 44, &prog_ver, 4);

    const auto msl_res = metal4_translate_dxil_to_msl(fake_dxbc.data(), fake_dxbc.size(), nullptr);
    assert(msl_res.ok && msl_res.dxil_detected && msl_res.entry_point == "vs_main");
    const auto ps_res = metal4_translate_dxil_to_msl(nullptr, 0, "fragment");
    assert(ps_res.ok && ps_res.entry_point == "ps_main");
    const auto cs_res = metal4_translate_dxil_to_msl(nullptr, 0, "compute");
    assert(cs_res.ok && cs_res.entry_point == "cs_main");

    // Verify live Homebrew spirv-cross -> MSL 3.2/4.0 (+ MTL4Compiler when GPU is visible)
    if (metal4_has_spirv_cross() && std::filesystem::exists("/opt/homebrew/bin/spirv-as")) {
        const char* asm_src =
            "OpCapability Shader\n"
            "OpMemoryModel Logical GLSL450\n"
            "OpEntryPoint GLCompute %main \"main\"\n"
            "OpExecutionMode %main LocalSize 1 1 1\n"
            "%void = OpTypeVoid\n"
            "%fn = OpTypeFunction %void\n"
            "%main = OpFunction %void None %fn\n"
            "%entry = OpLabel\n"
            "OpReturn\n"
            "OpFunctionEnd\n";
        std::ofstream af("/tmp/recomp_test_cs.spvasm");
        af << asm_src;
        af.close();
        if (std::system("/opt/homebrew/bin/spirv-as /tmp/recomp_test_cs.spvasm -o /tmp/recomp_test_cs.spv >/dev/null 2>&1") == 0) {
            std::ifstream sf("/tmp/recomp_test_cs.spv", std::ios::binary);
            std::vector<uint8_t> spv((std::istreambuf_iterator<char>(sf)), std::istreambuf_iterator<char>());
            const auto spv_res = metal4_translate_dxil_to_msl(spv.data(), spv.size(), "compute");
            assert(spv_res.ok && spv_res.spirv_detected && spv_res.backend_used == "spirv-cross");
            if (caps.metal4_supported) {
                std::string spv_err;
                assert(metal4_compile_shader_with_mtl4_compiler(spv.data(), spv.size(), "compute", &spv_err));
            }
        }
    }

    if (caps.metal4_supported) {
        assert(caps.has_command_queue);
        assert(caps.has_command_allocator);
        assert(metal4_render_test_frame(256, 256, 0.1f, 0.4f, 0.7f, 1.0f));
        assert(metal4_render_triangle_frame(128, 128));
        assert(metal4_run_compute_test());
        std::string comp_err;
        const bool compiled = metal4_compile_shader_with_mtl4_compiler(
            fake_dxbc.data(), fake_dxbc.size(), "vertex", &comp_err
        );
        if (!compiled) {
            std::cerr << "[Test] MTL4Compiler error: " << comp_err << "\n";
        }
        assert(compiled);
    }

    // 3. Win32 Windowing + D3D12 COM vtable + RootSignature/DescriptorHeap/ArgumentTable + SwapChain
    {
        register_default_win32_shims();
        CpuContext ctx{};
        uint8_t dummy_stack[8192]{};
        ctx.rsp = reinterpret_cast<uint64_t>(dummy_stack + sizeof(dummy_stack) - 128);

        // CreateWindowExW -> CAMetalLayer surface
        ctx.rcx = 0;
        ctx.rdx = 0;
        ctx.r8 = 0;
        ctx.r9 = 0;
        call_import(&ctx, "USER32.dll", "CreateWindowExW", 0);
        const uint64_t hwnd = ctx.rax;
        assert(hwnd != 0);

        // CreateDXGIFactory1 -> D3D12CreateDevice (via Ordinal_101)
        uint64_t factory_slot = 0;
        ctx.rcx = 0;
        ctx.rdx = reinterpret_cast<uint64_t>(&factory_slot);
        call_import(&ctx, "dxgi.dll", "CreateDXGIFactory1", 0);
        assert(ctx.rax == 0 && factory_slot != 0);

        uint64_t dev_slot = 0;
        ctx.rcx = 0;
        ctx.rdx = 0xB000;
        ctx.r8 = 0;
        ctx.r9 = reinterpret_cast<uint64_t>(&dev_slot);
        call_import(&ctx, "d3d12.dll", "Ordinal_101", 0);
        assert(ctx.rax == 0 && dev_slot != 0);

        // D3D12SerializeVersionedRootSignature -> ID3DBlob -> ID3D12Device::CreateRootSignature (slot 16)
        uint64_t blob_slot = 0;
        ctx.rcx = 0;
        ctx.rdx = reinterpret_cast<uint64_t>(&blob_slot);
        call_import(&ctx, "d3d12.dll", "D3D12SerializeVersionedRootSignature", 0);
        assert(ctx.rax == 0 && blob_slot != 0);

        // ID3D12Device::CreateCommandQueue (slot 8) & CreateDescriptorHeap (slot 14)
        uint64_t queue_slot = 0;
        uint64_t dev_vtable = mem_read64(&ctx, dev_slot);
        ctx.rcx = dev_slot;
        ctx.r9 = reinterpret_cast<uint64_t>(&queue_slot);
        call_va(&ctx, mem_read64(&ctx, dev_vtable + 8 * 8));
        assert(ctx.rax == 0 && queue_slot != 0);

        uint32_t heap_desc[4] = {0, 16, 1, 0};
        uint64_t heap_slot = 0;
        ctx.rcx = dev_slot;
        ctx.rdx = reinterpret_cast<uint64_t>(heap_desc);
        ctx.r9 = reinterpret_cast<uint64_t>(&heap_slot);
        call_va(&ctx, mem_read64(&ctx, dev_vtable + 14 * 8));
        assert(ctx.rax == 0 && heap_slot != 0);

        // Full D3D12 COM pipeline: CommandAllocator -> CommandList -> Graphics PSO -> Draw -> Close -> Execute -> SwapChain Present
        uint64_t alloc_slot = 0;
        ctx.rcx = dev_slot;
        ctx.r9 = reinterpret_cast<uint64_t>(&alloc_slot);
        call_va(&ctx, mem_read64(&ctx, dev_vtable + 9 * 8));
        assert(ctx.rax == 0 && alloc_slot != 0);

        uint64_t cmdlist_slot = 0;
        ctx.rcx = dev_slot;
        ctx.r9 = alloc_slot;
        mem_write64(&ctx, ctx.rsp + 0x30, reinterpret_cast<uint64_t>(&cmdlist_slot));
        call_va(&ctx, mem_read64(&ctx, dev_vtable + 12 * 8));
        assert(ctx.rax == 0 && cmdlist_slot != 0);

        uint64_t pso_desc[8]{};
        pso_desc[1] = reinterpret_cast<uint64_t>(fake_dxbc.data());
        pso_desc[2] = fake_dxbc.size();
        uint64_t pso_slot = 0;
        ctx.rcx = dev_slot;
        ctx.rdx = reinterpret_cast<uint64_t>(pso_desc);
        ctx.r9 = reinterpret_cast<uint64_t>(&pso_slot);
        call_va(&ctx, mem_read64(&ctx, dev_vtable + 10 * 8));
        assert(ctx.rax == 0 && pso_slot != 0);

        uint64_t cl_vtable = mem_read64(&ctx, cmdlist_slot);
        ctx.rcx = cmdlist_slot; ctx.rdx = pso_slot;
        call_va(&ctx, mem_read64(&ctx, cl_vtable + 25 * 8));
        ctx.rcx = cmdlist_slot; ctx.rdx = 3; ctx.r8 = 1;
        call_va(&ctx, mem_read64(&ctx, cl_vtable + 12 * 8));
        ctx.rcx = cmdlist_slot;
        call_va(&ctx, mem_read64(&ctx, cl_vtable + 9 * 8));
        assert(ctx.rax == 0);

        uint64_t q_vtable = mem_read64(&ctx, queue_slot);
        ctx.rcx = queue_slot; ctx.rdx = 1; ctx.r8 = reinterpret_cast<uint64_t>(&cmdlist_slot);
        call_va(&ctx, mem_read64(&ctx, q_vtable + 10 * 8));

        uint64_t swapchain_slot = 0;
        uint64_t fac_vtable = mem_read64(&ctx, factory_slot);
        uint32_t sc_desc[12] = {640, 480, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0};
        ctx.rcx = factory_slot; ctx.rdx = queue_slot; ctx.r8 = hwnd; ctx.r9 = reinterpret_cast<uint64_t>(sc_desc);
        mem_write64(&ctx, ctx.rsp + 0x30, reinterpret_cast<uint64_t>(&swapchain_slot));
        call_va(&ctx, mem_read64(&ctx, fac_vtable + 15 * 8));
        assert(ctx.rax == 0 && swapchain_slot != 0);
        uint64_t sc_vtable = mem_read64(&ctx, swapchain_slot);
        ctx.rcx = swapchain_slot; ctx.rdx = 1; ctx.r8 = 0;
        call_va(&ctx, mem_read64(&ctx, sc_vtable + 8 * 8));
        assert(ctx.rax == 0);

        // Audited graphics methods that must populate their outputs:
        // ID3D12Device::CreateCommandSignature (slot 41), GetResourceAllocationInfo (slot 25),
        // GetCustomHeapProperties (slot 26), GetAdapterLuid (slot 43), CreatePipelineState (slot 47),
        // CheckFeatureSupport (features 12, 22, 27, 30)
        {
            uint64_t cmd_sig = 0;
            ctx.rcx = dev_slot; ctx.rdx = 0; ctx.r8 = 0; ctx.r9 = 0;
            mem_write64(&ctx, ctx.rsp + 0x20, reinterpret_cast<uint64_t>(&cmd_sig));
            call_va(&ctx, mem_read64(&ctx, dev_vtable + 41 * 8));
            assert(ctx.rax == 0 && cmd_sig != 0);

            uint64_t alloc_info[2] = {0, 0};
            ctx.rcx = dev_slot; ctx.rdx = reinterpret_cast<uint64_t>(alloc_info); ctx.r8 = 0; ctx.r9 = 0;
            call_va(&ctx, mem_read64(&ctx, dev_vtable + 25 * 8));
            assert(ctx.rax == reinterpret_cast<uint64_t>(alloc_info) && alloc_info[0] >= 65536 && alloc_info[1] == 65536);

            uint32_t custom_heap[5]{};
            ctx.rcx = dev_slot; ctx.rdx = reinterpret_cast<uint64_t>(custom_heap); ctx.r8 = 0; ctx.r9 = 1;
            call_va(&ctx, mem_read64(&ctx, dev_vtable + 26 * 8));
            assert(ctx.rax == reinterpret_cast<uint64_t>(custom_heap) && custom_heap[0] == 4);

            uint32_t luid[2]{};
            ctx.rcx = dev_slot; ctx.rdx = reinterpret_cast<uint64_t>(luid);
            call_va(&ctx, mem_read64(&ctx, dev_vtable + 43 * 8));
            assert(ctx.rax == reinterpret_cast<uint64_t>(luid) && luid[0] == 0x106B);

            uint64_t stream_pso = 0;
            ctx.rcx = dev_slot; ctx.rdx = 0; ctx.r8 = 0; ctx.r9 = reinterpret_cast<uint64_t>(&stream_pso);
            call_va(&ctx, mem_read64(&ctx, dev_vtable + 47 * 8));
            assert(ctx.rax == 0 && stream_pso != 0);

            uint32_t root_ver = 0x3;
            ctx.rcx = dev_slot; ctx.rdx = 12; ctx.r8 = reinterpret_cast<uint64_t>(&root_ver); ctx.r9 = 4;
            call_va(&ctx, mem_read64(&ctx, dev_vtable + 13 * 8));
            assert(ctx.rax == 0 && root_ver == 0x2);

            uint32_t existing_heaps = 0xDEADBEEFU;
            ctx.rcx = dev_slot; ctx.rdx = 22; ctx.r8 = reinterpret_cast<uint64_t>(&existing_heaps); ctx.r9 = 4;
            call_va(&ctx, mem_read64(&ctx, dev_vtable + 13 * 8));
            assert(ctx.rax == 0 && existing_heaps == 0);

            uint32_t opts5[3] = {1, 2, 3};
            ctx.rcx = dev_slot; ctx.rdx = 27; ctx.r8 = reinterpret_cast<uint64_t>(opts5); ctx.r9 = 12;
            call_va(&ctx, mem_read64(&ctx, dev_vtable + 13 * 8));
            assert(ctx.rax == 0 && opts5[0] == 0 && opts5[1] == 0 && opts5[2] == 0);

            // ID3D12Fence::SetEventOnCompletion (slot 9) + Signal (slot 10)
            uint64_t fence_slot = 0;
            ctx.rcx = dev_slot; ctx.rdx = 0; ctx.r8 = 0; ctx.r9 = 0;
            mem_write64(&ctx, ctx.rsp + 0x20, reinterpret_cast<uint64_t>(&fence_slot));
            call_va(&ctx, mem_read64(&ctx, dev_vtable + 36 * 8));
            assert(ctx.rax == 0 && fence_slot != 0);
            uint64_t ev = create_win32_event_handle(true, false);
            uint64_t f_vt = mem_read64(&ctx, fence_slot);
            ctx.rcx = fence_slot; ctx.rdx = 5; ctx.r8 = ev;
            call_va(&ctx, mem_read64(&ctx, f_vt + 9 * 8));
            assert(ctx.rax == 0);
            ctx.rcx = ev; ctx.rdx = 0;
            call_import(&ctx, "KERNEL32.dll", "WaitForSingleObject", 0);
            assert(ctx.rax == 0x102ULL); // WAIT_TIMEOUT before signal
            ctx.rcx = fence_slot; ctx.rdx = 5;
            call_va(&ctx, mem_read64(&ctx, f_vt + 10 * 8));
            assert(ctx.rax == 0);
            ctx.rcx = ev; ctx.rdx = 0;
            call_import(&ctx, "KERNEL32.dll", "WaitForSingleObject", 0);
            assert(ctx.rax == 0); // WAIT_OBJECT_0 after signal
            ctx.rcx = ev;
            call_import(&ctx, "KERNEL32.dll", "CloseHandle", 0);

            // IDXGIFactory5::CheckFeatureSupport (slot 28) & IDXGIAdapter3::RegisterVideoMemoryBudgetChangeNotificationEvent (slot 16)
            uint32_t allow_tearing = 0;
            ctx.rcx = factory_slot; ctx.rdx = 0; ctx.r8 = reinterpret_cast<uint64_t>(&allow_tearing); ctx.r9 = 4;
            call_va(&ctx, mem_read64(&ctx, fac_vtable + 28 * 8));
            assert(ctx.rax == 0 && allow_tearing == 1);

            uint64_t adapter_slot = 0;
            ctx.rcx = factory_slot; ctx.rdx = 0; ctx.r8 = reinterpret_cast<uint64_t>(&adapter_slot);
            call_va(&ctx, mem_read64(&ctx, fac_vtable + 7 * 8));
            assert(ctx.rax == 0 && adapter_slot != 0);
            uint64_t ad_vt = mem_read64(&ctx, adapter_slot);
            uint32_t budget_cookie = 0;
            ctx.rcx = adapter_slot; ctx.rdx = 0; ctx.r8 = reinterpret_cast<uint64_t>(&budget_cookie);
            call_va(&ctx, mem_read64(&ctx, ad_vt + 16 * 8));
            assert(ctx.rax == 0 && budget_cookie != 0);

            // ID3D12Object::GetPrivateData (slot 3) & SetPrivateData (slot 4)
            const uint8_t test_guid[16] = {
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01
            };
            uint32_t pd_size = 1;
            uint8_t pd_val = 0x55;
            ctx.rcx = cmdlist_slot;
            ctx.rdx = reinterpret_cast<uint64_t>(test_guid);
            ctx.r8 = reinterpret_cast<uint64_t>(&pd_size);
            ctx.r9 = reinterpret_cast<uint64_t>(&pd_val);
            call_va(&ctx, mem_read64(&ctx, cl_vtable + 3 * 8));
            assert(ctx.rax == 0x887A0002ULL && pd_size == 0); // DXGI_ERROR_NOT_FOUND before set

            uint8_t set_val = 1;
            ctx.rcx = cmdlist_slot;
            ctx.rdx = reinterpret_cast<uint64_t>(test_guid);
            ctx.r8 = 1;
            ctx.r9 = reinterpret_cast<uint64_t>(&set_val);
            call_va(&ctx, mem_read64(&ctx, cl_vtable + 4 * 8));
            assert(ctx.rax == 0);

            pd_size = 1;
            pd_val = 0;
            ctx.rcx = cmdlist_slot;
            ctx.rdx = reinterpret_cast<uint64_t>(test_guid);
            ctx.r8 = reinterpret_cast<uint64_t>(&pd_size);
            ctx.r9 = reinterpret_cast<uint64_t>(&pd_val);
            call_va(&ctx, mem_read64(&ctx, cl_vtable + 3 * 8));
            assert(ctx.rax == 0 && pd_size == 1 && pd_val == 1);

            // Clear private data via SetPrivateData(guid, 0, nullptr)
            ctx.rcx = cmdlist_slot;
            ctx.rdx = reinterpret_cast<uint64_t>(test_guid);
            ctx.r8 = 0;
            ctx.r9 = 0;
            call_va(&ctx, mem_read64(&ctx, cl_vtable + 4 * 8));
            assert(ctx.rax == 0);

            pd_size = 1;
            ctx.rcx = cmdlist_slot;
            ctx.rdx = reinterpret_cast<uint64_t>(test_guid);
            ctx.r8 = reinterpret_cast<uint64_t>(&pd_size);
            ctx.r9 = reinterpret_cast<uint64_t>(&pd_val);
            call_va(&ctx, mem_read64(&ctx, cl_vtable + 3 * 8));
            assert(ctx.rax == 0x887A0002ULL);

            // IDXGIObject::GetPrivateData (slot 5) & SetPrivateData (slot 3)
            pd_size = 1;
            ctx.rcx = adapter_slot;
            ctx.rdx = reinterpret_cast<uint64_t>(test_guid);
            ctx.r8 = reinterpret_cast<uint64_t>(&pd_size);
            ctx.r9 = reinterpret_cast<uint64_t>(&pd_val);
            call_va(&ctx, mem_read64(&ctx, ad_vt + 5 * 8));
            assert(ctx.rax == 0x887A0002ULL);

            uint32_t dxgi_in = 0x12345678U;
            ctx.rcx = adapter_slot;
            ctx.rdx = reinterpret_cast<uint64_t>(test_guid);
            ctx.r8 = 4;
            ctx.r9 = reinterpret_cast<uint64_t>(&dxgi_in);
            call_va(&ctx, mem_read64(&ctx, ad_vt + 3 * 8));
            assert(ctx.rax == 0);

            uint32_t dxgi_out = 0;
            pd_size = 4;
            ctx.rcx = adapter_slot;
            ctx.rdx = reinterpret_cast<uint64_t>(test_guid);
            ctx.r8 = reinterpret_cast<uint64_t>(&pd_size);
            ctx.r9 = reinterpret_cast<uint64_t>(&dxgi_out);
            call_va(&ctx, mem_read64(&ctx, ad_vt + 5 * 8));
            assert(ctx.rax == 0 && pd_size == 4 && dxgi_out == 0x12345678U);

            // _beginthreadex (CREATE_SUSPENDED) + ResumeThread + WaitForSingleObject
            static std::atomic<uint64_t> s_thread_arg{0};
            s_thread_arg.store(0);
            constexpr uint64_t kTestThreadProcVa = 0x149990010ULL;
            register_function(kTestThreadProcVa, [](CpuContext* tctx) {
                s_thread_arg.store(tctx->rcx);
                tctx->rax = 0;
            });
            uint32_t tid_out = 0;
            ctx.rcx = 0;
            ctx.rdx = 0;
            ctx.r8 = kTestThreadProcVa;
            ctx.r9 = 0xCAFEBABEULL;
            mem_write64(&ctx, ctx.rsp + 0x20, 4ULL); // CREATE_SUSPENDED
            mem_write64(&ctx, ctx.rsp + 0x28, reinterpret_cast<uint64_t>(&tid_out));
            call_import(&ctx, "api-ms-win-crt-runtime-l1-1-0.dll", "_beginthreadex", 0);
            mem_write64(&ctx, ctx.rsp + 0x20, 0ULL);
            mem_write64(&ctx, ctx.rsp + 0x28, 0ULL);
            const uint64_t h_thread = ctx.rax;
            assert(h_thread != 0 && tid_out != 0);
            ctx.rcx = h_thread;
            call_import(&ctx, "KERNEL32.dll", "ResumeThread", 0);
            assert(ctx.rax == 1);
            ctx.rcx = h_thread;
            ctx.rdx = 5000;
            call_import(&ctx, "KERNEL32.dll", "WaitForSingleObject", 0);
            assert(ctx.rax == 0 && s_thread_arg.load() == 0xCAFEBABEULL);
            ctx.rcx = h_thread;
            call_import(&ctx, "KERNEL32.dll", "CloseHandle", 0);

            // CreateMutexA (initial owner) + recursive WaitForSingleObject + ReleaseMutex
            ctx.rcx = 0;
            ctx.rdx = 1; // bInitialOwner = TRUE
            ctx.r8 = 0;
            call_import(&ctx, "KERNEL32.dll", "CreateMutexA", 0);
            const uint64_t h_mtx = ctx.rax;
            assert(h_mtx != 0);
            ctx.rcx = h_mtx;
            ctx.rdx = 100;
            call_import(&ctx, "KERNEL32.dll", "WaitForSingleObject", 0);
            assert(ctx.rax == 0);
            ctx.rcx = h_mtx;
            call_import(&ctx, "KERNEL32.dll", "ReleaseMutex", 0);
            assert(ctx.rax == 1);
            ctx.rcx = h_mtx;
            call_import(&ctx, "KERNEL32.dll", "ReleaseMutex", 0);
            assert(ctx.rax == 1);
            ctx.rcx = h_mtx;
            call_import(&ctx, "KERNEL32.dll", "ReleaseMutex", 0);
            assert(ctx.rax == 0); // already released
            ctx.rcx = h_mtx;
            call_import(&ctx, "KERNEL32.dll", "CloseHandle", 0);
        }

        // Steam API, DirectStorage, PhysX smoke checks
        ctx.rcx = 0; ctx.rdx = 0;
        call_import(&ctx, "steam_api64.dll", "SteamAPI_RestartAppIfNecessary", 0);
        ctx.rcx = 0; ctx.rdx = 0;
        call_import(&ctx, "steam_api64.dll", "SteamInternal_SteamAPI_Init", 0);
        // Without a working Steam session the bridge must not claim any subscription.
        if (ctx.rax != 0) {
            const char apps_version[] = "STEAMAPPS_INTERFACE_VERSION008";
            ctx.rcx = 0; ctx.rdx = reinterpret_cast<uint64_t>(apps_version);
            call_import(&ctx, "steam_api64.dll", "SteamInternal_FindOrCreateUserInterface", 0);
            const uint64_t apps = ctx.rax;
            const uint64_t apps_vt = mem_read64(&ctx, apps);
            ctx.rcx = apps;
            call_va(&ctx, mem_read64(&ctx, apps_vt));
            assert(ctx.rax == 0); // BIsSubscribed
            ctx.rcx = apps; ctx.rdx = 3768760;
            call_va(&ctx, mem_read64(&ctx, apps_vt + 6 * 8));
            assert(ctx.rax == 0); // BIsSubscribedApp
            std::printf("[test] Steam unavailable: subscription queries answered no\n");

            const char user_version[] = "SteamUser023";
            ctx.rcx = 0; ctx.rdx = reinterpret_cast<uint64_t>(user_version);
            call_import(&ctx, "steam_api64.dll", "SteamInternal_FindOrCreateUserInterface", 0);
            const uint64_t user = ctx.rax;
            assert(user != 0);
            const uint64_t user_vt = mem_read64(&ctx, user);
            ctx.rcx = user;
            call_va(&ctx, mem_read64(&ctx, user_vt + 0 * 8));
            assert(ctx.rax == 0); // GetHSteamUser
            ctx.rcx = user;
            call_va(&ctx, mem_read64(&ctx, user_vt + 1 * 8));
            assert(ctx.rax == 0); // BLoggedOn
            uint64_t steam_id_out = 0xDEADBEEFCAFEBABEULL;
            ctx.rcx = user;
            ctx.rdx = reinterpret_cast<uint64_t>(&steam_id_out);
            call_va(&ctx, mem_read64(&ctx, user_vt + 2 * 8));
            assert(ctx.rax == reinterpret_cast<uint64_t>(&steam_id_out) && steam_id_out == 0); // GetSteamID
            std::printf("[test] Steam unavailable: ISteamUser queries returned 0\n");
        }

        uint64_t ds_factory = 0;
        ctx.rdx = reinterpret_cast<uint64_t>(&ds_factory);
        call_import(&ctx, "DSTORAGE.dll", "DStorageGetFactory", 0);
        assert(ctx.rax == 0 && ds_factory != 0);

        // End-to-end DirectStorage OpenFile -> CreateQueue -> EnqueueRequest -> Submit reading real PipelineCache.bin magic
        if (std::filesystem::exists("/Users/katoaroosultan/Games/007 First Light/Retail/PipelineCache.bin")) {
            uint64_t dsf_vt = mem_read64(&ctx, ds_factory);
            std::vector<uint16_t> wp;
            for (char c : std::string("PipelineCache.bin")) wp.push_back(static_cast<uint16_t>(c));
            wp.push_back(0);
            uint64_t ds_file = 0, ds_queue = 0;
            ctx.rcx = ds_factory; ctx.rdx = reinterpret_cast<uint64_t>(wp.data()); ctx.r8 = 0; ctx.r9 = reinterpret_cast<uint64_t>(&ds_file);
            call_va(&ctx, mem_read64(&ctx, dsf_vt + 4 * 8));
            assert(ctx.rax == 0 && ds_file != 0);
            ctx.rcx = ds_factory; ctx.rdx = 0; ctx.r8 = 0; ctx.r9 = reinterpret_cast<uint64_t>(&ds_queue);
            call_va(&ctx, mem_read64(&ctx, dsf_vt + 3 * 8));
            assert(ctx.rax == 0 && ds_queue != 0);
            uint8_t magic[4]{};
            uint64_t req[8]{};
            req[1] = ds_file; req[2] = 0; req[3] = 4; req[4] = reinterpret_cast<uint64_t>(magic); req[5] = 4;
            uint64_t dsq_vt = mem_read64(&ctx, ds_queue);
            ctx.rcx = ds_queue; ctx.rdx = reinterpret_cast<uint64_t>(req);
            call_va(&ctx, mem_read64(&ctx, dsq_vt + 3 * 8));
            ctx.rcx = ds_queue;
            call_va(&ctx, mem_read64(&ctx, dsq_vt + 7 * 8));
            assert(std::memcmp(magic, "KNPS", 4) == 0);
        }

        // Verify extended UCRT math + live Input (keyboard/mouse/GameController) + CoreAudio ring buffer
        {
            double x = 9.0; uint64_t xb = 0; std::memcpy(&xb, &x, 8);
            ctx.xmm[0].lo = xb;
            call_import(&ctx, "api-ms-win-crt-math-l1-1-0.dll", "sqrt", 0);
            double r = 0.0; std::memcpy(&r, &ctx.xmm[0].lo, 8);
            assert(std::fabs(r - 3.0) < 1e-6);

            input_on_key_event(0x0D, true); // macOS 'W' key
            ctx.rcx = 'W';
            call_import(&ctx, "USER32.dll", "GetAsyncKeyState", 0);
            assert((ctx.rax & 0x8000U) != 0);
            input_on_key_event(0x0D, false);

            input_on_mouse_move(800, 450);
            int32_t pt[2]{};
            ctx.rcx = reinterpret_cast<uint64_t>(pt);
            call_import(&ctx, "USER32.dll", "GetCursorPos", 0);
            assert(pt[0] == 800 && pt[1] == 450);

            assert(audio_init(48000, 2));
            float silence[128]{};
            assert(audio_push_pcm_f32(silence, 64) == 64);
            audio_shutdown();

            // Verify native ARM64 PhysX 3D math & segment distance
            float p0[3] = {0.0f, 0.0f, 0.0f}, d0[3] = {1.0f, 0.0f, 0.0f};
            float p1[3] = {0.0f, 3.0f, 0.0f}, d1[3] = {1.0f, 0.0f, 0.0f};
            ctx.rcx = reinterpret_cast<uint64_t>(p0);
            ctx.rdx = reinterpret_cast<uint64_t>(d0);
            ctx.r8 = reinterpret_cast<uint64_t>(p1);
            ctx.r9 = reinterpret_cast<uint64_t>(d1);
            mem_write64(&ctx, ctx.rsp + 0x28, 0);
            mem_write64(&ctx, ctx.rsp + 0x30, 0);
            call_import(&ctx, "PhysXCommon_64.dll", "?distanceSegmentSegmentSquared@Gu@physx@@YAMAEBVPxVec3@2@000PEAM1@Z", 0);
            float dist2 = 0.0f; uint32_t db = static_cast<uint32_t>(ctx.xmm[0].lo); std::memcpy(&dist2, &db, 4);
            assert(std::fabs(dist2 - 9.0f) < 1e-4f);
        }

        call_import(&ctx, "PhysXFoundation_64.dll", "PxCreateFoundation", 0);
        assert(ctx.rax != 0);
        call_import(&ctx, "PhysX_64.dll", "PxCreateBasePhysics", 0);
        assert(ctx.rax != 0);

        // Win32 CreateThread + WaitForSingleObject + CloseHandle
        constexpr uint64_t kTestThreadVA = 0x149999000ULL;
        register_function(kTestThreadVA, &test_guest_thread_entry);
        ctx.rcx = 0;
        ctx.rdx = 0;
        ctx.r8 = kTestThreadVA;
        ctx.r9 = 0x007CAFEULL;
        call_import(&ctx, "KERNEL32.dll", "CreateThread", 0);
        const uint64_t th = ctx.rax;
        assert(th != 0);
        ctx.rcx = th;
        ctx.rdx = 5000;
        call_import(&ctx, "KERNEL32.dll", "WaitForSingleObject", 0);
        assert(ctx.rax == 0 && g_thread_param_seen.load() == 0x007CAFEULL);
        ctx.rcx = th;
        call_import(&ctx, "KERNEL32.dll", "CloseHandle", 0);

        // These must be the real implementations, not stubs registered over them.
        g_thread_param_seen.store(0);
        ctx.rcx = 0; ctx.rdx = 0; ctx.r8 = kTestThreadVA; ctx.r9 = 0xBEEFULL;
        mem_write64(&ctx, ctx.rsp + 0x20, 4); // creation flags: CREATE_SUSPENDED
        mem_write64(&ctx, ctx.rsp + 0x28, 0); // thread id out-pointer
        call_import(&ctx, "api-ms-win-crt-runtime-l1-1-0.dll", "_beginthreadex", 0);
        const uint64_t suspended = ctx.rax;
        assert(suspended != 0);
        ctx.rcx = suspended; ctx.rdx = 20;
        call_import(&ctx, "KERNEL32.dll", "WaitForSingleObject", 0);
        assert(ctx.rax == 0x102 && g_thread_param_seen.load() == 0); // not running yet
        ctx.rcx = suspended;
        call_import(&ctx, "KERNEL32.dll", "ResumeThread", 0);
        assert(ctx.rax == 1);
        ctx.rcx = suspended; ctx.rdx = 5000;
        call_import(&ctx, "KERNEL32.dll", "WaitForSingleObject", 0);
        assert(ctx.rax == 0 && g_thread_param_seen.load() == 0xBEEFULL);

        ctx.rcx = 0; ctx.rdx = 1; ctx.r8 = 0; // initially owned by this thread
        call_import(&ctx, "KERNEL32.dll", "CreateMutexA", 0);
        const uint64_t mutex = ctx.rax;
        ctx.rcx = mutex;
        call_import(&ctx, "KERNEL32.dll", "ReleaseMutex", 0);
        assert(ctx.rax == 1);
        ctx.rcx = mutex;
        call_import(&ctx, "KERNEL32.dll", "ReleaseMutex", 0);
        assert(ctx.rax == 0); // no longer owned

        uint64_t events[2]{};
        for (int i = 0; i < 2; ++i) {
            ctx.rcx = 0; ctx.rdx = 0; ctx.r8 = (i == 1); ctx.r9 = 0; // only the second is signaled
            call_import(&ctx, "KERNEL32.dll", "CreateEventW", 0);
            events[i] = ctx.rax;
        }
        ctx.rcx = 2; ctx.rdx = reinterpret_cast<uint64_t>(events); ctx.r8 = 0; ctx.r9 = 100;
        call_import(&ctx, "KERNEL32.dll", "WaitForMultipleObjects", 0);
        assert(ctx.rax == 1);
        ctx.rcx = 2; ctx.rdx = reinterpret_cast<uint64_t>(events); ctx.r8 = 0; ctx.r9 = 20;
        call_import(&ctx, "KERNEL32.dll", "WaitForMultipleObjects", 0);
        assert(ctx.rax == 0x102); // auto-reset: the signal was consumed
    }

    // 4. Real 007FirstLight.exe PE mapping + Win32 CreateFileW/ReadFile verification if present on disk
    const std::string exe_path = "/Users/katoaroosultan/Games/007 First Light/Retail/007FirstLight.exe";
    if (std::filesystem::exists(exe_path)) {
        LoadedPEInfo info{};
        std::string err;
        const bool loaded = load_pe_into_runtime(exe_path, info, err);
        assert(loaded);
        assert(info.image_base == 0x140000000ULL);
        assert(info.tls_callbacks.size() == 2);

        // Read MZ header via Win32 CreateFileW + ReadFile shim
        CpuContext ctx{};
        uint8_t dummy_stack[4096]{};
        ctx.rsp = reinterpret_cast<uint64_t>(dummy_stack + sizeof(dummy_stack) - 64);
        std::vector<uint16_t> wpath;
        for (char c : std::string("007FirstLight.exe")) wpath.push_back(static_cast<uint16_t>(c));
        wpath.push_back(0);
        ctx.rcx = reinterpret_cast<uint64_t>(wpath.data());
        ctx.rdx = 0x80000000ULL; // GENERIC_READ
        mem_write64(&ctx, ctx.rsp + 0x20, 3ULL); // OPEN_EXISTING (arg 4 at rsp+0x28 after call push)
        call_import(&ctx, "KERNEL32.dll", "CreateFileW", 0);
        const uint64_t fh = ctx.rax;
        assert(fh != 0xFFFFFFFFFFFFFFFFULL);

        uint8_t mz[4]{};
        uint32_t bytes_read = 0;
        ctx.rcx = fh;
        ctx.rdx = reinterpret_cast<uint64_t>(mz);
        ctx.r8 = 2;
        ctx.r9 = reinterpret_cast<uint64_t>(&bytes_read);
        call_import(&ctx, "KERNEL32.dll", "ReadFile", 0);
        assert(ctx.rax == 1 && bytes_read == 2 && mz[0] == 'M' && mz[1] == 'Z');

        ctx.rcx = fh;
        call_import(&ctx, "KERNEL32.dll", "CloseHandle", 0);

        std::cout << "[Test] Loaded 007FirstLight.exe image_base=0x" << std::hex << info.image_base
                  << " entry=0x" << info.entry_va << std::dec << "\n";
        teardown_runtime_memory();
    }

    // 5. Real 007 First Light PipelineCache.bin DXIL shader extraction + translation (+ MTL4Compiler on GPU)
    const std::string cache_path = "/Users/katoaroosultan/Games/007 First Light/Retail/PipelineCache.bin";
    if (std::filesystem::exists(cache_path)) {
        std::ifstream cf(cache_path, std::ios::binary);
        std::vector<uint8_t> head(512 * 1024);
        cf.read(reinterpret_cast<char*>(head.data()), static_cast<std::streamsize>(head.size()));
        head.resize(static_cast<size_t>(cf.gcount()));

        size_t pos = 0, verified = 0, gpu_compiled = 0;
        while (verified < 8 && pos + 32 <= head.size()) {
            if (std::memcmp(head.data() + pos, "DXBC", 4) != 0) { ++pos; continue; }
            uint32_t sz = 0;
            std::memcpy(&sz, head.data() + pos + 24, 4);
            if (sz < 32 || pos + sz > head.size()) { pos += 4; continue; }
            const auto res = metal4_translate_dxil_to_msl(head.data() + pos, sz, nullptr);
            assert(res.ok && res.dxil_detected);
            if (caps.metal4_supported) {
                std::string cerr_str;
                assert(metal4_compile_shader_with_mtl4_compiler(head.data() + pos, sz, nullptr, &cerr_str));
                ++gpu_compiled;
            }
            ++verified;
            pos += sz;
        }
        assert(verified == 8);
        std::cout << "[Test] PipelineCache.bin real DXIL shaders verified=" << verified
                  << " mtl4_compiled=" << gpu_compiled << "\n";
    }

    metal4_shutdown();
    std::cout << "All Metal 4 recomp runtime tests passed.\n";
    return 0;
}

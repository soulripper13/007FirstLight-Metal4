#include "lifter.hpp"

#include <capstone/capstone.h>

#include <algorithm>
#include <cctype>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <set>
#include <sstream>
#include <unordered_set>

namespace fs = std::filesystem;

namespace recomp {

namespace {

std::string hex_u64(uint64_t val) {
    std::ostringstream os;
    os << "0x" << std::hex << val << "ULL";
    return os.str();
}

std::string func_symbol(uint64_t va) {
    std::ostringstream os;
    os << "sub_" << std::hex << va;
    return os.str();
}

struct RegDescriptor {
    const char* field = nullptr;
    int width_bits = 64;
    bool high_byte = false;
    bool is_xmm = false;
    int xmm_index = -1;
};

RegDescriptor describe_reg(x86_reg reg) {
    switch (reg) {
    case X86_REG_RAX: return {"rax", 64};
    case X86_REG_EAX: return {"rax", 32};
    case X86_REG_AX:  return {"rax", 16};
    case X86_REG_AL:  return {"rax", 8};
    case X86_REG_AH:  return {"rax", 8, true};

    case X86_REG_RBX: return {"rbx", 64};
    case X86_REG_EBX: return {"rbx", 32};
    case X86_REG_BX:  return {"rbx", 16};
    case X86_REG_BL:  return {"rbx", 8};
    case X86_REG_BH:  return {"rbx", 8, true};

    case X86_REG_RCX: return {"rcx", 64};
    case X86_REG_ECX: return {"rcx", 32};
    case X86_REG_CX:  return {"rcx", 16};
    case X86_REG_CL:  return {"rcx", 8};
    case X86_REG_CH:  return {"rcx", 8, true};

    case X86_REG_RDX: return {"rdx", 64};
    case X86_REG_EDX: return {"rdx", 32};
    case X86_REG_DX:  return {"rdx", 16};
    case X86_REG_DL:  return {"rdx", 8};
    case X86_REG_DH:  return {"rdx", 8, true};

    case X86_REG_RSI: return {"rsi", 64};
    case X86_REG_ESI: return {"rsi", 32};
    case X86_REG_SI:  return {"rsi", 16};
    case X86_REG_SIL: return {"rsi", 8};

    case X86_REG_RDI: return {"rdi", 64};
    case X86_REG_EDI: return {"rdi", 32};
    case X86_REG_DI:  return {"rdi", 16};
    case X86_REG_DIL: return {"rdi", 8};

    case X86_REG_RBP: return {"rbp", 64};
    case X86_REG_EBP: return {"rbp", 32};
    case X86_REG_BP:  return {"rbp", 16};
    case X86_REG_BPL: return {"rbp", 8};

    case X86_REG_RSP: return {"rsp", 64};
    case X86_REG_ESP: return {"rsp", 32};
    case X86_REG_SP:  return {"rsp", 16};
    case X86_REG_SPL: return {"rsp", 8};

    case X86_REG_R8:  return {"r8", 64};
    case X86_REG_R8D: return {"r8", 32};
    case X86_REG_R8W: return {"r8", 16};
    case X86_REG_R8B: return {"r8", 8};

    case X86_REG_R9:  return {"r9", 64};
    case X86_REG_R9D: return {"r9", 32};
    case X86_REG_R9W: return {"r9", 16};
    case X86_REG_R9B: return {"r9", 8};

    case X86_REG_R10:  return {"r10", 64};
    case X86_REG_R10D: return {"r10", 32};
    case X86_REG_R10W: return {"r10", 16};
    case X86_REG_R10B: return {"r10", 8};

    case X86_REG_R11:  return {"r11", 64};
    case X86_REG_R11D: return {"r11", 32};
    case X86_REG_R11W: return {"r11", 16};
    case X86_REG_R11B: return {"r11", 8};

    case X86_REG_R12:  return {"r12", 64};
    case X86_REG_R12D: return {"r12", 32};
    case X86_REG_R12W: return {"r12", 16};
    case X86_REG_R12B: return {"r12", 8};

    case X86_REG_R13:  return {"r13", 64};
    case X86_REG_R13D: return {"r13", 32};
    case X86_REG_R13W: return {"r13", 16};
    case X86_REG_R13B: return {"r13", 8};

    case X86_REG_R14:  return {"r14", 64};
    case X86_REG_R14D: return {"r14", 32};
    case X86_REG_R14W: return {"r14", 16};
    case X86_REG_R14B: return {"r14", 8};

    case X86_REG_R15:  return {"r15", 64};
    case X86_REG_R15D: return {"r15", 32};
    case X86_REG_R15W: return {"r15", 16};
    case X86_REG_R15B: return {"r15", 8};

    default:
        if (reg >= X86_REG_XMM0 && reg <= X86_REG_XMM15) {
            return {"xmm", 128, false, true, static_cast<int>(reg - X86_REG_XMM0)};
        }
        if (reg >= X86_REG_YMM0 && reg <= X86_REG_YMM15) {
            return {"xmm", 256, false, true, static_cast<int>(reg - X86_REG_YMM0)};
        }
        return {};
    }
}

std::string emit_ea(const cs_insn& insn, const x86_op_mem& mem) {
    if (mem.segment == X86_REG_GS) {
        std::ostringstream os;
        os << "(ctx->teb_addr + " << static_cast<uint64_t>(mem.disp) << "ULL)";
        return os.str();
    }
    if (mem.base == X86_REG_RIP) {
        const uint64_t target = insn.address + insn.size + static_cast<int64_t>(mem.disp);
        return hex_u64(target);
    }

    std::ostringstream os;
    bool first = true;
    os << "(";
    if (mem.base != X86_REG_INVALID) {
        auto desc = describe_reg(mem.base);
        if (desc.field) {
            if (desc.width_bits == 32) {
                os << "static_cast<uint64_t>(static_cast<uint32_t>(ctx->" << desc.field << "))";
            } else {
                os << "ctx->" << desc.field;
            }
            first = false;
        }
    }
    if (mem.index != X86_REG_INVALID) {
        auto desc = describe_reg(mem.index);
        if (desc.field) {
            if (!first) os << " + ";
            if (desc.width_bits == 32) {
                os << "(static_cast<uint64_t>(static_cast<uint32_t>(ctx->" << desc.field << ")) * " << mem.scale << "ULL)";
            } else {
                os << "(ctx->" << desc.field << " * " << mem.scale << "ULL)";
            }
            first = false;
        }
    }
    if (mem.disp != 0 || first) {
        if (!first) os << " + ";
        os << "static_cast<uint64_t>(" << mem.disp << "LL)";
    }
    os << ")";
    return os.str();
}

std::string emit_read_reg(const RegDescriptor& d) {
    if (!d.field) return "0ULL";
    if (d.high_byte) return std::string("((ctx->") + d.field + " >> 8) & 0xFFULL)";
    switch (d.width_bits) {
    case 8:  return std::string("(ctx->") + d.field + " & 0xFFULL)";
    case 16: return std::string("(ctx->") + d.field + " & 0xFFFFULL)";
    case 32: return std::string("(ctx->") + d.field + " & 0xFFFFFFFFULL)";
    default: return std::string("ctx->") + d.field;
    }
}

std::string emit_write_reg(const RegDescriptor& d, const std::string& expr) {
    if (!d.field) return "";
    if (d.high_byte) {
        return std::string("ctx->") + d.field + " = (ctx->" + d.field + " & ~0xFF00ULL) | (((" + expr + ") & 0xFFULL) << 8);";
    }
    switch (d.width_bits) {
    case 8:
        return std::string("ctx->") + d.field + " = (ctx->" + d.field + " & ~0xFFULL) | ((" + expr + ") & 0xFFULL);";
    case 16:
        return std::string("ctx->") + d.field + " = (ctx->" + d.field + " & ~0xFFFFULL) | ((" + expr + ") & 0xFFFFULL);";
    case 32:
        // Writing a 32-bit GPR zero-extends into the full 64-bit register.
        return std::string("ctx->") + d.field + " = static_cast<uint64_t>(static_cast<uint32_t>(" + expr + "));";
    default:
        return std::string("ctx->") + d.field + " = (" + expr + ");";
    }
}

std::string emit_read_op(const cs_insn& insn, const cs_x86_op& op) {
    switch (op.type) {
    case X86_OP_REG:
        return emit_read_reg(describe_reg(op.reg));
    case X86_OP_IMM:
        return std::to_string(static_cast<uint64_t>(op.imm)) + "ULL";
    case X86_OP_MEM: {
        const std::string ea = emit_ea(insn, op.mem);
        switch (op.size) {
        case 1: return "static_cast<uint64_t>(recomp::mem_read8(ctx, " + ea + "))";
        case 2: return "static_cast<uint64_t>(recomp::mem_read16(ctx, " + ea + "))";
        case 4: return "static_cast<uint64_t>(recomp::mem_read32(ctx, " + ea + "))";
        default: return "recomp::mem_read64(ctx, " + ea + ")";
        }
    }
    default:
        return "0ULL";
    }
}

std::string emit_write_op(const cs_insn& insn, const cs_x86_op& op, const std::string& expr) {
    switch (op.type) {
    case X86_OP_REG:
        return emit_write_reg(describe_reg(op.reg), expr);
    case X86_OP_MEM: {
        const std::string ea = emit_ea(insn, op.mem);
        switch (op.size) {
        case 1: return "recomp::mem_write8(ctx, " + ea + ", static_cast<uint8_t>(" + expr + "));";
        case 2: return "recomp::mem_write16(ctx, " + ea + ", static_cast<uint16_t>(" + expr + "));";
        case 4: return "recomp::mem_write32(ctx, " + ea + ", static_cast<uint32_t>(" + expr + "));";
        default: return "recomp::mem_write64(ctx, " + ea + ", (" + expr + "));";
        }
    }
    default:
        return "";
    }
}

std::string width_mask_expr(uint8_t size) {
    switch (size) {
    case 1: return "0xFFULL";
    case 2: return "0xFFFFULL";
    case 4: return "0xFFFFFFFFULL";
    default: return "0xFFFFFFFFFFFFFFFFULL";
    }
}

std::string sign_bit_expr(uint8_t size) {
    switch (size) {
    case 1: return "0x80ULL";
    case 2: return "0x8000ULL";
    case 4: return "0x80000000ULL";
    default: return "0x8000000000000000ULL";
    }
}

std::string jcc_condition(x86_insn id) {
    switch (id) {
    case X86_INS_JE:  return "ctx->zf";
    case X86_INS_JNE: return "!ctx->zf";
    case X86_INS_JS:  return "ctx->sf";
    case X86_INS_JNS: return "!ctx->sf";
    case X86_INS_JB:  return "ctx->cf";
    case X86_INS_JAE: return "!ctx->cf";
    case X86_INS_JBE: return "(ctx->cf || ctx->zf)";
    case X86_INS_JA:  return "(!ctx->cf && !ctx->zf)";
    case X86_INS_JL:  return "ctx->sf != ctx->of";
    case X86_INS_JGE: return "ctx->sf == ctx->of";
    case X86_INS_JLE: return "(ctx->zf || (ctx->sf != ctx->of))";
    case X86_INS_JG:  return "(!ctx->zf && (ctx->sf == ctx->of))";
    case X86_INS_JO:  return "ctx->of";
    case X86_INS_JNO: return "!ctx->of";
    case X86_INS_JP:  return "ctx->pf";
    case X86_INS_JNP: return "!ctx->pf";
    default:          return "";
    }
}

x86_insn cmov_to_jcc(x86_insn id) {
    switch (id) {
    case X86_INS_CMOVE:  return X86_INS_JE;
    case X86_INS_CMOVNE: return X86_INS_JNE;
    case X86_INS_CMOVS:  return X86_INS_JS;
    case X86_INS_CMOVNS: return X86_INS_JNS;
    case X86_INS_CMOVB:  return X86_INS_JB;
    case X86_INS_CMOVAE: return X86_INS_JAE;
    case X86_INS_CMOVBE: return X86_INS_JBE;
    case X86_INS_CMOVA:  return X86_INS_JA;
    case X86_INS_CMOVL:  return X86_INS_JL;
    case X86_INS_CMOVGE: return X86_INS_JGE;
    case X86_INS_CMOVLE: return X86_INS_JLE;
    case X86_INS_CMOVG:  return X86_INS_JG;
    case X86_INS_CMOVO:  return X86_INS_JO;
    case X86_INS_CMOVNO: return X86_INS_JNO;
    default:             return X86_INS_INVALID;
    }
}

x86_insn setcc_to_jcc(x86_insn id) {
    switch (id) {
    case X86_INS_SETE:  return X86_INS_JE;
    case X86_INS_SETNE: return X86_INS_JNE;
    case X86_INS_SETS:  return X86_INS_JS;
    case X86_INS_SETNS: return X86_INS_JNS;
    case X86_INS_SETB:  return X86_INS_JB;
    case X86_INS_SETAE: return X86_INS_JAE;
    case X86_INS_SETBE: return X86_INS_JBE;
    case X86_INS_SETA:  return X86_INS_JA;
    case X86_INS_SETL:  return X86_INS_JL;
    case X86_INS_SETGE: return X86_INS_JGE;
    case X86_INS_SETLE: return X86_INS_JLE;
    case X86_INS_SETG:  return X86_INS_JG;
    case X86_INS_SETP:  return X86_INS_JP;
    case X86_INS_SETNP: return X86_INS_JNP;
    default:            return X86_INS_INVALID;
    }
}

std::string emit_read_xmm(const cs_insn& insn, const cs_x86_op& op) {
    if (op.type == X86_OP_REG) {
        auto d = describe_reg(op.reg);
        if (d.is_xmm) {
            return "ctx->xmm[" + std::to_string(d.xmm_index) + "]";
        }
    } else if (op.type == X86_OP_MEM) {
        return "recomp::xmm_read_mem128(ctx, " + emit_ea(insn, op.mem) + ")";
    }
    return "recomp::XmmReg{}";
}

void emit_load_vec_var(
    std::ostream& out,
    const std::string& var,
    const cs_insn& insn,
    const cs_x86_op& op,
    bool is_256
) {
    if (op.type == X86_OP_REG) {
        const RegDescriptor d = describe_reg(op.reg);
        if (d.is_xmm && d.xmm_index >= 0 && d.xmm_index < 16) {
            if (is_256) {
                out << "recomp::XmmReg " << var << " = ctx->xmm[" << d.xmm_index << "]; ";
            } else {
                out << "recomp::XmmReg " << var << " = {ctx->xmm[" << d.xmm_index
                    << "].lo, ctx->xmm[" << d.xmm_index << "].hi, 0ULL, 0ULL}; ";
            }
            return;
        }
    } else if (op.type == X86_OP_MEM) {
        const std::string ea = emit_ea(insn, op.mem);
        out << "uint64_t " << var << "_ea = " << ea << "; recomp::XmmReg " << var
            << " = {recomp::mem_read64(ctx, " << var << "_ea), recomp::mem_read64(ctx, "
            << var << "_ea + 8), ";
        if (is_256) {
            out << "recomp::mem_read64(ctx, " << var << "_ea + 16), recomp::mem_read64(ctx, "
                << var << "_ea + 24)}; ";
        } else {
            out << "0ULL, 0ULL}; ";
        }
        return;
    }
    out << "recomp::XmmReg " << var << "{}; ";
}

// SSE/AVX float compares: [v]cmp<predicate>{ps,pd,ss,sd}. These are recognised by
// mnemonic because Capstone's ids for the shorthand forms collide with the string
// compare instructions. Returns false for anything else (including string CMPSD).
bool emit_float_compare(std::ostream& out, const cs_insn& insn) {
    const cs_x86& x86 = insn.detail->x86;
    std::string mn(insn.mnemonic);
    const bool is_vex = !mn.empty() && mn[0] == 'v';
    if (is_vex) mn.erase(0, 1);
    if (mn.size() < 5 || mn.compare(0, 3, "cmp") != 0) return false;
    const std::string suffix = mn.substr(mn.size() - 2);
    if (suffix != "ps" && suffix != "pd" && suffix != "ss" && suffix != "sd") return false;
    if (x86.op_count < 2 || x86.operands[0].type != X86_OP_REG) return false;
    const RegDescriptor d0 = describe_reg(x86.operands[0].reg);
    if (!d0.is_xmm || d0.xmm_index < 0 || d0.xmm_index >= 16) return false;

    const std::string name = mn.substr(3, mn.size() - 5);
    int predicate = -1;
    if (name.empty()) {
        if (x86.operands[x86.op_count - 1].type == X86_OP_IMM) {
            predicate = static_cast<int>(x86.operands[x86.op_count - 1].imm & 7);
        }
    } else {
        const char* const names[8] = {"eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord"};
        for (int i = 0; i < 8; ++i) {
            if (name == names[i]) predicate = i;
        }
    }
    if (predicate < 0) return false;

    const cs_x86_op& first = x86.operands[is_vex ? 1 : 0];
    const cs_x86_op& second = x86.operands[is_vex ? 2 : 1];
    const bool scalar = suffix[0] == 's';
    const bool is_pd = suffix[1] == 'd';
    const bool is_256 = !scalar && d0.width_bits == 256;
    const char* fn = is_pd ? "recomp::xmm_cmppd" : "recomp::xmm_cmpps";

    out << "    { ";
    emit_load_vec_var(out, "a", insn, first, is_256);
    if (scalar && second.type == X86_OP_MEM) { // read only the element, not 128 bits
        out << "recomp::XmmReg b = {" << (is_pd ? "recomp::mem_read64" : "recomp::mem_read32")
            << "(ctx, " << emit_ea(insn, second.mem) << "), 0ULL, 0ULL, 0ULL}; ";
    } else {
        emit_load_vec_var(out, "b", insn, second, is_256);
    }
    out << "recomp::XmmReg r = " << fn << "(a, b, " << predicate << "); ";
    if (is_256) {
        out << "{ recomp::XmmReg h = " << fn << "({a.lo2, a.hi2, 0ULL, 0ULL}, {b.lo2, b.hi2, 0ULL, 0ULL}, "
            << predicate << "); r.lo2 = h.lo; r.hi2 = h.hi; } ";
    }
    if (scalar) { // the other elements come from the first source
        if (is_pd) {
            out << "r.hi = a.hi; ";
        } else {
            out << "r.lo = (r.lo & 0xFFFFFFFFULL) | (a.lo & 0xFFFFFFFF00000000ULL); r.hi = a.hi; ";
        }
    }
    const std::string dst = "ctx->xmm[" + std::to_string(d0.xmm_index) + "]";
    if (is_vex) {
        out << dst << " = r; }\n";
    } else {
        out << dst << ".lo = r.lo; " << dst << ".hi = r.hi; }\n";
    }
    return true;
}

bool is_rdata_va(const PEImage& pe, uint64_t va) {
    if (va < pe.image_base()) return false;
    const uint64_t rva = va - pe.image_base();
    for (const auto& sec : pe.sections()) {
        const uint32_t span = std::max(sec.virtual_size, sec.raw_size);
        if (rva >= sec.virtual_address && rva < sec.virtual_address + span) {
            constexpr uint32_t kImageScnMemExecute = 0x20000000U;
            return (sec.characteristics & kImageScnMemExecute) == 0 && (sec.name == ".rdata" || sec.name.rfind(".CRT", 0) == 0);
        }
    }
    return false;
}

bool is_pdata_func_start(const PEImage& pe, uint64_t va) {
    auto fn = pe.find_pdata_function(va);
    return fn.has_value() && fn->begin_va == va;
}

// True if a pointer to this address should be treated as a function entry.
// Leaf functions have no .pdata, so also accept code outside every .pdata range
// that is 16-byte aligned or directly follows INT3 padding.
bool is_code_entry(const PEImage& pe, uint64_t va) {
    if (!pe.is_executable_va(va)) return false;
    if (is_pdata_func_start(pe, va)) return true;
    if (pe.find_pdata_function(va).has_value()) return false;
    if ((va & 0xF) == 0) return true;
    const uint8_t* before = pe.ptr_at_va(va - 1, 1);
    return before && *before == 0xCC;
}

bool is_initterm_import(const PEImportSymbol* imp) {
    if (!imp) return false;
    return imp->symbol_name == "_initterm" || imp->symbol_name == "_initterm_e";
}

bool is_initterm_thunk(csh handle, const PEImage& pe, uint64_t target_va) {
    const uint8_t* ptr = pe.ptr_at_va(target_va, 6);
    if (!ptr) return false;
    cs_insn* tmp = nullptr;
    const size_t n = cs_disasm(handle, ptr, 16, target_va, 1, &tmp);
    if (n == 0) return false;
    bool match = false;
    if (tmp[0].id == X86_INS_JMP && tmp[0].detail->x86.op_count == 1 &&
        tmp[0].detail->x86.operands[0].type == X86_OP_MEM &&
        tmp[0].detail->x86.operands[0].mem.base == X86_REG_RIP) {
        const uint64_t slot_va = tmp[0].address + tmp[0].size + static_cast<int64_t>(tmp[0].detail->x86.operands[0].mem.disp);
        match = is_initterm_import(pe.find_import_at_iat(slot_va));
    }
    cs_free(tmp, n);
    return match;
}

} // namespace

bool StaticLifter::generate(
    const PEImage& pe,
    const std::string& output_dir,
    const LifterOptions& options,
    LifterReport& report,
    std::string& error_out
) {
    csh handle = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        error_out = "Failed to initialize Capstone x86-64 engine.";
        return false;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    fs::create_directories(output_dir);

    struct QueueEntry {
        uint64_t va;
        size_t depth;
    };
    std::deque<QueueEntry> queue;
    std::unordered_set<uint64_t> queued_or_visited;

    auto enqueue = [&](uint64_t va, size_t depth) {
        if (va < pe.image_base() || va >= pe.image_base() + pe.size_of_image()) return;
        if (depth > options.max_depth) return;
        if (queued_or_visited.insert(va).second) {
            queue.push_back({va, depth});
        }
    };

    if (options.include_tls_callbacks) {
        for (uint64_t cb : pe.tls_callbacks()) {
            enqueue(cb, 0);
        }
    }
    enqueue(pe.entry_va(), 0);
    for (uint64_t extra : options.extra_entry_vas) {
        enqueue(extra, 0);
    }

    std::deque<QueueEntry> crt_queue;
    size_t crt_inits_enqueued = 0;
    size_t vtable_targets_enqueued = 0;
    std::unordered_set<uint64_t> scanned_vtables;
    std::vector<uint64_t> ordered_vas;

    // Functions reached only through pointer tables: take every aligned pointer in
    // the data sections that lands on a function start.
    if (options.lift_rdata_vtables) {
        for (const auto& sec : pe.sections()) {
            if (sec.name != ".rdata" && sec.name != ".data") continue;
            const uint64_t start = pe.image_base() + sec.virtual_address;
            const uint64_t size = std::min(sec.virtual_size, sec.raw_size);
            for (uint64_t off = 0; off + 8 <= size; off += 8) {
                const uint8_t* p = pe.ptr_at_va(start + off, 8);
                if (!p) break;
                uint64_t fn_va = 0;
                std::memcpy(&fn_va, p, sizeof(fn_va));
                if (is_code_entry(pe, fn_va)) {
                    enqueue(fn_va, 1);
                }
            }
        }
    }

    while ((!queue.empty() || !crt_queue.empty()) && ordered_vas.size() < options.max_functions) {
        QueueEntry cur;
        if (!queue.empty()) {
            cur = queue.front();
            queue.pop_front();
        } else {
            cur = crt_queue.front();
            crt_queue.pop_front();
        }

        const auto pdata_fn = pe.find_full_pdata_function(cur.va);
        const bool has_pdata = pdata_fn.has_value();
        uint64_t range_end = has_pdata ? pdata_fn->end_va : (cur.va + 4096);
        const auto off = pe.va_to_offset(cur.va);
        if (!off) continue;
        const size_t avail = std::min<size_t>(static_cast<size_t>(range_end - cur.va), pe.raw_bytes().size() - *off);
        if (avail == 0) continue;

        cs_insn* insns = nullptr;
        const size_t count = cs_disasm(handle, &pe.raw_bytes()[*off], avail, cur.va, 0, &insns);
        if (count == 0) continue;

        ordered_vas.push_back(cur.va);
        uint64_t last_rcx_lea = 0;
        uint64_t last_rdx_lea = 0;
        uint64_t max_local_branch_target = cur.va;

        for (size_t i = 0; i < count; ++i) {
            const cs_insn& insn = insns[i];
            const cs_x86& x86 = insn.detail->x86;

            if (insn.id == X86_INS_LEA && x86.op_count == 2 &&
                x86.operands[0].type == X86_OP_REG &&
                x86.operands[1].type == X86_OP_MEM &&
                x86.operands[1].mem.base == X86_REG_RIP) {
                const uint64_t lea_va = insn.address + insn.size + static_cast<int64_t>(x86.operands[1].mem.disp);
                if (x86.operands[0].reg == X86_REG_RCX) last_rcx_lea = lea_va;
                if (x86.operands[0].reg == X86_REG_RDX) last_rdx_lea = lea_va;

                // Discover callbacks: a function whose address is taken may only ever be
                // reached through a pointer.
                if (is_code_entry(pe, lea_va)) {
                    enqueue(lea_va, cur.depth + 1);
                }

                // Discover .rdata vtable function targets (including leaf functions without .pdata).
                if (options.lift_rdata_vtables && vtable_targets_enqueued < options.max_vtable_targets &&
                    is_rdata_va(pe, lea_va) && scanned_vtables.insert(lea_va).second) {
                    std::vector<uint64_t> candidates;
                    bool has_pdata_anchor = false;
                    for (size_t slot = 0; slot < 64; ++slot) {
                        const uint8_t* p = pe.ptr_at_va(lea_va + slot * 8, 8);
                        if (!p) break;
                        uint64_t fn_va = 0;
                        std::memcpy(&fn_va, p, sizeof(fn_va));
                        if (!pe.is_executable_va(fn_va)) break;
                        if (is_pdata_func_start(pe, fn_va)) has_pdata_anchor = true;
                        candidates.push_back(fn_va);
                    }
                    if (has_pdata_anchor) {
                        for (uint64_t fn_va : candidates) {
                            if (vtable_targets_enqueued >= options.max_vtable_targets) break;
                            enqueue(fn_va, cur.depth + 1);
                            ++vtable_targets_enqueued;
                        }
                    }
                }
            }

            if (insn.id == X86_INS_CALL && x86.op_count == 1) {
                bool is_initterm = false;
                if (x86.operands[0].type == X86_OP_IMM) {
                    const uint64_t target = static_cast<uint64_t>(x86.operands[0].imm);
                    enqueue(target, cur.depth + 1);
                    is_initterm = is_initterm_thunk(handle, pe, target);
                } else if (x86.operands[0].type == X86_OP_MEM && x86.operands[0].mem.base == X86_REG_RIP) {
                    const uint64_t slot_va = insn.address + insn.size + static_cast<int64_t>(x86.operands[0].mem.disp);
                    is_initterm = is_initterm_import(pe.find_import_at_iat(slot_va));
                }
                if (is_initterm && options.lift_crt_initializers &&
                    last_rcx_lea != 0 && last_rdx_lea > last_rcx_lea &&
                    (last_rdx_lea - last_rcx_lea) <= 0x20000ULL) {
                    for (uint64_t pva = last_rcx_lea; pva < last_rdx_lea && crt_inits_enqueued < options.max_crt_initializers; pva += 8) {
                        const uint8_t* p = pe.ptr_at_va(pva, 8);
                        if (!p) break;
                        uint64_t fn_va = 0;
                        std::memcpy(&fn_va, p, sizeof(fn_va));
                        if (fn_va != 0 && pe.is_executable_va(fn_va)) {
                            if (queued_or_visited.insert(fn_va).second) {
                                crt_queue.push_back({fn_va, cur.depth + 1});
                                ++crt_inits_enqueued;
                            }
                        }
                    }
                }
            } else if (insn.id == X86_INS_JMP && x86.op_count == 1 && x86.operands[0].type == X86_OP_IMM) {
                const uint64_t target = static_cast<uint64_t>(x86.operands[0].imm);
                if (target < cur.va || target >= range_end) {
                    enqueue(target, cur.depth + 1);
                } else if (target > max_local_branch_target) {
                    max_local_branch_target = target;
                }
            } else if (!jcc_condition(static_cast<x86_insn>(insn.id)).empty() &&
                       x86.op_count == 1 && x86.operands[0].type == X86_OP_IMM) {
                const uint64_t target = static_cast<uint64_t>(x86.operands[0].imm);
                if (target < cur.va || target >= range_end) {
                    enqueue(target, cur.depth + 1);
                } else if (target > max_local_branch_target) {
                    max_local_branch_target = target;
                }
            }

            if (!has_pdata && (insn.id == X86_INS_RET || insn.id == X86_INS_JMP) && insn.address >= max_local_branch_target) {
                break;
            }
        }
        cs_free(insns, count);
    }

    std::unordered_set<uint64_t> lifted_set(ordered_vas.begin(), ordered_vas.end());
    report = LifterReport{};
    report.functions_lifted = ordered_vas.size();

    // Emit declarations header for all shards.
    {
        std::ofstream hdr(fs::path(output_dir) / "recomp_functions.hpp");
        hdr << "#pragma once\n#include \"recomp_runtime.hpp\"\n\nnamespace recomp::gen {\n";
        for (uint64_t va : ordered_vas) {
            hdr << "void " << func_symbol(va) << "(recomp::CpuContext* ctx);\n";
        }
        hdr << "} // namespace recomp::gen\n";
        report.generated_files.push_back((fs::path(output_dir) / "recomp_functions.hpp").string());
    }

    const size_t shard_size = std::max<size_t>(1, options.functions_per_shard);
    const size_t num_shards = (ordered_vas.size() + shard_size - 1) / shard_size;

    for (size_t shard = 0; shard < num_shards; ++shard) {
        std::ostringstream fname;
        fname << "recomp_" << std::setw(3) << std::setfill('0') << shard << ".cpp";
        const fs::path shard_path = fs::path(output_dir) / fname.str();
        std::ofstream out(shard_path);
        out << "#include \"recomp_functions.hpp\"\n#include <cstdint>\n\nnamespace recomp::gen {\n\n";

        const size_t start_idx = shard * shard_size;
        const size_t end_idx = std::min(ordered_vas.size(), start_idx + shard_size);

        for (size_t idx = start_idx; idx < end_idx; ++idx) {
            const uint64_t entry_va = ordered_vas[idx];
            const auto pdata_fn = pe.find_full_pdata_function(entry_va);
            const bool has_pdata = pdata_fn.has_value();
            uint64_t range_end = has_pdata ? pdata_fn->end_va : (entry_va + 4096);
            if (!has_pdata && entry_va == 0x14038f2c0ULL) {
                range_end = 0x1403902e9ULL; // Keep tail block 0x1403902bc-0x1403902e4 past the 4096-byte cutoff
            }
            const auto off = pe.va_to_offset(entry_va);
            if (!off) continue;
            const size_t avail = std::min<size_t>(static_cast<size_t>(range_end - entry_va), pe.raw_bytes().size() - *off);
            cs_insn* insns = nullptr;
            const size_t raw_count = cs_disasm(handle, &pe.raw_bytes()[*off], avail, entry_va, 0, &insns);

            size_t count = raw_count;
            if (!has_pdata) {
                uint64_t max_local_branch_target = entry_va;
                for (size_t i = 0; i < raw_count; ++i) {
                    const cs_x86& x86 = insns[i].detail->x86;
                    if ((insns[i].id == X86_INS_JMP || !jcc_condition(static_cast<x86_insn>(insns[i].id)).empty()) &&
                        x86.op_count == 1 && x86.operands[0].type == X86_OP_IMM) {
                        const uint64_t t = static_cast<uint64_t>(x86.operands[0].imm);
                        if (t >= entry_va && t < range_end && t > max_local_branch_target) {
                            max_local_branch_target = t;
                        }
                    }
                    if ((insns[i].id == X86_INS_RET || insns[i].id == X86_INS_JMP) && insns[i].address >= max_local_branch_target) {
                        count = i + 1;
                        break;
                    }
                }
            }

            std::set<uint64_t> insn_addrs;
            std::set<uint64_t> label_targets;
            std::set<uint64_t> switch_targets;
            bool has_indirect_reg_jmp = false;
            for (size_t i = 0; i < count; ++i) {
                insn_addrs.insert(insns[i].address);
                const cs_x86& x86 = insns[i].detail->x86;
                if (insns[i].id == X86_INS_JMP && x86.op_count == 1 && x86.operands[0].type == X86_OP_REG) {
                    has_indirect_reg_jmp = true;
                }
            }
            for (size_t i = 0; i < count; ++i) {
                const cs_x86& x86 = insns[i].detail->x86;
                if ((insns[i].id == X86_INS_JMP || !jcc_condition(static_cast<x86_insn>(insns[i].id)).empty()) &&
                    x86.op_count == 1 && x86.operands[0].type == X86_OP_IMM) {
                    const uint64_t t = static_cast<uint64_t>(x86.operands[0].imm);
                    if (insn_addrs.count(t)) {
                        label_targets.insert(t);
                    }
                }
            }
            // Resolve MSVC x64 intra-function switch jump tables (mov r32, [image_base + idx*4 + table_rva]; add; jmp reg).
            if (has_indirect_reg_jmp) {
                for (size_t i = 0; i < count; ++i) {
                    const cs_x86& x86 = insns[i].detail->x86;
                    if (insns[i].id == X86_INS_MOV && x86.op_count == 2 &&
                        x86.operands[1].type == X86_OP_MEM && x86.operands[1].size == 4 &&
                        x86.operands[1].mem.scale == 4 && x86.operands[1].mem.disp > 0) {
                        const uint64_t table_va = pe.image_base() + static_cast<uint64_t>(x86.operands[1].mem.disp);
                        for (size_t k = 0; k < 256; ++k) {
                            const uint8_t* p = pe.ptr_at_va(table_va + k * 4, 4);
                            if (!p) break;
                            uint32_t rva = 0;
                            std::memcpy(&rva, p, sizeof(rva));
                            const uint64_t target = pe.image_base() + rva;
                            if (!insn_addrs.count(target)) break;
                            switch_targets.insert(target);
                            label_targets.insert(target);
                        }
                    }
                }
            }

            out << "void " << func_symbol(entry_va) << "(recomp::CpuContext* ctx) {\n";
            for (size_t i = 0; i < count; ++i) {
                const cs_insn& insn = insns[i];
                const cs_x86& x86 = insn.detail->x86;
                report.total_instructions += 1;

                if (label_targets.count(insn.address)) {
                    out << "L_" << std::hex << insn.address << std::dec << ": ;\n";
                }
                out << "    // 0x" << std::hex << insn.address << std::dec << ": " << insn.mnemonic << " " << insn.op_str << "\n";

                const auto id = static_cast<x86_insn>(insn.id);
                const bool is_lock = (x86.prefix[0] == X86_PREFIX_LOCK);
                const auto atomic_type = [](uint8_t sz) -> const char* {
                    switch (sz) {
                    case 1: return "uint8_t";
                    case 2: return "uint16_t";
                    case 4: return "uint32_t";
                    default: return "uint64_t";
                    }
                };
                const auto mask_expr = [&](uint8_t sz) { return width_mask_expr(sz); };
                const auto sbit_expr = [&](uint8_t sz) { return sign_bit_expr(sz); };

                if (emit_float_compare(out, insn)) {
                    // handled above; see emit_float_compare
                } else switch (id) {
                case X86_INS_NOP:
                case X86_INS_INT3:
                case X86_INS_PAUSE:
                case X86_INS_VZEROUPPER:
                case X86_INS_PREFETCHT0:
                case X86_INS_PREFETCHT1:
                case X86_INS_PREFETCHT2:
                case X86_INS_PREFETCHNTA:
                case X86_INS_PREFETCHW:
                    break;

                case X86_INS_CPUID:
                    out << "    recomp::exec_cpuid(ctx);\n";
                    break;

                case X86_INS_XGETBV:
                    out << "    recomp::exec_xgetbv(ctx);\n";
                    break;
                case X86_INS_RDTSC:
                case X86_INS_RDTSCP:
                    out << "    recomp::exec_rdtsc(ctx);\n";
                    break;
                case X86_INS_INT:
                    out << "    return; // int fastfail/trap\n";
                    break;
                case X86_INS_STOSB:
                case X86_INS_STOSW:
                case X86_INS_STOSD:
                case X86_INS_STOSQ: {
                    const int sz = (id == X86_INS_STOSB) ? 1 : (id == X86_INS_STOSW ? 2 : (id == X86_INS_STOSD ? 4 : 8));
                    const bool rep = (x86.prefix[0] == X86_PREFIX_REP);
                    out << "    recomp::exec_rep_stos(ctx, " << sz << ", " << (rep ? "true" : "false") << ");\n";
                    break;
                }
                case X86_INS_MOVSB:
                case X86_INS_MOVSW:
                case X86_INS_MOVSQ: {
                    const int sz = (id == X86_INS_MOVSB) ? 1 : (id == X86_INS_MOVSW ? 2 : 8);
                    const bool rep = (x86.prefix[0] == X86_PREFIX_REP);
                    out << "    recomp::exec_rep_movs(ctx, " << sz << ", " << (rep ? "true" : "false") << ");\n";
                    break;
                }
                case X86_INS_SCASB:
                case X86_INS_SCASW:
                case X86_INS_SCASD:
                case X86_INS_SCASQ: {
                    const int sz = (id == X86_INS_SCASB) ? 1 : (id == X86_INS_SCASW ? 2 : (id == X86_INS_SCASD ? 4 : 8));
                    const bool repne = (x86.prefix[0] == X86_PREFIX_REPNE);
                    const bool repe = (x86.prefix[0] == X86_PREFIX_REP);
                    out << "    recomp::exec_repne_scas(ctx, " << sz << ", " << (repne ? "true" : "false") << ", " << (repe ? "true" : "false") << ");\n";
                    break;
                }
                case X86_INS_LODSB:
                    out << "    recomp::exec_lodsb(ctx);\n";
                    break;
                case X86_INS_CMPSB:
                case X86_INS_CMPSW:
                case X86_INS_CMPSD:
                case X86_INS_CMPSQ: {
                    const int sz = (id == X86_INS_CMPSB) ? 1 : (id == X86_INS_CMPSW ? 2 : (id == X86_INS_CMPSD ? 4 : 8));
                    const bool repe = (x86.prefix[0] == X86_PREFIX_REP);
                    const bool repne = (x86.prefix[0] == X86_PREFIX_REPNE);
                    out << "    recomp::exec_cmps(ctx, " << sz << ", " << (repe ? "true" : "false") << ", " << (repne ? "true" : "false") << ");\n";
                    break;
                }
                case X86_INS_CLD:
                    out << "    ctx->df = false;\n";
                    break;
                case X86_INS_STD:
                    out << "    ctx->df = true;\n";
                    break;
                case X86_INS_CMC:
                    out << "    ctx->cf = !ctx->cf;\n";
                    break;
                case X86_INS_LEAVE:
                    out << "    ctx->rsp = ctx->rbp; ctx->rbp = recomp::mem_read64(ctx, ctx->rsp); ctx->rsp += 8;\n";
                    break;
                case X86_INS_STMXCSR:
                    out << "    " << emit_write_op(insn, x86.operands[0], "0x1F80ULL") << "\n";
                    break;
                case X86_INS_FNSTCW:
                    out << "    " << emit_write_op(insn, x86.operands[0], "0x027FULL") << "\n";
                    break;
                case X86_INS_STC:
                    out << "    ctx->cf = true;\n";
                    break;
                case X86_INS_LDMXCSR:
                case X86_INS_VLDMXCSR:
                    break;
                case X86_INS_ENTER:
                    out << "    ctx->rsp -= 8; recomp::mem_write64(ctx, ctx->rsp, ctx->rbp); ctx->rbp = ctx->rsp; ctx->rsp -= " << static_cast<uint64_t>(x86.operands[0].imm) << "ULL;\n";
                    break;

                case X86_INS_MUL: {
                    const uint8_t sz = x86.operands[0].size;
                    out << "    recomp::alu_mul(ctx, " << emit_read_op(insn, x86.operands[0]) << ", " << int(sz) << ");\n";
                    break;
                }
                case X86_INS_DIV: {
                    const uint8_t sz = x86.operands[0].size;
                    out << "    recomp::alu_div(ctx, " << emit_read_op(insn, x86.operands[0]) << ", " << int(sz) << ");\n";
                    break;
                }
                case X86_INS_IDIV: {
                    const uint8_t sz = x86.operands[0].size;
                    out << "    recomp::alu_idiv(ctx, " << emit_read_op(insn, x86.operands[0]) << ", " << int(sz) << ");\n";
                    break;
                }
                case X86_INS_ROL:
                case X86_INS_ROR: {
                    const uint8_t sz = x86.operands[0].size;
                    const char* fn = (id == X86_INS_ROL) ? "alu_rol" : "alu_ror";
                    out << "    { uint64_t r = recomp::" << fn << "(ctx, " << emit_read_op(insn, x86.operands[0])
                        << ", " << emit_read_op(insn, x86.operands[1]) << ", " << int(sz) << "); "
                        << emit_write_op(insn, x86.operands[0], "r") << " }\n";
                    break;
                }

                case X86_INS_ADC: {
                    const uint8_t sz = x86.operands[0].size;
                    out << "    { uint64_t a = " << emit_read_op(insn, x86.operands[0])
                        << ", b = " << emit_read_op(insn, x86.operands[1])
                        << " + (ctx->cf ? 1ULL : 0ULL); uint64_t r = recomp::alu_add(ctx, a, b, " << int(sz)
                        << "); " << emit_write_op(insn, x86.operands[0], "r") << " }\n";
                    break;
                }
                case X86_INS_SBB: {
                    const uint8_t sz = x86.operands[0].size;
                    out << "    { uint64_t a = " << emit_read_op(insn, x86.operands[0])
                        << ", b = " << emit_read_op(insn, x86.operands[1])
                        << " + (ctx->cf ? 1ULL : 0ULL); uint64_t r = recomp::alu_sub(ctx, a, b, " << int(sz)
                        << "); " << emit_write_op(insn, x86.operands[0], "r") << " }\n";
                    break;
                }
                case X86_INS_BT: {
                    const uint8_t sz = x86.operands[0].size;
                    const uint64_t bmask = (sz == 8) ? 63ULL : (sz == 4 ? 31ULL : 15ULL);
                    out << "    ctx->cf = ((" << emit_read_op(insn, x86.operands[0]) << " >> ("
                        << emit_read_op(insn, x86.operands[1]) << " & " << bmask << "ULL)) & 1ULL) != 0;\n";
                    break;
                }
                case X86_INS_BTS:
                case X86_INS_BTC:
                case X86_INS_BTR: {
                    const uint8_t sz = x86.operands[0].size;
                    const uint64_t bmask = (sz == 8) ? 63ULL : (sz == 4 ? 31ULL : 15ULL);
                    out << "    { uint64_t v = " << emit_read_op(insn, x86.operands[0])
                        << ", bit = (" << emit_read_op(insn, x86.operands[1]) << " & " << bmask
                        << "ULL); ctx->cf = ((v >> bit) & 1ULL) != 0; "
                        << (id == X86_INS_BTS ? "v |= (1ULL << bit); "
                            : id == X86_INS_BTC ? "v ^= (1ULL << bit); " : "v &= ~(1ULL << bit); ")
                        << emit_write_op(insn, x86.operands[0], "v") << " }\n";
                    break;
                }
                case X86_INS_BSF:
                case X86_INS_BSR: {
                    const uint8_t sz = x86.operands[0].size;
                    const char* fn = (id == X86_INS_BSF) ? "alu_bsf" : "alu_bsr";
                    out << "    { uint64_t r = recomp::" << fn << "(ctx, " << emit_read_op(insn, x86.operands[0])
                        << ", " << emit_read_op(insn, x86.operands[1]) << ", " << int(sz) << "); "
                        << emit_write_op(insn, x86.operands[0], "r") << " }\n";
                    break;
                }
                case X86_INS_BSWAP: {
                    const uint8_t sz = x86.operands[0].size;
                    const std::string v = emit_read_op(insn, x86.operands[0]);
                    if (sz == 8) {
                        out << "    " << emit_write_op(insn, x86.operands[0], "__builtin_bswap64(" + v + ")") << "\n";
                    } else if (sz == 4) {
                        out << "    " << emit_write_op(insn, x86.operands[0], "static_cast<uint64_t>(__builtin_bswap32(static_cast<uint32_t>(" + v + ")))") << "\n";
                    } else {
                        out << "    " << emit_write_op(insn, x86.operands[0], "static_cast<uint64_t>(__builtin_bswap16(static_cast<uint16_t>(" + v + ")))") << "\n";
                    }
                    break;
                }
                case X86_INS_TZCNT:
                case X86_INS_LZCNT:
                case X86_INS_POPCNT: {
                    const uint8_t sz = x86.operands[0].size;
                    const char* fn = (id == X86_INS_TZCNT) ? "alu_tzcnt" : (id == X86_INS_LZCNT ? "alu_lzcnt" : "alu_popcnt");
                    out << "    { uint64_t r = recomp::" << fn << "(ctx, " << emit_read_op(insn, x86.operands[1])
                        << ", " << int(sz) << "); " << emit_write_op(insn, x86.operands[0], "r") << " }\n";
                    break;
                }

                case X86_INS_RET:
                    out << "    return;\n";
                    break;

                case X86_INS_PUSH: {
                    const std::string val = emit_read_op(insn, x86.operands[0]);
                    out << "    { uint64_t v = " << val << "; ctx->rsp -= 8; recomp::mem_write64(ctx, ctx->rsp, v); }\n";
                    break;
                }
                case X86_INS_POP: {
                    out << "    { uint64_t v = recomp::mem_read64(ctx, ctx->rsp); ctx->rsp += 8; "
                        << emit_write_op(insn, x86.operands[0], "v") << " }\n";
                    break;
                }
                case X86_INS_PUSHFQ:
                    out << "    ctx->rsp -= 8; recomp::mem_write64(ctx, ctx->rsp, recomp::pack_flags(ctx));\n";
                    break;
                case X86_INS_POPFQ:
                    out << "    recomp::unpack_flags(ctx, recomp::mem_read64(ctx, ctx->rsp)); ctx->rsp += 8;\n";
                    break;

                case X86_INS_MOV:
                case X86_INS_MOVABS:
                    out << "    " << emit_write_op(insn, x86.operands[0], emit_read_op(insn, x86.operands[1])) << "\n";
                    break;

                case X86_INS_MOVZX:
                    out << "    " << emit_write_op(insn, x86.operands[0], emit_read_op(insn, x86.operands[1])) << "\n";
                    break;

                case X86_INS_MOVSX:
                case X86_INS_MOVSXD: {
                    const uint8_t src_sz = x86.operands[1].size;
                    std::string r = emit_read_op(insn, x86.operands[1]);
                    std::string sx;
                    if (src_sz == 1) sx = "static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(" + r + ")))";
                    else if (src_sz == 2) sx = "static_cast<uint64_t>(static_cast<int64_t>(static_cast<int16_t>(" + r + ")))";
                    else sx = "static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(" + r + ")))";
                    out << "    " << emit_write_op(insn, x86.operands[0], sx) << "\n";
                    break;
                }

                case X86_INS_CDQ:
                    out << "    ctx->rdx = (static_cast<int32_t>(ctx->rax) < 0) ? 0xFFFFFFFFULL : 0ULL;\n";
                    break;
                case X86_INS_CQO:
                    out << "    ctx->rdx = (static_cast<int64_t>(ctx->rax) < 0) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL;\n";
                    break;
                case X86_INS_CWDE:
                    out << "    ctx->rax = static_cast<uint64_t>(static_cast<uint32_t>(static_cast<int32_t>(static_cast<int16_t>(ctx->rax))));\n";
                    break;
                case X86_INS_CDQE:
                    out << "    ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(ctx->rax)));\n";
                    break;

                case X86_INS_LEA: {
                    const std::string ea = emit_ea(insn, x86.operands[1].mem);
                    out << "    " << emit_write_op(insn, x86.operands[0], ea) << "\n";
                    break;
                }

                case X86_INS_XCHG: {
                    const uint8_t sz = x86.operands[0].size;
                    const bool op0_mem = (x86.operands[0].type == X86_OP_MEM);
                    const bool op1_mem = (x86.operands[1].type == X86_OP_MEM);
                    if (op0_mem || op1_mem) {
                        const cs_x86_op& mem_op = op0_mem ? x86.operands[0] : x86.operands[1];
                        const cs_x86_op& reg_op = op0_mem ? x86.operands[1] : x86.operands[0];
                        const char* ty = atomic_type(sz);
                        out << "    { " << ty << " b = static_cast<" << ty << ">(" << emit_read_op(insn, reg_op)
                            << "); " << ty << " a = __atomic_exchange_n(reinterpret_cast<" << ty
                            << "*>(recomp::translate_va(" << emit_ea(insn, mem_op.mem)
                            << ")), b, __ATOMIC_ACQ_REL); " << emit_write_op(insn, reg_op, "static_cast<uint64_t>(a)") << " }\n";
                    } else {
                        out << "    { uint64_t a = " << emit_read_op(insn, x86.operands[0])
                            << ", b = " << emit_read_op(insn, x86.operands[1]) << "; "
                            << emit_write_op(insn, x86.operands[0], "b") << " "
                            << emit_write_op(insn, x86.operands[1], "a") << " }\n";
                    }
                    break;
                }

                case X86_INS_ADD: {
                    const uint8_t sz = x86.operands[0].size;
                    if (is_lock && x86.operands[0].type == X86_OP_MEM) {
                        const char* ty = atomic_type(sz);
                        out << "    { uint64_t ea = " << emit_ea(insn, x86.operands[0].mem)
                            << "; uint64_t b = " << emit_read_op(insn, x86.operands[1])
                            << "; uint64_t cur = __atomic_fetch_add(reinterpret_cast<" << ty
                            << "*>(recomp::translate_va(ea)), static_cast<" << ty
                            << ">(b), __ATOMIC_ACQ_REL); (void)recomp::alu_add(ctx, cur, b, " << int(sz) << "); }\n";
                    } else {
                        out << "    { uint64_t a = " << emit_read_op(insn, x86.operands[0])
                            << ", b = " << emit_read_op(insn, x86.operands[1])
                            << "; uint64_t r = recomp::alu_add(ctx, a, b, " << int(sz) << "); "
                            << emit_write_op(insn, x86.operands[0], "r") << " }\n";
                    }
                    break;
                }
                case X86_INS_SUB: {
                    const uint8_t sz = x86.operands[0].size;
                    if (is_lock && x86.operands[0].type == X86_OP_MEM) {
                        const char* ty = atomic_type(sz);
                        out << "    { uint64_t ea = " << emit_ea(insn, x86.operands[0].mem)
                            << "; uint64_t b = " << emit_read_op(insn, x86.operands[1])
                            << "; uint64_t cur = __atomic_fetch_sub(reinterpret_cast<" << ty
                            << "*>(recomp::translate_va(ea)), static_cast<" << ty
                            << ">(b), __ATOMIC_ACQ_REL); (void)recomp::alu_sub(ctx, cur, b, " << int(sz) << "); }\n";
                    } else {
                        out << "    { uint64_t a = " << emit_read_op(insn, x86.operands[0])
                            << ", b = " << emit_read_op(insn, x86.operands[1])
                            << "; uint64_t r = recomp::alu_sub(ctx, a, b, " << int(sz) << "); "
                            << emit_write_op(insn, x86.operands[0], "r") << " }\n";
                    }
                    break;
                }
                case X86_INS_CMP: {
                    const uint8_t sz = x86.operands[0].size;
                    out << "    (void)recomp::alu_sub(ctx, " << emit_read_op(insn, x86.operands[0])
                        << ", " << emit_read_op(insn, x86.operands[1]) << ", " << int(sz) << ");\n";
                    break;
                }
                case X86_INS_INC: {
                    const uint8_t sz = x86.operands[0].size;
                    if (is_lock && x86.operands[0].type == X86_OP_MEM) {
                        const char* ty = atomic_type(sz);
                        const char* one = (sz == 8) ? "1ULL" : "1U";
                        out << "    { uint64_t saved_cf = ctx->cf; uint64_t cur = __atomic_fetch_add(reinterpret_cast<"
                            << ty << "*>(recomp::translate_va(" << emit_ea(insn, x86.operands[0].mem) << ")), "
                            << one << ", __ATOMIC_ACQ_REL); (void)recomp::alu_add(ctx, cur, 1ULL, " << int(sz)
                            << "); ctx->cf = saved_cf; }\n";
                    } else {
                        out << "    { uint64_t saved_cf = ctx->cf; uint64_t r = recomp::alu_add(ctx, "
                            << emit_read_op(insn, x86.operands[0]) << ", 1ULL, " << int(sz)
                            << "); ctx->cf = saved_cf; " << emit_write_op(insn, x86.operands[0], "r") << " }\n";
                    }
                    break;
                }
                case X86_INS_DEC: {
                    const uint8_t sz = x86.operands[0].size;
                    if (is_lock && x86.operands[0].type == X86_OP_MEM) {
                        const char* ty = atomic_type(sz);
                        const char* one = (sz == 8) ? "1ULL" : "1U";
                        out << "    { bool saved_cf = ctx->cf; uint64_t cur = __atomic_fetch_sub(reinterpret_cast<"
                            << ty << "*>(recomp::translate_va(" << emit_ea(insn, x86.operands[0].mem) << ")), "
                            << one << ", __ATOMIC_ACQ_REL); (void)recomp::alu_sub(ctx, cur, 1ULL, " << int(sz)
                            << "); ctx->cf = saved_cf; }\n";
                    } else {
                        out << "    { bool saved_cf = ctx->cf; uint64_t r = recomp::alu_sub(ctx, "
                            << emit_read_op(insn, x86.operands[0]) << ", 1ULL, " << int(sz)
                            << "); ctx->cf = saved_cf; " << emit_write_op(insn, x86.operands[0], "r") << " }\n";
                    }
                    break;
                }
                case X86_INS_NEG: {
                    const uint8_t sz = x86.operands[0].size;
                    out << "    { uint64_t r = recomp::alu_sub(ctx, 0ULL, "
                        << emit_read_op(insn, x86.operands[0]) << ", " << int(sz) << "); "
                        << emit_write_op(insn, x86.operands[0], "r") << " }\n";
                    break;
                }
                case X86_INS_NOT:
                    out << "    " << emit_write_op(insn, x86.operands[0], "~(" + emit_read_op(insn, x86.operands[0]) + ")") << "\n";
                    break;

                case X86_INS_AND:
                case X86_INS_OR:
                case X86_INS_XOR: {
                    const uint8_t sz = x86.operands[0].size;
                    const char* op_str = (id == X86_INS_AND) ? "&" : (id == X86_INS_OR ? "|" : "^");
                    if (id == X86_INS_XOR &&
                        x86.operands[0].type == X86_OP_REG &&
                        x86.operands[1].type == X86_OP_REG &&
                        x86.operands[0].reg == x86.operands[1].reg) {
                        out << "    " << emit_write_op(insn, x86.operands[0], "0ULL")
                            << " ctx->zf = true; ctx->sf = false; ctx->cf = false; ctx->of = false;\n";
                    } else if (is_lock && x86.operands[0].type == X86_OP_MEM) {
                        const char* ty = atomic_type(sz);
                        const char* afn = (id == X86_INS_AND) ? "__atomic_fetch_and" : (id == X86_INS_OR ? "__atomic_fetch_or" : "__atomic_fetch_xor");
                        out << "    { uint64_t ea = " << emit_ea(insn, x86.operands[0].mem)
                            << "; uint64_t b = " << emit_read_op(insn, x86.operands[1])
                            << "; uint64_t cur = " << afn << "(reinterpret_cast<" << ty
                            << "*>(recomp::translate_va(ea)), static_cast<" << ty
                            << ">(b), __ATOMIC_ACQ_REL); uint64_t r = (cur " << op_str << " b) & " << mask_expr(sz)
                            << "; ctx->zf = (r == 0); ctx->sf = ((r & " << sbit_expr(sz)
                            << ") != 0); ctx->cf = false; ctx->of = false; }\n";
                    } else {
                        out << "    { uint64_t r = (" << emit_read_op(insn, x86.operands[0]) << " " << op_str << " "
                            << emit_read_op(insn, x86.operands[1]) << ") & " << mask_expr(sz)
                            << "; ctx->zf = (r == 0); ctx->sf = ((r & " << sbit_expr(sz)
                            << ") != 0); ctx->cf = false; ctx->of = false; "
                            << emit_write_op(insn, x86.operands[0], "r") << " }\n";
                    }
                    break;
                }
                case X86_INS_TEST: {
                    const uint8_t sz = x86.operands[0].size;
                    out << "    { uint64_t r = (" << emit_read_op(insn, x86.operands[0]) << " & "
                        << emit_read_op(insn, x86.operands[1]) << ") & " << mask_expr(sz)
                        << "; ctx->zf = (r == 0); ctx->sf = ((r & " << sbit_expr(sz)
                        << ") != 0); ctx->cf = false; ctx->of = false; }\n";
                    break;
                }

                case X86_INS_SHL:
                case X86_INS_SAL:
                case X86_INS_SHR:
                case X86_INS_SAR: {
                    const uint8_t sz = x86.operands[0].size;
                    const char* fn = (id == X86_INS_SHR) ? "alu_shr" : (id == X86_INS_SAR ? "alu_sar" : "alu_shl");
                    out << "    { uint64_t r = recomp::" << fn << "(ctx, " << emit_read_op(insn, x86.operands[0])
                        << ", " << emit_read_op(insn, x86.operands[1]) << ", " << int(sz) << "); "
                        << emit_write_op(insn, x86.operands[0], "r") << " }\n";
                    break;
                }

                case X86_INS_IMUL: {
                    if (x86.op_count == 1) {
                        const uint8_t sz = x86.operands[0].size;
                        out << "    recomp::alu_imul1(ctx, " << emit_read_op(insn, x86.operands[0]) << ", " << int(sz) << ");\n";
                    } else if (x86.op_count == 2) {
                        const uint8_t sz = x86.operands[0].size;
                        out << "    { uint64_t r = recomp::alu_imul(ctx, " << emit_read_op(insn, x86.operands[0])
                            << ", " << emit_read_op(insn, x86.operands[1]) << ", " << int(sz) << "); "
                            << emit_write_op(insn, x86.operands[0], "r") << " }\n";
                    } else if (x86.op_count == 3) {
                        const uint8_t sz = x86.operands[0].size;
                        out << "    { uint64_t r = recomp::alu_imul(ctx, " << emit_read_op(insn, x86.operands[1])
                            << ", " << emit_read_op(insn, x86.operands[2]) << ", " << int(sz) << "); "
                            << emit_write_op(insn, x86.operands[0], "r") << " }\n";
                    } else {
                        out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    }
                    break;
                }

                case X86_INS_CMPXCHG: {
                    const uint8_t sz = x86.operands[0].size;
                    const std::string ea = (x86.operands[0].type == X86_OP_MEM) ? emit_ea(insn, x86.operands[0].mem) : "";
                    if (!ea.empty()) {
                        out << "    recomp::atomic_cmpxchg(ctx, " << ea << ", " << emit_read_op(insn, x86.operands[1]) << ", " << int(sz) << ");\n";
                    } else {
                        out << "    { uint64_t cur = " << emit_read_op(insn, x86.operands[0])
                            << "; (void)recomp::alu_sub(ctx, ctx->rax & " << mask_expr(sz) << ", cur, " << int(sz)
                            << "); if (ctx->zf) { " << emit_write_op(insn, x86.operands[0], emit_read_op(insn, x86.operands[1]))
                            << " } else { " << emit_write_reg(describe_reg(sz == 4 ? X86_REG_EAX : X86_REG_RAX), "cur") << " } }\n";
                    }
                    break;
                }
                case X86_INS_XADD: {
                    const uint8_t sz = x86.operands[0].size;
                    if (x86.operands[0].type == X86_OP_MEM) {
                        if (is_lock) {
                            const char* ty = atomic_type(sz);
                            const std::string inc_arg = (sz == 8) ? "inc" : (std::string("static_cast<") + ty + ">(inc)");
                            out << "    { uint64_t ea = " << emit_ea(insn, x86.operands[0].mem)
                                << "; uint64_t inc = " << emit_read_op(insn, x86.operands[1])
                                << "; uint64_t cur = __atomic_fetch_add(reinterpret_cast<" << ty
                                << "*>(recomp::translate_va(ea)), " << inc_arg
                                << ", __ATOMIC_ACQ_REL); (void)recomp::alu_add(ctx, cur, inc, " << int(sz)
                                << "); " << emit_write_op(insn, x86.operands[1], "cur") << " }\n";
                        } else {
                            out << "    { uint64_t ea = " << emit_ea(insn, x86.operands[0].mem)
                                << "; uint64_t inc = " << emit_read_op(insn, x86.operands[1])
                                << "; uint64_t cur = recomp::mem_read_sized(ctx, ea, " << int(sz)
                                << "); recomp::mem_write_sized(ctx, ea, recomp::alu_add(ctx, cur, inc, " << int(sz)
                                << "), " << int(sz) << "); " << emit_write_op(insn, x86.operands[1], "cur") << " }\n";
                        }
                    } else {
                        out << "    { uint64_t a = " << emit_read_op(insn, x86.operands[0])
                            << ", b = " << emit_read_op(insn, x86.operands[1])
                            << "; uint64_t r = recomp::alu_add(ctx, a, b, " << int(sz)
                            << "); " << emit_write_op(insn, x86.operands[0], "r")
                            << " " << emit_write_op(insn, x86.operands[1], "a") << " }\n";
                    }
                    break;
                }

                case X86_INS_XORPS:
                case X86_INS_XORPD:
                case X86_INS_VXORPS:
                case X86_INS_VXORPD:
                case X86_INS_PXOR:
                case X86_INS_VPXOR: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2) {
                        if (x86.operands[1].type == X86_OP_REG && describe_reg(x86.operands[1].reg).xmm_index == d0.xmm_index) {
                            out << "    ctx->xmm[" << d0.xmm_index << "] = {};\n";
                        } else {
                            out << "    { auto s = " << emit_read_xmm(insn, x86.operands[1]) << "; ctx->xmm[" << d0.xmm_index
                                << "].lo ^= s.lo; ctx->xmm[" << d0.xmm_index << "].hi ^= s.hi; }\n";
                        }
                        break;
                    } else if (d0.is_xmm && x86.op_count == 3) {
                        out << "    { auto a = " << emit_read_xmm(insn, x86.operands[1]) << ", b = " << emit_read_xmm(insn, x86.operands[2])
                            << "; ctx->xmm[" << d0.xmm_index << "] = {a.lo ^ b.lo, a.hi ^ b.hi, 0ULL, 0ULL}; }\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_MULPS:
                case X86_INS_VMULPS:
                case X86_INS_ADDPS:
                case X86_INS_VADDPS:
                case X86_INS_SUBPS:
                case X86_INS_VSUBPS:
                case X86_INS_PAND:
                case X86_INS_VPAND:
                case X86_INS_ANDPS:
                case X86_INS_VANDPS:
                case X86_INS_ANDPD:
                case X86_INS_VANDPD:
                case X86_INS_POR:
                case X86_INS_VPOR:
                case X86_INS_ORPS:
                case X86_INS_VORPS:
                case X86_INS_ORPD:
                case X86_INS_VORPD:
                case X86_INS_PANDN:
                case X86_INS_VPANDN:
                case X86_INS_ANDNPS:
                case X86_INS_VANDNPS:
                case X86_INS_ANDNPD:
                case X86_INS_VANDNPD:
                case X86_INS_DIVPS:
                case X86_INS_VDIVPS:
                case X86_INS_MULPD:
                case X86_INS_VMULPD:
                case X86_INS_ADDPD:
                case X86_INS_VADDPD:
                case X86_INS_SUBPD:
                case X86_INS_VSUBPD:
                case X86_INS_DIVPD:
                case X86_INS_VDIVPD:
                case X86_INS_HADDPS:
                case X86_INS_VHADDPS:
                case X86_INS_UNPCKLPS:
                case X86_INS_VUNPCKLPS:
                case X86_INS_UNPCKHPS:
                case X86_INS_VUNPCKHPS:
                case X86_INS_UNPCKLPD:
                case X86_INS_VUNPCKLPD:
                case X86_INS_PUNPCKLQDQ:
                case X86_INS_VPUNPCKLQDQ:
                case X86_INS_MOVLHPS:
                case X86_INS_VMOVLHPS:
                case X86_INS_PUNPCKLDQ:
                case X86_INS_VPUNPCKLDQ:
                case X86_INS_PMULLD:
                case X86_INS_VPMULLD:
                case X86_INS_MINPS:
                case X86_INS_VMINPS:
                case X86_INS_MAXPS:
                case X86_INS_VMAXPS:
                case X86_INS_PCMPEQB:
                case X86_INS_VPCMPEQB:
                case X86_INS_PCMPEQD:
                case X86_INS_VPCMPEQD:
                case X86_INS_PADDD:
                case X86_INS_VPADDD: {
                    const char* fn = nullptr;
                    if (id == X86_INS_MULPS || id == X86_INS_VMULPS) fn = "xmm_mulps";
                    else if (id == X86_INS_ADDPS || id == X86_INS_VADDPS) fn = "xmm_addps";
                    else if (id == X86_INS_SUBPS || id == X86_INS_VSUBPS) fn = "xmm_subps";
                    else if (id == X86_INS_DIVPS || id == X86_INS_VDIVPS) fn = "xmm_divps";
                    else if (id == X86_INS_MULPD || id == X86_INS_VMULPD) fn = "xmm_mulpd";
                    else if (id == X86_INS_ADDPD || id == X86_INS_VADDPD) fn = "xmm_addpd";
                    else if (id == X86_INS_SUBPD || id == X86_INS_VSUBPD) fn = "xmm_subpd";
                    else if (id == X86_INS_DIVPD || id == X86_INS_VDIVPD) fn = "xmm_divpd";
                    else if (id == X86_INS_HADDPS || id == X86_INS_VHADDPS) fn = "xmm_haddps";
                    else if (id == X86_INS_UNPCKLPS || id == X86_INS_VUNPCKLPS) fn = "xmm_unpcklps";
                    else if (id == X86_INS_UNPCKHPS || id == X86_INS_VUNPCKHPS) fn = "xmm_unpckhps";
                    else if (id == X86_INS_UNPCKLPD || id == X86_INS_VUNPCKLPD || id == X86_INS_PUNPCKLQDQ || id == X86_INS_VPUNPCKLQDQ || id == X86_INS_MOVLHPS || id == X86_INS_VMOVLHPS) fn = "xmm_unpcklpd";
                    else if (id == X86_INS_PUNPCKLDQ || id == X86_INS_VPUNPCKLDQ) fn = "xmm_punpckldq";
                    else if (id == X86_INS_PMULLD || id == X86_INS_VPMULLD) fn = "xmm_pmulld";
                    else if (id == X86_INS_MINPS || id == X86_INS_VMINPS) fn = "xmm_minps";
                    else if (id == X86_INS_MAXPS || id == X86_INS_VMAXPS) fn = "xmm_maxps";
                    else if (id == X86_INS_PCMPEQB || id == X86_INS_VPCMPEQB) fn = "xmm_pcmpeqb";
                    else if (id == X86_INS_PAND || id == X86_INS_VPAND || id == X86_INS_ANDPS || id == X86_INS_VANDPS || id == X86_INS_ANDPD || id == X86_INS_VANDPD) fn = "xmm_pand";
                    else if (id == X86_INS_POR || id == X86_INS_VPOR || id == X86_INS_ORPS || id == X86_INS_VORPS || id == X86_INS_ORPD || id == X86_INS_VORPD) fn = "xmm_por";
                    else if (id == X86_INS_PANDN || id == X86_INS_VPANDN || id == X86_INS_ANDNPS || id == X86_INS_VANDNPS || id == X86_INS_ANDNPD || id == X86_INS_VANDNPD) fn = "xmm_pandn";
                    else if (id == X86_INS_PCMPEQD || id == X86_INS_VPCMPEQD) fn = "xmm_pcmpeqd";
                    else fn = "xmm_paddd";
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << fn << "(ctx->xmm[" << d0.xmm_index
                            << "], " << emit_read_xmm(insn, x86.operands[1]) << ");\n";
                        break;
                    } else if (d0.is_xmm && x86.op_count == 3) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << fn << "(" << emit_read_xmm(insn, x86.operands[1])
                            << ", " << emit_read_xmm(insn, x86.operands[2]) << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_PSHUFD:
                case X86_INS_VPSHUFD: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 3 && x86.operands[2].type == X86_OP_IMM) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_pshufd(" << emit_read_xmm(insn, x86.operands[1])
                            << ", static_cast<uint8_t>(" << static_cast<uint64_t>(x86.operands[2].imm & 0xFF) << "ULL));\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_PSHUFLW:
                case X86_INS_VPSHUFLW:
                case X86_INS_PSHUFHW:
                case X86_INS_VPSHUFHW: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 3 && x86.operands[2].type == X86_OP_IMM) {
                        const bool is_256 = (d0.width_bits == 256);
                        const char* fn = (id == X86_INS_PSHUFLW || id == X86_INS_VPSHUFLW) ? "recomp::xmm_pshuflw" : "recomp::xmm_pshufhw";
                        out << "    { ";
                        emit_load_vec_var(out, "a", insn, x86.operands[1], is_256);
                        out << "ctx->xmm[" << d0.xmm_index << "] = " << fn << "(a, static_cast<uint8_t>("
                            << static_cast<uint64_t>(x86.operands[2].imm & 0xFF) << "ULL), " << (is_256 ? "true" : "false") << "); }\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_PUNPCKLBW:
                case X86_INS_VPUNPCKLBW:
                case X86_INS_PUNPCKLWD:
                case X86_INS_VPUNPCKLWD:
                case X86_INS_UNPCKHPD:
                case X86_INS_VUNPCKHPD:
                case X86_INS_PCMPGTD:
                case X86_INS_VPCMPGTD:
                case X86_INS_PADDW:
                case X86_INS_VPADDW:
                case X86_INS_PMINUD:
                case X86_INS_VPMINUD: {
                    const char* fn = nullptr;
                    if (id == X86_INS_PUNPCKLBW || id == X86_INS_VPUNPCKLBW) fn = "recomp::xmm_punpcklbw";
                    else if (id == X86_INS_PUNPCKLWD || id == X86_INS_VPUNPCKLWD) fn = "recomp::xmm_punpcklwd";
                    else if (id == X86_INS_UNPCKHPD || id == X86_INS_VUNPCKHPD) fn = "recomp::xmm_unpckhpd";
                    else if (id == X86_INS_PCMPGTD || id == X86_INS_VPCMPGTD) fn = "recomp::xmm_pcmpgtd";
                    else if (id == X86_INS_PADDW || id == X86_INS_VPADDW) fn = "recomp::xmm_paddw";
                    else fn = "recomp::xmm_pminud";
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && (x86.op_count == 2 || x86.op_count == 3)) {
                        const bool is_256 = (d0.width_bits == 256);
                        const cs_x86_op& op_a = x86.operands[x86.op_count == 3 ? 1 : 0];
                        const cs_x86_op& op_b = x86.operands[x86.op_count == 3 ? 2 : 1];
                        out << "    { ";
                        emit_load_vec_var(out, "a", insn, op_a, is_256);
                        emit_load_vec_var(out, "b", insn, op_b, is_256);
                        out << "ctx->xmm[" << d0.xmm_index << "] = " << fn << "(a, b, " << (is_256 ? "true" : "false") << "); }\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_BLENDPS:
                case X86_INS_VBLENDPS:
                case X86_INS_SHUFPD:
                case X86_INS_VSHUFPD: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    const char* fn = (id == X86_INS_BLENDPS || id == X86_INS_VBLENDPS) ? "recomp::xmm_blendps" : "recomp::xmm_shufpd";
                    if (d0.is_xmm && (x86.op_count == 3 || x86.op_count == 4) && x86.operands[x86.op_count - 1].type == X86_OP_IMM) {
                        const bool is_256 = (d0.width_bits == 256);
                        const cs_x86_op& op_a = x86.operands[x86.op_count == 4 ? 1 : 0];
                        const cs_x86_op& op_b = x86.operands[x86.op_count == 4 ? 2 : 1];
                        const uint64_t imm = static_cast<uint64_t>(x86.operands[x86.op_count - 1].imm & 0xFF);
                        out << "    { ";
                        emit_load_vec_var(out, "a", insn, op_a, is_256);
                        emit_load_vec_var(out, "b", insn, op_b, is_256);
                        out << "ctx->xmm[" << d0.xmm_index << "] = " << fn << "(a, b, static_cast<uint8_t>(" << imm << "ULL), "
                            << (is_256 ? "true" : "false") << "); }\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_SHUFPS:
                case X86_INS_VSHUFPS: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 3 && x86.operands[2].type == X86_OP_IMM) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_shufps(ctx->xmm[" << d0.xmm_index
                            << "], " << emit_read_xmm(insn, x86.operands[1]) << ", static_cast<uint8_t>("
                            << static_cast<uint64_t>(x86.operands[2].imm & 0xFF) << "ULL));\n";
                        break;
                    } else if (d0.is_xmm && x86.op_count == 4 && x86.operands[3].type == X86_OP_IMM) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_shufps(" << emit_read_xmm(insn, x86.operands[1])
                            << ", " << emit_read_xmm(insn, x86.operands[2]) << ", static_cast<uint8_t>("
                            << static_cast<uint64_t>(x86.operands[3].imm & 0xFF) << "ULL));\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_MOVSS:
                case X86_INS_VMOVSS: {
                    if (x86.op_count == 2 && x86.operands[0].type == X86_OP_REG && x86.operands[1].type == X86_OP_MEM) {
                        auto d0 = describe_reg(x86.operands[0].reg);
                        out << "    ctx->xmm[" << d0.xmm_index << "] = {static_cast<uint64_t>(recomp::mem_read32(ctx, "
                            << emit_ea(insn, x86.operands[1].mem) << ")), 0ULL, 0ULL, 0ULL};\n";
                    } else if (x86.op_count == 2 && x86.operands[0].type == X86_OP_MEM && x86.operands[1].type == X86_OP_REG) {
                        auto d1 = describe_reg(x86.operands[1].reg);
                        out << "    recomp::mem_write32(ctx, " << emit_ea(insn, x86.operands[0].mem)
                            << ", static_cast<uint32_t>(ctx->xmm[" << d1.xmm_index << "].lo));\n";
                    } else if (x86.op_count == 2 && x86.operands[0].type == X86_OP_REG && x86.operands[1].type == X86_OP_REG) {
                        auto d0 = describe_reg(x86.operands[0].reg);
                        auto d1 = describe_reg(x86.operands[1].reg);
                        out << "    ctx->xmm[" << d0.xmm_index << "].lo = (ctx->xmm[" << d0.xmm_index
                            << "].lo & 0xFFFFFFFF00000000ULL) | (ctx->xmm[" << d1.xmm_index << "].lo & 0xFFFFFFFFULL);\n";
                    } else if (x86.op_count == 3 && x86.operands[0].type == X86_OP_REG && x86.operands[1].type == X86_OP_REG && x86.operands[2].type == X86_OP_REG) {
                        auto d0 = describe_reg(x86.operands[0].reg);
                        auto d1 = describe_reg(x86.operands[1].reg);
                        auto d2 = describe_reg(x86.operands[2].reg);
                        out << "    ctx->xmm[" << d0.xmm_index << "] = ctx->xmm[" << d1.xmm_index << "]; "
                            << "ctx->xmm[" << d0.xmm_index << "].lo = (ctx->xmm[" << d0.xmm_index
                            << "].lo & 0xFFFFFFFF00000000ULL) | (ctx->xmm[" << d2.xmm_index << "].lo & 0xFFFFFFFFULL);\n";
                    }
                    break;
                }
                case X86_INS_MOVSD:
                case X86_INS_VMOVSD: {
                    if (x86.op_count == 2 && x86.operands[0].type == X86_OP_REG && x86.operands[1].type == X86_OP_MEM) {
                        auto d0 = describe_reg(x86.operands[0].reg);
                        out << "    ctx->xmm[" << d0.xmm_index << "] = {recomp::mem_read64(ctx, "
                            << emit_ea(insn, x86.operands[1].mem) << "), 0ULL, 0ULL, 0ULL};\n";
                    } else if (x86.op_count == 2 && x86.operands[0].type == X86_OP_MEM && x86.operands[1].type == X86_OP_REG) {
                        auto d1 = describe_reg(x86.operands[1].reg);
                        out << "    recomp::mem_write64(ctx, " << emit_ea(insn, x86.operands[0].mem)
                            << ", ctx->xmm[" << d1.xmm_index << "].lo);\n";
                    } else if (x86.op_count == 2 && x86.operands[0].type == X86_OP_REG && x86.operands[1].type == X86_OP_REG) {
                        auto d0 = describe_reg(x86.operands[0].reg);
                        auto d1 = describe_reg(x86.operands[1].reg);
                        out << "    ctx->xmm[" << d0.xmm_index << "].lo = ctx->xmm[" << d1.xmm_index << "].lo;\n";
                    } else if (x86.op_count == 3 && x86.operands[0].type == X86_OP_REG && x86.operands[1].type == X86_OP_REG && x86.operands[2].type == X86_OP_REG) {
                        auto d0 = describe_reg(x86.operands[0].reg);
                        auto d1 = describe_reg(x86.operands[1].reg);
                        auto d2 = describe_reg(x86.operands[2].reg);
                        out << "    ctx->xmm[" << d0.xmm_index << "] = {ctx->xmm[" << d2.xmm_index
                            << "].lo, ctx->xmm[" << d1.xmm_index << "].hi, 0ULL, 0ULL};\n";
                    }
                    break;
                }
                case X86_INS_PSRLQ:
                case X86_INS_VPSRLQ:
                case X86_INS_PSLLQ:
                case X86_INS_VPSLLQ: {
                    const char* fn = (id == X86_INS_PSRLQ || id == X86_INS_VPSRLQ) ? "xmm_psrlq" : "xmm_psllq";
                    auto d0 = describe_reg(x86.operands[0].reg);
                    const bool is256 = (d0.width_bits == 256);
                    if (d0.is_xmm && x86.op_count == 2) {
                        const std::string cnt = (x86.operands[1].type == X86_OP_IMM)
                            ? (std::to_string(static_cast<uint64_t>(x86.operands[1].imm)) + "ULL")
                            : (emit_read_xmm(insn, x86.operands[1]) + ".lo");
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << fn << "(ctx->xmm[" << d0.xmm_index
                            << "], " << cnt << ", " << (is256 ? "true" : "false") << ");\n";
                        break;
                    } else if (d0.is_xmm && x86.op_count == 3) {
                        const std::string cnt = (x86.operands[2].type == X86_OP_IMM)
                            ? (std::to_string(static_cast<uint64_t>(x86.operands[2].imm)) + "ULL")
                            : (emit_read_xmm(insn, x86.operands[2]) + ".lo");
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << fn << "(" << emit_read_xmm(insn, x86.operands[1])
                            << ", " << cnt << ", " << (is256 ? "true" : "false") << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_CVTSS2SD:
                case X86_INS_VCVTSS2SD:
                case X86_INS_CVTSD2SS:
                case X86_INS_VCVTSD2SS: {
                    const bool to_sd = (id == X86_INS_CVTSS2SD || id == X86_INS_VCVTSS2SD);
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && (x86.op_count == 2 || x86.op_count == 3)) {
                        const cs_x86_op& src = x86.operands[x86.op_count - 1];
                        const std::string base = (x86.op_count == 3) ? emit_read_xmm(insn, x86.operands[1]) : ("ctx->xmm[" + std::to_string(d0.xmm_index) + "]");
                        std::string sbits = (src.type == X86_OP_REG)
                            ? (to_sd ? ("static_cast<uint32_t>(" + emit_read_xmm(insn, src) + ".lo)") : (emit_read_xmm(insn, src) + ".lo"))
                            : (to_sd ? ("recomp::mem_read32(ctx, " + emit_ea(insn, src.mem) + ")") : ("recomp::mem_read64(ctx, " + emit_ea(insn, src.mem) + ")"));
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << (to_sd ? "xmm_cvtss2sd(" : "xmm_cvtsd2ss(") << base << ", " << sbits << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_ADDSS:
                case X86_INS_VADDSS:
                case X86_INS_SUBSS:
                case X86_INS_VSUBSS:
                case X86_INS_MULSS:
                case X86_INS_VMULSS:
                case X86_INS_DIVSS:
                case X86_INS_VDIVSS:
                case X86_INS_ADDSD:
                case X86_INS_VADDSD:
                case X86_INS_SUBSD:
                case X86_INS_VSUBSD:
                case X86_INS_MULSD:
                case X86_INS_VMULSD:
                case X86_INS_DIVSD:
                case X86_INS_VDIVSD: {
                    const bool is_sd = (id == X86_INS_ADDSD || id == X86_INS_VADDSD || id == X86_INS_SUBSD || id == X86_INS_VSUBSD || id == X86_INS_MULSD || id == X86_INS_VMULSD || id == X86_INS_DIVSD || id == X86_INS_VDIVSD);
                    int op_code = 0;
                    if (id == X86_INS_SUBSS || id == X86_INS_VSUBSS || id == X86_INS_SUBSD || id == X86_INS_VSUBSD) op_code = 1;
                    else if (id == X86_INS_MULSS || id == X86_INS_VMULSS || id == X86_INS_MULSD || id == X86_INS_VMULSD) op_code = 2;
                    else if (id == X86_INS_DIVSS || id == X86_INS_VDIVSS || id == X86_INS_DIVSD || id == X86_INS_VDIVSD) op_code = 3;
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && (x86.op_count == 2 || x86.op_count == 3)) {
                        const cs_x86_op& src = x86.operands[x86.op_count - 1];
                        const std::string lhs = (x86.op_count == 3) ? emit_read_xmm(insn, x86.operands[1]) : ("ctx->xmm[" + std::to_string(d0.xmm_index) + "]");
                        std::string rhs = (src.type == X86_OP_REG)
                            ? (is_sd ? (emit_read_xmm(insn, src) + ".lo") : ("static_cast<uint32_t>(" + emit_read_xmm(insn, src) + ".lo)"))
                            : (is_sd ? ("recomp::mem_read64(ctx, " + emit_ea(insn, src.mem) + ")") : ("recomp::mem_read32(ctx, " + emit_ea(insn, src.mem) + ")"));
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << (is_sd ? "xmm_scalar_sd(" : "xmm_scalar_ss(") << lhs << ", " << rhs << ", " << op_code << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_UCOMISS:
                case X86_INS_VUCOMISS:
                case X86_INS_COMISS:
                case X86_INS_VCOMISS:
                case X86_INS_UCOMISD:
                case X86_INS_VUCOMISD:
                case X86_INS_COMISD:
                case X86_INS_VCOMISD: {
                    const bool is_sd = (id == X86_INS_UCOMISD || id == X86_INS_VUCOMISD || id == X86_INS_COMISD || id == X86_INS_VCOMISD);
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2) {
                        const cs_x86_op& src = x86.operands[1];
                        std::string lhs = is_sd ? ("ctx->xmm[" + std::to_string(d0.xmm_index) + "].lo") : ("static_cast<uint32_t>(ctx->xmm[" + std::to_string(d0.xmm_index) + "].lo)");
                        std::string rhs = (src.type == X86_OP_REG)
                            ? (is_sd ? (emit_read_xmm(insn, src) + ".lo") : ("static_cast<uint32_t>(" + emit_read_xmm(insn, src) + ".lo)"))
                            : (is_sd ? ("recomp::mem_read64(ctx, " + emit_ea(insn, src.mem) + ")") : ("recomp::mem_read32(ctx, " + emit_ea(insn, src.mem) + ")"));
                        out << "    recomp::" << (is_sd ? "xmm_ucomisd(ctx, " : "xmm_ucomiss(ctx, ") << lhs << ", " << rhs << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_VEXTRACTF128:
                case X86_INS_VEXTRACTI128: {
                    auto d1 = describe_reg(x86.operands[1].reg);
                    if (d1.is_xmm && x86.op_count == 3 && x86.operands[2].type == X86_OP_IMM) {
                        const bool hi_half = (x86.operands[2].imm & 1) != 0;
                        const std::string s_lo = "ctx->xmm[" + std::to_string(d1.xmm_index) + (hi_half ? "].lo2" : "].lo");
                        const std::string s_hi = "ctx->xmm[" + std::to_string(d1.xmm_index) + (hi_half ? "].hi2" : "].hi");
                        if (x86.operands[0].type == X86_OP_REG) {
                            auto d0 = describe_reg(x86.operands[0].reg);
                            out << "    ctx->xmm[" << d0.xmm_index << "] = {" << s_lo << ", " << s_hi << ", 0ULL, 0ULL};\n";
                            break;
                        } else if (x86.operands[0].type == X86_OP_MEM) {
                            const std::string ea = emit_ea(insn, x86.operands[0].mem);
                            out << "    recomp::mem_write64(ctx, " << ea << ", " << s_lo << "); recomp::mem_write64(ctx, " << ea << " + 8, " << s_hi << ");\n";
                            break;
                        }
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_EXTRACTPS:
                case X86_INS_VEXTRACTPS:
                case X86_INS_PEXTRD:
                case X86_INS_VPEXTRD: {
                    auto d1 = describe_reg(x86.operands[1].reg);
                    if (d1.is_xmm && x86.op_count == 3 && x86.operands[2].type == X86_OP_IMM) {
                        out << "    " << emit_write_op(insn, x86.operands[0], "static_cast<uint64_t>(recomp::xmm_extract_u32(ctx->xmm[" + std::to_string(d1.xmm_index) + "], " + std::to_string(x86.operands[2].imm & 3) + "))") << "\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_BLENDVPS:
                case X86_INS_VBLENDVPS: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 4) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_blendvps(" << emit_read_xmm(insn, x86.operands[1])
                            << ", " << emit_read_xmm(insn, x86.operands[2]) << ", " << emit_read_xmm(insn, x86.operands[3]) << ");\n";
                        break;
                    } else if (d0.is_xmm && x86.op_count == 2) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_blendvps(ctx->xmm[" << d0.xmm_index
                            << "], " << emit_read_xmm(insn, x86.operands[1]) << ", ctx->xmm[0]);\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_PBLENDVB:
                case X86_INS_VPBLENDVB: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && (x86.op_count == 2 || x86.op_count == 4)) {
                        const bool is_256 = (d0.width_bits == 256);
                        const cs_x86_op& op_a = x86.operands[x86.op_count == 4 ? 1 : 0];
                        const cs_x86_op& op_b = x86.operands[x86.op_count == 4 ? 2 : 1];
                        out << "    { ";
                        emit_load_vec_var(out, "a", insn, op_a, is_256);
                        emit_load_vec_var(out, "b", insn, op_b, is_256);
                        if (x86.op_count == 4) {
                            emit_load_vec_var(out, "m", insn, x86.operands[3], is_256);
                        } else {
                            out << "recomp::XmmReg m = ctx->xmm[0]; ";
                        }
                        out << "ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_pblendvb(a, b, m, " << (is_256 ? "true" : "false") << "); }\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_SQRTPS:
                case X86_INS_VSQRTPS: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_sqrtps(" << emit_read_xmm(insn, x86.operands[1]) << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_RSQRTPS:
                case X86_INS_VRSQRTPS: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2) {
                        const bool is_256 = (d0.width_bits == 256);
                        out << "    { ";
                        emit_load_vec_var(out, "a", insn, x86.operands[1], is_256);
                        out << "ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_rsqrtps(a, " << (is_256 ? "true" : "false") << "); }\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_SQRTSS:
                case X86_INS_VSQRTSS: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && (x86.op_count == 2 || x86.op_count == 3)) {
                        const cs_x86_op& src = x86.operands[x86.op_count - 1];
                        const std::string base = (x86.op_count == 3) ? emit_read_xmm(insn, x86.operands[1]) : ("ctx->xmm[" + std::to_string(d0.xmm_index) + "]");
                        const std::string sbits = (src.type == X86_OP_REG) ? ("static_cast<uint32_t>(" + emit_read_xmm(insn, src) + ".lo)") : ("recomp::mem_read32(ctx, " + emit_ea(insn, src.mem) + ")");
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_sqrtss(" << base << ", " << sbits << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_SQRTSD: // X86_INS_SQRTSD / VSQRTSD: scalar double square root
                case X86_INS_VSQRTSD: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && (x86.op_count == 2 || x86.op_count == 3)) {
                        const cs_x86_op& src = x86.operands[x86.op_count - 1];
                        const std::string base = (x86.op_count == 3) ? emit_read_xmm(insn, x86.operands[1]) : ("ctx->xmm[" + std::to_string(d0.xmm_index) + "]");
                        const std::string sbits = (src.type == X86_OP_REG) ? (emit_read_xmm(insn, src) + ".lo") : ("recomp::mem_read64(ctx, " + emit_ea(insn, src.mem) + ")");
                        out << "    { recomp::XmmReg r = recomp::xmm_sqrtsd(" << base << ", " << sbits << "); ";
                        if (x86.op_count == 3) {
                            out << "ctx->xmm[" << d0.xmm_index << "] = r; }\n";
                        } else {
                            out << "ctx->xmm[" << d0.xmm_index << "].lo = r.lo; }\n";
                        }
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_MINSS:
                case X86_INS_VMINSS:
                case X86_INS_MAXSS:
                case X86_INS_VMAXSS: {
                    const bool is_max = (id == X86_INS_MAXSS || id == X86_INS_VMAXSS);
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && (x86.op_count == 2 || x86.op_count == 3)) {
                        const cs_x86_op& src = x86.operands[x86.op_count - 1];
                        const std::string lhs = (x86.op_count == 3) ? emit_read_xmm(insn, x86.operands[1]) : ("ctx->xmm[" + std::to_string(d0.xmm_index) + "]");
                        const std::string rhs = (src.type == X86_OP_REG) ? ("static_cast<uint32_t>(" + emit_read_xmm(insn, src) + ".lo)") : ("recomp::mem_read32(ctx, " + emit_ea(insn, src.mem) + ")");
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_minmax_ss(" << lhs << ", " << rhs << ", " << (is_max ? "true" : "false") << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_VBROADCASTF128:
                case X86_INS_VBROADCASTI128: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2 && x86.operands[1].type == X86_OP_MEM) {
                        const std::string ea = emit_ea(insn, x86.operands[1].mem);
                        out << "    { uint64_t lo = recomp::mem_read64(ctx, " << ea << "), hi = recomp::mem_read64(ctx, " << ea << " + 8); ctx->xmm[" << d0.xmm_index << "] = {lo, hi, lo, hi}; }\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_VBROADCASTSD: {
                    const RegDescriptor d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && d0.xmm_index >= 0 && d0.xmm_index < 16 && x86.op_count == 2) {
                        const cs_x86_op& src = x86.operands[1];
                        const std::string bits = (src.type == X86_OP_REG)
                            ? (emit_read_xmm(insn, src) + ".lo")
                            : ("recomp::mem_read64(ctx, " + emit_ea(insn, src.mem) + ")");
                        out << "    { const uint64_t v = " << bits << "; ctx->xmm[" << d0.xmm_index << "] = {v, v, v, v}; }\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_PMOVZXDQ:
                case X86_INS_VPMOVZXDQ: { // zero-extend 2 (or 4) dwords to qwords
                    const RegDescriptor d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && d0.xmm_index >= 0 && d0.xmm_index < 16 && x86.op_count == 2) {
                        const bool is_256 = (d0.width_bits == 256);
                        const cs_x86_op& src = x86.operands[1];
                        out << "    { uint64_t lo, hi = 0; ";
                        if (src.type == X86_OP_REG) {
                            const std::string r = emit_read_xmm(insn, src);
                            out << "lo = " << r << ".lo; hi = " << r << ".hi; ";
                        } else {
                            out << "uint64_t ea = " << emit_ea(insn, src.mem) << "; lo = recomp::mem_read64(ctx, ea); ";
                            if (is_256) out << "hi = recomp::mem_read64(ctx, ea + 8); ";
                        }
                        const std::string dst = "ctx->xmm[" + std::to_string(d0.xmm_index) + "]";
                        out << dst << ".lo = lo & 0xFFFFFFFFULL; " << dst << ".hi = lo >> 32; ";
                        if (is_256) {
                            out << dst << ".lo2 = hi & 0xFFFFFFFFULL; " << dst << ".hi2 = hi >> 32; }\n";
                        } else if (insn.mnemonic[0] == 'v') {
                            out << dst << ".lo2 = 0; " << dst << ".hi2 = 0; (void)hi; }\n";
                        } else {
                            out << "(void)hi; }\n";
                        }
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_VBROADCASTSS: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2) {
                        const std::string bits = (x86.operands[1].type == X86_OP_MEM) ? ("recomp::mem_read32(ctx, " + emit_ea(insn, x86.operands[1].mem) + ")") : ("static_cast<uint32_t>(" + emit_read_xmm(insn, x86.operands[1]) + ".lo)");
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_broadcastss(" << bits << ", " << (d0.width_bits == 256 ? "true" : "false") << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_VINSERTF128: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && d0.width_bits == 256 && x86.op_count == 4 &&
                        x86.operands[3].type == X86_OP_IMM) {
                        const std::string base = emit_read_xmm(insn, x86.operands[1]);
                        const std::string inserted = emit_read_xmm(insn, x86.operands[2]);
                        const bool upper_half = (x86.operands[3].imm & 1) != 0;
                        out << "    { auto base = " << base << "; auto inserted = " << inserted << "; ";
                        if (upper_half) {
                            out << "base.lo2 = inserted.lo; base.hi2 = inserted.hi; ";
                        } else {
                            out << "base.lo = inserted.lo; base.hi = inserted.hi; ";
                        }
                        out << "ctx->xmm[" << d0.xmm_index << "] = base; }\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_MINSD:
                case X86_INS_VMINSD:
                case X86_INS_MAXSD:
                case X86_INS_VMAXSD: {
                    const bool is_max = (id == X86_INS_MAXSD || id == X86_INS_VMAXSD);
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && (x86.op_count == 2 || x86.op_count == 3)) {
                        const cs_x86_op& src = x86.operands[x86.op_count - 1];
                        const std::string lhs = (x86.op_count == 3) ? emit_read_xmm(insn, x86.operands[1]) : ("ctx->xmm[" + std::to_string(d0.xmm_index) + "]");
                        const std::string rhs = (src.type == X86_OP_REG) ? (emit_read_xmm(insn, src) + ".lo") : ("recomp::mem_read64(ctx, " + emit_ea(insn, src.mem) + ")");
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_minmax_sd(" << lhs << ", " << rhs << ", " << (is_max ? "true" : "false") << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_CVTPS2PD:
                case X86_INS_VCVTPS2PD:
                case X86_INS_CVTPD2PS:
                case X86_INS_VCVTPD2PS: {
                    const char* fn = (id == X86_INS_CVTPS2PD || id == X86_INS_VCVTPS2PD) ? "xmm_cvtps2pd" : "xmm_cvtpd2ps";
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << fn << "(" << emit_read_xmm(insn, x86.operands[1]) << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_INSERTPS:
                case X86_INS_VINSERTPS: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && (x86.op_count == 3 || x86.op_count == 4)) {
                        const bool is_avx = (x86.op_count == 4);
                        const cs_x86_op& src = x86.operands[is_avx ? 2 : 1];
                        const cs_x86_op& imm = x86.operands[is_avx ? 3 : 2];
                        const std::string lhs = is_avx ? emit_read_xmm(insn, x86.operands[1]) : ("ctx->xmm[" + std::to_string(d0.xmm_index) + "]");
                        const std::string svec = (src.type == X86_OP_MEM) ? ("recomp::XmmReg{static_cast<uint64_t>(recomp::mem_read32(ctx, " + emit_ea(insn, src.mem) + ")), 0ULL, 0ULL, 0ULL}") : emit_read_xmm(insn, src);
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_insertps(" << lhs << ", " << svec << ", " << static_cast<uint64_t>(imm.imm & 0xFF) << ", " << (src.type == X86_OP_MEM ? "true" : "false") << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_PINSRD:
                case X86_INS_VPINSRD: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && (x86.op_count == 3 || x86.op_count == 4)) {
                        const bool is_avx = (x86.op_count == 4);
                        const std::string lhs = is_avx ? emit_read_xmm(insn, x86.operands[1]) : ("ctx->xmm[" + std::to_string(d0.xmm_index) + "]");
                        const std::string val = "static_cast<uint32_t>(" + emit_read_op(insn, x86.operands[is_avx ? 2 : 1]) + ")";
                        const uint64_t imm = static_cast<uint64_t>(x86.operands[is_avx ? 3 : 2].imm & 3);
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_pinsrd(" << lhs << ", " << val << ", " << imm << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_PINSRQ:
                case X86_INS_VPINSRQ: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && (x86.op_count == 3 || x86.op_count == 4)) {
                        const bool is_avx = (x86.op_count == 4);
                        const std::string lhs = is_avx ? emit_read_xmm(insn, x86.operands[1]) : ("ctx->xmm[" + std::to_string(d0.xmm_index) + "]");
                        const std::string val = emit_read_op(insn, x86.operands[is_avx ? 2 : 1]);
                        const uint64_t imm = static_cast<uint64_t>(x86.operands[is_avx ? 3 : 2].imm & 1);
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_pinsrq(" << lhs << ", " << val << ", " << imm << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_ROUNDSD:
                case X86_INS_VROUNDSD: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && (x86.op_count == 3 || x86.op_count == 4)) {
                        const bool is_avx = (x86.op_count == 4);
                        const cs_x86_op& src = x86.operands[is_avx ? 2 : 1];
                        const std::string lhs = is_avx ? emit_read_xmm(insn, x86.operands[1]) : ("ctx->xmm[" + std::to_string(d0.xmm_index) + "]");
                        const std::string sbits = (src.type == X86_OP_REG) ? (emit_read_xmm(insn, src) + ".lo") : ("recomp::mem_read64(ctx, " + emit_ea(insn, src.mem) + ")");
                        const uint64_t imm = static_cast<uint64_t>(x86.operands[is_avx ? 3 : 2].imm & 3);
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_roundsd(" << lhs << ", " << sbits << ", " << imm << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_PCMPEQQ:
                case X86_INS_VPCMPEQQ: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_pcmpeqq(ctx->xmm[" << d0.xmm_index << "], " << emit_read_xmm(insn, x86.operands[1]) << ");\n";
                        break;
                    } else if (d0.is_xmm && x86.op_count == 3) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_pcmpeqq(" << emit_read_xmm(insn, x86.operands[1]) << ", " << emit_read_xmm(insn, x86.operands[2]) << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_RCPPS:
                case X86_INS_VRCPPS: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_rcpps(" << emit_read_xmm(insn, x86.operands[1]) << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_MOVHPS:
                case X86_INS_VMOVHPS:
                case X86_INS_MOVLPS:
                case X86_INS_VMOVLPS:
                case X86_INS_MOVHPD:
                case X86_INS_VMOVHPD:
                case X86_INS_MOVLPD:
                case X86_INS_VMOVLPD: {
                    const bool is_hi = (id == X86_INS_MOVHPD || id == X86_INS_VMOVHPD ||
                                        id == X86_INS_MOVHPS || id == X86_INS_VMOVHPS);
                    if (x86.op_count == 2 && x86.operands[0].type == X86_OP_MEM && x86.operands[1].type == X86_OP_REG) {
                        auto d1 = describe_reg(x86.operands[1].reg);
                        out << "    recomp::mem_write64(ctx, " << emit_ea(insn, x86.operands[0].mem) << ", ctx->xmm[" << d1.xmm_index << (is_hi ? "].hi);\n" : "].lo);\n");
                        break;
                    } else if (x86.op_count == 2 && x86.operands[0].type == X86_OP_REG && x86.operands[1].type == X86_OP_MEM) {
                        auto d0 = describe_reg(x86.operands[0].reg);
                        out << "    ctx->xmm[" << d0.xmm_index << (is_hi ? "].hi" : "].lo") << " = recomp::mem_read64(ctx, " << emit_ea(insn, x86.operands[1].mem) << ");\n";
                        break;
                    } else if (x86.op_count == 3 && x86.operands[0].type == X86_OP_REG && x86.operands[2].type == X86_OP_MEM) {
                        auto d0 = describe_reg(x86.operands[0].reg);
                        const std::string base = emit_read_xmm(insn, x86.operands[1]);
                        const std::string val = "recomp::mem_read64(ctx, " + emit_ea(insn, x86.operands[2].mem) + ")";
                        out << "    { auto b = " << base << "; ctx->xmm[" << d0.xmm_index << "] = {" << (is_hi ? ("b.lo, " + val) : (val + ", b.hi")) << ", 0ULL, 0ULL}; }\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_CMPPS:
                case X86_INS_VCMPPS:
                case X86_INS_CMPPD:
                case X86_INS_VCMPPD:
                case X86_INS_VCMP: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    const std::string mn(insn.mnemonic);
                    const bool is_pd = (id == X86_INS_CMPPD || id == X86_INS_VCMPPD || (mn.size() >= 2 && mn.substr(mn.size() - 2) == "pd"));
                    const char* fn = is_pd ? "xmm_cmppd" : "xmm_cmpps";
                    uint8_t pred = 0;
                    if (mn.find("nle") != std::string::npos) pred = 6;
                    else if (mn.find("nlt") != std::string::npos) pred = 5;
                    else if (mn.find("neq") != std::string::npos) pred = 4;
                    else if (mn.find("unord") != std::string::npos) pred = 3;
                    else if (mn.find("le") != std::string::npos) pred = 2;
                    else if (mn.find("lt") != std::string::npos) pred = 1;
                    else if (mn.find("ord") != std::string::npos) pred = 7;
                    if (d0.is_xmm && x86.op_count == 4 && x86.operands[3].type == X86_OP_IMM) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << fn << "(" << emit_read_xmm(insn, x86.operands[1])
                            << ", " << emit_read_xmm(insn, x86.operands[2]) << ", " << static_cast<uint64_t>(x86.operands[3].imm & 7) << ");\n";
                        break;
                    } else if (d0.is_xmm && x86.op_count == 3 && x86.operands[2].type == X86_OP_IMM) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << fn << "(ctx->xmm[" << d0.xmm_index
                            << "], " << emit_read_xmm(insn, x86.operands[1]) << ", " << static_cast<uint64_t>(x86.operands[2].imm & 7) << ");\n";
                        break;
                    } else if (d0.is_xmm && x86.op_count == 3) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << fn << "(" << emit_read_xmm(insn, x86.operands[1])
                            << ", " << emit_read_xmm(insn, x86.operands[2]) << ", " << int(pred) << ");\n";
                        break;
                    } else if (d0.is_xmm && x86.op_count == 2) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << fn << "(ctx->xmm[" << d0.xmm_index
                            << "], " << emit_read_xmm(insn, x86.operands[1]) << ", " << int(pred) << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_MOVMSKPS:
                case X86_INS_VMOVMSKPS:
                case X86_INS_MOVMSKPD:
                case X86_INS_VMOVMSKPD:
                case X86_INS_PMOVMSKB:
                case X86_INS_VPMOVMSKB: {
                    const char* fn = (id == X86_INS_MOVMSKPS || id == X86_INS_VMOVMSKPS) ? "xmm_movmskps" : ((id == X86_INS_MOVMSKPD || id == X86_INS_VMOVMSKPD) ? "xmm_movmskpd" : "xmm_pmovmskb");
                    if (x86.op_count == 2) {
                        out << "    " << emit_write_op(insn, x86.operands[0], "static_cast<uint64_t>(recomp::" + std::string(fn) + "(" + emit_read_xmm(insn, x86.operands[1]) + "))") << "\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_PEXTRW:
                case X86_INS_VPEXTRW:
                case X86_INS_PEXTRB:
                case X86_INS_VPEXTRB: {
                    const bool is_b = (id == X86_INS_PEXTRB || id == X86_INS_VPEXTRB);
                    auto d1 = describe_reg(x86.operands[1].reg);
                    if (d1.is_xmm && x86.op_count == 3 && x86.operands[2].type == X86_OP_IMM) {
                        out << "    " << emit_write_op(insn, x86.operands[0], "static_cast<uint64_t>(recomp::" + std::string(is_b ? "xmm_extract_u8" : "xmm_extract_u16") + "(ctx->xmm[" + std::to_string(d1.xmm_index) + "], " + std::to_string(x86.operands[2].imm & (is_b ? 15 : 7)) + "))") << "\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_CVTDQ2PS:
                case X86_INS_VCVTDQ2PS:
                case X86_INS_CVTDQ2PD:
                case X86_INS_VCVTDQ2PD:
                case X86_INS_CVTTPS2DQ:
                case X86_INS_VCVTTPS2DQ:
                case X86_INS_CVTPS2DQ:
                case X86_INS_VCVTPS2DQ: {
                    const char* fn = (id == X86_INS_CVTDQ2PS || id == X86_INS_VCVTDQ2PS) ? "xmm_cvtdq2ps" : ((id == X86_INS_CVTDQ2PD || id == X86_INS_VCVTDQ2PD) ? "xmm_cvtdq2pd" : "xmm_cvttps2dq");
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << fn << "(" << emit_read_xmm(insn, x86.operands[1]) << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_PSLLDQ:
                case X86_INS_VPSLLDQ:
                case X86_INS_PSRAD:
                case X86_INS_VPSRAD: {
                    const bool is_dq = (id == X86_INS_PSLLDQ || id == X86_INS_VPSLLDQ);
                    const char* fn = is_dq ? "recomp::xmm_pslldq" : "recomp::xmm_psrad";
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && (x86.op_count == 2 || x86.op_count == 3)) {
                        const bool is_256 = (d0.width_bits == 256);
                        const cs_x86_op& src = x86.operands[x86.op_count == 3 ? 1 : 0];
                        const cs_x86_op& cnt_op = x86.operands[x86.op_count - 1];
                        const std::string cnt = (cnt_op.type == X86_OP_IMM)
                            ? (std::to_string(static_cast<uint64_t>(cnt_op.imm)) + "ULL")
                            : (emit_read_xmm(insn, cnt_op) + ".lo");
                        out << "    { ";
                        emit_load_vec_var(out, "a", insn, src, is_256);
                        out << "ctx->xmm[" << d0.xmm_index << "] = " << fn << "(a, "
                            << (is_dq ? "static_cast<uint8_t>(" + cnt + ")" : cnt) << ", "
                            << (is_256 ? "true" : "false") << "); }\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_PSLLD:
                case X86_INS_VPSLLD:
                case X86_INS_PSRLDQ:
                case X86_INS_VPSRLDQ: {
                    const bool is_dq = (id == X86_INS_PSRLDQ || id == X86_INS_VPSRLDQ);
                    const char* fn = is_dq ? "xmm_psrldq" : "xmm_pslld";
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2) {
                        const std::string cnt = (x86.operands[1].type == X86_OP_IMM) ? (std::to_string(static_cast<uint64_t>(x86.operands[1].imm)) + "ULL") : (emit_read_xmm(insn, x86.operands[1]) + ".lo");
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << fn << "(ctx->xmm[" << d0.xmm_index << "], " << (is_dq ? "static_cast<uint8_t>(" + cnt + ")" : cnt) << ");\n";
                        break;
                    } else if (d0.is_xmm && x86.op_count == 3) {
                        const std::string cnt = (x86.operands[2].type == X86_OP_IMM) ? (std::to_string(static_cast<uint64_t>(x86.operands[2].imm)) + "ULL") : (emit_read_xmm(insn, x86.operands[2]) + ".lo");
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << fn << "(" << emit_read_xmm(insn, x86.operands[1]) << ", " << (is_dq ? "static_cast<uint8_t>(" + cnt + ")" : cnt) << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_BLENDVPD:
                case X86_INS_VBLENDVPD: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 4) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_blendvpd(" << emit_read_xmm(insn, x86.operands[1])
                            << ", " << emit_read_xmm(insn, x86.operands[2]) << ", " << emit_read_xmm(insn, x86.operands[3]) << ");\n";
                        break;
                    } else if (d0.is_xmm && x86.op_count == 2) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_blendvpd(ctx->xmm[" << d0.xmm_index
                            << "], " << emit_read_xmm(insn, x86.operands[1]) << ", ctx->xmm[0]);\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_CVTSI2SD:
                case X86_INS_VCVTSI2SD:
                case X86_INS_CVTSI2SS:
                case X86_INS_VCVTSI2SS: {
                    const char* fn = (id == X86_INS_CVTSI2SD || id == X86_INS_VCVTSI2SD) ? "xmm_cvtsi2sd" : "xmm_cvtsi2ss";
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && (x86.op_count == 2 || x86.op_count == 3)) {
                        const cs_x86_op& src = x86.operands[x86.op_count - 1];
                        const std::string base = (x86.op_count == 3)
                            ? emit_read_xmm(insn, x86.operands[1])
                            : ("ctx->xmm[" + std::to_string(d0.xmm_index) + "]");
                        const std::string raw = emit_read_op(insn, src);
                        const std::string sval = (src.size == 4)
                            ? ("static_cast<int64_t>(static_cast<int32_t>(" + raw + "))")
                            : ("static_cast<int64_t>(" + raw + ")");
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << fn << "(" << base << ", " << sval << ");\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_CVTTSD2SI:
                case X86_INS_VCVTTSD2SI:
                case X86_INS_CVTSD2SI:
                case X86_INS_VCVTSD2SI:
                case X86_INS_CVTTSS2SI:
                case X86_INS_VCVTTSS2SI:
                case X86_INS_CVTSS2SI:
                case X86_INS_VCVTSS2SI: {
                    const bool is_sd = (id == X86_INS_CVTTSD2SI || id == X86_INS_VCVTTSD2SI || id == X86_INS_CVTSD2SI || id == X86_INS_VCVTSD2SI);
                    const char* fn = is_sd ? "xmm_cvttsd2si" : "xmm_cvttss2si";
                    if (x86.op_count == 2) {
                        std::string src_expr;
                        if (x86.operands[1].type == X86_OP_REG) {
                            src_expr = emit_read_xmm(insn, x86.operands[1]);
                        } else if (x86.operands[1].type == X86_OP_MEM) {
                            src_expr = is_sd
                                ? ("recomp::XmmReg{recomp::mem_read64(ctx, " + emit_ea(insn, x86.operands[1].mem) + "), 0ULL, 0ULL, 0ULL}")
                                : ("recomp::XmmReg{static_cast<uint64_t>(recomp::mem_read32(ctx, " + emit_ea(insn, x86.operands[1].mem) + ")), 0ULL, 0ULL, 0ULL}");
                        }
                        if (!src_expr.empty()) {
                            out << "    " << emit_write_op(insn, x86.operands[0], "static_cast<uint64_t>(recomp::" + std::string(fn) + "(" + src_expr + "))") << "\n";
                            break;
                        }
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_PSRLD:
                case X86_INS_VPSRLD: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2) {
                        if (x86.operands[1].type == X86_OP_IMM) {
                            out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_psrld(ctx->xmm[" << d0.xmm_index
                                << "], " << static_cast<uint64_t>(x86.operands[1].imm) << "ULL);\n";
                            break;
                        } else {
                            out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_psrld(ctx->xmm[" << d0.xmm_index
                                << "], " << emit_read_xmm(insn, x86.operands[1]) << ".lo);\n";
                            break;
                        }
                    } else if (d0.is_xmm && x86.op_count == 3) {
                        if (x86.operands[2].type == X86_OP_IMM) {
                            out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_psrld(" << emit_read_xmm(insn, x86.operands[1])
                                << ", " << static_cast<uint64_t>(x86.operands[2].imm) << "ULL);\n";
                            break;
                        } else {
                            out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_psrld(" << emit_read_xmm(insn, x86.operands[1])
                                << ", " << emit_read_xmm(insn, x86.operands[2]) << ".lo);\n";
                            break;
                        }
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_MOVAPS:
                case X86_INS_MOVUPS:
                case X86_INS_MOVAPD:
                case X86_INS_MOVUPD:
                case X86_INS_MOVDQA:
                case X86_INS_MOVDQU:
                case X86_INS_MOVNTDQ:
                case X86_INS_VMOVAPS:
                case X86_INS_VMOVUPS:
                case X86_INS_VMOVAPD:
                case X86_INS_VMOVUPD:
                case X86_INS_VMOVDQA:
                case X86_INS_VMOVDQU:
                case X86_INS_VMOVNTDQ: {
                    if (x86.operands[0].type == X86_OP_REG && x86.operands[1].type == X86_OP_MEM) {
                        auto d0 = describe_reg(x86.operands[0].reg);
                        const std::string ea = emit_ea(insn, x86.operands[1].mem);
                        out << "    ctx->xmm[" << d0.xmm_index << "].lo = recomp::mem_read64(ctx, " << ea
                            << "); ctx->xmm[" << d0.xmm_index << "].hi = recomp::mem_read64(ctx, " << ea << " + 8);\n";
                        if (d0.width_bits == 256) {
                            out << "    ctx->xmm[" << d0.xmm_index << "].lo2 = recomp::mem_read64(ctx, " << ea
                                << " + 16); ctx->xmm[" << d0.xmm_index << "].hi2 = recomp::mem_read64(ctx, " << ea << " + 24);\n";
                        } else {
                            out << "    ctx->xmm[" << d0.xmm_index << "].lo2 = 0; ctx->xmm[" << d0.xmm_index << "].hi2 = 0;\n";
                        }
                    } else if (x86.operands[0].type == X86_OP_MEM && x86.operands[1].type == X86_OP_REG) {
                        auto d1 = describe_reg(x86.operands[1].reg);
                        const std::string ea = emit_ea(insn, x86.operands[0].mem);
                        out << "    recomp::mem_write64(ctx, " << ea << ", ctx->xmm[" << d1.xmm_index << "].lo); "
                            << "recomp::mem_write64(ctx, " << ea << " + 8, ctx->xmm[" << d1.xmm_index << "].hi);\n";
                        if (d1.width_bits == 256) {
                            out << "    recomp::mem_write64(ctx, " << ea << " + 16, ctx->xmm[" << d1.xmm_index << "].lo2); "
                                << "recomp::mem_write64(ctx, " << ea << " + 24, ctx->xmm[" << d1.xmm_index << "].hi2);\n";
                        }
                    } else if (x86.operands[0].type == X86_OP_REG && x86.operands[1].type == X86_OP_REG) {
                        auto d0 = describe_reg(x86.operands[0].reg);
                        auto d1 = describe_reg(x86.operands[1].reg);
                        out << "    ctx->xmm[" << d0.xmm_index << "] = ctx->xmm[" << d1.xmm_index << "];\n";
                    }
                    break;
                }
                case X86_INS_PADDQ:
                case X86_INS_PMULUDQ: {
                    const char* fn = (id == X86_INS_PADDQ) ? "xmm_paddq" : "xmm_pmuludq";
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = recomp::" << fn << "(ctx->xmm[" << d0.xmm_index
                            << "], " << emit_read_xmm(insn, x86.operands[1]) << ", false);\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_PEXTRQ: {
                    auto d1 = describe_reg(x86.operands[1].reg);
                    if (d1.is_xmm && x86.op_count == 3 && x86.operands[2].type == X86_OP_IMM) {
                        const std::string lane = ((x86.operands[2].imm & 1) == 0) ? ".lo" : ".hi";
                        out << "    " << emit_write_op(insn, x86.operands[0], "ctx->xmm[" + std::to_string(d1.xmm_index) + "]" + lane) << "\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_MOVQ:
                case X86_INS_MOVD:
                case X86_INS_VMOVD: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    auto d1 = describe_reg(x86.operands[1].reg);
                    if (d0.is_xmm && x86.operands[1].type != X86_OP_REG) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = {" << emit_read_op(insn, x86.operands[1]) << ", 0ULL, 0ULL, 0ULL};\n";
                    } else if (d0.is_xmm && d1.is_xmm) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = {ctx->xmm[" << d1.xmm_index << "].lo, 0ULL, 0ULL, 0ULL};\n";
                    } else if (d0.is_xmm) {
                        out << "    ctx->xmm[" << d0.xmm_index << "] = {" << emit_read_op(insn, x86.operands[1]) << ", 0ULL, 0ULL, 0ULL};\n";
                    } else if (d1.is_xmm) {
                        out << "    " << emit_write_op(insn, x86.operands[0], "ctx->xmm[" + std::to_string(d1.xmm_index) + "].lo") << "\n";
                    }
                    break;
                }
                case X86_INS_VMOVQ: {
                    if (x86.op_count == 2) {
                        const RegDescriptor d0 = (x86.operands[0].type == X86_OP_REG)
                            ? describe_reg(x86.operands[0].reg) : RegDescriptor{};
                        const RegDescriptor d1 = (x86.operands[1].type == X86_OP_REG)
                            ? describe_reg(x86.operands[1].reg) : RegDescriptor{};
                        if (d0.is_xmm && d0.xmm_index >= 0 && d0.xmm_index < 16) {
                            if (x86.operands[1].type == X86_OP_MEM) {
                                out << "    ctx->xmm[" << d0.xmm_index << "] = {recomp::mem_read64(ctx, "
                                    << emit_ea(insn, x86.operands[1].mem) << "), 0ULL, 0ULL, 0ULL};\n";
                                break;
                            }
                            if (d1.is_xmm && d1.xmm_index >= 0 && d1.xmm_index < 16) {
                                out << "    ctx->xmm[" << d0.xmm_index << "] = {ctx->xmm["
                                    << d1.xmm_index << "].lo, 0ULL, 0ULL, 0ULL};\n";
                                break;
                            }
                            if (d1.field && !d1.is_xmm) {
                                out << "    ctx->xmm[" << d0.xmm_index << "] = {"
                                    << emit_read_reg(d1) << ", 0ULL, 0ULL, 0ULL};\n";
                                break;
                            }
                        } else if (d1.is_xmm && d1.xmm_index >= 0 && d1.xmm_index < 16) {
                            const std::string expr = "ctx->xmm[" + std::to_string(d1.xmm_index) + "].lo";
                            if (x86.operands[0].type == X86_OP_MEM) {
                                out << "    recomp::mem_write64(ctx, " << emit_ea(insn, x86.operands[0].mem)
                                    << ", " << expr << ");\n";
                                break;
                            }
                            if (d0.field && !d0.is_xmm) {
                                out << "    " << emit_write_reg(d0, expr) << "\n";
                                break;
                            }
                        }
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_PCMPEQW:
                case X86_INS_VPCMPEQW:
                case X86_INS_PSUBD:
                case X86_INS_VPSUBD:
                case X86_INS_PACKSSDW:
                case X86_INS_VPACKSSDW:
                case X86_INS_PACKUSWB:
                case X86_INS_VPACKUSWB: {
                    const bool is_avx = (x86.op_count == 3);
                    const RegDescriptor d0 = (x86.operands[0].type == X86_OP_REG)
                        ? describe_reg(x86.operands[0].reg) : RegDescriptor{};
                    if (d0.is_xmm && d0.xmm_index >= 0 && d0.xmm_index < 16 && (x86.op_count == 2 || is_avx)) {
                        const bool is_256 = (d0.width_bits == 256);
                        const char* fn = (id == X86_INS_PCMPEQW || id == X86_INS_VPCMPEQW) ? "xmm_pcmpeqw"
                            : (id == X86_INS_PSUBD || id == X86_INS_VPSUBD) ? "xmm_psubd"
                            : (id == X86_INS_PACKSSDW || id == X86_INS_VPACKSSDW) ? "xmm_packssdw" : "xmm_packuswb";
                        out << "    { ";
                        emit_load_vec_var(out, "a", insn, x86.operands[is_avx ? 1 : 0], is_256);
                        emit_load_vec_var(out, "b", insn, x86.operands[is_avx ? 2 : 1], is_256);
                        out << "recomp::XmmReg r = recomp::" << fn << "(a, b, " << (is_256 ? "true" : "false") << "); ";
                        if (is_avx) {
                            out << "ctx->xmm[" << d0.xmm_index << "] = r; }\n"; // VEX clears the unused upper bits
                        } else {
                            out << "ctx->xmm[" << d0.xmm_index << "].lo = r.lo; ctx->xmm[" << d0.xmm_index << "].hi = r.hi; }\n";
                        }
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_ROUNDSS:
                case X86_INS_VROUNDSS: {
                    const bool is_avx = (x86.op_count == 4);
                    const RegDescriptor d0 = (x86.operands[0].type == X86_OP_REG)
                        ? describe_reg(x86.operands[0].reg) : RegDescriptor{};
                    if (d0.is_xmm && (x86.op_count == 3 || is_avx)) {
                        const cs_x86_op& src = x86.operands[is_avx ? 2 : 1];
                        const std::string base = is_avx ? emit_read_xmm(insn, x86.operands[1]) : ("ctx->xmm[" + std::to_string(d0.xmm_index) + "]");
                        const std::string bits = (src.type == X86_OP_REG)
                            ? ("static_cast<uint32_t>(" + emit_read_xmm(insn, src) + ".lo)")
                            : ("recomp::mem_read32(ctx, " + emit_ea(insn, src.mem) + ")");
                        const uint64_t imm = static_cast<uint64_t>(x86.operands[is_avx ? 3 : 2].imm & 7);
                        out << "    { recomp::XmmReg r = recomp::xmm_roundss(" << base << ", " << bits << ", " << imm << "); ";
                        if (is_avx) {
                            out << "ctx->xmm[" << d0.xmm_index << "] = r; }\n";
                        } else {
                            out << "ctx->xmm[" << d0.xmm_index << "].lo = r.lo; }\n";
                        }
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_VCVTPH2PS: {
                    auto d0 = describe_reg(x86.operands[0].reg);
                    if (d0.is_xmm && x86.op_count == 2) {
                        const bool is_256 = (d0.width_bits == 256);
                        out << "    { ";
                        if (x86.operands[1].type == X86_OP_MEM) {
                            const std::string ea = emit_ea(insn, x86.operands[1].mem);
                            if (is_256) {
                                out << "recomp::XmmReg s = recomp::xmm_read_mem128(ctx, " << ea << "); ";
                            } else {
                                out << "recomp::XmmReg s = {recomp::mem_read64(ctx, " << ea << "), 0ULL, 0ULL, 0ULL}; ";
                            }
                        } else {
                            emit_load_vec_var(out, "s", insn, x86.operands[1], false);
                        }
                        out << "ctx->xmm[" << d0.xmm_index << "] = recomp::xmm_cvtph2ps(s, " << (is_256 ? "true" : "false") << "); }\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_VCVTPS2PH: {
                    const RegDescriptor src = (x86.op_count == 3 && x86.operands[1].type == X86_OP_REG)
                        ? describe_reg(x86.operands[1].reg) : RegDescriptor{};
                    if (src.is_xmm && src.xmm_index >= 0 && src.xmm_index < 16) {
                        const bool is_256 = (src.width_bits == 256);
                        const uint64_t imm = static_cast<uint64_t>(x86.operands[2].imm & 7);
                        out << "    { recomp::XmmReg r = recomp::xmm_cvtps2ph(ctx->xmm[" << src.xmm_index << "], "
                            << imm << ", " << (is_256 ? "true" : "false") << "); ";
                        if (x86.operands[0].type == X86_OP_MEM) {
                            out << "uint64_t ea = " << emit_ea(insn, x86.operands[0].mem) << "; recomp::mem_write64(ctx, ea, r.lo); ";
                            if (is_256) out << "recomp::mem_write64(ctx, ea + 8, r.hi); ";
                            out << "}\n";
                            break;
                        }
                        const RegDescriptor d0 = describe_reg(x86.operands[0].reg);
                        out << "ctx->xmm[" << d0.xmm_index << "] = r; }\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_VPADDQ:
                case X86_INS_VPMULUDQ: {
                    const RegDescriptor d0 = (x86.op_count == 3 && x86.operands[0].type == X86_OP_REG)
                        ? describe_reg(x86.operands[0].reg) : RegDescriptor{};
                    if (d0.is_xmm && d0.xmm_index >= 0 && d0.xmm_index < 16) {
                        const bool is_256 = (d0.width_bits == 256);
                        out << "    { ";
                        emit_load_vec_var(out, "a", insn, x86.operands[1], is_256);
                        emit_load_vec_var(out, "b", insn, x86.operands[2], is_256);
                        out << "ctx->xmm[" << d0.xmm_index << "] = {";
                        if (id == X86_INS_VPADDQ) {
                            out << "a.lo + b.lo, a.hi + b.hi";
                            if (is_256) {
                                out << ", a.lo2 + b.lo2, a.hi2 + b.hi2";
                            } else {
                                out << ", 0ULL, 0ULL";
                            }
                        } else {
                            out << "(a.lo & 0xFFFFFFFFULL) * (b.lo & 0xFFFFFFFFULL), "
                                << "(a.hi & 0xFFFFFFFFULL) * (b.hi & 0xFFFFFFFFULL)";
                            if (is_256) {
                                out << ", (a.lo2 & 0xFFFFFFFFULL) * (b.lo2 & 0xFFFFFFFFULL), "
                                    << "(a.hi2 & 0xFFFFFFFFULL) * (b.hi2 & 0xFFFFFFFFULL)";
                            } else {
                                out << ", 0ULL, 0ULL";
                            }
                        }
                        out << "}; }\n";
                        break;
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                case X86_INS_VPEXTRQ: {
                    const RegDescriptor d1 = (x86.op_count == 3 && x86.operands[1].type == X86_OP_REG)
                        ? describe_reg(x86.operands[1].reg) : RegDescriptor{};
                    if (d1.is_xmm && d1.xmm_index >= 0 && d1.xmm_index < 16 &&
                        x86.operands[2].type == X86_OP_IMM) {
                        const char* lane = (x86.operands[2].imm & 1) ? "hi" : "lo";
                        const std::string expr = "ctx->xmm[" + std::to_string(d1.xmm_index) + "]." + lane;
                        if (x86.operands[0].type == X86_OP_MEM) {
                            out << "    recomp::mem_write64(ctx, " << emit_ea(insn, x86.operands[0].mem)
                                << ", " << expr << ");\n";
                            break;
                        }
                        if (x86.operands[0].type == X86_OP_REG) {
                            const RegDescriptor d0 = describe_reg(x86.operands[0].reg);
                            if (d0.field && !d0.is_xmm) {
                                out << "    " << emit_write_reg(d0, expr) << "\n";
                                break;
                            }
                        }
                    }
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }

                case X86_INS_CALL: {
                    if (x86.op_count == 1 && x86.operands[0].type == X86_OP_IMM) {
                        const uint64_t target = static_cast<uint64_t>(x86.operands[0].imm);
                        if (lifted_set.count(target)) {
                            out << "    recomp::call_guest(ctx, &" << func_symbol(target) << ");\n";
                        } else {
                            out << "    recomp::call_va(ctx, " << hex_u64(target) << ");\n";
                        }
                    } else if (x86.op_count == 1 && x86.operands[0].type == X86_OP_MEM && x86.operands[0].mem.base == X86_REG_RIP) {
                        const uint64_t slot_va = insn.address + insn.size + static_cast<int64_t>(x86.operands[0].mem.disp);
                        if (slot_va == pe.guard_cf_dispatch_fptr_va()) {
                            out << "    recomp::call_va(ctx, ctx->rax);\n";
                        } else if (slot_va == pe.guard_cf_check_fptr_va()) {
                            out << "    // CFG guard check bypassed\n";
                        } else if (const auto* imp = pe.find_import_at_iat(slot_va)) {
                            out << "    recomp::call_import(ctx, \"" << imp->dll_name << "\", \"" << imp->symbol_name << "\", " << hex_u64(slot_va) << ");\n";
                        } else {
                            out << "    recomp::call_va(ctx, recomp::mem_read64(ctx, " << hex_u64(slot_va) << "));\n";
                        }
                    } else {
                        out << "    recomp::call_va(ctx, " << emit_read_op(insn, x86.operands[0]) << ");\n";
                    }
                    break;
                }

                case X86_INS_JMP: {
                    if (x86.op_count == 1 && x86.operands[0].type == X86_OP_IMM) {
                        const uint64_t target = static_cast<uint64_t>(x86.operands[0].imm);
                        if (label_targets.count(target)) {
                            out << "    goto L_" << std::hex << target << std::dec << ";\n";
                        } else if (lifted_set.count(target)) {
                            out << "    " << func_symbol(target) << "(ctx); return;\n";
                        } else {
                            out << "    recomp::tail_jump_va(ctx, " << hex_u64(target) << "); return;\n";
                        }
                    } else if (x86.op_count == 1 && x86.operands[0].type == X86_OP_MEM && x86.operands[0].mem.base == X86_REG_RIP) {
                        const uint64_t slot_va = insn.address + insn.size + static_cast<int64_t>(x86.operands[0].mem.disp);
                        if (slot_va == pe.guard_cf_dispatch_fptr_va()) {
                            out << "    recomp::tail_jump_va(ctx, ctx->rax); return;\n";
                        } else if (const auto* imp = pe.find_import_at_iat(slot_va)) {
                            out << "    recomp::tail_import(ctx, \"" << imp->dll_name << "\", \"" << imp->symbol_name << "\", " << hex_u64(slot_va) << "); return;\n";
                        } else {
                            out << "    recomp::tail_jump_va(ctx, recomp::mem_read64(ctx, " << hex_u64(slot_va) << ")); return;\n";
                        }
                    } else if (x86.operands[0].type == X86_OP_REG && !switch_targets.empty()) {
                        const std::string tgt = emit_read_op(insn, x86.operands[0]);
                        out << "    switch (" << tgt << ") {\n";
                        for (uint64_t st : switch_targets) {
                            out << "        case " << hex_u64(st) << ": goto L_" << std::hex << st << std::dec << ";\n";
                        }
                        out << "        default: recomp::tail_jump_va(ctx, " << tgt << "); return;\n";
                        out << "    }\n";
                    } else {
                        out << "    recomp::tail_jump_va(ctx, " << emit_read_op(insn, x86.operands[0]) << "); return;\n";
                    }
                    break;
                }

                default: {
                    const std::string cond = jcc_condition(id);
                    if (!cond.empty() && x86.op_count == 1 && x86.operands[0].type == X86_OP_IMM) {
                        const uint64_t target = static_cast<uint64_t>(x86.operands[0].imm);
                        if (label_targets.count(target)) {
                            out << "    if (" << cond << ") goto L_" << std::hex << target << std::dec << ";\n";
                        } else {
                            out << "    if (" << cond << ") { recomp::tail_jump_va(ctx, " << hex_u64(target) << "); return; }\n";
                        }
                        break;
                    }
                    if (auto cj = cmov_to_jcc(id); cj != X86_INS_INVALID) {
                        out << "    if (" << jcc_condition(cj) << ") { "
                            << emit_write_op(insn, x86.operands[0], emit_read_op(insn, x86.operands[1])) << " }\n";
                        break;
                    }
                    if (auto sj = setcc_to_jcc(id); sj != X86_INS_INVALID) {
                        out << "    " << emit_write_op(insn, x86.operands[0], "(" + jcc_condition(sj) + ") ? 1ULL : 0ULL") << "\n";
                        break;
                    }

                    report.fallback_instructions += 1;
                    report.unsupported_mnemonics[insn.mnemonic] += 1;
                    out << "    recomp::unimplemented_insn(ctx, " << hex_u64(insn.address) << ", \"" << insn.mnemonic << "\");\n";
                    break;
                }
                }
            }
            out << "}\n\n";
            if (raw_count > 0) cs_free(insns, raw_count);
        }

        out << "} // namespace recomp::gen\n";
        report.generated_files.push_back(shard_path.string());
    }

    // Neutralize any stale recomp_NNN.cpp shards left over from larger prior runs.
    for (size_t stale = num_shards; stale < 512; ++stale) {
        std::ostringstream fname;
        fname << "recomp_" << std::setw(3) << std::setfill('0') << stale << ".cpp";
        const fs::path sp = fs::path(output_dir) / fname.str();
        if (fs::exists(sp)) {
            std::ofstream out(sp);
            out << "// unused shard\n";
        }
    }

    // Emit dispatch_table.cpp
    {
        const fs::path path = fs::path(output_dir) / "dispatch_table.cpp";
        std::ofstream out(path);
        out << "#include \"recomp_functions.hpp\"\n\nnamespace recomp {\n\nvoid register_generated_functions() {\n";
        for (uint64_t va : ordered_vas) {
            out << "    register_function(" << hex_u64(va) << ", &recomp::gen::" << func_symbol(va) << ");\n";
        }
        out << "}\n\n} // namespace recomp\n";
        report.generated_files.push_back(path.string());
    }

    // Emit iat_manifest.cpp
    {
        const fs::path path = fs::path(output_dir) / "iat_manifest.cpp";
        std::ofstream out(path);
        out << "#include \"recomp_runtime.hpp\"\n\nnamespace recomp {\n\nvoid register_pe_imports() {\n";
        for (const auto& imp : pe.imports()) {
            out << "    register_iat_slot(" << hex_u64(imp.iat_va) << ", \"" << imp.dll_name
                << "\", \"" << imp.symbol_name << "\");\n";
        }
        if (pe.guard_cf_dispatch_fptr_va() != 0) {
            out << "    register_cfg_slots(" << hex_u64(pe.guard_cf_check_fptr_va()) << ", "
                << hex_u64(pe.guard_cf_dispatch_fptr_va()) << ");\n";
        }
        out << "}\n\n} // namespace recomp\n";
        report.generated_files.push_back(path.string());
    }

    cs_close(&handle);
    return true;
}

} // namespace recomp

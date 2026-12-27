#include "pe_image.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>

namespace recomp {

namespace {

template <typename T>
T read_le(const uint8_t* ptr) {
    T val{};
    std::memcpy(&val, ptr, sizeof(T));
    return val;
}

} // namespace

bool PEImage::load(const std::string& path, std::string& error_out) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) {
        error_out = "Unable to open PE file: " + path;
        return false;
    }

    const std::streamsize size = file.tellg();
    if (size < 0x100) {
        error_out = "File too small to be a PE executable.";
        return false;
    }

    raw_.resize(static_cast<size_t>(size));
    file.seekg(0, std::ios::beg);
    if (!file.read(reinterpret_cast<char*>(raw_.data()), size)) {
        error_out = "Failed reading PE file contents.";
        return false;
    }

    if (raw_[0] != 'M' || raw_[1] != 'Z') {
        error_out = "Missing DOS MZ header.";
        return false;
    }

    const uint32_t pe_off = read_le<uint32_t>(&raw_[0x3C]);
    if (pe_off + 24 + 112 > raw_.size()) {
        error_out = "Invalid PE header offset.";
        return false;
    }

    if (std::memcmp(&raw_[pe_off], "PE\0\0", 4) != 0) {
        error_out = "Missing PE\\0\\0 signature.";
        return false;
    }

    const uint16_t machine = read_le<uint16_t>(&raw_[pe_off + 4]);
    const uint16_t num_sections = read_le<uint16_t>(&raw_[pe_off + 6]);
    const uint16_t opt_size = read_le<uint16_t>(&raw_[pe_off + 20]);
    const size_t opt_off = pe_off + 24;
    const uint16_t opt_magic = read_le<uint16_t>(&raw_[opt_off]);

    if (machine != 0x8664 || opt_magic != 0x20B) {
        error_out = "Only x86-64 PE32+ binaries are supported.";
        return false;
    }

    entry_rva_ = read_le<uint32_t>(&raw_[opt_off + 16]);
    image_base_ = read_le<uint64_t>(&raw_[opt_off + 24]);
    size_of_image_ = read_le<uint32_t>(&raw_[opt_off + 56]);

    const size_t sec_off = opt_off + opt_size;
    if (sec_off + static_cast<size_t>(num_sections) * 40 > raw_.size()) {
        error_out = "Truncated section table.";
        return false;
    }

    sections_.clear();
    sections_.reserve(num_sections);
    for (uint16_t i = 0; i < num_sections; ++i) {
        const size_t s = sec_off + static_cast<size_t>(i) * 40;
        char name_buf[9]{};
        std::memcpy(name_buf, &raw_[s], 8);
        PESection sec;
        sec.name = std::string(name_buf);
        sec.virtual_size = read_le<uint32_t>(&raw_[s + 8]);
        sec.virtual_address = read_le<uint32_t>(&raw_[s + 12]);
        sec.raw_size = read_le<uint32_t>(&raw_[s + 16]);
        sec.raw_ptr = read_le<uint32_t>(&raw_[s + 20]);
        sec.characteristics = read_le<uint32_t>(&raw_[s + 36]);
        sections_.push_back(std::move(sec));
    }

    const size_t dd_off = opt_off + 112;
    const auto dd = [&](size_t idx) -> std::pair<uint32_t, uint32_t> {
        return {
            read_le<uint32_t>(&raw_[dd_off + idx * 8]),
            read_le<uint32_t>(&raw_[dd_off + idx * 8 + 4])
        };
    };

    const auto [import_rva, import_sz] = dd(1);
    const auto [pdata_rva, pdata_sz] = dd(3);
    const auto [tls_rva, tls_sz] = dd(9);
    const auto [loadcfg_rva, loadcfg_sz] = dd(10);

    if (import_rva && import_sz) parse_imports(import_rva);
    if (tls_rva && tls_sz) parse_tls(tls_rva);
    if (loadcfg_rva && loadcfg_sz) parse_load_config(loadcfg_rva);
    if (pdata_rva && pdata_sz) parse_pdata(pdata_rva, pdata_sz);

    return true;
}

std::optional<uint32_t> PEImage::rva_to_offset(uint32_t rva) const {
    for (const auto& s : sections_) {
        const uint32_t span = std::max(s.virtual_size, s.raw_size);
        if (rva >= s.virtual_address && rva < s.virtual_address + span) {
            const uint32_t delta = rva - s.virtual_address;
            if (delta < s.raw_size && s.raw_ptr + delta < raw_.size()) {
                return s.raw_ptr + delta;
            }
            return std::nullopt;
        }
    }
    return std::nullopt;
}

std::optional<uint32_t> PEImage::va_to_offset(uint64_t va) const {
    if (va < image_base_) return std::nullopt;
    const uint64_t rva = va - image_base_;
    if (rva > 0xFFFFFFFFULL) return std::nullopt;
    return rva_to_offset(static_cast<uint32_t>(rva));
}

const uint8_t* PEImage::ptr_at_va(uint64_t va, size_t min_bytes) const {
    const auto off = va_to_offset(va);
    if (!off.has_value()) return nullptr;
    if (*off + min_bytes > raw_.size()) return nullptr;
    return &raw_[*off];
}

const PEImportSymbol* PEImage::find_import_at_iat(uint64_t iat_va) const {
    const auto it = iat_lookup_.find(iat_va);
    if (it == iat_lookup_.end()) return nullptr;
    return &imports_[it->second];
}

std::optional<PEFunctionRange> PEImage::find_pdata_function(uint64_t va) const {
    if (pdata_functions_.empty()) return std::nullopt;
    auto it = std::upper_bound(
        pdata_functions_.begin(),
        pdata_functions_.end(),
        va,
        [](uint64_t addr, const PEFunctionRange& range) {
            return addr < range.begin_va;
        }
    );
    if (it == pdata_functions_.begin()) return std::nullopt;
    --it;
    if (va >= it->begin_va && va < it->end_va) {
        return *it;
    }
    return std::nullopt;
}

std::optional<PEFunctionRange> PEImage::find_full_pdata_function(uint64_t va) const {
    if (pdata_functions_.empty()) return std::nullopt;
    auto it = std::upper_bound(
        pdata_functions_.begin(),
        pdata_functions_.end(),
        va,
        [](uint64_t addr, const PEFunctionRange& range) {
            return addr < range.begin_va;
        }
    );
    if (it == pdata_functions_.begin()) return std::nullopt;
    --it;
    if (va < it->begin_va || va >= it->end_va) return std::nullopt;

    PEFunctionRange merged = *it;
    auto next = it + 1;
    while (next != pdata_functions_.end() && next->begin_va == merged.end_va) {
        const auto uoff = rva_to_offset(next->unwind_rva);
        if (!uoff || *uoff >= raw_.size()) break;
        const uint8_t flags = static_cast<uint8_t>(raw_[*uoff] >> 3);
        if ((flags & 0x04U) == 0) break;
        merged.end_va = next->end_va;
        ++next;
    }
    return merged;
}

bool PEImage::is_executable_va(uint64_t va) const {
    if (va < image_base_) return false;
    const uint64_t rva = va - image_base_;
    for (const auto& s : sections_) {
        const uint32_t span = std::max(s.virtual_size, s.raw_size);
        if (rva >= s.virtual_address && rva < s.virtual_address + span) {
            constexpr uint32_t kImageScnMemExecute = 0x20000000U;
            return (s.characteristics & kImageScnMemExecute) != 0;
        }
    }
    return false;
}

void PEImage::parse_imports(uint32_t dir_rva) {
    imports_.clear();
    iat_lookup_.clear();
    auto off_opt = rva_to_offset(dir_rva);
    if (!off_opt) return;

    size_t p = *off_opt;
    while (p + 20 <= raw_.size()) {
        const uint32_t ilt_rva = read_le<uint32_t>(&raw_[p]);
        const uint32_t name_rva = read_le<uint32_t>(&raw_[p + 12]);
        const uint32_t iat_rva = read_le<uint32_t>(&raw_[p + 16]);
        if (ilt_rva == 0 && name_rva == 0) break;

        const std::string dll_name = read_cstr_rva(name_rva);
        const uint32_t lookup_rva = ilt_rva ? ilt_rva : iat_rva;
        if (auto l_off = rva_to_offset(lookup_rva)) {
            size_t lp = *l_off;
            uint32_t slot = 0;
            while (lp + 8 <= raw_.size()) {
                const uint64_t entry = read_le<uint64_t>(&raw_[lp]);
                if (entry == 0) break;

                PEImportSymbol sym;
                sym.dll_name = dll_name;
                sym.iat_va = image_base_ + iat_rva + static_cast<uint64_t>(slot) * 8;
                if ((entry & (1ULL << 63)) != 0) {
                    sym.by_ordinal = true;
                    sym.ordinal = static_cast<uint16_t>(entry & 0xFFFF);
                    sym.symbol_name = "Ordinal_" + std::to_string(sym.ordinal);
                } else {
                    sym.by_ordinal = false;
                    const uint32_t hint_rva = static_cast<uint32_t>(entry & 0x7FFFFFFFULL);
                    if (auto h_off = rva_to_offset(hint_rva); h_off && *h_off + 2 <= raw_.size()) {
                        sym.ordinal = read_le<uint16_t>(&raw_[*h_off]);
                    }
                    sym.symbol_name = read_cstr_rva(hint_rva + 2);
                }
                const size_t idx = imports_.size();
                iat_lookup_[sym.iat_va] = idx;
                imports_.push_back(std::move(sym));

                lp += 8;
                slot += 1;
            }
        }
        p += 20;
    }
}

void PEImage::parse_tls(uint32_t dir_rva) {
    tls_callbacks_.clear();
    const auto off = rva_to_offset(dir_rva);
    if (!off || *off + 40 > raw_.size()) return;
    const uint64_t cbs_va = read_le<uint64_t>(&raw_[*off + 24]);
    if (cbs_va == 0) return;

    auto cb_off = va_to_offset(cbs_va);
    if (!cb_off) return;
    size_t p = *cb_off;
    while (p + 8 <= raw_.size()) {
        const uint64_t cb = read_le<uint64_t>(&raw_[p]);
        if (cb == 0) break;
        tls_callbacks_.push_back(cb);
        p += 8;
    }
}

void PEImage::parse_load_config(uint32_t dir_rva) {
    const auto off = rva_to_offset(dir_rva);
    if (!off || *off + 4 > raw_.size()) return;
    const uint32_t cfg_size = read_le<uint32_t>(&raw_[*off]);
    if (cfg_size >= 120 && *off + 120 <= raw_.size()) {
        guard_cf_check_fptr_va_ = read_le<uint64_t>(&raw_[*off + 112]);
    }
    if (cfg_size >= 128 && *off + 128 <= raw_.size()) {
        guard_cf_dispatch_fptr_va_ = read_le<uint64_t>(&raw_[*off + 120]);
    }
}

void PEImage::parse_pdata(uint32_t dir_rva, uint32_t dir_size) {
    pdata_functions_.clear();
    const auto off = rva_to_offset(dir_rva);
    if (!off) return;
    const size_t count = std::min<size_t>(dir_size / 12, (raw_.size() - *off) / 12);
    pdata_functions_.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const size_t p = *off + i * 12;
        const uint32_t begin_rva = read_le<uint32_t>(&raw_[p]);
        const uint32_t end_rva = read_le<uint32_t>(&raw_[p + 4]);
        const uint32_t unwind_rva = read_le<uint32_t>(&raw_[p + 8]);
        if (begin_rva == 0 && end_rva == 0) continue;
        if (end_rva > begin_rva) {
            pdata_functions_.push_back({
                image_base_ + begin_rva,
                image_base_ + end_rva,
                unwind_rva
            });
        }
    }
    std::sort(
        pdata_functions_.begin(),
        pdata_functions_.end(),
        [](const PEFunctionRange& a, const PEFunctionRange& b) {
            return a.begin_va < b.begin_va;
        }
    );
}

std::string PEImage::read_cstr_rva(uint32_t rva) const {
    const auto off = rva_to_offset(rva);
    if (!off) return {};
    size_t end = *off;
    while (end < raw_.size() && raw_[end] != 0) {
        ++end;
    }
    return std::string(reinterpret_cast<const char*>(&raw_[*off]), end - *off);
}

} // namespace recomp

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace recomp {

struct PESection {
    std::string name;
    uint32_t virtual_address = 0;
    uint32_t virtual_size = 0;
    uint32_t raw_size = 0;
    uint32_t raw_ptr = 0;
    uint32_t characteristics = 0;
};

struct PEImportSymbol {
    std::string dll_name;
    std::string symbol_name;
    uint16_t ordinal = 0;
    bool by_ordinal = false;
    uint64_t iat_va = 0;
};

struct PEFunctionRange {
    uint64_t begin_va = 0;
    uint64_t end_va = 0;
    uint32_t unwind_rva = 0;
};

class PEImage {
public:
    bool load(const std::string& path, std::string& error_out);

    const std::vector<uint8_t>& raw_bytes() const { return raw_; }
    uint64_t image_base() const { return image_base_; }
    uint32_t size_of_image() const { return size_of_image_; }
    uint64_t entry_va() const { return image_base_ + entry_rva_; }
    uint64_t guard_cf_check_fptr_va() const { return guard_cf_check_fptr_va_; }
    uint64_t guard_cf_dispatch_fptr_va() const { return guard_cf_dispatch_fptr_va_; }

    const std::vector<PESection>& sections() const { return sections_; }
    const std::vector<PEImportSymbol>& imports() const { return imports_; }
    const std::vector<uint64_t>& tls_callbacks() const { return tls_callbacks_; }
    const std::vector<PEFunctionRange>& pdata_functions() const { return pdata_functions_; }

    std::optional<uint32_t> rva_to_offset(uint32_t rva) const;
    std::optional<uint32_t> va_to_offset(uint64_t va) const;
    const uint8_t* ptr_at_va(uint64_t va, size_t min_bytes = 1) const;

    const PEImportSymbol* find_import_at_iat(uint64_t iat_va) const;
    std::optional<PEFunctionRange> find_pdata_function(uint64_t va) const;
    std::optional<PEFunctionRange> find_full_pdata_function(uint64_t va) const;
    bool is_executable_va(uint64_t va) const;

private:
    std::vector<uint8_t> raw_;
    uint64_t image_base_ = 0;
    uint32_t size_of_image_ = 0;
    uint32_t entry_rva_ = 0;
    uint64_t guard_cf_check_fptr_va_ = 0;
    uint64_t guard_cf_dispatch_fptr_va_ = 0;

    std::vector<PESection> sections_;
    std::vector<PEImportSymbol> imports_;
    std::unordered_map<uint64_t, size_t> iat_lookup_;
    std::vector<uint64_t> tls_callbacks_;
    std::vector<PEFunctionRange> pdata_functions_;

    void parse_imports(uint32_t dir_rva);
    void parse_tls(uint32_t dir_rva);
    void parse_load_config(uint32_t dir_rva);
    void parse_pdata(uint32_t dir_rva, uint32_t dir_size);
    std::string read_cstr_rva(uint32_t rva) const;
};

} // namespace recomp

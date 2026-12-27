#pragma once

#include "pe_image.hpp"

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace recomp {

struct LifterOptions {
    size_t max_functions = 512;
    size_t max_depth = 12;
    size_t functions_per_shard = 64;
    bool include_tls_callbacks = true;
    bool lift_crt_initializers = true;
    size_t max_crt_initializers = 256;
    bool lift_rdata_vtables = true;
    size_t max_vtable_targets = 256;
    std::vector<uint64_t> extra_entry_vas;
};

struct LifterReport {
    size_t functions_lifted = 0;
    size_t total_instructions = 0;
    size_t fallback_instructions = 0;
    std::unordered_map<std::string, size_t> unsupported_mnemonics;
    std::vector<std::string> generated_files;
};

class StaticLifter {
public:
    bool generate(
        const PEImage& pe,
        const std::string& output_dir,
        const LifterOptions& options,
        LifterReport& report,
        std::string& error_out
    );
};

} // namespace recomp

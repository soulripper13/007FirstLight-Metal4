#include "lifter.hpp"
#include "pe_image.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

void print_usage(const char* argv0) {
    std::cerr << "Usage: " << argv0 << " <pe_path> --out <dir> [--max-funcs N] [--max-depth D] [--info-only]\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    const std::string pe_path = argv[1];
    std::string out_dir = "generated";
    bool info_only = false;
    recomp::LifterOptions opts;

    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--out" && i + 1 < argc) {
            out_dir = argv[++i];
        } else if (arg == "--max-funcs" && i + 1 < argc) {
            opts.max_functions = static_cast<size_t>(std::stoull(argv[++i]));
        } else if (arg == "--max-depth" && i + 1 < argc) {
            opts.max_depth = static_cast<size_t>(std::stoull(argv[++i]));
        } else if (arg == "--shard-size" && i + 1 < argc) {
            opts.functions_per_shard = static_cast<size_t>(std::stoull(argv[++i]));
        } else if (arg == "--max-crt-inits" && i + 1 < argc) {
            opts.max_crt_initializers = static_cast<size_t>(std::stoull(argv[++i]));
        } else if (arg == "--max-vtable-targets" && i + 1 < argc) {
            opts.max_vtable_targets = static_cast<size_t>(std::stoull(argv[++i]));
        } else if (arg == "--no-crt-inits") {
            opts.lift_crt_initializers = false;
        } else if (arg == "--no-vtables") {
            opts.lift_rdata_vtables = false;
        } else if (arg == "--extra-entry" && i + 1 < argc) {
            opts.extra_entry_vas.push_back(std::stoull(argv[++i], nullptr, 0));
        } else if (arg == "--info-only") {
            info_only = true;
        }
    }

    recomp::PEImage pe;
    std::string err;
    if (!pe.load(pe_path, err)) {
        std::cerr << "PE load error: " << err << "\n";
        return 1;
    }

    std::cout << "Loaded PE: image_base=0x" << std::hex << pe.image_base()
              << " size=0x" << pe.size_of_image()
              << " entry=0x" << pe.entry_va() << std::dec << "\n"
              << "  sections=" << pe.sections().size()
              << " pdata_funcs=" << pe.pdata_functions().size()
              << " imports=" << pe.imports().size()
              << " tls_callbacks=" << pe.tls_callbacks().size() << "\n";

    if (info_only) {
        return 0;
    }

    recomp::StaticLifter lifter;
    recomp::LifterReport report;
    if (!lifter.generate(pe, out_dir, opts, report, err)) {
        std::cerr << "Lifter error: " << err << "\n";
        return 1;
    }

    std::cout << "Generated " << report.functions_lifted << " functions ("
              << report.total_instructions << " insns, "
              << report.fallback_instructions << " fallback) across "
              << report.generated_files.size() << " files in '" << out_dir << "'.\n";

    if (!report.unsupported_mnemonics.empty()) {
        std::vector<std::pair<std::string, size_t>> sorted(
            report.unsupported_mnemonics.begin(),
            report.unsupported_mnemonics.end()
        );
        std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
            return a.second > b.second;
        });
        std::cout << "Top unsupported mnemonics:\n";
        for (size_t i = 0; i < std::min<size_t>(10, sorted.size()); ++i) {
            std::cout << "  " << sorted[i].first << ": " << sorted[i].second << "\n";
        }
    }
    return 0;
}

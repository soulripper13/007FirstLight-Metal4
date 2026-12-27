#include "input_audio_backend.h"
#include "pe_loader.hpp"
#include "recomp_runtime.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <cerrno>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <sched.h>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace recomp {

namespace {


std::string translate_win_path_ext(std::string path) {
    if (path.rfind("\\\\?\\", 0) == 0 || path.rfind("//?/", 0) == 0) {
        path = path.substr(4);
    }
    std::replace(path.begin(), path.end(), '\\', '/');
    if (path.empty()) return {};
    if (path[0] == '/') return path;
    if (path.size() >= 3 && path[1] == ':' && path[2] == '/') {
        const std::string rel = path.substr(3);
        const std::string candidate = game_retail_dir() + "/" + rel;
        if (std::filesystem::exists(candidate)) return candidate;
        return "/" + rel;
    }
    return game_retail_dir() + "/" + path;
}

std::string normalize_fopen_mode(const std::string& mode) {
    std::string out;
    for (char c : mode) {
        if (c == 'r' || c == 'w' || c == 'a' || c == '+' || c == 'b') out.push_back(c);
    }
    return out.empty() ? "rb" : out;
}

double xmm_get_f64(const CpuContext* ctx, int idx) {
    double v = 0.0;
    std::memcpy(&v, &ctx->xmm[idx].lo, 8);
    return v;
}
void xmm_set_f64(CpuContext* ctx, int idx, double v) {
    uint64_t b = 0;
    std::memcpy(&b, &v, 8);
    ctx->xmm[idx].lo = b;
}
float xmm_get_f32(const CpuContext* ctx, int idx) {
    float v = 0.0f;
    uint32_t b = static_cast<uint32_t>(ctx->xmm[idx].lo);
    std::memcpy(&v, &b, 4);
    return v;
}
void xmm_set_f32(CpuContext* ctx, int idx, float v) {
    uint32_t b = 0;
    std::memcpy(&b, &v, 4);
    ctx->xmm[idx].lo = b;
}

std::string read_cstr(CpuContext*, uint64_t va, size_t max_len = 4096) {
    if (!va) return {};
    const char* p = reinterpret_cast<const char*>(translate_va(va));
    size_t n = 0;
    while (n < max_len && p[n] != '\0') ++n;
    return std::string(p, n);
}

std::string read_wstr(CpuContext*, uint64_t va, size_t max_len = 4096) {
    if (!va) return {};
    const uint16_t* p = reinterpret_cast<const uint16_t*>(translate_va(va));
    std::string out;
    for (size_t i = 0; i < max_len && p[i] != 0; ++i) {
        out.push_back(p[i] < 128 ? static_cast<char>(p[i]) : '?');
    }
    return out;
}

void ret_zero(CpuContext* ctx) { ctx->rax = 0ULL; }
void ret_one(CpuContext* ctx) { ctx->rax = 1ULL; }
void ret_e_fail(CpuContext* ctx) { ctx->rax = 0x80004005ULL; }
void ret_self(CpuContext* ctx) { ctx->rax = win64_arg(ctx, 0); }

#define REG_F64_1(name, fn) \
    register_shim("api-ms-win-crt-math-l1-1-0.dll", name, [](CpuContext* ctx) { xmm_set_f64(ctx, 0, fn(xmm_get_f64(ctx, 0))); })
#define REG_F64_2(name, fn) \
    register_shim("api-ms-win-crt-math-l1-1-0.dll", name, [](CpuContext* ctx) { xmm_set_f64(ctx, 0, fn(xmm_get_f64(ctx, 0), xmm_get_f64(ctx, 1))); })
#define REG_F32_1(name, fn) \
    register_shim("api-ms-win-crt-math-l1-1-0.dll", name, [](CpuContext* ctx) { xmm_set_f32(ctx, 0, fn(xmm_get_f32(ctx, 0))); })
#define REG_F32_2(name, fn) \
    register_shim("api-ms-win-crt-math-l1-1-0.dll", name, [](CpuContext* ctx) { xmm_set_f32(ctx, 0, fn(xmm_get_f32(ctx, 0), xmm_get_f32(ctx, 1))); })

} // namespace

void register_extended_win32_shims() {
    // 1. Complete UCRT Math (all 48 remaining functions)
    REG_F64_1("sin", std::sin);
    REG_F64_1("cos", std::cos);
    REG_F64_1("tan", std::tan);
    REG_F64_1("asin", std::asin);
    REG_F64_1("acos", std::acos);
    REG_F64_1("atan", std::atan);
    REG_F64_2("atan2", std::atan2);
    REG_F64_2("pow", std::pow);
    REG_F64_1("sqrt", std::sqrt);
    REG_F64_1("cbrt", std::cbrt);
    REG_F64_1("exp", std::exp);
    REG_F64_1("log", std::log);
    REG_F64_1("log10", std::log10);
    REG_F64_2("fmod", std::fmod);
    REG_F64_1("floor", std::floor);
    REG_F64_1("trunc", std::trunc);
    REG_F64_1("round", std::round);
    REG_F64_2("copysign", std::copysign);

    REG_F32_1("cosf", std::cos);
    REG_F32_1("tanf", std::tan);
    REG_F32_1("asinf", std::asin);
    REG_F32_1("atanf", std::atan);
    REG_F32_2("atan2f", std::atan2);
    REG_F32_2("powf", std::pow);
    REG_F32_1("sqrtf", std::sqrt);
    REG_F32_1("cbrtf", std::cbrt);
    REG_F32_1("exp2f", std::exp2);
    REG_F32_1("logf", std::log);
    REG_F32_1("log2f", std::log2);
    REG_F32_1("log10f", std::log10);
    REG_F32_2("fmodf", std::fmod);
    REG_F32_1("floorf", std::floor);
    REG_F32_1("ceilf", std::ceil);
    REG_F32_1("roundf", std::round);
    REG_F32_2("fminf", std::fmin);
    REG_F32_2("fmaxf", std::fmax);
    REG_F32_2("copysignf", std::copysign);
    REG_F32_1("sinhf", std::sinh);
    REG_F32_1("coshf", std::cosh);

    register_shim("api-ms-win-crt-math-l1-1-0.dll", "modf", [](CpuContext* ctx) {
        double iptr = 0.0;
        const double r = std::modf(xmm_get_f64(ctx, 0), &iptr);
        const uint64_t dst = win64_arg(ctx, 1);
        if (dst) std::memcpy(translate_va(dst), &iptr, 8);
        xmm_set_f64(ctx, 0, r);
    });
    register_shim("api-ms-win-crt-math-l1-1-0.dll", "modff", [](CpuContext* ctx) {
        float iptr = 0.0f;
        const float r = std::modf(xmm_get_f32(ctx, 0), &iptr);
        const uint64_t dst = win64_arg(ctx, 1);
        if (dst) std::memcpy(translate_va(dst), &iptr, 4);
        xmm_set_f32(ctx, 0, r);
    });
    register_shim("api-ms-win-crt-math-l1-1-0.dll", "nanf", [](CpuContext* ctx) {
        xmm_set_f32(ctx, 0, std::numeric_limits<float>::quiet_NaN());
    });
    register_shim("api-ms-win-crt-math-l1-1-0.dll", "_finite", [](CpuContext* ctx) {
        ctx->rax = std::isfinite(xmm_get_f64(ctx, 0)) ? 1ULL : 0ULL;
    });
    register_shim("api-ms-win-crt-math-l1-1-0.dll", "_isnan", [](CpuContext* ctx) {
        ctx->rax = std::isnan(xmm_get_f64(ctx, 0)) ? 1ULL : 0ULL;
    });
    register_shim("api-ms-win-crt-math-l1-1-0.dll", "_dclass", [](CpuContext* ctx) {
        ctx->rax = static_cast<uint64_t>(std::fpclassify(xmm_get_f64(ctx, 0)));
    });
    register_shim("api-ms-win-crt-math-l1-1-0.dll", "_fdclass", [](CpuContext* ctx) {
        ctx->rax = static_cast<uint64_t>(std::fpclassify(xmm_get_f32(ctx, 0)));
    });
    register_shim("api-ms-win-crt-math-l1-1-0.dll", "_dsign", [](CpuContext* ctx) {
        ctx->rax = std::signbit(xmm_get_f64(ctx, 0)) ? 1ULL : 0ULL;
    });
    register_shim("api-ms-win-crt-math-l1-1-0.dll", "_fpclass", [](CpuContext* ctx) {
        const double d = xmm_get_f64(ctx, 0);
        if (std::isnan(d)) ctx->rax = 0x0002ULL;
        else if (std::isinf(d)) ctx->rax = std::signbit(d) ? 0x0004ULL : 0x0200ULL;
        else if (d == 0.0) ctx->rax = std::signbit(d) ? 0x0020ULL : 0x0040ULL;
        else ctx->rax = std::signbit(d) ? 0x0008ULL : 0x0100ULL;
    });

    // 2. Remaining UCRT Convert / Env / Filesystem / Locale / Runtime / Stdio / String / Time / Utility
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "atof", [](CpuContext* ctx) {
        xmm_set_f64(ctx, 0, std::atof(read_cstr(ctx, win64_arg(ctx, 0)).c_str()));
    });
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "strtod", [](CpuContext* ctx) {
        const uint64_t s = win64_arg(ctx, 0), end = win64_arg(ctx, 1);
        const char* p = s ? reinterpret_cast<const char*>(translate_va(s)) : "";
        char* ep = nullptr;
        xmm_set_f64(ctx, 0, std::strtod(p, &ep));
        if (end && s && ep) mem_write64(ctx, end, s + static_cast<uint64_t>(ep - p));
    });
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "strtof", [](CpuContext* ctx) {
        const uint64_t s = win64_arg(ctx, 0), end = win64_arg(ctx, 1);
        const char* p = s ? reinterpret_cast<const char*>(translate_va(s)) : "";
        char* ep = nullptr;
        xmm_set_f32(ctx, 0, std::strtof(p, &ep));
        if (end && s && ep) mem_write64(ctx, end, s + static_cast<uint64_t>(ep - p));
    });
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "btowc", [](CpuContext* ctx) {
        const int c = static_cast<int>(win64_arg(ctx, 0));
        ctx->rax = (c >= 0 && c < 128) ? static_cast<uint64_t>(c) : 0xFFFFULL;
    });
    register_shim("api-ms-win-crt-convert-l1-1-0.dll", "wctob", [](CpuContext* ctx) {
        const uint32_t c = static_cast<uint32_t>(win64_arg(ctx, 0));
        ctx->rax = (c < 128) ? static_cast<uint64_t>(c) : 0xFFFFFFFFULL;
    });
    register_shim("api-ms-win-crt-environment-l1-1-0.dll", "getenv_s", [](CpuContext* ctx) {
        const uint64_t req = win64_arg(ctx, 0);
        if (req) mem_write64(ctx, req, 0ULL);
        ctx->rax = 0ULL;
    });
    register_shim("api-ms-win-crt-filesystem-l1-1-0.dll", "_wstat64", [](CpuContext* ctx) {
        const std::string p = translate_win_path_ext(read_wstr(ctx, win64_arg(ctx, 0)));
        struct stat st{};
        ctx->rax = (::stat(p.c_str(), &st) == 0) ? 0ULL : 0xFFFFFFFFFFFFFFFFULL;
    });
    register_shim("api-ms-win-crt-filesystem-l1-1-0.dll", "_wmkdir", &ret_zero);
    register_shim("api-ms-win-crt-locale-l1-1-0.dll", "localeconv", [](CpuContext* ctx) {
        static std::lconv lc = *std::localeconv();
        ctx->rax = reinterpret_cast<uint64_t>(&lc);
    });
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_beginthreadex", &ret_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_endthreadex", &ret_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_seh_filter_exe", &ret_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_control87", &ret_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "_invalid_parameter_noinfo", &ret_zero);
    register_shim("api-ms-win-crt-runtime-l1-1-0.dll", "strerror", [](CpuContext* ctx) {
        static const char kOk[] = "OK";
        ctx->rax = reinterpret_cast<uint64_t>(kOk);
    });

    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "fputc", [](CpuContext* ctx) { ctx->rax = win64_arg(ctx, 0) & 0xFFULL; });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "fputs", &ret_zero);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "ferror", &ret_zero);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "feof", [](CpuContext* ctx) {
        FILE* f = reinterpret_cast<FILE*>(static_cast<uintptr_t>(win64_arg(ctx, 0)));
        ctx->rax = f ? static_cast<uint64_t>(std::feof(f)) : 1ULL;
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "rewind", [](CpuContext* ctx) {
        FILE* f = reinterpret_cast<FILE*>(static_cast<uintptr_t>(win64_arg(ctx, 0)));
        if (f) std::rewind(f);
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "_ftelli64", [](CpuContext* ctx) {
        FILE* f = reinterpret_cast<FILE*>(static_cast<uintptr_t>(win64_arg(ctx, 0)));
        ctx->rax = f ? static_cast<uint64_t>(::ftello(f)) : 0xFFFFFFFFFFFFFFFFULL;
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "_fseeki64", [](CpuContext* ctx) {
        FILE* f = reinterpret_cast<FILE*>(static_cast<uintptr_t>(win64_arg(ctx, 0)));
        ctx->rax = f ? static_cast<uint64_t>(::fseeko(f, static_cast<off_t>(win64_arg(ctx, 1)), static_cast<int>(win64_arg(ctx, 2)))) : 0xFFFFFFFFFFFFFFFFULL;
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "_fileno", [](CpuContext* ctx) {
        FILE* f = reinterpret_cast<FILE*>(static_cast<uintptr_t>(win64_arg(ctx, 0)));
        ctx->rax = f ? static_cast<uint64_t>(::fileno(f)) : 0xFFFFFFFFFFFFFFFFULL;
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "_filelengthi64", [](CpuContext* ctx) {
        struct stat st{};
        ctx->rax = (::fstat(static_cast<int>(win64_arg(ctx, 0)), &st) == 0) ? static_cast<uint64_t>(st.st_size) : 0ULL;
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "fgetpos", &ret_zero);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "fsetpos", &ret_zero);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "_wfdopen", [](CpuContext* ctx) {
        const int fd = static_cast<int>(win64_arg(ctx, 0));
        const std::string m = normalize_fopen_mode(read_wstr(ctx, win64_arg(ctx, 1)));
        FILE* f = (fd >= 0) ? ::fdopen(fd, m.c_str()) : nullptr;
        ctx->rax = reinterpret_cast<uint64_t>(f);
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "_wsopen_s", [](CpuContext* ctx) {
        const uint64_t pfh_va = win64_arg(ctx, 0);
        const std::string raw_path = read_wstr(ctx, win64_arg(ctx, 1));
        const std::string host_path = translate_win_path_ext(raw_path);
        const int oflag = static_cast<int>(win64_arg(ctx, 2));
        int flags = O_RDONLY;
        if ((oflag & 0x0003) == 0x0001) flags = O_WRONLY;
        else if ((oflag & 0x0003) == 0x0002) flags = O_RDWR;
        if (oflag & 0x0008) flags |= O_APPEND;
        if (oflag & 0x0100) flags |= O_CREAT;
        if (oflag & 0x0200) flags |= O_TRUNC;
        if (oflag & 0x0400) flags |= O_EXCL;
        const int fd = ::open(host_path.c_str(), flags, 0644);
        if (ctx->trace_calls) {
            std::fprintf(stderr, "[recomp] _wsopen_s(\"%s\" -> \"%s\", oflag=0x%x) = fd %d\n",
                         raw_path.c_str(), host_path.c_str(), oflag, fd);
        }
        if (fd >= 0) {
            if (pfh_va) mem_write32(ctx, pfh_va, static_cast<uint32_t>(fd));
            ctx->rax = 0ULL;
        } else {
            if (pfh_va) mem_write32(ctx, pfh_va, 0xFFFFFFFFU);
            ctx->rax = static_cast<uint64_t>(errno ? errno : 2);
        }
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "_wfopen_s", [](CpuContext* ctx) {
        const uint64_t ppf = win64_arg(ctx, 0);
        const std::string p = translate_win_path_ext(read_wstr(ctx, win64_arg(ctx, 1)));
        const std::string m = normalize_fopen_mode(read_wstr(ctx, win64_arg(ctx, 2)));
        FILE* f = std::fopen(p.c_str(), m.c_str());
        if (ppf) mem_write64(ctx, ppf, reinterpret_cast<uint64_t>(f));
        ctx->rax = f ? 0ULL : 2ULL;
    });
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "__stdio_common_vfscanf", &ret_zero);
    register_shim("api-ms-win-crt-stdio-l1-1-0.dll", "__stdio_common_vswscanf", &ret_zero);

    register_shim("api-ms-win-crt-string-l1-1-0.dll", "strncat_s", &ret_zero);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "wcsncat_s", &ret_zero);
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "wcscpy", [](CpuContext* ctx) {
        const uint64_t dst = win64_arg(ctx, 0), src = win64_arg(ctx, 1);
        if (dst && src) {
            const std::string s = read_wstr(ctx, src);
            for (size_t i = 0; i <= s.size(); ++i) mem_write16(ctx, dst + i * 2, i < s.size() ? static_cast<uint8_t>(s[i]) : 0);
        }
        ctx->rax = dst;
    });
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "wcsncpy", [](CpuContext* ctx) {
        const uint64_t dst = win64_arg(ctx, 0), src = win64_arg(ctx, 1);
        const size_t n = static_cast<size_t>(win64_arg(ctx, 2));
        if (dst && src && n > 0) {
            const std::string s = read_wstr(ctx, src, n);
            for (size_t i = 0; i < n; ++i) mem_write16(ctx, dst + i * 2, i < s.size() ? static_cast<uint8_t>(s[i]) : 0);
        }
        ctx->rax = dst;
    });
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "wcsncpy_s", [](CpuContext* ctx) {
        const uint64_t dst = win64_arg(ctx, 0), src = win64_arg(ctx, 2);
        const size_t cap = static_cast<size_t>(win64_arg(ctx, 1));
        if (dst && src && cap > 0) {
            const std::string s = read_wstr(ctx, src, cap - 1);
            for (size_t i = 0; i < s.size(); ++i) mem_write16(ctx, dst + i * 2, static_cast<uint8_t>(s[i]));
            mem_write16(ctx, dst + s.size() * 2, 0);
        }
        ctx->rax = 0ULL;
    });
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "wcsncmp", [](CpuContext* ctx) {
        const std::string a = read_wstr(ctx, win64_arg(ctx, 0), static_cast<size_t>(win64_arg(ctx, 2)));
        const std::string b = read_wstr(ctx, win64_arg(ctx, 1), static_cast<size_t>(win64_arg(ctx, 2)));
        ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(a.compare(b)));
    });
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "wcscoll", [](CpuContext* ctx) {
        ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(read_wstr(ctx, win64_arg(ctx, 0)).compare(read_wstr(ctx, win64_arg(ctx, 1)))));
    });
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "_wcsicoll", [](CpuContext* ctx) {
        ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(::strcasecmp(read_wstr(ctx, win64_arg(ctx, 0)).c_str(), read_wstr(ctx, win64_arg(ctx, 1)).c_str())));
    });
    register_shim("api-ms-win-crt-string-l1-1-0.dll", "strspn", [](CpuContext* ctx) {
        const uint64_t a = win64_arg(ctx, 0), b = win64_arg(ctx, 1);
        ctx->rax = (a && b) ? std::strspn(reinterpret_cast<const char*>(translate_va(a)), reinterpret_cast<const char*>(translate_va(b))) : 0ULL;
    });

    register_shim("api-ms-win-crt-time-l1-1-0.dll", "_time64", [](CpuContext* ctx) {
        const std::time_t now = std::time(nullptr);
        const uint64_t out = win64_arg(ctx, 0);
        if (out) mem_write64(ctx, out, static_cast<uint64_t>(now));
        ctx->rax = static_cast<uint64_t>(now);
    });
    register_shim("api-ms-win-crt-time-l1-1-0.dll", "_difftime64", [](CpuContext* ctx) {
        xmm_set_f64(ctx, 0, std::difftime(static_cast<std::time_t>(win64_arg(ctx, 0)), static_cast<std::time_t>(win64_arg(ctx, 1))));
    });
    register_shim("api-ms-win-crt-time-l1-1-0.dll", "_localtime64", [](CpuContext* ctx) {
        static std::tm t{};
        std::time_t v = win64_arg(ctx, 0) ? static_cast<std::time_t>(mem_read64(ctx, win64_arg(ctx, 0))) : std::time(nullptr);
        localtime_r(&v, &t);
        ctx->rax = reinterpret_cast<uint64_t>(&t);
    });
    register_shim("api-ms-win-crt-time-l1-1-0.dll", "_gmtime64", [](CpuContext* ctx) {
        static std::tm t{};
        std::time_t v = win64_arg(ctx, 0) ? static_cast<std::time_t>(mem_read64(ctx, win64_arg(ctx, 0))) : std::time(nullptr);
        gmtime_r(&v, &t);
        ctx->rax = reinterpret_cast<uint64_t>(&t);
    });
    register_shim("api-ms-win-crt-time-l1-1-0.dll", "_localtime64_s", [](CpuContext* ctx) {
        const uint64_t dst = win64_arg(ctx, 0);
        std::time_t v = win64_arg(ctx, 1) ? static_cast<std::time_t>(mem_read64(ctx, win64_arg(ctx, 1))) : std::time(nullptr);
        std::tm t{};
        localtime_r(&v, &t);
        if (dst) std::memcpy(translate_va(dst), &t, 36);
        ctx->rax = 0ULL;
    });
    register_shim("api-ms-win-crt-time-l1-1-0.dll", "_gmtime64_s", [](CpuContext* ctx) {
        const uint64_t dst = win64_arg(ctx, 0);
        std::time_t v = win64_arg(ctx, 1) ? static_cast<std::time_t>(mem_read64(ctx, win64_arg(ctx, 1))) : std::time(nullptr);
        std::tm t{};
        gmtime_r(&v, &t);
        if (dst) std::memcpy(translate_va(dst), &t, 36);
        ctx->rax = 0ULL;
    });
    register_shim("api-ms-win-crt-time-l1-1-0.dll", "_ftime64", [](CpuContext* ctx) {
        const uint64_t p = win64_arg(ctx, 0);
        if (p) { std::memset(translate_va(p), 0, 16); mem_write64(ctx, p, static_cast<uint64_t>(std::time(nullptr))); }
    });
    register_shim("api-ms-win-crt-utility-l1-1-0.dll", "srand", [](CpuContext* ctx) { std::srand(static_cast<unsigned int>(win64_arg(ctx, 0))); });
    register_shim("api-ms-win-crt-utility-l1-1-0.dll", "rand", [](CpuContext* ctx) { ctx->rax = static_cast<uint64_t>(std::rand() & 0x7FFF); });
    register_shim("api-ms-win-crt-utility-l1-1-0.dll", "qsort", &ret_zero);

    // 3. Gamepad & Input (XINPUT9_1_0, DINPUT8, libScePad)
    register_shim("XINPUT9_1_0.dll", "XInputGetState", [](CpuContext* ctx) {
        const uint32_t idx = static_cast<uint32_t>(win64_arg(ctx, 0));
        const uint64_t out_va = win64_arg(ctx, 1);
        const auto gp = input_poll_gamepad(idx);
        if (!gp.connected) { ctx->rax = 1167ULL; return; }
        if (out_va) {
            static uint32_t pkt = 1;
            mem_write32(ctx, out_va + 0, pkt++);
            mem_write16(ctx, out_va + 4, gp.buttons);
            mem_write8(ctx, out_va + 6, gp.left_trigger);
            mem_write8(ctx, out_va + 7, gp.right_trigger);
            mem_write16(ctx, out_va + 8, static_cast<uint16_t>(gp.thumb_lx));
            mem_write16(ctx, out_va + 10, static_cast<uint16_t>(gp.thumb_ly));
            mem_write16(ctx, out_va + 12, static_cast<uint16_t>(gp.thumb_rx));
            mem_write16(ctx, out_va + 14, static_cast<uint16_t>(gp.thumb_ry));
        }
        ctx->rax = 0ULL;
    });
    register_shim("XINPUT9_1_0.dll", "XInputSetState", [](CpuContext* ctx) { ctx->rax = 1167ULL; });
    register_shim("XINPUT9_1_0.dll", "XInputGetCapabilities", [](CpuContext* ctx) { ctx->rax = 1167ULL; });
    register_shim("DINPUT8.dll", "DirectInput8Create", &ret_e_fail);
    for (const char* s : {
        "scePadInit3", "scePadGetControllerInformation", "scePadGetHandle",
        "scePadIsControllerUpdateRequired", "scePadReadState", "scePadGetTriggerEffectState",
        "scePadGetControllerType", "scePadSetVibrationMode", "scePadClose",
        "scePadSetLightBar", "scePadOpen", "scePadSetTriggerEffect",
        "scePadGetContainerIdInformation", "scePadSetVibration", "scePadResetLightBar"
    }) {
        register_shim("libScePad.dll", s, [](CpuContext* ctx) { ctx->rax = 0x80920001ULL; }); // SCE_PAD_ERROR_NOT_INITIALIZED
    }

    // 4. Remaining KERNEL32 / USER32 / GDI32 / WINMM / ole32 / synch / winrt
    register_shim("WINMM.dll", "timeGetTime", [](CpuContext* ctx) {
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
        ctx->rax = static_cast<uint32_t>(ms);
    });
    register_shim("GDI32.dll", "GetDeviceCaps", [](CpuContext* ctx) { ctx->rax = 96ULL; }); // 96 DPI
    register_shim("api-ms-win-core-synch-l1-2-0.dll", "WakeByAddressAll", &ret_zero);
    register_shim("api-ms-win-core-synch-l1-2-0.dll", "WaitOnAddress", &ret_one);
    register_shim("api-ms-win-core-winrt-l1-1-0.dll", "RoGetActivationFactory", &ret_e_fail);
    register_shim("api-ms-win-core-winrt-string-l1-1-0.dll", "WindowsCreateStringReference", &ret_zero);

    register_shim("KERNEL32.dll", "GetCurrentThread", [](CpuContext* ctx) { ctx->rax = 0xFFFFFFFFFFFFFFFEULL; });
    register_shim("KERNEL32.dll", "ReleaseMutex", &ret_one);
    register_shim("KERNEL32.dll", "CreateMutexA", &ret_one);
    register_shim("KERNEL32.dll", "ResumeThread", &ret_zero);
    register_shim("KERNEL32.dll", "SuspendThread", &ret_zero);
    register_shim("KERNEL32.dll", "GetExitCodeThread", [](CpuContext* ctx) {
        const uint64_t out = win64_arg(ctx, 1);
        if (out) mem_write32(ctx, out, 0);
        ctx->rax = 1ULL;
    });
    register_shim("KERNEL32.dll", "GetCurrentDirectoryA", [](CpuContext* ctx) {
        const size_t cap = static_cast<size_t>(win64_arg(ctx, 0));
        const uint64_t dst = win64_arg(ctx, 1);
        const char* kRetailDir = game_retail_dir().c_str();
        const size_t len = std::strlen(kRetailDir);
        if (dst && cap > len) { std::memcpy(translate_va(dst), kRetailDir, len + 1); ctx->rax = len; }
        else ctx->rax = len + 1;
    });
    register_shim("KERNEL32.dll", "GetCurrentDirectoryW", [](CpuContext* ctx) {
        const size_t cap = static_cast<size_t>(win64_arg(ctx, 0));
        const uint64_t dst = win64_arg(ctx, 1);
        const char* kRetailDir = game_retail_dir().c_str();
        const size_t len = std::strlen(kRetailDir);
        if (dst && cap > len) {
            for (size_t i = 0; i < len; ++i) mem_write16(ctx, dst + i * 2, static_cast<uint8_t>(kRetailDir[i]));
            mem_write16(ctx, dst + len * 2, 0);
            ctx->rax = len;
        } else ctx->rax = len + 1;
    });
    register_shim("KERNEL32.dll", "GlobalAlloc", [](CpuContext* ctx) { ctx->rax = reinterpret_cast<uint64_t>(std::calloc(1, std::max<size_t>(win64_arg(ctx, 1), 16))); });
    register_shim("KERNEL32.dll", "GlobalLock", &ret_self);
    register_shim("KERNEL32.dll", "GlobalUnlock", &ret_one);
    register_shim("KERNEL32.dll", "GlobalFree", &ret_zero);
    register_shim("KERNEL32.dll", "lstrcmpW", [](CpuContext* ctx) {
        ctx->rax = static_cast<uint64_t>(static_cast<int64_t>(read_wstr(ctx, win64_arg(ctx, 0)).compare(read_wstr(ctx, win64_arg(ctx, 1)))));
    });
    register_shim("KERNEL32.dll", "GetSystemTime", [](CpuContext* ctx) {
        const uint64_t p = win64_arg(ctx, 0);
        if (p) {
            std::time_t now = std::time(nullptr);
            std::tm t{}; gmtime_r(&now, &t);
            mem_write16(ctx, p + 0, static_cast<uint16_t>(t.tm_year + 1900));
            mem_write16(ctx, p + 2, static_cast<uint16_t>(t.tm_mon + 1));
            mem_write16(ctx, p + 4, static_cast<uint16_t>(t.tm_wday));
            mem_write16(ctx, p + 6, static_cast<uint16_t>(t.tm_mday));
            mem_write16(ctx, p + 8, static_cast<uint16_t>(t.tm_hour));
            mem_write16(ctx, p + 10, static_cast<uint16_t>(t.tm_min));
            mem_write16(ctx, p + 12, static_cast<uint16_t>(t.tm_sec));
            mem_write16(ctx, p + 14, 0);
        }
    });
    for (const char* s : {
        "K32GetModuleInformation", "SetThreadDescription", "GetUserGeoID", "GetLocaleInfoA",
        "GetThreadPriority", "VirtualQuery", "GetLocaleInfoEx", "GetVersionExA",
        "GetStringTypeExW", "RtlCaptureStackBackTrace", "SetThreadAffinityMask",
        "GetProcessTimes", "GetSystemTimes", "GetComputerNameExA", "SystemTimeToFileTime",
        "FileTimeToLocalFileTime", "FileTimeToSystemTime", "DeleteFileA",
        "SetThreadExecutionState", "RaiseException", "LCMapStringW"
    }) {
        register_shim("KERNEL32.dll", s, &ret_one);
    }

    register_shim("USER32.dll", "GetMonitorInfoW", [](CpuContext* ctx) {
        const uint64_t p = win64_arg(ctx, 1);
        if (p) {
            mem_write32(ctx, p + 4, 0); mem_write32(ctx, p + 8, 0); mem_write32(ctx, p + 12, 1920); mem_write32(ctx, p + 16, 1080);
            mem_write32(ctx, p + 20, 0); mem_write32(ctx, p + 24, 0); mem_write32(ctx, p + 28, 1920); mem_write32(ctx, p + 32, 1080);
            mem_write32(ctx, p + 36, 1);
        }
        ctx->rax = 1ULL;
    });
    register_shim("USER32.dll", "GetCursorPos", [](CpuContext* ctx) {
        const uint64_t p = win64_arg(ctx, 0);
        int32_t x = 640, y = 360; input_get_cursor_pos(&x, &y);
        if (p) { mem_write32(ctx, p, static_cast<uint32_t>(x)); mem_write32(ctx, p + 4, static_cast<uint32_t>(y)); }
        ctx->rax = 1ULL;
    });
    register_shim("USER32.dll", "GetKeyboardState", [](CpuContext* ctx) {
        const uint64_t p = win64_arg(ctx, 0);
        if (p) input_copy_keyboard_state(translate_va(p));
        ctx->rax = 1ULL;
    });
    for (const char* s : {
        "CloseClipboard", "OpenClipboard", "EnumDisplaySettingsW", "UnregisterDeviceNotification",
        "RegisterDeviceNotificationW", "GetForegroundWindow", "GetKeyNameTextW", "GetDC",
        "PostMessageA", "EnumDisplayMonitors", "RedrawWindow", "SetWindowPlacement",
        "GetDesktopWindow", "ReleaseDC", "GetWindowTextA", "EnumWindows", "EmptyClipboard",
        "GetClipboardData", "SetClipboardData", "IsClipboardFormatAvailable", "ToAsciiEx",
        "FlashWindow", "MapVirtualKeyExW", "GetKeyboardLayout", "ToUnicodeEx",
        "CallWindowProcW", "SetWindowLongPtrW", "GetWindowLongPtrW", "MapVirtualKeyExA"
    }) {
        register_shim("USER32.dll", s, &ret_zero);
    }

    register_shim("ole32.dll", "CoTaskMemAlloc", [](CpuContext* ctx) { ctx->rax = reinterpret_cast<uint64_t>(std::calloc(1, std::max<size_t>(win64_arg(ctx, 0), 16))); });
    register_shim("ole32.dll", "CoCreateGuid", [](CpuContext* ctx) {
        const uint64_t p = win64_arg(ctx, 0);
        if (p) { mem_write64(ctx, p, 0x007123456789ABCDULL); mem_write64(ctx, p + 8, 0xFEDCBA9876543210ULL); }
        ctx->rax = 0ULL;
    });
    for (const char* s : {"PropVariantClear", "CoSetProxyBlanket", "StringFromGUID2", "CoInitializeSecurity"}) {
        register_shim("ole32.dll", s, &ret_zero);
    }
    register_shim("ole32.dll", "CoCreateInstance", [](CpuContext* ctx) {
        const uint64_t ppv = win64_arg(ctx, 4);
        if (ppv) mem_write64(ctx, ppv, 0ULL);
        ctx->rax = 0x80040154ULL; // REGDB_E_CLASSNOTREG
    });

    // 5. Remaining OS, Networking, C++ Runtime, and Vendor SDKs (100% PE import table coverage)
    for (const char* s : {
        "OpenThreadToken", "RegOpenKeyExA", "RegEnumValueW", "CryptCreateHash", "CryptHashData",
        "CryptDestroyHash", "CryptGetHashParam", "CryptReleaseContext", "RegGetValueW",
        "GetUserNameA", "LookupAccountSidA", "OpenProcessToken", "CryptAcquireContextA", "GetTokenInformation"
    }) register_shim("ADVAPI32.dll", s, &ret_zero);

    for (const char* s : {"CertFreeCertificateChain", "CertGetCertificateChain", "CertGetNameStringA"})
        register_shim("CRYPT32.dll", s, &ret_zero);

    for (const char* s : {
        "NVGSDK_Highlights_SetVideoHighlightAsync", "NVGSDK_Release", "NVGSDK_Highlights_OpenSummaryAsync",
        "NVGSDK_Highlights_SetScreenshotHighlightAsync", "NVGSDK_Highlights_CloseGroupAsync", "NVGSDK_RequestPermissionsAsync"
    }) register_shim("GfeSDK.dll", s, &ret_one);

    register_shim("IPHLPAPI.DLL", "GetAdaptersAddresses", [](CpuContext* ctx) { ctx->rax = 111ULL; });
    register_shim("pdh.dll", "PdhCloseQuery", &ret_zero);
    register_shim("SHELL32.dll", "SHCreateDirectoryExA", &ret_zero);
    register_shim("SHELL32.dll", "ShellExecuteA", &ret_zero);
    register_shim("amd_ags_x64.dll", "agsDriverExtensionsDX11_CreateDevice", &ret_one);
    register_shim("amd_ags_x64.dll", "agsDeInitialize", &ret_zero);
    for (const char* s : {"SetCommonSettings", "SetDenoiserSettings", "GetComputeDispatches", "GetInstanceDesc"})
        register_shim("NRD.dll", s, &ret_zero);
    register_shim("NRD.dll", "GetLibraryDesc", [](CpuContext* ctx) {
        static uint8_t s_nrd_lib_desc[64]{};
        ctx->rax = reinterpret_cast<uint64_t>(s_nrd_lib_desc);
    });
    for (const char* s : {"Ordinal_8", "Ordinal_19", "Ordinal_20", "Ordinal_10", "Ordinal_4", "Ordinal_7", "Ordinal_9", "Ordinal_6", "Ordinal_2", "Ordinal_25"})
        register_shim("OLEAUT32.dll", s, &ret_zero);
    for (const char* s : {
        "PartyChatControlGetAvailableTextToSpeechProfiles", "PartyChatControlSetPermissions", "PartyNetworkGetNetworkDescriptor",
        "PartyGetChatControls", "PartyTextToSpeechProfileGetLanguageCode", "PartyTextToSpeechProfileGetIdentifier",
        "PartyChatControlGetEntityId", "PartyEndpointGetEntityId", "PartyNetworkGetChatControls",
        "PartyTextToSpeechProfileGetGender", "PartyInvitationGetInvitationConfiguration", "PartyInitialize",
        "PartySerializeNetworkDescriptor", "PartyGetErrorMessage", "PartyCreateLocalUser",
        "PartyStartProcessingStateChanges", "PartyFinishProcessingStateChanges", "PartyChatControlSetTextToSpeechProfile"
    }) register_shim("PartyWin.dll", s, &ret_zero);
    for (const char* s : {
        "SetupDiOpenDevRegKey", "SetupDiGetClassDevsExW", "SetupDiEnumDeviceInfo",
        "SetupDiGetDeviceInterfaceDetailW", "SetupDiEnumDeviceInterfaces", "SetupDiDestroyDeviceInfoList"
    }) register_shim("SETUPAPI.dll", s, &ret_zero);
    for (const char* s : {
        "WinHttpSetStatusCallback", "WinHttpSetTimeouts", "WinHttpQueryOption", "WinHttpWebSocketReceive",
        "WinHttpSendRequest", "WinHttpWebSocketQueryCloseStatus", "WinHttpAddRequestHeaders", "WinHttpWebSocketSend",
        "WinHttpGetProxyForUrl", "WinHttpWebSocketClose", "WinHttpWebSocketShutdown", "WinHttpWebSocketCompleteUpgrade",
        "WinHttpGetDefaultProxyConfiguration", "WinHttpReceiveResponse", "WinHttpOpen", "WinHttpQueryHeaders",
        "WinHttpReadData", "WinHttpOpenRequest", "WinHttpSetOption", "WinHttpCloseHandle",
        "WinHttpGetIEProxyConfigForCurrentUser", "WinHttpConnect"
    }) register_shim("WINHTTP.dll", s, &ret_zero);
    for (const char* s : {
        "Ordinal_21", "Ordinal_10", "Ordinal_20", "Ordinal_17", "Ordinal_2", "Ordinal_13", "Ordinal_18",
        "Ordinal_1", "inet_pton", "getaddrinfo", "getnameinfo", "Ordinal_151", "Ordinal_11", "Ordinal_12"
    }) register_shim("WS2_32.dll", s, &ret_zero);
    for (const char* s : {"__C_specific_handler", "__intrinsic_setjmp", "__std_type_info_name", "longjmp", "_CxxThrowException", "__std_terminate"})
        register_shim("VCRUNTIME140.dll", s, &ret_zero);
    register_shim("VCRUNTIME140_1.dll", "__CxxFrameHandler4", &ret_zero);

    for (const char* s : {
        "?_Pninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ",
        "?put@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@D@Z",
        "??1?$basic_ios@DU?$char_traits@D@std@@@std@@UEAA@XZ",
        "??1?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAA@XZ",
        "?_Lock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ",
        "?_Unlock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ",
        "?showmanyc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JXZ",
        "?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ",
        "?xsgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEAD_J@Z",
        "?xsputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z",
        "?setbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAPEAV12@PEAD_J@Z",
        "?sync@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ",
        "?imbue@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAXAEBVlocale@2@@Z",
        "??1?$basic_ostream@DU?$char_traits@D@std@@@std@@UEAA@XZ",
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@H@Z",
        "??0?$basic_iostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@@Z",
        "??1?$basic_iostream@DU?$char_traits@D@std@@@std@@UEAA@XZ",
        "??5?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@AEAI@Z",
        "?_Raise_handler@std@@3P6AXAEBVexception@stdext@@@ZEA",
        "?_Xbad_alloc@std@@YAXXZ",
        "?_Random_device@std@@YAIXZ",
        "?_Syserror_map@std@@YAPEBDH@Z",
        "?widen@?$basic_ios@DU?$char_traits@D@std@@@std@@QEBADD@Z"
    }) register_shim("MSVCP140.dll", s, &ret_self);

    register_shim("MSVCP140.dll", "??0?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAA@XZ", [](CpuContext* ctx) {
        const uint64_t self = win64_arg(ctx, 0);
        if (self) {
            std::memset(translate_va(self), 0, 0x68);
            mem_write64(ctx, self + 0x18, self + 0x08);
            mem_write64(ctx, self + 0x20, self + 0x10);
            mem_write64(ctx, self + 0x38, self + 0x28);
            mem_write64(ctx, self + 0x40, self + 0x30);
            mem_write64(ctx, self + 0x50, self + 0x48);
            mem_write64(ctx, self + 0x58, self + 0x4C);
        }
        ctx->rax = self;
    });
    {
        static int32_t cerr_vbtable[2] = {0, 0x10};
        static uint8_t cerr_sb[0x68] = {};
        static uint8_t cerr_obj[0x70] = {};
        auto sb_vtable_obj = allocate_com_vtable_object(nullptr, std::vector<ShimFunction>(12, &ret_zero), "std::cerr::streambuf");
        const uint64_t sb_vtable = *reinterpret_cast<uint64_t*>(static_cast<uintptr_t>(sb_vtable_obj));
        const uint64_t sb_va = reinterpret_cast<uint64_t>(cerr_sb);
        std::memcpy(cerr_sb + 0x00, &sb_vtable, 8);
        const uint64_t p_gfirst = sb_va + 0x08;
        const uint64_t p_pfirst = sb_va + 0x10;
        const uint64_t p_gnext  = sb_va + 0x28;
        const uint64_t p_pnext  = sb_va + 0x30;
        const uint64_t p_gcount = sb_va + 0x48;
        const uint64_t p_pcount = sb_va + 0x4C;
        std::memcpy(cerr_sb + 0x18, &p_gfirst, 8);
        std::memcpy(cerr_sb + 0x20, &p_pfirst, 8);
        std::memcpy(cerr_sb + 0x38, &p_gnext, 8);
        std::memcpy(cerr_sb + 0x40, &p_pnext, 8);
        std::memcpy(cerr_sb + 0x50, &p_gcount, 8);
        std::memcpy(cerr_sb + 0x58, &p_pcount, 8);

        const uint64_t vbptr_va = reinterpret_cast<uint64_t>(cerr_vbtable);
        const uint32_t flags = 0x201;
        std::memcpy(cerr_obj + 0x00, &vbptr_va, 8);
        std::memcpy(cerr_obj + 0x28, &flags, 4);
        std::memcpy(cerr_obj + 0x58, &sb_va, 8);
        cerr_obj[0x68] = ' ';
        register_data_shim("MSVCP140.dll", "?cerr@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A",
                           reinterpret_cast<uint64_t>(cerr_obj));
    }
    register_shim("MSVCP140.dll", "??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ", [](CpuContext* ctx) {
        const uint64_t self = win64_arg(ctx, 0);
        if (self) {
            std::memset(translate_va(self), 0, 0x60);
        }
        ctx->rax = self;
    });
    register_shim("MSVCP140.dll", "??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z", [](CpuContext* ctx) {
        const uint64_t self = win64_arg(ctx, 0);
        const uint64_t sb = win64_arg(ctx, 1);
        if (self) {
            const uint64_t vbptr = mem_read64(ctx, self);
            if (vbptr) {
                const int32_t ios_off = static_cast<int32_t>(mem_read32(ctx, vbptr + 4));
                const uint64_t ios = self + static_cast<int64_t>(ios_off);
                mem_write32(ctx, ios + 0x10, 0);
                mem_write32(ctx, ios + 0x18, 0x201);
                mem_write64(ctx, ios + 0x28, 0);
                mem_write64(ctx, ios + 0x48, sb);
                mem_write64(ctx, ios + 0x50, 0);
                mem_write8(ctx, ios + 0x58, ' ');
            }
        }
        ctx->rax = self;
    });
    {
        static int32_t cerr_vbtable[2] = {0, 0x10};
        static uint8_t cerr_sb[0x68] = {};
        static uint8_t cerr_obj[0x70] = {};
        auto sb_vtable_obj = allocate_com_vtable_object(nullptr, std::vector<ShimFunction>(12, &ret_zero), "std::cerr::streambuf");
        const uint64_t sb_vtable = *reinterpret_cast<uint64_t*>(static_cast<uintptr_t>(sb_vtable_obj));
        const uint64_t sb_va = reinterpret_cast<uint64_t>(cerr_sb);
        std::memcpy(cerr_sb + 0x00, &sb_vtable, 8);
        const uint64_t p_gfirst = sb_va + 0x08;
        const uint64_t p_pfirst = sb_va + 0x10;
        const uint64_t p_gnext  = sb_va + 0x28;
        const uint64_t p_pnext  = sb_va + 0x30;
        const uint64_t p_gcount = sb_va + 0x48;
        const uint64_t p_pcount = sb_va + 0x4C;
        std::memcpy(cerr_sb + 0x18, &p_gfirst, 8);
        std::memcpy(cerr_sb + 0x20, &p_pfirst, 8);
        std::memcpy(cerr_sb + 0x38, &p_gnext, 8);
        std::memcpy(cerr_sb + 0x40, &p_pnext, 8);
        std::memcpy(cerr_sb + 0x50, &p_gcount, 8);
        std::memcpy(cerr_sb + 0x58, &p_pcount, 8);

        const uint64_t vbptr_va = reinterpret_cast<uint64_t>(cerr_vbtable);
        const uint32_t flags = 0x201;
        std::memcpy(cerr_obj + 0x00, &vbptr_va, 8);
        std::memcpy(cerr_obj + 0x28, &flags, 4);
        std::memcpy(cerr_obj + 0x58, &sb_va, 8);
        cerr_obj[0x68] = ' ';
        register_data_shim("MSVCP140.dll", "?cerr@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A",
                           reinterpret_cast<uint64_t>(cerr_obj));
    }

    for (const char* s : {
        "?distanceSegmentSegmentSquared@Gu@physx@@YAMAEBVPxVec3@2@000PEAM1@Z",
        "?overlap@PxGeometryQuery@physx@@SA_NAEBVPxGeometry@2@AEBVPxTransform@2@01@Z",
        "?raycast@PxGeometryQuery@physx@@SAIAEBVPxVec3@2@0AEBVPxGeometry@2@AEBVPxTransform@2@MV?$PxFlags@W4Enum@PxHitFlag@physx@@G@2@IPEIAUPxRaycastHit@2@@Z",
        "?computePenetration@PxGeometryQuery@physx@@SA_NAEAVPxVec3@2@AEAMAEBVPxGeometry@2@AEBVPxTransform@2@23@Z",
        "?pointDistance@PxGeometryQuery@physx@@SAMAEBVPxVec3@2@AEBVPxGeometry@2@AEBVPxTransform@2@PEAV32@@Z",
        "?getWorldBounds@PxGeometryQuery@physx@@SA?AVPxBounds3@2@AEBVPxGeometry@2@AEBVPxTransform@2@M@Z",
        "?distanceSegmentBoxSquared@Gu@physx@@YAMAEBVPxVec3@2@000AEBVPxMat33@2@PEAMPEAV32@@Z",
        "??0RadixSortBuffered@Cm@physx@@QEAA@XZ",
        "?Sort@RadixSortBuffered@Cm@physx@@QEAAAEAV123@PEBMI@Z",
        "?findOverlapHeightField@PxMeshQuery@physx@@SAIAEBVPxGeometry@2@AEBVPxTransform@2@AEBVPxHeightFieldGeometry@2@1PEAIIIAEA_N@Z",
        "?findOverlapTriangleMesh@PxMeshQuery@physx@@SAIAEBVPxGeometry@2@AEBVPxTransform@2@AEBVPxTriangleMeshGeometry@2@1PEAIIIAEA_N@Z",
        "?getTriangle@PxMeshQuery@physx@@SAXAEBVPxTriangleMeshGeometry@2@AEBVPxTransform@2@IAEAVPxTriangle@2@PEAI3@Z",
        "?getTriangle@PxMeshQuery@physx@@SAXAEBVPxHeightFieldGeometry@2@AEBVPxTransform@2@IAEAVPxTriangle@2@PEAI3@Z",
        "?sweep@PxGeometryQuery@physx@@SA_NAEBVPxVec3@2@MAEBVPxGeometry@2@AEBVPxTransform@2@12AEAUPxSweepHit@2@V?$PxFlags@W4Enum@PxHitFlag@physx@@G@2@M@Z",
        "?sweep@PxMeshQuery@physx@@SA_NAEBVPxVec3@2@MAEBVPxGeometry@2@AEBVPxTransform@2@IPEBVPxTriangle@2@AEAUPxSweepHit@2@V?$PxFlags@W4Enum@PxHitFlag@physx@@G@2@PEBIM_N@Z",
        "??0RenderOutput@Cm@physx@@QEAA@AEAVRenderBuffer@12@@Z",
        "??6RenderOutput@Cm@physx@@QEAAAEAV012@I@Z",
        "??6RenderOutput@Cm@physx@@QEAAAEAV012@AEBVPxTransform@2@@Z",
        "?outputCapsule@RenderOutput@Cm@physx@@QEAAAEAV123@MMAEBVPxMat44@3@@Z",
        "??6Cm@physx@@YAAEAVRenderOutput@01@AEAV201@AEBUDebugBox@01@@Z",
        "?intersectOBBOBB@Gu@physx@@YA_NAEBVPxVec3@2@0AEBVPxMat33@2@001_N@Z",
        "?getRaycastFuncTable@Gu@physx@@YAAEAY06Q6AIAEBVPxGeometry@2@AEBVPxTransform@2@AEBVPxVec3@2@2MV?$PxFlags@W4Enum@PxHitFlag@physx@@G@2@IPEIAUPxRaycastHit@2@@ZXZ",
        "?intersectTriangleBox_Unsafe@Gu@physx@@YAHAEBVPxVec3@2@0000@Z",
        "??1RadixSortBuffered@Cm@physx@@UEAA@XZ"
    }) register_shim("PhysXCommon_64.dll", s, &ret_self);

    for (const char* s : {
        "?snprintf@shdfnd@physx@@YAHPEAD_KPEBDZZ",
        "?PxShortestRotation@physx@@YA?AVPxQuat@1@AEBVPxVec3@1@0@Z",
        "?PxDiagonalize@physx@@YA?AVPxVec3@1@AEBVPxMat33@1@AEAVPxQuat@1@@Z",
        "?PxTransformFromSegment@physx@@YA?AVPxTransform@1@AEBVPxVec3@1@0PEAM@Z"
    }) register_shim("PhysXFoundation_64.dll", s, &ret_self);

    for (const char* s : {
        "?getGeometry@PxShapeGeometryPropertyHelper@physx@@QEBA_NPEBVPxShape@2@AEAVPxCapsuleGeometry@2@@Z",
        "?getGeometry@PxShapeGeometryPropertyHelper@physx@@QEBA_NPEBVPxShape@2@AEAVPxPlaneGeometry@2@@Z",
        "??0PxHeightFieldDescGeneratedInfo@physx@@QEAA@XZ",
        "?getGeometry@PxShapeGeometryPropertyHelper@physx@@QEBA_NPEBVPxShape@2@AEAVPxConvexMeshGeometry@2@@Z",
        "?getGeometry@PxShapeGeometryPropertyHelper@physx@@QEBA_NPEBVPxShape@2@AEAVPxSphereGeometry@2@@Z",
        "PxGetPhysicsBinaryMetaData",
        "?getGeometry@PxShapeGeometryPropertyHelper@physx@@QEBA_NPEBVPxShape@2@AEAVPxTriangleMeshGeometry@2@@Z",
        "?getGeometry@PxShapeGeometryPropertyHelper@physx@@QEBA_NPEBVPxShape@2@AEAVPxHeightFieldGeometry@2@@Z",
        "??0PxMaterialGeneratedInfo@physx@@QEAA@XZ",
        "??0PxAggregateGeneratedInfo@physx@@QEAA@XZ",
        "??0PxRigidDynamicGeneratedInfo@physx@@QEAA@XZ",
        "??0PxRigidStaticGeneratedInfo@physx@@QEAA@XZ",
        "??0PxArticulationReducedCoordinateGeneratedInfo@physx@@QEAA@XZ",
        "??0PxArticulationGeneratedInfo@physx@@QEAA@XZ",
        "??0PxArticulationJointReducedCoordinateGeneratedInfo@physx@@QEAA@XZ",
        "??0PxArticulationJointGeneratedInfo@physx@@QEAA@XZ",
        "?getGeometry@PxShapeGeometryPropertyHelper@physx@@QEBA_NPEBVPxShape@2@AEAVPxBoxGeometry@2@@Z",
        "??0PxArticulationLinkGeneratedInfo@physx@@QEAA@XZ",
        "??0PxHeightFieldGeometryGeneratedInfo@physx@@QEAA@XZ",
        "??0PxTriangleMeshGeometryGeneratedInfo@physx@@QEAA@XZ",
        "??0PxPlaneGeometryGeneratedInfo@physx@@QEAA@XZ",
        "??0PxSphereGeometryGeneratedInfo@physx@@QEAA@XZ",
        "??0PxConvexMeshGeometryGeneratedInfo@physx@@QEAA@XZ",
        "??0PxMeshScaleGeneratedInfo@physx@@QEAA@XZ",
        "??0PxCapsuleGeometryGeneratedInfo@physx@@QEAA@XZ",
        "??0PxBoxGeometryGeneratedInfo@physx@@QEAA@XZ",
        "??0PxShapeGeneratedInfo@physx@@QEAA@XZ"
    }) register_shim("PhysX_64.dll", s, &ret_self);

    extern void register_native_physx_shims();
    register_native_physx_shims();
}

} // namespace recomp

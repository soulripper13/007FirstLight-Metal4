#pragma once

#include <functional>
#include <cstddef>
#include <cstdint>
#include <string>

namespace recomp {

struct Metal4Capabilities {
    bool metal4_supported = false;
    char device_name[128]{};
    bool has_command_queue = false;
    bool has_command_allocator = false;
    bool has_compiler = false;
    bool has_argument_table = false;
};

struct Metal4WindowSurface {
    uint64_t hwnd = 0;
    uint32_t width = 1280;
    uint32_t height = 720;
    bool has_metal_layer = false;
};

struct Metal4ShaderCompileResult {
    bool ok = false;
    bool dxil_detected = false;
    bool spirv_detected = false;
    std::string backend_used; // "metalirconverter", "spirv-cross", or "dxbc-reflection-msl4"
    uint32_t input_count = 0;
    uint32_t output_count = 0;
    uint32_t cbv_count = 0;
    uint32_t srv_count = 0;
    uint32_t sampler_count = 0;
    std::string msl_source;
    std::string entry_point;
    std::string error;
};

Metal4Capabilities metal4_probe_and_init();
bool metal4_render_test_frame(uint32_t width, uint32_t height, float r, float g, float b, float a);
bool metal4_render_triangle_frame(uint32_t width, uint32_t height);
bool metal4_run_compute_test();
bool metal4_run_window_demo(uint32_t width, uint32_t height, uint32_t max_frames = 0);
void metal4_shutdown();

// Window surface & CAMetalLayer presentation
Metal4WindowSurface metal4_create_window_surface(uint32_t width, uint32_t height, const char* title);

// Runs `body` on a new thread while the calling (main) thread handles AppKit events,
// and returns once `body` has finished.
bool metal4_run_with_event_loop(const std::function<void()>& body);
bool metal4_present_surface(uint64_t hwnd, float r, float g, float b, float a);

// DXIL/DXBC/SPIR-V -> MSL 4.0 / Metal AIR translator + live MTL4Compiler compilation
bool metal4_has_ir_converter();
bool metal4_has_spirv_cross();
bool metal4_load_precompiled_metallib(const char* path, size_t* function_count_out = nullptr);
Metal4ShaderCompileResult metal4_translate_dxil_to_msl(const uint8_t* bytecode, size_t size, const char* stage_hint);
bool metal4_compile_shader_with_mtl4_compiler(const uint8_t* bytecode, size_t size, const char* stage_hint, std::string* error_out = nullptr);

// COM interface constructors bridged to Windows x86-64 vtable layouts.
uint64_t metal4_create_dxgi_factory_com();
uint64_t metal4_create_dxgi_adapter_com();
uint64_t metal4_create_d3d12_device_com();
uint64_t metal4_create_d3d_blob_com(const void* data, size_t size);

} // namespace recomp

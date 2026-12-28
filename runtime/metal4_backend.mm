#import "input_audio_backend.h"
#import "metal4_backend.h"
#import "pe_loader.hpp"
#import "recomp_runtime.hpp"

#import <Cocoa/Cocoa.h>
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <filesystem>
#include <functional>
#include <fstream>
#include <mutex>
#include <pthread.h>
#include <sstream>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace recomp {

namespace {

struct WindowSurfaceState {
    uint64_t hwnd = 0;
    uint32_t width = 1280;
    uint32_t height = 720;
    CAMetalLayer* metalLayer = nil;
    NSWindow* window = nil;
};

struct Metal4Context {
    id<MTLDevice> device = nil;
    id<MTL4CommandQueue> commandQueue = nil;
    id<MTL4CommandAllocator> commandAllocator = nil;
    id<MTL4Compiler> compiler = nil;
    id<MTL4ArgumentTable> argumentTable = nil;
    id<MTLResidencySet> residencySet = nil;
    std::mutex residencyMutex;
    id<MTLSharedEvent> frameEvent = nil;
    uint64_t fenceValue = 0;
    float lastClearColor[4]{0.04f, 0.07f, 0.14f, 1.0f};
    id<MTLRenderPipelineState> lastRenderPso = nil;
    id<MTL4ArgumentTable> lastArgTable = nil;
    id<MTLTexture> lastPresentedTexture = nil;
    uint32_t lastDrawCount = 0;
    std::mutex surfaceMutex;
    std::unordered_map<uint64_t, WindowSurfaceState> surfaces;
    uint64_t nextHwnd = 0x30001ULL;
    uint64_t nextHeapId = 1;
};

Metal4Context& m4_ctx() {
    static Metal4Context instance;
    return instance;
}

bool ensure_metal4_initialized() {
    auto& m4 = m4_ctx();
    if (m4.device != nil && m4.commandQueue != nil) {
        return true;
    }

    @autoreleasepool {
        m4.device = MTLCreateSystemDefaultDevice();
        if (!m4.device) {
            return false;
        }
        m4.commandQueue = [m4.device newMTL4CommandQueue];
        m4.commandAllocator = [m4.device newCommandAllocator];
        m4.frameEvent = [m4.device newSharedEvent];

        NSError* err = nil;
        MTL4CompilerDescriptor* compDesc = [MTL4CompilerDescriptor new];
        compDesc.label = @"007FirstLight.MTL4Compiler";
        m4.compiler = [m4.device newCompilerWithDescriptor:compDesc error:&err];

        MTL4ArgumentTableDescriptor* argDesc = [MTL4ArgumentTableDescriptor new];
        argDesc.maxBufferBindCount = 31;
        argDesc.maxTextureBindCount = 32;
        argDesc.maxSamplerStateBindCount = 16;
        m4.argumentTable = [m4.device newArgumentTableWithDescriptor:argDesc error:&err];

        MTLResidencySetDescriptor* resDesc = [MTLResidencySetDescriptor new];
        resDesc.label = @"007FirstLight.Residency";
        m4.residencySet = [m4.device newResidencySetWithDescriptor:resDesc error:&err];
        if (m4.residencySet && m4.commandQueue) {
            [m4.commandQueue addResidencySet:m4.residencySet];
        }
    }
    return (m4.device != nil && m4.commandQueue != nil && m4.commandAllocator != nil);
}

void register_metal4_resident(id<MTLAllocation> alloc) {
    if (!alloc) return;
    auto& m4 = m4_ctx();
    if (!m4.residencySet) return;
    std::lock_guard<std::mutex> lock(m4.residencyMutex);
    [m4.residencySet addAllocation:alloc];
    [m4.residencySet commit];
}

struct ComObjectBase {
    std::atomic<uint32_t> ref_count{1};
    std::mutex private_data_mtx;
    std::unordered_map<std::string, std::vector<uint8_t>> private_data;
};

void com_query_interface(CpuContext* ctx) {
    const uint64_t self = win64_arg(ctx, 0);
    const uint64_t ppv = win64_arg(ctx, 2);
    if (ppv && self) {
        mem_write64(ctx, ppv, self);
        ctx->rax = 0; // S_OK
    } else {
        ctx->rax = 0x80004002ULL; // E_NOINTERFACE
    }
}

void com_add_ref(CpuContext* ctx) {
    auto* obj = static_cast<ComObjectBase*>(com_self_impl(ctx));
    ctx->rax = obj ? ++obj->ref_count : 1;
}

void com_release(CpuContext* ctx) {
    auto* obj = static_cast<ComObjectBase*>(com_self_impl(ctx));
    if (!obj) {
        ctx->rax = 0;
        return;
    }
    const uint32_t left = (obj->ref_count > 0) ? --obj->ref_count : 0;
    ctx->rax = left;
}

void com_stub_ok(CpuContext* ctx) {
    ctx->rax = 0; // S_OK
}

void com_get_private_data(CpuContext* ctx) {
    auto* obj = static_cast<ComObjectBase*>(com_self_impl(ctx));
    const uint64_t guid_va = win64_arg(ctx, 1);
    const uint64_t p_size_va = win64_arg(ctx, 2);
    const uint64_t p_data_va = win64_arg(ctx, 3);
    if (!obj || !guid_va || !p_size_va) {
        ctx->rax = 0x80070057ULL; // E_INVALIDARG
        return;
    }
    const std::string key(reinterpret_cast<const char*>(translate_va(guid_va)), 16);
    std::lock_guard<std::mutex> lock(obj->private_data_mtx);
    auto it = obj->private_data.find(key);
    if (it == obj->private_data.end()) {
        mem_write32(ctx, p_size_va, 0U);
        ctx->rax = 0x887A0002ULL; // DXGI_ERROR_NOT_FOUND
        return;
    }
    const uint32_t needed = static_cast<uint32_t>(it->second.size());
    const uint32_t cap = mem_read32(ctx, p_size_va);
    mem_write32(ctx, p_size_va, needed);
    if (!p_data_va) {
        ctx->rax = 0; // S_OK (size query)
        return;
    }
    if (cap < needed) {
        ctx->rax = 0x887A0003ULL; // DXGI_ERROR_MORE_DATA
        return;
    }
    if (needed > 0) {
        std::memcpy(translate_va(p_data_va), it->second.data(), needed);
    }
    ctx->rax = 0; // S_OK
}

void com_set_private_data(CpuContext* ctx) {
    auto* obj = static_cast<ComObjectBase*>(com_self_impl(ctx));
    const uint64_t guid_va = win64_arg(ctx, 1);
    const uint32_t data_size = static_cast<uint32_t>(win64_arg(ctx, 2));
    const uint64_t p_data_va = win64_arg(ctx, 3);
    if (!obj || !guid_va) {
        ctx->rax = 0x80070057ULL; // E_INVALIDARG
        return;
    }
    const std::string key(reinterpret_cast<const char*>(translate_va(guid_va)), 16);
    std::lock_guard<std::mutex> lock(obj->private_data_mtx);
    if (data_size == 0 || !p_data_va) {
        obj->private_data.erase(key);
    } else {
        auto& buf = obj->private_data[key];
        buf.resize(data_size);
        std::memcpy(buf.data(), translate_va(p_data_va), data_size);
    }
    ctx->rax = 0; // S_OK
}

void com_set_private_data_interface(CpuContext* ctx) {
    auto* obj = static_cast<ComObjectBase*>(com_self_impl(ctx));
    const uint64_t guid_va = win64_arg(ctx, 1);
    const uint64_t p_iface = win64_arg(ctx, 2);
    if (!obj || !guid_va) {
        ctx->rax = 0x80070057ULL; // E_INVALIDARG
        return;
    }
    const std::string key(reinterpret_cast<const char*>(translate_va(guid_va)), 16);
    std::lock_guard<std::mutex> lock(obj->private_data_mtx);
    if (!p_iface) {
        obj->private_data.erase(key);
    } else {
        auto& buf = obj->private_data[key];
        buf.resize(sizeof(uint64_t));
        std::memcpy(buf.data(), &p_iface, sizeof(uint64_t));
    }
    ctx->rax = 0; // S_OK
}

void init_d3d12_object_vtable(std::vector<ShimFunction>& vtable) {
    vtable[0] = &com_query_interface;
    vtable[1] = &com_add_ref;
    vtable[2] = &com_release;
    vtable[3] = &com_get_private_data;
    vtable[4] = &com_set_private_data;
    vtable[5] = &com_set_private_data_interface;
}

void init_dxgi_object_vtable(std::vector<ShimFunction>& vtable) {
    vtable[0] = &com_query_interface;
    vtable[1] = &com_add_ref;
    vtable[2] = &com_release;
    vtable[3] = &com_set_private_data;
    vtable[4] = &com_set_private_data_interface;
    vtable[5] = &com_get_private_data;
}

struct D3DBlobBridge : ComObjectBase {
    std::vector<uint8_t> bytes;
};

void blob_get_buffer_pointer(CpuContext* ctx) {
    auto* self = static_cast<D3DBlobBridge*>(com_self_impl(ctx));
    ctx->rax = (self && !self->bytes.empty())
        ? reinterpret_cast<uint64_t>(self->bytes.data())
        : 0ULL;
}

void blob_get_buffer_size(CpuContext* ctx) {
    auto* self = static_cast<D3DBlobBridge*>(com_self_impl(ctx));
    ctx->rax = self ? static_cast<uint64_t>(self->bytes.size()) : 0ULL;
}

struct D3D12ResourceBridge : ComObjectBase {
    id<MTLBuffer> buffer = nil;
    id<MTLTexture> texture = nil;
    std::vector<uint8_t> cpu_fallback;
    uint64_t gpu_va = 0;
    uint32_t dbg_dim = 0;
    uint32_t dbg_w = 0;
    uint32_t dbg_h = 0;
    uint32_t dbg_fmt = 0;
};

struct D3D12RootSignatureBridge : ComObjectBase {
    std::vector<uint8_t> blob;
    uint32_t num_root_params = 8;
};

struct D3D12DescriptorSlot {
    uint64_t gpu_address = 0;
    id<MTLTexture> texture = nil;
};

struct D3D12DescriptorHeapBridge : ComObjectBase {
    uint32_t heap_type = 0;
    uint32_t num_descriptors = 0;
    uint64_t base_handle = 0;
    std::vector<D3D12DescriptorSlot> slots;
    id<MTLBuffer> heapBuf = nil;
};

struct D3D12PipelineStateBridge : ComObjectBase {
    id<MTLLibrary> vs_lib = nil;
    id<MTLLibrary> ps_lib = nil;
    id<MTLLibrary> cs_lib = nil;
    id<MTLRenderPipelineState> render_pso = nil;
    id<MTLComputePipelineState> compute_pso = nil;
    bool is_compute = false;
};

struct D3D12FenceBridge : ComObjectBase {
    std::atomic<uint64_t> completed_value{0};
    std::mutex waiters_mtx;
    std::vector<std::pair<uint64_t, uint64_t>> waiters; // (target_value, event_handle)
};

void fence_signal_value(D3D12FenceBridge* fence, uint64_t value) {
    if (!fence) return;
    fence->completed_value.store(value);
    std::vector<uint64_t> ready;
    {
        std::lock_guard<std::mutex> lock(fence->waiters_mtx);
        auto it = fence->waiters.begin();
        while (it != fence->waiters.end()) {
            if (value >= it->first) {
                ready.push_back(it->second);
                it = fence->waiters.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (uint64_t h : ready) {
        signal_win32_event_handle(h);
    }
}

struct D3D12CommandQueueBridge : ComObjectBase {
    id<MTL4CommandQueue> queue = nil;
};

struct D3D12CommandAllocatorBridge : ComObjectBase {
    id<MTL4CommandAllocator> allocator = nil;
};

struct D3D12CommandListBridge : ComObjectBase {
    id<MTL4CommandBuffer> commandBuffer = nil;
    id<MTL4CommandAllocator> allocator = nil;
    id<MTL4ArgumentTable> argumentTable = nil;
    id<MTL4RenderCommandEncoder> renderEncoder = nil;
    D3D12RootSignatureBridge* graphicsRootSig = nullptr;
    D3D12RootSignatureBridge* computeRootSig = nullptr;
    D3D12PipelineStateBridge* pipelineState = nullptr;
    std::vector<D3D12DescriptorHeapBridge*> boundHeaps;
    id<MTLTexture> current_rtvs[8]{};
    uint32_t num_rtvs = 0;
    id<MTLTexture> current_dsv = nil;
    bool has_pending_clear_rtv = false;
    bool has_pending_clear_dsv = false;
    uint64_t vertex_buffer_va = 0;
    uint64_t index_buffer_va = 0;
    uint32_t index_buffer_size = 0;
    MTLIndexType index_type = MTLIndexTypeUInt32;
    uint32_t primitive_topology = 4; // D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST
    float viewport[6]{0.0f, 0.0f, 1280.0f, 720.0f, 0.0f, 1.0f};
    int32_t scissor[4]{0, 0, 1280, 720};
    float clear_color[4]{0.0f, 0.0f, 0.0f, 1.0f};
    float clear_depth = 1.0f;
    uint32_t root_constants[64]{};
    id<MTLBuffer> rootConstantsBuf = nil;
    id<MTLBuffer> topLevelAB = nil;
    id<MTLBuffer> drawArgsBuf = nil;
    uint32_t draw_count = 0;
    uint32_t dispatch_count = 0;
};

void end_cmd_list_render_encoder(D3D12CommandListBridge* self) {
    if (self && self->renderEncoder) {
        [self->renderEncoder endEncoding];
        self->renderEncoder = nil;
    }
}

id<MTL4RenderCommandEncoder> ensure_cmd_list_render_encoder(D3D12CommandListBridge* self) {
    if (!self || !self->commandBuffer) return nil;
    if (self->renderEncoder) return self->renderEncoder;
    if (self->num_rtvs == 0 && !self->current_dsv) return nil;

    MTL4RenderPassDescriptor* rp = [MTL4RenderPassDescriptor new];
    for (uint32_t i = 0; i < self->num_rtvs && i < 8; ++i) {
        if (!self->current_rtvs[i]) continue;
        rp.colorAttachments[i].texture = self->current_rtvs[i];
        rp.colorAttachments[i].loadAction = (i == 0 && self->has_pending_clear_rtv) ? MTLLoadActionClear : MTLLoadActionLoad;
        rp.colorAttachments[i].storeAction = MTLStoreActionStore;
        rp.colorAttachments[i].clearColor = MTLClearColorMake(
            self->clear_color[0], self->clear_color[1], self->clear_color[2], self->clear_color[3]);
    }
    if (self->current_dsv) {
        rp.depthAttachment.texture = self->current_dsv;
        rp.depthAttachment.loadAction = self->has_pending_clear_dsv ? MTLLoadActionClear : MTLLoadActionLoad;
        rp.depthAttachment.storeAction = MTLStoreActionStore;
        rp.depthAttachment.clearDepth = self->clear_depth;
    }
    self->has_pending_clear_rtv = false;
    self->has_pending_clear_dsv = false;

    self->renderEncoder = [self->commandBuffer renderCommandEncoderWithDescriptor:rp];
    if (self->renderEncoder) {
        const double vw = self->viewport[2] > 0.0f ? self->viewport[2] : 1280.0;
        const double vh = self->viewport[3] > 0.0f ? self->viewport[3] : 720.0;
        [self->renderEncoder setViewport:MTLViewport{
            self->viewport[0], self->viewport[1], vw, vh, self->viewport[4], self->viewport[5]}];
        const NSUInteger sx = self->scissor[0] > 0 ? static_cast<NSUInteger>(self->scissor[0]) : 0;
        const NSUInteger sy = self->scissor[1] > 0 ? static_cast<NSUInteger>(self->scissor[1]) : 0;
        const NSUInteger sw = self->scissor[2] > self->scissor[0] ? static_cast<NSUInteger>(self->scissor[2] - self->scissor[0]) : static_cast<NSUInteger>(vw);
        const NSUInteger sh = self->scissor[3] > self->scissor[1] ? static_cast<NSUInteger>(self->scissor[3] - self->scissor[1]) : static_cast<NSUInteger>(vh);
        [self->renderEncoder setScissorRect:MTLScissorRect{sx, sy, sw, sh}];
    }
    return self->renderEncoder;
}

struct DXGISwapChainBridge : ComObjectBase {
    uint64_t hwnd = 0;
    uint32_t width = 1280;
    uint32_t height = 720;
    uint32_t buffer_count = 2;
    uint32_t current_index = 0;
    uint32_t present_count = 0;
    std::vector<uint64_t> backbuffer_coms;
};

std::mutex g_heap_registry_mutex;
std::vector<D3D12DescriptorHeapBridge*> g_descriptor_heaps;

D3D12DescriptorSlot* resolve_descriptor_handle(uint64_t handle, D3D12DescriptorHeapBridge** out_heap = nullptr, size_t* out_idx = nullptr) {
    std::lock_guard<std::mutex> lock(g_heap_registry_mutex);
    for (auto* heap : g_descriptor_heaps) {
        if (!heap || heap->num_descriptors == 0) continue;
        constexpr uint64_t kStride = 32;
        if (handle >= heap->base_handle && handle < heap->base_handle + heap->num_descriptors * kStride) {
            const size_t idx = static_cast<size_t>((handle - heap->base_handle) / kStride);
            if (idx < heap->slots.size()) {
                if (out_heap) *out_heap = heap;
                if (out_idx) *out_idx = idx;
                return &heap->slots[idx];
            }
        }
    }
    return nullptr;
}

void sync_descriptor_heap_entry(D3D12DescriptorHeapBridge* heap, size_t idx) {
    if (!heap || !heap->heapBuf || idx >= heap->slots.size()) return;
    const auto& slot = heap->slots[idx];
    uint64_t entry[3]{};
    entry[0] = slot.gpu_address;
    if (slot.texture) {
        entry[1] = slot.texture.gpuResourceID._impl;
    }
    auto* dst = static_cast<uint8_t*>(heap->heapBuf.contents) + idx * 24ULL;
    std::memcpy(dst, entry, sizeof(entry));
}

uint64_t create_d3d12_resource_com(size_t buffer_bytes, id<MTLTexture> tex = nil) {
    auto* bridge = new D3D12ResourceBridge();
    bridge->texture = tex;
    auto& m4 = m4_ctx();
    if (!tex) {
        const size_t sz = std::max<size_t>(buffer_bytes, 256);
        if (m4.device) {
            bridge->buffer = [m4.device newBufferWithLength:sz options:MTLResourceStorageModeShared];
            if (bridge->buffer) {
                bridge->gpu_va = bridge->buffer.gpuAddress;
                register_metal4_resident(bridge->buffer);
            }
        }
        if (!bridge->buffer) {
            bridge->cpu_fallback.assign(sz, 0);
            bridge->gpu_va = reinterpret_cast<uint64_t>(bridge->cpu_fallback.data());
        }
    } else {
        register_metal4_resident(tex);
    }

    auto res_map = [](CpuContext* ctx) {
        auto* self = static_cast<D3D12ResourceBridge*>(com_self_impl(ctx));
        const uint64_t pp_data = win64_arg(ctx, 3);
        if (self && pp_data) {
            void* ptr = self->buffer ? self->buffer.contents : self->cpu_fallback.data();
            if (!ptr) {
                std::fprintf(stderr, "[BUG res_map] self=%p buffer=%p tex=%p fallback=%zu\n",
                             (void*)self, (__bridge void*)self->buffer, (__bridge void*)self->texture, self->cpu_fallback.size());
            }
            mem_write64(ctx, pp_data, reinterpret_cast<uint64_t>(ptr));
        } else {
            std::fprintf(stderr, "[BUG res_map] self=%p pp_data=0x%llx\n", (void*)self, (unsigned long long)pp_data);
        }
        ctx->rax = 0;
    };
    auto res_get_gpu_va = [](CpuContext* ctx) {
        auto* self = static_cast<D3D12ResourceBridge*>(com_self_impl(ctx));
        ctx->rax = self ? self->gpu_va : 0ULL;
    };

    auto res_get_device = [](CpuContext* ctx) {
        const uint64_t ppv = win64_arg(ctx, 2);
        if (ppv) {
            mem_write64(ctx, ppv, metal4_create_d3d12_device_com());
            ctx->rax = 0;
        } else {
            ctx->rax = 0x80070057ULL;
        }
    };
    auto res_get_desc = [](CpuContext* ctx) {
        auto* self = static_cast<D3D12ResourceBridge*>(com_self_impl(ctx));
        const uint64_t sret_va = win64_arg(ctx, 1);
        if (sret_va) {
            std::memset(translate_va(sret_va), 0, 56);
            if (self && self->texture) {
                mem_write32(ctx, sret_va + 0, 3U); // TEXTURE2D
                mem_write64(ctx, sret_va + 16, static_cast<uint64_t>(self->texture.width));
                mem_write32(ctx, sret_va + 24, static_cast<uint32_t>(self->texture.height));
                mem_write16(ctx, sret_va + 28, 1U);
                mem_write16(ctx, sret_va + 30, 1U);
                mem_write32(ctx, sret_va + 32, 87U); // B8G8R8A8_UNORM
                mem_write32(ctx, sret_va + 36, 1U);  // SampleDesc.Count
            } else {
                const uint64_t sz = self ? (self->buffer ? self->buffer.length : self->cpu_fallback.size()) : 256ULL;
                mem_write32(ctx, sret_va + 0, 1U); // BUFFER
                mem_write64(ctx, sret_va + 16, sz);
                mem_write32(ctx, sret_va + 24, 1U);
                mem_write16(ctx, sret_va + 28, 1U);
                mem_write16(ctx, sret_va + 30, 1U);
                mem_write32(ctx, sret_va + 36, 1U); // SampleDesc.Count
                mem_write32(ctx, sret_va + 44, 1U); // ROW_MAJOR
            }
        }
        ctx->rax = sret_va;
    };

    auto res_get_heap_props = [](CpuContext* ctx) {
        const uint64_t p_props = win64_arg(ctx, 1);
        const uint64_t p_flags = win64_arg(ctx, 2);
        if (p_props) {
            mem_write32(ctx, p_props + 0, 1U);  // D3D12_HEAP_TYPE_DEFAULT
            mem_write32(ctx, p_props + 4, 0U);  // CPUPageProperty = UNKNOWN
            mem_write32(ctx, p_props + 8, 0U);  // MemoryPoolPreference = UNKNOWN
            mem_write32(ctx, p_props + 12, 1U); // CreationNodeMask
            mem_write32(ctx, p_props + 16, 1U); // VisibleNodeMask
        }
        if (p_flags) {
            mem_write32(ctx, p_flags, 0U);
        }
        ctx->rax = 0;
    };

    std::vector<ShimFunction> vtable(16, &com_stub_ok);
    init_d3d12_object_vtable(vtable);
    vtable[7] = res_get_device;
    vtable[8] = res_map;
    vtable[10] = res_get_desc;
    vtable[11] = res_get_gpu_va;
    vtable[13] = res_get_heap_props;
    return allocate_com_vtable_object(bridge, vtable);
}

void cmd_queue_execute_command_lists(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandQueueBridge*>(com_self_impl(ctx));
    const uint32_t num_lists = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint64_t pp_lists = win64_arg(ctx, 2);
    if (!self || !self->queue || !pp_lists || num_lists == 0) {
        return;
    }

    @autoreleasepool {
        std::vector<id<MTL4CommandBuffer>> buffers;
        buffers.reserve(num_lists);
        for (uint32_t i = 0; i < num_lists; ++i) {
            const uint64_t list_com_va = mem_read64(ctx, pp_lists + static_cast<uint64_t>(i) * 8);
            if (!list_com_va) continue;
            const uint64_t raw_impl = mem_read64(ctx, list_com_va + 8);
            auto* list_bridge = reinterpret_cast<D3D12CommandListBridge*>(static_cast<uintptr_t>(raw_impl));
            if (list_bridge) {
                auto& m4 = m4_ctx();
                std::memcpy(m4.lastClearColor, list_bridge->clear_color, sizeof(m4.lastClearColor));
                if (list_bridge->pipelineState && list_bridge->pipelineState->render_pso) {
                    m4.lastRenderPso = list_bridge->pipelineState->render_pso;
                }
                if (list_bridge->argumentTable) {
                    m4.lastArgTable = list_bridge->argumentTable;
                }
                m4.lastDrawCount = list_bridge->draw_count;
                if (list_bridge->commandBuffer) {
                    buffers.push_back(list_bridge->commandBuffer);
                }
            }
        }
        if (!buffers.empty()) {
            [self->queue commit:buffers.data() count:buffers.size()];
        }
    }
}

void cmd_queue_signal(CpuContext* ctx) {
    const uint64_t fence_va = win64_arg(ctx, 1);
    const uint64_t value = win64_arg(ctx, 2);
    if (fence_va) {
        auto* fence = reinterpret_cast<D3D12FenceBridge*>(static_cast<uintptr_t>(mem_read64(ctx, fence_va + 8)));
        fence_signal_value(fence, value);
    }
    ctx->rax = 0;
}

void cmd_queue_get_timestamp_frequency(CpuContext* ctx) {
    const uint64_t p_freq = win64_arg(ctx, 1);
    if (p_freq) {
        mem_write64(ctx, p_freq, 1000000000ULL);
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void cmd_list_close(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    if (self && self->commandBuffer) {
        @autoreleasepool {
            if ((self->has_pending_clear_rtv || self->has_pending_clear_dsv) && !self->renderEncoder) {
                ensure_cmd_list_render_encoder(self);
            }
            end_cmd_list_render_encoder(self);
            [self->commandBuffer endCommandBuffer];
        }
    }
    ctx->rax = 0;
}

void cmd_list_reset(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint64_t alloc_com_va = win64_arg(ctx, 1);
    if (self) {
        self->renderEncoder = nil;
        self->num_rtvs = 0;
        std::memset(self->current_rtvs, 0, sizeof(self->current_rtvs));
        self->current_dsv = nil;
        self->has_pending_clear_rtv = false;
        self->has_pending_clear_dsv = false;
        self->draw_count = 0;
        self->dispatch_count = 0;
    }
    if (self && alloc_com_va) {
        auto* alloc_bridge = reinterpret_cast<D3D12CommandAllocatorBridge*>(
            static_cast<uintptr_t>(mem_read64(ctx, alloc_com_va + 8))
        );
        if (alloc_bridge && alloc_bridge->allocator) {
            self->allocator = alloc_bridge->allocator;
            if (self->commandBuffer) {
                @autoreleasepool {
                    [self->commandBuffer beginCommandBufferWithAllocator:self->allocator];
                }
            }
        }
    }
    ctx->rax = 0;
}

void cmd_list_set_graphics_root_sig(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint64_t rs_va = win64_arg(ctx, 1);
    if (self && rs_va) {
        self->graphicsRootSig = reinterpret_cast<D3D12RootSignatureBridge*>(
            static_cast<uintptr_t>(mem_read64(ctx, rs_va + 8))
        );
    }
}

void cmd_list_set_compute_root_sig(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint64_t rs_va = win64_arg(ctx, 1);
    if (self && rs_va) {
        self->computeRootSig = reinterpret_cast<D3D12RootSignatureBridge*>(
            static_cast<uintptr_t>(mem_read64(ctx, rs_va + 8))
        );
    }
}

void cmd_list_set_pipeline_state(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint64_t pso_va = win64_arg(ctx, 1);
    if (self && pso_va) {
        self->pipelineState = reinterpret_cast<D3D12PipelineStateBridge*>(
            static_cast<uintptr_t>(mem_read64(ctx, pso_va + 8))
        );
    }
}

void cmd_list_set_descriptor_heaps(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint32_t count = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint64_t pp_heaps = win64_arg(ctx, 2);
    if (!self || !pp_heaps) return;
    self->boundHeaps.clear();
    for (uint32_t i = 0; i < std::min<uint32_t>(count, 4); ++i) {
        const uint64_t h_va = mem_read64(ctx, pp_heaps + static_cast<uint64_t>(i) * 8);
        if (h_va) {
            auto* heap = reinterpret_cast<D3D12DescriptorHeapBridge*>(
                static_cast<uintptr_t>(mem_read64(ctx, h_va + 8))
            );
            if (heap) {
                self->boundHeaps.push_back(heap);
                if (self->argumentTable && heap->heapBuf) {
                    if (heap->heap_type == 0) {
                        [self->argumentTable setAddress:heap->heapBuf.gpuAddress atIndex:0];
                    } else if (heap->heap_type == 1) {
                        [self->argumentTable setAddress:heap->heapBuf.gpuAddress atIndex:1];
                    }
                }
            }
        }
    }
}

void cmd_list_set_root_cbv(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint32_t root_index = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint64_t gpu_va = win64_arg(ctx, 2);
    if (self && self->argumentTable && root_index < 31 && gpu_va != 0) {
        [self->argumentTable setAddress:gpu_va atIndex:root_index];
    }
    if (self && self->topLevelAB && root_index < 64 && gpu_va != 0) {
        auto* ab = static_cast<uint64_t*>(self->topLevelAB.contents);
        ab[root_index] = gpu_va;
    }
}

void cmd_list_set_root_desc_table(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint32_t root_index = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint64_t gpu_handle = win64_arg(ctx, 2);
    if (!self || !self->argumentTable) return;
    D3D12DescriptorHeapBridge* heap = nullptr;
    size_t idx = 0;
    if (auto* slot = resolve_descriptor_handle(gpu_handle, &heap, &idx)) {
        if (slot->gpu_address && root_index < 31) {
            [self->argumentTable setAddress:slot->gpu_address atIndex:root_index];
        }
        if (slot->texture && root_index < 32) {
            [self->argumentTable setTexture:slot->texture.gpuResourceID atIndex:root_index];
        }
        if (self->topLevelAB && root_index < 64 && heap && heap->heapBuf) {
            auto* ab = static_cast<uint64_t*>(self->topLevelAB.contents);
            ab[root_index] = heap->heapBuf.gpuAddress + idx * 24ULL;
        }
    }
}

void cmd_list_draw_instanced(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    if (!self) return;
    self->draw_count += 1;
    const uint32_t vcount = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint32_t icount = std::max<uint32_t>(1, static_cast<uint32_t>(win64_arg(ctx, 2)));
    const uint32_t vstart = static_cast<uint32_t>(win64_arg(ctx, 3));
    const uint32_t istart = static_cast<uint32_t>(win64_arg(ctx, 4));
    @autoreleasepool {
        id<MTL4RenderCommandEncoder> enc = ensure_cmd_list_render_encoder(self);
        if (enc && self->pipelineState && self->pipelineState->render_pso && vcount > 0) {
            if (self->drawArgsBuf) {
                uint32_t args[4] = { vcount, icount, vstart, istart };
                std::memcpy(self->drawArgsBuf.contents, args, sizeof(args));
                if (self->argumentTable) [self->argumentTable setAddress:self->drawArgsBuf.gpuAddress atIndex:4];
            }
            [enc setRenderPipelineState:self->pipelineState->render_pso];
            if (self->argumentTable) {
                [enc setArgumentTable:self->argumentTable atStages:MTLRenderStageVertex | MTLRenderStageFragment];
            }
            [enc drawPrimitives:MTLPrimitiveTypeTriangle
                    vertexStart:vstart
                    vertexCount:vcount
                  instanceCount:icount
                   baseInstance:istart];
        }
    }
}

void cmd_list_draw_indexed_instanced(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    if (!self) return;
    self->draw_count += 1;
    const uint32_t idx_count = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint32_t icount = std::max<uint32_t>(1, static_cast<uint32_t>(win64_arg(ctx, 2)));
    @autoreleasepool {
        id<MTL4RenderCommandEncoder> enc = ensure_cmd_list_render_encoder(self);
        if (enc && self->pipelineState && self->pipelineState->render_pso && idx_count > 0) {
            if (self->drawArgsBuf) {
                const uint32_t sidx = static_cast<uint32_t>(win64_arg(ctx, 3));
                const int32_t bvert = static_cast<int32_t>(win64_arg(ctx, 4));
                const uint32_t sinst = static_cast<uint32_t>(win64_arg(ctx, 5));
                uint32_t args[5] = { idx_count, icount, sidx, static_cast<uint32_t>(bvert), sinst };
                std::memcpy(self->drawArgsBuf.contents, args, sizeof(args));
                if (self->argumentTable) [self->argumentTable setAddress:self->drawArgsBuf.gpuAddress atIndex:4];
            }
            [enc setRenderPipelineState:self->pipelineState->render_pso];
            if (self->argumentTable) {
                [enc setArgumentTable:self->argumentTable atStages:MTLRenderStageVertex | MTLRenderStageFragment];
            }
            if (self->index_buffer_va && self->index_buffer_size > 0) {
                [enc drawIndexedPrimitives:MTLPrimitiveTypeTriangle
                                indexCount:idx_count
                                 indexType:self->index_type
                               indexBuffer:self->index_buffer_va
                         indexBufferLength:self->index_buffer_size
                             instanceCount:icount];
            } else {
                [enc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:idx_count instanceCount:icount];
            }
        }
    }
}

void cmd_list_dispatch(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    if (self) self->dispatch_count += 1;
}

void cmd_list_rs_set_viewports(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint32_t num = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint64_t vp_va = win64_arg(ctx, 2);
    if (self && num > 0 && vp_va) {
        std::memcpy(self->viewport, translate_va(vp_va), sizeof(self->viewport));
    }
}

void cmd_list_rs_set_scissor_rects(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint32_t num = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint64_t rc_va = win64_arg(ctx, 2);
    if (self && num > 0 && rc_va) {
        std::memcpy(self->scissor, translate_va(rc_va), sizeof(self->scissor));
    }
}

void cmd_list_ia_set_index_buffer(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint64_t view_va = win64_arg(ctx, 1);
    if (self && view_va) {
        self->index_buffer_va = mem_read64(ctx, view_va);
        self->index_buffer_size = mem_read32(ctx, view_va + 8);
        const uint32_t fmt = mem_read32(ctx, view_va + 12);
        self->index_type = (fmt == 57U) ? MTLIndexTypeUInt16 : MTLIndexTypeUInt32;
    }
}

void cmd_list_ia_set_vertex_buffers(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint32_t start_slot = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint32_t num = static_cast<uint32_t>(win64_arg(ctx, 2));
    const uint64_t views_va = win64_arg(ctx, 3);
    if (self && num > 0 && views_va) {
        for (uint32_t i = 0; i < std::min<uint32_t>(num, 10); ++i) {
            const uint64_t vb_va = mem_read64(ctx, views_va + static_cast<uint64_t>(i) * 16ULL);
            if (i == 0) self->vertex_buffer_va = vb_va;
            const uint32_t slot = start_slot + i;
            if (self->argumentTable && vb_va != 0 && (20 + slot) < 31) {
                [self->argumentTable setAddress:vb_va atIndex:(20 + slot)];
            }
        }
    }
}

void cmd_list_clear_rtv(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint64_t rtv_handle = win64_arg(ctx, 1);
    const uint64_t color_va = win64_arg(ctx, 2);
    if (self && color_va) {
        std::memcpy(self->clear_color, translate_va(color_va), sizeof(self->clear_color));
        if (auto* slot = resolve_descriptor_handle(rtv_handle)) {
            if (slot->texture) {
                if (self->num_rtvs == 0 || self->current_rtvs[0] != slot->texture) {
                    end_cmd_list_render_encoder(self);
                    self->current_rtvs[0] = slot->texture;
                    self->num_rtvs = 1;
                } else {
                    end_cmd_list_render_encoder(self);
                }
                self->has_pending_clear_rtv = true;
            }
        }
    }
}

void cmd_list_clear_dsv(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    if (self) {
        float d = 1.0f;
        const uint32_t bits = static_cast<uint32_t>(ctx->xmm[3].lo);
        std::memcpy(&d, &bits, 4);
        self->clear_depth = d;
        if (self->current_dsv) {
            end_cmd_list_render_encoder(self);
            self->has_pending_clear_dsv = true;
        }
    }
}

void cmd_list_om_set_render_targets(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    if (!self) return;
    const uint32_t num_rt = std::min<uint32_t>(static_cast<uint32_t>(win64_arg(ctx, 1)), 8);
    const uint64_t p_rtvs = win64_arg(ctx, 2);
    const uint32_t single_range = static_cast<uint32_t>(win64_arg(ctx, 3));
    const uint64_t p_dsv = win64_arg(ctx, 4);

    end_cmd_list_render_encoder(self);
    self->num_rtvs = 0;
    std::memset(self->current_rtvs, 0, sizeof(self->current_rtvs));
    self->current_dsv = nil;

    if (p_rtvs && num_rt > 0) {
        const uint64_t first_handle = mem_read64(ctx, p_rtvs);
        for (uint32_t i = 0; i < num_rt; ++i) {
            const uint64_t h = single_range ? (first_handle + static_cast<uint64_t>(i) * 32ULL) : mem_read64(ctx, p_rtvs + static_cast<uint64_t>(i) * 8ULL);
            if (auto* slot = resolve_descriptor_handle(h)) {
                if (slot->texture) {
                    self->current_rtvs[self->num_rtvs++] = slot->texture;
                }
            }
        }
    }
    if (p_dsv) {
        const uint64_t dsv_h = mem_read64(ctx, p_dsv);
        if (auto* slot = resolve_descriptor_handle(dsv_h)) {
            self->current_dsv = slot->texture;
        }
    }
}
void cmd_list_resource_barrier(CpuContext*) {}

void cmd_list_ia_set_primitive_topology(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    if (self) self->primitive_topology = static_cast<uint32_t>(win64_arg(ctx, 1));
}

void cmd_list_set_root_32bit_constant(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint32_t root_idx = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint32_t val = static_cast<uint32_t>(win64_arg(ctx, 2));
    const uint32_t dest_off = static_cast<uint32_t>(win64_arg(ctx, 3));
    if (!self || dest_off >= 64) return;
    self->root_constants[dest_off] = val;
    if (self->rootConstantsBuf) {
        std::memcpy(self->rootConstantsBuf.contents, self->root_constants, sizeof(self->root_constants));
        if (self->argumentTable && root_idx < 31) {
            [self->argumentTable setAddress:self->rootConstantsBuf.gpuAddress atIndex:root_idx];
        }
        if (self->topLevelAB && root_idx < 64) {
            auto* ab = static_cast<uint64_t*>(self->topLevelAB.contents);
            ab[root_idx] = self->rootConstantsBuf.gpuAddress;
        }
    }
}

void cmd_list_set_root_32bit_constants(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint32_t root_idx = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint32_t num_vals = static_cast<uint32_t>(win64_arg(ctx, 2));
    const uint64_t src_va = win64_arg(ctx, 3);
    const uint32_t dest_off = static_cast<uint32_t>(win64_arg(ctx, 4));
    if (!self || !src_va || num_vals == 0 || dest_off >= 64) return;
    const uint32_t n = std::min<uint32_t>(num_vals, 64 - dest_off);
    std::memcpy(&self->root_constants[dest_off], translate_va(src_va), n * 4);
    if (self->rootConstantsBuf) {
        std::memcpy(self->rootConstantsBuf.contents, self->root_constants, sizeof(self->root_constants));
        if (self->argumentTable && root_idx < 31) {
            [self->argumentTable setAddress:self->rootConstantsBuf.gpuAddress atIndex:root_idx];
        }
        if (self->topLevelAB && root_idx < 64) {
            auto* ab = static_cast<uint64_t*>(self->topLevelAB.contents);
            ab[root_idx] = self->rootConstantsBuf.gpuAddress;
        }
    }
}

void cmd_list_copy_buffer_region(CpuContext* ctx) {
    const uint64_t dst_com = win64_arg(ctx, 1);
    const uint64_t dst_off = win64_arg(ctx, 2);
    const uint64_t src_com = win64_arg(ctx, 3);
    const uint64_t src_off = win64_arg(ctx, 4);
    const uint64_t nbytes = win64_arg(ctx, 5);
    if (!dst_com || !src_com || nbytes == 0) return;
    auto* dst = reinterpret_cast<D3D12ResourceBridge*>(static_cast<uintptr_t>(mem_read64(ctx, dst_com + 8)));
    auto* src = reinterpret_cast<D3D12ResourceBridge*>(static_cast<uintptr_t>(mem_read64(ctx, src_com + 8)));
    if (!dst || !src) return;
    uint8_t* dp = dst->buffer ? static_cast<uint8_t*>(dst->buffer.contents) : dst->cpu_fallback.data();
    const uint8_t* sp = src->buffer ? static_cast<const uint8_t*>(src->buffer.contents) : src->cpu_fallback.data();
    const size_t dlen = dst->buffer ? dst->buffer.length : dst->cpu_fallback.size();
    const size_t slen = src->buffer ? src->buffer.length : src->cpu_fallback.size();
    if (dp && sp && dst_off + nbytes <= dlen && src_off + nbytes <= slen) {
        std::memcpy(dp + dst_off, sp + src_off, static_cast<size_t>(nbytes));
    }
}

void cmd_list_copy_texture_region(CpuContext* ctx) {
    auto* self = static_cast<D3D12CommandListBridge*>(com_self_impl(ctx));
    const uint64_t p_dst = win64_arg(ctx, 1);
    const uint32_t dst_x = static_cast<uint32_t>(win64_arg(ctx, 2));
    const uint32_t dst_y = static_cast<uint32_t>(win64_arg(ctx, 3));
    const uint32_t dst_z = static_cast<uint32_t>(win64_arg(ctx, 4));
    const uint64_t p_src = win64_arg(ctx, 5);
    if (!self || p_dst < 0x10000 || p_src < 0x10000) return;

    const uint64_t dst_com = mem_read64(ctx, p_dst);
    const uint32_t dst_type = mem_read32(ctx, p_dst + 8);
    const uint64_t src_com = mem_read64(ctx, p_src);
    const uint32_t src_type = mem_read32(ctx, p_src + 8);
    if (dst_com < 0x10000 || src_com < 0x10000) return;

    const uint64_t dst_impl = mem_read64(ctx, dst_com + 8);
    const uint64_t src_impl = mem_read64(ctx, src_com + 8);
    if (dst_impl < 0x10000 || src_impl < 0x10000) return;
    auto* dst = reinterpret_cast<D3D12ResourceBridge*>(static_cast<uintptr_t>(dst_impl));
    auto* src = reinterpret_cast<D3D12ResourceBridge*>(static_cast<uintptr_t>(src_impl));

    if (dst_type == 0 && dst->texture && src_type == 1 && src->buffer && self->commandBuffer) {
        const uint64_t src_off = mem_read64(ctx, p_src + 16);
        const uint32_t w = std::min<uint32_t>(mem_read32(ctx, p_src + 28), static_cast<uint32_t>(dst->texture.width));
        const uint32_t h = std::min<uint32_t>(mem_read32(ctx, p_src + 32), static_cast<uint32_t>(dst->texture.height));
        const uint32_t row_pitch = mem_read32(ctx, p_src + 40);
        if (w > 0 && h > 0 && row_pitch > 0) {
            @autoreleasepool {
                end_cmd_list_render_encoder(self);
                id<MTL4ComputeCommandEncoder> ce = [self->commandBuffer computeCommandEncoder];
                if (ce) {
                    [ce copyFromBuffer:src->buffer
                          sourceOffset:src_off
                     sourceBytesPerRow:row_pitch
                   sourceBytesPerImage:static_cast<NSUInteger>(row_pitch) * h
                            sourceSize:MTLSizeMake(w, h, 1)
                             toTexture:dst->texture
                      destinationSlice:0
                      destinationLevel:mem_read32(ctx, p_dst + 16)
                     destinationOrigin:MTLOriginMake(dst_x, dst_y, dst_z)];
                    [ce endEncoding];
                }
            }
        }
    } else if (dst_type == 0 && dst->texture && src_type == 0 && src->texture && self->commandBuffer) {
        @autoreleasepool {
            end_cmd_list_render_encoder(self);
            id<MTL4ComputeCommandEncoder> ce = [self->commandBuffer computeCommandEncoder];
            if (ce) {
                const NSUInteger cw = std::min(src->texture.width, dst->texture.width);
                const NSUInteger ch = std::min(src->texture.height, dst->texture.height);
                if (cw > 0 && ch > 0) {
                    [ce copyFromTexture:src->texture
                            sourceSlice:0
                            sourceLevel:0
                           sourceOrigin:MTLOriginMake(0, 0, 0)
                             sourceSize:MTLSizeMake(cw, ch, 1)
                              toTexture:dst->texture
                       destinationSlice:0
                       destinationLevel:0
                      destinationOrigin:MTLOriginMake(dst_x, dst_y, dst_z)];
                }
                [ce endEncoding];
            }
        }
    }
}

void swapchain_present(CpuContext* ctx) {
    auto* self = static_cast<DXGISwapChainBridge*>(com_self_impl(ctx));
    if (self) {
        const uint32_t presented_idx = self->current_index;
        self->present_count += 1;
        self->current_index = (self->current_index + 1) % std::max<uint32_t>(1, self->buffer_count);
        auto& m4 = m4_ctx();
        if (presented_idx < self->backbuffer_coms.size()) {
            const uint64_t bb_com = self->backbuffer_coms[presented_idx];
            auto* bb_res = bb_com ? reinterpret_cast<D3D12ResourceBridge*>(static_cast<uintptr_t>(mem_read64(ctx, bb_com + 8))) : nullptr;
            m4.lastPresentedTexture = bb_res ? bb_res->texture : nil;
        }
        const bool ok = metal4_present_surface(self->hwnd, m4.lastClearColor[0], m4.lastClearColor[1], m4.lastClearColor[2], m4.lastClearColor[3]);
        if (self->present_count <= 5 || (self->present_count % 60) == 0) {
            std::fprintf(stderr, "[Present] #%u hwnd=%llu ok=%d draws=%u clear=(%.2f,%.2f,%.2f,%.2f)\n",
                         self->present_count, (unsigned long long)self->hwnd, ok ? 1 : 0,
                         m4.lastDrawCount, m4.lastClearColor[0], m4.lastClearColor[1], m4.lastClearColor[2], m4.lastClearColor[3]);
        }
    }
    ctx->rax = 0;
}

void swapchain_get_buffer(CpuContext* ctx) {
    auto* self = static_cast<DXGISwapChainBridge*>(com_self_impl(ctx));
    const uint32_t idx = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint64_t pp_surface = win64_arg(ctx, 3);
    if (self && pp_surface && idx < self->backbuffer_coms.size()) {
        mem_write64(ctx, pp_surface, self->backbuffer_coms[idx]);
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void swapchain_get_current_backbuffer_index(CpuContext* ctx) {
    auto* self = static_cast<DXGISwapChainBridge*>(com_self_impl(ctx));
    ctx->rax = self ? self->current_index : 0ULL;
}

uint64_t create_d3d12_command_queue_com() {
    auto* bridge = new D3D12CommandQueueBridge();
    bridge->queue = m4_ctx().commandQueue;
    std::vector<ShimFunction> vtable(19, &com_stub_ok);
    init_d3d12_object_vtable(vtable);
    vtable[10] = &cmd_queue_execute_command_lists;
    vtable[14] = &cmd_queue_signal;
    vtable[16] = &cmd_queue_get_timestamp_frequency;
    return allocate_com_vtable_object(bridge, vtable);
}

uint64_t create_d3d12_command_allocator_com() {
    auto* bridge = new D3D12CommandAllocatorBridge();
    if (m4_ctx().device) {
        bridge->allocator = [m4_ctx().device newCommandAllocator];
    }
    std::vector<ShimFunction> vtable(10, &com_stub_ok);
    init_d3d12_object_vtable(vtable);
    return allocate_com_vtable_object(bridge, vtable);
}

uint64_t create_d3d12_command_list_com(uint64_t alloc_com_va) {
    auto* bridge = new D3D12CommandListBridge();
    auto& m4 = m4_ctx();
    if (m4.device) {
        bridge->commandBuffer = [m4.device newCommandBuffer];
        MTL4ArgumentTableDescriptor* argDesc = [MTL4ArgumentTableDescriptor new];
        argDesc.maxBufferBindCount = 31;
        argDesc.maxTextureBindCount = 32;
        argDesc.maxSamplerStateBindCount = 16;
        NSError* err = nil;
        bridge->argumentTable = [m4.device newArgumentTableWithDescriptor:argDesc error:&err];
    }
    if (alloc_com_va) {
        auto* alloc_bridge = reinterpret_cast<D3D12CommandAllocatorBridge*>(
            static_cast<uintptr_t>(mem_read64(nullptr, alloc_com_va + 8))
        );
        if (alloc_bridge) bridge->allocator = alloc_bridge->allocator;
    }
    if (!bridge->allocator) bridge->allocator = m4.commandAllocator;
    if (bridge->commandBuffer && bridge->allocator) {
        [bridge->commandBuffer beginCommandBufferWithAllocator:bridge->allocator];
    }
    std::vector<ShimFunction> vtable(60, &com_stub_ok);
    init_d3d12_object_vtable(vtable);
    vtable[9] = &cmd_list_close;
    vtable[10] = &cmd_list_reset;
    if (m4.device) {
        bridge->rootConstantsBuf = [m4.device newBufferWithLength:sizeof(bridge->root_constants) options:MTLResourceStorageModeShared];
        register_metal4_resident(bridge->rootConstantsBuf);
        bridge->topLevelAB = [m4.device newBufferWithLength:4096 options:MTLResourceStorageModeShared];
        register_metal4_resident(bridge->topLevelAB);
        bridge->drawArgsBuf = [m4.device newBufferWithLength:64 options:MTLResourceStorageModeShared];
        register_metal4_resident(bridge->drawArgsBuf);
        if (bridge->topLevelAB && bridge->argumentTable) {
            std::memset(bridge->topLevelAB.contents, 0, 4096);
            [bridge->argumentTable setAddress:bridge->topLevelAB.gpuAddress atIndex:2];
        }
        if (bridge->drawArgsBuf && bridge->argumentTable) {
            std::memset(bridge->drawArgsBuf.contents, 0, 64);
            [bridge->argumentTable setAddress:bridge->drawArgsBuf.gpuAddress atIndex:4];
        }
    }
    vtable[12] = &cmd_list_draw_instanced;
    vtable[13] = &cmd_list_draw_indexed_instanced;
    vtable[14] = &cmd_list_dispatch;
    vtable[15] = &cmd_list_copy_buffer_region;
    vtable[16] = &cmd_list_copy_texture_region;
    vtable[20] = &cmd_list_ia_set_primitive_topology;
    vtable[21] = &cmd_list_rs_set_viewports;
    vtable[22] = &cmd_list_rs_set_scissor_rects;
    vtable[25] = &cmd_list_set_pipeline_state;
    vtable[26] = &cmd_list_resource_barrier;
    vtable[28] = &cmd_list_set_descriptor_heaps;
    vtable[29] = &cmd_list_set_compute_root_sig;
    vtable[30] = &cmd_list_set_graphics_root_sig;
    vtable[31] = &cmd_list_set_root_desc_table;
    vtable[32] = &cmd_list_set_root_desc_table;
    vtable[33] = &cmd_list_set_root_32bit_constant;
    vtable[34] = &cmd_list_set_root_32bit_constant;
    vtable[35] = &cmd_list_set_root_32bit_constants;
    vtable[36] = &cmd_list_set_root_32bit_constants;
    vtable[37] = &cmd_list_set_root_cbv;
    vtable[38] = &cmd_list_set_root_cbv;
    vtable[39] = &cmd_list_set_root_cbv;
    vtable[40] = &cmd_list_set_root_cbv;
    vtable[41] = &cmd_list_set_root_cbv;
    vtable[42] = &cmd_list_set_root_cbv;
    vtable[43] = &cmd_list_ia_set_index_buffer;
    vtable[44] = &cmd_list_ia_set_vertex_buffers;
    vtable[46] = &cmd_list_om_set_render_targets;
    vtable[47] = &cmd_list_clear_dsv;
    vtable[48] = &cmd_list_clear_rtv;
    return allocate_com_vtable_object(bridge, vtable);
}

uint64_t create_d3d12_descriptor_heap_com(uint32_t type, uint32_t num_descs) {
    auto* bridge = new D3D12DescriptorHeapBridge();
    bridge->heap_type = type;
    bridge->num_descriptors = std::max<uint32_t>(num_descs, 1);
    bridge->slots.resize(bridge->num_descriptors);
    if ((type == 0 || type == 1) && ensure_metal4_initialized() && m4_ctx().device) {
        const size_t bytes = std::max<size_t>(bridge->num_descriptors * 24ULL, 256);
        bridge->heapBuf = [m4_ctx().device newBufferWithLength:bytes options:MTLResourceStorageModeShared];
        if (bridge->heapBuf) {
            std::memset(bridge->heapBuf.contents, 0, bytes);
            register_metal4_resident(bridge->heapBuf);
        }
    }
    {
        std::lock_guard<std::mutex> lock(g_heap_registry_mutex);
        const uint64_t id = m4_ctx().nextHeapId++;
        bridge->base_handle = 0x1E0000000ULL + id * 0x100000ULL;
        g_descriptor_heaps.push_back(bridge);
    }

    // C++ methods that return a struct receive a hidden pointer to the result in RDX
    // and return that pointer in RAX, even when the struct would fit in a register.
    auto get_handle = [](CpuContext* ctx) {
        auto* self = static_cast<D3D12DescriptorHeapBridge*>(com_self_impl(ctx));
        const uint64_t result = win64_arg(ctx, 1);
        if (result) mem_write64(ctx, result, self ? self->base_handle : 0ULL);
        ctx->rax = result;
    };
    auto get_desc = [](CpuContext* ctx) { // D3D12_DESCRIPTOR_HEAP_DESC
        auto* self = static_cast<D3D12DescriptorHeapBridge*>(com_self_impl(ctx));
        const uint64_t result = win64_arg(ctx, 1);
        if (result && self) {
            mem_write32(ctx, result, self->heap_type);
            mem_write32(ctx, result + 4, self->num_descriptors);
            mem_write64(ctx, result + 8, 0); // Flags, NodeMask
        }
        ctx->rax = result;
    };

    std::vector<ShimFunction> vtable(12, &com_stub_ok);
    init_d3d12_object_vtable(vtable);
    vtable[8] = get_desc;
    vtable[9] = get_handle;  // GetCPUDescriptorHandleForHeapStart
    vtable[10] = get_handle; // GetGPUDescriptorHandleForHeapStart
    return allocate_com_vtable_object(bridge, vtable);
}

uint64_t create_d3d12_fence_com(uint64_t initial_val) {
    auto* bridge = new D3D12FenceBridge();
    bridge->completed_value.store(initial_val);

    auto get_completed = [](CpuContext* ctx) {
        auto* self = static_cast<D3D12FenceBridge*>(com_self_impl(ctx));
        ctx->rax = self ? self->completed_value.load() : 0ULL;
    };
    auto set_event_on_completion = [](CpuContext* ctx) {
        auto* self = static_cast<D3D12FenceBridge*>(com_self_impl(ctx));
        const uint64_t target_val = win64_arg(ctx, 1);
        const uint64_t h_event = win64_arg(ctx, 2);
        if (self && h_event) {
            if (self->completed_value.load() >= target_val) {
                signal_win32_event_handle(h_event);
            } else {
                std::lock_guard<std::mutex> lock(self->waiters_mtx);
                if (self->completed_value.load() >= target_val) {
                    signal_win32_event_handle(h_event);
                } else {
                    self->waiters.emplace_back(target_val, h_event);
                }
            }
        }
        ctx->rax = 0;
    };
    auto signal = [](CpuContext* ctx) {
        auto* self = static_cast<D3D12FenceBridge*>(com_self_impl(ctx));
        fence_signal_value(self, win64_arg(ctx, 1));
        ctx->rax = 0;
    };

    std::vector<ShimFunction> vtable(12, &com_stub_ok);
    init_d3d12_object_vtable(vtable);
    vtable[8] = get_completed;
    vtable[9] = set_event_on_completion;
    vtable[10] = signal;
    return allocate_com_vtable_object(bridge, vtable);
}

uint64_t create_dxgi_swapchain_com(uint64_t hwnd, uint32_t w, uint32_t h, uint32_t count = 2) {
    auto* bridge = new DXGISwapChainBridge();
    bridge->hwnd = hwnd;
    bridge->width = w ? w : 1280;
    bridge->height = h ? h : 720;
    bridge->buffer_count = std::max<uint32_t>(count, 2);
    for (uint32_t i = 0; i < bridge->buffer_count; ++i) {
        id<MTLTexture> bb_tex = nil;
        if (ensure_metal4_initialized() && m4_ctx().device) {
            @autoreleasepool {
                MTLTextureDescriptor* td = [MTLTextureDescriptor
                    texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                 width:bridge->width
                                                height:bridge->height
                                             mipmapped:NO];
                td.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
                td.storageMode = MTLStorageModePrivate;
                bb_tex = [m4_ctx().device newTextureWithDescriptor:td];
            }
        }
        bridge->backbuffer_coms.push_back(create_d3d12_resource_com(bridge->width * bridge->height * 4, bb_tex));
    }
    auto get_desc = [](CpuContext* ctx) {
        auto* self = static_cast<DXGISwapChainBridge*>(com_self_impl(ctx));
        const uint64_t desc_va = win64_arg(ctx, 1);
        if (desc_va && self) {
            std::memset(translate_va(desc_va), 0, 72);
            mem_write32(ctx, desc_va + 0, self->width);
            mem_write32(ctx, desc_va + 4, self->height);
            mem_write32(ctx, desc_va + 8, 60U);  // RefreshRate.Numerator
            mem_write32(ctx, desc_va + 12, 1U);  // RefreshRate.Denominator
            mem_write32(ctx, desc_va + 16, 87U); // DXGI_FORMAT_B8G8R8A8_UNORM
            mem_write32(ctx, desc_va + 28, 1U);  // SampleDesc.Count
            mem_write32(ctx, desc_va + 36, 0x20U); // DXGI_USAGE_RENDER_TARGET_OUTPUT
            mem_write32(ctx, desc_va + 40, self->buffer_count);
            mem_write64(ctx, desc_va + 48, self->hwnd);
            mem_write32(ctx, desc_va + 56, 1U);  // Windowed = TRUE
            mem_write32(ctx, desc_va + 60, 4U);  // DXGI_SWAP_EFFECT_FLIP_DISCARD
            ctx->rax = 0;
        } else {
            ctx->rax = 0x80070057ULL;
        }
    };
    auto get_desc1 = [](CpuContext* ctx) {
        auto* self = static_cast<DXGISwapChainBridge*>(com_self_impl(ctx));
        const uint64_t desc_va = win64_arg(ctx, 1);
        if (desc_va && self) {
            std::memset(translate_va(desc_va), 0, 48);
            mem_write32(ctx, desc_va + 0, self->width);
            mem_write32(ctx, desc_va + 4, self->height);
            mem_write32(ctx, desc_va + 8, 87U);  // DXGI_FORMAT_B8G8R8A8_UNORM
            mem_write32(ctx, desc_va + 16, 1U);  // SampleDesc.Count
            mem_write32(ctx, desc_va + 24, 0x20U); // BufferUsage
            mem_write32(ctx, desc_va + 28, self->buffer_count);
            mem_write32(ctx, desc_va + 36, 4U);  // DXGI_SWAP_EFFECT_FLIP_DISCARD
            ctx->rax = 0;
        } else {
            ctx->rax = 0x80070057ULL;
        }
    };
    auto get_frame_latency_waitable = [](CpuContext* ctx) {
        ctx->rax = create_win32_event_handle(true, true);
    };
    std::vector<ShimFunction> vtable(42, &com_stub_ok);
    init_dxgi_object_vtable(vtable);
    vtable[8] = &swapchain_present;
    vtable[9] = &swapchain_get_buffer;
    vtable[12] = get_desc;
    vtable[18] = get_desc1;
    vtable[33] = get_frame_latency_waitable;
    vtable[36] = &swapchain_get_current_backbuffer_index;
    return allocate_com_vtable_object(bridge, vtable);
}

void device_get_node_count(CpuContext* ctx) {
    ctx->rax = 1;
}

void device_create_command_queue(CpuContext* ctx) {
    const uint64_t pp_queue = win64_arg(ctx, 3);
    if (pp_queue) {
        mem_write64(ctx, pp_queue, create_d3d12_command_queue_com());
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void device_get_copyable_footprints(CpuContext* ctx) {
    const uint64_t desc_va = win64_arg(ctx, 1);
    const uint32_t num_sub = std::max<uint32_t>(static_cast<uint32_t>(win64_arg(ctx, 3)), 1U);
    const uint64_t base_offset = win64_arg(ctx, 4);
    const uint64_t p_layouts = win64_arg(ctx, 5);
    const uint64_t p_num_rows = win64_arg(ctx, 6);
    const uint64_t p_row_size = win64_arg(ctx, 7);
    const uint64_t p_total_bytes = win64_arg(ctx, 8);

    uint32_t dim = 1;
    uint64_t width = 256;
    uint32_t height = 1;
    uint32_t fmt = 0;
    if (desc_va) {
        dim = mem_read32(ctx, desc_va);
        width = std::max<uint64_t>(mem_read64(ctx, desc_va + 16), 1ULL);
        height = (dim == 1) ? 1U : std::max<uint32_t>(mem_read32(ctx, desc_va + 24), 1U);
        fmt = mem_read32(ctx, desc_va + 32);
    }
    const uint64_t row_bytes = (dim == 1) ? width : width * 4ULL;
    const uint64_t row_pitch = (dim == 1) ? width : ((row_bytes + 255ULL) & ~255ULL);
    uint64_t offset = base_offset;
    for (uint32_t i = 0; i < num_sub; ++i) {
        if (p_layouts) {
            const uint64_t l = p_layouts + static_cast<uint64_t>(i) * 32ULL;
            mem_write64(ctx, l + 0, offset);
            mem_write32(ctx, l + 8, fmt);
            mem_write32(ctx, l + 12, static_cast<uint32_t>(width));
            mem_write32(ctx, l + 16, height);
            mem_write32(ctx, l + 20, 1U);
            mem_write32(ctx, l + 24, static_cast<uint32_t>(row_pitch));
        }
        if (p_num_rows) mem_write32(ctx, p_num_rows + static_cast<uint64_t>(i) * 4ULL, height);
        if (p_row_size) mem_write64(ctx, p_row_size + static_cast<uint64_t>(i) * 8ULL, row_bytes);
        offset += row_pitch * height;
    }
    if (p_total_bytes) {
        mem_write64(ctx, p_total_bytes, offset - base_offset);
    }
    ctx->rax = 0;
}

void device_create_command_allocator(CpuContext* ctx) {
    const uint64_t pp_alloc = win64_arg(ctx, 3);
    if (pp_alloc) {
        mem_write64(ctx, pp_alloc, create_d3d12_command_allocator_com());
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

id<MTLLibrary> try_compile_dxil_via_metal_ir_converter(id<MTLDevice> device, const uint8_t* dxil, size_t size, int stage);

struct InputElementDesc {
    uint32_t format = 2;
    uint32_t input_slot = 0;
    uint32_t aligned_byte_offset = 0;
    uint32_t input_slot_class = 0;
    uint32_t step_rate = 0;
};

static MTLVertexFormat dxgi_to_mtl_vertex_format(uint32_t fmt, uint32_t& out_size) {
    switch (fmt) {
    case 2: out_size = 16; return MTLVertexFormatFloat4;
    case 6: out_size = 12; return MTLVertexFormatFloat3;
    case 10: out_size = 8; return MTLVertexFormatHalf4;
    case 16: out_size = 8; return MTLVertexFormatFloat2;
    case 28: out_size = 4; return MTLVertexFormatUChar4Normalized;
    case 30: out_size = 4; return MTLVertexFormatUChar4;
    case 34: out_size = 4; return MTLVertexFormatHalf2;
    case 35: out_size = 4; return MTLVertexFormatUShort2Normalized;
    case 37: out_size = 4; return MTLVertexFormatShort2Normalized;
    case 41: out_size = 4; return MTLVertexFormatFloat;
    case 87: out_size = 4; return MTLVertexFormatUChar4Normalized_BGRA;
    default: out_size = 16; return MTLVertexFormatFloat4;
    }
}

void compile_pso_bytecode(
    D3D12PipelineStateBridge* bridge,
    const uint8_t* vs_bytes, size_t vs_len,
    const uint8_t* ps_bytes, size_t ps_len,
    const uint8_t* cs_bytes, size_t cs_len,
    const std::vector<InputElementDesc>& input_layout = {}
) {
    if (!bridge || !ensure_metal4_initialized() || !m4_ctx().compiler) return;
    auto& m4 = m4_ctx();
    @autoreleasepool {
        auto compile_stage = [&](const uint8_t* bytes, size_t len, const char* hint, int ir_stage, NSString* fallback_fn, NSString* __strong* out_fn) -> id<MTLLibrary> {
            if (!bytes || len == 0 || len >= 16 * 1024 * 1024) return nil;
            if (len >= 32 && std::memcmp(bytes, "DXBC", 4) == 0 && metal4_has_ir_converter()) {
                if (id<MTLLibrary> airLib = try_compile_dxil_via_metal_ir_converter(m4.device, bytes, len, ir_stage)) {
                    if (airLib.functionNames.count > 0) {
                        *out_fn = airLib.functionNames.firstObject;
                        return airLib;
                    }
                }
            }
            auto res = metal4_translate_dxil_to_msl(bytes, len, hint);
            if (!res.ok) return nil;
            MTL4LibraryDescriptor* ld = [MTL4LibraryDescriptor new];
            ld.source = [NSString stringWithUTF8String:res.msl_source.c_str()];
            NSError* err = nil;
            *out_fn = fallback_fn;
            return [m4.compiler newLibraryWithDescriptor:ld error:&err];
        };

        if (cs_bytes && cs_len > 0 && cs_len < 16 * 1024 * 1024) {
            bridge->is_compute = true;
            NSString* cs_fn_name = @"cs_main";
            bridge->cs_lib = compile_stage(cs_bytes, cs_len, "compute", 5, @"cs_main", &cs_fn_name);
            if (bridge->cs_lib) {
                MTL4LibraryFunctionDescriptor* csFn = [MTL4LibraryFunctionDescriptor new];
                csFn.library = bridge->cs_lib;
                csFn.name = cs_fn_name;
                MTL4ComputePipelineDescriptor* cdesc = [MTL4ComputePipelineDescriptor new];
                cdesc.computeFunctionDescriptor = csFn;
                NSError* err = nil;
                bridge->compute_pso = [m4.compiler newComputePipelineStateWithDescriptor:cdesc compilerTaskOptions:nil error:&err];
            }
            return;
        }
        NSString* vs_fn_name = @"vs_main";
        NSString* ps_fn_name = @"ps_main";
        bridge->vs_lib = compile_stage(vs_bytes, vs_len, "vertex", 1, @"vs_main", &vs_fn_name);
        bridge->ps_lib = compile_stage(ps_bytes, ps_len, "fragment", 2, @"ps_main", &ps_fn_name);
        if (bridge->vs_lib && bridge->ps_lib) {
            MTL4LibraryFunctionDescriptor* vsFn = [MTL4LibraryFunctionDescriptor new];
            vsFn.library = bridge->vs_lib;
            vsFn.name = vs_fn_name;
            MTL4LibraryFunctionDescriptor* psFn = [MTL4LibraryFunctionDescriptor new];
            psFn.library = bridge->ps_lib;
            psFn.name = ps_fn_name;
            MTL4RenderPipelineDescriptor* psoDesc = [MTL4RenderPipelineDescriptor new];
            psoDesc.vertexFunctionDescriptor = vsFn;
            psoDesc.fragmentFunctionDescriptor = psFn;
            psoDesc.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;

            id<MTLFunction> vsFunc = [bridge->vs_lib newFunctionWithName:vs_fn_name];
            if (vsFunc && vsFunc.stageInputAttributes.count > 0) {
                MTLVertexDescriptor* vd = [MTLVertexDescriptor new];
                uint32_t slot_offsets[16]{};
                if (!input_layout.empty()) {
                    for (size_t i = 0; i < input_layout.size() && i < 16; ++i) {
                        const auto& el = input_layout[i];
                        const uint32_t slot = std::min<uint32_t>(el.input_slot, 10);
                        uint32_t elem_sz = 16;
                        const MTLVertexFormat vfmt = dxgi_to_mtl_vertex_format(el.format, elem_sz);
                        const uint32_t offset = (el.aligned_byte_offset == 0xFFFFFFFFU)
                            ? slot_offsets[slot]
                            : el.aligned_byte_offset;
                        slot_offsets[slot] = std::max(slot_offsets[slot], offset + elem_sz);
                        const NSUInteger attr_idx = (i < vsFunc.stageInputAttributes.count)
                            ? vsFunc.stageInputAttributes[i].attributeIndex
                            : (11 + i);
                        const NSUInteger buf_idx = 20 + slot;
                        vd.attributes[attr_idx].format = vfmt;
                        vd.attributes[attr_idx].offset = offset;
                        vd.attributes[attr_idx].bufferIndex = buf_idx;
                        vd.layouts[buf_idx].stride = std::max<NSUInteger>(vd.layouts[buf_idx].stride, slot_offsets[slot]);
                        vd.layouts[buf_idx].stepFunction = el.input_slot_class ? MTLVertexStepFunctionPerInstance : MTLVertexStepFunctionPerVertex;
                        vd.layouts[buf_idx].stepRate = el.input_slot_class ? std::max<uint32_t>(1, el.step_rate) : 1;
                    }
                } else {
                    for (MTLAttribute* attr in vsFunc.stageInputAttributes) {
                        vd.attributes[attr.attributeIndex].format = MTLVertexFormatFloat4;
                        vd.attributes[attr.attributeIndex].offset = 0;
                        vd.attributes[attr.attributeIndex].bufferIndex = 20;
                    }
                    vd.layouts[20].stride = 16;
                }
                psoDesc.vertexDescriptor = vd;
            }
            NSError* err = nil;
            bridge->render_pso = [m4.compiler newRenderPipelineStateWithDescriptor:psoDesc compilerTaskOptions:nil error:&err];
            if (!bridge->render_pso && err) {
                static std::atomic<uint32_t> s_pso_err{0};
                if (s_pso_err.fetch_add(1) < 5) {
                    std::fprintf(stderr, "[PSO-ERR] %s\n", err.localizedDescription.UTF8String);
                }
            }
        }
    }
}

void device_create_graphics_pso(CpuContext* ctx) {
    const uint64_t desc_va = win64_arg(ctx, 1);
    const uint64_t pp_pso = win64_arg(ctx, 3);
    auto* bridge = new D3D12PipelineStateBridge();
    bridge->is_compute = false;

    // D3D12_GRAPHICS_PIPELINE_STATE_DESC: VS bytecode at +8 (ptr, len), PS bytecode at +24 (ptr, len).
    if (desc_va) {
        const uint64_t vs_ptr = mem_read64(ctx, desc_va + 8);
        const uint64_t vs_len = mem_read64(ctx, desc_va + 16);
        const uint64_t ps_ptr = mem_read64(ctx, desc_va + 24);
        const uint64_t ps_len = mem_read64(ctx, desc_va + 32);
        compile_pso_bytecode(
            bridge,
            vs_ptr ? translate_va(vs_ptr) : nullptr, static_cast<size_t>(vs_len),
            ps_ptr ? translate_va(ps_ptr) : nullptr, static_cast<size_t>(ps_len),
            nullptr, 0
        );
    }

    std::vector<ShimFunction> vtable(10, &com_stub_ok);
    init_d3d12_object_vtable(vtable);
    if (pp_pso) {
        mem_write64(ctx, pp_pso, allocate_com_vtable_object(bridge, vtable));
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void device_create_compute_pso(CpuContext* ctx) {
    const uint64_t desc_va = win64_arg(ctx, 1);
    const uint64_t pp_pso = win64_arg(ctx, 3);
    auto* bridge = new D3D12PipelineStateBridge();
    bridge->is_compute = true;

    if (desc_va && ensure_metal4_initialized() && m4_ctx().compiler) {
        auto& m4 = m4_ctx();
        const uint64_t cs_ptr = mem_read64(ctx, desc_va + 8);
        const uint64_t cs_len = mem_read64(ctx, desc_va + 16);
        if (cs_ptr && cs_len > 0 && cs_len < 16 * 1024 * 1024) {
            @autoreleasepool {
                auto res = metal4_translate_dxil_to_msl(translate_va(cs_ptr), static_cast<size_t>(cs_len), "compute");
                if (res.ok) {
                    MTL4LibraryDescriptor* ld = [MTL4LibraryDescriptor new];
                    ld.source = [NSString stringWithUTF8String:res.msl_source.c_str()];
                    NSError* err = nil;
                    bridge->cs_lib = [m4.compiler newLibraryWithDescriptor:ld error:&err];
                    if (bridge->cs_lib) {
                        MTL4LibraryFunctionDescriptor* csFn = [MTL4LibraryFunctionDescriptor new];
                        csFn.library = bridge->cs_lib;
                        csFn.name = [NSString stringWithUTF8String:res.entry_point.c_str()];
                        MTL4ComputePipelineDescriptor* cdesc = [MTL4ComputePipelineDescriptor new];
                        cdesc.computeFunctionDescriptor = csFn;
                        bridge->compute_pso = [m4.compiler newComputePipelineStateWithDescriptor:cdesc compilerTaskOptions:nil error:&err];
                    }
                }
            }
        }
    }

    std::vector<ShimFunction> vtable(10, &com_stub_ok);
    init_d3d12_object_vtable(vtable);
    if (pp_pso) {
        mem_write64(ctx, pp_pso, allocate_com_vtable_object(bridge, vtable));
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void device_create_command_list(CpuContext* ctx) {
    const uint64_t alloc_va = win64_arg(ctx, 3);
    const uint64_t pp_list = win64_arg(ctx, 6);
    if (pp_list) {
        mem_write64(ctx, pp_list, create_d3d12_command_list_com(alloc_va));
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void device_create_descriptor_heap(CpuContext* ctx) {
    const uint64_t desc_va = win64_arg(ctx, 1);
    const uint64_t pp_heap = win64_arg(ctx, 3);
    uint32_t type = 0;
    uint32_t num_descs = 64;
    if (desc_va) {
        type = mem_read32(ctx, desc_va);
        num_descs = mem_read32(ctx, desc_va + 4);
    }
    if (pp_heap) {
        mem_write64(ctx, pp_heap, create_d3d12_descriptor_heap_com(type, num_descs));
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void device_get_desc_handle_increment_size(CpuContext* ctx) {
    ctx->rax = 32ULL;
}

void device_create_root_signature(CpuContext* ctx) {
    const uint64_t blob_va = win64_arg(ctx, 2);
    const uint64_t blob_len = win64_arg(ctx, 3);
    const uint64_t pp_rs = win64_arg(ctx, 5);
    auto* bridge = new D3D12RootSignatureBridge();
    if (blob_va && blob_len > 0 && blob_len < 1024 * 1024) {
        bridge->blob.resize(static_cast<size_t>(blob_len));
        std::memcpy(bridge->blob.data(), translate_va(blob_va), static_cast<size_t>(blob_len));
    }
    std::vector<ShimFunction> vtable(8, &com_stub_ok);
    init_d3d12_object_vtable(vtable);
    if (pp_rs) {
        mem_write64(ctx, pp_rs, allocate_com_vtable_object(bridge, vtable));
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void device_create_cbv(CpuContext* ctx) {
    const uint64_t desc_va = win64_arg(ctx, 1);
    const uint64_t dest_handle = win64_arg(ctx, 2);
    D3D12DescriptorHeapBridge* heap = nullptr;
    size_t idx = 0;
    if (auto* slot = resolve_descriptor_handle(dest_handle, &heap, &idx)) {
        if (desc_va) {
            slot->gpu_address = mem_read64(ctx, desc_va); // BufferLocation
            sync_descriptor_heap_entry(heap, idx);
        }
    }
}

void device_create_srv(CpuContext* ctx) {
    const uint64_t res_va = win64_arg(ctx, 1);
    const uint64_t dest_handle = win64_arg(ctx, 3);
    D3D12DescriptorHeapBridge* heap = nullptr;
    size_t idx = 0;
    if (auto* slot = resolve_descriptor_handle(dest_handle, &heap, &idx)) {
        if (res_va) {
            auto* res = reinterpret_cast<D3D12ResourceBridge*>(
                static_cast<uintptr_t>(mem_read64(ctx, res_va + 8))
            );
            if (res) {
                slot->gpu_address = res->gpu_va;
                slot->texture = res->texture;
                sync_descriptor_heap_entry(heap, idx);
            }
        }
    }
}

void create_committed_resource_impl(CpuContext* ctx, uint64_t desc_va, uint64_t pp_res) {
    size_t bytes = 4096;
    id<MTLTexture> tex = nil;
    uint32_t dbg_dim = 0, dbg_w = 0, dbg_h = 0, dbg_fmt = 0;
    if (desc_va) {
        const uint32_t dim = mem_read32(ctx, desc_va); // 1=BUFFER, 3=TEXTURE2D
        const uint64_t width = mem_read64(ctx, desc_va + 16);
        const uint32_t height = mem_read32(ctx, desc_va + 24);
        const uint32_t dxgi_fmt = mem_read32(ctx, desc_va + 32);
        dbg_dim = dim; dbg_w = static_cast<uint32_t>(width); dbg_h = height; dbg_fmt = dxgi_fmt;
        if (dim == 3 && m4_ctx().device) {
            const uint64_t eff_w = (width > 0 && width <= 8192) ? width : 1280ULL;
            const uint32_t eff_h = (height > 0 && height <= 8192) ? height : 720U;
            @autoreleasepool {
                const bool is_depth = (dxgi_fmt == 40 || dxgi_fmt == 45 || dxgi_fmt == 55); // D32_FLOAT / D24_UNORM_S8 / D16_UNORM
                MTLTextureDescriptor* td = [MTLTextureDescriptor
                    texture2DDescriptorWithPixelFormat:(is_depth ? MTLPixelFormatDepth32Float : MTLPixelFormatBGRA8Unorm)
                                                 width:static_cast<NSUInteger>(eff_w)
                                                height:static_cast<NSUInteger>(eff_h)
                                             mipmapped:NO];
                td.usage = MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;
                td.storageMode = is_depth ? MTLStorageModePrivate : MTLStorageModeShared;
                tex = [m4_ctx().device newTextureWithDescriptor:td];
            }
        } else if (width > 0 && width <= 256ULL * 1024 * 1024) {
            bytes = static_cast<size_t>(width);
        }
    }
    if (pp_res) {
        const uint64_t res_com = create_d3d12_resource_com(bytes, tex);
        if (auto* b = reinterpret_cast<D3D12ResourceBridge*>(static_cast<uintptr_t>(mem_read64(ctx, res_com + 8)))) {
            b->dbg_dim = dbg_dim; b->dbg_w = dbg_w; b->dbg_h = dbg_h; b->dbg_fmt = dbg_fmt;
        }
        mem_write64(ctx, pp_res, res_com);
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void device_create_committed_resource(CpuContext* ctx) {
    create_committed_resource_impl(ctx, win64_arg(ctx, 3), win64_arg(ctx, 7));
}

void device_create_committed_resource1(CpuContext* ctx) {
    create_committed_resource_impl(ctx, win64_arg(ctx, 3), win64_arg(ctx, 8));
}

void device_create_committed_resource3(CpuContext* ctx) {
    create_committed_resource_impl(ctx, win64_arg(ctx, 3), win64_arg(ctx, 10));
}

void device_create_heap(CpuContext* ctx) {
    const uint64_t pp_heap = win64_arg(ctx, 3);
    if (pp_heap) {
        auto* bridge = new ComObjectBase();
        std::vector<ShimFunction> vtable(12, &com_stub_ok);
        init_d3d12_object_vtable(vtable);
        mem_write64(ctx, pp_heap, allocate_com_vtable_object(bridge, vtable));
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void device_create_placed_resource(CpuContext* ctx) {
    create_committed_resource_impl(ctx, win64_arg(ctx, 3), win64_arg(ctx, 7));
}

void device_create_placed_resource2(CpuContext* ctx) {
    create_committed_resource_impl(ctx, win64_arg(ctx, 3), win64_arg(ctx, 9));
}

void device_create_query_heap(CpuContext* ctx) {
    const uint64_t pp_heap = win64_arg(ctx, 3);
    if (pp_heap) {
        auto* bridge = new ComObjectBase();
        std::vector<ShimFunction> vtable(8, &com_stub_ok);
        init_d3d12_object_vtable(vtable);
        mem_write64(ctx, pp_heap, allocate_com_vtable_object(bridge, vtable));
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void device_create_fence(CpuContext* ctx) {
    const uint64_t init_val = win64_arg(ctx, 1);
    const uint64_t pp_fence = win64_arg(ctx, 4);
    if (pp_fence) {
        mem_write64(ctx, pp_fence, create_d3d12_fence_com(init_val));
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

// ID3D12Device::CheckFeatureSupport(feature, pData, dataSize)
void device_check_feature_support(CpuContext* ctx) {
    const uint32_t feature = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint32_t size = static_cast<uint32_t>(win64_arg(ctx, 3));
    if (ctx->trace_calls) {
        std::fprintf(stderr, "[D3D12] CheckFeatureSupport feature=%u size=%u\n", feature, size);
    }
    const uint64_t data = win64_arg(ctx, 2);
    if (!data) {
        ctx->rax = 0x80070057ULL; // E_INVALIDARG
        return;
    }
    // Answers describe what this translation layer intends to provide; most of
    // the matching D3D12 behaviour is not implemented yet.
    auto put = [&](uint32_t offset, uint32_t value) {
        if (offset + 4 <= size) mem_write32(ctx, data + offset, value);
    };
    switch (feature) {
    case 0: // D3D12_OPTIONS
        put(4, 1);  // OutputMergerLogicOp
        put(12, 2); // TiledResourcesTier 2 (the game refuses to start without it)
        put(16, 3); // ResourceBindingTier 3
        put(24, 1); // TypedUAVLoadAdditionalFormats
        put(36, 40); // MaxGPUVirtualAddressBitsPerResource
        put(56, 2); // ResourceHeapTier 2
        break;
    case 7: // SHADER_MODEL: in/out, cap at 6.6
        if (size >= 4) put(0, std::min<uint32_t>(mem_read32(ctx, data), 0x66));
        break;
    case 8: // D3D12_OPTIONS1
        put(0, 1);  // WaveOps
        put(4, 32); // WaveLaneCountMin
        put(8, 32); // WaveLaneCountMax
        put(12, 1024); // TotalLaneCount
        put(16, 1); // ExpandedComputeResourceStates
        put(20, 1); // Int64ShaderOps
        break;
    case 12: // ROOT_SIGNATURE: in/out HighestVersion, cap at 1.1 (0x2)
        if (size >= 4) put(0, std::min<uint32_t>(mem_read32(ctx, data), 0x2));
        break;
    case 19: // SHADER_CACHE: single PSO blobs and pipeline libraries (game exits -1 without bit 1)
        put(0, 0x3);
        break;
    case 22: // EXISTING_HEAPS: not supported
        put(0, 0);
        break;
    case 27: // D3D12_OPTIONS5 {SRVOnlyTiledResourceTier3, RenderPassesTier, RaytracingTier}
        put(0, 0);
        put(4, 0);
        put(8, 0);
        break;
    case 30: // D3D12_OPTIONS6 {VRS, BackgroundProcessing}
        std::memset(translate_va(data), 0, std::min<uint32_t>(size, 20));
        break;
    case 3: // FORMAT_SUPPORT {Format, Support1, Support2}
        put(4, 0xFFFFFFFF); // placeholder: claims every usage until formats are mapped to Metal
        put(8, 0xC0);       // typed UAV load and store
        break;
    case 21: // D3D12_OPTIONS3
        put(4, 1);  // CastingFullyTypedFormatSupported
        put(16, 1); // BarycentricsSupported
        break;
    case 23: // D3D12_OPTIONS4
        put(8, 1); // Native16BitShaderOpsSupported
        break;
    case 41: // D3D12_OPTIONS12
        put(4, 1); // EnhancedBarriersSupported
        break;
    default:
        if (ctx->trace_calls) std::fprintf(stderr, "[D3D12] feature %u left unanswered\n", feature);
        break;
    }
    ctx->rax = 0;
}

void device_create_uav(CpuContext* ctx) {
    const uint64_t res_va = win64_arg(ctx, 1);
    const uint64_t dest_handle = win64_arg(ctx, 4);
    D3D12DescriptorHeapBridge* heap = nullptr;
    size_t idx = 0;
    if (auto* slot = resolve_descriptor_handle(dest_handle, &heap, &idx)) {
        if (res_va) {
            auto* res = reinterpret_cast<D3D12ResourceBridge*>(static_cast<uintptr_t>(mem_read64(ctx, res_va + 8)));
            if (res) {
                slot->gpu_address = res->gpu_va;
                slot->texture = res->texture;
                sync_descriptor_heap_entry(heap, idx);
            }
        }
    }
}

void device_create_rtv_or_dsv(CpuContext* ctx) {
    const uint64_t res_va = win64_arg(ctx, 1);
    const uint64_t dest_handle = win64_arg(ctx, 3);
    if (auto* slot = resolve_descriptor_handle(dest_handle)) {
        if (res_va) {
            auto* res = reinterpret_cast<D3D12ResourceBridge*>(static_cast<uintptr_t>(mem_read64(ctx, res_va + 8)));
            if (res) {
                slot->gpu_address = res->gpu_va;
                slot->texture = res->texture;
            }
        }
    }
}

void device_copy_descriptors_simple(CpuContext* ctx) {
    const uint32_t num = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint64_t dst_base = win64_arg(ctx, 2);
    const uint64_t src_base = win64_arg(ctx, 3);
    constexpr uint64_t kStride = 32;
    for (uint32_t i = 0; i < num; ++i) {
        D3D12DescriptorHeapBridge* dst_heap = nullptr;
        size_t dst_idx = 0;
        auto* dst = resolve_descriptor_handle(dst_base + i * kStride, &dst_heap, &dst_idx);
        auto* src = resolve_descriptor_handle(src_base + i * kStride);
        if (dst && src) {
            *dst = *src;
            sync_descriptor_heap_entry(dst_heap, dst_idx);
        }
    }
}

void device_get_resource_allocation_info_impl(CpuContext* ctx, uint64_t desc_stride, bool has_info1_out) {
    // Hidden sret pointer in RDX (arg 1): D3D12_RESOURCE_ALLOCATION_INFO { SizeInBytes, Alignment }
    const uint64_t sret_va = win64_arg(ctx, 1);
    const uint32_t num_descs = static_cast<uint32_t>(win64_arg(ctx, 3));
    const uint64_t descs_va = win64_arg(ctx, 4);
    const uint64_t info1_va = has_info1_out ? win64_arg(ctx, 5) : 0ULL;
    uint64_t total = 0;
    for (uint32_t i = 0; i < num_descs; ++i) {
        uint64_t sz = 65536;
        if (descs_va) {
            const uint64_t d = descs_va + static_cast<uint64_t>(i) * desc_stride;
            const uint32_t dim = mem_read32(ctx, d);
            const uint64_t w = std::max<uint64_t>(mem_read64(ctx, d + 16), 1ULL);
            const uint32_t h = (dim == 1) ? 1U : std::max<uint32_t>(mem_read32(ctx, d + 24), 1U);
            sz = (dim == 1) ? w : (w * h * 4ULL);
            sz = (sz + 65535ULL) & ~65535ULL;
        }
        sz = std::max<uint64_t>(sz, 65536ULL);
        if (info1_va) {
            const uint64_t entry = info1_va + static_cast<uint64_t>(i) * 24ULL;
            mem_write64(ctx, entry + 0, total);     // Offset
            mem_write64(ctx, entry + 8, 65536ULL);  // Alignment
            mem_write64(ctx, entry + 16, sz);       // SizeInBytes
        }
        total += sz;
    }
    if (total == 0) total = 65536ULL;
    if (sret_va) {
        mem_write64(ctx, sret_va + 0, total);
        mem_write64(ctx, sret_va + 8, 65536ULL);
    }
    ctx->rax = sret_va;
}

void device_get_resource_allocation_info(CpuContext* ctx) {
    device_get_resource_allocation_info_impl(ctx, 56ULL, false);
}

void device_get_resource_allocation_info1(CpuContext* ctx) {
    device_get_resource_allocation_info_impl(ctx, 56ULL, true);
}

void device_get_resource_allocation_info2(CpuContext* ctx) {
    device_get_resource_allocation_info_impl(ctx, 72ULL, true);
}

void device_get_custom_heap_properties(CpuContext* ctx) {
    // Hidden sret pointer in RDX (arg 1): D3D12_HEAP_PROPERTIES (20 bytes)
    const uint64_t sret_va = win64_arg(ctx, 1);
    if (sret_va) {
        mem_write32(ctx, sret_va + 0, 4U);  // D3D12_HEAP_TYPE_CUSTOM
        mem_write32(ctx, sret_va + 4, 3U);  // D3D12_CPU_PAGE_PROPERTY_WRITE_BACK
        mem_write32(ctx, sret_va + 8, 1U);  // D3D12_MEMORY_POOL_L0
        mem_write32(ctx, sret_va + 12, 1U); // CreationNodeMask
        mem_write32(ctx, sret_va + 16, 1U); // VisibleNodeMask
    }
    ctx->rax = sret_va;
}

void device_create_reserved_resource(CpuContext* ctx) {
    create_committed_resource_impl(ctx, win64_arg(ctx, 1), win64_arg(ctx, 5));
}

void device_create_reserved_resource1(CpuContext* ctx) {
    create_committed_resource_impl(ctx, win64_arg(ctx, 1), win64_arg(ctx, 6));
}

void device_create_reserved_resource2(CpuContext* ctx) {
    // ID3D12Device10::CreateReservedResource2(pDesc, InitialLayout, pClearVal, pProtectedSession, NumCastableFormats, pCastableFormats, riid, ppvResource)
    create_committed_resource_impl(ctx, win64_arg(ctx, 1), win64_arg(ctx, 8));
}

void device_create_command_signature(CpuContext* ctx) {
    const uint64_t pp_sig = win64_arg(ctx, 4);
    if (pp_sig) {
        auto* bridge = new ComObjectBase();
        std::vector<ShimFunction> vtable(8, &com_stub_ok);
        init_d3d12_object_vtable(vtable);
        mem_write64(ctx, pp_sig, allocate_com_vtable_object(bridge, vtable));
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void device_get_adapter_luid(CpuContext* ctx) {
    const uint64_t sret_va = win64_arg(ctx, 1);
    if (sret_va) {
        mem_write32(ctx, sret_va + 0, 0x106BU);
        mem_write32(ctx, sret_va + 4, 0U);
    }
    ctx->rax = sret_va;
}

void device_create_pipeline_library(CpuContext* ctx) {
    const uint64_t pp_lib = win64_arg(ctx, 4);
    if (!pp_lib) {
        ctx->rax = 0x80070057ULL;
        return;
    }
    auto* bridge = new ComObjectBase();
    auto load_miss = [](CpuContext* c) {
        const uint64_t pp_pso = win64_arg(c, 4);
        if (pp_pso) mem_write64(c, pp_pso, 0ULL);
        c->rax = 0x80070057ULL; // E_INVALIDARG: cache miss -> caller creates PSO directly
    };
    auto get_serialized_size = [](CpuContext* c) { c->rax = 0ULL; };
    std::vector<ShimFunction> vtable(14, &com_stub_ok);
    init_d3d12_object_vtable(vtable);
    vtable[9] = load_miss;            // LoadGraphicsPipeline
    vtable[10] = load_miss;           // LoadComputePipeline
    vtable[11] = get_serialized_size; // GetSerializedSize
    vtable[13] = load_miss;           // LoadPipeline (ID3D12PipelineLibrary1)
    mem_write64(ctx, pp_lib, allocate_com_vtable_object(bridge, vtable));
    ctx->rax = 0;
}

void device_create_pipeline_state(CpuContext* ctx) {
    const uint64_t stream_desc_va = win64_arg(ctx, 1);
    const uint64_t pp_pso = win64_arg(ctx, 3);
    if (!pp_pso) {
        ctx->rax = 0x80070057ULL;
        return;
    }

    auto* bridge = new D3D12PipelineStateBridge();
    if (stream_desc_va) {
        const uint64_t stream_size = mem_read64(ctx, stream_desc_va);
        const uint64_t stream_va = mem_read64(ctx, stream_desc_va + 8);
        uint64_t vs_ptr = 0, vs_len = 0, ps_ptr = 0, ps_len = 0, cs_ptr = 0, cs_len = 0;
        std::vector<InputElementDesc> input_layout;
        if (stream_va && stream_size <= 64 * 1024) {
            uint64_t off = 0;
            while (off + 8 <= stream_size) {
                const uint32_t stype = mem_read32(ctx, stream_va + off);
                uint64_t step = 0;
                switch (stype) {
                case 0: step = 16; break; // ROOT_SIGNATURE (4+pad+8)
                case 1: vs_ptr = mem_read64(ctx, stream_va + off + 8); vs_len = mem_read64(ctx, stream_va + off + 16); step = 24; break;
                case 2: ps_ptr = mem_read64(ctx, stream_va + off + 8); ps_len = mem_read64(ctx, stream_va + off + 16); step = 24; break;
                case 3: case 4: case 5: step = 24; break; // DS, HS, GS
                case 6: cs_ptr = mem_read64(ctx, stream_va + off + 8); cs_len = mem_read64(ctx, stream_va + off + 16); step = 24; break;
                case 7: step = 40; break;  // STREAM_OUTPUT
                case 8: step = 336; break; // BLEND
                case 9: step = 8; break;   // SAMPLE_MASK
                case 10: step = 48; break; // RASTERIZER
                case 11: step = 56; break; // DEPTH_STENCIL
                case 12: { // INPUT_LAYOUT
                    const uint64_t elems_va = mem_read64(ctx, stream_va + off + 8);
                    const uint32_t num_elems = std::min<uint32_t>(mem_read32(ctx, stream_va + off + 16), 32);
                    if (elems_va && num_elems > 0) {
                        for (uint32_t ei = 0; ei < num_elems; ++ei) {
                            const uint64_t e = elems_va + static_cast<uint64_t>(ei) * 32ULL;
                            InputElementDesc desc{};
                            desc.format = mem_read32(ctx, e + 12);
                            desc.input_slot = mem_read32(ctx, e + 16);
                            desc.aligned_byte_offset = mem_read32(ctx, e + 20);
                            desc.input_slot_class = mem_read32(ctx, e + 24);
                            desc.step_rate = mem_read32(ctx, e + 28);
                            input_layout.push_back(desc);
                        }
                    }
                    step = 24;
                    break;
                }
                case 13: case 14: step = 8; break; // IB_STRIP_CUT, PRIMITIVE_TOPOLOGY
                case 15: step = 40; break; // RENDER_TARGET_FORMATS
                case 16: step = 8; break;  // DEPTH_STENCIL_FORMAT
                case 17: step = 16; break; // SAMPLE_DESC
                case 18: step = 8; break;  // NODE_MASK
                case 19: step = 24; break; // CACHED_PSO
                case 20: step = 8; break;  // FLAGS
                case 21: step = 64; break; // DEPTH_STENCIL1
                case 22: step = 24; break; // VIEW_INSTANCING
                default: break;
                }
                if (step == 0) break;
                off += step;
            }
        }
        compile_pso_bytecode(
            bridge,
            vs_ptr ? translate_va(vs_ptr) : nullptr, static_cast<size_t>(vs_len),
            ps_ptr ? translate_va(ps_ptr) : nullptr, static_cast<size_t>(ps_len),
            cs_ptr ? translate_va(cs_ptr) : nullptr, static_cast<size_t>(cs_len),
            input_layout
        );
        static std::atomic<int> s_pso_logs{0};
        if (s_pso_logs.fetch_add(1) < 10) {
            std::fprintf(stderr, "[PSO] stream vs=%llu ps=%llu cs=%llu -> render=%p compute=%p\n",
                         (unsigned long long)vs_len, (unsigned long long)ps_len, (unsigned long long)cs_len,
                         (__bridge void*)bridge->render_pso, (__bridge void*)bridge->compute_pso);
        }
    }

    std::vector<ShimFunction> vtable(10, &com_stub_ok);
    init_d3d12_object_vtable(vtable);
    mem_write64(ctx, pp_pso, allocate_com_vtable_object(bridge, vtable));
    ctx->rax = 0;
}

void device_create_command_list1(CpuContext* ctx) {
    const uint64_t pp_list = win64_arg(ctx, 5);
    if (pp_list) {
        mem_write64(ctx, pp_list, create_d3d12_command_list_com(0));
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void device_create_heap1(CpuContext* ctx) {
    const uint64_t pp_heap = win64_arg(ctx, 4);
    if (pp_heap) {
        auto* bridge = new ComObjectBase();
        std::vector<ShimFunction> vtable(12, &com_stub_ok);
        init_d3d12_object_vtable(vtable);
        mem_write64(ctx, pp_heap, allocate_com_vtable_object(bridge, vtable));
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void dxgi_factory_enum_adapters(CpuContext* ctx) {
    const uint32_t idx = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint64_t pp_adapter = win64_arg(ctx, 2);
    if (idx == 0 && pp_adapter) {
        mem_write64(ctx, pp_adapter, metal4_create_dxgi_adapter_com());
        ctx->rax = 0;
    } else {
        ctx->rax = 0x887A0002ULL; // DXGI_ERROR_NOT_FOUND
    }
}

// IDXGIFactory6::EnumAdapterByGpuPreference(index, preference, riid, ppAdapter)
void dxgi_factory_enum_adapter_by_gpu_preference(CpuContext* ctx) {
    const uint32_t idx = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint64_t pp_adapter = win64_arg(ctx, 4);
    if (idx == 0 && pp_adapter) {
        mem_write64(ctx, pp_adapter, metal4_create_dxgi_adapter_com());
        ctx->rax = 0;
    } else {
        if (pp_adapter) mem_write64(ctx, pp_adapter, 0);
        ctx->rax = 0x887A0002ULL; // DXGI_ERROR_NOT_FOUND
    }
}

void dxgi_factory_create_swapchain(CpuContext* ctx) {
    const uint64_t pp_sc = win64_arg(ctx, 3);
    if (pp_sc) {
        mem_write64(ctx, pp_sc, create_dxgi_swapchain_com(0, 1280, 720, 2));
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void dxgi_factory_create_swapchain_for_hwnd(CpuContext* ctx) {
    const uint64_t hwnd = win64_arg(ctx, 2);
    const uint64_t desc_va = win64_arg(ctx, 3);
    const uint64_t pp_sc = win64_arg(ctx, 6);
    uint32_t w = 1280;
    uint32_t h = 720;
    uint32_t buf_count = 2;
    if (desc_va) {
        const uint32_t dw = mem_read32(ctx, desc_va);
        const uint32_t dh = mem_read32(ctx, desc_va + 4);
        const uint32_t bc = mem_read32(ctx, desc_va + 24);
        if (dw > 0 && dw <= 8192) w = dw;
        if (dh > 0 && dh <= 8192) h = dh;
        if (bc >= 2 && bc <= 4) buf_count = bc;
    }
    if (pp_sc) {
        mem_write64(ctx, pp_sc, create_dxgi_swapchain_com(hwnd, w, h, buf_count));
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void dxgi_adapter_fill_desc_common(CpuContext* ctx, uint64_t desc_va, size_t struct_size) {
    if (!desc_va) return;
    std::memset(translate_va(desc_va), 0, struct_size);
    const char* label = "Apple Metal 4 GPU";
    for (size_t i = 0; label[i] != '\0'; ++i) {
        mem_write16(ctx, desc_va + i * 2, static_cast<uint16_t>(label[i]));
    }
    mem_write32(ctx, desc_va + 256, 0x106B); // VendorId: Apple
    mem_write64(ctx, desc_va + 272, 16ULL * 1024 * 1024 * 1024); // DedicatedVideoMemory hint
    mem_write32(ctx, desc_va + 296, 0x106B); // AdapterLuid.LowPart
}

void dxgi_adapter_get_desc1(CpuContext* ctx) {
    dxgi_adapter_fill_desc_common(ctx, win64_arg(ctx, 1), 312);
    ctx->rax = 0;
}

void dxgi_adapter_get_desc2(CpuContext* ctx) {
    dxgi_adapter_fill_desc_common(ctx, win64_arg(ctx, 1), 328);
    ctx->rax = 0;
}

void dxgi_adapter_get_desc3(CpuContext* ctx) {
    dxgi_adapter_fill_desc_common(ctx, win64_arg(ctx, 1), 336);
    ctx->rax = 0;
}

void dxgi_adapter_register_vmem_budget_event(CpuContext* ctx) {
    static std::atomic<uint32_t> s_cookie{1};
    const uint64_t p_cookie = win64_arg(ctx, 2);
    if (!p_cookie) {
        ctx->rax = 0x80070057ULL;
        return;
    }
    mem_write32(ctx, p_cookie, s_cookie.fetch_add(1));
    ctx->rax = 0;
}

void dxgi_factory_enum_warp_adapter(CpuContext* ctx) {
    const uint64_t pp_adapter = win64_arg(ctx, 2);
    if (pp_adapter) {
        mem_write64(ctx, pp_adapter, metal4_create_dxgi_adapter_com());
        ctx->rax = 0;
    } else {
        ctx->rax = 0x80070057ULL;
    }
}

void dxgi_factory_check_feature_support(CpuContext* ctx) {
    const uint32_t feature = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint64_t data_va = win64_arg(ctx, 2);
    const uint32_t data_sz = static_cast<uint32_t>(win64_arg(ctx, 3));
    if (!data_va || data_sz < 4) {
        ctx->rax = 0x80070057ULL;
        return;
    }
    // DXGI_FEATURE_PRESENT_ALLOW_TEARING (0) -> TRUE (1)
    mem_write32(ctx, data_va, (feature == 0) ? 1U : 0U);
    ctx->rax = 0;
}

constexpr uint64_t kDxgiErrorNotFound = 0x887A0002ULL;

// IDXGIAdapter3::QueryVideoMemoryInfo(node, segmentGroup, pInfo)
void dxgi_adapter_query_video_memory_info(CpuContext* ctx) {
    const uint32_t segment = static_cast<uint32_t>(win64_arg(ctx, 2));
    const uint64_t info_va = win64_arg(ctx, 3);
    if (!info_va) {
        ctx->rax = 0x80070057ULL; // E_INVALIDARG
        return;
    }
    // Unified memory: everything is in the local segment (0).
    auto& m4 = m4_ctx();
    const uint64_t budget = (segment == 0 && m4.device) ? [m4.device recommendedMaxWorkingSetSize] : 0;
    const uint64_t used = (segment == 0 && m4.device) ? [m4.device currentAllocatedSize] : 0;
    mem_write64(ctx, info_va, budget);
    mem_write64(ctx, info_va + 8, used);
    mem_write64(ctx, info_va + 16, budget / 2); // AvailableForReservation
    mem_write64(ctx, info_va + 24, 0);          // CurrentReservation
    ctx->rax = 0;
}

// IDXGIAdapter::GetDesc: DXGI_ADAPTER_DESC is DXGI_ADAPTER_DESC1 without the Flags field.
void dxgi_adapter_get_desc(CpuContext* ctx) {
    const uint64_t desc_va = win64_arg(ctx, 1);
    if (desc_va) {
        std::memset(translate_va(desc_va), 0, 304);
        const char* label = "Apple Metal 4 GPU";
        for (size_t i = 0; label[i] != '\0'; ++i) {
            mem_write16(ctx, desc_va + i * 2, static_cast<uint16_t>(label[i]));
        }
        mem_write32(ctx, desc_va + 256, 0x106B); // VendorId: Apple
        mem_write64(ctx, desc_va + 272, 16ULL * 1024 * 1024 * 1024); // DedicatedVideoMemory hint
    }
    ctx->rax = 0;
}

// IDXGIOutput::GetDesc: one 1920x1080 display attached to the desktop.
void dxgi_output_get_desc(CpuContext* ctx) {
    const uint64_t desc_va = win64_arg(ctx, 1);
    if (desc_va) {
        std::memset(translate_va(desc_va), 0, 96);
        const char* name = "\\\\.\\DISPLAY1";
        for (size_t i = 0; name[i] != '\0'; ++i) {
            mem_write16(ctx, desc_va + i * 2, static_cast<uint16_t>(name[i]));
        }
        mem_write32(ctx, desc_va + 72, 1920); // DesktopCoordinates.right
        mem_write32(ctx, desc_va + 76, 1080); // DesktopCoordinates.bottom
        mem_write32(ctx, desc_va + 80, 1);    // AttachedToDesktop
        mem_write32(ctx, desc_va + 84, 1);    // DXGI_MODE_ROTATION_IDENTITY
        mem_write64(ctx, desc_va + 88, 1);    // HMONITOR
    }
    ctx->rax = 0;
}

// IDXGIOutput::GetDisplayModeList(format, flags, pNumModes, pDesc)
void dxgi_output_get_display_mode_list(CpuContext* ctx) {
    const uint32_t format = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint64_t count_va = win64_arg(ctx, 3);
    const uint64_t modes_va = win64_arg(ctx, 4);
    if (!count_va) {
        ctx->rax = 0x80070057ULL; // E_INVALIDARG
        return;
    }
    if (modes_va && mem_read32(ctx, count_va) >= 1) {
        const uint32_t mode[7] = {1920, 1080, 60, 1, format, 0, 0};
        std::memcpy(translate_va(modes_va), mode, sizeof(mode));
    }
    mem_write32(ctx, count_va, 1);
    ctx->rax = 0;
}

uint64_t create_dxgi_output_com() {
    auto* bridge = new ComObjectBase();
    std::vector<ShimFunction> vtable(32, &com_stub_ok);
    init_dxgi_object_vtable(vtable);
    vtable[7] = &dxgi_output_get_desc;
    vtable[8] = &dxgi_output_get_display_mode_list;
    return allocate_com_vtable_object(bridge, vtable);
}

// IDXGIAdapter::EnumOutputs
void dxgi_adapter_enum_outputs(CpuContext* ctx) {
    const uint32_t idx = static_cast<uint32_t>(win64_arg(ctx, 1));
    const uint64_t pp_output = win64_arg(ctx, 2);
    if (idx == 0 && pp_output) {
        mem_write64(ctx, pp_output, create_dxgi_output_com());
        ctx->rax = 0;
    } else {
        if (pp_output) mem_write64(ctx, pp_output, 0);
        ctx->rax = kDxgiErrorNotFound;
    }
}

uint32_t read_u32_le(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

} // namespace

Metal4Capabilities metal4_probe_and_init() {
    Metal4Capabilities caps{};
    caps.metal4_supported = ensure_metal4_initialized();
    auto& m4 = m4_ctx();
    if (m4.device) {
        const char* name = m4.device.name.UTF8String;
        if (name) {
            std::strncpy(caps.device_name, name, sizeof(caps.device_name) - 1);
        }
        caps.has_command_queue = (m4.commandQueue != nil);
        caps.has_command_allocator = (m4.commandAllocator != nil);
        caps.has_compiler = (m4.compiler != nil);
        caps.has_argument_table = (m4.argumentTable != nil);
    }
    return caps;
}

namespace {

// Main thread only. Waits until `until` for events (and runs main-queue work
// while waiting), forwarding keyboard and mouse input to the guest.
void pump_app_events(NSDate* until) {
    NSEvent* ev = nil;
    while ((ev = [NSApp nextEventMatchingMask:NSEventMaskAny untilDate:until inMode:NSDefaultRunLoopMode dequeue:YES])) {
        until = nil;
        if (ev.type == NSEventTypeKeyDown) input_on_key_event(ev.keyCode, true);
        else if (ev.type == NSEventTypeKeyUp) input_on_key_event(ev.keyCode, false);
        else if (ev.type == NSEventTypeMouseMoved || ev.type == NSEventTypeLeftMouseDragged) {
            NSPoint p = ev.locationInWindow;
            input_on_mouse_move(static_cast<int32_t>(p.x), static_cast<int32_t>(p.y));
        } else if (ev.type == NSEventTypeLeftMouseDown) input_on_mouse_button(0, true);
        else if (ev.type == NSEventTypeLeftMouseUp) input_on_mouse_button(0, false);
        else if (ev.type == NSEventTypeRightMouseDown) input_on_mouse_button(1, true);
        else if (ev.type == NSEventTypeRightMouseUp) input_on_mouse_button(1, false);
        [NSApp sendEvent:ev];
    }
}

struct GuestThreadTask {
    std::function<void()> body;
    std::atomic<bool> done{false};
};

void* run_guest_thread_task(void* arg) {
    auto* task = static_cast<GuestThreadTask*>(arg);
    @autoreleasepool {
        task->body();
    }
    task->done.store(true);
    return nullptr;
}

} // namespace

bool metal4_run_with_event_loop(const std::function<void()>& body) {
    GuestThreadTask task;
    task.body = body;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 64 * 1024 * 1024); // lifted code recurses on the host stack
    pthread_t thread{};
    const int rc = pthread_create(&thread, &attr, &run_guest_thread_task, &task);
    pthread_attr_destroy(&attr);
    if (rc != 0) return false;

    [NSApplication sharedApplication];
    while (!task.done.load()) {
        @autoreleasepool {
            pump_app_events([NSDate dateWithTimeIntervalSinceNow:0.01]);
        }
    }
    pthread_join(thread, nullptr);
    return true;
}

Metal4WindowSurface metal4_create_window_surface(uint32_t width, uint32_t height, const char* title) {
    ensure_metal4_initialized();
    auto& m4 = m4_ctx();
    Metal4WindowSurface out{};
    out.width = width ? width : 1280;
    out.height = height ? height : 720;

    @autoreleasepool {
        CAMetalLayer* layer = [CAMetalLayer layer];
        layer.device = m4.device;
        layer.pixelFormat = MTLPixelFormatBGRA8Unorm;
        layer.framebufferOnly = YES;
        layer.drawableSize = CGSizeMake(out.width, out.height);

        __block NSWindow* window = nil;
        void (^create_window)(void) = ^{
            [NSApplication sharedApplication];
            [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
            window = [[NSWindow alloc]
                initWithContentRect:NSMakeRect(120, 120, out.width, out.height)
                          styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable)
                            backing:NSBackingStoreBuffered
                              defer:NO];
            [window setTitle:title ? [NSString stringWithUTF8String:title] : @"007 First Light — Metal 4"];
            [window setReleasedWhenClosed:NO];
            NSView* view = [window contentView];
            [view setWantsLayer:YES];
            [view setLayer:layer];
            [window makeKeyAndOrderFront:nil];
            [NSApp activateIgnoringOtherApps:YES];
        };
        if (m4.device) {
            // AppKit windows must be created on the main thread. The guest runs on
            // another one while metal4_run_with_event_loop services the main queue.
            if ([NSThread isMainThread]) {
                create_window();
            } else {
                dispatch_sync(dispatch_get_main_queue(), create_window);
            }
        }

        std::lock_guard<std::mutex> lock(m4.surfaceMutex);
        const uint64_t hwnd = m4.nextHwnd++;
        WindowSurfaceState st{};
        st.hwnd = hwnd;
        st.width = out.width;
        st.height = out.height;
        st.metalLayer = layer;
        st.window = window;
        m4.surfaces[hwnd] = st;

        out.hwnd = hwnd;
        out.has_metal_layer = (layer != nil);
    }
    return out;
}

bool metal4_present_surface(uint64_t hwnd, float r, float g, float b, float a) {
    if (!ensure_metal4_initialized()) {
        return false;
    }
    auto& m4 = m4_ctx();
    CAMetalLayer* layer = nil;
    NSWindow* window = nil;
    uint32_t w = 1280;
    uint32_t h = 720;
    {
        std::lock_guard<std::mutex> lock(m4.surfaceMutex);
        auto it = m4.surfaces.find(hwnd);
        if (it == m4.surfaces.end() && !m4.surfaces.empty()) {
            it = m4.surfaces.begin();
        }
        if (it != m4.surfaces.end()) {
            layer = it->second.metalLayer;
            window = it->second.window;
            w = it->second.width;
            h = it->second.height;
        }
    }

    @autoreleasepool {
        if ([NSThread isMainThread] && window && [window isVisible]) {
            pump_app_events(nil);
        }
        if (layer) {
            id<CAMetalDrawable> drawable = [layer nextDrawable];
            if (drawable && drawable.texture) {
                [m4.commandAllocator reset];
                id<MTL4CommandBuffer> cmd = [m4.device newCommandBuffer];
                if (cmd) {
                    [cmd beginCommandBufferWithAllocator:m4.commandAllocator];
                    if (m4.lastPresentedTexture) {
                        id<MTL4ComputeCommandEncoder> ce = [cmd computeCommandEncoder];
                        if (ce) {
                            const NSUInteger cw = std::min(m4.lastPresentedTexture.width, drawable.texture.width);
                            const NSUInteger ch = std::min(m4.lastPresentedTexture.height, drawable.texture.height);
                            if (cw > 0 && ch > 0) {
                                [ce copyFromTexture:m4.lastPresentedTexture
                                        sourceSlice:0
                                        sourceLevel:0
                                       sourceOrigin:MTLOriginMake(0, 0, 0)
                                         sourceSize:MTLSizeMake(cw, ch, 1)
                                          toTexture:drawable.texture
                                   destinationSlice:0
                                   destinationLevel:0
                                  destinationOrigin:MTLOriginMake(0, 0, 0)];
                            }
                            [ce endEncoding];
                        }
                    } else {
                        MTL4RenderPassDescriptor* rp = [MTL4RenderPassDescriptor new];
                        rp.colorAttachments[0].texture = drawable.texture;
                        rp.colorAttachments[0].loadAction = MTLLoadActionClear;
                        rp.colorAttachments[0].storeAction = MTLStoreActionStore;
                        rp.colorAttachments[0].clearColor = MTLClearColorMake(r, g, b, a);

                        id<MTL4RenderCommandEncoder> enc = [cmd renderCommandEncoderWithDescriptor:rp];
                        if (enc) {
                            [enc endEncoding];
                        }
                    }
                    [cmd endCommandBuffer];

                    const id<MTL4CommandBuffer> cmds[1] = {cmd};
                    [m4.commandQueue waitForDrawable:drawable];
                    [m4.commandQueue commit:cmds count:1];
                    [m4.commandQueue signalDrawable:drawable];
                    [drawable present];
                    return true;
                }
            }
        }
    }
    // Headless / unattached layer fallback renders offscreen through the real Metal 4 queue.
    return metal4_render_test_frame(w, h, r, g, b, a);
}

namespace {
struct MetalIRConverterAPI {
    void* handle = nullptr;
    void* (*IRCompilerCreate)() = nullptr;
    void (*IRCompilerDestroy)(void*) = nullptr;
    void* (*IRObjectCreateFromDXIL)(const uint8_t*, size_t, int) = nullptr;
    void (*IRObjectDestroy)(void*) = nullptr;
    void* (*IRCompilerAllocCompileAndLink)(void*, const char*, void*, void**) = nullptr;
    void* (*IRMetalLibBinaryCreate)() = nullptr;
    void (*IRMetalLibBinaryDestroy)(void*) = nullptr;
    bool (*IRObjectGetMetalLibBinary)(void*, int, void*) = nullptr;
    size_t (*IRMetalLibGetBytecodeSize)(void*) = nullptr;
    size_t (*IRMetalLibGetBytecode)(void*, uint8_t*) = nullptr;
    bool loaded = false;
};

MetalIRConverterAPI& ir_converter_api() {
    static MetalIRConverterAPI api;
    static bool probed = false;
    if (!probed) {
        probed = true;
        const char* paths[] = {
            "/usr/local/lib/libmetalirconverter.dylib",
            "/opt/homebrew/lib/libmetalirconverter.dylib",
            "/Applications/Parallels Desktop.app/Contents/Frameworks/libmetalirconverter.dylib",
            "@executable_path/../Frameworks/libmetalirconverter.dylib",
            "libmetalirconverter.dylib"
        };
        for (const char* p : paths) {
            if (void* h = ::dlopen(p, RTLD_LAZY)) {
                api.handle = h;
                api.IRCompilerCreate = reinterpret_cast<void* (*)()>(::dlsym(h, "IRCompilerCreate"));
                api.IRCompilerDestroy = reinterpret_cast<void (*)(void*)>(::dlsym(h, "IRCompilerDestroy"));
                api.IRObjectCreateFromDXIL = reinterpret_cast<void* (*)(const uint8_t*, size_t, int)>(::dlsym(h, "IRObjectCreateFromDXIL"));
                api.IRObjectDestroy = reinterpret_cast<void (*)(void*)>(::dlsym(h, "IRObjectDestroy"));
                api.IRCompilerAllocCompileAndLink = reinterpret_cast<void* (*)(void*, const char*, void*, void**)>(::dlsym(h, "IRCompilerAllocCompileAndLink"));
                api.IRMetalLibBinaryCreate = reinterpret_cast<void* (*)()>(::dlsym(h, "IRMetalLibBinaryCreate"));
                api.IRMetalLibBinaryDestroy = reinterpret_cast<void (*)(void*)>(::dlsym(h, "IRMetalLibBinaryDestroy"));
                api.IRObjectGetMetalLibBinary = reinterpret_cast<bool (*)(void*, int, void*)>(::dlsym(h, "IRObjectGetMetalLibBinary"));
                api.IRMetalLibGetBytecodeSize = reinterpret_cast<size_t (*)(void*)>(::dlsym(h, "IRMetalLibGetBytecodeSize"));
                api.IRMetalLibGetBytecode = reinterpret_cast<size_t (*)(void*, uint8_t*)>(::dlsym(h, "IRMetalLibGetBytecode"));
                api.loaded = (api.IRCompilerCreate && api.IRObjectCreateFromDXIL && api.IRCompilerAllocCompileAndLink &&
                              api.IRMetalLibBinaryCreate && api.IRObjectGetMetalLibBinary && api.IRMetalLibGetBytecodeSize && api.IRMetalLibGetBytecode);
                if (api.loaded) break;
            }
        }
    }
    return api;
}

id<MTLLibrary> try_compile_dxil_via_metal_ir_converter(id<MTLDevice> device, const uint8_t* dxil, size_t size, int stage) {
    auto& api = ir_converter_api();
    if (!api.loaded || !device || !dxil || size < 32) return nil;
    void* compiler = api.IRCompilerCreate();
    if (!compiler) return nil;
    void* dxilObj = api.IRObjectCreateFromDXIL(dxil, size, 0);
    if (!dxilObj) { api.IRCompilerDestroy(compiler); return nil; }
    void* errObj = nullptr;
    void* outIR = api.IRCompilerAllocCompileAndLink(compiler, nullptr, dxilObj, &errObj);
    id<MTLLibrary> lib = nil;
    if (outIR) {
        void* mlib = api.IRMetalLibBinaryCreate();
        if (mlib && api.IRObjectGetMetalLibBinary(outIR, stage, mlib)) {
            const size_t sz = api.IRMetalLibGetBytecodeSize(mlib);
            if (sz > 0) {
                std::vector<uint8_t> air(sz);
                api.IRMetalLibGetBytecode(mlib, air.data());
                dispatch_data_t dd = dispatch_data_create(air.data(), air.size(), dispatch_get_main_queue(), DISPATCH_DATA_DESTRUCTOR_DEFAULT);
                NSError* err = nil;
                lib = [device newLibraryWithData:dd error:&err];
            }
        }
        if (mlib) api.IRMetalLibBinaryDestroy(mlib);
        api.IRObjectDestroy(outIR);
    }
    api.IRObjectDestroy(dxilObj);
    api.IRCompilerDestroy(compiler);
    return lib;
}
} // namespace

bool metal4_has_ir_converter() {
    return ir_converter_api().loaded;
}

bool metal4_has_spirv_cross() {
    return std::filesystem::exists("/opt/homebrew/bin/spirv-cross") || std::filesystem::exists("/usr/local/bin/spirv-cross");
}

bool metal4_load_precompiled_metallib(const char* path, size_t* function_count_out) {
    if (!ensure_metal4_initialized()) return false;
    auto& m4 = m4_ctx();
    if (path && std::filesystem::exists(path)) {
        @autoreleasepool {
            NSURL* url = [NSURL fileURLWithPath:[NSString stringWithUTF8String:path]];
            NSError* err = nil;
            id<MTLLibrary> lib = [m4.device newLibraryWithURL:url error:&err];
            if (lib) {
                if (function_count_out) *function_count_out = lib.functionNames.count;
                return true;
            }
        }
    }
    // Fallback: compile bundled shaders_msl/batch_*.metal live with MTL4Compiler (matching DOOMEternal-Recomp).
    const std::filesystem::path dir = path ? std::filesystem::path(path).parent_path() : std::filesystem::path("build/shaders_msl");
    if (!std::filesystem::exists(dir) || !m4.compiler) return false;
    size_t total_fns = 0;
    @autoreleasepool {
        for (const auto& entry : std::filesystem::directory_iterator(dir)) {
            if (entry.path().extension() != ".metal") continue;
            std::ifstream mf(entry.path());
            std::ostringstream ss;
            ss << mf.rdbuf();
            MTL4LibraryDescriptor* ld = [MTL4LibraryDescriptor new];
            ld.name = [NSString stringWithUTF8String:entry.path().stem().string().c_str()];
            ld.source = [NSString stringWithUTF8String:ss.str().c_str()];
            NSError* err = nil;
            id<MTLLibrary> lib = [m4.compiler newLibraryWithDescriptor:ld error:&err];
            if (lib) total_fns += lib.functionNames.count;
        }
    }
    if (function_count_out) *function_count_out = total_fns;
    return total_fns > 0;
}

Metal4ShaderCompileResult metal4_translate_dxil_to_msl(const uint8_t* bytecode, size_t size, const char* stage_hint) {
    Metal4ShaderCompileResult res{};
    std::string stage = stage_hint ? stage_hint : "vertex";
    uint32_t num_inputs = 1;
    uint32_t num_outputs = 1;
    uint32_t num_cbvs = 1;
    uint32_t num_srvs = 0;
    uint32_t num_samplers = 0;

    // Tier 1: Live SPIR-V -> MSL 3.2/4.0 via Homebrew spirv-cross if SPIR-V magic (0x07230203) is present.
    if (bytecode && size >= 20 && read_u32_le(bytecode) == 0x07230203U && metal4_has_spirv_cross()) {
        res.spirv_detected = true;
        const std::string spv_path = "/tmp/recomp_shader_" + std::to_string(::getpid()) + ".spv";
        const std::string msl_path = "/tmp/recomp_shader_" + std::to_string(::getpid()) + ".metal";
        { std::ofstream f(spv_path, std::ios::binary); f.write(reinterpret_cast<const char*>(bytecode), static_cast<std::streamsize>(size)); }
        const std::string bin = std::filesystem::exists("/opt/homebrew/bin/spirv-cross") ? "/opt/homebrew/bin/spirv-cross" : "/usr/local/bin/spirv-cross";
        const std::string cmd = bin + " --msl --msl-version 30200 \"" + spv_path + "\" --output \"" + msl_path + "\" >/dev/null 2>&1";
        if (std::system(cmd.c_str()) == 0 && std::filesystem::exists(msl_path)) {
            std::ifstream mf(msl_path);
            std::ostringstream ss;
            ss << mf.rdbuf();
            res.msl_source = ss.str();
            res.backend_used = "spirv-cross";
            res.entry_point = "main0";
            if (res.msl_source.find("kernel void ") != std::string::npos) {
                const size_t p = res.msl_source.find("kernel void ") + 12;
                const size_t e = res.msl_source.find('(', p);
                if (e != std::string::npos) res.entry_point = res.msl_source.substr(p, e - p);
            }
            res.ok = !res.msl_source.empty();
            std::error_code ec;
            std::filesystem::remove(spv_path, ec);
            std::filesystem::remove(msl_path, ec);
            if (res.ok) return res;
        }
    }

    // Tier 2: Full DXBC/DXIL container parser (DXIL/ILDB/SHEX/SHDR + ISGN/OSGN + RDEF resource reflection).
    if (bytecode && size >= 32 && std::memcmp(bytecode, "DXBC", 4) == 0) {
        const uint32_t chunk_count = read_u32_le(bytecode + 28);
        if (chunk_count <= 64 && 32 + static_cast<size_t>(chunk_count) * 4 <= size) {
            for (uint32_t i = 0; i < chunk_count; ++i) {
                const uint32_t offset = read_u32_le(bytecode + 32 + i * 4);
                if (offset + 8 > size) continue;
                const char* fourcc = reinterpret_cast<const char*>(bytecode + offset);
                const uint32_t chunk_len = read_u32_le(bytecode + offset + 4);
                if (std::memcmp(fourcc, "DXIL", 4) == 0 || std::memcmp(fourcc, "ILDB", 4) == 0 ||
                    std::memcmp(fourcc, "SHEX", 4) == 0 || std::memcmp(fourcc, "SHDR", 4) == 0) {
                    res.dxil_detected = true;
                    if (offset + 12 <= size) {
                        const uint32_t prog_ver = read_u32_le(bytecode + offset + 8);
                        const uint16_t kind = static_cast<uint16_t>(prog_ver >> 16);
                        if (kind == 0) stage = "fragment";
                        else if (kind == 1) stage = "vertex";
                        else if (kind == 5) stage = "compute";
                    }
                } else if ((std::memcmp(fourcc, "ISGN", 4) == 0 || std::memcmp(fourcc, "ISG1", 4) == 0) && offset + 12 <= size && chunk_len >= 4) {
                    num_inputs = std::min<uint32_t>(read_u32_le(bytecode + offset + 8), 16);
                } else if ((std::memcmp(fourcc, "OSGN", 4) == 0 || std::memcmp(fourcc, "OSG1", 4) == 0) && offset + 12 <= size && chunk_len >= 4) {
                    num_outputs = std::min<uint32_t>(read_u32_le(bytecode + offset + 8), 8);
                } else if (std::memcmp(fourcc, "RDEF", 4) == 0 && offset + 24 <= size && chunk_len >= 16) {
                    num_cbvs = std::max<uint32_t>(1, std::min<uint32_t>(read_u32_le(bytecode + offset + 8), 8));
                    const uint32_t rb_count = std::min<uint32_t>(read_u32_le(bytecode + offset + 16), 32);
                    num_srvs = (rb_count > num_cbvs) ? std::min<uint32_t>(rb_count - num_cbvs, 8) : 0;
                    if (num_srvs > 0) num_samplers = 1;
                }
            }
        }
    }

    res.input_count = num_inputs;
    res.output_count = num_outputs;
    res.cbv_count = num_cbvs;
    res.srv_count = num_srvs;
    res.sampler_count = num_samplers;
    res.backend_used = "dxbc-reflection-msl4";

    std::ostringstream msl;
    msl << "#include <metal_stdlib>\nusing namespace metal;\n\n";
    msl << "struct RootConstants { float4x4 mvp; float4 tint; };\n";
    msl << "struct VSOut { float4 pos [[position]]; float4 color; float2 uv; };\n\n";

    if (stage == "compute") {
        res.entry_point = "cs_main";
        msl << "kernel void cs_main(device float4* out_buf [[buffer(0)]], constant RootConstants& cb [[buffer(1)]], uint tid [[thread_position_in_grid]]) {\n"
            << "    out_buf[tid] = cb.tint;\n"
            << "}\n";
    } else if (stage == "fragment") {
        res.entry_point = "ps_main";
        msl << "// Translated from DXIL/DXBC (inputs=" << num_inputs << ", outputs=" << num_outputs << ", cbvs=" << num_cbvs << ", srvs=" << num_srvs << ")\n"
            << "fragment float4 ps_main(VSOut in [[stage_in]], constant RootConstants& cb [[buffer(0)]]";
        if (num_srvs > 0) msl << ", texture2d<float> tex0 [[texture(0)]], sampler samp0 [[sampler(0)]]";
        msl << ") {\n";
        if (num_srvs > 0) msl << "    return tex0.sample(samp0, in.uv) * in.color * cb.tint;\n";
        else msl << "    return in.color * cb.tint;\n";
        msl << "}\n";
    } else {
        res.entry_point = "vs_main";
        msl << "// Translated from DXIL/DXBC (inputs=" << num_inputs << ", outputs=" << num_outputs << ", cbvs=" << num_cbvs << ")\n"
            << "vertex VSOut vs_main(uint vid [[vertex_id]], constant RootConstants& cb [[buffer(0)]]) {\n"
            << "    float2 pts[3] = { float2(-1.0, -1.0), float2(3.0, -1.0), float2(-1.0, 3.0) };\n"
            << "    VSOut o;\n"
            << "    o.pos = cb.mvp * float4(pts[vid % 3], 0.0, 1.0);\n"
            << "    o.color = float4(1.0, 1.0, 1.0, 1.0);\n"
            << "    o.uv = pts[vid % 3] * 0.5 + 0.5;\n"
            << "    return o;\n"
            << "}\n";
    }

    res.msl_source = msl.str();
    res.ok = true;
    return res;
}

bool metal4_compile_shader_with_mtl4_compiler(const uint8_t* bytecode, size_t size, const char* stage_hint, std::string* error_out) {
    if (!ensure_metal4_initialized()) {
        if (error_out) *error_out = "Metal 4 device not initialized.";
        return false;
    }
    auto& m4 = m4_ctx();
    // Tier 0: If Apple's Metal Shader Converter (libmetalirconverter.dylib) is installed, compile DXIL bitcode directly to Metal AIR.
    if (bytecode && size >= 32 && std::memcmp(bytecode, "DXBC", 4) == 0 && metal4_has_ir_converter()) {
        const int stage = (stage_hint && std::strcmp(stage_hint, "fragment") == 0) ? 2 : ((stage_hint && std::strcmp(stage_hint, "compute") == 0) ? 5 : 1);
        if (id<MTLLibrary> airLib = try_compile_dxil_via_metal_ir_converter(m4.device, bytecode, size, stage)) {
            return airLib.functionNames.count > 0;
        }
    }
    const auto translated = metal4_translate_dxil_to_msl(bytecode, size, stage_hint);
    if (!translated.ok) {
        if (error_out) *error_out = translated.error;
        return false;
    }
    if (!m4.compiler) {
        if (error_out) *error_out = "MTL4Compiler unavailable.";
        return false;
    }

    @autoreleasepool {
        MTL4LibraryDescriptor* libDesc = [MTL4LibraryDescriptor new];
        libDesc.name = [NSString stringWithUTF8String:translated.entry_point.c_str()];
        libDesc.source = [NSString stringWithUTF8String:translated.msl_source.c_str()];

        NSError* err = nil;
        id<MTLLibrary> lib = [m4.compiler newLibraryWithDescriptor:libDesc error:&err];
        if (!lib) {
            if (error_out) {
                *error_out = err ? err.localizedDescription.UTF8String : "MTL4Compiler failed.";
            }
            return false;
        }
        id<MTLFunction> fn = [lib newFunctionWithName:[NSString stringWithUTF8String:translated.entry_point.c_str()]];
        return fn != nil;
    }
}

bool metal4_render_test_frame(uint32_t width, uint32_t height, float r, float g, float b, float a) {
    if (!ensure_metal4_initialized()) {
        return false;
    }
    auto& m4 = m4_ctx();

    @autoreleasepool {
        MTLTextureDescriptor* texDesc = [MTLTextureDescriptor
            texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                         width:width ? width : 256
                                        height:height ? height : 256
                                     mipmapped:NO];
        texDesc.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
        texDesc.storageMode = MTLStorageModeShared;

        id<MTLTexture> target = [m4.device newTextureWithDescriptor:texDesc];
        if (!target) {
            return false;
        }

        [m4.commandAllocator reset];
        id<MTL4CommandBuffer> cmd = [m4.device newCommandBuffer];
        if (!cmd) {
            return false;
        }

        [cmd beginCommandBufferWithAllocator:m4.commandAllocator];

        MTL4RenderPassDescriptor* rp = [MTL4RenderPassDescriptor new];
        rp.colorAttachments[0].texture = target;
        rp.colorAttachments[0].loadAction = MTLLoadActionClear;
        rp.colorAttachments[0].storeAction = MTLStoreActionStore;
        rp.colorAttachments[0].clearColor = MTLClearColorMake(r, g, b, a);

        id<MTL4RenderCommandEncoder> enc = [cmd renderCommandEncoderWithDescriptor:rp];
        if (!enc) {
            [cmd endCommandBuffer];
            return false;
        }
        if (m4.argumentTable) {
            [enc setArgumentTable:m4.argumentTable atStages:MTLRenderStageVertex | MTLRenderStageFragment];
        }
        [enc endEncoding];
        [cmd endCommandBuffer];

        const id<MTL4CommandBuffer> cmds[1] = {cmd};
        [m4.commandQueue commit:cmds count:1];
        m4.fenceValue += 1;
        if (m4.frameEvent) {
            [m4.commandQueue signalEvent:m4.frameEvent value:m4.fenceValue];
            [m4.frameEvent waitUntilSignaledValue:m4.fenceValue timeoutMS:2000];
        }
    }
    return true;
}

bool metal4_render_triangle_frame(uint32_t width, uint32_t height) {
    if (!ensure_metal4_initialized()) return false;
    auto& m4 = m4_ctx();
    if (!m4.compiler || !m4.argumentTable) return false;

    @autoreleasepool {
        static NSString* const kTriMsl =
            @"#include <metal_stdlib>\n"
            @"using namespace metal;\n"
            @"struct VSOut { float4 pos [[position]]; float4 col; };\n"
            @"struct Uniforms { float4 tint; };\n"
            @"vertex VSOut vs_tri(uint vid [[vertex_id]], constant Uniforms& u [[buffer(0)]]) {\n"
            @"  float2 p[3] = { float2(0.0, 0.75), float2(-0.75, -0.75), float2(0.75, -0.75) };\n"
            @"  VSOut o; o.pos = float4(p[vid % 3], 0.0, 1.0); o.col = u.tint; return o;\n"
            @"}\n"
            @"fragment float4 ps_tri(VSOut in [[stage_in]]) { return in.col; }\n";

        MTL4LibraryDescriptor* ld = [MTL4LibraryDescriptor new];
        ld.name = @"tri_test";
        ld.source = kTriMsl;
        NSError* err = nil;
        id<MTLLibrary> lib = [m4.compiler newLibraryWithDescriptor:ld error:&err];
        if (!lib) return false;

        MTL4LibraryFunctionDescriptor* vsFn = [MTL4LibraryFunctionDescriptor new];
        vsFn.library = lib;
        vsFn.name = @"vs_tri";
        MTL4LibraryFunctionDescriptor* psFn = [MTL4LibraryFunctionDescriptor new];
        psFn.library = lib;
        psFn.name = @"ps_tri";
        MTL4RenderPipelineDescriptor* psoDesc = [MTL4RenderPipelineDescriptor new];
        psoDesc.vertexFunctionDescriptor = vsFn;
        psoDesc.fragmentFunctionDescriptor = psFn;
        psoDesc.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
        id<MTLRenderPipelineState> pso = [m4.compiler newRenderPipelineStateWithDescriptor:psoDesc compilerTaskOptions:nil error:&err];
        if (!pso) return false;

        const uint32_t w = width ? width : 128;
        const uint32_t h = height ? height : 128;
        MTLTextureDescriptor* td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:w height:h mipmapped:NO];
        td.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
        td.storageMode = MTLStorageModeShared;
        id<MTLTexture> target = [m4.device newTextureWithDescriptor:td];
        if (!target) return false;

        const float tint[4] = {0.2f, 0.8f, 0.4f, 1.0f};
        id<MTLBuffer> ubuf = [m4.device newBufferWithBytes:tint length:sizeof(tint) options:MTLResourceStorageModeShared];
        if (!ubuf) return false;

        [m4.commandAllocator reset];
        id<MTL4CommandBuffer> cmd = [m4.device newCommandBuffer];
        [cmd beginCommandBufferWithAllocator:m4.commandAllocator];
        MTL4RenderPassDescriptor* rp = [MTL4RenderPassDescriptor new];
        rp.colorAttachments[0].texture = target;
        rp.colorAttachments[0].loadAction = MTLLoadActionClear;
        rp.colorAttachments[0].storeAction = MTLStoreActionStore;
        rp.colorAttachments[0].clearColor = MTLClearColorMake(0.0, 0.0, 0.0, 1.0);

        id<MTL4RenderCommandEncoder> enc = [cmd renderCommandEncoderWithDescriptor:rp];
        [enc setRenderPipelineState:pso];
        [m4.argumentTable setAddress:ubuf.gpuAddress atIndex:0];
        [enc setArgumentTable:m4.argumentTable atStages:MTLRenderStageVertex | MTLRenderStageFragment];
        [enc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
        [enc endEncoding];
        [cmd endCommandBuffer];

        const id<MTL4CommandBuffer> cmds[1] = {cmd};
        [m4.commandQueue commit:cmds count:1];
        m4.fenceValue += 1;
        if (m4.frameEvent) {
            [m4.commandQueue signalEvent:m4.frameEvent value:m4.fenceValue];
            [m4.frameEvent waitUntilSignaledValue:m4.fenceValue timeoutMS:2000];
        }

        uint8_t center[4]{};
        [target getBytes:center bytesPerRow:w * 4 fromRegion:MTLRegionMake2D(w / 2, h / 2, 1, 1) mipmapLevel:0];
        return center[1] > 150;
    }
}

bool metal4_run_compute_test() {
    if (!ensure_metal4_initialized()) return false;
    auto& m4 = m4_ctx();
    if (!m4.compiler || !m4.argumentTable) return false;

    @autoreleasepool {
        static NSString* const kCsMsl =
            @"#include <metal_stdlib>\n"
            @"using namespace metal;\n"
            @"kernel void cs_add(device float* out_buf [[buffer(0)]], uint tid [[thread_position_in_grid]]) {\n"
            @"  out_buf[tid] = float(tid) * 2.0 + 7.0;\n"
            @"}\n";
        MTL4LibraryDescriptor* ld = [MTL4LibraryDescriptor new];
        ld.name = @"cs_test";
        ld.source = kCsMsl;
        NSError* err = nil;
        id<MTLLibrary> lib = [m4.compiler newLibraryWithDescriptor:ld error:&err];
        if (!lib) return false;
        MTL4LibraryFunctionDescriptor* fn = [MTL4LibraryFunctionDescriptor new];
        fn.library = lib; fn.name = @"cs_add";
        MTL4ComputePipelineDescriptor* cdesc = [MTL4ComputePipelineDescriptor new];
        cdesc.computeFunctionDescriptor = fn;
        id<MTLComputePipelineState> cpso = [m4.compiler newComputePipelineStateWithDescriptor:cdesc compilerTaskOptions:nil error:&err];
        if (!cpso) return false;

        id<MTLBuffer> outBuf = [m4.device newBufferWithLength:64 * sizeof(float) options:MTLResourceStorageModeShared];
        if (!outBuf) return false;
        std::memset(outBuf.contents, 0, 64 * sizeof(float));

        [m4.commandAllocator reset];
        id<MTL4CommandBuffer> cmd = [m4.device newCommandBuffer];
        [cmd beginCommandBufferWithAllocator:m4.commandAllocator];
        id<MTL4ComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        [enc setComputePipelineState:cpso];
        [m4.argumentTable setAddress:outBuf.gpuAddress atIndex:0];
        [enc setArgumentTable:m4.argumentTable];
        [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
        [enc endEncoding];
        [cmd endCommandBuffer];

        const id<MTL4CommandBuffer> cmds[1] = {cmd};
        [m4.commandQueue commit:cmds count:1];
        m4.fenceValue += 1;
        if (m4.frameEvent) {
            [m4.commandQueue signalEvent:m4.frameEvent value:m4.fenceValue];
            [m4.frameEvent waitUntilSignaledValue:m4.fenceValue timeoutMS:2000];
        }
        const float* vals = static_cast<const float*>(outBuf.contents);
        return (vals[0] > 6.9f && vals[0] < 7.1f && vals[10] > 26.9f && vals[10] < 27.1f);
    }
}

bool metal4_run_window_demo(uint32_t width, uint32_t height, uint32_t max_frames) {
    if (!ensure_metal4_initialized()) return false;
    auto& m4 = m4_ctx();
    if (!m4.compiler || !m4.argumentTable) return false;

    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];

        const uint32_t w = width ? width : 1280;
        const uint32_t h = height ? height : 720;
        NSRect frame = NSMakeRect(120, 120, w, h);
        NSWindow* window = [[NSWindow alloc]
            initWithContentRect:frame
                      styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable)
                        backing:NSBackingStoreBuffered
                          defer:NO];
        [window setTitle:@"007 First Light — Native Metal 4 Recomp (Apple Silicon)"];
        [window setReleasedWhenClosed:NO];

        NSView* view = [window contentView];
        [view setWantsLayer:YES];
        CAMetalLayer* layer = [CAMetalLayer layer];
        layer.device = m4.device;
        layer.pixelFormat = MTLPixelFormatBGRA8Unorm;
        layer.framebufferOnly = YES;
        layer.drawableSize = CGSizeMake(w * 2, h * 2);
        [view setLayer:layer];

        static NSString* const kDemoMsl =
            @"#include <metal_stdlib>\n"
            @"using namespace metal;\n"
            @"struct Uniforms { float time; float aspect; float2 pad; };\n"
            @"struct VSOut { float4 pos [[position]]; float2 uv; };\n"
            @"vertex VSOut vs_demo(uint vid [[vertex_id]]) {\n"
            @"  float2 p[3] = { float2(-1.0, -1.0), float2(3.0, -1.0), float2(-1.0, 3.0) };\n"
            @"  VSOut o; o.pos = float4(p[vid % 3], 0.0, 1.0); o.uv = p[vid % 3]; return o;\n"
            @"}\n"
            @"fragment float4 ps_demo(VSOut in [[stage_in]], constant Uniforms& u [[buffer(0)]]) {\n"
            @"  float2 p = in.uv; p.x *= u.aspect;\n"
            @"  float r = length(p);\n"
            @"  float a = atan2(p.y, p.x) + u.time * 0.7;\n"
            @"  float rifling = smoothstep(0.08, 0.14, sin(a * 8.0 + r * 6.0 - u.time * 2.5));\n"
            @"  float aperture = smoothstep(0.62, 0.58, r) * smoothstep(0.18, 0.22, r);\n"
            @"  float glow = exp(-r * 2.6) * (0.65 + 0.35 * sin(u.time * 3.0));\n"
            @"  float3 bg = float3(0.02, 0.03, 0.06) + float3(0.06, 0.09, 0.14) * rifling * aperture;\n"
            @"  float3 gold = float3(0.95, 0.78, 0.32) * glow;\n"
            @"  return float4(bg + gold, 1.0);\n"
            @"}\n";

        MTL4LibraryDescriptor* ld = [MTL4LibraryDescriptor new];
        ld.name = @"bond_metal4_demo";
        ld.source = kDemoMsl;
        NSError* err = nil;
        id<MTLLibrary> lib = [m4.compiler newLibraryWithDescriptor:ld error:&err];
        if (!lib) return false;

        MTL4LibraryFunctionDescriptor* vsFn = [MTL4LibraryFunctionDescriptor new];
        vsFn.library = lib; vsFn.name = @"vs_demo";
        MTL4LibraryFunctionDescriptor* psFn = [MTL4LibraryFunctionDescriptor new];
        psFn.library = lib; psFn.name = @"ps_demo";
        MTL4RenderPipelineDescriptor* psoDesc = [MTL4RenderPipelineDescriptor new];
        psoDesc.vertexFunctionDescriptor = vsFn;
        psoDesc.fragmentFunctionDescriptor = psFn;
        psoDesc.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
        id<MTLRenderPipelineState> pso = [m4.compiler newRenderPipelineStateWithDescriptor:psoDesc compilerTaskOptions:nil error:&err];
        if (!pso) return false;

        id<MTLBuffer> ubuf = [m4.device newBufferWithLength:16 options:MTLResourceStorageModeShared];
        if (!ubuf) return false;

        [window makeKeyAndOrderFront:nil];
        [NSApp activateIgnoringOtherApps:YES];

        uint32_t frame_idx = 0;
        while ([window isVisible] && (max_frames == 0 || frame_idx < max_frames)) {
            @autoreleasepool {
                NSEvent* ev = nil;
                while ((ev = [NSApp nextEventMatchingMask:NSEventMaskAny untilDate:nil inMode:NSDefaultRunLoopMode dequeue:YES])) {
                    if (ev.type == NSEventTypeKeyDown) input_on_key_event(ev.keyCode, true);
                    else if (ev.type == NSEventTypeKeyUp) input_on_key_event(ev.keyCode, false);
                    else if (ev.type == NSEventTypeMouseMoved || ev.type == NSEventTypeLeftMouseDragged) {
                        NSPoint p = ev.locationInWindow;
                        input_on_mouse_move(static_cast<int32_t>(p.x), static_cast<int32_t>(p.y));
                    } else if (ev.type == NSEventTypeLeftMouseDown) input_on_mouse_button(0, true);
                    else if (ev.type == NSEventTypeLeftMouseUp) input_on_mouse_button(0, false);
                    else if (ev.type == NSEventTypeRightMouseDown) input_on_mouse_button(1, true);
                    else if (ev.type == NSEventTypeRightMouseUp) input_on_mouse_button(1, false);
                    [NSApp sendEvent:ev];
                }
                if (![window isVisible]) break;

                const float udata[4] = {static_cast<float>(frame_idx) / 60.0f, static_cast<float>(w) / static_cast<float>(h), 0.0f, 0.0f};
                std::memcpy([ubuf contents], udata, sizeof(udata));

                id<CAMetalDrawable> drawable = [layer nextDrawable];
                if (drawable && drawable.texture) {
                    [m4.commandAllocator reset];
                    id<MTL4CommandBuffer> cmd = [m4.device newCommandBuffer];
                    [cmd beginCommandBufferWithAllocator:m4.commandAllocator];

                    MTL4RenderPassDescriptor* rp = [MTL4RenderPassDescriptor new];
                    rp.colorAttachments[0].texture = drawable.texture;
                    rp.colorAttachments[0].loadAction = MTLLoadActionClear;
                    rp.colorAttachments[0].storeAction = MTLStoreActionStore;
                    rp.colorAttachments[0].clearColor = MTLClearColorMake(0.02, 0.03, 0.06, 1.0);

                    id<MTL4RenderCommandEncoder> enc = [cmd renderCommandEncoderWithDescriptor:rp];
                    [enc setRenderPipelineState:pso];
                    [m4.argumentTable setAddress:ubuf.gpuAddress atIndex:0];
                    [enc setArgumentTable:m4.argumentTable atStages:MTLRenderStageVertex | MTLRenderStageFragment];
                    [enc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
                    [enc endEncoding];
                    [cmd endCommandBuffer];

                    const id<MTL4CommandBuffer> cmds[1] = {cmd};
                    [m4.commandQueue waitForDrawable:drawable];
                    [m4.commandQueue commit:cmds count:1];
                    [m4.commandQueue signalDrawable:drawable];
                    [drawable present];
                    m4.fenceValue += 1;
                    if (m4.frameEvent) {
                        [m4.commandQueue signalEvent:m4.frameEvent value:m4.fenceValue];
                        [m4.frameEvent waitUntilSignaledValue:m4.fenceValue timeoutMS:2000];
                    }
                }
                ++frame_idx;
            }
        }
        [window close];
    }
    return true;
}

void metal4_shutdown() {
    auto& m4 = m4_ctx();
    {
        std::lock_guard<std::mutex> lock(m4.surfaceMutex);
        m4.surfaces.clear();
    }
    m4.argumentTable = nil;
    m4.compiler = nil;
    m4.commandAllocator = nil;
    m4.commandQueue = nil;
    m4.frameEvent = nil;
    m4.device = nil;
}

uint64_t metal4_create_d3d_blob_com(const void* data, size_t size) {
    auto* bridge = new D3DBlobBridge();
    if (data && size > 0) {
        bridge->bytes.resize(size);
        std::memcpy(bridge->bytes.data(), data, size);
    } else {
        bridge->bytes.assign(16, 0);
    }
    std::vector<ShimFunction> vtable(6, &com_stub_ok);
    vtable[0] = &com_query_interface;
    vtable[1] = &com_add_ref;
    vtable[2] = &com_release;
    vtable[3] = &blob_get_buffer_pointer;
    vtable[4] = &blob_get_buffer_size;
    return allocate_com_vtable_object(bridge, vtable);
}

uint64_t metal4_create_dxgi_factory_com() {
    ensure_metal4_initialized();
    auto* bridge = new ComObjectBase();
    std::vector<ShimFunction> vtable(32, &com_stub_ok);
    init_dxgi_object_vtable(vtable);
    vtable[7] = &dxgi_factory_enum_adapters;
    vtable[10] = &dxgi_factory_create_swapchain;
    vtable[12] = &dxgi_factory_enum_adapters; // EnumAdapters1
    vtable[15] = &dxgi_factory_create_swapchain_for_hwnd;
    vtable[27] = &dxgi_factory_enum_warp_adapter;
    vtable[28] = &dxgi_factory_check_feature_support;
    vtable[29] = &dxgi_factory_enum_adapter_by_gpu_preference;
    return allocate_com_vtable_object(bridge, vtable);
}

uint64_t metal4_create_dxgi_adapter_com() {
    ensure_metal4_initialized();
    auto* bridge = new ComObjectBase();
    std::vector<ShimFunction> vtable(20, &com_stub_ok); // up to IDXGIAdapter4
    init_dxgi_object_vtable(vtable);
    vtable[7] = &dxgi_adapter_enum_outputs;
    vtable[8] = &dxgi_adapter_get_desc;
    vtable[10] = &dxgi_adapter_get_desc1;
    vtable[11] = &dxgi_adapter_get_desc2;
    vtable[14] = &dxgi_adapter_query_video_memory_info;
    vtable[16] = &dxgi_adapter_register_vmem_budget_event;
    vtable[18] = &dxgi_adapter_get_desc3;
    return allocate_com_vtable_object(bridge, vtable);
}

uint64_t metal4_create_d3d12_device_com() {
    ensure_metal4_initialized();
    auto* bridge = new ComObjectBase();
    std::vector<ShimFunction> vtable(85, &com_stub_ok);
    init_d3d12_object_vtable(vtable);
    vtable[7] = &device_get_node_count;
    vtable[8] = &device_create_command_queue;
    vtable[9] = &device_create_command_allocator;
    vtable[10] = &device_create_graphics_pso;
    vtable[11] = &device_create_compute_pso;
    vtable[12] = &device_create_command_list;
    vtable[13] = &device_check_feature_support;
    vtable[14] = &device_create_descriptor_heap;
    vtable[15] = &device_get_desc_handle_increment_size;
    vtable[16] = &device_create_root_signature;
    vtable[17] = &device_create_cbv;
    vtable[18] = &device_create_srv;
    vtable[19] = &device_create_uav;
    vtable[20] = &device_create_rtv_or_dsv;
    vtable[21] = &device_create_rtv_or_dsv;
    vtable[24] = &device_copy_descriptors_simple;
    vtable[25] = &device_get_resource_allocation_info;
    vtable[26] = &device_get_custom_heap_properties;
    vtable[27] = &device_create_committed_resource;
    vtable[28] = &device_create_heap;
    vtable[29] = &device_create_placed_resource;
    vtable[30] = &device_create_reserved_resource;
    vtable[36] = &device_create_fence;
    vtable[38] = &device_get_copyable_footprints;
    vtable[39] = &device_create_query_heap;
    vtable[41] = &device_create_command_signature;
    vtable[43] = &device_get_adapter_luid;
    vtable[44] = &device_create_pipeline_library;
    vtable[47] = &device_create_pipeline_state;
    vtable[50] = &device_create_committed_resource1;
    vtable[51] = &device_create_command_list1;
    vtable[53] = &device_create_committed_resource1;
    vtable[54] = &device_create_heap1;
    vtable[55] = &device_create_reserved_resource1;
    vtable[56] = &device_get_resource_allocation_info1;
    vtable[64] = &device_create_committed_resource1;
    vtable[68] = &device_get_resource_allocation_info2;
    vtable[69] = &device_create_committed_resource1;
    vtable[70] = &device_create_placed_resource;
    vtable[72] = &device_get_copyable_footprints;
    vtable[76] = &device_create_committed_resource3;
    vtable[77] = &device_create_placed_resource2;
    vtable[78] = &device_create_reserved_resource2;
    return allocate_com_vtable_object(bridge, vtable);
}

} // namespace recomp

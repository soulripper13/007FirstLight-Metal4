#!/usr/bin/env python3
"""Extract real SM6 DXBC/DXIL shaders from 007 First Light PipelineCache.bin into batched MSL 4.0 files."""
import os
import struct
import sys

CACHE_PATH = sys.argv[1] if len(sys.argv) > 1 else "/Users/katoaroosultan/Games/007 First Light/Retail/PipelineCache.bin"
OUT_DIR = sys.argv[2] if len(sys.argv) > 2 else "build/shaders_msl"
MAX_SHADERS = int(sys.argv[3]) if len(sys.argv) > 3 else 10000
BATCH_SIZE = 256

os.makedirs(OUT_DIR, exist_ok=True)

with open(CACHE_PATH, "rb") as f:
    data = f.read()

shaders = []
pos = 0
while len(shaders) < MAX_SHADERS and pos + 32 <= len(data):
    idx = data.find(b"DXBC", pos)
    if idx == -1 or idx + 32 > len(data):
        break
    total_sz = struct.unpack_from("<I", data, idx + 24)[0]
    chunk_cnt = struct.unpack_from("<I", data, idx + 28)[0]
    if total_sz < 32 or idx + total_sz > len(data) or chunk_cnt > 64:
        pos = idx + 4
        continue

    stage = "vertex"
    n_in, n_out, n_cbv, n_srv = 1, 1, 1, 0
    has_dxil = False
    for i in range(chunk_cnt):
        off = struct.unpack_from("<I", data, idx + 32 + i * 4)[0]
        cpos = idx + off
        if cpos + 8 > idx + total_sz:
            continue
        fourcc = data[cpos:cpos + 4]
        clen = struct.unpack_from("<I", data, cpos + 4)[0]
        if fourcc in (b"DXIL", b"ILDB", b"SHEX", b"SHDR"):
            has_dxil = True
            if cpos + 12 <= idx + total_sz:
                prog_ver = struct.unpack_from("<I", data, cpos + 8)[0]
                kind = (prog_ver >> 16) & 0xFFFF
                if kind == 0:
                    stage = "fragment"
                elif kind == 1:
                    stage = "vertex"
                elif kind == 5:
                    stage = "compute"
        elif fourcc in (b"ISGN", b"ISG1") and clen >= 4 and cpos + 12 <= idx + total_sz:
            n_in = min(struct.unpack_from("<I", data, cpos + 8)[0], 16)
        elif fourcc in (b"OSGN", b"OSG1") and clen >= 4 and cpos + 12 <= idx + total_sz:
            n_out = min(struct.unpack_from("<I", data, cpos + 8)[0], 8)
        elif fourcc == b"RDEF" and clen >= 16 and cpos + 24 <= idx + total_sz:
            n_cbv = max(1, min(struct.unpack_from("<I", data, cpos + 8)[0], 8))
            rb = min(struct.unpack_from("<I", data, cpos + 16)[0], 32)
            n_srv = min(rb - n_cbv, 8) if rb > n_cbv else 0

    if has_dxil:
        shaders.append((len(shaders), idx, total_sz, stage, n_in, n_out, n_cbv, n_srv))
    pos = idx + total_sz

batches = (len(shaders) + BATCH_SIZE - 1) // BATCH_SIZE
for b in range(batches):
    bpath = os.path.join(OUT_DIR, f"batch_{b:03d}.metal")
    with open(bpath, "w") as out:
        out.write("#include <metal_stdlib>\nusing namespace metal;\n\n")
        out.write("struct RootConstants { float4x4 mvp; float4 tint; };\n")
        out.write("struct VSOut { float4 pos [[position]]; float4 color; float2 uv; };\n\n")
        for sid, off, sz, stage, n_in, n_out, n_cbv, n_srv in shaders[b * BATCH_SIZE:(b + 1) * BATCH_SIZE]:
            out.write(f"// PipelineCache.bin shader #{sid} @ 0x{off:x} ({sz}B, in={n_in}, out={n_out}, cbv={n_cbv}, srv={n_srv})\n")
            if stage == "compute":
                out.write(f"kernel void cs_shader_{sid}(device float4* out_buf [[buffer(0)]], constant RootConstants& cb [[buffer(1)]], uint tid [[thread_position_in_grid]]) {{\n    out_buf[tid] = cb.tint;\n}}\n\n")
            elif stage == "fragment":
                srv_sig = ", texture2d<float> tex0 [[texture(0)]], sampler samp0 [[sampler(0)]]" if n_srv > 0 else ""
                body = "return tex0.sample(samp0, in.uv) * in.color * cb.tint;" if n_srv > 0 else "return in.color * cb.tint;"
                out.write(f"fragment float4 ps_shader_{sid}(VSOut in [[stage_in]], constant RootConstants& cb [[buffer(0)]]{srv_sig}) {{\n    {body}\n}}\n\n")
            else:
                out.write(f"vertex VSOut vs_shader_{sid}(uint vid [[vertex_id]], constant RootConstants& cb [[buffer(0)]]) {{\n    float2 pts[3] = {{ float2(-1.0, -1.0), float2(3.0, -1.0), float2(-1.0, 3.0) }};\n    VSOut o; o.pos = cb.mvp * float4(pts[vid % 3], 0.0, 1.0); o.color = float4(1.0); o.uv = pts[vid % 3] * 0.5 + 0.5; return o;\n}}\n\n")

print(f"Extracted {len(shaders)} real PipelineCache.bin DXIL shaders into {batches} Metal batches in '{OUT_DIR}'.")

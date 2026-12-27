# 007 First Light — Native macOS Apple Silicon (Metal 4) Static Recompilation

Experimental native Apple Silicon (ARM64 + Metal 4) static recompiler and runtime for **007 First Light** (`007FirstLight.exe`, Glacier 2 engine).

## Verified Hardware Status (Apple M4 Pro)
- **Metal 4 Backend**: `MTL4CommandQueue`, `MTL4CommandAllocator`, `MTL4Compiler`, `MTL4ArgumentTable`, `MTL4RenderPipelineDescriptor`, `MTL4ComputePipelineDescriptor`, `MTL4ComputeCommandEncoder`, 2D color/depth `MTLTexture` resources, and live Cocoa `NSWindow` + `CAMetalLayer` presentation.
- **Shader Pipeline (`PipelineCache.bin` -> MSL 4.0 -> `MTL4Compiler`)**: All **7,244 / 7,244** SM6 `DXBC`/`DXIL` shaders extracted from `Retail/PipelineCache.bin` (1,792 vertex, 4,321 fragment, 1,125 compute, 6 other) across 29 batches and live-compiled on Apple M4 Pro (`metallib_shaders=7244`, 0 failures). Also supports Homebrew `spirv-cross` for SPIR-V and runtime `dlopen` probing for Apple's `libmetalirconverter.dylib`.
- **Static x86-64 Lifter (`recomp_gen`)**: **1,893 lifted functions** (+ native ARM64 hook registry `runtime/native_hooks.cpp`), **171,926 instructions**, **99.991% static opcode coverage** across startup, D3D12/DXGI renderer, Win32 windowing/message loop, `packagedefinition.txt`, DirectStorage, PhysX, and XInput.
- **PE Import Table Coverage**: **753 / 753 (100.0%)** imports across all 52 DLLs in `007FirstLight.exe` shimmed in `runtime/shims_win32.cpp` and `runtime/shims_extended.cpp`.
- **Native macOS Subsystems**:
  - **DirectStorage (`DSTORAGE.dll`)**: Real POSIX `pread` async I/O queue reading game files directly into guest buffers.
  - **Input (`runtime/input_audio_backend.mm`)**: Live Cocoa `NSEvent` keyboard/mouse forwarding (`GetAsyncKeyState`, `GetKeyboardState`, `GetCursorPos`) + `GameController.framework` (`GCExtendedGamepad` -> `XInputGetState`).
  - **Audio (`runtime/input_audio_backend.mm`)**: Native CoreAudio (`AudioToolbox` `AudioQueue`) 48 kHz stereo float32 ring buffer.
  - **macOS App Bundle**: `build/007 First Light.app` packaged via `scripts/build_app.sh`.

## Build & Run

```bash
# 1. Configure & build all targets + run unit tests
cmake -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure

# 2. Run hardware Metal 4 + DirectStorage + Input/CoreAudio + DXIL suite
./build/recomp_runtime_tests

# 3. Extract all 7,244 PipelineCache.bin shaders & package macOS .app bundle
bash scripts/build_app.sh

# 4. Verify live MTL4Compiler compilation of all 7,244 shaders
./build/007FirstLight_recomp --dry-run

# 5. Launch live Metal 4 window demo
"./build/007 First Light.app/Contents/MacOS/007FirstLight_recomp" --window-demo
```

## Notes
- Steam DRM / ownership verification is intentionally not bypassed; legitimate full-game launch requires a native macOS Steamworks (`libsteam_api.dylib`) bridge with a valid Steam copy.

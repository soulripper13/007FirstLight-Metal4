#pragma once

#include "recomp_runtime.hpp"

namespace recomp {

// Legitimate dynamic pass-through bridge to Valve's official native macOS Steamworks SDK (libsteam_api.dylib).
// Performs zero DRM bypass or ownership spoofing: if libsteam_api.dylib is present and the user is signed into
// the macOS Steam client, all calls forward directly to real Steam; otherwise falls back to non-owning defaults.
bool steam_bridge_is_native_loaded();
const char* steam_bridge_loaded_path();
void register_steam_bridge_shims();

} // namespace recomp

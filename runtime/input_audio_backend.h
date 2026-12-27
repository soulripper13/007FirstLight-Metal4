#pragma once

#include <cstddef>
#include <cstdint>

namespace recomp {

struct GamepadState {
    bool connected = false;
    uint16_t buttons = 0; // XINPUT_GAMEPAD_* bitmask
    uint8_t left_trigger = 0;
    uint8_t right_trigger = 0;
    int16_t thumb_lx = 0;
    int16_t thumb_ly = 0;
    int16_t thumb_rx = 0;
    int16_t thumb_ry = 0;
};

// Live macOS Cocoa keyboard/mouse + GameController.framework input state
void input_init();
void input_on_key_event(uint16_t mac_keycode, bool down);
void input_on_mouse_move(int32_t x, int32_t y);
void input_on_mouse_button(int button, bool down);
int16_t input_get_async_key_state(int vk_code);
void input_copy_keyboard_state(uint8_t out_256[256]);
void input_get_cursor_pos(int32_t* x, int32_t* y);
GamepadState input_poll_gamepad(uint32_t user_index);

// Native macOS CoreAudio (AudioToolbox AudioQueue) 48 kHz stereo float32 PCM ring-buffer output
bool audio_init(uint32_t sample_rate = 48000, uint32_t channels = 2);
size_t audio_push_pcm_f32(const float* samples, size_t frame_count);
bool audio_is_initialized();
void audio_shutdown();

} // namespace recomp

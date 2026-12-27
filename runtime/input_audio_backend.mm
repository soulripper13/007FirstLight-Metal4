#import "input_audio_backend.h"

#import <AudioToolbox/AudioToolbox.h>
#import <Foundation/Foundation.h>
#import <GameController/GameController.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstring>
#include <mutex>
#include <vector>

namespace recomp {

namespace {

std::array<std::atomic<uint8_t>, 256> g_vk_down{};
std::atomic<int32_t> g_mouse_x{640};
std::atomic<int32_t> g_mouse_y{360};

uint8_t mac_keycode_to_vk(uint16_t kc) {
    switch (kc) {
    case 0x00: return 'A';
    case 0x01: return 'S';
    case 0x02: return 'D';
    case 0x03: return 'F';
    case 0x04: return 'H';
    case 0x05: return 'G';
    case 0x06: return 'Z';
    case 0x07: return 'X';
    case 0x08: return 'C';
    case 0x09: return 'V';
    case 0x0B: return 'B';
    case 0x0C: return 'Q';
    case 0x0D: return 'W';
    case 0x0E: return 'E';
    case 0x0F: return 'R';
    case 0x10: return 'Y';
    case 0x11: return 'T';
    case 0x12: return '1';
    case 0x13: return '2';
    case 0x14: return '3';
    case 0x15: return '4';
    case 0x17: return '5';
    case 0x16: return '6';
    case 0x1A: return '7';
    case 0x1C: return '8';
    case 0x19: return '9';
    case 0x1D: return '0';
    case 0x24: return 0x0D; // VK_RETURN
    case 0x30: return 0x09; // VK_TAB
    case 0x31: return 0x20; // VK_SPACE
    case 0x33: return 0x08; // VK_BACK
    case 0x35: return 0x1B; // VK_ESCAPE
    case 0x38: return 0x10; // VK_SHIFT
    case 0x3B: return 0x11; // VK_CONTROL
    case 0x3A: return 0x12; // VK_MENU (Alt)
    case 0x7B: return 0x25; // VK_LEFT
    case 0x7C: return 0x27; // VK_RIGHT
    case 0x7D: return 0x28; // VK_DOWN
    case 0x7E: return 0x26; // VK_UP
    default: return 0;
    }
}

struct CoreAudioState {
    AudioQueueRef queue = nullptr;
    AudioQueueBufferRef buffers[3]{};
    std::mutex ring_mutex;
    std::vector<float> ring;
    size_t read_pos = 0;
    size_t write_pos = 0;
    size_t count = 0;
    uint32_t channels = 2;
    bool initialized = false;
};

CoreAudioState& audio_state() {
    static CoreAudioState st;
    return st;
}

void audio_queue_callback(void* user_data, AudioQueueRef aq, AudioQueueBufferRef buf) {
    auto* st = static_cast<CoreAudioState*>(user_data);
    float* out = static_cast<float*>(buf->mAudioData);
    const size_t total_samples = buf->mAudioDataBytesCapacity / sizeof(float);
    std::memset(out, 0, buf->mAudioDataBytesCapacity);
    {
        std::lock_guard<std::mutex> lock(st->ring_mutex);
        const size_t avail = std::min(total_samples, st->count);
        for (size_t i = 0; i < avail; ++i) {
            out[i] = st->ring[st->read_pos];
            st->read_pos = (st->read_pos + 1) % st->ring.size();
        }
        st->count -= avail;
    }
    buf->mAudioDataByteSize = buf->mAudioDataBytesCapacity;
    AudioQueueEnqueueBuffer(aq, buf, 0, nullptr);
}

} // namespace

void input_init() {
    @autoreleasepool {
        [GCController startWirelessControllerDiscoveryWithCompletionHandler:^{}];
    }
}

void input_on_key_event(uint16_t mac_keycode, bool down) {
    const uint8_t vk = mac_keycode_to_vk(mac_keycode);
    if (vk != 0) {
        g_vk_down[vk].store(down ? 0x80 : 0x00, std::memory_order_relaxed);
    }
}

void input_on_mouse_move(int32_t x, int32_t y) {
    g_mouse_x.store(x, std::memory_order_relaxed);
    g_mouse_y.store(y, std::memory_order_relaxed);
}

void input_on_mouse_button(int button, bool down) {
    const uint8_t vk = (button == 0) ? 0x01 : (button == 1 ? 0x02 : 0x04); // VK_LBUTTON/RBUTTON/MBUTTON
    g_vk_down[vk].store(down ? 0x80 : 0x00, std::memory_order_relaxed);
}

int16_t input_get_async_key_state(int vk_code) {
    if (vk_code < 0 || vk_code >= 256) return 0;
    return g_vk_down[static_cast<size_t>(vk_code)].load(std::memory_order_relaxed) ? static_cast<int16_t>(0x8000) : 0;
}

void input_copy_keyboard_state(uint8_t out_256[256]) {
    if (!out_256) return;
    for (size_t i = 0; i < 256; ++i) {
        out_256[i] = g_vk_down[i].load(std::memory_order_relaxed);
    }
}

void input_get_cursor_pos(int32_t* x, int32_t* y) {
    if (x) *x = g_mouse_x.load(std::memory_order_relaxed);
    if (y) *y = g_mouse_y.load(std::memory_order_relaxed);
}

GamepadState input_poll_gamepad(uint32_t user_index) {
    GamepadState out{};
    @autoreleasepool {
        NSArray<GCController*>* ctrls = [GCController controllers];
        if (user_index >= ctrls.count) return out;
        GCController* c = ctrls[user_index];
        GCExtendedGamepad* gp = c.extendedGamepad;
        if (!gp) return out;

        out.connected = true;
        if (gp.dpad.up.pressed) out.buttons |= 0x0001;
        if (gp.dpad.down.pressed) out.buttons |= 0x0002;
        if (gp.dpad.left.pressed) out.buttons |= 0x0004;
        if (gp.dpad.right.pressed) out.buttons |= 0x0008;
        if (gp.buttonMenu.pressed) out.buttons |= 0x0010;
        if (gp.buttonOptions.pressed) out.buttons |= 0x0020;
        if (gp.leftThumbstickButton.pressed) out.buttons |= 0x0040;
        if (gp.rightThumbstickButton.pressed) out.buttons |= 0x0080;
        if (gp.leftShoulder.pressed) out.buttons |= 0x0100;
        if (gp.rightShoulder.pressed) out.buttons |= 0x0200;
        if (gp.buttonA.pressed) out.buttons |= 0x1000;
        if (gp.buttonB.pressed) out.buttons |= 0x2000;
        if (gp.buttonX.pressed) out.buttons |= 0x4000;
        if (gp.buttonY.pressed) out.buttons |= 0x8000;

        out.left_trigger = static_cast<uint8_t>(std::clamp(gp.leftTrigger.value, 0.0f, 1.0f) * 255.0f);
        out.right_trigger = static_cast<uint8_t>(std::clamp(gp.rightTrigger.value, 0.0f, 1.0f) * 255.0f);
        out.thumb_lx = static_cast<int16_t>(std::clamp(gp.leftThumbstick.xAxis.value, -1.0f, 1.0f) * 32767.0f);
        out.thumb_ly = static_cast<int16_t>(std::clamp(gp.leftThumbstick.yAxis.value, -1.0f, 1.0f) * 32767.0f);
        out.thumb_rx = static_cast<int16_t>(std::clamp(gp.rightThumbstick.xAxis.value, -1.0f, 1.0f) * 32767.0f);
        out.thumb_ry = static_cast<int16_t>(std::clamp(gp.rightThumbstick.yAxis.value, -1.0f, 1.0f) * 32767.0f);
    }
    return out;
}

bool audio_init(uint32_t sample_rate, uint32_t channels) {
    auto& st = audio_state();
    if (st.initialized) return true;
    st.channels = channels ? channels : 2;
    st.ring.assign(static_cast<size_t>(sample_rate) * st.channels, 0.0f);
    st.read_pos = st.write_pos = st.count = 0;

    AudioStreamBasicDescription fmt{};
    fmt.mSampleRate = static_cast<Float64>(sample_rate ? sample_rate : 48000);
    fmt.mFormatID = kAudioFormatLinearPCM;
    fmt.mFormatFlags = kAudioFormatFlagIsFloat | kAudioFormatFlagIsPacked;
    fmt.mBitsPerChannel = 32;
    fmt.mChannelsPerFrame = st.channels;
    fmt.mFramesPerPacket = 1;
    fmt.mBytesPerFrame = st.channels * sizeof(float);
    fmt.mBytesPerPacket = fmt.mBytesPerFrame;

    OSStatus err = AudioQueueNewOutput(&fmt, &audio_queue_callback, &st, nullptr, nullptr, 0, &st.queue);
    if (err != noErr || !st.queue) {
        // Headless sandbox may have no audio device; ring buffer remains usable.
        st.initialized = true;
        return true;
    }

    const UInt32 buf_bytes = 1024 * fmt.mBytesPerFrame;
    for (int i = 0; i < 3; ++i) {
        if (AudioQueueAllocateBuffer(st.queue, buf_bytes, &st.buffers[i]) == noErr && st.buffers[i]) {
            std::memset(st.buffers[i]->mAudioData, 0, buf_bytes);
            st.buffers[i]->mAudioDataByteSize = buf_bytes;
            AudioQueueEnqueueBuffer(st.queue, st.buffers[i], 0, nullptr);
        }
    }
    AudioQueueStart(st.queue, nullptr);
    st.initialized = true;
    return true;
}

size_t audio_push_pcm_f32(const float* samples, size_t frame_count) {
    auto& st = audio_state();
    if (!st.initialized || !samples || frame_count == 0) return 0;
    const size_t total = frame_count * st.channels;
    std::lock_guard<std::mutex> lock(st.ring_mutex);
    const size_t space = st.ring.size() - st.count;
    const size_t to_write = std::min(total, space);
    for (size_t i = 0; i < to_write; ++i) {
        st.ring[st.write_pos] = samples[i];
        st.write_pos = (st.write_pos + 1) % st.ring.size();
    }
    st.count += to_write;
    return to_write / st.channels;
}

bool audio_is_initialized() {
    return audio_state().initialized;
}

void audio_shutdown() {
    auto& st = audio_state();
    if (st.queue) {
        AudioQueueStop(st.queue, true);
        AudioQueueDispose(st.queue, true);
        st.queue = nullptr;
    }
    st.initialized = false;
}

} // namespace recomp

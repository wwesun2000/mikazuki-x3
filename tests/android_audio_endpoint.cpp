// Device regression. Link with --wrap=AAudioStream_write and --wrap=AAudioStreamBuilder_openStream.
#include "../port/platform/windows/project_audio.hpp"
#include <aaudio/AAudio.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <string_view>
#include <thread>

using namespace kx3::platform::windows;
using namespace std::chrono_literals;
namespace {
std::string_view mode;
std::atomic<int> opened{}, calls{}, accepted{};
}
extern "C" aaudio_result_t __real_AAudioStreamBuilder_openStream(AAudioStreamBuilder*, AAudioStream**);
extern "C" aaudio_result_t __wrap_AAudioStreamBuilder_openStream(AAudioStreamBuilder* builder, AAudioStream** stream) {
    ++opened;
    return __real_AAudioStreamBuilder_openStream(builder, stream);
}
extern "C" aaudio_result_t __real_AAudioStream_write(AAudioStream*, const void*, int32_t, int64_t);
extern "C" aaudio_result_t __wrap_AAudioStream_write(AAudioStream* stream, const void* data, int32_t count, int64_t timeout) {
    const int call = ++calls;
    if (mode == "persistent") return 0;
    if (call == 2) return mode == "disconnect" ? AAUDIO_ERROR_DISCONNECTED : 0;
    if (call == 3 && mode == "timeout") return AAUDIO_ERROR_TIMEOUT;
    if (call == 1) count = std::min(count, 137);
    const auto* samples = static_cast<const int16_t*>(data);
    for (int i = 0; i < count; ++i) {
        if (samples[2*i] != (accepted + i) % 800 || samples[2*i+1] != -samples[2*i])
            return AAUDIO_ERROR_ILLEGAL_ARGUMENT;
    }
    const auto written = __real_AAudioStream_write(stream, data, count, timeout);
    if (written > 0) accepted += written;
    return written;
}
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    mode = argv[1];
    try {
        WaveOutput output;
        StereoBlock block{};
        for (int i = 0; i < 800; ++i) {
            block[2*i] = i;
            block[2*i+1] = -i;
        }
        for (int i = 0; i < 24; ++i) output.submit(block);
        const auto until = std::chrono::steady_clock::now() + 3s;
        while (accepted != 24*800 && std::chrono::steady_clock::now() < until) {
            output.played_frames();
            std::this_thread::sleep_for(5ms);
        }
        std::printf("accepted=%d streams=%d writes=%d\n", accepted.load(), opened.load(), calls.load());
        return accepted == 24*800 && opened == (mode == "disconnect" ? 2 : 1) ? 0 : 1;
    } catch (const std::exception& e) {
        std::printf("%s after %d writes and %d frames\n", e.what(), calls.load(), accepted.load());
        return mode == "persistent" && calls >= 2 && calls <= 10 && accepted == 0 ? 0 : 1;
    }
}

#include "../windows/project_audio.hpp"
#include <aaudio/AAudio.h>
#include <android/log.h>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>
namespace kx3::platform::windows {
struct WaveOutput::Device {
    AAudioStream* stream=nullptr;
    std::mutex mutex;
    std::condition_variable changed;
    std::deque<StereoBlock> pending;
    bool closing=false;
    std::exception_ptr failure;
    std::atomic<std::uint32_t> frames{0};
    std::thread worker;
    void check(aaudio_result_t r,const char* what){if(r<0)throw std::runtime_error(std::string(what)+": "+AAudio_convertResultToText(r));}
    void open_stream(){
        AAudioStreamBuilder* builder=nullptr;check(AAudio_createStreamBuilder(&builder),"Create audio");
        AAudioStreamBuilder_setDirection(builder,AAUDIO_DIRECTION_OUTPUT);
        AAudioStreamBuilder_setFormat(builder,AAUDIO_FORMAT_PCM_I16);
        AAudioStreamBuilder_setChannelCount(builder,2);AAudioStreamBuilder_setSampleRate(builder,48000);
        AAudioStreamBuilder_setSharingMode(builder,AAUDIO_SHARING_MODE_SHARED);
        AAudioStreamBuilder_setPerformanceMode(builder,AAUDIO_PERFORMANCE_MODE_NONE);
        const auto opened=AAudioStreamBuilder_openStream(builder,&stream);AAudioStreamBuilder_delete(builder);check(opened,"Open audio");
        if(AAudioStream_getSampleRate(stream)!=48000 || AAudioStream_getChannelCount(stream)!=2 || AAudioStream_getFormat(stream)!=AAUDIO_FORMAT_PCM_I16)
            throw std::runtime_error("Audio device did not accept 48 kHz stereo PCM");
    }
    void close_stream(){
        if(!stream)return;
        __android_log_print(ANDROID_LOG_INFO,"MikazukiX3","Audio stream: %lld frames written, %d xruns",
            static_cast<long long>(AAudioStream_getFramesWritten(stream)),AAudioStream_getXRunCount(stream));
        AAudioStream_requestStop(stream);AAudioStream_close(stream);stream=nullptr;
    }
    void run(){try{
        open_stream();
        // Accumulate a small lead before starting the hardware clock.
        {std::unique_lock lock(mutex);
            changed.wait(lock,[&]{return closing || pending.size()>=8;});
            if(closing)return;
        }
        check(AAudioStream_requestStart(stream),"Start audio");
        std::uint32_t prior_frames=0;
        unsigned stalls=0;
        for(;;){
            StereoBlock block;
            {std::unique_lock lock(mutex);changed.wait(lock,[&]{return closing||!pending.empty();});if(closing)break;
                block=pending.front();pending.pop_front();}changed.notify_all();
            int at=0;while(at<800){
                {std::lock_guard lock(mutex);if(closing)return;}
                const auto n=AAudioStream_write(stream,block.data()+2*at,800-at,100000000);
                if(n==0 || n==AAUDIO_ERROR_TIMEOUT || n==AAUDIO_ERROR_DISCONNECTED){
                    // Retry the unwritten suffix only. Bound the delay if the endpoint stays unavailable.
                    if(++stalls>=4)throw std::runtime_error("Audio endpoint did not resume");
                    if(n==AAUDIO_ERROR_DISCONNECTED){
                        prior_frames=frames.load();
                        close_stream();open_stream();check(AAudioStream_requestStart(stream),"Restart audio");
                    }
                    continue;
                }
                check(n,"Write original audio");
                at+=n;stalls=0;
                frames=prior_frames+std::uint32_t(AAudioStream_getFramesRead(stream));
            }
        }
    }catch(...){std::lock_guard lock(mutex);failure=std::current_exception();changed.notify_all();}}
    ~Device(){
        {std::lock_guard lock(mutex);closing=true;}changed.notify_all();if(worker.joinable())worker.join();
        close_stream();
    }
};
WaveOutput::WaveOutput():device_(std::make_unique<Device>()){device_->worker=std::thread(&Device::run,device_.get());}
WaveOutput::~WaveOutput()=default;
void WaveOutput::submit(const StereoBlock& b){auto& d=*device_;std::unique_lock lock(d.mutex);
    d.changed.wait(lock,[&]{return d.pending.size()<8||d.failure||d.closing;});
    if(d.failure)std::rethrow_exception(d.failure);if(d.closing)throw std::runtime_error("Audio device is closing");
    d.pending.push_back(b);lock.unlock();d.changed.notify_all();}
std::uint32_t WaveOutput::played_frames()const{std::lock_guard lock(device_->mutex);if(device_->failure)std::rethrow_exception(device_->failure);return device_->frames.load();}
}

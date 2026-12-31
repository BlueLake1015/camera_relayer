#include "capture/Sound.h"

#include <map>
#include <mutex>

#include "capture/Miniaudio.h"

namespace relay::capture {
namespace {

// One connection to the sound system for the whole program. ALSA before PulseAudio, because a relay
// that runs as a service has no PulseAudio.
ma_context* context() {
  static ma_context c;
  static const bool ok = [] {
    static const ma_backend backends[] = {ma_backend_wasapi, ma_backend_dsound, ma_backend_alsa, ma_backend_pulseaudio};
    auto config = ma_context_config_init();
    config.threadPriority = ma_thread_priority_default;
    return ma_context_init(backends, static_cast<ma_uint32>(std::size(backends)), &config, &c) == MA_SUCCESS;
  }();
  return ok ? &c : nullptr;
}
std::mutex listMu;  // the list belongs to the context

template <class Fn>
void each(Fn fn) {  // with listMu held
  auto* c = context();
  ma_device_info* list = nullptr;
  ma_uint32 count = 0;
  if (!c || ma_context_get_devices(c, nullptr, nullptr, &list, &count) != MA_SUCCESS) return;
  std::map<std::string, int> seen;
  for (ma_uint32 i = 0; i < count; ++i) {
    // ALSA also lists its converters and other things that are no input.
    if (c->backend == ma_backend_alsa) {
      const std::string id = list[i].id.alsa;
      if (id.find(':') == id.npos && id != "default" && id != "pulse" && id != "pipewire") continue;
    }
    const std::string name = util::plainText(list[i].name, 250);
    const int n = ++seen[name];
    if (!name.empty()) fn(n > 1 ? name + " #" + std::to_string(n) : name, list[i].id);
  }
}

}  // namespace

std::vector<Microphone> microphones() {
  std::vector<Microphone> out;
  std::lock_guard lock(listMu);
  each([&](const std::string& id, const ma_device_id&) { out.push_back({id, id}); });
  return out;
}

SoundInput::SoundInput() = default;
SoundInput::~SoundInput() {
  if (device_) ma_device_uninit(device_.get());
}

std::string SoundInput::open(const std::string& id, Receive receive) {
  std::lock_guard lock(listMu);
  ma_device_id found;
  bool any = false;
  each([&](const std::string& name, const ma_device_id& d) {
    if (name == id) found = d, any = true;
  });
  if (!any) return "The sound input '" + id + "' is not connected";
  receive_ = std::move(receive);
  auto config = ma_device_config_init(ma_device_type_capture);
  config.capture.pDeviceID = &found;
  config.capture.format = ma_format_s16;
  config.capture.channels = kChannels;
  config.sampleRate = kRate;
  config.periodSizeInMilliseconds = 20;
  config.dataCallback = reinterpret_cast<ma_device_data_proc>(&SoundInput::data);
  config.pUserData = this;
  device_ = std::make_unique<ma_device>();
  if (const auto rc = ma_device_init(context(), &config, device_.get()); rc != MA_SUCCESS) {
    device_.reset();
    return "The sound input '" + id + "' cannot be used: " + ma_result_description(rc);
  }
  if (const auto rc = ma_device_start(device_.get()); rc != MA_SUCCESS) {
    ma_device_uninit(device_.get());
    device_.reset();
    return "The sound input '" + id + "' does not start: " + ma_result_description(rc);
  }
  return "";
}

void SoundInput::data(ma_device* d, void*, const void* in, unsigned frames) {
  auto* self = static_cast<SoundInput*>(d->pUserData);
  if (in && frames) self->receive_(static_cast<const int16_t*>(in), frames);
}

}  // namespace relay::capture

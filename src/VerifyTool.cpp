#include "VerifyTool.h"

#include <iostream>

#include "media/Ffmpeg.h"
#include "security/MediaSigning.h"

namespace relay {

using namespace vss::media;

int verifyInput(const VerifyOptions& o) {
  std::string root;
  if (!o.rootFile.empty()) {
    const auto text = util::readFile(o.rootFile);
    if (!text || describeCertificate(*text).is_null()) {
      std::cerr << "no certificate in " << o.rootFile << "\n";
      return 2;
    }
    root = *text;
  }
  avformat_network_init();
  av_log_set_level(AV_LOG_ERROR);
  AVFormatContext* ic = nullptr;
  Dict options;
  if (o.input.rfind("rtsp", 0) == 0) options.set("rtsp_transport", "tcp");
  if (o.insecure) options.set("tls_verify", "0");
  int rc = avformat_open_input(&ic, o.input.c_str(), nullptr, options.ptr());
  if (rc >= 0) rc = avformat_find_stream_info(ic, nullptr);
  const int v = rc >= 0 ? av_find_best_stream(ic, AVMEDIA_TYPE_VIDEO, -1, -1, nullptr, 0) : -1;
  if (v < 0 || !nal::supported(ic->streams[v]->codecpar->codec_id)) {
    std::cerr << (rc < 0 ? "cannot open the input: " + averr(rc) : "the input has no H.264 or H.265 video") << "\n";
    avformat_close_input(&ic);
    return 2;
  }
  const auto& par = *ic->streams[v]->codecpar;
  const nal::Splitter splitter(par);
  Verifier verifier(par.codec_id, root);
  AVPacket* pkt = av_packet_alloc();
  uint64_t frames = 0;
  bool key = false;
  const int64_t end = o.seconds ? util::steadyMs() + o.seconds * int64_t{1000} : INT64_MAX;
  while (util::steadyMs() < end && av_read_frame(ic, pkt) >= 0) {
    if (pkt->stream_index == v && (key = key || (pkt->flags & AV_PKT_FLAG_KEY))) {
      ++frames;
      if (verifier.check(splitter.split(pkt->data, static_cast<size_t>(pkt->size)), pkt->flags & AV_PKT_FLAG_KEY) && !o.quiet) {
        const auto j = verifier.toJson();
        std::cout << util::isoTime(j["signed_at"]) << "  " << j["state"].get<std::string>() << "  key "
                  << (j.contains("certificate") ? j["certificate"].value("serial", "").substr(0, 16) : "-")
                  << (j["detail"].get<std::string>().empty() ? "" : "  " + j["detail"].get<std::string>()) << "\n";
      }
    }
    av_packet_unref(pkt);
  }
  av_packet_free(&pkt);
  avformat_close_input(&ic);
  const auto j = verifier.toJson();
  const bool good = verifier.state() == Verifier::State::Valid && !j["invalid"].get<uint64_t>();
  std::cout << (good ? "VALID" : j["invalid"].get<uint64_t>() ? "INVALID" : j["valid"].get<uint64_t>() ? "UNTRUSTED" : "UNSIGNED") << ": " << frames
            << " frames, " << j["valid"] << " parts valid, " << j["invalid"] << " changed, " << j["incomplete"] << " incomplete, "
            << j["key_changes"] << " key changes";
  if (j.contains("certificate")) std::cout << ", signed by " << j["signer"].get<std::string>();
  std::cout << std::endl;
  return good ? 0 : 1;
}

}  // namespace relay

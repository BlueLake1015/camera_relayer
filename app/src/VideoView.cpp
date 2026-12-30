#include "VideoView.h"

#include <QDateTime>
#include <QKeyEvent>
#include <QPainter>
#include <QTemporaryFile>

#include "Theme.h"
#include "media/Ffmpeg.h"
#include "media/Nal.h"
#include "security/MediaSigning.h"
#include "transcode/CodecUtil.h"

using namespace vss::media;
using namespace vss::transcode::detail;

VideoView::VideoView(QWidget* parent) : QWidget(parent) {
  auto policy = QSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
  policy.setHeightForWidth(true);
  setSizePolicy(policy);
  setMinimumSize(320, 180);
  setAttribute(Qt::WA_OpaquePaintEvent);
  setFocusPolicy(Qt::ClickFocus);
  setAccessibleName(tr("Live picture"));
  initFFmpeg();
}

VideoView::~VideoView() { stop(); }

void VideoView::stop() {
  stop_ = true;
  if (thread_.joinable()) thread_.join();
  speaker_.stop();
  loudness_ = 0;
  ++generation_;  // messages of the thread that are still on the way are ignored
  QMutexLocker lock(&mutex_);
  image_ = {};
  pending_ = false;
  update();
}

void VideoView::play(const Stream& stream) {
  stop();
  stop_ = false;
  frames_ = 0;
  setMessage(tr("Connecting …"));
  thread_ = std::thread([this, stream] { run(stream); });
}

void VideoView::setMessage(const QString& text) {
  message_ = text;
  update();
}

int VideoView::interrupted(void* o) {
  auto* self = static_cast<VideoView*>(o);
  return self->stop_ || QDateTime::currentMSecsSinceEpoch() > self->deadline_;
}

void VideoView::run(Stream stream) {
  const int generation = generation_;
  const auto later = [&](auto fn) { QMetaObject::invokeMethod(this, [this, generation, fn] { if (generation == generation_) fn(); }, Qt::QueuedConnection); };
  const auto extend = [&] { deadline_ = QDateTime::currentMSecsSinceEpoch() + 10000; };
  QString error;

  QTemporaryFile root;
  if (root.open()) {
    root.write(stream.rootPem);
    root.flush();
  }
  Dict options;
  options.set("rtsp_transport", "tcp");
  options.set("ca_file", root.fileName().toStdString());
  // The root belongs to this one relay, and every certificate of it has this name. The address
  // in use may be one that the relay does not know, behind a router.
  options.set("verifyhost", "localhost");
  options.set("analyzeduration", "1000000");
  options.set("fflags", "nobuffer");
  extend();
  AVFormatContext* ic = avformat_alloc_context();
  ic->interrupt_callback = {&VideoView::interrupted, this};
  int rc = avformat_open_input(&ic, stream.url.toUtf8().constData(), nullptr, options.ptr());
  if (rc >= 0) rc = avformat_find_stream_info(ic, nullptr);
  const int v = rc >= 0 ? av_find_best_stream(ic, AVMEDIA_TYPE_VIDEO, -1, -1, nullptr, 0) : -1;
  std::string why;
  CodecCtxPtr decoder;
  if (v >= 0) decoder = openDecoder(ic->streams[v]->codecpar, ic->streams[v]->time_base, why, 2);
  if (rc < 0) error = QString::fromStdString(averr(rc));
  else if (!decoder) error = v < 0 ? tr("The stream has no video") : QString::fromStdString(why);
  if (decoder) {
    const int codec = ic->streams[v]->codecpar->codec_id;
    const relay::nal::Splitter splitter(*ic->streams[v]->codecpar);
    relay::Verifier verifier(codec, stream.rootPem.toStdString());
    auto last = relay::Verifier::State::Waiting;
    AvPacketPtr packet(av_packet_alloc());
    FramePtr frame(av_frame_alloc());
    SwsContext* scaler = nullptr;
    // Sound is only decoded while somebody wants to hear it.
    const int a = av_find_best_stream(ic, AVMEDIA_TYPE_AUDIO, -1, v, nullptr, 0);
    CodecCtxPtr hear;
    std::unique_ptr<SwrContext, SwrDeleter> resampler;
    bool deaf = false;
    std::vector<int16_t> samples;
    const auto play = [&] {
      if (!sound_ || deaf) {
        if (!sound_) deaf = false;
        if (hear) speaker_.stop(), hear.reset(), resampler.reset(), loudness_ = 0;
        return;
      }
      if (!hear) {
        QString problem;
        hear = openDecoder(ic->streams[a]->codecpar, ic->streams[a]->time_base, why, 1);
        if (!hear) problem = QString::fromStdString(why);
        if (!hear || !speaker_.start(&problem)) {
          deaf = true;
          hear.reset();
          return later([this, problem] { emit soundFailed(problem); });
        }
      }
      avcodec_send_packet(hear.get(), packet.get());
      while (avcodec_receive_frame(hear.get(), frame.get()) >= 0) {
        if (!resampler) {
          SwrContext* s = nullptr;
          const AVChannelLayout stereo = AV_CHANNEL_LAYOUT_STEREO;
          if (swr_alloc_set_opts2(&s, &stereo, AV_SAMPLE_FMT_S16, 48000, &frame->ch_layout, static_cast<AVSampleFormat>(frame->format), frame->sample_rate, 0, nullptr) >= 0) swr_init(s);
          resampler.reset(s);
        }
        const int most = resampler ? swr_get_out_samples(resampler.get(), frame->nb_samples) : 0;
        samples.resize(static_cast<size_t>(std::max(0, most)) * 2);
        auto* out = reinterpret_cast<uint8_t*>(samples.data());
        const int n = most > 0 ? swr_convert(resampler.get(), &out, most, const_cast<const uint8_t**>(frame->extended_data), frame->nb_samples) : 0;
        if (n > 0) {
          speaker_.write(samples.data(), static_cast<size_t>(n));
          int top = 0;
          for (int i = 0; i < n * 2; ++i) top = std::max(top, std::abs(int{samples[static_cast<size_t>(i)]}));
          loudness_ = top;
        }
        av_frame_unref(frame.get());
      }
    };
    extend();
    while (!stop_ && (rc = av_read_frame(ic, packet.get())) >= 0) {
      extend();
      if (packet->stream_index == v) {
        const bool checked = verifier.check(splitter.split(packet->data, static_cast<size_t>(packet->size)), packet->flags & AV_PKT_FLAG_KEY);
        if (checked || verifier.state() != last) {
          last = verifier.state();
          const auto detail = QString::fromStdString(verifier.toJson().value("detail", ""));
          later([this, state = QString(relay::Verifier::stateName(last)), detail] { emit signatureChecked(state, detail); });
        }
        avcodec_send_packet(decoder.get(), packet.get());
        while (avcodec_receive_frame(decoder.get(), frame.get()) >= 0) {
          ++frames_;
          // Pictures that nobody would see: the last one has not been painted yet.
          if (!pending_ && frame->width > 0) {
            QSize size = QSize(frame->width, frame->height).scaled(targetWidth_, targetHeight_, Qt::KeepAspectRatio);
            size = {std::max(2, size.width() & ~1), std::max(2, size.height() & ~1)};
            scaler = sws_getCachedContext(scaler, frame->width, frame->height, static_cast<AVPixelFormat>(frame->format), size.width(), size.height(),
                                          AV_PIX_FMT_BGRA, SWS_BILINEAR, nullptr, nullptr, nullptr);
            QImage image(size, QImage::Format_RGB32);
            if (scaler && !image.isNull()) {
              uint8_t* data[4] = {image.bits()};
              const int stride[4] = {static_cast<int>(image.bytesPerLine())};
              sws_scale(scaler, frame->data, frame->linesize, 0, frame->height, data, stride);
              QMutexLocker lock(&mutex_);
              image_ = std::move(image);
              pending_ = true;
              later([this] { update(); });
            }
          }
          av_frame_unref(frame.get());
        }
      }
      if (a >= 0 && packet->stream_index == a) play();
      av_packet_unref(packet.get());
    }
    sws_freeContext(scaler);
    if (!stop_) error = rc == AVERROR_EOF ? tr("The relay closed the connection") : QString::fromStdString(averr(rc));
  }
  avformat_close_input(&ic);
  if (!stop_) later([this, error] { emit ended(error); });
}

static bool steers(int key) {
  return key == Qt::Key_Left || key == Qt::Key_Right || key == Qt::Key_Up || key == Qt::Key_Down || key == Qt::Key_Plus || key == Qt::Key_Minus;
}

void VideoView::keyPressEvent(QKeyEvent* e) {
  if (!steers(e->key())) return QWidget::keyPressEvent(e);
  if (e->isAutoRepeat()) return;
  keys_.insert(e->key());
  const auto axis = [&](int more, int less) { return int(keys_.contains(more)) - int(keys_.contains(less)); };
  emit steered(axis(Qt::Key_Right, Qt::Key_Left), axis(Qt::Key_Up, Qt::Key_Down), axis(Qt::Key_Plus, Qt::Key_Minus));
}

void VideoView::keyReleaseEvent(QKeyEvent* e) {
  if (!steers(e->key())) return QWidget::keyReleaseEvent(e);
  if (e->isAutoRepeat() || !keys_.remove(e->key())) return;
  const auto axis = [&](int more, int less) { return int(keys_.contains(more)) - int(keys_.contains(less)); };
  emit steered(axis(Qt::Key_Right, Qt::Key_Left), axis(Qt::Key_Up, Qt::Key_Down), axis(Qt::Key_Plus, Qt::Key_Minus));
}

void VideoView::focusOutEvent(QFocusEvent*) {
  if (!keys_.isEmpty()) emit steered(0, 0, 0);
  keys_.clear();
  update();
}

void VideoView::resizeEvent(QResizeEvent*) {
  const auto ratio = devicePixelRatioF();
  targetWidth_ = std::max(2, static_cast<int>(width() * ratio));
  targetHeight_ = std::max(2, static_cast<int>(height() * ratio));
}

void VideoView::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.fillRect(rect(), QColor("#0c0c0c"));
  QImage image;
  {
    QMutexLocker lock(&mutex_);
    image = image_;
    pending_ = false;
  }
  if (image.isNull()) {
    p.setPen(QColor("#b4b4b4"));
    p.drawText(rect().adjusted(20, 20, -20, -20), Qt::AlignCenter | Qt::TextWordWrap, message_);
    return;
  }
  const QSize size = image.size().scaled(this->size(), Qt::KeepAspectRatio);
  p.setRenderHint(QPainter::SmoothPixmapTransform);
  p.drawImage(QRect(QPoint((width() - size.width()) / 2, (height() - size.height()) / 2), size), image);
  if (hasFocus()) {
    p.setPen(QPen(palette().color(QPalette::Highlight), 2));
    p.drawRect(rect().adjusted(1, 1, -1, -1));
  }
}

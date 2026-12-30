#include "VideoView.h"

#include <QDateTime>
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
  setAccessibleName(tr("Live picture"));
  initFFmpeg();
}

VideoView::~VideoView() { stop(); }

void VideoView::stop() {
  stop_ = true;
  if (thread_.joinable()) thread_.join();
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
      av_packet_unref(packet.get());
    }
    sws_freeContext(scaler);
    if (!stop_) error = rc == AVERROR_EOF ? tr("The relay closed the connection") : QString::fromStdString(averr(rc));
  }
  avformat_close_input(&ic);
  if (!stop_) later([this, error] { emit ended(error); });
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
}

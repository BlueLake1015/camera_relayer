#pragma once
// Live picture of one camera. It is received like by any other receiver, over RTSPS, and the
// signatures in it are checked here, at the end of the way.
#include <QImage>
#include <QMutex>
#include <QWidget>
#include <atomic>
#include <thread>

class VideoView : public QWidget {
  Q_OBJECT
 public:
  explicit VideoView(QWidget* parent = nullptr);
  ~VideoView() override;

  struct Stream {
    QString url;
    QByteArray rootPem;  // trusted for the connection and for signatures
  };
  void play(const Stream& stream);
  void stop();
  bool playing() const { return thread_.joinable(); }
  void setMessage(const QString& text);
  quint64 frames() const { return frames_; }

  QSize sizeHint() const override { return {560, 315}; }
  bool hasHeightForWidth() const override { return true; }
  int heightForWidth(int w) const override { return w * 9 / 16; }

 signals:
  void ended(const QString& error);
  // "valid", "invalid", "untrusted", "unsigned" or "waiting"
  void signatureChecked(const QString& state, const QString& detail);

 protected:
  void paintEvent(QPaintEvent*) override;
  void resizeEvent(QResizeEvent*) override;

 private:
  void run(Stream stream);
  static int interrupted(void* self);

  std::thread thread_;
  std::atomic<bool> stop_{false};
  std::atomic<qint64> deadline_{0};
  std::atomic<int> targetWidth_{640}, targetHeight_{360};
  std::atomic<quint64> frames_{0};
  std::atomic<bool> pending_{false};
  int generation_ = 0;
  QMutex mutex_;
  QImage image_;
  QString message_;
};

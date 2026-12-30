#pragma once
// Live picture of one camera. It is received like by any other receiver, over RTSPS, and the
// signatures in it are checked here, at the end of the way.
#include <QImage>
#include <QMutex>
#include <QSet>
#include <QWidget>
#include <atomic>
#include <thread>

#include "Audio.h"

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
  void setSound(bool on) { sound_ = on; }
  void setQuiet(bool on) { speaker_.setQuiet(on); }  // while somebody speaks here
  int loudness() const { return loudness_; }         // of the last sound, 0 to 32767

  QSize sizeHint() const override { return {560, 315}; }
  bool hasHeightForWidth() const override { return true; }
  int heightForWidth(int w) const override { return w * 9 / 16; }

 signals:
  void ended(const QString& error);
  // "valid", "invalid", "untrusted", "unsigned" or "waiting"
  void signatureChecked(const QString& state, const QString& detail);
  void soundFailed(const QString& error);
  // Arrow keys, + and - while the picture has the focus: directions of -1, 0 or 1
  void steered(int x, int y, int zoom);

 protected:
  void paintEvent(QPaintEvent*) override;
  void resizeEvent(QResizeEvent*) override;
  void keyPressEvent(QKeyEvent*) override;
  void keyReleaseEvent(QKeyEvent*) override;
  void focusInEvent(QFocusEvent*) override { update(); }
  void focusOutEvent(QFocusEvent*) override;

 private:
  void run(Stream stream);
  static int interrupted(void* self);

  std::thread thread_;
  std::atomic<bool> stop_{false};
  std::atomic<qint64> deadline_{0};
  std::atomic<int> targetWidth_{640}, targetHeight_{360};
  std::atomic<quint64> frames_{0};
  std::atomic<bool> pending_{false};
  std::atomic<bool> sound_{false};
  std::atomic<int> loudness_{0};
  Speaker speaker_;
  QSet<int> keys_;
  int generation_ = 0;
  QMutex mutex_;
  QImage image_;
  QString message_;
};

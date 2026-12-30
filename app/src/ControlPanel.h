#pragma once
// Moves a camera, plays its sound and speaks through it. It lies below the live picture and only
// shows what this camera can do.
#include <QByteArray>
#include <QJsonObject>
#include <QTimer>
#include <QWidget>
#include <mutex>

#include "Api.h"
#include "Audio.h"

class QComboBox;
class QFrame;
class QLabel;
class QProgressBar;
class QPushButton;

class ControlPanel : public QWidget {
  Q_OBJECT
 public:
  explicit ControlPanel(Api& api, QWidget* parent = nullptr);
  ~ControlPanel() override;
  void show(const QString& camera);  // another one, or "" for none
  void refresh(const QJsonObject& camera);  // from the status of the relay
  // Speeds from -1 to 1, zero stops. Also from the keyboard, see VideoView.
  void steer(double x, double y, double zoom);

 signals:
  void soundWanted(bool on);
  void speaking(bool on);
  void changed();  // ask for the status now

 private:
  struct Speed {
    double x = 0, y = 0, zoom = 0;
    bool operator==(const Speed&) const = default;
    bool none() const { return *this == Speed{}; }
  };
  QPushButton* hold(const QString& text, const QString& name, double x, double y, double zoom);
  void pump();
  void command(const QJsonObject& c, const QString& done = {});
  void savePosition();
  void deletePosition();

  void beginSpeaking();
  void endSpeaking();
  void sendSound();
  void hangUp();
  void say(const QString& text, bool problem = false);

  Api& api_;
  QString camera_;
  QFrame* card_;
  QWidget *move_, *zoom_, *positions_, *sound_, *speech_;
  QComboBox *preset_, *speed_;
  QPushButton *home_, *go_, *save_, *delete_, *listen_, *speak_;
  QProgressBar* level_;
  QLabel* note_;
  QTimer renew_, send_;

  Speed wanted_, sent_;
  bool moving_ = false;  // a request is on its way

  Microphone microphone_;
  bool held_ = false, asking_ = false, sending_ = false;
  QString session_;
  std::mutex mutex_;
  QByteArray heard_;  // G.711, from the thread of the microphone
  std::atomic<int> loudness_{0};
};

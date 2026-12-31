#pragma once
// Pages of the main window. All of them show the same status, which the window asks for every two
// seconds.
#include <QJsonObject>
#include <QVector>
#include <QWidget>

#include "Api.h"
#include "Format.h"

class Chart;
class ControlPanel;
class VideoView;
class QCheckBox;
class QComboBox;
class QFormLayout;
class QFrame;
class QGridLayout;
class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QTableWidget;
class QTabWidget;

struct Relay {  // what is known about the relay
  QJsonObject status;
  QVector<QJsonObject> events;
  qint64 clockOffset = 0;
  qint64 now() const;
  QJsonObject camera(const QString& id) const;
  QString cameraName(const QString& id) const;
};

class Page : public QWidget {
  Q_OBJECT
 public:
  Page(Api& api, Relay& relay) : api_(api), relay_(relay) {}
  virtual void refresh() = 0;
  virtual void opened() {}
  virtual void closed() {}

 signals:
  void openCamera(const QString& id);
  void addCamera();
  void editCamera(const QString& id);
  void removeCamera(const QString& id);
  void changeKey(const QString& id, bool revoke);
  void changed();  // ask for the status now
  void message(const QString& text);
  void restart(const QJsonObject& ports);

 protected:
  Api& api_;
  Relay& relay_;
};

class MonitorPage : public Page {
  Q_OBJECT
 public:
  MonitorPage(Api& api, Relay& relay);
  void refresh() override;

 private:
  QLabel *live_, *receivers_, *in_, *out_, *problem_;
  QFrame* notice_;
  QTableWidget *cameras_, *viewers_, *events_;
  QWidget* empty_;
  QWidget* content_;
};

class CameraPage : public Page {
  Q_OBJECT
 public:
  CameraPage(Api& api, Relay& relay);
  void show(const QString& id);
  QString id() const { return id_; }
  void refresh() override;
  void closed() override;
  VideoView* video() const { return video_; }
  ControlPanel* control() const { return control_; }

 private:
  struct Row {
    QLabel *name, *icon, *text;
  };
  Row row(QGridLayout* grid, const QString& name);
  static void set(const Row& r, const State& s, bool visible = true);
  void startVideo();
  void loadHistory();
  void loadAddresses();
  void updateAddresses();
  void loadReports();
  void showEvents();

  QString id_;
  QLabel *title_, *stateIcon_, *stateText_, *problem_;
  QFrame* notice_;
  VideoView* video_;
  ControlPanel* control_;
  QVector<QJsonObject> reports_;  // events of the camera itself
  double lastReport_ = 0;
  bool wantVideo_ = false;
  qint64 retryAt_ = 0;
  State checked_;
  Row stream_, over_, uptime_, conversion_, encryption_, key_, next_, signature_, signingKey_, source_, here_, active_;
  QPushButton *changeKey_, *revoke_;
  Chart *bitrate_, *fps_;
  QTabWidget* tabs_;
  QComboBox* token_;
  QLabel* addressHint_;
  QVector<QPair<QLabel*, QLineEdit*>> addresses_;
  QVector<QPushButton*> copy_;
  QTableWidget *viewers_, *targets_, *events_;
  QJsonArray tokens_;
  QString passphrase_;
  int passphraseEpoch_ = -1;
};

class SecurityPage : public Page {
  Q_OBJECT
 public:
  SecurityPage(Api& api, Relay& relay);
  void refresh() override;
  void opened() override;

 private:
  void load();
  void createToken();
  void removeToken();
  void copyToken();
  void saveRoot();
  void importRoot();

  QJsonArray tokens_;
  QTableWidget *table_, *history_;
  QPushButton *remove_, *copy_;
  QWidget* vms_;
  QLineEdit* vmsAddress_;
  QLabel *signingSince_, *signingNext_, *signingSerial_, *rootSerial_, *rootHash_, *rootUntil_, *serverNames_, *serverSince_, *serverUntil_;
};

class SettingsPage : public Page {
  Q_OBJECT
 public:
  SettingsPage(Api& api, Relay& relay);
  void refresh() override { showPlatforms(); }
  void opened() override;

 private:
  void save();
  void changePassword();
  void addTrusted();
  void showTrusted();
  void setCertificateText();
  void editPlatform(int index);  // -1: a new one
  void showPlatforms();

  QJsonObject loaded_;
  QLineEdit *name_, *host_, *bind_, *httpBind_;
  QVector<QPair<QString, QSpinBox*>> ports_;
  QSpinBox *latency_, *signing_, *certificate_;
  QCheckBox *discovery_, *gb_;
  QLineEdit *gbId_, *gbPassword_;
  QSpinBox* gbMedia_;
  QListWidget* platformList_;
  QJsonArray platforms_;
  QComboBox* log_;
  QListWidget* trusted_;
  QList<QSslCertificate> roots_;
  QLabel *ownCert_, *error_;
  QString certPem_, keyPem_;
};

class LogPage : public Page {
  Q_OBJECT
 public:
  LogPage(Api& api, Relay& relay);
  void refresh() override;

 private:
  QComboBox* filter_;
  QPlainTextEdit* text_;
  QJsonArray entries_;
};

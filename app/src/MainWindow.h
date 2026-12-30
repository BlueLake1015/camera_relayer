#pragma once
#include <QMainWindow>
#include <QTimer>

#include "Api.h"
#include "Pages.h"

class QListWidget;
class QListWidgetItem;
class QStackedWidget;

// The relay program of this computer.
struct LocalRelay {
  static QUrl url();
  static QString program();        // empty if it is not installed next to this program
  static QString firstPassword();  // of a new relay, until it is changed. Empty if we may not read it
  static bool start(QString* error);
};

// Choice of the relay and sign-in.
class SignInPage : public QWidget {
  Q_OBJECT
 public:
  SignInPage();
  void setMessage(const QString& text, bool error);
  void offerStart(bool on);
  void setBusy(bool on);
  void focusPassword();
  void remember(const QUrl& url);
  void choose(const QUrl& url);

 signals:
  void open(const QUrl& url, const QString& password);  // empty password: only look whether it is there
  void startLocal();

 private:
  void submit();
  QComboBox* relay_;
  QLineEdit* password_;
  QLabel* message_;
  QPushButton *connect_, *start_;
};

class MainWindow : public QMainWindow {
  Q_OBJECT
 public:
  MainWindow();
  ~MainWindow() override;
  void connectTo(const QUrl& url, const QString& password);

  // For the tests
  Api& api() { return api_; }
  Relay& relay() { return relay_; }
  CameraPage* cameraPage() const { return camera_; }
  void open(const QString& page);  // "monitor", "camera:<id>", "security", "settings", "log"
  bool connected() const { return connected_; }

 protected:
  void closeEvent(QCloseEvent* e) override;

 private:
  void buildMenus();
  void signIn();
  void poll();
  void apply(const QJsonObject& status);
  void updateNavigation();
  void disconnectRelay(const QString& message, bool error = false);
  void editCamera(const QString& id);
  void removeCamera(const QString& id);
  void changeKey(const QString& id, bool revoke);
  void startLocal();
  void restartRelay(const QJsonObject& ports);
  void askTrust(const QSslCertificate& root, bool replaced);
  QString cameraId() const;

  Api api_;
  Relay relay_;
  QStackedWidget *outer_, *pages_;
  SignInPage* start_;
  QListWidget* nav_;
  MonitorPage* monitor_;
  CameraPage* camera_;
  SecurityPage* security_;
  SettingsPage* settings_;
  LogPage* log_;
  Page* current_ = nullptr;
  QLabel* connection_;
  QTimer timer_;
  QString password_;  // only in memory, to sign in again after a restart of the relay
  double lastEvent_ = 0;
  bool connected_ = false, asking_ = false;
  int patience_ = 0;  // attempts left while a relay is starting
  QList<QAction*> cameraActions_, relayActions_;
};

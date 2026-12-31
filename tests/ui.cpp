// Uses the Qt interface against a real relay with a live camera, like a person would:
//   relay_ui_test <http address> <https address> <password> <folder for pictures> <user> <password of an ONVIF camera>
//   relay_ui_test --first-start
#include <QAbstractButton>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDir>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QSettings>
#include <QSpinBox>
#include <QStandardPaths>
#include <QTabWidget>
#include <QTableWidget>
#include <QTest>
#include <QTimer>
#include <QScrollArea>
#include <QScrollBar>
#include <iostream>

#include "Audio.h"
#include "Common.h"
#include "ControlPanel.h"
#include "Dialogs.h"
#include "FindDialog.h"
#include "MainWindow.h"
#include "SourcePages.h"
#include "Theme.h"
#include "VideoView.h"

static int failures = 0;
static bool check(bool ok, const QString& text) {
  std::cout << (ok ? "ok    " : "FAIL  ") << text.toStdString() << std::endl;
  failures += !ok;
  return ok;
}
template <typename Fn>
static bool until(Fn fn, int ms = 12000) {
  return QTest::qWaitFor(fn, ms);
}
static QPushButton* button(QWidget* in, const QString& text) {
  for (auto* b : in->findChildren<QPushButton*>())
    if (b->text().remove('&') == text && b->isVisibleTo(in)) return b;
  return nullptr;
}
static void click(QWidget* in, const QString& text) {
  auto* b = button(in, text);
  if (check(b && b->isEnabled(), "button '" + text + "'")) QTest::mouseClick(b, Qt::LeftButton);
}
// Presses a button of the next question.
static void answer(const QString& text, QString* seen = nullptr) {
  auto* t = new QTimer;
  QObject::connect(t, &QTimer::timeout, [t, text, seen, left = 100]() mutable {
    if (auto* d = qobject_cast<QDialog*>(QApplication::activeModalWidget()))
      if (auto* b = button(d, text)) {
        if (auto* m = qobject_cast<QMessageBox*>(d); m && seen) *seen = m->text() + "\n" + m->informativeText();
        t->deleteLater();
        t->stop();
        b->click();
        return;
      }
    if (--left == 0) {
      check(false, "question with '" + text + "'");
      t->deleteLater();
    }
  });
  t->start(50);
}
static bool shows(QWidget* w, const QString& text) {
  for (auto* l : w->findChildren<QLabel*>())
    if (l->isVisibleTo(w) && l->text().contains(text)) return true;
  return false;
}

// First start: no relay runs yet, and the interface starts the one next to it. The environment
// variable CAMERA_RELAYER_DATA has an empty folder with free ports in its settings.
static int firstStart() {
  const QDir data(qEnvironmentVariable("CAMERA_RELAYER_DATA"));
  MainWindow w;
  w.show();
  w.connectTo(LocalRelay::url(), {});
  check(until([&] { return shows(&w, "No relay is running on this computer"); }), "without a relay the interface says so");
  click(&w, "Start the relay on this computer");
  check(until([&] { return w.connected(); }, 20000), "the relay was started and signed in to with its first password");
  check(shows(&w, "No cameras yet"), "a new relay has no cameras");
  const auto first = LocalRelay::firstPassword();
  bool changed = false;
  w.api().post(&w, "/api/password", {{"old", first}, {"new", "my own password"}}, [&](const QJsonValue&) { changed = true; });
  check(until([&] { return changed; }) && !first.isEmpty() && !data.exists("first-password.txt"), "the file with the first password goes away when it is changed");
  bool stopped = false;
  w.api().post(&w, "/api/stop", {}, [&](const QJsonValue&) { stopped = true; });
  check(until([&] { return stopped; }), "relay stopped");
  return failures ? 1 : 0;
}

// Sources that the relay lists: a device, NDI, a camera that registers. And a platform.
static int listedSources(const QUrl& url, const QString& password, const QDir& pictures) {
  MainWindow w;
  w.resize(1280, 900);
  w.show();
  w.connectTo(url, password);
  if (!check(until([&] { return w.connected(); }), "signed in")) return 1;
  const auto dialog = [&](const QString& type) {
    w.open("monitor");
    click(&w, "Add camera");
    CameraDialog* d = nullptr;
    until([&] { return (d = w.findChild<CameraDialog*>()) != nullptr; });
    auto* t = d->findChild<QComboBox*>("type");
    t->setCurrentIndex(t->findData(type));
    return d;
  };
  const auto save = [&](CameraDialog* d, const QString& id, const QString& format) {
    QTest::qWait(100);
    d->grab().save(pictures.filePath("source-" + id + ".png"));
    QTest::mouseClick(d->findChild<QPushButton*>("save"), Qt::LeftButton);
    check(until([&] { return w.relay().camera(id)["state"] == "live"; }, 20000), "'" + id + "' is live");
    until([&] { return !w.findChild<CameraDialog*>(); });
    check(until([&] { return shows(w.cameraPage(), format); }), "and shows " + format);
  };
  const auto pick = [](QComboBox* c, int i) {
    c->setCurrentIndex(i);
    emit c->activated(i);
  };

  auto* d = dialog("device");
  auto* device = d->findChild<QComboBox*>("device");
  until([&] { return device->count() > 0 && device->currentText() == "Test picture"; });
  check(d->id() == "test-picture", "the device is found and gives the name: " + d->id());
  auto* size = d->findChild<QComboBox*>("deviceSize");
  check(size->count() == 3 && size->itemText(2) == "640 × 480", "sizes to choose from");
  size->setCurrentIndex(2);
  for (auto* c : d->findChildren<QCheckBox*>())
    if (c->text().contains("ncrypt everything")) c->setChecked(false);
  d->findChild<QCheckBox*>("outputNdi")->setChecked(true);
  save(d, "test-picture", "Uncompressed 640×480");

  d = dialog("ndi");
  auto* source = d->findChild<QComboBox*>("ndiSource");
  check(until([&] { return source->count() == 1; }), "the NDI source is found");
  pick(source, 0);
  check(d->id() == "test-picture" && source->currentText() == "TESTER (Test picture)", "and chosen: " + source->currentText());
  d->findChild<QLineEdit*>("id")->setText("ndi");
  save(d, "ndi", "Uncompressed 640×480");

  d = dialog("gb28181");
  auto* on = d->findChild<QPushButton*>("gbOn");
  check(until([&] { return on->isVisibleTo(d) && shows(d, "switched off"); }), "GB/T 28181 is switched off at first");
  QTest::mouseClick(on, Qt::LeftButton);
  check(until([&] { return shows(d, "server id 34020000002000000001, domain 3402000000"); }, 25000), "then the dialog says what to enter in the camera");
  std::cout << "REGISTER" << std::endl;
  auto* camera = d->findChild<QComboBox*>("gbCamera");
  check(until([&] {
    if (!camera->count()) click(d, "Refresh");
    QTest::qWait(300);
    return camera->count() == 2;
  }, 20000), "two cameras of a recorder have registered");
  for (int i = 0; i < camera->count(); ++i)
    if (camera->itemText(i).startsWith("大门 Gate – 127.0.0.1")) pick(camera, i);
  check(d->findChild<QLineEdit*>("gbDevice")->text() == "34020000001180000300" && d->findChild<QLineEdit*>("gbChannel")->text() == "34020000001320000301" && d->id() == "gate", "ids and name are filled in: " + d->id());
  save(d, "gate", "H.264 640×360");

  // ---- a platform
  w.open("settings");
  auto* settings = w.findChildren<SettingsPage*>().first();
  auto* list = settings->findChild<QListWidget*>("platforms");
  check(until([&] { return settings->findChild<QCheckBox*>("gbEnabled")->isChecked(); }), "the settings show that it is on");
  QTest::mouseClick(settings->findChild<QPushButton*>("addPlatform"), Qt::LeftButton);
  PlatformDialog* p = nullptr;
  if (!check(until([&] { return (p = settings->findChild<PlatformDialog*>()) != nullptr; }), "dialog for a platform")) return 1;
  p->findChild<QLineEdit*>("platform_name")->setText("City");
  p->findChild<QLineEdit*>("platform_host")->setText("127.0.0.1");
  p->findChild<QSpinBox*>("platform_port")->setValue(qEnvironmentVariableIntValue("PLATFORM_PORT"));
  p->findChild<QLineEdit*>("platform_server_id")->setText("11000000002000000001");
  p->findChild<QLineEdit*>("platform_device_id")->setText("34020000001180000009");
  p->findChild<QLineEdit*>("platform_password")->setText("city secret");
  auto* table = p->findChild<QTableWidget*>("platformCameras");
  check(table->rowCount() == 3, "it lists the cameras");
  for (int r = 0; r < table->rowCount(); ++r)
    if (table->item(r, 0)->text() == "Test picture") table->item(r, 0)->setCheckState(Qt::Checked);
  QTest::qWait(100);
  p->grab().save(pictures.filePath("platform.png"));
  QTest::mouseClick(p->findChild<QPushButton*>("platformUse"), Qt::LeftButton);
  check(until([&] { return list->count() == 1 && list->item(0)->text().endsWith("not saved yet"); }), "it is in the list");
  if (auto* area = settings->findChild<QScrollArea*>()) area->verticalScrollBar()->setValue(area->verticalScrollBar()->maximum() / 2);
  click(settings, "Save settings");
  until([&] { return list->count() == 1 && list->item(0)->text().endsWith(": registered"); }, 15000);
  check(list->item(0)->text().endsWith(": registered"), "the relay has registered: " + list->item(0)->text());
  check(w.relay().camera("gate")["state"] == "live", "without interrupting the camera that has registered here");
  QTest::qWait(100);
  w.grab().save(pictures.filePath("settings-gb28181.png"));
  w.open("monitor");
  QTest::qWait(1500);
  w.grab().save(pictures.filePath("monitor-sources.png"));
  check(shows(&w, "3 of 3"), "all cameras are live");
  return failures ? 1 : 0;
}

int main(int argc, char** argv) {
  QApplication app(argc, argv);
  if (argc == 5 && QByteArray(argv[1]) == "--sources") {
    QCoreApplication::setOrganizationName("camera-relayer-test");
    QCoreApplication::setApplicationName(QStringLiteral("ui-%1").arg(QCoreApplication::applicationPid()));
    vss::log::init(vss::log::Level::Warn);
    Theme::apply(app, Theme::Mode::Light);
    return listedSources(QUrl(argv[2]), argv[3], QDir(argv[4]));
  }
  if (argc == 2 && QByteArray(argv[1]) == "--first-start") {
    QCoreApplication::setOrganizationName("camera-relayer-test");
    QCoreApplication::setApplicationName(QStringLiteral("ui-%1").arg(QCoreApplication::applicationPid()));
    vss::log::init(vss::log::Level::Warn);
    Theme::apply(app, Theme::Mode::Light);
    return firstStart();
  }
  if (argc < 7) return 2;
  QCoreApplication::setOrganizationName("camera-relayer-test");
  QCoreApplication::setApplicationName(QStringLiteral("ui-%1").arg(QCoreApplication::applicationPid()));
  vss::log::init(vss::log::Level::Warn);
  const QUrl http(argv[1]), https(argv[2]);
  const QString password = argv[3];
  const QDir pictures(argv[4]);
  Theme::apply(app, Theme::Mode::Light);
  Audio::simulated = true;
  MainWindow w;
  w.resize(1280, 900);
  w.show();
  const auto picture = [&](const QString& name) {
    QTest::qWait(150);
    w.grab().save(pictures.filePath(name + ".png"));
  };

  // Nothing may block the test: unexpected messages are failures, and so is waiting for too long.
  QTimer watchdog;
  QObject::connect(&watchdog, &QTimer::timeout, [seconds = 0]() mutable {
    if (auto* m = qobject_cast<QMessageBox*>(QApplication::activeModalWidget()); m && m->buttons().size() == 1) {
      check(false, "message: " + m->text());
      m->buttons().first()->click();
    }
    if (++seconds < 120) return;
    auto* now = QApplication::activeModalWidget();
    check(false, "takes too long" + (now ? ", open dialog: " + now->windowTitle() : QString()));
    _Exit(1);
  });
  watchdog.start(1000);

  // ---- sign-in
  w.connectTo(http, "wrong password");
  check(until([&] { return shows(&w, "Wrong password"); }), "a wrong password is refused");
  picture("1-start");
  w.connectTo(http, password);
  if (!check(until([&] { return w.connected(); }), "signed in")) return 1;

  // ---- search for a camera in the network
  const QString user = argv[5], cameraPassword = argv[6];
  click(&w, "Add camera");
  CameraDialog* d = nullptr;
  until([&] { return (d = w.findChild<CameraDialog*>()) != nullptr; });
  if (!check(d != nullptr, "dialog for a camera")) return 1;
  QTimer::singleShot(100, [&] {
    auto* f = qobject_cast<FindDialog*>(QApplication::activeModalWidget());
    if (!check(f != nullptr, "dialog to find cameras")) return;
    auto* cameras = f->findChild<QTableWidget*>("foundCameras");
    auto* streams = f->findChild<QTableWidget*>("foundStreams");
    int row = -1;  // there may be more, of another test
    check(until([&] {
      for (int i = 0; i < cameras->rowCount(); ++i)
        if (cameras->item(i, 0)->text() == "Yard Cam") row = i;
      return row >= 0;
    }), "an ONVIF camera is found");
    cameras->selectRow(row);
    f->findChild<QLineEdit*>("onvifUser")->setText(user);
    f->findChild<QLineEdit*>("onvifPassword")->setText("wrong");
    click(f, "Show streams");
    check(until([&] { return shows(f, "refuses the user name or password"); }), "a wrong password of the camera is reported");
    f->findChild<QLineEdit*>("onvifPassword")->setText(cameraPassword);
    click(f, "Show streams");
    check(until([&] { return streams->rowCount() == 1; }) && streams->item(0, 1)->text() == "H.265", "its streams are shown");
    QTest::qWait(100);
    f->grab().save(pictures.filePath("2-find.png"));
    click(f, "Use this stream");
    if (f->isVisible()) f->reject();
  });
  click(d, "Find cameras …");
  const auto address = d->findChild<QLineEdit*>("url")->text();
  check(address.startsWith("rtsp://" + user + ":") && address.endsWith("/live/feed") && d->findChild<QLineEdit*>("name")->text() == "Yard Cam" && d->id() == "yard-cam", "address and name are filled in: " + d->id());
  QTest::qWait(100);
  d->grab().save(pictures.filePath("2-found.png"));
  auto* controlUrl = d->findChild<QLineEdit*>("controlUrl");
  check(controlUrl->text().startsWith("http://127.0.0.1:"), "the ONVIF address for the control is filled in: " + controlUrl->text());
  d->findChild<QTabWidget*>()->setCurrentIndex(1);
  click(d, "Check");
  auto* checked = d->findChild<QLabel*>("controlChecked");
  const bool asked = until([&] { return checked->text().contains("can be moved"); });
  check(asked, "the camera is asked: " + checked->text());
  d->grab().save(pictures.filePath("2-control.png"));
  QTest::mouseClick(d->findChild<QPushButton*>("save"), Qt::LeftButton);

  // ---- control it
  auto* page = w.cameraPage();
  auto* panel = page->control();
  check(until([&] { return page->id() == "yard-cam" && panel->isVisible() && button(panel, "Hold to speak") && button(panel, "Go there") && button(panel, "Go there")->isEnabled(); }, 20000), "this camera can be moved, and one can speak through it");
  check(until([&] { return page->video()->frames() > 20; }, 15000), "its picture is there");
  auto* right = button(panel, "▶");
  QTest::mousePress(right, Qt::LeftButton);
  QTest::qWait(1500);
  picture("3-control");
  QTest::mouseRelease(right, Qt::LeftButton);
  QTest::qWait(300);
  page->video()->setFocus();
  QTest::keyPress(page->video(), Qt::Key_Plus);
  QTest::qWait(200);
  QTest::keyRelease(page->video(), Qt::Key_Plus);
  QTest::qWait(200);
  auto* preset = panel->findChildren<QComboBox*>().last();
  for (auto* c : panel->findChildren<QComboBox*>())
    if (c->findText("Car park") >= 0) preset = c;
  preset->setCurrentText("Car park");
  click(panel, "Go there");
  check(page->video()->loudness() == 0, "no sound without being asked");
  click(panel, "Sound");
  const bool loud = until([&] { return page->video()->loudness() > 1000; }, 5000);
  check(loud, QStringLiteral("sound of the camera: %1").arg(page->video()->loudness()));
  auto* speak = panel->findChild<QPushButton*>("speak");
  QTest::mousePress(speak, Qt::LeftButton);
  check(until([&] { return speak->text() == "Speak now"; }), "the camera listens");
  QTest::qWait(2000);
  picture("3-speaking");
  QTest::mouseRelease(speak, Qt::LeftButton);
  check(until([&] { return speak->text() == "Hold to speak"; }), "the conversation ends when the button is released");
  std::cout << "REPORT" << std::endl;  // the script lets the camera report motion now
  check(until([&] { return shows(page, "Motion"); }), "what the camera reports is shown");
  check(until([&] {
    for (auto* t : page->findChildren<QTableWidget*>())
      for (int i = 0; i < t->rowCount(); ++i)
        if (t->columnCount() == 2 && t->item(i, 1)->text() == "Motion begins") return true;
    return false;
  }), "and is in the list of events");
  picture("3-motion");
  answer("Remove camera");
  click(page, "Remove");
  until([&] { return w.relay().status["cameras"].toArray().isEmpty(); });
  std::cout << "CONTROLLED" << std::endl;

  // ---- add a camera with the dialog
  click(&w, "Add camera");
  d = nullptr;
  until([&] { return (d = w.findChild<CameraDialog*>()) != nullptr; });
  if (!check(d != nullptr, "dialog for a camera")) return 1;
  auto* id = d->findChild<QLineEdit*>("id");
  QTest::keyClicks(d->findChild<QLineEdit*>("name"), "Front gate");
  check(id->text() == "front-gate", "the id follows the name: " + id->text());
  id->setText("gate");
  d->findChild<QComboBox*>("type")->setCurrentIndex(1);  // the camera sends
  d->findChild<QLineEdit*>("publishKey")->setText("gatekey");
  QTest::qWait(100);
  d->grab().save(pictures.filePath("2-dialog.png"));
  QTest::mouseClick(d->findChild<QPushButton*>("save"), Qt::LeftButton);
  check(until([&] { return !w.relay().camera("gate").isEmpty() && w.cameraPage()->id() == "gate"; }), "the camera is added and shown");
  std::cout << "CAMERA" << std::endl;  // the script starts the camera now

  check(until([&] { return w.relay().camera("gate")["state"] == "live"; }, 20000), "the camera is live");
  auto* video = w.cameraPage()->video();
  const bool moving = until([&] { return video->frames() > 50; }, 15000);
  check(moving, QStringLiteral("live picture: %1 frames").arg(video->frames()));
  check(until([&] { return shows(w.cameraPage(), "Checked here") && shows(w.cameraPage(), "Valid"); }, 10000), "the signature is checked in the picture that arrives here");
  QTest::qWait(6500);  // some data for the charts
  picture("3-camera");
  const auto before = video->frames();
  QTest::qWait(2000);
  const auto rate = static_cast<double>(video->frames() - before) / 2;
  check(rate > 20 && rate < 30, QStringLiteral("%1 pictures per second").arg(rate));

  // ---- keys
  const auto key = [&] { return w.relay().camera("gate").value("keys")["current"]["id"].toInt(); };
  int k = key();
  click(w.cameraPage(), "Change key now");
  check(until([&] { return key() == k + 1; }), "new key");
  QTest::qWait(1500);
  check(video->playing(), "the picture goes on");
  k = key();
  QString text;
  answer("Revoke key", &text);
  click(w.cameraPage(), "Revoke key …");
  check(text.contains("disconnected"), "revoking asks first");
  check(until([&] { return key() > k; }), "key revoked");
  check(until([&] { return video->frames() > 0 && video->frames() < 60 && video->playing(); }, 15000), "the picture comes back with the new key");

  // ---- access tokens
  w.open("security");
  QTimer::singleShot(400, [&] {
    auto* t = QApplication::activeModalWidget();
    if (!check(t != nullptr, "dialog for a token")) return;
    t->findChild<QLineEdit*>()->setText("Control room");
    t->findChild<QCheckBox*>("mayControl")->setChecked(true);
    button(t, "Create token")->click();
  });
  click(&w, "Create token …");
  auto* tokens = w.findChildren<SecurityPage*>().first()->findChildren<QTableWidget*>().first();
  check(until([&] { return tokens->rowCount() == 1 && tokens->item(0, 0)->text() == "Control room" && tokens->item(0, 3)->text() == "Watch and control"; }), "access token created");
  picture("4-security");
  w.open("camera:gate");
  check(until([&] {
    for (auto* e : w.cameraPage()->findChildren<QLineEdit*>())
      if (e->text().startsWith("rtsps://") && e->text().contains(tokens->item(0, 2)->text())) return true;
    return false;
  }), "addresses with the token");
  check(until([&] {
    for (auto* e : w.cameraPage()->findChildren<QLineEdit*>())
      if (e->text().contains("/watch.html#camera=gate&token=" + tokens->item(0, 2)->text())) return true;
    return false;
  }), "address for a browser");
  check(until([&] {
    for (auto* e : page->findChildren<QLineEdit*>())
      if (e->text().startsWith("http://") && e->text().endsWith("/onvif/camera/gate/device_service")) return true;
    return false;
  }) && w.findChild<QLineEdit*>("vmsAddress")->text().endsWith("/onvif/device_service"), "addresses for video management systems");
  if (auto* area = page->findChild<QScrollArea*>()) area->verticalScrollBar()->setValue(area->verticalScrollBar()->maximum());
  picture("5-addresses");

  // ---- settings
  w.open("settings");
  auto* settings = w.findChildren<SettingsPage*>().first();
  auto* name = settings->findChildren<QLineEdit*>().first();
  until([&] { return !name->text().isEmpty(); });
  name->setText("North site");
  picture("5-settings");
  click(settings, "Save settings");
  check(until([&] { return w.windowTitle().startsWith("North site"); }), "settings saved");
  w.open("log");
  QTest::qWait(500);
  picture("6-log");
  w.open("monitor");
  QTest::qWait(2500);
  picture("7-monitor");
  Theme::apply(app, Theme::Mode::Dark);
  w.open("camera:gate");
  until([&] { return video->frames() > 50; });
  QTest::qWait(1500);
  picture("8-dark");

  // ---- over the network: HTTPS with the certificate of the relay
  answer("Cancel");
  w.connectTo(https, password);
  check(until([&] { return shows(&w, "not trusted"); }), "an unknown relay is not trusted without a question");
  answer("Trust this relay", &text);
  w.connectTo(https, password);
  check(until([&] { return w.connected() && !w.api().local(); }), "connected with HTTPS");
  check(text.contains("SHA-256"), "the question shows the fingerprint");
  w.open("camera:gate");
  check(until([&] { return video->frames() > 30; }, 15000), "live picture over the network connection");
  w.connectTo(https, password);
  check(until([&] { return w.connected(); }) && !QApplication::activeModalWidget(), "no question the second time");

  // ---- restart and stop
  answer("Restart");
  for (auto* a : w.findChildren<QAction*>())
    if (a->text().remove('&').startsWith("Restart relay")) a->trigger();
  check(until([&] { return !w.connected(); }) && until([&] { return w.connected(); }, 20000), "signed in again after a restart of the relay");
  check(until([&] { return w.relay().camera("gate")["state"] == "live"; }, 15000), "the camera is live again");
  answer("Remove camera");
  w.open("camera:gate");
  click(w.cameraPage(), "Remove");
  check(until([&] { return w.relay().status["cameras"].toArray().isEmpty(); }), "camera removed");
  picture("9-empty");
  answer("Stop");
  for (auto* a : w.findChildren<QAction*>())
    if (a->text().remove('&').startsWith("Stop relay")) a->trigger();
  check(until([&] { return !w.connected(); }) && shows(&w, "stopped"), "relay stopped");
  QSettings().clear();
  std::cout << failures << " failures" << std::endl;
  return failures ? 1 : 0;
}

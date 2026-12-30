#include "MainWindow.h"

#include <QActionGroup>
#include <QApplication>
#include <QCloseEvent>
#include <QComboBox>
#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenuBar>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QSettings>
#include <QStackedWidget>
#include <QStatusBar>
#include <QVBoxLayout>

#include "Common.h"
#include "Dialogs.h"
#include "Paths.h"
#include "VideoView.h"

#ifdef Q_OS_WIN
#include <windows.h>
#endif

// ---------------------------------------------------------------- the relay of this computer

static QString dataFile(const char* name) { return QString::fromStdWString((relay::defaultDataDir() / name).wstring()); }

QUrl LocalRelay::url() {
  int http = 8090, https = 8443;
  QFile f(dataFile("settings.json"));
  if (f.open(QIODevice::ReadOnly)) {
    const auto ports = QJsonDocument::fromJson(f.readAll())["server"]["ports"].toObject();
    http = ports["http"].toInt(http);
    https = ports["https"].toInt(https);
  }
  return http ? QUrl(QStringLiteral("http://127.0.0.1:%1").arg(http)) : QUrl(QStringLiteral("https://127.0.0.1:%1").arg(https));
}

QString LocalRelay::program() {
#ifdef Q_OS_WIN
  const QString name = "camera-relayer.exe";
#else
  const QString name = "camera-relayer";
#endif
  const auto path = QDir(QCoreApplication::applicationDirPath()).filePath(name);
  return QFile::exists(path) ? path : QString();
}

QString LocalRelay::firstPassword() {
  QFile f(dataFile(relay::kFirstPasswordFile));
  return f.open(QIODevice::ReadOnly) ? QString::fromUtf8(f.readAll()).trimmed() : QString();
}

bool LocalRelay::start(QString* error) {
  const auto dir = QString::fromStdWString(relay::defaultDataDir().wstring());
  QProcess p;
  p.setProgram(program());
  p.setArguments({"--data", dir, "--log", QDir(dir).filePath("relay.log")});
  p.setWorkingDirectory(QDir::homePath());
  p.setStandardOutputFile(QProcess::nullDevice());
  p.setStandardErrorFile(QProcess::nullDevice());
#ifdef Q_OS_WIN
  p.setCreateProcessArgumentsModifier([](QProcess::CreateProcessArguments* a) { a->flags |= CREATE_NO_WINDOW; });
#endif
  if (p.startDetached()) return true;
  *error = QObject::tr("The relay cannot be started: %1").arg(p.errorString());
  return false;
}

// ---------------------------------------------------------------- SignInPage

SignInPage::SignInPage() {
  auto* outer = new QVBoxLayout(this);
  outer->addStretch(2);
  auto* box = new QFrame;
  box->setProperty("role", "card");
  box->setFixedWidth(430);
  auto* v = new QVBoxLayout(box);
  v->setContentsMargins(28, 26, 28, 26);
  v->setSpacing(10);
  auto* head = new QHBoxLayout;
  auto* logo = new QLabel;
  logo->setPixmap(Theme::appIcon().pixmap(36, 36));
  logo->setFixedSize(36, 36);
  head->addWidget(logo);
  head->addWidget(newLabel("Camera Relayer", "title"), 1);
  v->addLayout(head);
  v->addSpacing(8);
  relay_ = new QComboBox;
  relay_->setEditable(true);
  relay_->addItem(tr("This computer"));
  relay_->addItems(QSettings().value("relays").toStringList());
  relay_->setInsertPolicy(QComboBox::NoInsert);
  password_ = new QLineEdit;
  password_->setEchoMode(QLineEdit::Password);
  auto* relayLabel = new QLabel(tr("&Relay"));
  relayLabel->setBuddy(relay_);
  auto* passwordLabel = new QLabel(tr("&Password"));
  passwordLabel->setBuddy(password_);
  message_ = new QLabel;
  message_->setWordWrap(true);
  connect_ = new QPushButton(tr("Sign in"));
  connect_->setProperty("role", "primary");
  start_ = new QPushButton(tr("Start the relay on this computer"));
  start_->hide();
  v->addWidget(relayLabel);
  v->addWidget(relay_);
  v->addWidget(newHint(tr("For another computer enter its name or address, like relay.example or 10.0.0.5:8443.")));
  v->addWidget(passwordLabel);
  v->addWidget(password_);
  v->addWidget(message_);
  v->addWidget(connect_);
  v->addWidget(start_);
  outer->addWidget(box, 0, Qt::AlignHCenter);
  outer->addStretch(3);
  connect(connect_, &QPushButton::clicked, this, &SignInPage::submit);
  connect(password_, &QLineEdit::returnPressed, this, &SignInPage::submit);
  connect(start_, &QPushButton::clicked, this, &SignInPage::startLocal);
  connect(relay_, &QComboBox::currentTextChanged, this, [this] {
    start_->hide();
    message_->clear();
  });
}

void SignInPage::submit() {
  auto text = relay_->currentText().trimmed();
  if (text.isEmpty() || text == relay_->itemText(0)) return emit open(LocalRelay::url(), password_->text());
  if (!text.contains("://")) text.prepend("https://");
  QUrl url(text, QUrl::StrictMode);
  if (!url.isValid() || url.host().isEmpty()) return setMessage(tr("This is not an address."), true);
  if (url.scheme() != "https" && url.host() != "127.0.0.1" && url.host() != "localhost") return setMessage(tr("Another computer can only be reached with https."), true);
  if (url.port() < 0) url.setPort(url.scheme() == "https" ? 8443 : 8090);
  url.setPath({});
  url.setUserInfo({});
  emit open(url, password_->text());
}

void SignInPage::setMessage(const QString& text, bool error) {
  message_->setProperty("role", error ? "error" : "muted");
  message_->style()->unpolish(message_);
  message_->style()->polish(message_);
  message_->setText(text);
}
void SignInPage::offerStart(bool on) { start_->setVisible(on); }
void SignInPage::setBusy(bool on) {
  connect_->setDisabled(on);
  start_->setDisabled(on);
}
void SignInPage::focusPassword() {
  password_->clear();
  password_->setFocus();
}
void SignInPage::remember(const QUrl& url) {
  password_->clear();
  if (url.scheme() != "https" || url == LocalRelay::url()) return;
  const auto text = QStringLiteral("%1:%2").arg(url.host()).arg(url.port(8443));
  auto list = QSettings().value("relays").toStringList();
  list.removeAll(text);
  list.prepend(text);
  QSettings().setValue("relays", list.mid(0, 10));
  if (relay_->findText(text) < 0) relay_->insertItem(1, text);
}
void SignInPage::choose(const QUrl& url) {
  relay_->setCurrentText(url == LocalRelay::url() ? relay_->itemText(0) : QStringLiteral("%1:%2").arg(url.host()).arg(url.port(8443)));
}

// ---------------------------------------------------------------- MainWindow

MainWindow::MainWindow() {
  setWindowTitle("Camera Relayer");
  outer_ = new QStackedWidget;
  start_ = new SignInPage;
  outer_->addWidget(start_);
  auto* main = new QWidget;
  auto* h = new QHBoxLayout(main);
  h->setContentsMargins(0, 0, 0, 0);
  h->setSpacing(0);
  nav_ = new QListWidget;
  nav_->setObjectName("nav");
  nav_->setFixedWidth(224);
  nav_->setIconSize({14, 14});
  nav_->setAccessibleName(tr("Pages"));
  pages_ = new QStackedWidget;
  h->addWidget(nav_);
  h->addWidget(pages_, 1);
  outer_->addWidget(main);
  setCentralWidget(outer_);

  const auto add = [&](auto* page) {
    pages_->addWidget(page);
    connect(page, &Page::openCamera, this, [this](const QString& id) { open("camera:" + id); });
    connect(page, &Page::addCamera, this, [this] { editCamera({}); });
    connect(page, &Page::editCamera, this, &MainWindow::editCamera);
    connect(page, &Page::removeCamera, this, &MainWindow::removeCamera);
    connect(page, &Page::changeKey, this, &MainWindow::changeKey);
    connect(page, &Page::changed, this, &MainWindow::poll);
    connect(page, &Page::message, this, [this](const QString& t) { statusBar()->showMessage(t, 5000); });
    connect(page, &Page::restart, this, [this](const QJsonObject& ports) {
      if (QMessageBox::question(this, tr("Restart the relay?"), tr("The new port or address of HTTP and HTTPS is used after a restart. All connections are interrupted for a moment.\n\nRestart now?")) == QMessageBox::Yes)
        restartRelay(ports);
    });
    return page;
  };
  monitor_ = add(new MonitorPage(api_, relay_));
  camera_ = add(new CameraPage(api_, relay_));
  security_ = add(new SecurityPage(api_, relay_));
  settings_ = add(new SettingsPage(api_, relay_));
  log_ = add(new LogPage(api_, relay_));
  connect(nav_, &QListWidget::currentItemChanged, this, [this](QListWidgetItem* i) { if (i) open(i->data(Qt::UserRole).toString()); });

  connection_ = new QLabel;
  connection_->setContentsMargins(0, 0, 10, 0);
  statusBar()->addPermanentWidget(connection_);
  statusBar()->setSizeGripEnabled(false);
  buildMenus();

  connect(start_, &SignInPage::open, this, &MainWindow::connectTo);
  connect(start_, &SignInPage::startLocal, this, &MainWindow::startLocal);
  connect(&api_, &Api::failed, this, [this](const QString& text) { QMessageBox::warning(this, tr("Camera Relayer"), text); });
  connect(&api_, &Api::signedOut, this, [this] {
    if (!connected_) return;
    if (password_.isEmpty()) disconnectRelay(tr("Sign in again."));
    else signIn();  // the relay was restarted
  });
  connect(&api_, &Api::unknownCertificate, this, &MainWindow::askTrust);
  timer_.setInterval(2000);
  connect(&timer_, &QTimer::timeout, this, &MainWindow::poll);

  resize(1240, 860);
  restoreGeometry(QSettings().value("window").toByteArray());
  disconnectRelay({});
}

MainWindow::~MainWindow() { camera_->closed(); }

void MainWindow::closeEvent(QCloseEvent* e) {
  QSettings().setValue("window", saveGeometry());
  QMainWindow::closeEvent(e);
}

void MainWindow::buildMenus() {
  auto* relay = menuBar()->addMenu(tr("&Relay"));
  const auto action = [&](QMenu* m, const QString& text, auto fn, const QKeySequence& key = {}) {
    auto* a = m->addAction(text, this, fn);
    if (!key.isEmpty()) a->setShortcut(key);
    return a;
  };
  relayActions_ << action(relay, tr("&Disconnect"), [this] {
    api_.post(this, "/api/logout", {}, {}, [](const QString&) {});
    disconnectRelay({});
  });
  relay->addSeparator();
  relayActions_ << action(relay, tr("&Restart relay …"), [this] {
    if (confirmed(this, tr("Restart the relay?"), tr("All cameras and receivers are interrupted for a moment."), tr("Restart"))) restartRelay(relay_.status["ports"].toObject());
  });
  relayActions_ << action(relay, tr("&Stop relay …"), [this] {
    if (!confirmed(this, tr("Stop the relay?"), tr("No camera is relayed until it is started again. That is only possible on the computer it runs on."), tr("Stop"))) return;
    api_.post(this, "/api/stop", {}, [this](const QJsonValue&) { disconnectRelay(tr("The relay was stopped.")); });
  });
  relay->addSeparator();
  action(relay, tr("&Quit"), [this] { close(); }, QKeySequence::Quit);

  auto* camera = menuBar()->addMenu(tr("&Camera"));
  relayActions_ << action(camera, tr("&Add camera …"), [this] { editCamera({}); }, QKeySequence::New);
  camera->addSeparator();
  cameraActions_ << action(camera, tr("&Edit …"), [this] { editCamera(cameraId()); }, QKeySequence("Ctrl+E"));
  cameraActions_ << action(camera, tr("&Remove …"), [this] { removeCamera(cameraId()); });
  camera->addSeparator();
  cameraActions_ << action(camera, tr("Change &key now"), [this] { changeKey(cameraId(), false); }, QKeySequence("Ctrl+K"));
  cameraActions_ << action(camera, tr("Re&voke key …"), [this] { changeKey(cameraId(), true); });

  auto* view = menuBar()->addMenu(tr("&View"));
  auto* group = new QActionGroup(this);
  for (const auto& [id, mode, text] : {std::tuple("system", Theme::Mode::System, tr("As the &system")), std::tuple("light", Theme::Mode::Light, tr("&Light")), std::tuple("dark", Theme::Mode::Dark, tr("&Dark"))}) {
    auto* a = group->addAction(text);
    a->setCheckable(true);
    a->setChecked(Theme::savedMode() == mode);
    connect(a, &QAction::triggered, this, [this, id = QString(id), mode = mode] {
      QSettings().setValue("appearance", id);
      Theme::apply(*qApp, mode);
      if (connected_) {
        updateNavigation();
        current_->refresh();
      }
    });
    view->addAction(a);
  }
  auto* help = menuBar()->addMenu(tr("&Help"));
  action(help, tr("&About"), [this] {
    QMessageBox::about(this, tr("About Camera Relayer"), tr("<b>Camera Relayer %1</b><p>Relays camera streams encrypted and signed.<p>Relay: %2")
                                                               .arg(QLatin1String(relay::kVersion), connected_ ? relay_.status["version"].toString() : tr("not connected")));
  });
}

QString MainWindow::cameraId() const { return current_ == camera_ ? camera_->id() : QString(); }

// ---- connection

void MainWindow::connectTo(const QUrl& url, const QString& password) {
  if (connected_) disconnectRelay({});
  password_ = password;
  if (url == LocalRelay::url() && password.isEmpty()) password_ = LocalRelay::firstPassword();
  api_.open(url);
  start_->setBusy(true);
  start_->offerStart(false);
  start_->setMessage(tr("Connecting …"), false);
  api_.get(this, "/api/time", [this](const QJsonValue&) {
    patience_ = 0;
    if (password_.isEmpty()) {
      start_->setBusy(false);
      start_->setMessage(tr("Enter the password of the relay."), false);
      start_->focusPassword();
    } else {
      signIn();
    }
  }, [this](const QString& error) {
    if (patience_-- > 0) {  // it is starting
      QTimer::singleShot(300, this, [this] { connectTo(LocalRelay::url(), {}); });
      return;
    }
    patience_ = 0;
    start_->setBusy(false);
    if (asking_) return;
    const bool here = api_.base() == LocalRelay::url();
    const bool canStart = here && !LocalRelay::program().isEmpty();
    start_->offerStart(canStart);
    start_->setMessage(here ? (canStart ? tr("No relay is running on this computer.") : tr("No relay is running on this computer, and none is installed next to this program.")) : error, !canStart);
  });
}

void MainWindow::startLocal() {
  QString error;
  if (!LocalRelay::start(&error)) return start_->setMessage(error, true);
  patience_ = 30;
  start_->setBusy(true);
  start_->setMessage(tr("Starting the relay …"), false);
  QTimer::singleShot(500, this, [this] { connectTo(LocalRelay::url(), {}); });
}

void MainWindow::askTrust(const QSslCertificate& root, bool replaced) {
  asking_ = true;
  QMessageBox box(replaced ? QMessageBox::Critical : QMessageBox::Question, tr("Trust this relay?"),
                  replaced ? tr("%1 now has another certificate than the one you trusted.").arg(api_.base().host()) : tr("This is the first connection to %1.").arg(api_.base().host()), QMessageBox::NoButton, this);
  const auto hash = QString::fromLatin1(root.digest(QCryptographicHash::Sha256).toHex(' ')).toUpper();
  const auto name = root.subjectInfo(QSslCertificate::CommonName).join(", ");
  box.setInformativeText((replaced ? tr("Either its root certificate was replaced, or somebody is between you and the relay. Only go on if you know the reason.\n\n") : QString()) +
                         tr("Compare the SHA-256 of its root certificate with the one shown on the relay under Keys and access:\n\n%1\n%2").arg(name, hash.left(47) + '\n' + hash.mid(48)));
  auto* yes = box.addButton(tr("Trust this relay"), QMessageBox::AcceptRole);
  auto* no = box.addButton(QMessageBox::Cancel);
  box.setDefaultButton(replaced ? static_cast<QPushButton*>(no) : yes);
  box.exec();
  asking_ = false;
  if (box.clickedButton() != yes) return disconnectRelay(tr("Not connected: the relay is not trusted."), true);
  const auto password = password_;
  api_.trust(root);
  connectTo(api_.base(), password);
}

void MainWindow::signIn() {
  api_.post(this, "/api/login", {{"password", password_}}, [this](const QJsonValue&) {
    start_->setBusy(false);
    start_->remember(api_.base());
    if (!connected_) {
      relay_ = {};
      lastEvent_ = 0;
    }
    api_.get(this, "/api/status", [this](const QJsonValue& v) {
      const bool first = !connected_;
      connected_ = true;
      apply(v.toObject());
      if (!first) return;
      outer_->setCurrentIndex(1);
      for (auto* a : relayActions_) a->setEnabled(true);
      open("monitor");
      timer_.start();
    });
  }, [this](const QString& error) {
    password_.clear();
    disconnectRelay(error, true);
    start_->focusPassword();
  });
}

void MainWindow::disconnectRelay(const QString& message, bool error) {
  timer_.stop();
  connected_ = false;
  if (current_) current_->closed();
  current_ = nullptr;
  outer_->setCurrentIndex(0);
  start_->setBusy(false);
  start_->offerStart(false);
  start_->setMessage(message, error);
  if (!api_.base().isEmpty()) start_->choose(api_.base());
  start_->setMessage(message, error);
  connection_->clear();
  setWindowTitle("Camera Relayer");
  for (auto* a : relayActions_ + cameraActions_) a->setEnabled(false);
}

void MainWindow::restartRelay(const QJsonObject& ports) {
  api_.post(this, "/api/restart", {}, [this, ports](const QJsonValue&) {
    auto url = api_.base();
    if (const int port = ports[url.scheme()].toInt()) url.setPort(port);
    const auto password = password_;
    disconnectRelay(tr("The relay restarts …"));
    start_->setBusy(true);
    auto* wait = new QTimer(this);
    connect(wait, &QTimer::timeout, this, [this, wait, url, password, left = 20]() mutable {
      api_.open(url);
      api_.get(this, "/api/time", [this, wait, url, password](const QJsonValue&) {
        if (!wait->isActive()) return;
        wait->stop();
        wait->deleteLater();
        connectTo(url, password);
      }, [](const QString&) {});
      if (--left > 0) return;
      wait->stop();
      wait->deleteLater();
      start_->setBusy(false);
      start_->setMessage(tr("The relay does not answer after the restart."), true);
    });
    wait->start(1000);
  });
}

void MainWindow::poll() {
  if (!connected_) return;
  api_.get(this, QStringLiteral("/api/status?after=%1").arg(lastEvent_, 0, 'f', 0), [this](const QJsonValue& v) { if (connected_) apply(v.toObject()); }, [this](const QString& error) {
    if (!connected_) return;
    connection_->setText(tr("%1  The numbers are not current.").arg(error));
    connection_->setProperty("role", "error");
    connection_->style()->polish(connection_);
  });
}

void MainWindow::apply(const QJsonObject& status) {
  relay_.status = status;
  relay_.clockOffset = static_cast<qint64>(status["now"].toDouble()) - QDateTime::currentMSecsSinceEpoch();
  for (const QJsonValue e : status["events"].toArray()) {
    const double id = e["id"].toDouble();
    if (id <= lastEvent_) continue;
    lastEvent_ = id;
    relay_.events.append(e.toObject());
  }
  if (relay_.events.size() > 500) relay_.events.remove(0, relay_.events.size() - 500);
  const auto name = status["name"].toString();
  setWindowTitle(name + " – Camera Relayer");
  connection_->setProperty("role", "muted");
  connection_->style()->polish(connection_);
  connection_->setText(tr("%1 at %2").arg(name, api_.local() ? tr("this computer") : api_.base().authority()));
  updateNavigation();
  if (current_ == camera_ && relay_.camera(camera_->id()).isEmpty()) return open("monitor");
  if (current_) current_->refresh();
}

// ---- navigation

void MainWindow::updateNavigation() {
  struct Entry {
    QString id, text;
    std::optional<Theme::Level> level = {};
  };
  QVector<Entry> want = {{"monitor", tr("Monitoring")}, {"", tr("Cameras")}};
  for (const QJsonValue c : relay_.status["cameras"].toArray()) want.append({"camera:" + c["id"].toString(), c["name"].toString(), cameraState(c.toObject()).level});
  want.append({"", tr("Relay")});
  want.append({"security", tr("Keys and access")});
  want.append({"settings", tr("Settings")});
  want.append({"log", tr("Log")});
  const QSignalBlocker quiet(nav_);
  const auto selected = nav_->currentItem() ? nav_->currentItem()->data(Qt::UserRole).toString() : QString();
  bool same = nav_->count() == want.size();
  for (int i = 0; same && i < want.size(); ++i) same = nav_->item(i)->data(Qt::UserRole).toString() == want[i].id;
  if (!same) {
    nav_->clear();
    for (const auto& w : want) {
      auto* item = new QListWidgetItem(nav_);
      item->setData(Qt::UserRole, w.id);
      if (w.id.isEmpty()) item->setFlags(Qt::NoItemFlags);
    }
  }
  for (int i = 0; i < want.size(); ++i) {
    auto* item = nav_->item(i);
    if (item->text() != want[i].text) item->setText(want[i].text);
    if (want[i].level) item->setIcon(Theme::icon(*want[i].level));
    if (!same && want[i].id == selected) nav_->setCurrentItem(item);
  }
}

void MainWindow::open(const QString& page) {
  if (!connected_) return;
  const bool isCamera = page.startsWith("camera:");
  Page* next = isCamera ? static_cast<Page*>(camera_) : page == "security" ? static_cast<Page*>(security_) : page == "settings" ? static_cast<Page*>(settings_) : page == "log" ? static_cast<Page*>(log_) : monitor_;
  if (isCamera && relay_.camera(page.mid(7)).isEmpty()) return;
  if (current_ && current_ != next) current_->closed();
  current_ = next;
  pages_->setCurrentWidget(next);
  {
    const QSignalBlocker quiet(nav_);
    for (int i = 0; i < nav_->count(); ++i)
      if (nav_->item(i)->data(Qt::UserRole).toString() == page) nav_->setCurrentRow(i);
  }
  for (auto* a : cameraActions_) a->setEnabled(isCamera);
  if (isCamera) {
    camera_->show(page.mid(7));
  } else {
    next->opened();
    next->refresh();
  }
}

// ---- cameras

void MainWindow::editCamera(const QString& id) {
  const auto show = [this](const QJsonObject& camera) {
    auto host = relay_.status["public_host"].toString();
    if (host.isEmpty()) host = api_.base().host();
    auto* d = new CameraDialog(api_, camera, host, relay_.status["ports"].toObject(), this);
    d->setAttribute(Qt::WA_DeleteOnClose);
    connect(d, &QDialog::accepted, this, [this, d, added = camera.isEmpty()] {
      statusBar()->showMessage(added ? tr("Camera added") : tr("Saved"), 5000);
      const auto page = "camera:" + d->id();
      api_.get(this, QStringLiteral("/api/status?after=%1").arg(lastEvent_, 0, 'f', 0), [this, page](const QJsonValue& v) {
        apply(v.toObject());
        open(page);
      });
    });
    d->open();
  };
  if (id.isEmpty()) return show({});
  api_.get(this, "/api/cameras/" + id, [show](const QJsonValue& v) { show(v.toObject()); });
}

void MainWindow::removeCamera(const QString& id) {
  if (id.isEmpty() || !confirmed(this, tr("Remove %1?").arg(relay_.cameraName(id)), tr("Its settings and keys are deleted, and all receivers are disconnected."), tr("Remove camera"))) return;
  api_.remove(this, "/api/cameras/" + id, [this](const QJsonValue&) {
    statusBar()->showMessage(tr("Camera removed"), 5000);
    open("monitor");
    poll();
  });
}

void MainWindow::changeKey(const QString& id, bool revoke) {
  if (id.isEmpty()) return;
  if (revoke && !confirmed(this, tr("Revoke the current key?"), tr("All receivers of this camera are disconnected at once and need the new key. Do this if a key may be known to somebody else."), tr("Revoke key"))) return;
  api_.post(this, QStringLiteral("/api/cameras/%1/keys").arg(id), {{"revoke", revoke}}, [this, revoke](const QJsonValue&) {
    statusBar()->showMessage(revoke ? tr("The key was revoked") : tr("New key in use"), 5000);
    poll();
  });
}

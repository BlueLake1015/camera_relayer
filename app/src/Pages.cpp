#include "Pages.h"

#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDateEdit>
#include <QDateTime>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QFrame>
#include <QGridLayout>
#include <QGuiApplication>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QSpinBox>
#include <QSplitter>
#include <QStackedLayout>
#include <QTabWidget>
#include <QTableWidget>
#include <QTimer>
#include <cmath>

#include "Chart.h"
#include "ControlPanel.h"
#include "Dialogs.h"
#include "SourcePages.h"
#include "VideoView.h"

using Level = Theme::Level;

qint64 Relay::now() const { return QDateTime::currentMSecsSinceEpoch() + clockOffset; }
QJsonObject Relay::camera(const QString& id) const {
  for (const QJsonValue c : status["cameras"].toArray())
    if (c["id"].toString() == id) return c.toObject();
  return {};
}
QString Relay::cameraName(const QString& id) const {
  const auto name = camera(id)["name"].toString();
  return name.isEmpty() ? id : name;
}

// ---------------------------------------------------------------- common parts

static QFrame* card(QLayout* layout) {
  auto* f = new QFrame;
  f->setProperty("role", "card");
  layout->setContentsMargins(16, 14, 16, 16);
  f->setLayout(layout);
  return f;
}
static QFrame* newNotice(QLabel** text) {
  auto* l = new QHBoxLayout;
  *text = new QLabel;
  (*text)->setWordWrap(true);
  l->addWidget(*text);
  auto* f = card(l);
  l->setContentsMargins(14, 9, 14, 9);
  f->setProperty("role", "notice");
  f->hide();
  return f;
}
static QPushButton* button(const QString& text, const char* role = nullptr) {
  auto* b = new QPushButton(text);
  if (role) b->setProperty("role", role);
  b->setAutoDefault(false);
  return b;
}
static QVBoxLayout* scrolling(QWidget* page) {  // a page that is higher than the window
  auto* area = new QScrollArea;
  area->setWidgetResizable(true);
  auto* inner = new QWidget;
  inner->setObjectName("scrolled");
  auto* l = new QVBoxLayout(inner);
  l->setContentsMargins(22, 18, 22, 22);
  l->setSpacing(16);
  area->setWidget(inner);
  auto* outer = new QVBoxLayout(page);
  outer->setContentsMargins(0, 0, 0, 0);
  outer->addWidget(area);
  return l;
}
static QLabel* value(QFormLayout* f, const QString& name, bool mono = false) {
  auto* l = new QLabel;
  l->setTextInteractionFlags(Qt::TextSelectableByMouse);
  l->setWordWrap(true);
  if (mono) l->setFont(QFont("monospace"));
  f->addRow(newLabel(name, "muted"), l);
  return l;
}
static QString sentence(QString s) {
  if (s.isEmpty()) return s;
  s[0] = s[0].toUpper();
  return s.endsWith('.') ? s : s + '.';
}

static QVector<QVector<Cell>> eventRows(const Relay& relay, const QString& camera) {
  QVector<QVector<Cell>> rows;
  for (auto i = relay.events.crbegin(); i != relay.events.crend() && rows.size() < 200; ++i) {
    const auto id = (*i)["camera"].toString(), level = (*i)["level"].toString();
    if (!camera.isEmpty() && id != camera) continue;
    QVector<Cell> row = {{clockText((*i)["ms"].toDouble())}};
    if (camera.isEmpty()) row.append({id.isEmpty() ? QStringLiteral("–") : relay.cameraName(id)});
    const auto text = (*i)["text"].toString();
    Cell c{text, level == "error" ? Level::Critical : level == "warn" ? Level::Warning : Level::Off, false, text};
    row.append(c);
    rows.append(row);
  }
  return rows;
}

static QVector<QVector<Cell>> viewerRows(const Relay& relay, const QString& camera) {
  QVector<QVector<Cell>> rows;
  for (const QJsonValue x : relay.status["viewers"].toArray()) {
    const auto v = x.toObject();
    if (!camera.isEmpty() && v["camera"].toString() != camera) continue;
    QVector<Cell> row;
    if (camera.isEmpty()) row.append({relay.cameraName(v["camera"].toString())});
    row.append({v["remote"].toString()});
    row.append({protocolText(v["protocol"].toString()), {}, false, v.contains("lost") ? QObject::tr("%1 packets lost, %2 sent again").arg(v["lost"].toInt()).arg(v["sent_again"].toInt()) : QString()});
    const auto cipher = v["cipher"].toString().replace('_', ' ');
    row.append(cipher.isEmpty() ? Cell{QObject::tr("None"), Level::Warning} : Cell{cipher});
    row.append({clockText(QDateTime::fromString(v["since"].toString(), Qt::ISODateWithMs).toMSecsSinceEpoch())});
    row.append({amountText(v["bytes"].toDouble()), {}, true});
    rows.append(row);
  }
  return rows;
}

// ---------------------------------------------------------------- monitoring

MonitorPage::MonitorPage(Api& api, Relay& relay) : Page(api, relay) {
  auto* v = new QVBoxLayout(this);
  v->setContentsMargins(22, 18, 22, 18);
  v->setSpacing(14);
  auto* head = new QHBoxLayout;
  head->addWidget(newLabel(tr("Monitoring"), "title"), 1);
  auto* add = button(tr("Add camera"), "primary");
  connect(add, &QPushButton::clicked, this, &Page::addCamera);
  head->addWidget(add);
  v->addLayout(head);
  v->addWidget(notice_ = newNotice(&problem_));

  content_ = new QWidget;
  auto* c = new QVBoxLayout(content_);
  c->setContentsMargins(0, 0, 0, 0);
  c->setSpacing(14);
  auto* figures = new QHBoxLayout;
  figures->setSpacing(12);
  const auto figure = [&](const QString& name) {
    auto* l = new QVBoxLayout;
    l->setSpacing(2);
    l->addWidget(newLabel(name, "muted"));
    auto* n = newLabel("–", "figure");
    l->addWidget(n);
    figures->addWidget(card(l), 1);
    return n;
  };
  live_ = figure(tr("Cameras live"));
  receivers_ = figure(tr("Receivers"));
  in_ = figure(tr("From cameras"));
  out_ = figure(tr("To receivers"));
  c->addLayout(figures);
  cameras_ = newTable({tr("Name"), tr("State"), tr("Stream"), tr("Source"), tr("Encryption"), tr("Next key"), tr("Signature"), tr("Bit rate"), tr("Frames/s"), tr("Receivers")}, 2);
  cameras_->setAccessibleName(tr("Cameras"));
  connect(cameras_, &QTableWidget::cellActivated, this, [this] { emit openCamera(selectedId(cameras_)); });
  auto* split = new QSplitter(Qt::Vertical);
  split->setChildrenCollapsible(false);
  split->setHandleWidth(14);
  split->addWidget(cameras_);
  auto* tabs = new QTabWidget;
  events_ = newTable({tr("Time"), tr("Camera"), tr("Event")}, 2);
  viewers_ = newTable({tr("Camera"), tr("Address"), tr("Protocol"), tr("Encryption"), tr("Since"), tr("Sent")}, 3);
  for (auto* t : {events_, viewers_}) t->setStyleSheet("QTableWidget { border: 0; }");
  tabs->addTab(events_, tr("Events"));
  tabs->addTab(viewers_, tr("Receivers"));
  split->addWidget(tabs);
  split->setStretchFactor(0, 3);
  split->setStretchFactor(1, 2);
  c->addWidget(split, 1);
  v->addWidget(content_, 1);

  auto* e = new QVBoxLayout;
  e->addStretch();
  auto* first = newLabel(tr("No cameras yet"), "title");
  first->setAlignment(Qt::AlignCenter);
  auto* text = newLabel(tr("The relay connects to a camera, or the camera sends its stream to the relay.\nEverything leaves the relay encrypted and signed."), "muted");
  text->setAlignment(Qt::AlignCenter);
  e->addWidget(first);
  e->addWidget(text);
  e->addStretch();
  empty_ = card(e);
  v->addWidget(empty_, 1);
  empty_->hide();
}

void MonitorPage::refresh() {
  const auto cams = relay_.status["cameras"].toArray();
  QStringList problems;
  const auto errors = relay_.status["errors"].toObject();
  for (auto i = errors.begin(); i != errors.end(); ++i) problems << tr("%1 is not running. %2").arg(protocolText(i.key()), sentence(i.value().toString()));
  notice_->setVisible(!problems.isEmpty());
  problem_->setText(problems.join('\n'));
  empty_->setVisible(cams.isEmpty());
  content_->setVisible(!cams.isEmpty());

  int live = 0, enabled = 0;
  double in = 0, out = 0;
  QVector<QVector<Cell>> rows;
  for (const auto& x : cams) {
    const auto c = x.toObject();
    const bool on = c["enabled"].toBool(), isLive = c["state"] == "live";
    enabled += on;
    live += isLive;
    in += c["bitrate_kbps"].toDouble();
    out += c["output_kbps"].toDouble();
    const auto error = sentence(c["error"].toString());
    Cell state = cell(cameraState(c));
    if (!on) state = {tr("Off"), Level::Off};
    QStringList now;
    for (const QJsonValue a : c["control"]["active"].toArray()) now << a["text"].toString();
    if (isLive && !now.isEmpty()) state = {tr("Live: %1").arg(now.join(", ")), Level::Warning};
    state.tip = error;
    const auto tracks = tracksText(c["tracks"].toArray());
    rows.append({{c["name"].toString(), {}, false, c["id"].toString(), c["id"].toString()}, state, {error.isEmpty() ? (tracks.isEmpty() ? "–" : tracks) : error, {}, false, error},
                 {c["protocol"].toString().isEmpty() ? "–" : protocolText(c["protocol"].toString())}, cell(encryptionState(c)), {nextKeyText(c, relay_.now())}, cell(signatureState(c)),
                 {isLive ? rateText(c["bitrate_kbps"].toDouble()) : "–", {}, true}, {isLive ? QString::number(c["fps"].toDouble(), 'f', 1) : "–", {}, true}, {QString::number(c["viewers"].toInt()), {}, true}});
  }
  fillTable(cameras_, rows);
  live_->setText(tr("%1 of %2").arg(live).arg(enabled));
  receivers_->setText(QString::number(relay_.status["viewers"].toArray().size()));
  in_->setText(rateText(in));
  out_->setText(rateText(out));
  fillTable(viewers_, viewerRows(relay_, {}));
  fillTable(events_, eventRows(relay_, {}));
}

// ---------------------------------------------------------------- one camera

CameraPage::Row CameraPage::row(QGridLayout* g, const QString& name) {
  Row r{newLabel(name, "muted"), new QLabel, new QLabel};
  r.text->setTextInteractionFlags(Qt::TextSelectableByMouse);
  r.text->setWordWrap(true);
  const int n = g->rowCount();
  g->addWidget(r.name, n, 0, Qt::AlignTop);
  auto* l = new QHBoxLayout;
  l->setSpacing(7);
  l->addWidget(r.icon, 0, Qt::AlignTop);
  l->addWidget(r.text, 1);
  r.icon->setContentsMargins(0, 2, 0, 0);
  r.icon->hide();
  g->addLayout(l, n, 1);
  return r;
}
void CameraPage::set(const Row& r, const State& s, bool visible) {
  r.name->setVisible(visible);
  r.text->setVisible(visible);
  r.icon->setVisible(false);
  if (!visible) return;
  if (s.level == Level::Off && !s.text.isEmpty() && r.name->property("plain").toBool()) r.text->setText(s.text);
  else setState(r.icon, r.text, s);
}

CameraPage::CameraPage(Api& api, Relay& relay) : Page(api, relay) {
  auto* v = scrolling(this);
  auto* head = new QHBoxLayout;
  head->setSpacing(10);
  title_ = newLabel("", "title");
  head->addWidget(title_, 1);
  stateIcon_ = new QLabel;
  stateText_ = new QLabel;
  head->addWidget(stateIcon_);
  head->addWidget(stateText_);
  head->addSpacing(8);
  auto* edit = button(tr("Edit"));
  auto* remove = button(tr("Remove"), "danger");
  connect(edit, &QPushButton::clicked, this, [this] { emit editCamera(id_); });
  connect(remove, &QPushButton::clicked, this, [this] { emit removeCamera(id_); });
  head->addWidget(edit);
  head->addWidget(remove);
  v->addLayout(head);
  v->addWidget(notice_ = newNotice(&problem_));

  auto* top = new QHBoxLayout;
  top->setSpacing(16);
  video_ = new VideoView;
  control_ = new ControlPanel(api_);
  auto* left = new QVBoxLayout;
  left->setSpacing(10);
  left->addWidget(video_);
  left->addWidget(control_);
  left->addStretch();
  top->addLayout(left, 3);
  connect(control_, &ControlPanel::soundWanted, video_, &VideoView::setSound);
  connect(control_, &ControlPanel::speaking, video_, &VideoView::setQuiet);
  connect(control_, &ControlPanel::changed, this, &CameraPage::changed);
  connect(video_, &VideoView::soundFailed, this, &CameraPage::message);
  connect(video_, &VideoView::steered, this, [this](int x, int y, int zoom) {
    if (!relay_.camera(id_).value("control")["ptz"].toObject().isEmpty()) control_->steer(x * 0.5, y * 0.5, zoom * 0.5);
  });
  auto* info = new QVBoxLayout;
  auto* g = new QGridLayout;
  g->setColumnStretch(1, 1);
  g->setHorizontalSpacing(16);
  g->setVerticalSpacing(8);
  const auto plain = [&](const QString& name) {
    Row r = row(g, name);
    r.name->setProperty("plain", true);
    return r;
  };
  stream_ = plain(tr("Stream"));
  over_ = plain(tr("Received over"));
  active_ = row(g, tr("Reports now"));
  active_.name->setToolTip(tr("What the camera notices itself, over ONVIF."));
  uptime_ = plain(tr("Live for"));
  conversion_ = plain(tr("Converted"));
  encryption_ = row(g, tr("Encryption"));
  key_ = plain(tr("Key"));
  next_ = plain(tr("Next change"));
  signature_ = row(g, tr("Signature"));
  signingKey_ = plain(tr("Signing key"));
  source_ = row(g, tr("Of the source"));
  here_ = row(g, tr("Checked here"));
  here_.name->setToolTip(tr("Signature of the picture on the left, checked by this program after its way through the network."));
  info->addLayout(g);
  info->addStretch();
  auto* keys = new QHBoxLayout;
  changeKey_ = button(tr("Change key now"));
  revoke_ = button(tr("Revoke key …"), "danger");
  connect(changeKey_, &QPushButton::clicked, this, [this] { emit changeKey(id_, false); });
  connect(revoke_, &QPushButton::clicked, this, [this] { emit changeKey(id_, true); });
  keys->addWidget(changeKey_);
  keys->addWidget(revoke_);
  keys->addStretch();
  info->addLayout(keys);
  auto* infoCard = card(info);
  infoCard->setMinimumWidth(330);
  top->addWidget(infoCard, 2);
  v->addLayout(top);

  auto* charts = new QHBoxLayout;
  charts->setSpacing(16);
  bitrate_ = new Chart(tr("Bit rate"), rateText);
  fps_ = new Chart(tr("Frames per second"), [](double n) { return QString::number(n, 'f', n == std::floor(n) ? 0 : 1); });
  charts->addWidget(bitrate_, 1);
  charts->addWidget(fps_, 1);
  v->addLayout(charts);

  tabs_ = new QTabWidget;
  tabs_->setMinimumHeight(360);
  auto* addressPage = new QWidget;
  auto* a = new QGridLayout(addressPage);
  a->setContentsMargins(16, 14, 16, 14);
  a->setColumnStretch(1, 1);
  a->setVerticalSpacing(8);
  token_ = new QComboBox;
  token_->setAccessibleName(tr("Access token"));
  token_->setPlaceholderText(tr("No token yet"));
  token_->setMinimumWidth(200);
  a->addWidget(newLabel(tr("Access token"), "muted"), 0, 0);
  a->addWidget(token_, 0, 1, Qt::AlignLeft);
  connect(token_, &QComboBox::currentIndexChanged, this, &CameraPage::updateAddresses);
  constexpr int kAddresses = 8;
  for (int i = 0; i < kAddresses; ++i) {
    auto* name = new QLabel;
    auto* line = new QLineEdit;
    line->setReadOnly(true);
    line->setProperty("role", "address");
    auto* copy = button(tr("Copy"));
    connect(copy, &QPushButton::clicked, this, [this, line, name] {
      QGuiApplication::clipboard()->setText(line->text());
      emit message(tr("%1 address copied").arg(name->text()));
    });
    a->addWidget(name, i + 1, 0);
    a->addWidget(line, i + 1, 1);
    a->addWidget(copy, i + 1, 2);
    addresses_.append({name, line});
    copy_.append(copy);
  }
  addressHint_ = newLabel("", "muted");
  addressHint_->setWordWrap(true);
  a->addWidget(addressHint_, kAddresses + 1, 0, 1, 3);
  a->setRowStretch(kAddresses + 2, 1);
  viewers_ = newTable({tr("Address"), tr("Protocol"), tr("Encryption"), tr("Since"), tr("Sent")}, 2);
  targets_ = newTable({tr("Destination"), tr("State"), tr("Problem"), tr("Sent")}, 2);
  events_ = newTable({tr("Time"), tr("Event")}, 1);
  for (auto* t : {viewers_, targets_, events_}) t->setStyleSheet("QTableWidget { border: 0; }");
  auto* targetPage = new QWidget;
  auto* tl = new QVBoxLayout(targetPage);
  tl->setContentsMargins(0, 0, 0, 10);
  tl->addWidget(targets_);
  auto* sdp = button(tr("Save SDP file …"));
  sdp->setToolTip(tr("Describes an RTP destination with its current keys, for receivers other than a camera relayer."));
  sdp->setEnabled(false);
  auto* sdpRow = new QHBoxLayout;
  sdpRow->setContentsMargins(12, 0, 12, 0);
  sdpRow->addWidget(sdp);
  sdpRow->addStretch();
  tl->addLayout(sdpRow);
  connect(targets_, &QTableWidget::itemSelectionChanged, this, [this, sdp] {
    const auto rows = targets_->selectionModel()->selectedRows();
    sdp->setEnabled(!rows.isEmpty() && targets_->item(rows.first().row(), 0)->text().startsWith("rtp:"));
  });
  connect(sdp, &QPushButton::clicked, this, [this] {
    api_.get(this, QStringLiteral("/sdp/%1/%2.sdp").arg(id_, selectedId(targets_)), [this](const QJsonValue& text) {
      const auto file = QFileDialog::getSaveFileName(this, tr("Save SDP file"), id_ + ".sdp", "SDP (*.sdp)");
      QFile f(file);
      if (!file.isEmpty() && f.open(QIODevice::WriteOnly)) f.write(text.toString().toUtf8());
    });
  });
  tabs_->addTab(addressPage, tr("Addresses for receivers"));
  tabs_->addTab(viewers_, tr("Receivers"));
  tabs_->addTab(targetPage, tr("Other servers"));
  tabs_->addTab(events_, tr("Events"));
  v->addWidget(tabs_);
  v->addStretch();

  connect(video_, &VideoView::ended, this, [this](const QString& error) {
    video_->stop();
    video_->setMessage(tr("No picture: %1").arg(error));
    checked_ = {};
    retryAt_ = QDateTime::currentMSecsSinceEpoch() + 2000;
  });
  connect(video_, &VideoView::signatureChecked, this, [this](const QString& state, const QString& detail) {
    checked_ = sourceState(state);
    if (!detail.isEmpty()) checked_.text += QStringLiteral(" (%1)").arg(detail);
    set(here_, checked_);
  });
}

void CameraPage::show(const QString& id) {
  if (id != id_) {
    video_->stop();
    checked_ = {};
    bitrate_->set({}, {});
    fps_->set({}, {});
    passphraseEpoch_ = -1;
    passphrase_.clear();
    retryAt_ = 0;
    reports_.clear();
    lastReport_ = 0;
    control_->show(id);
  }
  id_ = id;
  wantVideo_ = true;
  loadAddresses();
  refresh();
}

void CameraPage::closed() {
  wantVideo_ = false;
  control_->steer(0, 0, 0);
  video_->stop();
  checked_ = {};
}

// A new one-time token for every connection.
void CameraPage::startVideo() {
  retryAt_ = QDateTime::currentMSecsSinceEpoch() + 15000;
  const auto c = relay_.camera(id_);
  const auto scheme = c["security"]["encrypt"].toBool() || !api_.local() ? QStringLiteral("rtsps") : QStringLiteral("rtsp");
  const int port = relay_.status["ports"][scheme].toInt();
  if (!port) {
    video_->setMessage(tr("%1 is switched off in the settings. The picture needs it.").arg(protocolText(scheme)));
    return;
  }
  api_.post(this, QStringLiteral("/api/cameras/%1/preview").arg(id_), {}, [this, scheme, port, id = id_](const QJsonValue& answer) {
    if (!wantVideo_ || id != id_) return;
    const auto start = [=, this](const QByteArray& root) {
      video_->play({QStringLiteral("%1://%2:%3/live/%4?token=%5").arg(scheme, api_.base().host()).arg(port).arg(id, answer["token"].toString()), root});
    };
    api_.get(this, "/root.pem", [=, this](const QJsonValue& pem) {
      if (wantVideo_ && id == id_ && !video_->playing()) start(pem.toString().toUtf8());
    });
  }, [this](const QString& e) { video_->setMessage(e); });
}

void CameraPage::loadReports() {
  api_.get(this, QStringLiteral("/control/%1?after=%2").arg(id_).arg(lastReport_, 0, 'f', 0), [this, id = id_, after = lastReport_](const QJsonValue& v) {
    if (id != id_ || after != lastReport_) return;
    const double last = v["control"]["last_event"].toDouble();
    if (last < lastReport_) reports_.clear();  // the relay was started again
    lastReport_ = last;
    for (const QJsonValue e : v["events"].toArray()) reports_.append(e.toObject());
    if (reports_.size() > 300) reports_.remove(0, reports_.size() - 300);
    showEvents();
  }, [](const QString&) {});
}

// Those of the relay and those of the camera in one list, the newest first
void CameraPage::showEvents() {
  Relay both;
  for (const auto& e : relay_.events)
    if (e["camera"].toString() == id_) both.events.append(e);
  for (const auto& e : reports_) {
    const auto text = e["text"].toString();
    both.events.append({{"ms", e["ms"]}, {"camera", id_}, {"level", "camera"}, {"text", !e.contains("active") ? text : e["active"].toBool() ? tr("%1 begins").arg(text) : tr("%1 ends").arg(text)}});
  }
  std::stable_sort(both.events.begin(), both.events.end(), [](auto& a, auto& b) { return a["ms"].toDouble() < b["ms"].toDouble(); });
  fillTable(events_, eventRows(both, id_));
}

void CameraPage::loadHistory() {
  api_.get(this, "/api/history/" + id_, [this, id = id_](const QJsonValue& h) {
    if (id != id_) return;
    const auto list = [&](const char* name) {
      QVector<double> out;
      for (const QJsonValue x : h[QLatin1String(name)].toArray()) out.append(x.toDouble());
      return out;
    };
    QVector<qint64> t;
    for (const double x : list("t")) t.append(static_cast<qint64>(x));
    bitrate_->set(t, {{tr("From the camera"), list("in_kbps")}, {tr("To receivers"), list("out_kbps")}});
    fps_->set(t, {{tr("Frames per second"), list("fps")}});
  }, [](const QString&) {});
}

void CameraPage::loadAddresses() {
  api_.get(this, "/api/tokens", [this](const QJsonValue& v) {
    tokens_ = {};
    const auto before = token_->currentText();
    token_->blockSignals(true);
    token_->clear();
    for (const QJsonValue t : v.toArray()) {
      const auto cams = t["cameras"].toArray();
      const double end = t["expires"].toDouble();
      if ((!cams.isEmpty() && !cams.contains(id_)) || (end > 0 && end < relay_.now())) continue;
      tokens_.append(t);
      token_->addItem(t["name"].toString());
    }
    token_->setCurrentIndex(std::max(0, token_->findText(before)));
    token_->blockSignals(false);
    updateAddresses();
  }, [](const QString&) {});
}

// Of one camera, or without `id` of a device with all of them. Empty if it is switched off.
static QString onvifAddress(const Relay& relay, const Api& api, const QString& id = {}) {
  const int port = relay.status["ports"]["onvif"].toInt();
  QString host = relay.status["public_host"].toString();
  if (host.isEmpty()) host = api.base().host();
  return port ? QStringLiteral("http://%1:%2/onvif/%3device_service").arg(host).arg(port).arg(id.isEmpty() ? QString() : "camera/" + id + "/") : QString();
}

void CameraPage::updateAddresses() {
  const auto c = relay_.camera(id_);
  if (c.isEmpty()) return;
  const auto ports = relay_.status["ports"].toObject(), out = c["outputs"].toObject();
  const bool encrypted = c["security"]["encrypt"].toBool(), needsToken = c["security"]["require_token"].toBool();
  QString host = relay_.status["public_host"].toString();
  if (host.isEmpty()) host = api_.base().host();
  QString token = tokens_.isEmpty() ? QStringLiteral("TOKEN") : tokens_.at(std::max(0, token_->currentIndex()))["secret"].toString();
  const QString query = needsToken ? "?token=" + token : QString(), s = encrypted ? "s" : "";
  QVector<QPair<QString, QString>> list;
  const auto add = [&](const QString& output, const QString& name, const QString& port, const QString& address) {
    if (out[output].toBool() && ports[port].toInt()) list.append({name, address.arg(host).arg(ports[port].toInt())});
  };
  add("rtsp", "RTSP" + s.toUpper(), "rtsp" + s, "rtsp" + s + "://%1:%2/live/" + id_ + query);
  add("rtmp", "RTMP" + s.toUpper(), "rtmp" + s, "rtmp" + s + "://%1:%2/live/" + id_ + query);
  if (out["srt"].toBool() && ports["srt"].toInt()) {
    const auto stream = QString::fromLatin1(QUrl::toPercentEncoding("live/" + id_ + query));
    list.append({"SRT", QStringLiteral("srt://%1:%2?mode=caller&streamid=").arg(host).arg(ports["srt"].toInt()) + stream + (encrypted ? "&passphrase=" + (passphrase_.isEmpty() ? QStringLiteral("…") : passphrase_) : "")});
  }
  if (out["webrtc"].toBool() && ports["webrtc"].toInt() && ports["https"].toInt()) {
    const auto base = QStringLiteral("https://%1:%2").arg(host).arg(ports["https"].toInt());
    list.append({"WebRTC", base + "/whep/" + id_ + query});
    // Behind #, so that the token is not sent to the server with the address.
    list.append({tr("Browser"), base + "/watch.html#camera=" + id_ + (needsToken ? "&token=" + token : QString())});
  }
  const auto onvif = onvifAddress(relay_, api_, id_);
  if (out["rtsp"].toBool() && !onvif.isEmpty()) list.append({"ONVIF", onvif});
  add("hls", "HLS", "https", "https://%1:%2/hls/" + id_ + "/index.m3u8" + query);
  add("dash", "DASH", "https", "https://%1:%2/dash/" + id_ + "/manifest.mpd" + query);
  for (int i = 0; i < addresses_.size(); ++i) {
    const bool on = i < list.size();
    addresses_[i].first->setVisible(on);
    addresses_[i].second->setVisible(on);
    copy_[i]->setVisible(on);
    if (!on) continue;
    addresses_[i].first->setText(list[i].first);
    if (addresses_[i].second->text() != list[i].second) {
      addresses_[i].second->setText(list[i].second);
      addresses_[i].second->setCursorPosition(0);
    }
    copy_[i]->setEnabled(!needsToken || !tokens_.isEmpty());
  }
  token_->setEnabled(needsToken && tokens_.size() > 0);
  QStringList hints;
  if (needsToken && tokens_.isEmpty()) hints << tr("Receivers need an access token. Create one under Keys and access.");
  else if (encrypted && out["srt"].toBool()) hints << tr("The SRT passphrase changes with the key. Open connections stay open, and another camera relayer gets the new keys by itself.");
  if (out["rtsp"].toBool() && !onvif.isEmpty()) hints << tr("ONVIF is for video management systems: any user name, and the access token as the password.");
  addressHint_->setText(hints.join(' '));
}

void CameraPage::refresh() {
  const auto c = relay_.camera(id_);
  if (c.isEmpty()) return;
  title_->setText(c["name"].toString());
  setState(stateIcon_, stateText_, cameraState(c));
  const auto state = c["state"].toString();
  const bool live = state == "live", enabled = c["enabled"].toBool(), encrypted = c["security"]["encrypt"].toBool();
  const auto error = state == "blocked" ? tr("Nothing is relayed: this camera requires a valid signature, and its source has none.") : sentence(c["error"].toString());
  problem_->setText(error);
  notice_->setVisible(!error.isEmpty());

  const auto text = [](const QString& s) { return State{Level::Off, s.isEmpty() ? QStringLiteral("–") : s}; };
  set(stream_, text(tracksText(c["tracks"].toArray())));
  set(over_, text(protocolText(c["protocol"].toString())));
  const auto control = c["control"].toObject();
  QStringList now;
  for (const QJsonValue a : control["active"].toArray()) now << a["text"].toString();
  const auto trouble = control["error"].toString();
  set(active_, !trouble.isEmpty() ? State{Level::Warning, tr("No control: %1").arg(trouble)} : now.isEmpty() ? State{Level::Off, tr("Nothing")} : State{Level::Warning, now.join(", ")},
      enabled && (control["events"].toBool() || !trouble.isEmpty()));
  set(uptime_, text(durationText(c["uptime_s"].toDouble())), live);
  QStringList converted;
  if (c["converted"].toBool()) converted << tr("video to H.264");
  if (c["audio_converted"].toBool()) converted << tr("audio to AAC, except for RTSP and WebRTC");
  set(conversion_, text(converted.join(", ")), !converted.isEmpty());
  const auto keys = c["keys"].toObject();
  set(encryption_, encryptionState(c));
  set(key_, text(tr("Number %1, since %2").arg(keys["current"]["id"].toInt()).arg(clockText(keys["current"]["from"].toDouble()))), encrypted && enabled);
  set(next_, text(nextKeyText(c, relay_.now())), encrypted && enabled);
  set(signature_, signatureState(c));
  const auto signing = c["signing"].toObject();
  set(signingKey_, text(tr("%1, %2 signatures").arg(signing["serial"].toString().left(16)).arg(signing["signatures"].toInt())), !signing.isEmpty());
  const auto source = c["source_signature"].toObject();
  State sourceText = sourceState(source["state"].toString());
  if (const int n = source["valid"].toInt() + source["invalid"].toInt()) {
    sourceText.text += tr(" (%1 of %2 parts)").arg(source["valid"].toInt()).arg(n);
    source_.text->setToolTip(tr("Signed by %1").arg(source["signer"].toString()));
  }
  set(source_, sourceText, !source.isEmpty());
  set(here_, checked_.text.isEmpty() ? text(QString()) : checked_, video_->playing());
  changeKey_->setEnabled(encrypted && enabled);
  revoke_->setEnabled(encrypted && enabled);

  const int epoch = keys["current"]["id"].toInt();
  if (encrypted && enabled && epoch != passphraseEpoch_) {
    passphraseEpoch_ = epoch;
    api_.get(this, "/api/pull/" + id_, [this, id = id_](const QJsonValue& v) {
      if (id != id_) return;
      passphrase_ = v["keys"]["current"]["srt_passphrase"].toString();
      updateAddresses();
    }, [](const QString&) {});
  }
  updateAddresses();
  fillTable(viewers_, viewerRows(relay_, id_));
  QVector<QVector<Cell>> targets;
  for (const QJsonValue p : c["push"].toArray()) {
    const auto s = p["state"].toString();
    const State st = s == "running" ? State{Level::Good, tr("Sending")} : s == "waiting" ? State{Level::Off, tr("Waiting for the camera")} : State{Level::Critical, tr("Not connected")};
    targets.append({{p["target"].toString(), {}, false, {}, p["id"].toString()}, cell(st), {sentence(p["error"].toString())}, {amountText(p["bytes"].toDouble()), {}, true}});
  }
  fillTable(targets_, targets);
  showEvents();
  if (enabled) {
    loadHistory();
    if (c["control"]["last_event"].toDouble() != lastReport_) loadReports();
  }
  control_->refresh(c);

  if (!live) {
    if (video_->playing()) video_->stop();
    checked_ = {};
    video_->setMessage(enabled ? tr("Waiting for the camera") : tr("The camera is switched off"));
    retryAt_ = 0;
  } else if (wantVideo_ && !video_->playing() && QDateTime::currentMSecsSinceEpoch() >= retryAt_) {
    startVideo();
  }
}

// ---------------------------------------------------------------- keys and access

SecurityPage::SecurityPage(Api& api, Relay& relay) : Page(api, relay) {
  auto* v = scrolling(this);
  v->addWidget(newLabel(tr("Keys and access"), "title"));

  auto* t = new QVBoxLayout;
  t->addWidget(newLabel(tr("Access tokens"), "heading"));
  t->addWidget(newLabel(tr("Every receiver should have its own token, so that it can be removed alone."), "muted"));
  table_ = newTable({tr("Receiver"), tr("Cameras"), tr("Token"), tr("Allowed"), tr("Valid until")}, 1);
  table_->setMinimumHeight(190);
  t->addWidget(table_);
  auto* row = new QHBoxLayout;
  auto* create = button(tr("Create token …"), "primary");
  copy_ = button(tr("Copy token"));
  remove_ = button(tr("Remove …"), "danger");
  row->addWidget(create);
  row->addWidget(copy_);
  row->addWidget(remove_);
  row->addStretch();
  t->addLayout(row);
  vms_ = new QWidget;
  auto* vl = new QGridLayout(vms_);
  vl->setContentsMargins(0, 8, 0, 0);
  vl->setColumnStretch(1, 1);
  vmsAddress_ = new QLineEdit;
  vmsAddress_->setObjectName("vmsAddress");
  vmsAddress_->setReadOnly(true);
  vmsAddress_->setProperty("role", "address");
  vmsAddress_->setAccessibleName(tr("ONVIF address of all cameras"));
  auto* copyAddress = button(tr("Copy"));
  vl->addWidget(newLabel(tr("Video management systems (ONVIF)"), "muted"), 0, 0);
  vl->addWidget(vmsAddress_, 0, 1);
  vl->addWidget(copyAddress, 0, 2);
  auto* vh = newLabel(tr("One device with all cameras that the token allows. Any user name, and the token as the password. Programs that expect a device for each camera find those addresses on the pages of the cameras."), "muted");
  vh->setWordWrap(true);
  vl->addWidget(vh, 1, 0, 1, 3);
  t->addWidget(vms_);
  v->addWidget(card(t));
  connect(copyAddress, &QPushButton::clicked, this, [this] {
    QGuiApplication::clipboard()->setText(vmsAddress_->text());
    emit message(tr("%1 address copied").arg("ONVIF"));
  });
  connect(create, &QPushButton::clicked, this, &SecurityPage::createToken);
  connect(copy_, &QPushButton::clicked, this, &SecurityPage::copyToken);
  connect(remove_, &QPushButton::clicked, this, &SecurityPage::removeToken);
  const auto selection = [this] {
    copy_->setEnabled(!selectedId(table_).isEmpty());
    remove_->setEnabled(!selectedId(table_).isEmpty());
  };
  connect(table_, &QTableWidget::itemSelectionChanged, this, selection);
  selection();

  const auto section = [](const QString& title, const QString& text, QFormLayout** form, QHBoxLayout** buttons) {
    auto* l = new QVBoxLayout;
    l->setSpacing(10);
    l->addWidget(newLabel(title, "heading"));
    auto* m = newLabel(text, "muted");
    m->setWordWrap(true);
    l->addWidget(m);
    *form = new QFormLayout;
    (*form)->setHorizontalSpacing(18);
    l->addLayout(*form);
    l->addStretch();
    *buttons = new QHBoxLayout;
    l->addLayout(*buttons);
    return card(l);
  };
  QFormLayout* f;
  QHBoxLayout* b;
  auto* pair = new QHBoxLayout;
  pair->setSpacing(16);
  pair->addWidget(section(tr("Signing key"), tr("Signs the video of all cameras. Receivers need nothing when it changes: its certificate is part of the video."), &f, &b), 1);
  signingSince_ = value(f, tr("In use since"));
  signingNext_ = value(f, tr("Next change"));
  signingSerial_ = value(f, tr("Serial number"), true);
  auto* sign = button(tr("Change key now"));
  b->addWidget(sign);
  b->addStretch();
  connect(sign, &QPushButton::clicked, this, [this] {
    api_.post(this, "/api/signing/key", {}, [this](const QJsonValue&) {
      emit message(tr("New signing key in use"));
      emit changed();
    });
  });
  pair->addWidget(section(tr("Root certificate"), tr("Receivers trust this one certificate. It proves the signatures in the video and the identity of the relay for HTTPS, RTSPS and RTMPS."), &f, &b), 1);
  rootSerial_ = value(f, tr("Serial number"), true);
  rootHash_ = value(f, "SHA-256", true);
  rootUntil_ = value(f, tr("Valid until"));
  auto* save = button(tr("Save certificate …"));
  auto* own = button(tr("Use a root of your own …"));
  b->addWidget(save);
  b->addWidget(own);
  b->addStretch();
  connect(save, &QPushButton::clicked, this, &SecurityPage::saveRoot);
  connect(own, &QPushButton::clicked, this, &SecurityPage::importRoot);
  v->addLayout(pair);

  auto* second = new QHBoxLayout;
  second->setSpacing(16);
  second->addWidget(section(tr("Server certificate"), tr("It is replaced by itself. A certificate of your own can be chosen in the settings."), &f, &b), 1);
  serverNames_ = value(f, tr("Names"));
  serverSince_ = value(f, tr("In use since"));
  serverUntil_ = value(f, tr("Valid until"));
  auto* h = new QVBoxLayout;
  h->addWidget(newLabel(tr("Earlier signing keys"), "heading"));
  history_ = newTable({tr("Serial number"), tr("From"), tr("Until")}, 0);
  history_->setMinimumHeight(140);
  h->addWidget(history_);
  second->addWidget(card(h), 1);
  v->addLayout(second);
  v->addStretch();
}

void SecurityPage::opened() { load(); }

void SecurityPage::load() {
  api_.get(this, "/api/tokens", [this](const QJsonValue& v) {
    tokens_ = v.toArray();
    refresh();
  });
}

void SecurityPage::refresh() {
  QVector<QVector<Cell>> rows;
  for (const QJsonValue t : tokens_) {
    QStringList cams;
    for (const QJsonValue c : t["cameras"].toArray()) cams << relay_.cameraName(c.toString());
    const double end = t["expires"].toDouble();
    rows.append({{t["name"].toString(), {}, false, {}, t["id"].toString()}, {cams.isEmpty() ? tr("All") : cams.join(", ")}, {t["secret"].toString()}, {t["control"].toBool() ? tr("Watch and control") : tr("Watch")},
                 end <= 0 ? Cell{tr("Unlimited")} : end < relay_.now() ? Cell{tr("Expired"), Level::Critical} : Cell{dayText(end)}});
  }
  fillTable(table_, rows);
  const auto onvif = onvifAddress(relay_, api_);
  vms_->setVisible(!onvif.isEmpty());
  if (vmsAddress_->text() != onvif) vmsAddress_->setText(onvif);
  const auto id = relay_.status["identity"].toObject();
  const auto signing = id["signing"].toObject(), root = id["root"].toObject(), server = id["server"].toObject();
  const int hours = relay_.status["signing_hours"].toInt();
  signingSince_->setText(dayText(signing["from"].toDouble()));
  signingNext_->setText(hours ? tr("in %1").arg(durationText((signing["from"].toDouble() + hours * 3600000.0 - relay_.now()) / 1000)) : tr("only by hand"));
  signingSerial_->setText(signing["serial"].toString());
  rootSerial_->setText(root["serial"].toString());
  auto hash = root["sha256"].toString();
  if (hash.size() == 64) hash.insert(32, '\n');
  rootHash_->setText(hash);
  rootUntil_->setText(dayText(root["not_after"].toDouble()));
  QStringList names;
  for (const QJsonValue n : server["names"].toArray()) names << n.toString();
  serverNames_->setText(names.join(", "));
  serverSince_->setText(dayText(server["from"].toDouble()));
  serverUntil_->setText(dayText(server["not_after"].toDouble()));
  rows.clear();
  for (const QJsonValue k : id["history"].toArray()) rows.append({{k["serial"].toString()}, {dayText(k["from"].toDouble())}, {dayText(k["until"].toDouble())}});
  fillTable(history_, rows);
}

void SecurityPage::createToken() {
  QDialog d(this);
  d.setWindowTitle(tr("Create access token"));
  auto* f = new QFormLayout(&d);
  f->setContentsMargins(18, 18, 18, 18);
  f->setVerticalSpacing(12);
  auto* name = new QLineEdit;
  name->setPlaceholderText(tr("Control room"));
  auto* cams = new QListWidget;
  for (const QJsonValue c : relay_.status["cameras"].toArray()) {
    auto* i = new QListWidgetItem(c["name"].toString(), cams);
    i->setData(Qt::UserRole, c["id"].toString());
    i->setCheckState(Qt::Unchecked);
  }
  cams->setMaximumHeight(170);
  auto* all = new QCheckBox(tr("All cameras, also later ones"));
  all->setChecked(true);
  cams->setEnabled(false);
  connect(all, &QCheckBox::toggled, cams, &QWidget::setDisabled);
  auto* control = new QCheckBox(tr("May move the cameras and speak through them"));
  control->setObjectName("mayControl");
  auto* days = new QSpinBox;
  days->setRange(0, 3650);
  days->setSpecialValueText(tr("Unlimited"));
  days->setSuffix(tr(" days"));
  f->addRow(tr("&Receiver"), name);
  f->addRow(all);
  f->addRow(cams);
  f->addRow(control);
  f->addRow(tr("&Valid for"), days);
  auto* b = new QDialogButtonBox(QDialogButtonBox::Cancel);
  auto* ok = b->addButton(tr("Create token"), QDialogButtonBox::AcceptRole);
  ok->setProperty("role", "primary");
  ok->setEnabled(false);
  connect(name, &QLineEdit::textChanged, ok, [ok](const QString& s) { ok->setEnabled(!s.trimmed().isEmpty()); });
  connect(b, &QDialogButtonBox::accepted, &d, &QDialog::accept);
  connect(b, &QDialogButtonBox::rejected, &d, &QDialog::reject);
  f->addRow(b);
  if (d.exec() != QDialog::Accepted) return;
  QJsonArray chosen;
  if (!all->isChecked())
    for (int i = 0; i < cams->count(); ++i)
      if (cams->item(i)->checkState() == Qt::Checked) chosen.append(cams->item(i)->data(Qt::UserRole).toString());
  if (!all->isChecked() && chosen.isEmpty()) return emit message(tr("No token created: no camera was chosen"));
  const double end = days->value() ? static_cast<double>(relay_.now() + days->value() * 86400000LL) : 0;
  api_.post(this, "/api/tokens", {{"name", name->text().trimmed()}, {"cameras", chosen}, {"expires", end}, {"control", control->isChecked()}}, [this](const QJsonValue&) {
    emit message(tr("Access token created"));
    load();
  });
}

void SecurityPage::copyToken() {
  for (const QJsonValue t : tokens_)
    if (t["id"].toString() == selectedId(table_)) {
      QGuiApplication::clipboard()->setText(t["secret"].toString());
      emit message(tr("Token copied"));
    }
}

void SecurityPage::removeToken() {
  const auto id = selectedId(table_);
  if (id.isEmpty() || !confirmed(this, tr("Remove this token?"), tr("The receiver cannot connect again. Connections that are open now end when you revoke the key of the camera."), tr("Remove token"))) return;
  api_.remove(this, "/api/tokens/" + id, [this](const QJsonValue&) { load(); });
}

void SecurityPage::saveRoot() {
  api_.get(this, "/root.pem", [this](const QJsonValue& pem) {
    const auto file = QFileDialog::getSaveFileName(this, tr("Save root certificate"), "camera-relayer-root.pem", tr("Certificates (*.pem *.crt)"));
    if (file.isEmpty()) return;
    QFile f(file);
    if (f.open(QIODevice::WriteOnly) && f.write(pem.toString().toUtf8()) > 0) emit message(tr("Certificate saved"));
    else emit api_.failed(tr("The file cannot be written."));
  });
}

static QByteArray readFile(QWidget* parent, const QString& title) {
  const auto file = QFileDialog::getOpenFileName(parent, title, {}, QObject::tr("PEM files (*.pem *.crt *.cer *.key);;All files (*)"));
  QFile f(file);
  return !file.isEmpty() && f.open(QIODevice::ReadOnly) ? f.read(1024 * 1024) : QByteArray();
}

void SecurityPage::importRoot() {
  if (!confirmed(this, tr("Replace the root certificate?"), tr("Everybody who trusts the current one has to trust the new one: receivers, browsers and programs that check signatures. You choose the certificate first, then its private key."), tr("Choose files"))) return;
  const auto cert = readFile(this, tr("Root certificate (PEM)"));
  if (cert.isEmpty()) return;
  const auto key = readFile(this, tr("Private key (PEM)"));
  if (key.isEmpty()) return;
  api_.post(this, "/api/signing/root", {{"cert", QString::fromUtf8(cert)}, {"key", QString::fromUtf8(key)}}, [this, cert](const QJsonValue&) {
    if (!api_.local()) {
      const auto own = QSslCertificate::fromData(cert);
      if (!own.isEmpty()) QTimer::singleShot(0, &api_, [this, root = own.last()] { api_.trust(root); });
    }
    emit message(tr("The root certificate was replaced"));
    emit changed();
  });
}

// ---------------------------------------------------------------- settings

SettingsPage::SettingsPage(Api& api, Relay& relay) : Page(api, relay) {
  auto* v = scrolling(this);
  v->addWidget(newLabel(tr("Settings"), "title"));
  const auto section = [&](const QString& title) {
    auto* l = new QVBoxLayout;
    l->setSpacing(12);
    l->addWidget(newLabel(title, "heading"));
    auto* f = new QFormLayout;
    f->setHorizontalSpacing(20);
    f->setVerticalSpacing(10);
    l->addLayout(f);
    v->addWidget(card(l));
    return f;
  };
  const auto spin = [](int min, int max, const QString& suffix = {}, const QString& zero = {}) {
    auto* s = new QSpinBox;
    s->setRange(min, max);
    s->setSuffix(suffix);
    if (!zero.isEmpty()) s->setSpecialValueText(zero);
    s->setMaximumWidth(220);
    s->setFocusPolicy(Qt::StrongFocus);
    return s;
  };
  auto* f = section(tr("Relay"));
  f->addRow(tr("Name"), name_ = new QLineEdit);
  f->addRow(tr("Public host name or address"), host_ = new QLineEdit);
  f->addRow("", newHint(tr("Used in addresses for receivers and in the certificate.")));

  f = section(tr("Ports"));
  const QPair<QString, QString> ports[] = {{"https", tr("HTTPS: this program, HLS, DASH, keys")}, {"http", tr("HTTP, only for this computer")}, {"rtsps", "RTSPS"}, {"rtsp", "RTSP"},
                                           {"rtmps", "RTMPS"}, {"rtmp", "RTMP"}, {"srt", "SRT (UDP)"}, {"webrtc", "WebRTC (UDP)"}, {"onvif", tr("ONVIF, for video management systems")}, {"sip", tr("GB/T 28181 (UDP and TCP)")}};
  for (const auto& [id, text] : ports) {
    auto* s = spin(0, 65535, {}, tr("Off"));
    ports_.append({id, s});
    f->addRow(text, s);
  }
  f->addRow("", newHint(tr("ONVIF without encryption: names, events and movements can be read in the network, but not the passwords. The video of encrypted cameras stays encrypted. If all your systems know HTTPS, switch it off: ONVIF is on the HTTPS port as well.")));
  f->addRow("", discovery_ = new QCheckBox(tr("Can be found when programs search the network for ONVIF cameras")));
  f->addRow(tr("Listen on address"), bind_ = new QLineEdit);
  bind_->setPlaceholderText(tr("All"));
  f->addRow(tr("Listen on address for HTTP"), httpBind_ = new QLineEdit);
  f->addRow("", newHint(tr("127.0.0.1 is this computer only. From elsewhere, HTTP only serves cameras without encryption.")));
  f->addRow(tr("SRT latency"), latency_ = spin(20, 10000, " ms"));
  f->addRow("", newHint(tr("About four times the round trip time of the slowest receiver.")));

  f = section("GB/T 28181");
  f->addRow(gb_ = new QCheckBox(tr("Cameras and recorders can register with this relay, and the relay with platforms")));
  gb_->setObjectName("gbEnabled");
  f->addRow(tr("Id of this relay"), gbId_ = new QLineEdit);
  f->addRow("", newHint(tr("20 digits. The first 10 are the domain.")));
  f->addRow(tr("Password for cameras"), gbPassword_ = new QLineEdit);
  f->addRow(tr("Video ports from"), gbMedia_ = spin(1024, 65035));
  f->addRow("", newHint(tr("500 ports, UDP and TCP. GB/T 28181 has no encryption between the camera and the relay.")));
  platformList_ = new QListWidget;
  platformList_->setMaximumHeight(120);
  platformList_->setAccessibleName(tr("Platforms"));
  platformList_->setObjectName("platforms");
  auto* pl = new QVBoxLayout;
  pl->addWidget(platformList_);
  auto* pb = new QHBoxLayout;
  pb->setSpacing(8);
  auto* addPlatform = button(tr("Add platform …"));
  addPlatform->setObjectName("addPlatform");
  auto* changePlatform = button(tr("Edit …"));
  auto* removePlatform = button(tr("Remove"));
  for (auto* b : {addPlatform, changePlatform, removePlatform}) pb->addWidget(b);
  pb->addStretch();
  pl->addLayout(pb);
  pl->addWidget(newHint(tr("There the relay appears as a recorder with the cameras that you choose.")));
  f->addRow(tr("Platforms"), pl);
  connect(addPlatform, &QPushButton::clicked, this, [this] { editPlatform(-1); });
  connect(changePlatform, &QPushButton::clicked, this, [this] { if (platformList_->currentRow() >= 0) editPlatform(platformList_->currentRow()); });
  connect(platformList_, &QListWidget::itemDoubleClicked, this, [this] { editPlatform(platformList_->currentRow()); });
  connect(removePlatform, &QPushButton::clicked, this, [this] {
    if (const int i = platformList_->currentRow(); i >= 0) platforms_.removeAt(i);
    showPlatforms();
  });

  f = section(tr("Keys and certificates"));
  f->addRow(tr("Change the signing key every"), signing_ = spin(0, 8784, " h", tr("Only by hand")));
  f->addRow(tr("Change the server certificate every"), certificate_ = spin(1, 360, tr(" days")));
  trusted_ = new QListWidget;
  trusted_->setMaximumHeight(120);
  trusted_->setAccessibleName(tr("Trusted certificates"));
  auto* tl = new QVBoxLayout;
  tl->addWidget(trusted_);
  auto* tb = new QHBoxLayout;
  tb->setSpacing(8);
  auto* add = button(tr("Add from file …"));
  auto* remove = button(tr("Remove"));
  tb->addWidget(add);
  tb->addWidget(remove);
  tb->addStretch();
  tl->addLayout(tb);
  tl->addWidget(newHint(tr("Root certificates of other relays, of signing cameras and of servers, in addition to those of the operating system.")));
  f->addRow(tr("Trusted certificates"), tl);
  connect(add, &QPushButton::clicked, this, &SettingsPage::addTrusted);
  connect(remove, &QPushButton::clicked, this, [this] {
    if (const int i = trusted_->currentRow(); i >= 0) roots_.removeAt(i);
    showTrusted();
  });
  ownCert_ = new QLabel;
  ownCert_->setWordWrap(true);
  auto* choose = button(tr("Choose files …"));
  auto* clear = button(tr("Use the one of the relay"));
  auto* ob = new QHBoxLayout;
  ob->setSpacing(8);
  ob->addWidget(choose);
  ob->addWidget(clear);
  ob->addStretch();
  auto* ol = new QVBoxLayout;
  ol->addWidget(ownCert_);
  ol->addLayout(ob);
  f->addRow(tr("Server certificate"), ol);
  connect(choose, &QPushButton::clicked, this, [this] {
    const auto cert = readFile(this, tr("Server certificate with its intermediate certificates (PEM)"));
    const auto key = cert.isEmpty() ? QByteArray() : readFile(this, tr("Private key (PEM)"));
    if (key.isEmpty()) return;
    certPem_ = QString::fromUtf8(cert);
    keyPem_ = QString::fromUtf8(key);
    setCertificateText();
  });
  connect(clear, &QPushButton::clicked, this, [this] {
    certPem_.clear();
    keyPem_.clear();
    setCertificateText();
  });

  f = section(tr("Log"));
  log_ = new QComboBox;
  for (const auto& [id, text] : {std::pair("error", tr("Errors")), std::pair("warn", tr("Warnings")), std::pair("info", tr("Normal")), std::pair("debug", tr("Detailed"))}) log_->addItem(text, id);
  f->addRow(tr("Detail"), log_);

  error_ = newLabel("", "error");
  error_->setWordWrap(true);
  v->addWidget(error_);
  auto* row = new QHBoxLayout;
  auto* saveButton = button(tr("Save settings"), "primary");
  auto* password = button(tr("Change password …"));
  row->addWidget(saveButton);
  row->addWidget(password);
  row->addStretch();
  v->addLayout(row);
  v->addStretch();
  connect(saveButton, &QPushButton::clicked, this, &SettingsPage::save);
  connect(password, &QPushButton::clicked, this, &SettingsPage::changePassword);
}

void SettingsPage::opened() {
  error_->clear();
  api_.get(this, "/api/settings", [this](const QJsonValue& v) {
    loaded_ = v.toObject();
    name_->setText(loaded_["name"].toString());
    host_->setText(loaded_["public_host"].toString());
    bind_->setText(loaded_["bind"].toString());
    httpBind_->setText(loaded_["http_bind"].toString());
    for (const auto& [id, s] : ports_) s->setValue(loaded_["ports"][id].toInt());
    discovery_->setChecked(loaded_["discovery"].toBool());
    const auto gb = loaded_["gb28181"].toObject();
    gb_->setChecked(gb["enabled"].toBool());
    gbId_->setText(gb["id"].toString());
    gbPassword_->setText(gb["password"].toString());
    gbMedia_->setValue(gb["media_port"].toInt());
    platforms_ = gb["platforms"].toArray();
    showPlatforms();
    latency_->setValue(loaded_["srt_latency_ms"].toInt());
    signing_->setValue(loaded_["signing_hours"].toInt());
    certificate_->setValue(loaded_["certificate_days"].toInt());
    log_->setCurrentIndex(std::max(0, log_->findData(loaded_["log_level"].toString())));
    roots_ = QSslCertificate::fromData(loaded_["trusted_roots"].toString().toUtf8());
    certPem_ = loaded_["tls_cert"].toString();
    keyPem_ = loaded_["tls_key"].toString();
    showTrusted();
    setCertificateText();
  });
}

void SettingsPage::editPlatform(int index) {
  auto* d = new PlatformDialog(index < 0 ? QJsonObject() : platforms_[index].toObject(), relay_.status["cameras"].toArray(), this);
  d->setAttribute(Qt::WA_DeleteOnClose);
  connect(d, &QDialog::accepted, this, [this, d, index] {
    if (index < 0 || index >= platforms_.size()) platforms_.append(d->value());
    else platforms_[index] = d->value();
    showPlatforms();
  });
  d->open();
}
void SettingsPage::showPlatforms() {
  const int now = platformList_->currentRow();
  while (platformList_->count() > platforms_.size()) delete platformList_->takeItem(platformList_->count() - 1);
  while (platformList_->count() < platforms_.size()) platformList_->addItem(QString());
  for (int i = 0; i < platforms_.size(); ++i) {
    const auto p = platforms_[i].toObject();
    QString state = p["key"].toString().isEmpty() ? tr("not saved yet") : p["enabled"].toBool() ? tr("connecting") : tr("switched off");
    for (const QJsonValue s : relay_.status["gb28181"].toObject()["platforms"].toArray())
      if (s["key"] == p["key"]) state = s["state"] == "registered" ? tr("registered") : s["error"].toString().isEmpty() ? tr("connecting") : s["error"].toString();
    const auto text = QStringLiteral("%1 (%2): %3").arg(p["name"].toString(), p["host"].toString(), state);
    if (platformList_->item(i)->text() != text) platformList_->item(i)->setText(text);
  }
  if (now >= 0 && now < platformList_->count()) platformList_->setCurrentRow(now);
}

static QString nameOf(const QSslCertificate& c) {
  const auto cn = c.subjectInfo(QSslCertificate::CommonName);
  return QObject::tr("%1, valid until %2").arg(cn.isEmpty() ? QString::fromLatin1(c.serialNumber()) : cn.first(), c.expiryDate().date().toString(Qt::ISODate));
}
void SettingsPage::showTrusted() {
  trusted_->clear();
  for (const auto& c : roots_) trusted_->addItem(nameOf(c));
}
void SettingsPage::addTrusted() {
  const auto data = readFile(this, tr("Trusted certificate (PEM)"));
  if (data.isEmpty()) return;
  const auto list = QSslCertificate::fromData(data);
  if (list.isEmpty()) return emit api_.failed(tr("The file has no certificate in PEM format."));
  for (const auto& c : list)
    if (!roots_.contains(c)) roots_.append(c);
  showTrusted();
}
void SettingsPage::setCertificateText() {
  const auto list = QSslCertificate::fromData(certPem_.toUtf8());
  ownCert_->setText(certPem_.isEmpty() ? tr("Issued by the relay itself") : list.isEmpty() ? tr("The chosen file has no certificate") : nameOf(list.first()));
}

void SettingsPage::save() {
  error_->clear();
  QJsonObject ports;
  for (const auto& [id, s] : ports_) ports[id] = s->value();
  QByteArray roots;
  for (const auto& c : roots_) roots += c.toPem();
  const QJsonObject body{{"name", name_->text()}, {"public_host", host_->text()}, {"bind", bind_->text()}, {"http_bind", httpBind_->text()}, {"ports", ports}, {"discovery", discovery_->isChecked()},
                         {"gb28181", QJsonObject{{"enabled", gb_->isChecked()}, {"id", gbId_->text().trimmed()}, {"password", gbPassword_->text()}, {"media_port", gbMedia_->value()}, {"platforms", platforms_}}}, {"srt_latency_ms", latency_->value()},
                         {"signing_hours", signing_->value()}, {"certificate_days", certificate_->value()}, {"trusted_roots", QString::fromLatin1(roots)}, {"tls_cert", certPem_}, {"tls_key", keyPem_},
                         {"log_level", log_->currentData().toString()}};
  api_.put(this, "/api/settings", body, [this, ports](const QJsonValue& r) {
    emit message(tr("Settings saved"));
    emit changed();
    if (r["restart"].toBool()) emit restart(ports);
    else opened();
  }, [this](const QString& e) { error_->setText(e); });
}

void SettingsPage::changePassword() {
  QDialog d(this);
  d.setWindowTitle(tr("Change password"));
  auto* f = new QFormLayout(&d);
  f->setContentsMargins(18, 18, 18, 18);
  QLineEdit *old = new QLineEdit, *one = new QLineEdit, *two = new QLineEdit;
  for (auto* e : {old, one, two}) e->setEchoMode(QLineEdit::Password);
  one->setPlaceholderText(tr("At least 10 characters"));
  auto* error = newLabel("", "error");
  f->addRow(tr("&Current password"), old);
  f->addRow(tr("&New password"), one);
  f->addRow(tr("New password &again"), two);
  f->addRow(error);
  auto* b = new QDialogButtonBox(QDialogButtonBox::Cancel);
  b->addButton(tr("Change password"), QDialogButtonBox::AcceptRole)->setProperty("role", "primary");
  f->addRow(b);
  connect(b, &QDialogButtonBox::rejected, &d, &QDialog::reject);
  connect(b, &QDialogButtonBox::accepted, &d, [&] {
    if (one->text() != two->text()) return error->setText(tr("The new passwords are different."));
    api_.post(&d, "/api/password", {{"old", old->text()}, {"new", one->text()}}, [&d](const QJsonValue&) { d.accept(); }, [error](const QString& e) { error->setText(e); });
  });
  if (d.exec() == QDialog::Accepted) emit message(tr("Password changed"));
}

// ---------------------------------------------------------------- log

LogPage::LogPage(Api& api, Relay& relay) : Page(api, relay) {
  auto* v = new QVBoxLayout(this);
  v->setContentsMargins(22, 18, 22, 18);
  v->setSpacing(14);
  auto* head = new QHBoxLayout;
  head->addWidget(newLabel(tr("Log"), "title"), 1);
  filter_ = new QComboBox;
  filter_->setAccessibleName(tr("Filter"));
  filter_->addItems({tr("Everything"), tr("Warnings and errors")});
  auto* save = button(tr("Save …"));
  head->addWidget(filter_);
  head->addWidget(save);
  v->addLayout(head);
  text_ = new QPlainTextEdit;
  text_->setReadOnly(true);
  text_->setLineWrapMode(QPlainTextEdit::NoWrap);
  QFont mono("monospace");
  mono.setStyleHint(QFont::Monospace);
  text_->setFont(mono);
  v->addWidget(text_, 1);
  connect(filter_, &QComboBox::currentIndexChanged, this, &LogPage::refresh);
  connect(save, &QPushButton::clicked, this, [this] {
    const auto file = QFileDialog::getSaveFileName(this, tr("Save log"), "camera-relayer.log", tr("Text (*.log *.txt)"));
    QFile f(file);
    if (!file.isEmpty() && f.open(QIODevice::WriteOnly)) f.write(text_->toPlainText().toUtf8());
  });
}

void LogPage::refresh() {
  api_.get(this, "/api/log", [this](const QJsonValue& v) {
    QStringList lines;
    for (const QJsonValue e : v.toArray()) {
      const auto level = e["level"].toString();
      if (filter_->currentIndex() == 1 && level != "WARN" && level != "ERROR") continue;
      lines << QStringLiteral("%1  %2  %3  %4").arg(clockText(e["ms"].toDouble()), level.leftJustified(5), e["tag"].toString().leftJustified(9), e["text"].toString());
    }
    const auto text = lines.join('\n');
    if (text == text_->toPlainText()) return;
    auto* bar = text_->verticalScrollBar();
    const bool atEnd = bar->value() >= bar->maximum() - 4;
    const int at = bar->value();
    text_->setPlainText(text);
    bar->setValue(atEnd ? bar->maximum() : at);
  }, [](const QString&) {});
}

#include "Dialogs.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QDoubleSpinBox>
#include <QFormLayout>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRandomGenerator>
#include <QRegularExpressionValidator>
#include <QScrollArea>
#include <QStackedWidget>
#include <QTabWidget>

#include "FindDialog.h"
#include "Format.h"
#include "SourcePages.h"

bool confirmed(QWidget* parent, const QString& title, const QString& text, const QString& action) {
  QMessageBox box(QMessageBox::Warning, title, title, QMessageBox::NoButton, parent);
  box.setInformativeText(text);
  auto* yes = box.addButton(action, QMessageBox::DestructiveRole);
  box.setDefaultButton(box.addButton(QMessageBox::Cancel));
  box.exec();
  return box.clickedButton() == yes;
}

static QFormLayout* form(QWidget* w) {
  auto* f = new QFormLayout(w);
  f->setContentsMargins(18, 18, 18, 18);
  f->setHorizontalSpacing(18);
  f->setVerticalSpacing(11);
  f->setFieldGrowthPolicy(QFormLayout::ExpandingFieldsGrow);
  return f;
}
static QComboBox* combo(const QList<QPair<QString, QString>>& items, const QString& value) {
  auto* c = new QComboBox;
  for (const auto& [id, text] : items) c->addItem(text, id);
  c->setCurrentIndex(std::max(0, c->findData(value)));
  return c;
}
static QCheckBox* check(const QString& text, bool on) {
  auto* c = new QCheckBox(text);
  c->setChecked(on);
  return c;
}
static QString randomKey() {
  QString s;
  for (int i = 0; i < 12; ++i) s += QChar("abcdefghijkmnpqrstuvwxyz23456789"[QRandomGenerator::system()->bounded(32)]);
  return s;
}

CameraDialog::CameraDialog(Api& api, const QJsonObject& camera, const QString& host, const QJsonObject& ports, QWidget* parent)
    : QDialog(parent), api_(api), old_(camera), host_(host), ports_(ports) {
  const bool isNew = old_.isEmpty();
  setWindowTitle(isNew ? tr("Add camera") : tr("Edit %1").arg(old_["name"].toString()));
  const auto in = old_["input"].toObject(), sec = old_["security"].toObject(), out = old_["outputs"].toObject();
  tabs_ = new QTabWidget;

  // ---- camera
  auto* camPage = new QWidget;
  auto* f = form(camPage);
  name_ = new QLineEdit(old_["name"].toString());
  name_->setPlaceholderText(tr("Front gate"));
  name_->setMaxLength(100);
  name_->setObjectName("name");
  idEdit_ = new QLineEdit(old_["id"].toString());
  idEdit_->setPlaceholderText(tr("front-gate"));
  idEdit_->setValidator(new QRegularExpressionValidator(QRegularExpression("[A-Za-z0-9_-]{1,40}"), this));
  idEdit_->setEnabled(isNew);
  idEdit_->setObjectName("id");
  connect(name_, &QLineEdit::textEdited, this, [this, isNew, last = QString()](const QString& name) mutable {
    if (!isNew || idEdit_->text() != last) return;  // the id is the user's own
    last = name.normalized(QString::NormalizationForm_D).toLower().replace(QRegularExpression("[^a-z0-9]+"), "-").remove(QRegularExpression("^-|-$")).left(40);
    idEdit_->setText(last);
  });
  type_ = combo({{"pull", tr("The relay connects to the camera")}, {"push", tr("The camera sends to the relay")}, {"device", tr("USB camera or capture card")}, {"gb28181", tr("GB/T 28181 camera or recorder")}, {"ndi", tr("NDI source")}, {"rtp", tr("RTP packets from the network")}, {"relay", tr("Another camera relayer")}},
                in["type"].toString("pull"));
  type_->setObjectName("type");
  f->addRow(tr("&Name"), name_);
  f->addRow(tr("&Id"), idEdit_);
  f->addRow("", newHint(tr("Part of the addresses. Letters, digits, - and _.")));
  f->addRow(tr("&Source"), type_);
  source_ = new QStackedWidget;
  f->addRow(source_);
  enabled_ = check(tr("&Relay this camera"), old_["enabled"].toBool(true));
  f->addRow(enabled_);
  const auto sourcePage = [&] {
    auto* w = new QWidget;
    auto* l = form(w);
    l->setContentsMargins(0, 6, 0, 6);
    source_->addWidget(w);
    return l;
  };
  {
    auto* l = sourcePage();  // pull
    url_ = new QLineEdit(in["url"].toString());
    url_->setPlaceholderText("rtsp://user:password@192.168.1.20/stream1");
    url_->setObjectName("url");
    auto* find = new QPushButton(tr("Find cameras …"));
    find->setObjectName("find");
    find->setAutoDefault(false);
    connect(find, &QPushButton::clicked, this, &CameraDialog::find);
    transport_ = combo({{"tcp", tr("TCP (reliable)")}, {"udp", "UDP"}, {"multicast", tr("UDP multicast")}, {"http", tr("HTTP tunnel")}}, in["transport"].toString("tcp"));
    verifyTls_ = check(tr("Check the certificate of the camera"), in["verify_tls"].toBool(true));
    l->addRow(tr("&Address"), url_);
    l->addRow("", newHint(tr("RTSP(S), RTMP(S), SRT, HLS, DASH, HTTP (MJPEG, FLV, TS), MPEG-TS over UDP and RTP, or WebRTC with whep:// and wheps://, a token as wheps://:token@host/…")));
    l->addRow("", find);
    l->itemAt(l->rowCount() - 1, QFormLayout::FieldRole)->setAlignment(Qt::AlignLeft);
    l->addRow(tr("RTSP &transport"), transport_);
    auto* tunnel = newHint(tr("The port in the address must be the one for HTTP, often 80: rtsp://camera:80/stream1"));
    l->addRow("", tunnel);
    const auto showTunnel = [this, tunnel] { tunnel->setVisible(transport_->currentData() == "http"); };
    connect(transport_, &QComboBox::currentIndexChanged, this, showTunnel);
    showTunnel();
    l->addRow(verifyTls_);
    l->addRow(newHint(tr("Many cameras have a certificate of their own: add it to the trusted certificates in the settings, or switch the check off.")));
  }
  {
    auto* l = sourcePage();  // push
    publishKey_ = new QLineEdit(in["publish_key"].toString().isEmpty() ? randomKey() : in["publish_key"].toString());
    publishKey_->setObjectName("publishKey");
    publishPassphrase_ = new QLineEdit(in["publish_passphrase"].toString());
    publishPassphrase_->setPlaceholderText(tr("Optional, 10 to 79 characters"));
    cameraAddresses_ = new QPlainTextEdit;
    cameraAddresses_->setReadOnly(true);
    cameraAddresses_->setLineWrapMode(QPlainTextEdit::NoWrap);
    cameraAddresses_->setMinimumHeight(150);
    l->addRow(tr("&Publish key"), publishKey_);
    l->addRow("", newHint(tr("Only a camera that knows this key can send.")));
    l->addRow(tr("SRT pass&phrase"), publishPassphrase_);
    l->addRow(new QLabel(tr("Enter one of these addresses in the camera:")));
    l->addRow(cameraAddresses_);
  }
  // In the order of the types
  listed_ = {{"device", new DevicePage(api_, in)}, {"gb28181", new GbPage(api_, in, host_)}, {"ndi", new NdiPage(api_, in)}};
  for (const char* type : {"device", "gb28181", "ndi"}) {
    source_->addWidget(listed_[type]);
    connect(listed_[type], &SourcePage::named, this, &CameraDialog::suggest);
  }
  {
    auto* l = sourcePage();  // rtp
    sdp_ = new QPlainTextEdit(in["sdp"].toString());
    sdp_->setPlaceholderText("v=0\nm=video 5004 RTP/AVP 96\na=rtpmap:96 H264/90000");
    l->addRow(new QLabel(tr("Session description (SDP) of the sender:")));
    l->addRow(sdp_);
    l->addRow(newHint(tr("The ports in it are opened on the relay. SRTP keys in a=crypto lines are used.")));
  }
  {
    auto* l = sourcePage();  // relay
    relayUrl_ = new QLineEdit(in["type"].toString() == "relay" ? in["url"].toString() : "");
    relayUrl_->setPlaceholderText("https://relay.example:8443");
    relayCamera_ = new QLineEdit(in["camera"].toString());
    relayToken_ = new QLineEdit(in["token"].toString());
    protocol_ = combo({{"srt", "SRT"}, {"rtsp", "RTSP"}, {"rtmp", "RTMP"}, {"hls", "HLS"}, {"dash", "DASH"}, {"rtp", "RTP"}}, in["protocol"].toString("srt"));
    rtpPort_ = new QSpinBox;
    rtpPort_->setMaximumWidth(220);
    rtpPort_->setRange(1024, 65532);
    rtpPort_->setValue(in["rtp_port"].toInt() ? in["rtp_port"].toInt() : 5004);
    relayVerifyTls_ = check(tr("Check the certificate of the other relay"), in["verify_tls"].toBool(true));
    l->addRow(tr("&Address"), relayUrl_);
    l->addRow(tr("&Camera id there"), relayCamera_);
    l->addRow(tr("Access &token"), relayToken_);
    l->addRow(tr("&Protocol"), protocol_);
    rtpLabel_ = new QLabel(tr("Local RTP port"));
    l->addRow(rtpLabel_, rtpPort_);
    l->addRow(relayVerifyTls_);
    l->addRow(newHint(tr("The keys of the other relay are fetched and their changes followed with every protocol.")));
    const auto rtp = [this] {
      const bool on = protocol_->currentData() == "rtp";
      rtpLabel_->setVisible(on);
      rtpPort_->setVisible(on);
    };
    connect(protocol_, &QComboBox::currentIndexChanged, this, rtp);
    rtp();
  }
  const auto showSource = [this] {
    source_->setCurrentIndex(type_->currentIndex());
    if (auto* page = listed_.value(type_->currentData().toString())) page->loadOnce();
    // Only as high as the visible one.
    for (int i = 0; i < source_->count(); ++i)
      source_->widget(i)->setSizePolicy(QSizePolicy::Preferred, i == source_->currentIndex() ? QSizePolicy::Preferred : QSizePolicy::Ignored);
    source_->adjustSize();
    showAddresses();
  };
  connect(type_, &QComboBox::currentIndexChanged, this, showSource);
  connect(idEdit_, &QLineEdit::textChanged, this, &CameraDialog::showAddresses);
  connect(publishKey_, &QLineEdit::textChanged, this, &CameraDialog::showAddresses);
  showSource();
  tabs_->addTab(camPage, tr("Camera"));

  // ---- control
  auto* controlPage = new QWidget;
  auto* cv = new QVBoxLayout(controlPage);
  cv->setContentsMargins(0, 0, 0, 0);
  ownControl_ = new QWidget;
  f = form(ownControl_);
  const auto con = old_["control"].toObject();
  f->addRow(newHint(tr("Moving the camera and what it reports, such as motion, go over ONVIF. Find cameras fills this in.")));
  onvifUrl_ = new QLineEdit(con["url"].toString());
  onvifUrl_->setPlaceholderText(tr("192.168.1.20, empty without ONVIF"));
  onvifUrl_->setObjectName("controlUrl");
  onvifUser_ = new QLineEdit(con["user"].toString());
  onvifUser_->setPlaceholderText(tr("As in the address of the stream"));
  onvifPassword_ = new QLineEdit(con["password"].toString());
  onvifPassword_->setEchoMode(QLineEdit::Password);
  profile_ = con["profile"].toString();
  connect(onvifUrl_, &QLineEdit::textEdited, this, [this] { profile_.clear(); });
  onvifEvents_ = check(tr("Receive what the camera reports"), con["events"].toBool(true));
  talk_ = check(tr("Allow speaking through the camera, if it has a loudspeaker"), con["talk"].toBool(true));
  check_ = new QPushButton(tr("Check"));
  check_->setAutoDefault(false);
  connect(check_, &QPushButton::clicked, this, &CameraDialog::checkControl);
  checked_ = newHint(QString());
  checked_->setObjectName("controlChecked");
  f->addRow(tr("ONVIF &address"), onvifUrl_);
  f->addRow(tr("&User"), onvifUser_);
  f->addRow(tr("&Password"), onvifPassword_);
  f->addRow("", check_);
  f->itemAt(f->rowCount() - 1, QFormLayout::FieldRole)->setAlignment(Qt::AlignLeft);
  f->addRow("", checked_);
  f->addRow(onvifEvents_);
  f->addRow(talk_);
  f->addRow(newHint(tr("Sound goes to the camera over its RTSP address. Whoever only has an access token needs one that allows control.")));
  otherControl_ = new QWidget;
  f = form(otherControl_);
  f->addRow(otherHint_ = newHint(QString()));
  cv->addWidget(ownControl_);
  cv->addWidget(otherControl_);
  cv->addStretch();
  tabs_->addTab(controlPage, tr("Control"));
  const auto whoControls = [this] {
    const auto type = type_->currentData().toString();
    const bool other = type == "relay", inside = type == "gb28181";
    ownControl_->setVisible(!other && !inside);
    otherControl_->setVisible(other || inside);
    otherHint_->setText(inside ? tr("This camera is moved and reports over GB/T 28181 as well. Nothing has to be set.") : tr("The other relay controls this camera. Its access token must allow that."));
  };
  connect(type_, &QComboBox::currentIndexChanged, this, whoControls);
  whoControls();

  // ---- protection
  auto* protectPage = new QWidget;
  f = form(protectPage);
  encrypt_ = check(tr("&Encrypt everything that leaves the relay"), sec["encrypt"].toBool(true));
  requireToken_ = check(tr("Receivers need an access &token"), sec["require_token"].toBool(true));
  rotate_ = new QDoubleSpinBox;
  rotate_->setMaximumWidth(220);
  rotate_->setRange(0, 44640);
  rotate_->setDecimals(2);
  rotate_->setSuffix(tr(" min"));
  rotate_->setSpecialValueText(tr("Only by hand"));
  rotate_->setValue(sec["rotate_seconds"].toInt(3600) / 60.0);
  sign_ = combo({{"relay", tr("Sign with the key of this relay")}, {"keep", tr("Pass on the signature of the source")}, {"off", tr("Do not sign")}}, sec["sign"].toString("relay"));
  verify_ = combo({{"report", tr("Check and report")}, {"require", tr("Relay only if it is valid")}, {"off", tr("Do not check")}}, sec["verify"].toString("report"));
  f->addRow(encrypt_);
  f->addRow(newHint(tr("RTSPS, RTMPS, SRTP, WebRTC, SRT with AES-256, HLS with AES-128 and DASH with Common Encryption. Unencrypted connections are refused.")));
  f->addRow(tr("Change the &key every"), rotate_);
  f->addRow("", newHint(tr("Receivers are not interrupted.")));
  f->addRow(requireToken_);
  f->addRow(tr("&Signature"), sign_);
  f->addRow("", newHint(tr("ONVIF Media Signing, part of the video itself.")));
  f->addRow(tr("Signature of the s&ource"), verify_);
  f->addRow("", newHint(tr("Signers are recognised by the trusted certificates in the settings.")));
  tabs_->addTab(protectPage, tr("Protection"));

  // ---- outputs
  auto* outPage = new QWidget;
  f = form(outPage);
  f->addRow(new QLabel(tr("Receivers can use:")));
  for (const char* p : {"rtsp", "rtmp", "srt", "webrtc", "hls", "dash"}) {
    outputs_.append({p, check(protocolText(p), out[QLatin1String(p)].toBool(true))});
    f->addRow(outputs_.last().second);
  }
  outputs_.append({"ndi", check(tr("NDI, visible for everybody in the network"), out["ndi"].toBool(false))});
  outputs_.last().second->setObjectName("outputNdi");
  f->addRow(outputs_.last().second);
  f->addRow("", newHint(tr("NDI has neither encryption nor access tokens, and the signature is lost. It is only possible for cameras without encryption, and needs the NDI library on the computer of the relay.")));
  segment_ = new QDoubleSpinBox;
  segment_->setMaximumWidth(220);
  segment_->setRange(0.5, 20);
  segment_->setSingleStep(0.5);
  segment_->setDecimals(1);
  segment_->setSuffix(tr(" s"));
  segment_->setValue(old_["segment_seconds"].toDouble(2));
  f->addRow(tr("HLS and DASH &segments"), segment_);
  f->addRow("", newHint(tr("Shorter means less delay. Segments end at keyframes of the camera.")));
  tabs_->addTab(outPage, tr("Outputs"));

  // ---- other servers
  auto* targetPage = new QWidget;
  auto* tv = new QVBoxLayout(targetPage);
  tv->setContentsMargins(18, 18, 18, 18);
  tv->addWidget(newHint(tr("The relay sends this camera to other servers: rtmps, rtsps, srt, whips (WebRTC) or rtp. Cameras without encryption can also use rtmp, rtsp and whip. RTP is sent as SRTP if the camera is encrypted.")));
  auto* list = new QWidget;
  list->setObjectName("scrolled");
  targetList_ = new QVBoxLayout(list);
  targetList_->setContentsMargins(0, 0, 0, 0);
  targetList_->addStretch();
  auto* scroll = new QScrollArea;
  scroll->setWidgetResizable(true);
  scroll->setWidget(list);
  tv->addWidget(scroll, 1);
  auto* add = new QPushButton(tr("Add destination"));
  tv->addWidget(add, 0, Qt::AlignLeft);
  connect(add, &QPushButton::clicked, this, [this] { addTarget({}); });
  for (const QJsonValue t : old_["push"].toArray()) addTarget(t.toObject());
  tabs_->addTab(targetPage, tr("Other servers"));

  error_ = newLabel("", "error");
  error_->setWordWrap(true);
  auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
  save_ = buttons->addButton(isNew ? tr("Add camera") : tr("Save"), QDialogButtonBox::AcceptRole);
  save_->setProperty("role", "primary");
  save_->setDefault(true);
  save_->setObjectName("save");
  connect(buttons, &QDialogButtonBox::accepted, this, &CameraDialog::save);
  connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
  auto* v = new QVBoxLayout(this);
  v->addWidget(tabs_);
  v->addWidget(error_);
  v->addWidget(buttons);
  resize(620, 640);
  name_->setFocus();
}

QString CameraDialog::id() const { return idEdit_->text().trimmed(); }

void CameraDialog::showAddresses() {
  const auto path = QStringLiteral("live/%1?key=%2").arg(id().isEmpty() ? "camera" : id(), publishKey_->text());
  QStringList lines;
  for (const char* p : {"rtmps", "rtsps", "rtmp", "rtsp"})
    if (const int port = ports_[QLatin1String(p)].toInt()) lines << QStringLiteral("%1://%2:%3/%4").arg(p, host_).arg(port).arg(path);
  if (const int port = ports_["srt"].toInt()) lines << QStringLiteral("srt://%1:%2?streamid=publish:%3").arg(host_).arg(port).arg(path);
  if (ports_["webrtc"].toInt())
    for (const char* p : {"https", "http"})
      if (const int port = ports_[QLatin1String(p)].toInt(); port && (p[4] || host_ == "127.0.0.1" || host_ == "localhost"))
        lines << QStringLiteral("%1://%2:%3/whip/%4?key=%5").arg(p, host_).arg(port).arg(id().isEmpty() ? "camera" : id(), publishKey_->text());
  cameraAddresses_->setPlainText(lines.join('\n'));
}

void CameraDialog::find() {
  FindDialog d(api_, this);
  if (d.exec() != QDialog::Accepted) return;
  url_->setText(d.url());
  url_->setCursorPosition(0);
  const auto con = d.control();
  onvifUrl_->setText(con["url"].toString());
  onvifUser_->setText(con["user"].toString());
  onvifPassword_->setText(con["password"].toString());
  profile_ = con["profile"].toString();
  suggest(d.name());
}

void CameraDialog::suggest(const QString& name) {
  if (!name_->text().trimmed().isEmpty() || name.isEmpty()) return;
  name_->setText(name);
  emit name_->textEdited(name);  // the id follows
}

void CameraDialog::checkControl() {
  if (onvifUrl_->text().trimmed().isEmpty()) return checked_->setText(tr("Enter the address of the camera."));
  check_->setEnabled(false);
  checked_->setText(tr("Asking the camera …"));
  const auto v = values();
  api_.post(this, "/api/onvif/streams", {{"camera", id()}, {"control", v["control"]}, {"input", v["input"]}}, [this](const QJsonValue& a) {
    check_->setEnabled(true);
    bool moves = false;
    for (const QJsonValue p : a["profiles"].toArray()) moves |= p["ptz"].toBool();
    const auto model = QStringLiteral("%1 %2").arg(a["device"]["manufacturer"].toString(), a["device"]["model"].toString()).simplified();
    checked_->setText(moves ? tr("%1 answers and can be moved.").arg(model) : tr("%1 answers. It cannot be moved.").arg(model));
  }, [this](const QString& e) {
    check_->setEnabled(true);
    checked_->setText(e);
  });
}

void CameraDialog::addTarget(const QJsonObject& t) {
  Target n;
  n.id = t["id"].toString();
  auto* box = new QFrame;
  box->setProperty("role", "card");
  auto* f = form(box);
  f->setContentsMargins(12, 12, 12, 12);
  n.box = box;
  n.url = new QLineEdit(t["url"].toString());
  n.url->setPlaceholderText("rtmps://live.example/app/key");
  n.passphrase = new QLineEdit(t["passphrase"].toString());
  n.streamId = new QLineEdit(t["stream_id"].toString());
  n.enabled = check(tr("Send"), t["enabled"].toBool(true));
  n.verifyTls = check(tr("Check the certificate"), t["verify_tls"].toBool(true));
  auto* remove = new QPushButton(tr("Remove"));
  auto* row = new QHBoxLayout;
  row->addWidget(n.enabled);
  row->addWidget(n.verifyTls);
  row->addStretch();
  row->addWidget(remove);
  f->addRow(tr("Address"), n.url);
  f->addRow(tr("SRT passphrase"), n.passphrase);
  f->addRow(tr("SRT stream id"), n.streamId);
  f->addRow(row);
  targets_.append(n);
  targetList_->insertWidget(targetList_->count() - 1, box);
  connect(remove, &QPushButton::clicked, this, [this, box] {
    targets_.removeIf([&](const Target& x) { return x.box == box; });
    box->deleteLater();
  });
}

QJsonObject CameraDialog::values() const {
  const bool other = type_->currentData() == "relay";
  QJsonObject out;
  for (const auto& [id, box] : outputs_) out[id] = box->isChecked();
  QJsonArray push;
  for (const auto& t : targets_)
    push.append(QJsonObject{{"id", t.id}, {"url", t.url->text().trimmed()}, {"passphrase", t.passphrase->text()}, {"stream_id", t.streamId->text()},
                            {"enabled", t.enabled->isChecked()}, {"verify_tls", t.verifyTls->isChecked()}});
  QJsonObject input{{"type", type_->currentData().toString()}, {"url", (other ? relayUrl_ : url_)->text().trimmed()}, {"transport", transport_->currentData().toString()},
                    {"verify_tls", (other ? relayVerifyTls_ : verifyTls_)->isChecked()}, {"publish_key", publishKey_->text()}, {"publish_passphrase", publishPassphrase_->text()},
                    {"sdp", sdp_->toPlainText()}, {"camera", relayCamera_->text().trimmed()}, {"token", relayToken_->text().trimmed()}, {"protocol", protocol_->currentData().toString()},
                    {"rtp_port", rtpPort_->value()}};
  if (const auto* page = listed_.value(type_->currentData().toString())) {
    const auto more = page->values();
    for (auto i = more.begin(); i != more.end(); ++i) input[i.key()] = i.value();
  }
  return {{"id", id()},
          {"name", name_->text().trimmed()},
          {"enabled", enabled_->isChecked()},
          {"input", input},
          {"security", QJsonObject{{"encrypt", encrypt_->isChecked()}, {"rotate_seconds", qRound(rotate_->value() * 60)}, {"sign", sign_->currentData().toString()},
                                   {"verify", verify_->currentData().toString()}, {"require_token", requireToken_->isChecked()}}},
          {"control", QJsonObject{{"url", onvifUrl_->text().trimmed()}, {"user", onvifUser_->text().trimmed()}, {"password", onvifPassword_->text()}, {"profile", profile_},
                                  {"events", onvifEvents_->isChecked()}, {"talk", talk_->isChecked()}}},
          {"outputs", out},
          {"segment_seconds", segment_->value()},
          {"push", push}};
}

void CameraDialog::save() {
  error_->clear();
  if (name_->text().trimmed().isEmpty() || id().isEmpty()) {
    tabs_->setCurrentIndex(0);
    error_->setText(tr("Enter a name and an id."));
    return;
  }
  save_->setEnabled(false);
  const auto done = [this](const QJsonValue&) { accept(); };
  const auto fail = [this](const QString& text) {
    error_->setText(text);
    save_->setEnabled(true);
  };
  if (old_.isEmpty()) api_.post(this, "/api/cameras", values(), done, fail);
  else api_.put(this, "/api/cameras/" + id(), values(), done, fail);
}

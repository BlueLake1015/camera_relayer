#include "SourcePages.h"

#include <QCheckBox>
#include <QComboBox>
#include <QCompleter>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QRegularExpressionValidator>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QTableWidget>
#include <cmath>

#include "Format.h"

static QFormLayout* pageForm(QWidget* w) {
  auto* f = new QFormLayout(w);
  f->setContentsMargins(0, 6, 0, 6);
  f->setHorizontalSpacing(18);
  f->setVerticalSpacing(11);
  f->setFieldGrowthPolicy(QFormLayout::ExpandingFieldsGrow);
  return f;
}
static QPushButton* quiet(const QString& text) {
  auto* b = new QPushButton(text);
  b->setAutoDefault(false);  // Enter in a field must not press it
  return b;
}
static QHBoxLayout* beside(QWidget* wide, QWidget* narrow) {
  auto* l = new QHBoxLayout;
  l->setSpacing(8);
  l->addWidget(wide, 1);
  l->addWidget(narrow);
  return l;
}
static QLabel* labelFor(QWidget* w, const QString& text) {
  auto* l = new QLabel(text);
  l->setBuddy(w);
  return l;
}
// Keeps the choice, also if it is not in the list any more.
static void choose(QComboBox* c, const QVariant& value, const QString& missing) {
  int i = c->findData(value);
  if (i < 0 && value.isValid() && !value.toString().isEmpty()) {
    c->addItem(missing, value);
    i = c->count() - 1;
  }
  c->setCurrentIndex(std::max(0, i));
}

// ---------------------------------------------------------------- DevicePage

DevicePage::DevicePage(Api& api, const QJsonObject& input) : SourcePage(api, input) {
  auto* f = pageForm(this);
  device_ = new QComboBox;
  device_->setObjectName("device");
  device_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
  again_ = quiet(tr("Search again"));
  state_ = newHint(QString());
  connector_ = new QComboBox;
  connectorLabel_ = new QLabel(tr("&Connector"));
  connectorLabel_->setBuddy(connector_);
  size_ = new QComboBox;
  size_->setObjectName("deviceSize");
  rate_ = new QComboBox;
  format_ = new QComboBox;
  sound_ = new QComboBox;
  sound_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
  sound_->setMinimumContentsLength(30);
  f->addRow(labelFor(device_, tr("&Device")), beside(device_, again_));
  f->addRow("", state_);
  f->addRow(connectorLabel_, connector_);
  f->addRow(tr("Si&ze"), size_);
  f->addRow(tr("Pictures per &second"), rate_);
  f->addRow(tr("&Format"), format_);
  f->addRow(tr("S&ound"), sound_);
  f->addRow(newHint(tr("USB cameras and capture cards of the computer on which the relay runs. Their pictures are converted to H.264, which takes processor time.")));
  connect(again_, &QPushButton::clicked, this, &DevicePage::load);
  connect(device_, &QComboBox::currentIndexChanged, this, &DevicePage::showDevice);
  connect(size_, &QComboBox::currentIndexChanged, this, &DevicePage::showRates);
  connect(device_, &QComboBox::activated, this, [this] { emit named(device_->currentText()); });
  choose(device_, input_["device"].toString(), input_["device"].toString());
  sound_->addItem(tr("None"), QString());
  choose(sound_, input_["sound"].toString(), input_["sound"].toString());
  showDevice();
}

void DevicePage::load() {
  again_->setEnabled(false);
  state_->setText(tr("Searching …"));
  api_.post(this, "/api/devices/find", {}, [this](const QJsonValue& v) {
    again_->setEnabled(true);
    const auto wanted = device_->count() ? device_->currentData() : QVariant(), microphone = sound_->currentData();
    {
      const QSignalBlocker a(device_);
      devices_ = v["devices"].toArray();
      device_->clear();
      for (const QJsonValue d : devices_) {
        const auto place = d["place"].toString();
        int same = 0;
        for (const QJsonValue o : devices_) same += o["name"] == d["name"];
        device_->addItem(same > 1 && !place.isEmpty() ? QStringLiteral("%1 (%2)").arg(d["name"].toString(), place) : d["name"].toString(), d["id"].toString());
      }
      if (wanted.isValid()) choose(device_, wanted, tr("%1 (not connected)").arg(wanted.toString()));
      sound_->clear();
      sound_->addItem(tr("None"), QString());
      for (const QJsonValue m : v["microphones"].toArray()) sound_->addItem(m["name"].toString(), m["id"].toString());
      choose(sound_, microphone, tr("%1 (not connected)").arg(microphone.toString()));
    }
    showDevice();
    if (input_["device"].toString().isEmpty() && device_->count()) emit named(device_->currentText());
  }, [this](const QString& e) {
    again_->setEnabled(true);
    state_->setText(e);
  });
}

void DevicePage::showDevice() {
  QJsonValue now;
  for (const QJsonValue d : devices_)
    if (d["id"].toString() == device_->currentData().toString()) now = d;
  const QSignalBlocker a(size_);
  const auto size = size_->count() ? size_->currentData().toString() : input_["width"].toInt() ? QStringLiteral("%1x%2").arg(input_["width"].toInt()).arg(input_["height"].toInt()) : QString();
  const auto format = format_->count() ? format_->currentData().toString() : input_["format"].toString();
  const auto connector = connector_->count() ? connector_->currentData().toInt() : input_["connector"].toInt(-1);
  size_->clear();
  size_->addItem(tr("Automatic"), QString());
  format_->clear();
  format_->addItem(tr("Automatic"), QString());
  QList<QPair<int, int>> sizes;
  for (const QJsonValue m : now["modes"].toArray()) {
    const QPair<int, int> s(m["width"].toInt(), m["height"].toInt());
    if (!sizes.contains(s)) sizes << s;
    const auto f = m["format"].toString();
    if (format_->findData(f) < 0) format_->addItem(f == "mjpeg" ? "MJPEG" : f == "h264" ? "H.264" : tr("Uncompressed (%1)").arg(f), f);
  }
  std::sort(sizes.begin(), sizes.end(), [](auto& x, auto& y) { return x.first * x.second > y.first * y.second; });
  for (const auto& [w, h] : sizes) size_->addItem(QStringLiteral("%1 × %2").arg(w).arg(h), QStringLiteral("%1x%2").arg(w).arg(h));
  choose(size_, size, QString(size).replace('x', " × "));
  choose(format_, format, format);
  connector_->clear();
  connector_->addItem(tr("As it is set"), -1);
  for (const QJsonValue c : now["connectors"].toArray()) connector_->addItem(c["name"].toString(), c["id"].toInt());
  if (connector >= 0) choose(connector_, connector, tr("Number %1").arg(connector));
  connectorLabel_->setVisible(connector_->count() > 1);
  connector_->setVisible(connector_->count() > 1);
  const auto error = now["error"].toString();
  state_->setText(!error.isEmpty() ? error + "." : device_->count() == 0 ? tr("No camera or capture card found at the computer of the relay.") : QString());
  state_->setVisible(!state_->text().isEmpty());
  showRates();
}

void DevicePage::showRates() {
  const auto rate = rate_->count() ? rate_->currentData().toDouble() : input_["fps"].toDouble();
  QList<double> rates;
  for (const QJsonValue d : devices_)
    if (d["id"].toString() == device_->currentData().toString())
      for (const QJsonValue m : d["modes"].toArray())
        if (size_->currentData().toString().isEmpty() || size_->currentData().toString() == QStringLiteral("%1x%2").arg(m["width"].toInt()).arg(m["height"].toInt()))
          for (const QJsonValue r : m["fps"].toArray())
            if (std::none_of(rates.begin(), rates.end(), [&](double x) { return std::abs(x - r.toDouble()) < 0.05; })) rates << r.toDouble();
  std::sort(rates.rbegin(), rates.rend());
  rate_->clear();
  rate_->addItem(tr("Automatic"), 0.0);
  int now = 0;
  if (rate > 0 && std::none_of(rates.begin(), rates.end(), [&](double x) { return std::abs(x - rate) < 0.05; })) rates << rate;
  for (const double r : rates) {
    if (std::abs(r - rate) < 0.05) now = rate_->count();
    rate_->addItem(QString::number(r, 'g', 4), r);
  }
  rate_->setCurrentIndex(now);
}

QJsonObject DevicePage::values() const {
  const auto size = size_->currentData().toString().split('x');
  return {{"device", device_->currentData().toString()},
          {"width", size.size() == 2 ? size[0].toInt() : 0},
          {"height", size.size() == 2 ? size[1].toInt() : 0},
          {"fps", rate_->currentData().toDouble()},
          {"format", format_->currentData().toString()},
          {"connector", connector_->currentData().toInt()},
          {"sound", sound_->currentData().toString()}};
}

// ---------------------------------------------------------------- GbPage

static QLineEdit* idEdit(const QString& text, const QString& example) {
  auto* e = new QLineEdit(text);
  e->setPlaceholderText(example);
  e->setValidator(new QRegularExpressionValidator(QRegularExpression("[0-9]{0,20}"), e));
  return e;
}

GbPage::GbPage(Api& api, const QJsonObject& input, const QString& host) : SourcePage(api, input), host_(host) {
  auto* f = pageForm(this);
  entries_ = newHint(QString());
  entries_->setObjectName("gbEntries");
  entries_->setTextInteractionFlags(Qt::TextSelectableByMouse);
  on_ = quiet(tr("Switch on GB/T 28181"));
  on_->setObjectName("gbOn");
  camera_ = new QComboBox;
  camera_->setObjectName("gbCamera");
  camera_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
  again_ = quiet(tr("Refresh"));
  state_ = newHint(QString());
  device_ = idEdit(input_["type"].toString() == "gb28181" ? input_["device"].toString() : "", "34020000001180000001");
  device_->setObjectName("gbDevice");
  channel_ = idEdit(input_["channel"].toString(), "34020000001320000001");
  channel_->setObjectName("gbChannel");
  media_ = new QComboBox;
  for (const auto& [id, text] : {std::pair("udp", QString("UDP")), std::pair("tcp", tr("TCP, opened by the camera")), std::pair("tcp-active", tr("TCP, opened by the relay"))}) media_->addItem(text, id);
  media_->setCurrentIndex(std::max(0, media_->findData(input_["media"].toString())));
  stream_ = new QComboBox;
  stream_->addItem(tr("Main stream"), 0);
  stream_->addItem(tr("Sub stream, smaller"), 1);
  stream_->setCurrentIndex(input_["stream"].toInt());
  f->addRow(entries_);
  f->addRow(on_);
  f->itemAt(f->rowCount() - 1, QFormLayout::SpanningRole)->setAlignment(Qt::AlignLeft);
  f->addRow(labelFor(camera_, tr("Re&gistered")), beside(camera_, again_));
  f->addRow("", state_);
  f->addRow(tr("Id of the &device"), device_);
  f->addRow(tr("Id of the c&amera"), channel_);
  f->addRow(tr("&Video over"), media_);
  f->addRow(tr("S&tream"), stream_);
  on_->hide();
  connect(on_, &QPushButton::clicked, this, [this] {
    on_->setEnabled(false);
    api_.put(this, "/api/settings", {{"gb28181", QJsonObject{{"enabled", true}}}}, [this](const QJsonValue&) { load(); }, [this](const QString& e) {
      on_->setEnabled(true);
      state_->setText(e);
    });
  });
  connect(again_, &QPushButton::clicked, this, &GbPage::load);
  connect(camera_, &QComboBox::activated, this, [this] {
    const auto ids = camera_->currentData().toStringList();
    if (ids.size() != 2) return;
    device_->setText(ids[0]);
    channel_->setText(ids[1]);
    emit named(camera_->currentText().section(" – ", 0, 0));
  });
}

void GbPage::load() {
  api_.get(this, "/api/settings", [this](const QJsonValue& v) { showSettings(v.toObject()); });
}

void GbPage::showSettings(const QJsonObject& s) {
  const auto gb = s["gb28181"].toObject();
  const bool on = gb["enabled"].toBool();
  on_->setVisible(!on);
  on_->setEnabled(true);
  again_->setEnabled(on);
  const auto id = gb["id"].toString();
  const auto host = !s["public_host"].toString().isEmpty() ? s["public_host"].toString() : host_ == "127.0.0.1" || host_ == "localhost" ? tr("address of the relay") : host_;
  entries_->setText(!on ? tr("Cameras register with the relay over GB/T 28181. This is switched off.")
                        : tr("Enter this in the camera: SIP server %1, port %2, server id %3, domain %4, password %5").arg(host).arg(s["ports"]["sip"].toInt()).arg(id, id.left(10), gb["password"].toString()));
  camera_->clear();
  if (!on) return state_->setText(QString());
  state_->setText(tr("Asking the devices …"));
  api_.post(this, "/api/gb28181/find", {}, [this](const QJsonValue& v) {
    camera_->clear();
    int now = -1;
    for (const QJsonValue d : v["devices"].toArray())
      for (const QJsonValue c : d["cameras"].toArray()) {
        const QStringList ids{d["id"].toString(), c["id"].toString()};
        if (ids[0] == device_->text() && ids[1] == channel_->text()) now = camera_->count();
        const auto name = c["name"].toString().isEmpty() ? ids[1] : c["name"].toString();
        camera_->addItem(QStringLiteral("%1 – %2%3").arg(name, d["address"].toString(), c["online"].toBool() ? QString() : tr(", offline")), ids);
      }
    camera_->setCurrentIndex(now);
    camera_->setPlaceholderText(camera_->count() ? tr("Choose a camera") : tr("None"));
    state_->setText(camera_->count() ? tr("Or enter the ids of a camera that will register later.") : tr("No camera has registered yet. You can enter its ids already."));
  }, [this](const QString& e) { state_->setText(e); });
}

QJsonObject GbPage::values() const {
  return {{"device", device_->text()}, {"channel", channel_->text().isEmpty() ? device_->text() : channel_->text()}, {"media", media_->currentData().toString()}, {"stream", stream_->currentData().toInt()}};
}

// ---------------------------------------------------------------- NdiPage

NdiPage::NdiPage(Api& api, const QJsonObject& input) : SourcePage(api, input) {
  auto* f = pageForm(this);
  source_ = new QComboBox;
  source_->setEditable(true);
  source_->setInsertPolicy(QComboBox::NoInsert);
  source_->setObjectName("ndiSource");
  source_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
  source_->lineEdit()->setPlaceholderText(tr("COMPUTER (Camera)"));
  if (input_["type"].toString() == "ndi") source_->setEditText(input_["device"].toString());
  again_ = quiet(tr("Search again"));
  state_ = newHint(QString());
  address_ = new QLineEdit(input_["address"].toString());
  address_->setPlaceholderText(tr("Only if the search does not find it"));
  f->addRow(labelFor(source_, tr("&NDI source")), beside(source_, again_));
  f->addRow("", state_);
  f->addRow(tr("A&ddress"), address_);
  f->addRow("", newHint(tr("The computer or camera that sends it, for sources in other networks.")));
  f->addRow(newHint(tr("The pictures are converted to H.264, which takes processor time. NDI® is a registered trademark of Vizrt NDI AB, https://ndi.video. The relay uses the NDI library if it is installed on its computer.")));
  connect(again_, &QPushButton::clicked, this, &NdiPage::load);
  connect(source_, &QComboBox::activated, this, [this] {
    const auto t = source_->currentText();
    emit named(t.contains('(') ? t.section('(', 1).chopped(1) : t);
  });
}

void NdiPage::load() {
  again_->setEnabled(false);
  state_->setText(tr("Searching …"));
  const auto address = address_->text().trimmed();
  api_.post(this, "/api/ndi/find", {{"hosts", address.section(':', 0, 0)}}, [this](const QJsonValue& v) {
    again_->setEnabled(true);
    const auto now = source_->currentText();
    source_->clear();
    for (const QJsonValue s : v.toArray()) source_->addItem(s["name"].toString());
    source_->setEditText(now);
    const auto n = source_->count();
    state_->setText(n == 0 ? tr("No NDI source answers in the network of the relay.") : n == 1 ? tr("1 source found") : tr("%1 sources found").arg(n));
  }, [this](const QString& e) {
    again_->setEnabled(true);
    state_->setText(e);
  });
}

QJsonObject NdiPage::values() const { return {{"device", source_->currentText().trimmed()}, {"address", address_->text().trimmed()}}; }

// ---------------------------------------------------------------- PlatformDialog

PlatformDialog::PlatformDialog(const QJsonObject& p, const QJsonArray& cameras, QWidget* parent) : QDialog(parent), old_(p) {
  setWindowTitle(p.isEmpty() ? tr("Add platform") : tr("Edit %1").arg(p["name"].toString()));
  auto* v = new QVBoxLayout(this);
  auto* f = new QFormLayout;
  f->setHorizontalSpacing(18);
  f->setVerticalSpacing(10);
  f->setFieldGrowthPolicy(QFormLayout::ExpandingFieldsGrow);
  v->addLayout(f);
  const auto line = [&](const QString& label, const char* key, const QString& hint = {}) {
    auto* e = new QLineEdit(p[QLatin1String(key)].toString());
    e->setPlaceholderText(hint);
    e->setObjectName(QLatin1String("platform_") + key);
    f->addRow(label, e);
    return e;
  };
  name_ = line(tr("&Name"), "name", tr("City"));
  host_ = line(tr("&Address"), "host", "192.168.1.2");
  port_ = new QSpinBox;
  port_->setObjectName("platform_port");
  port_->setRange(1, 65535);
  port_->setValue(p["port"].toInt(5060));
  port_->setMaximumWidth(220);
  f->addRow(tr("&Port"), port_);
  transport_ = new QComboBox;
  transport_->addItem("UDP", "udp");
  transport_->addItem("TCP", "tcp");
  transport_->setCurrentIndex(p["transport"].toString() == "tcp");
  f->addRow(tr("&Messages over"), transport_);
  serverId_ = line(tr("&Id of the platform"), "server_id", "11000000002000000001");
  domain_ = line(tr("&Domain"), "domain", tr("The first 10 digits of its id"));
  deviceId_ = line(tr("Id of this &relay there"), "device_id", "34020000001180000001");
  user_ = line(tr("&User"), "user", tr("The id of this relay"));
  password_ = line(tr("Pass&word"), "password");
  password_->setEchoMode(QLineEdit::Password);
  for (auto* e : {serverId_, deviceId_}) e->setValidator(new QRegularExpressionValidator(QRegularExpression("[0-9]{0,20}"), e));
  const auto check = [&](const QString& text, const char* key, bool def) {
    auto* c = new QCheckBox(text);
    c->setChecked(p[QLatin1String(key)].toBool(def));
    c->setObjectName(QLatin1String("platform_") + key);
    f->addRow(c);
    return c;
  };
  enabled_ = check(tr("&Register with this platform"), "enabled", true);
  control_ = check(tr("It may m&ove the cameras and speak through them"), "control", false);
  events_ = check(tr("Send it what the cameras r&eport"), "events", true);
  v->addWidget(newHint(tr("The platform gets the cameras chosen here. GB/T 28181 has no encryption, so encrypted cameras are not sent.")));
  cameras_ = newTable({tr("Camera"), tr("Id there")}, 0);
  cameras_->setObjectName("platformCameras");
  cameras_->setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed | QAbstractItemView::AnyKeyPressed);
  cameras_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Fixed);
  cameras_->setColumnWidth(1, 210);
  cameras_->setMinimumHeight(160);
  for (const QJsonValue c : cameras) {
    const int row = cameras_->rowCount();
    cameras_->insertRow(row);
    const bool encrypted = c["security"]["encrypt"].toBool();
    auto* name = new QTableWidgetItem(encrypted ? tr("%1 (encrypted)").arg(c["name"].toString()) : c["name"].toString());
    name->setData(Qt::UserRole, c["id"].toString());
    name->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable);
    auto* id = new QTableWidgetItem;
    bool chosen = false;
    for (const QJsonValue x : p["channels"].toArray())
      if (x["camera"] == c["id"]) chosen = true, id->setText(x["id"].toString());
    name->setCheckState(chosen ? Qt::Checked : Qt::Unchecked);
    id->setToolTip(tr("Empty: the relay chooses one"));
    cameras_->setItem(row, 0, name);
    cameras_->setItem(row, 1, id);
  }
  v->addWidget(cameras_, 1);
  v->addWidget(newHint(tr("Without an id the relay chooses one. If the platform prescribes ids, enter them here.")));
  auto* b = new QDialogButtonBox(QDialogButtonBox::Cancel);
  auto* ok = b->addButton(tr("Use"), QDialogButtonBox::AcceptRole);
  ok->setProperty("role", "primary");
  ok->setObjectName("platformUse");
  connect(b, &QDialogButtonBox::accepted, this, &QDialog::accept);
  connect(b, &QDialogButtonBox::rejected, this, &QDialog::reject);
  v->addWidget(b);
  resize(560, 720);
}

QJsonObject PlatformDialog::value() const {
  QJsonArray channels;
  for (int r = 0; r < cameras_->rowCount(); ++r)
    if (cameras_->item(r, 0)->checkState() == Qt::Checked) channels.append(QJsonObject{{"camera", cameras_->item(r, 0)->data(Qt::UserRole).toString()}, {"id", cameras_->item(r, 1)->text().trimmed()}});
  const auto host = host_->text().trimmed(), name = name_->text().trimmed();
  return {{"key", old_["key"].toString()}, {"name", name.isEmpty() ? host : name}, {"host", host}, {"port", port_->value()}, {"transport", transport_->currentData().toString()}, {"server_id", serverId_->text()},
          {"domain", domain_->text().trimmed()}, {"device_id", deviceId_->text()}, {"user", user_->text().trimmed()}, {"password", password_->text()}, {"enabled", enabled_->isChecked()},
          {"control", control_->isChecked()}, {"events", events_->isChecked()}, {"channels", channels}};
}

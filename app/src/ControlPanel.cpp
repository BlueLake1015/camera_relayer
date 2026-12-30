#include "ControlPanel.h"

#include <QAbstractItemView>
#include <QComboBox>
#include <QGridLayout>
#include <QInputDialog>
#include <QJsonArray>
#include <QLabel>
#include <QProgressBar>
#include <QPushButton>
#include <QStyle>
#include <cmath>

#include "Dialogs.h"
#include "Format.h"

static constexpr int kPiece = 480;  // bytes of G.711 per request, 60 ms

QPushButton* ControlPanel::hold(const QString& text, const QString& name, double x, double y, double zoom) {
  auto* b = new QPushButton(text);
  b->setAccessibleName(name);
  b->setToolTip(name);
  b->setProperty("role", "arrow");
  connect(b, &QPushButton::pressed, this, [=, this] {
    const double s = speed_->currentData().toDouble();
    steer(x * s, y * s, zoom * s);
  });
  connect(b, &QPushButton::released, this, [this] { steer(0, 0, 0); });
  return b;
}

ControlPanel::ControlPanel(Api& api, QWidget* parent) : QWidget(parent), api_(api) {
  auto* row = new QHBoxLayout;
  row->setSpacing(22);
  row->setContentsMargins(14, 12, 14, 12);
  const auto part = [&](QLayout* l) {
    auto* w = new QWidget;
    l->setContentsMargins(0, 0, 0, 0);
    w->setLayout(l);
    row->addWidget(w, 0, Qt::AlignTop);
    return w;
  };
  speed_ = new QComboBox;
  speed_->setAccessibleName(tr("Speed"));
  speed_->setToolTip(tr("Speed"));
  speed_->addItem(tr("Slow"), 0.2);
  speed_->addItem(tr("Medium"), 0.5);
  speed_->addItem(tr("Fast"), 1.0);
  speed_->setCurrentIndex(1);

  auto* g = new QGridLayout;
  g->setSpacing(4);
  g->addWidget(hold("▲", tr("Up"), 0, 1, 0), 0, 1);
  g->addWidget(hold("◀", tr("Left"), -1, 0, 0), 1, 0);
  home_ = new QPushButton("⌂");
  home_->setAccessibleName(tr("Home position"));
  home_->setToolTip(tr("Home position"));
  home_->setProperty("role", "arrow");
  connect(home_, &QPushButton::clicked, this, [this] { command({{"action", "home"}}); });
  g->addWidget(home_, 1, 1);
  g->addWidget(hold("▶", tr("Right"), 1, 0, 0), 1, 2);
  g->addWidget(hold("▼", tr("Down"), 0, -1, 0), 2, 1);
  move_ = part(g);

  auto* z = new QGridLayout;
  z->setSpacing(4);
  z->addWidget(hold("+", tr("Zoom in"), 0, 0, 1), 0, 0);
  z->addWidget(hold("−", tr("Zoom out"), 0, 0, -1), 0, 1);
  z->addWidget(newLabel(tr("Zoom"), "muted"), 1, 0, 1, 2, Qt::AlignCenter);
  z->addWidget(speed_, 2, 0, 1, 2);
  zoom_ = part(z);

  auto* p = new QGridLayout;
  p->setSpacing(6);
  preset_ = new QComboBox;
  preset_->setAccessibleName(tr("Saved position"));
  preset_->setPlaceholderText(tr("No saved positions"));
  preset_->setMinimumWidth(170);
  preset_->setMaximumWidth(220);
  go_ = new QPushButton(tr("Go there"));
  save_ = new QPushButton(tr("Save …"));
  save_->setToolTip(tr("Saves where the camera looks now"));
  delete_ = new QPushButton(tr("Delete …"));
  p->addWidget(preset_, 0, 0, 1, 2);
  p->addWidget(go_, 1, 0, 1, 2);
  p->addWidget(save_, 2, 0);
  p->addWidget(delete_, 2, 1);
  positions_ = part(p);
  connect(go_, &QPushButton::clicked, this, [this] { command({{"action", "goto"}, {"preset", preset_->currentData().toString()}}); });
  connect(save_, &QPushButton::clicked, this, &ControlPanel::savePosition);
  connect(delete_, &QPushButton::clicked, this, &ControlPanel::deletePosition);
  row->addStretch();

  auto* s = new QVBoxLayout;
  s->setSpacing(6);
  listen_ = new QPushButton(tr("Sound"));
  listen_->setObjectName("sound");
  listen_->setCheckable(true);
  listen_->setToolTip(tr("Hear the camera"));
  s->addWidget(listen_);
  connect(listen_, &QPushButton::toggled, this, &ControlPanel::soundWanted);
  sound_ = listen_;
  speak_ = new QPushButton(tr("Hold to speak"));
  speak_->setObjectName("speak");
  speak_->setToolTip(tr("Hold the button down and speak through the camera"));
  level_ = new QProgressBar;
  level_->setTextVisible(false);
  level_->setFixedHeight(6);
  level_->setRange(0, 100);
  level_->setAccessibleName(tr("Microphone"));
  auto* t = new QVBoxLayout;
  t->setContentsMargins(0, 0, 0, 0);
  t->setSpacing(6);
  t->addWidget(speak_);
  t->addWidget(level_);
  speech_ = new QWidget;
  speech_->setLayout(t);
  s->addWidget(speech_);
  part(s);
  connect(speak_, &QPushButton::pressed, this, &ControlPanel::beginSpeaking);
  connect(speak_, &QPushButton::released, this, &ControlPanel::endSpeaking);

  card_ = new QFrame;
  card_->setProperty("role", "card");
  auto* inside = new QVBoxLayout(card_);
  inside->setContentsMargins(0, 0, 0, 0);
  inside->setSpacing(0);
  inside->addLayout(row);
  note_ = newLabel("", "muted");
  note_->setWordWrap(true);
  note_->setContentsMargins(14, 0, 14, 10);
  note_->hide();
  inside->addWidget(note_);
  auto* v = new QVBoxLayout(this);
  v->setContentsMargins(0, 0, 0, 0);
  v->addWidget(card_);
  hide();

  // The relay stops the camera if a movement is not renewed, for example when this program ends.
  renew_.setInterval(1000);
  connect(&renew_, &QTimer::timeout, this, [this] {
    if (wanted_.none()) return renew_.stop();
    sent_ = {};
    pump();
  });
  send_.setInterval(20);
  connect(&send_, &QTimer::timeout, this, &ControlPanel::sendSound);
}

ControlPanel::~ControlPanel() { microphone_.stop(); }

void ControlPanel::show(const QString& camera) {
  if (camera == camera_) return;
  if (held_ || !session_.isEmpty()) {
    held_ = false;
    hangUp();
  }
  if (!wanted_.none() || !sent_.none()) steer(0, 0, 0);
  camera_ = camera;
  moving_ = asking_ = false;
  wanted_ = sent_ = {};
  if (listen_->isChecked()) listen_->setChecked(false);
  preset_->clear();
  say({});
}

void ControlPanel::say(const QString& text, bool problem) {
  note_->setText(text);
  note_->setProperty("role", problem ? "error" : "muted");
  note_->style()->polish(note_);
  note_->setVisible(!text.isEmpty());
}

void ControlPanel::refresh(const QJsonObject& c) {
  const auto control = c["control"].toObject(), ptz = control["ptz"].toObject();
  const bool live = c["state"] == "live", canMove = !ptz.isEmpty(), talk = control["talk"].toBool();
  bool hasSound = false;
  for (const QJsonValue t : c["tracks"].toArray()) hasSound |= t["type"] == "audio";
  move_->setVisible(ptz["pan_tilt"].toBool());
  home_->setVisible(ptz["home"].toBool());
  zoom_->setVisible(canMove);
  for (auto* b : zoom_->findChildren<QPushButton*>()) b->setEnabled(ptz["zoom"].toBool());
  positions_->setVisible(canMove);
  save_->setEnabled(ptz["save"].toBool());
  sound_->setVisible(hasSound);
  sound_->setEnabled(live);
  speech_->setVisible(talk);
  setVisible(!camera_.isEmpty() && c["enabled"].toBool() && (canMove || talk || hasSound));

  QStringList names, tokens, shown;
  for (const QJsonValue p : ptz["presets"].toArray()) names << p["name"].toString(), tokens << p["token"].toString();
  for (int i = 0; i < preset_->count(); ++i) shown << preset_->itemData(i).toString() + preset_->itemText(i);
  QStringList now;
  for (int i = 0; i < names.size(); ++i) now << tokens[i] + names[i];
  if (now != shown && !preset_->view()->isVisible()) {
    const auto before = preset_->currentData();
    preset_->clear();
    for (int i = 0; i < names.size(); ++i) preset_->addItem(names[i], tokens[i]);
    preset_->setCurrentIndex(std::max(names.isEmpty() ? -1 : 0, preset_->findData(before)));
  }
  go_->setEnabled(!names.isEmpty());
  delete_->setEnabled(!names.isEmpty());
  // Somebody else is speaking
  const auto who = c["speaker"]["who"].toString();
  speak_->setEnabled(held_ || asking_ || !session_.isEmpty() || who.isEmpty());
  if (!held_ && session_.isEmpty() && !asking_) speak_->setText(who.isEmpty() ? tr("Hold to speak") : tr("%1 is speaking").arg(who));
}

// ---------------------------------------------------------------- moving

void ControlPanel::steer(double x, double y, double zoom) {
  wanted_ = {x, y, zoom};
  if (!wanted_.none()) renew_.start();
  pump();
}

// One request after the other, so that they arrive in order. What was wanted in between is skipped.
void ControlPanel::pump() {
  if (moving_ || camera_.isEmpty() || wanted_ == sent_) return;
  moving_ = true;
  const Speed now = wanted_;
  const auto done = [this, camera = camera_, now] {
    if (camera != camera_) return;
    moving_ = false;
    sent_ = now;
    pump();
  };
  const QJsonObject c = now.none() ? QJsonObject{{"action", "stop"}} : QJsonObject{{"action", "move"}, {"x", now.x}, {"y", now.y}, {"zoom", now.zoom}};
  api_.post(this, "/control/" + camera_, c, [this, done](const QJsonValue&) {
    if (note_->isVisible() && session_.isEmpty()) say({});
    done();
  }, [this, done](const QString& e) {
    say(e, true);
    done();
  });
}

void ControlPanel::command(const QJsonObject& c, const QString& done) {
  api_.post(this, "/control/" + camera_, c, [this, done](const QJsonValue&) {
    say(done);
    emit changed();
  }, [this](const QString& e) { say(e, true); });
}

void ControlPanel::savePosition() {
  bool ok = false;
  const auto name = QInputDialog::getText(this, tr("Save position"), tr("Name of the position where the camera looks now:"), QLineEdit::Normal, {}, &ok).trimmed();
  if (!ok || name.isEmpty()) return;
  QJsonObject c{{"action", "save"}, {"name", name}};
  if (const int same = preset_->findText(name); same >= 0) c["preset"] = preset_->itemData(same).toString();  // replaces it
  command(c, tr("Position saved: %1").arg(name));
}

void ControlPanel::deletePosition() {
  const auto name = preset_->currentText();
  if (!confirmed(this, tr("Delete the position %1?").arg(name), tr("It is deleted in the camera, for everybody who uses it."), tr("Delete position"))) return;
  command({{"action", "delete"}, {"preset", preset_->currentData().toString()}});
}

// ---------------------------------------------------------------- speaking

void ControlPanel::beginSpeaking() {
  held_ = true;
  QString error;
  {
    std::lock_guard lock(mutex_);
    heard_.clear();
  }
  const bool ok = microphone_.start([this](const int16_t* s, size_t n) {
    double sum = 0;
    std::lock_guard lock(mutex_);
    for (size_t i = 0; i < n; ++i) {
      heard_.append(static_cast<char>(toALaw(s[i])));
      sum += double(s[i]) * s[i];
    }
    if (heard_.size() > 8000) heard_.remove(0, heard_.size() - 8000);
    // Decibels from -60 to 0
    loudness_ = static_cast<int>(std::clamp(100 + 100.0 / 60 * 10 * std::log10(sum / static_cast<double>(n) / (32768.0 * 32768) + 1e-9), 0.0, 100.0));
  }, &error);
  if (!ok) {
    held_ = false;
    return say(error, true);
  }
  emit speaking(true);
  send_.start();
  if (asking_ || !session_.isEmpty()) return;  // still from the time before
  asking_ = true;
  speak_->setText(tr("Connecting …"));
  api_.post(this, QStringLiteral("/control/%1/talk").arg(camera_), {}, [this, camera = camera_](const QJsonValue& a) {
    const auto session = a["session"].toString();
    if (camera != camera_) return api_.remove(&api_, QStringLiteral("/control/%1/talk/%2").arg(camera, session), {}, [](const QString&) {});
    asking_ = false;
    session_ = session;
    if (!held_) return hangUp();
    speak_->setText(tr("Speak now"));
    say({});
    std::lock_guard lock(mutex_);
    heard_.clear();  // what was said before the camera listened would only delay the rest
  }, [this, camera = camera_](const QString& e) {
    if (camera != camera_) return;
    asking_ = false;
    held_ = false;
    hangUp();
    say(e, true);
  });
}

void ControlPanel::endSpeaking() {
  if (!held_) return;
  held_ = false;
  microphone_.stop();
  if (session_.isEmpty() && !asking_) hangUp();
  // Otherwise sendSound() ends when everything has been sent.
}

void ControlPanel::sendSound() {
  level_->setValue(held_ ? loudness_.load() : 0);
  if (session_.isEmpty() || sending_) return;
  QByteArray piece;
  {
    std::lock_guard lock(mutex_);
    if (heard_.size() >= kPiece || (!held_ && !heard_.isEmpty())) piece.swap(heard_);
  }
  if (piece.isEmpty()) {
    if (!held_) hangUp();
    return;
  }
  sending_ = true;
  api_.postData(this, QStringLiteral("/control/%1/talk/%2").arg(camera_, session_), piece, "audio/PCMA", [this](const QJsonValue&) { sending_ = false; }, [this, session = session_](const QString& e) {
    sending_ = false;
    if (session != session_) return;
    session_.clear();
    held_ = false;
    hangUp();
    say(e, true);
  });
}

void ControlPanel::hangUp() {
  microphone_.stop();
  send_.stop();
  level_->setValue(0);
  if (!session_.isEmpty()) api_.remove(&api_, QStringLiteral("/control/%1/talk/%2").arg(camera_, session_), {}, [](const QString&) {});
  session_.clear();
  speak_->setText(tr("Hold to speak"));
  emit speaking(false);
}

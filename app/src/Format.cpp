#include "Format.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QHeaderView>
#include <QLabel>
#include <QResizeEvent>
#include <QTableWidget>
#include <algorithm>
#include <cmath>

using Level = Theme::Level;
static QString tr(const char* text) { return QCoreApplication::translate("Format", text); }

QString rateText(double kbps) {
  return kbps >= 1000 ? QStringLiteral("%1 Mbit/s").arg(kbps / 1000, 0, 'f', kbps >= 10000 ? 0 : 1) : QStringLiteral("%1 kbit/s").arg(std::lround(kbps));
}
QString amountText(double b) {
  return b >= 1e9 ? QStringLiteral("%1 GB").arg(b / 1e9, 0, 'f', 1) : b >= 1e6 ? QStringLiteral("%1 MB").arg(b / 1e6, 0, 'f', 1) : QStringLiteral("%1 kB").arg(std::lround(b / 1e3));
}
QString clockText(qint64 ms) { return QDateTime::fromMSecsSinceEpoch(ms).toString("HH:mm:ss"); }
QString dayText(qint64 ms) { return QDateTime::fromMSecsSinceEpoch(ms).toString("yyyy-MM-dd HH:mm"); }
QString durationText(double seconds) {
  const qint64 s = std::max<qint64>(0, std::llround(seconds));
  if (s < 90) return tr("%1 s").arg(s);
  if (s < 5400) return tr("%1 min").arg((s + 30) / 60);
  if (s < 172800) {
    const qint64 m = (s + 30) / 60;
    return m % 60 ? tr("%1 h %2 min").arg(m / 60).arg(m % 60) : tr("%1 h").arg(m / 60);
  }
  return tr("%1 days").arg((s + 43200) / 86400);
}
QString protocolText(const QString& id) { return id == "webrtc" ? QStringLiteral("WebRTC") : id == "gb28181" ? QStringLiteral("GB/T 28181") : id == "device" ? tr("Local device") : id.toUpper(); }

QString tracksText(const QJsonArray& tracks) {
  static const QHash<QString, QString> names = {{"h264", "H.264"}, {"hevc", "H.265"}, {"mjpeg", "MJPEG"}, {"mpeg4", "MPEG-4"}, {"aac", "AAC"}, {"pcm_alaw", "G.711 A-law"},
                                                {"pcm_mulaw", "G.711 µ-law"}, {"opus", "Opus"}, {"adpcm_g726", "G.726"}, {"mp2", "MP2"},
                                                {"rawvideo", tr("Uncompressed")}, {"wrapped_avframe", tr("Uncompressed")}, {"pcm_s16le", "PCM"}, {"pcm_f32le", "PCM"}};
  QStringList out;
  for (const auto& v : tracks) {
    const auto t = v.toObject();
    const auto codec = t["codec"].toString();
    QString text = names.value(codec, codec);
    if (t["width"].toInt() > 0) text += QStringLiteral(" %1×%2").arg(t["width"].toInt()).arg(t["height"].toInt());
    out << text;
  }
  return out.join(", ");
}

State cameraState(const QJsonObject& c) {
  const auto s = c["state"].toString();
  if (s == "live") return {Level::Good, tr("Live")};
  if (s == "blocked") return {Level::Critical, tr("Blocked")};
  if (s == "stalled") return {Level::Critical, tr("No picture")};
  if (s == "offline") return {Level::Critical, tr("Offline")};
  if (s == "waiting") return {Level::Warning, tr("Waiting")};
  return {Level::Off, tr("Off")};
}
State encryptionState(const QJsonObject& c) {
  if (!c["enabled"].toBool()) return {Level::Off, "–"};
  return c["security"]["encrypt"].toBool() ? State{Level::Good, tr("Encrypted")} : State{Level::Warning, tr("Not encrypted")};
}
State sourceState(const QString& s) {
  if (s == "valid") return {Level::Good, tr("Valid")};
  if (s == "invalid") return {Level::Critical, tr("Changed")};
  if (s == "untrusted") return {Level::Serious, tr("Unknown signer")};
  if (s == "unsigned") return {Level::Off, tr("Not signed")};
  return {Level::Off, tr("Checking")};
}
State signatureState(const QJsonObject& c) {
  if (!c["enabled"].toBool()) return {Level::Off, "–"};
  const auto mode = c["security"]["sign"].toString();
  if (mode == "relay") {
    const auto s = c["signing"].toObject();
    if (s.isEmpty()) return {Level::Off, tr("Not signed yet")};
    return s["error"].toString().isEmpty() ? State{Level::Good, tr("Signed")} : State{Level::Critical, tr("Signing failed")};
  }
  if (mode == "keep") return c["source_signature"].isObject() ? sourceState(c["source_signature"]["state"].toString()) : State{Level::Off, tr("Of the source")};
  return {Level::Off, tr("Not signed")};
}
QString nextKeyText(const QJsonObject& c, qint64 now) {
  if (!c["enabled"].toBool() || !c["security"]["encrypt"].toBool()) return "–";
  const auto keys = c["keys"].toObject();
  return keys["rotate_s"].toInt() ? tr("in %1").arg(durationText((keys["next"]["from"].toDouble() - static_cast<double>(now)) / 1000)) : tr("by hand");
}

Cell cell(const State& s) { return s.text == "–" ? Cell{s.text} : Cell{s.text, s.level}; }

QTableWidget* newTable(const QStringList& headers, int stretch) {
  auto* t = new QTableWidget(0, static_cast<int>(headers.size()));
  t->setHorizontalHeaderLabels(headers);
  t->verticalHeader()->hide();
  t->verticalHeader()->setDefaultSectionSize(34);
  t->setShowGrid(false);
  t->setEditTriggers(QAbstractItemView::NoEditTriggers);
  t->setSelectionBehavior(QAbstractItemView::SelectRows);
  t->setSelectionMode(QAbstractItemView::SingleSelection);
  t->setTabKeyNavigation(false);
  t->setWordWrap(false);
  t->setIconSize({14, 14});
  t->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
  t->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
  t->horizontalHeader()->setSectionResizeMode(stretch, QHeaderView::Stretch);
  t->horizontalHeader()->setMinimumSectionSize(60);
  t->horizontalHeader()->setHighlightSections(false);
  t->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
  return t;
}

void fillTable(QTableWidget* t, const QVector<QVector<Cell>>& rows) {
  const QString keep = selectedId(t);
  if (t->rowCount() != rows.size()) t->setRowCount(static_cast<int>(rows.size()));
  static const QHash<int, QIcon> none;
  for (int r = 0; r < rows.size(); ++r)
    for (int c = 0; c < rows[r].size(); ++c) {
      const Cell& now = rows[r][c];
      auto* item = t->item(r, c);
      if (!item) t->setItem(r, c, item = new QTableWidgetItem);
      if (item->text() != now.text) item->setText(now.text);
      const int look = now.level ? static_cast<int>(*now.level) + 1 + (Theme::now().dark ? 10 : 0) : 0;
      if (item->data(Qt::UserRole + 1).toInt() != look) {
        item->setIcon(now.level ? Theme::icon(*now.level) : QIcon());
        item->setData(Qt::UserRole + 1, look);
      }
      const auto align = Qt::AlignVCenter | (now.number ? Qt::AlignRight : Qt::AlignLeft);
      if (item->textAlignment() != int(align)) item->setTextAlignment(align);
      if (item->toolTip() != now.tip) item->setToolTip(now.tip);
      if (c == 0 && item->data(Qt::UserRole).toString() != now.id) item->setData(Qt::UserRole, now.id);
      if (r == 0 && now.number && t->horizontalHeaderItem(c)) t->horizontalHeaderItem(c)->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
    }
  if (!keep.isEmpty() && selectedId(t) != keep) {
    t->clearSelection();
    for (int r = 0; r < t->rowCount(); ++r)
      if (t->item(r, 0)->data(Qt::UserRole).toString() == keep) t->selectRow(r);
  }
}

QString selectedId(const QTableWidget* t) {
  const auto rows = t->selectionModel()->selectedRows();
  return rows.isEmpty() || !t->item(rows.first().row(), 0) ? QString() : t->item(rows.first().row(), 0)->data(Qt::UserRole).toString();
}

QLabel* newLabel(const QString& text, const char* role) {
  auto* l = new QLabel(text);
  if (role) l->setProperty("role", role);
  return l;
}

namespace {
// QFormLayout reserves the height for a guessed width. This one asks for what it needs.
class Hint : public QLabel {
 public:
  using QLabel::QLabel;
  QSize sizeHint() const override { return {320, heightForWidth(std::max(width(), 320))}; }
  QSize minimumSizeHint() const override { return {160, heightForWidth(std::max(width(), 320))}; }

 protected:
  void resizeEvent(QResizeEvent* e) override {
    QLabel::resizeEvent(e);
    if (e->oldSize().width() != e->size().width()) updateGeometry();
  }
};
}  // namespace

QLabel* newHint(const QString& text) {
  auto* l = new Hint(text);
  l->setProperty("role", "muted");
  l->setWordWrap(true);
  l->setAlignment(Qt::AlignLeft | Qt::AlignTop);
  l->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
  return l;
}

void setState(QLabel* icon, QLabel* text, const State& s) {
  icon->setPixmap(Theme::pixmap(s.level));
  icon->setVisible(s.text != "–");
  text->setText(s.text);
}

#include "Chart.h"

#include <QDateTime>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <algorithm>
#include <cmath>

#include "Theme.h"

Chart::Chart(const QString& title, Format format, QWidget* parent) : QWidget(parent), title_(title), format_(std::move(format)) {
  setMouseTracking(true);
  setFocusPolicy(Qt::TabFocus);
  setAccessibleName(title);
  setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
}

void Chart::set(const QVector<qint64>& t, const QVector<Series>& s) {
  times_ = t;
  series_ = s;
  if (index_ >= times_.size()) index_ = -1;
  QString text = title_;
  if (!times_.isEmpty())
    for (const auto& one : series_) text += QStringLiteral(", %1: %2").arg(one.name, format_(one.values.last()));
  setAccessibleDescription(text);
  update();
}

QRectF Chart::plot() const { return QRectF(rect()).adjusted(84, 46, -16, -32); }

double Chart::x(int i) const {
  const auto r = plot();
  const double span = std::max<qint64>(1, times_.last() - times_.first());
  return r.left() + (times_[i] - times_.first()) / span * r.width();
}

static QVector<double> ticks(double max) {
  if (max <= 0) return {0, 1};
  const double raw = max / 4, power = std::pow(10, std::floor(std::log10(raw)));
  double step = 10 * power;
  for (const double f : {1.0, 2.0, 2.5, 5.0})
    if (f * power >= raw) {
      step = f * power;
      break;
    }
  QVector<double> out;
  for (int i = 0; i <= static_cast<int>(std::ceil(max / step)); ++i) out.append(i * step);
  return out;
}

void Chart::paintEvent(QPaintEvent*) {
  const Theme& t = Theme::now();
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(t.line);
  p.setBrush(t.surface);
  p.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), 8, 8);
  if (hasFocus()) {
    p.setPen(QPen(t.accent, 1.5));
    p.drawRoundedRect(QRectF(rect()).adjusted(1, 1, -1, -1), 8, 8);
  }
  QFont heading = font();
  heading.setPixelSize(14);
  heading.setWeight(QFont::DemiBold);
  p.setFont(heading);
  p.setPen(t.text);
  p.drawText(QRectF(16, 10, width() - 32, 24), Qt::AlignLeft | Qt::AlignVCenter, title_);
  QFont small = font();
  small.setPixelSize(12);
  p.setFont(small);
  const QFontMetrics fm(small);
  const QColor colors[] = {t.series1, t.series2};

  if (series_.size() > 1) {  // legend
    double right = width() - 16;
    for (int i = static_cast<int>(series_.size()) - 1; i >= 0; --i) {
      const double w = fm.horizontalAdvance(series_[i].name);
      p.setPen(t.muted);
      p.drawText(QRectF(right - w, 10, w + 1, 24), Qt::AlignVCenter, series_[i].name);
      p.setPen(QPen(colors[i % 2], 3, Qt::SolidLine, Qt::RoundCap));
      p.drawLine(QPointF(right - w - 20, 22.5), QPointF(right - w - 8, 22.5));
      right -= w + 38;
    }
  }
  const auto r = plot();
  if (times_.size() < 2) {
    p.setPen(t.muted);
    p.drawText(r, Qt::AlignCenter, tr("Data appears after a few seconds"));
    return;
  }
  double max = 0;
  for (const auto& s : series_)
    for (const double v : s.values) max = std::max(max, v);
  const auto ys = ticks(max * 1.05);
  const auto y = [&](double v) { return r.bottom() - v / ys.last() * r.height(); };
  for (const double v : ys) {
    p.setPen(QPen(t.line, 1));
    p.drawLine(QPointF(r.left(), y(v)), QPointF(r.right(), y(v)));
    p.setPen(t.muted);
    p.drawText(QRectF(0, y(v) - 10, r.left() - 10, 20), Qt::AlignRight | Qt::AlignVCenter, format_(v));
  }
  const auto clock = [](qint64 ms) { return QDateTime::fromMSecsSinceEpoch(ms).toString("HH:mm:ss"); };
  const int n = static_cast<int>(times_.size());
  p.drawText(QRectF(r.left(), r.bottom() + 6, 80, 18), Qt::AlignLeft, clock(times_.first()));
  p.drawText(QRectF(x(n / 2) - 40, r.bottom() + 6, 80, 18), Qt::AlignHCenter, clock(times_[n / 2]));
  p.drawText(QRectF(r.right() - 80, r.bottom() + 6, 80, 18), Qt::AlignRight, clock(times_.last()));

  for (int k = 0; k < series_.size(); ++k) {
    QPainterPath line;
    for (int i = 0; i < n; ++i) {
      const QPointF at(x(i), y(series_[k].values[i]));
      if (i) line.lineTo(at);
      else line.moveTo(at);
    }
    if (series_.size() == 1) {
      QPainterPath area = line;
      area.lineTo(r.right(), r.bottom());
      area.lineTo(r.left(), r.bottom());
      QColor wash = colors[0];
      wash.setAlphaF(0.1f);
      p.fillPath(area, wash);
    }
    p.setBrush(Qt::NoBrush);
    p.setPen(QPen(colors[k % 2], 2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    p.drawPath(line);
  }
  if (index_ < 0 || index_ >= n) return;

  const double at = x(index_);
  p.setPen(QPen(t.muted, 1));
  p.drawLine(QPointF(at, r.top()), QPointF(at, r.bottom()));
  QFont bold = small;
  bold.setWeight(QFont::DemiBold);
  const QFontMetrics bm(bold);
  double w = fm.horizontalAdvance(clock(times_[index_]));
  for (int k = 0; k < series_.size(); ++k) {
    p.setPen(QPen(t.surface, 2));
    p.setBrush(colors[k % 2]);
    p.drawEllipse(QPointF(at, y(series_[k].values[index_])), 5, 5);
    w = std::max<double>(w, 28 + bm.horizontalAdvance(format_(series_[k].values[index_])) + fm.horizontalAdvance(series_[k].name));
  }
  QRectF tip(at + 12, r.top(), w + 22, 26 + 20 * series_.size());
  if (tip.right() > width() - 6) tip.moveRight(at - 12);
  p.setPen(t.line);
  p.setBrush(t.surface);
  p.drawRoundedRect(tip, 6, 6);
  p.setPen(t.muted);
  p.drawText(tip.adjusted(11, 5, 0, 0), clock(times_[index_]));
  for (int k = 0; k < series_.size(); ++k) {
    const double top = tip.top() + 24 + 20 * k;
    const auto value = format_(series_[k].values[index_]);
    p.setPen(QPen(colors[k % 2], 3, Qt::SolidLine, Qt::RoundCap));
    p.drawLine(QPointF(tip.left() + 12, top + 9), QPointF(tip.left() + 22, top + 9));
    p.setFont(bold);
    p.setPen(t.text);
    p.drawText(QRectF(tip.left() + 30, top, w, 18), Qt::AlignVCenter, value);
    p.setFont(small);
    p.setPen(t.muted);
    p.drawText(QRectF(tip.left() + 36 + bm.horizontalAdvance(value), top, w, 18), Qt::AlignVCenter, series_[k].name);
  }
}

void Chart::select(int i) {
  index_ = times_.size() < 2 ? -1 : std::clamp(i, 0, static_cast<int>(times_.size()) - 1);
  update();
}

void Chart::mouseMoveEvent(QMouseEvent* e) {
  if (times_.size() < 2) return;
  int best = 0;
  for (int i = 1; i < times_.size(); ++i)
    if (std::abs(x(i) - e->position().x()) < std::abs(x(best) - e->position().x())) best = i;
  select(best);
}
void Chart::leaveEvent(QEvent*) {
  index_ = -1;
  update();
}
void Chart::focusOutEvent(QFocusEvent* e) {
  QWidget::focusOutEvent(e);
  leaveEvent(nullptr);
}
void Chart::keyPressEvent(QKeyEvent* e) {
  const int last = static_cast<int>(times_.size()) - 1;
  if (e->key() == Qt::Key_Left) select((index_ < 0 ? last + 1 : index_) - 1);
  else if (e->key() == Qt::Key_Right) select((index_ < 0 ? last : index_) + 1);
  else QWidget::keyPressEvent(e);
}

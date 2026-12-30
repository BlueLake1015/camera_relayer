#include "Theme.h"

#include <QApplication>
#include <QPainter>
#include <QPainterPath>
#include <QPalette>
#include <QSettings>
#include <QStyleFactory>

static void loadResources() { Q_INIT_RESOURCE(ui); }  // of a static library; not possible in a class

static Theme current;

const Theme& Theme::now() { return current; }

Theme::Mode Theme::savedMode() {
  const auto s = QSettings().value("appearance").toString();
  return s == "light" ? Mode::Light : s == "dark" ? Mode::Dark : Mode::System;
}

void Theme::apply(QApplication& app, Mode mode) {
  static const bool systemDark = app.palette().color(QPalette::Window).lightness() < 128;  // before we change it
  loadResources();
  Theme t;
  t.dark = mode == Mode::Dark || (mode == Mode::System && systemDark);
  const auto pick = [&](const char* light, const char* dark) { return QColor(QLatin1String(t.dark ? dark : light)); };
  t.page = pick("#f4f4f3", "#141414");
  t.surface = pick("#ffffff", "#191919");
  t.sunken = pick("#ececea", "#262626");
  t.line = pick("#dcdcd8", "#353535");
  t.text = pick("#191919", "#efefef");
  t.muted = pick("#626262", "#a0a0a0");
  t.accent = pick("#2370cd", "#6aabf1");
  t.accentText = pick("#ffffff", "#0b1a2b");
  t.series1 = pick("#257de0", "#338ced");
  t.series2 = pick("#f47230", "#e76624");
  t.good = QColor("#0aac23");
  t.warning = QColor("#fbb315");
  t.serious = QColor("#f18a59");
  t.critical = QColor("#dc3c3d");
  t.danger = pick("#b3261e", "#ff8a80");
  current = t;

  app.setStyle(QStyleFactory::create("Fusion"));
  QPalette p;
  p.setColor(QPalette::Window, t.page);
  p.setColor(QPalette::Base, t.surface);
  p.setColor(QPalette::AlternateBase, t.page);
  p.setColor(QPalette::Button, t.surface);
  for (const auto role : {QPalette::WindowText, QPalette::Text, QPalette::ButtonText, QPalette::ToolTipText}) {
    p.setColor(role, t.text);
    p.setColor(QPalette::Disabled, role, t.muted);
  }
  p.setColor(QPalette::ToolTipBase, t.surface);
  p.setColor(QPalette::PlaceholderText, t.muted);
  p.setColor(QPalette::Highlight, t.accent);
  p.setColor(QPalette::HighlightedText, t.accentText);
  p.setColor(QPalette::Link, t.accent);
  p.setColor(QPalette::Light, t.surface);
  p.setColor(QPalette::Mid, t.line);
  p.setColor(QPalette::Midlight, t.line);
  p.setColor(QPalette::Dark, t.line);
  app.setPalette(p);

  QString css = QStringLiteral(R"(
    QToolTip { background: @surface; color: @text; border: 1px solid @line; padding: 4px 6px; }
    QLabel[role="title"] { font-size: 20px; font-weight: 600; }
    QLabel[role="heading"] { font-size: 14px; font-weight: 600; }
    QLabel[role="figure"] { font-size: 24px; font-weight: 600; }
    QLabel[role="muted"] { color: @muted; }
    QLabel[role="error"] { color: @danger; }
    QFrame[role="card"], QFrame[role="notice"] { background: @surface; border: 1px solid @line; border-radius: 8px; }
    QFrame[role="notice"] { border-left: 3px solid @critical; }
    QPushButton { background: @surface; border: 1px solid @line; border-radius: 6px; padding: 6px 14px; min-height: 18px; }
    QPushButton:hover { background: @sunken; }
    QPushButton:focus { border-color: @accent; }
    QPushButton:disabled { color: @muted; background: transparent; }
    QPushButton[role="primary"] { background: @accent; border-color: @accent; color: @accentText; font-weight: 600; }
    QPushButton[role="primary"]:disabled { background: @sunken; border-color: @line; color: @muted; }
    QPushButton[role="danger"] { color: @danger; }
    QPushButton[role="arrow"] { padding: 0; font-size: 15px; min-width: 38px; min-height: 32px; }
    QPushButton[role="arrow"]:pressed, QPushButton#speak:pressed, QPushButton:checked { background: @accent; border-color: @accent; color: @accentText; }
    QProgressBar { background: @sunken; border: 0; border-radius: 3px; }
    QProgressBar::chunk { background: @accent; border-radius: 3px; }
    QLineEdit, QPlainTextEdit, QComboBox, QSpinBox, QDoubleSpinBox { background: @surface; border: 1px solid @line; border-radius: 6px; padding: 5px 8px; min-height: 20px; selection-background-color: @accent; }
    QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus { border-color: @accent; }
    QLineEdit:disabled, QComboBox:disabled { color: @muted; background: @page; }
    QLineEdit[role="address"] { background: @sunken; border-color: transparent; font-family: monospace; }
    QComboBox { padding-right: 26px; }
    QComboBox::drop-down { border: 0; width: 26px; }
    QComboBox::down-arrow { image: url(:/down-@mode.png); width: 10px; height: 10px; }
    QComboBox QAbstractItemView { background: @surface; border: 1px solid @line; padding: 3px; selection-background-color: @accent; selection-color: @accentText; }
    QSpinBox::up-button, QDoubleSpinBox::up-button { subcontrol-origin: border; subcontrol-position: top right; width: 24px; border: 0; margin: 2px 2px 0 0; }
    QSpinBox::down-button, QDoubleSpinBox::down-button { subcontrol-origin: border; subcontrol-position: bottom right; width: 24px; border: 0; margin: 0 2px 2px 0; }
    QSpinBox::up-arrow, QDoubleSpinBox::up-arrow { image: url(:/up-@mode.png); width: 8px; height: 8px; }
    QSpinBox::down-arrow, QDoubleSpinBox::down-arrow { image: url(:/down-@mode.png); width: 8px; height: 8px; }
    QCheckBox { spacing: 8px; }
    QCheckBox::indicator, QListWidget::indicator { width: 15px; height: 15px; border: 1px solid @muted; border-radius: 4px; background: @surface; }
    QCheckBox::indicator:checked, QListWidget::indicator:checked { background: @accent; border-color: @accent; image: url(:/check-@mode.png); }
    QCheckBox::indicator:focus { border: 2px solid @accent; }
    QCheckBox:disabled { color: @muted; }
    QScrollBar:vertical { background: transparent; width: 12px; margin: 0; }
    QScrollBar:horizontal { background: transparent; height: 12px; margin: 0; }
    QScrollBar::handle { background: @scroll; border-radius: 4px; margin: 2px; }
    QScrollBar::handle:hover { background: @muted; }
    QScrollBar::handle:vertical { min-height: 32px; }
    QScrollBar::handle:horizontal { min-width: 32px; }
    QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
    QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
    QTableWidget, QListWidget { background: @surface; border: 1px solid @line; border-radius: 8px; outline: 0; gridline-color: @line; }
    QTableWidget::item { padding: 5px 8px; border-bottom: 1px solid @line; }
    QTableWidget::item:selected { background: @sunken; color: @text; }
    QHeaderView { background: transparent; border: 0; }
    QHeaderView::section { background: transparent; color: @muted; border: 0; border-bottom: 1px solid @line; padding: 6px 8px 6px 11px; font-weight: 500; }
    QTableCornerButton::section { background: @surface; border: 0; }
    QListWidget#nav { border: 0; border-right: 1px solid @line; border-radius: 0; padding: 8px 6px; }
    QListWidget#nav::item { padding: 7px 10px; border-radius: 6px; color: @text; }
    QListWidget#nav::item:selected { background: @accent; color: @accentText; }
    QListWidget#nav::item:hover:!selected { background: @sunken; }
    QListWidget#nav::item:disabled { color: @muted; padding: 14px 10px 4px 10px; background: transparent; }
    QTabWidget::pane { border: 1px solid @line; border-radius: 8px; background: @surface; top: -1px; }
    QTabBar::tab { padding: 8px 14px; color: @muted; border-bottom: 2px solid transparent; }
    QTabBar::tab:selected { color: @text; border-bottom-color: @accent; }
    QTabBar::tab:hover { color: @text; }
    QScrollArea { border: 0; background: transparent; }
    QWidget#scrolled { background: transparent; }
    QStatusBar { color: @muted; border-top: 1px solid @line; }
    QStatusBar::item { border: 0; }
    QMenuBar { background: @surface; border-bottom: 1px solid @line; }
    QMenuBar::item { padding: 5px 10px; background: transparent; }
    QMenuBar::item:selected { background: @sunken; }
    QMenu { background: @surface; border: 1px solid @line; padding: 4px; }
    QMenu::item { padding: 6px 26px 6px 24px; border-radius: 4px; }
    QMenu::item:selected { background: @accent; color: @accentText; }
    QMenu::item:disabled { color: @muted; }
    QMenu::separator { height: 1px; background: @line; margin: 4px 8px; }
  )");
  const std::pair<const char*, QColor> names[] = {{"@accentText", t.accentText}, {"@accent", t.accent}, {"@surface", t.surface}, {"@sunken", t.sunken}, {"@page", t.page},
                                                  {"@line", t.line}, {"@text", t.text}, {"@muted", t.muted}, {"@danger", t.danger}, {"@critical", t.critical}};
  css.replace("@mode", t.dark ? "dark" : "light");
  css.replace("@scroll", t.dark ? "#4a4a4a" : "#c4c4c0");
  for (const auto& [name, color] : names) css.replace(QLatin1String(name), color.name());
  app.setStyleSheet(css);
}

QColor Theme::color(Level l) const {
  switch (l) {
    case Level::Good: return good;
    case Level::Warning: return warning;
    case Level::Serious: return serious;
    case Level::Critical: return critical;
    case Level::Off: return muted;
  }
  return muted;
}

QPixmap Theme::pixmap(Level l, int size, qreal ratio) {
  QPixmap pm(QSize(size, size) * ratio);
  pm.fill(Qt::transparent);
  QPainter p(&pm);
  p.setRenderHint(QPainter::Antialiasing);
  p.scale(pm.width() / 14.0, pm.height() / 14.0);
  const QColor c = now().color(l);
  p.setPen(Qt::NoPen);
  p.setBrush(c);
  QPen mark(Qt::white, 1.6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
  if (l == Level::Off) {
    p.setBrush(Qt::NoBrush);
    p.setPen(QPen(c, 1.5));
    p.drawEllipse(QRectF(1.2, 1.2, 11.6, 11.6));
  } else if (l == Level::Good || l == Level::Critical) {
    p.drawEllipse(QRectF(0.5, 0.5, 13, 13));
    p.setPen(mark);
    if (l == Level::Good) {
      p.drawPolyline(QPolygonF({{4, 7.3}, {6.2, 9.5}, {10.2, 4.9}}));
    } else {
      p.drawLine(QPointF(4.8, 4.8), QPointF(9.2, 9.2));
      p.drawLine(QPointF(9.2, 4.8), QPointF(4.8, 9.2));
    }
  } else {
    p.drawPolygon(QPolygonF({{7, 0.8}, {13.8, 13}, {0.2, 13}}));
    mark.setColor(QColor("#191919"));
    p.setPen(mark);
    p.drawLine(QPointF(7, 5.2), QPointF(7, 8.6));
    p.drawPoint(QPointF(7, 11));
  }
  p.end();
  pm.setDevicePixelRatio(ratio);
  return pm;
}

QIcon Theme::icon(Level l) {
  // The same picture for selected rows: Qt would tint it otherwise.
  QIcon i;
  for (const auto mode : {QIcon::Normal, QIcon::Selected, QIcon::Disabled}) i.addPixmap(pixmap(l), mode);
  return i;
}

QIcon Theme::appIcon() {
  QIcon icon;
  for (const int n : {16, 24, 32, 48, 64, 128, 256}) {
    QPixmap pm(n, n);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    p.scale(n / 32.0, n / 32.0);
    p.setPen(Qt::NoPen);
    p.setBrush(QColor("#2370cd"));
    p.drawRoundedRect(QRectF(0, 0, 32, 32), 7, 7);
    QPainterPath shield;
    shield.moveTo(16, 5);
    shield.lineTo(25, 8.5);
    shield.lineTo(25, 15.5);
    shield.cubicTo(25, 21.1, 21.3, 25.1, 16, 27);
    shield.cubicTo(10.7, 25.1, 7, 21.1, 7, 15.5);
    shield.lineTo(7, 8.5);
    shield.closeSubpath();
    p.fillPath(shield, Qt::white);
    p.setBrush(QColor("#2370cd"));
    p.drawPolygon(QPolygonF({{13, 11.5}, {13, 19.5}, {20, 15.5}}));
    icon.addPixmap(pm);
  }
  return icon;
}

#pragma once
#include <QColor>
#include <QIcon>
#include <QString>

class QApplication;

// Colours of the interface and of the charts, for light and dark.
struct Theme {
  enum class Mode { System, Light, Dark };
  enum class Level { Good, Warning, Serious, Critical, Off };  // always shown with a word next to it

  bool dark = false;
  QColor page, surface, sunken, line, text, muted, accent, accentText, series1, series2, good, warning, serious, critical, danger;

  static const Theme& now();
  static void apply(QApplication& app, Mode mode);
  static Mode savedMode();

  QColor color(Level level) const;
  static QPixmap pixmap(Level level, int size = 14, qreal ratio = 2);
  static QIcon icon(Level level);
  static QIcon appIcon();
};

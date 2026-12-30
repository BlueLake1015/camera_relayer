#pragma once
// Line chart over time. The value under the pointer, or under the arrow keys, is shown for all
// lines at once.
#include <QVector>
#include <QWidget>
#include <functional>

class Chart : public QWidget {
  Q_OBJECT
 public:
  struct Series {
    QString name;
    QVector<double> values;
  };
  using Format = std::function<QString(double)>;
  Chart(const QString& title, Format format, QWidget* parent = nullptr);
  void set(const QVector<qint64>& timesMs, const QVector<Series>& series);
  QSize sizeHint() const override { return {420, 230}; }
  QSize minimumSizeHint() const override { return {260, 200}; }

 protected:
  void paintEvent(QPaintEvent*) override;
  void mouseMoveEvent(QMouseEvent* e) override;
  void leaveEvent(QEvent*) override;
  void keyPressEvent(QKeyEvent* e) override;
  void focusOutEvent(QFocusEvent* e) override;

 private:
  QRectF plot() const;
  double x(int i) const;
  void select(int i);

  const QString title_;
  const Format format_;
  QVector<qint64> times_;
  QVector<Series> series_;
  int index_ = -1;
};

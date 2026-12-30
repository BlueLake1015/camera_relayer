#pragma once
// Texts and states shared by all pages.
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QVector>
#include <optional>

#include "Theme.h"

class QTableWidget;
class QLabel;

struct State {
  Theme::Level level = Theme::Level::Off;
  QString text;
};

QString rateText(double kbps);
QString amountText(double bytes);
QString clockText(qint64 ms);
QString dayText(qint64 ms);
QString durationText(double seconds);
QString protocolText(const QString& id);
QString tracksText(const QJsonArray& tracks);

State cameraState(const QJsonObject& camera);
State encryptionState(const QJsonObject& camera);
State signatureState(const QJsonObject& camera);
State sourceState(const QString& state);
QString nextKeyText(const QJsonObject& camera, qint64 now);

struct Cell {
  QString text;
  std::optional<Theme::Level> level = {};
  bool number = false;
  QString tip = {};
  QString id = {};  // of the row, in the first cell
};
Cell cell(const State& s);

QTableWidget* newTable(const QStringList& headers, int stretch);
// Changes only what is different: selection and scroll position stay.
void fillTable(QTableWidget* table, const QVector<QVector<Cell>>& rows);
QString selectedId(const QTableWidget* table);

QLabel* newLabel(const QString& text, const char* role = nullptr);
// Explanation below a field, over the full width.
QLabel* newHint(const QString& text);
void setState(QLabel* icon, QLabel* text, const State& s);

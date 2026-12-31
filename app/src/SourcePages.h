#pragma once
// Parts of the camera dialog for sources that the relay can list: devices of its computer, cameras
// that have registered over GB/T 28181, and NDI.
#include <QDialog>
#include <QWidget>
#include <utility>

#include "Api.h"

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;
class QTableWidget;

class SourcePage : public QWidget {
  Q_OBJECT
 public:
  SourcePage(Api& api, const QJsonObject& input) : api_(api), input_(input) {}
  virtual void load() = 0;                  // asks the relay
  void loadOnce() {
    if (!std::exchange(loaded_, true)) load();
  }
  virtual QJsonObject values() const = 0;   // for "input"

 signals:
  void named(const QString& name);  // what the chosen camera is called

 protected:
  Api& api_;
  const QJsonObject input_;  // as it was saved

 private:
  bool loaded_ = false;
};

class DevicePage : public SourcePage {
  Q_OBJECT
 public:
  DevicePage(Api& api, const QJsonObject& input);
  void load() override;
  QJsonObject values() const override;

 private:
  void showDevice();
  void showRates();
  QComboBox *device_, *size_, *rate_, *format_, *connector_, *sound_;
  QLabel *connectorLabel_, *state_;
  QPushButton* again_;
  QJsonArray devices_;
};

class GbPage : public SourcePage {
  Q_OBJECT
 public:
  GbPage(Api& api, const QJsonObject& input, const QString& host);
  void load() override;
  QJsonObject values() const override;

 private:
  void showSettings(const QJsonObject& settings);
  const QString host_;
  QLabel *state_, *entries_;
  QPushButton *on_, *again_;
  QComboBox *camera_, *media_, *stream_;
  QLineEdit *device_, *channel_;
};

class NdiPage : public SourcePage {
  Q_OBJECT
 public:
  NdiPage(Api& api, const QJsonObject& input);
  void load() override;
  QJsonObject values() const override;

 private:
  QComboBox* source_;
  QLineEdit* address_;
  QPushButton* again_;
  QLabel* state_;
};

// A platform of GB/T 28181 with which the relay registers. It is saved with the settings.
class PlatformDialog : public QDialog {
  Q_OBJECT
 public:
  PlatformDialog(const QJsonObject& platform, const QJsonArray& cameras, QWidget* parent);
  QJsonObject value() const;

 private:
  const QJsonObject old_;
  QLineEdit *name_, *host_, *serverId_, *domain_, *deviceId_, *user_, *password_;
  QSpinBox* port_;
  QComboBox* transport_;
  QCheckBox *enabled_, *control_, *events_;
  QTableWidget* cameras_;
};

#pragma once
#include <QDialog>
#include <QHash>
#include <QJsonObject>

#include "Api.h"

class QCheckBox;
class QComboBox;
class QDoubleSpinBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QStackedWidget;
class QTableWidget;
class QTabWidget;
class QVBoxLayout;
class SourcePage;

// Adds or changes a camera. It stays open until the relay has accepted the values.
class CameraDialog : public QDialog {
  Q_OBJECT
 public:
  // `camera`: from the relay, empty for a new one. `host` and `ports` are for the addresses that
  // a sending camera needs.
  CameraDialog(Api& api, const QJsonObject& camera, const QString& host, const QJsonObject& ports, QWidget* parent);
  QString id() const;

 private:
  void save();
  void showAddresses();
  void find();
  void checkControl();
  void addTarget(const QJsonObject& target);
  QJsonObject values() const;
  void suggest(const QString& name);

  Api& api_;
  const QJsonObject old_;
  const QString host_;
  const QJsonObject ports_;
  QTabWidget* tabs_;
  QLineEdit *name_, *idEdit_, *url_, *publishKey_, *publishPassphrase_, *relayUrl_, *relayCamera_, *relayToken_;
  QComboBox *type_, *transport_, *protocol_, *sign_, *verify_;
  QStackedWidget* source_;
  QHash<QString, SourcePage*> listed_;  // the pages of sources that the relay can list, by type
  QCheckBox *enabled_, *verifyTls_, *relayVerifyTls_, *encrypt_, *requireToken_;
  QLineEdit *onvifUrl_, *onvifUser_, *onvifPassword_;
  QCheckBox *onvifEvents_, *talk_;
  QPushButton* check_;
  QLabel* checked_;
  QWidget *ownControl_, *otherControl_;
  QLabel* otherHint_;
  QString profile_;  // of ONVIF, for the address below
  QPlainTextEdit *sdp_, *cameraAddresses_;
  QSpinBox* rtpPort_;
  QLabel* rtpLabel_;
  QDoubleSpinBox *rotate_, *segment_;
  QList<QPair<QString, QCheckBox*>> outputs_;
  struct Target {
    QWidget* box;
    QString id;
    QLineEdit *url, *passphrase, *streamId;
    QCheckBox *enabled, *verifyTls;
  };
  QList<Target> targets_;
  QVBoxLayout* targetList_;
  QLabel* error_;
  QPushButton* save_;
};

// Question before something that cannot be undone. `action` names what happens.
bool confirmed(QWidget* parent, const QString& title, const QString& text, const QString& action);

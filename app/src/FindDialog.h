#pragma once
#include <QDialog>

#include "Api.h"

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

// Finds ONVIF cameras in the network of the relay and shows their streams, one of which is chosen.
class FindDialog : public QDialog {
  Q_OBJECT
 public:
  FindDialog(Api& api, QWidget* parent);
  // After it was accepted
  QString url() const { return url_; }    // with user and password
  QString name() const { return name_; }  // of the camera
  QJsonObject control() const { return control_; }  // "url", "user", "password" and "profile" of ONVIF

 private:
  void search();
  void loadStreams();
  void choose();

  Api& api_;
  QTableWidget *cameras_, *streams_;
  QLineEdit *address_, *user_, *password_;
  QCheckBox* verifyTls_;
  QPushButton *search_, *load_, *use_;
  QLabel *state_, *error_;
  QString url_, name_, found_;
  QJsonObject control_;
};

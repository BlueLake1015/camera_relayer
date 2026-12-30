#include "FindDialog.h"

#include <QCheckBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QUrl>
#include <QVBoxLayout>

#include "Format.h"

static QTableWidgetItem* cell(const QString& text, const QVariant& data = {}) {
  auto* i = new QTableWidgetItem(text);
  i->setData(Qt::UserRole, data);
  i->setToolTip(text);
  return i;
}

FindDialog::FindDialog(Api& api, QWidget* parent) : QDialog(parent), api_(api) {
  setWindowTitle(tr("Find cameras"));
  auto* v = new QVBoxLayout(this);
  v->setSpacing(10);

  auto* top = new QHBoxLayout;
  state_ = new QLabel;
  state_->setWordWrap(true);
  search_ = new QPushButton(tr("Search again"));
  top->addWidget(state_, 1);
  top->addWidget(search_);
  v->addLayout(top);
  cameras_ = newTable({tr("Camera"), tr("Model"), tr("Place"), tr("Address")}, 0);
  cameras_->setObjectName("foundCameras");
  cameras_->setMinimumHeight(150);
  v->addWidget(cameras_, 1);

  auto* f = new QFormLayout;
  f->setHorizontalSpacing(18);
  f->setVerticalSpacing(10);
  f->setFieldGrowthPolicy(QFormLayout::ExpandingFieldsGrow);
  address_ = new QLineEdit;
  address_->setPlaceholderText(tr("192.168.1.20, also of a camera that was not found"));
  address_->setObjectName("onvifAddress");
  user_ = new QLineEdit;
  user_->setObjectName("onvifUser");
  password_ = new QLineEdit;
  password_->setEchoMode(QLineEdit::Password);
  password_->setObjectName("onvifPassword");
  verifyTls_ = new QCheckBox(tr("Check the certificate of the camera"));
  verifyTls_->setChecked(true);
  load_ = new QPushButton(tr("Show streams"));
  f->addRow(tr("&Address"), address_);
  f->addRow(tr("&User"), user_);
  f->addRow(tr("&Password"), password_);
  f->addRow("", newHint(tr("Of a user for ONVIF. Many cameras need one to be set up in their own settings first.")));
  f->addRow("", verifyTls_);
  f->addRow("", load_);
  f->itemAt(f->rowCount() - 1, QFormLayout::FieldRole)->setAlignment(Qt::AlignLeft);
  v->addLayout(f);

  streams_ = newTable({tr("Stream"), tr("Format"), tr("Size"), tr("Frames/s"), tr("Sound")}, 0);
  streams_->setObjectName("foundStreams");
  streams_->setMinimumHeight(120);
  v->addWidget(streams_, 1);
  error_ = newLabel("", "error");
  error_->setWordWrap(true);
  v->addWidget(error_);
  auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
  use_ = buttons->addButton(tr("Use this stream"), QDialogButtonBox::AcceptRole);
  use_->setProperty("role", "primary");
  use_->setEnabled(false);
  v->addWidget(buttons);

  connect(search_, &QPushButton::clicked, this, &FindDialog::search);
  connect(load_, &QPushButton::clicked, this, &FindDialog::loadStreams);
  for (auto* e : {address_, user_, password_}) connect(e, &QLineEdit::returnPressed, this, &FindDialog::loadStreams);
  connect(buttons, &QDialogButtonBox::accepted, this, &FindDialog::choose);
  connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
  connect(cameras_, &QTableWidget::itemSelectionChanged, this, [this] {
    if (const auto rows = cameras_->selectionModel()->selectedRows(); !rows.isEmpty()) {
      address_->setText(cameras_->item(rows.first().row(), 3)->text());
      found_ = cameras_->item(rows.first().row(), 0)->text();
    }
  });
  connect(address_, &QLineEdit::textEdited, this, [this] { found_.clear(); });
  connect(streams_, &QTableWidget::itemSelectionChanged, this, [this] { use_->setEnabled(!streams_->selectionModel()->selectedRows().isEmpty()); });
  connect(streams_, &QTableWidget::itemDoubleClicked, this, &FindDialog::choose);
  // Enter in a field shows the streams, it must not press another button.
  for (auto* b : findChildren<QPushButton*>()) b->setAutoDefault(false);
  resize(720, 680);
  search();
}

void FindDialog::search() {
  search_->setEnabled(false);
  state_->setText(tr("Searching in the network of the relay …"));
  api_.post(this, "/api/onvif/find", {}, [this](const QJsonValue& answer) {
    const auto list = answer.toArray();
    cameras_->setRowCount(0);
    for (const QJsonValue c : list) {
      const int row = cameras_->rowCount();
      cameras_->insertRow(row);
      const auto name = c["name"].toString();
      cameras_->setItem(row, 0, cell(name.isEmpty() ? c["address"].toString() : name));
      cameras_->setItem(row, 1, cell(c["hardware"].toString()));
      cameras_->setItem(row, 2, cell(c["location"].toString()));
      cameras_->setItem(row, 3, cell(c["url"].toString()));
    }
    state_->setText(list.isEmpty() ? tr("No ONVIF cameras answer. They must be in the same network as the relay, with ONVIF switched on.") : tr("%n camera(s) found", nullptr, static_cast<int>(list.size())).replace("(s)", list.size() == 1 ? "" : "s"));
    search_->setEnabled(true);
  }, [this](const QString& e) {
    state_->setText(e);
    search_->setEnabled(true);
  });
}

void FindDialog::loadStreams() {
  error_->clear();
  streams_->setRowCount(0);
  use_->setEnabled(false);
  if (address_->text().trimmed().isEmpty()) return error_->setText(tr("Choose a camera or enter its address."));
  load_->setEnabled(false);
  const QJsonObject ask{{"device", address_->text().trimmed()}, {"user", user_->text()}, {"password", password_->text()}, {"verify_tls", verifyTls_->isChecked()}};
  api_.post(this, "/api/onvif/streams", ask, [this, ask](const QJsonValue& answer) {
    load_->setEnabled(true);
    control_ = QJsonObject{{"url", answer["url"].toString()}, {"user", ask["user"]}, {"password", ask["password"]}};
    const auto device = answer["device"];
    name_ = found_.isEmpty() ? QStringLiteral("%1 %2").arg(device["manufacturer"].toString(), device["model"].toString()).simplified() : found_;
    for (const QJsonValue p : answer["profiles"].toArray()) {
      const int row = streams_->rowCount();
      streams_->insertRow(row);
      const auto name = p["name"].toString();
      streams_->setItem(row, 0, cell(name.isEmpty() ? p["token"].toString() : name, p["url"].toString()));
      streams_->item(row, 0)->setData(Qt::UserRole + 1, p["token"].toString());
      streams_->setItem(row, 1, cell(p["codec"].toString()));
      streams_->setItem(row, 2, cell(p["width"].toInt() ? QStringLiteral("%1 × %2").arg(p["width"].toInt()).arg(p["height"].toInt()) : QString()));
      streams_->setItem(row, 3, cell(p["fps"].toInt() ? QString::number(p["fps"].toInt()) : QString()));
      streams_->setItem(row, 4, cell(p["audio"].toString()));
    }
    streams_->selectRow(0);
    streams_->setFocus();
  }, [this](const QString& e) {
    load_->setEnabled(true);
    error_->setText(e);
  });
}

void FindDialog::choose() {
  const auto rows = streams_->selectionModel()->selectedRows();
  if (rows.isEmpty()) return;
  url_ = streams_->item(rows.first().row(), 0)->data(Qt::UserRole).toString();
  control_["profile"] = streams_->item(rows.first().row(), 0)->data(Qt::UserRole + 1).toString();
  accept();
}

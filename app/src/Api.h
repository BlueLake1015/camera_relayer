#pragma once
// Connection to one relay: its HTTPS interface, the session of the administrator and the
// certificate of the relay.
#include <QJsonArray>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QSslCertificate>
#include <QUrl>
#include <functional>

class QNetworkReply;

class Api : public QObject {
  Q_OBJECT
 public:
  using Done = std::function<void(const QJsonValue&)>;
  using Fail = std::function<void(const QString&)>;
  explicit Api(QObject* parent = nullptr);

  // Ends the session and uses another relay from now on.
  void open(const QUrl& base);
  QUrl base() const { return base_; }
  bool local() const;  // on this computer, without TLS

  // The answers arrive only while `context` exists. Without `fail`, errors are reported with
  // failed().
  void get(QObject* context, const QString& path, Done done, Fail fail = {});
  void post(QObject* context, const QString& path, const QJsonObject& body, Done done, Fail fail = {});
  void postData(QObject* context, const QString& path, const QByteArray& data, const QByteArray& type, Done done, Fail fail);
  void put(QObject* context, const QString& path, const QJsonObject& body, Done done, Fail fail = {});
  void remove(QObject* context, const QString& path, Done done, Fail fail = {});

  // Relays have a root certificate of their own. It is trusted once by the user and must not
  // change afterwards. Public certificates need no question.
  QSslCertificate trustedRoot() const;
  void trust(const QSslCertificate& root);

 signals:
  void failed(const QString& text);
  void signedOut();
  void answering(bool yes);  // after every request
  void unknownCertificate(const QSslCertificate& root, bool replaced);

 private:
  void send(QObject* context, const QByteArray& method, const QString& path, const QByteArray* body, Done done, Fail fail, const QByteArray& type = "application/json");
  void sslErrors(QNetworkReply* reply, const QList<QSslError>& errors);

  QNetworkAccessManager* net_ = nullptr;
  QUrl base_;
  bool asked_ = false;
};

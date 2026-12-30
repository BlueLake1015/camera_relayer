#include "Api.h"

#include <QJsonDocument>
#include <QNetworkCookieJar>
#include <QNetworkReply>
#include <QPointer>
#include <QSettings>
#include <QSslConfiguration>
#include <QSslSocket>

Api::Api(QObject* parent) : QObject(parent) {}

void Api::open(const QUrl& base) {
  if (net_) net_->deleteLater();
  net_ = new QNetworkAccessManager(this);  // with new cookies and connections
  connect(net_, &QNetworkAccessManager::sslErrors, this, &Api::sslErrors);
  base_ = base;
  asked_ = false;
}

bool Api::local() const { return base_.scheme() == QLatin1String("http"); }

static QString trustKey(const QUrl& u) { return QStringLiteral("trusted/%1_%2").arg(u.host()).arg(u.port(443)); }

QSslCertificate Api::trustedRoot() const {
  return QSslCertificate(QSettings().value(trustKey(base_)).toByteArray(), QSsl::Pem);
}

void Api::trust(const QSslCertificate& root) {
  QSettings().setValue(trustKey(base_), root.toPem());
  open(base_);
}

void Api::sslErrors(QNetworkReply* reply, const QList<QSslError>& errors) {
  const auto root = trustedRoot();
  const auto chain = reply->sslConfiguration().peerCertificateChain();
  // Signed by the root that the user trusts for this address: then the names in the certificate
  // do not matter. The relay may be behind an address that it does not know itself.
  if (!root.isNull() && chain.contains(root) &&
      std::all_of(errors.begin(), errors.end(), [](const QSslError& e) { return e.error() == QSslError::HostNameMismatch; }))
    return reply->ignoreSslErrors(errors);
  if (asked_ || chain.isEmpty()) return;
  asked_ = true;
  QMetaObject::invokeMethod(this, [this, last = chain.last(), replaced = !root.isNull()] { emit unknownCertificate(last, replaced); }, Qt::QueuedConnection);
}

void Api::get(QObject* c, const QString& path, Done done, Fail fail) { send(c, "GET", path, nullptr, std::move(done), std::move(fail)); }
void Api::remove(QObject* c, const QString& path, Done done, Fail fail) { send(c, "DELETE", path, nullptr, std::move(done), std::move(fail)); }
void Api::post(QObject* c, const QString& path, const QJsonObject& body, Done done, Fail fail) {
  const auto data = QJsonDocument(body).toJson(QJsonDocument::Compact);
  send(c, "POST", path, &data, std::move(done), std::move(fail));
}
void Api::postData(QObject* c, const QString& path, const QByteArray& data, const QByteArray& type, Done done, Fail fail) {
  send(c, "POST", path, &data, std::move(done), std::move(fail), type);
}
void Api::put(QObject* c, const QString& path, const QJsonObject& body, Done done, Fail fail) {
  const auto data = QJsonDocument(body).toJson(QJsonDocument::Compact);
  send(c, "PUT", path, &data, std::move(done), std::move(fail));
}

void Api::send(QObject* context, const QByteArray& method, const QString& path, const QByteArray* body, Done done, Fail fail, const QByteArray& type) {
  if (!net_) return;
  QUrl url = base_;
  const int query = path.indexOf('?');
  url.setPath(path.left(query));
  if (query >= 0) url.setQuery(path.mid(query + 1));
  QNetworkRequest request(url);
  request.setTransferTimeout(20000);
  request.setAttribute(QNetworkRequest::Http2AllowedAttribute, false);
  if (body) request.setHeader(QNetworkRequest::ContentTypeHeader, type);
  if (!local()) {
    auto ssl = QSslConfiguration::defaultConfiguration();
    if (const auto root = trustedRoot(); !root.isNull()) ssl.addCaCertificate(root);
    request.setSslConfiguration(ssl);
  }
  auto* reply = net_->sendCustomRequest(request, method, body ? *body : QByteArray());
  connect(reply, &QNetworkReply::finished, this, [this, reply, guard = QPointer<QObject>(context), path, done = std::move(done), fail = std::move(fail)] {
    reply->deleteLater();
    if (reply->manager() != net_) return;  // answer of the relay before
    const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const auto data = reply->readAll();
    const auto json = QJsonDocument::fromJson(data);
    emit answering(status != 0);
    if (status == 401 && path != QLatin1String("/api/login")) return emit signedOut();
    if (!guard) return;
    if (status >= 200 && status < 300) {
      if (done) done(json.isArray() ? QJsonValue(json.array()) : json.isObject() ? QJsonValue(json.object()) : QJsonValue(QString::fromUtf8(data)));
      return;
    }
    QString text = json.object().value("error").toString();
    if (text.isEmpty()) text = status ? tr("The relay answered with error %1").arg(status) : tr("The relay does not answer");
    text[0] = text[0].toUpper();
    if (!text.endsWith('.')) text += '.';
    if (fail) fail(text);
    else emit failed(text);
  });
}

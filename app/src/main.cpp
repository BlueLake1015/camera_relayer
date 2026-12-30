#include <QApplication>
#include <QCommandLineParser>

#include "Common.h"
#include "MainWindow.h"
#include "Theme.h"

int main(int argc, char** argv) {
  QApplication app(argc, argv);
  QCoreApplication::setApplicationName("camera-relayer");
  QCoreApplication::setOrganizationName("camera-relayer");
  QCoreApplication::setApplicationVersion(relay::kVersion);
  QGuiApplication::setApplicationDisplayName("Camera Relayer");
  QGuiApplication::setDesktopFileName("camera-relayer");
  QCommandLineParser args;
  args.setApplicationDescription("Setup and monitoring of Camera Relayer");
  args.addHelpOption();
  args.addVersionOption();
  args.addPositionalArgument("address", "Relay to connect to, for example https://relay.example:8443", "[address]");
  args.process(app);
  vss::log::init(vss::log::Level::Warn);
  Theme::apply(app, Theme::savedMode());
  app.setWindowIcon(Theme::appIcon());
  MainWindow window;
  window.show();
  QUrl url = LocalRelay::url();
  if (!args.positionalArguments().isEmpty()) url = QUrl::fromUserInput(args.positionalArguments().first());
  window.connectTo(url, {});
  return app.exec();
}

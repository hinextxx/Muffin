#pragma once

#include "app/UpdatePackage.h"
#include <QTemporaryDir>
#include <memory>

namespace muffin {

// Stage the verified .app on the installation volume before exchanging bundles.
class MacUpdate {
public:
  static bool verifySignature(const QByteArray& payload, const QByteArray& signature, const QByteArray& publicKey);
  static QString installedBundle();
  static bool anotherProcessRunning(const QString& bundle);
  static std::shared_ptr<MacUpdate> prepare(const QString& bundle, const QString& archive,
                                            const UpdatePackage& package);
  bool installAndRelaunch();

private:
  static bool applyDelta(const QString& bundle, const QString& patch, const QString& destination,
                         const UpdatePackage& package);
  explicit MacUpdate(const QString& bundle);
  QString bundle_;
  QTemporaryDir staging_;
};
} // namespace muffin

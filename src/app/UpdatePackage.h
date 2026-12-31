#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QUrl>
#include <optional>

namespace muffin {

enum class UpdateTarget { Windows, MacOS, ReleasePage };

struct UpdateRelease {
  QString version;
  QUrl page;
  QUrl installer;
  QUrl manifest;
  qint64 size = 0;
  UpdateTarget target = UpdateTarget::Windows;
};

struct UpdateDelta {
  static constexpr qint64 maxSize = 64 * 1024 * 1024;
  QString fromVersion;
  QString fileName;
  qint64 size = 0;
  QByteArray sha256;
};

struct UpdatePackage {
  QString version;
  QString architecture;
  QString fileName;
  qint64 size = 0;
  QByteArray sha256;
  std::optional<UpdateDelta> delta = std::nullopt;

  static QString architectureName();
  static std::optional<UpdateRelease> release(const QJsonObject& json, const QString& architecture,
                                              UpdateTarget target = UpdateTarget::Windows);
  // Verify the exact signed bytes before interpreting any installation metadata.
  static std::optional<UpdatePackage> verify(const QByteArray& envelope, const UpdateRelease& release,
                                             const QString& architecture, const QByteArray& publicKey = {});
  static QByteArray trustedPublicKey();
};

} // namespace muffin

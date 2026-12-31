#include "app/UpdatePackage.h"
#include "UpdateTrust.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
#include <QVersionNumber>

#ifdef Q_OS_WIN
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#elif defined(Q_OS_MACOS)
#include "app/MacUpdate.h"
#endif

namespace {
constexpr qint64 kMaxInstallerSize = 1024LL * 1024 * 1024;

bool validVersion(const QString& version) {
  static const QRegularExpression pattern(QStringLiteral("^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\z"));
  return version.size() <= 32 && pattern.match(version).hasMatch();
}

bool releaseUrl(const QUrl& url, const QString& host, const QString& path) {
  return url.scheme() == QStringLiteral("https") && url.host() == host && url.port(-1) == -1 &&
         url.userInfo().isEmpty() && url.query().isEmpty() && url.fragment().isEmpty() && url.path() == path;
}

QString packageStem(muffin::UpdateTarget target, const QString& version, const QString& architecture) {
  if (target == muffin::UpdateTarget::MacOS)
    return QStringLiteral("Muffin-v%1-macos-%2").arg(version, architecture);
  return QStringLiteral("Muffin-Setup-%1-windows-%2").arg(version, architecture);
}

QString packageSuffix(muffin::UpdateTarget target) {
  return target == muffin::UpdateTarget::MacOS ? QStringLiteral(".tar.gz") : QStringLiteral(".exe");
}

std::optional<muffin::UpdateDelta> selectMacDelta(const QJsonObject& metadata, const muffin::UpdatePackage& package) {
  // Only older manifests without a list use the single-delta field.
  const auto list = metadata.value(QStringLiteral("deltas"));
  auto candidates = list.toArray();
  if (list.isUndefined() && metadata.contains(QStringLiteral("delta")))
    candidates.append(metadata.value(QStringLiteral("delta")));
  const auto target = QVersionNumber::fromString(package.version);
  if (candidates.isEmpty() || candidates.size() > 5 || target.segmentCount() != 3)
    return std::nullopt;

  const auto stem = packageStem(muffin::UpdateTarget::MacOS, package.version, package.architecture);
  QSet<QString> versions;
  std::optional<muffin::UpdateDelta> selected;
  for (const auto& value : candidates) {
    const auto object = value.toObject();
    const auto from = object.value(QStringLiteral("fromVersion")).toString();
    const auto source = QVersionNumber::fromString(from);
    const auto name = object.value(QStringLiteral("fileName")).toString();
    const auto size = object.value(QStringLiteral("size")).toInteger();
    const auto digest = object.value(QStringLiteral("sha256")).toString().toLatin1();
    const auto hash = QByteArray::fromHex(digest);
    if (!validVersion(from) || source.segmentCount() != 3 || source >= target || versions.contains(from) ||
        name != stem + QStringLiteral("-from-v%1.delta").arg(from) || size <= 0 || size > package.size * 7 / 10 ||
        size > muffin::UpdateDelta::maxSize || hash.size() != 32 || hash.toHex() != digest)
      return std::nullopt;
    versions.insert(from);
    if (from == QCoreApplication::applicationVersion())
      selected = muffin::UpdateDelta{from, name, size, hash};
  }
  return selected;
}

bool verifySignature(const QByteArray& payload, const QByteArray& signature, const QByteArray& publicKey) {
#ifdef Q_OS_WIN
  if (publicKey.size() != 72 || signature.size() != 64)
    return false;
  BCRYPT_ALG_HANDLE algorithm = nullptr;
  if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) < 0)
    return false;
  BCRYPT_KEY_HANDLE key = nullptr;
  const auto imported = BCryptImportKeyPair(algorithm, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key,
                                            reinterpret_cast<PUCHAR>(const_cast<char*>(publicKey.constData())),
                                            ULONG(publicKey.size()), 0);
  bool valid = false;
  if (imported >= 0) {
    const auto digest = QCryptographicHash::hash(payload, QCryptographicHash::Sha256);
    valid = BCryptVerifySignature(
                key, nullptr, reinterpret_cast<PUCHAR>(const_cast<char*>(digest.constData())), ULONG(digest.size()),
                reinterpret_cast<PUCHAR>(const_cast<char*>(signature.constData())), ULONG(signature.size()), 0) >= 0;
    BCryptDestroyKey(key);
  }
  BCryptCloseAlgorithmProvider(algorithm, 0);
  return valid;
#elif defined(Q_OS_MACOS)
  return muffin::MacUpdate::verifySignature(payload, signature, publicKey);
#else
  Q_UNUSED(payload);
  Q_UNUSED(signature);
  Q_UNUSED(publicKey);
  return false;
#endif
}
} // namespace

QString muffin::UpdatePackage::architectureName() {
#if defined(Q_PROCESSOR_ARM_64)
  return QStringLiteral("arm64");
#elif defined(Q_PROCESSOR_X86_64)
  return QStringLiteral("x64");
#else
  return {};
#endif
}

QByteArray muffin::UpdatePackage::trustedPublicKey() {
  return QByteArray::fromHex(MUFFIN_UPDATE_PUBLIC_KEY_HEX);
}

std::optional<muffin::UpdateRelease> muffin::UpdatePackage::release(const QJsonObject& json,
                                                                    const QString& architecture, UpdateTarget target) {
  const QString tag = json.value(QStringLiteral("tag_name")).toString();
  const QString prefixTag = QStringLiteral("personal-v");
  const QString version = tag.startsWith(prefixTag) ? tag.mid(prefixTag.size()) : QString();
  if (!validVersion(version) || json.value(QStringLiteral("draft")).toBool() ||
      json.value(QStringLiteral("prerelease")).toBool() ||
      (architecture != QStringLiteral("x64") && architecture != QStringLiteral("arm64")))
    return std::nullopt;
  UpdateRelease result;
  result.version = version;
  result.page = QUrl(json.value(QStringLiteral("html_url")).toString());
  const QString host = QStringLiteral("github.com");
  const QString repository = QStringLiteral("/hinextxx/Muffin/releases/");
  const auto assets = json.value(QStringLiteral("assets")).toArray();
  if (!releaseUrl(result.page, host, repository + QStringLiteral("tag/") + tag) || assets.isEmpty())
    return std::nullopt;
  result.target = target;
  if (target == UpdateTarget::ReleasePage)
    return result;
  const auto stem = packageStem(target, version, architecture);
  const QString prefix = repository + QStringLiteral("download/%1/").arg(tag);
  const QString installerName = stem + packageSuffix(target);
  const QString manifestName = stem + QStringLiteral(".update.json");
  for (const auto& value : assets) {
    const auto asset = value.toObject();
    const QString name = asset.value(QStringLiteral("name")).toString();
    if (name != installerName && name != manifestName)
      continue;
    const QUrl url(asset.value(QStringLiteral("browser_download_url")).toString());
    if (!releaseUrl(url, host, prefix + name))
      return std::nullopt;
    if (name == installerName) {
      if (!result.installer.isEmpty())
        return std::nullopt;
      result.installer = url;
      result.size = asset.value(QStringLiteral("size")).toInteger();
    } else {
      if (!result.manifest.isEmpty())
        return std::nullopt;
      result.manifest = url;
    }
  }
  // Releases predating signed Mac archives can still be discovered, never installed.
  if (target == UpdateTarget::MacOS && result.manifest.isEmpty()) {
    result.target = UpdateTarget::ReleasePage;
    result.installer.clear();
    result.size = 0;
    return result;
  }
  if (result.installer.isEmpty() || result.manifest.isEmpty() || result.size <= 0 || result.size > kMaxInstallerSize)
    return std::nullopt;
  return result;
}

std::optional<muffin::UpdatePackage> muffin::UpdatePackage::verify(const QByteArray& envelope,
                                                                   const UpdateRelease& release,
                                                                   const QString& architecture,
                                                                   const QByteArray& publicKey) {
  if (release.target == UpdateTarget::ReleasePage || envelope.size() > 16384)
    return std::nullopt;
  const auto object = QJsonDocument::fromJson(envelope).object();
  const auto payload = QByteArray::fromBase64Encoding(object.value(QStringLiteral("payload")).toString().toLatin1(),
                                                      QByteArray::AbortOnBase64DecodingErrors);
  const auto signature = QByteArray::fromBase64Encoding(object.value(QStringLiteral("signature")).toString().toLatin1(),
                                                        QByteArray::AbortOnBase64DecodingErrors);
  if (!payload || !signature ||
      !verifySignature(payload.decoded, signature.decoded, publicKey.isEmpty() ? trustedPublicKey() : publicKey))
    return std::nullopt;
  const auto metadata = QJsonDocument::fromJson(payload.decoded).object();
  UpdatePackage result;
  result.version = metadata.value(QStringLiteral("version")).toString();
  result.architecture = metadata.value(QStringLiteral("architecture")).toString();
  result.fileName = metadata.value(QStringLiteral("fileName")).toString();
  result.size = metadata.value(QStringLiteral("size")).toInteger();
  const QByteArray hash = metadata.value(QStringLiteral("sha256")).toString().toLatin1();
  result.sha256 = QByteArray::fromHex(hash);
  if (metadata.value(QStringLiteral("schema")).toInt() != 1 || !validVersion(result.version) ||
      result.version != release.version || result.architecture != architecture || result.size != release.size ||
      result.size <= 0 || result.size > kMaxInstallerSize || hash.size() != 64 || result.sha256.toHex() != hash ||
      result.fileName != packageStem(release.target, result.version, architecture) + packageSuffix(release.target))
    return std::nullopt;
  // A delta is optional. Keep the verified full package for older installations and retries.
  if (release.target == UpdateTarget::MacOS)
    result.delta = selectMacDelta(metadata, result);
  return result;
}

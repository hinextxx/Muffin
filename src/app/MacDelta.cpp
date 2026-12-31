#include "app/MacUpdate.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QtEndian>
#include <sys/stat.h>
#include <zstd.h>

namespace {
constexpr qint64 maxFile = 128 * 1024 * 1024;

QByteArray digest(QByteArrayView bytes) {
  return QCryptographicHash::hash(bytes, QCryptographicHash::Sha256);
}

bool restoreFile(const QJsonObject& record, const QString& source, const QString& destination, QByteArrayView frame,
                 qint64 size, ZSTD_DCtx* context) {
  const auto path = record.value(QStringLiteral("path")).toString();
  static const QRegularExpression allowed(QStringLiteral(R"(\AContents/(?:[a-zA-Z0-9_@.+ -]+/)*[a-zA-Z0-9_@.+ -]+\z)"));
  const auto mode = record.value(QStringLiteral("mode")).toInt(-1);
  if (!allowed.match(path).hasMatch() || QDir::cleanPath(path) != path || (mode & ~0775) || !(mode & 0400))
    return false;

  QByteArray base;
  const auto baseHash = record.value(QStringLiteral("baseSha256"));
  const auto expected = record.value(QStringLiteral("sha256")).toString().toLatin1();
  if (!baseHash.isUndefined()) {
    const QFileInfo info(source + '/' + path);
    QFile input(info.filePath());
    if (!info.isFile() || info.canonicalFilePath() != info.filePath() || info.size() > maxFile ||
        !input.open(QIODevice::ReadOnly))
      return false;
    base = input.read(info.size() + 1);
    if (base.size() != info.size() || input.error() != QFile::NoError ||
        digest(base).toHex() != baseHash.toString().toLatin1())
      return false;
  }

  QByteArray bytes;
  if (frame.isEmpty()) {
    if (baseHash.isUndefined() || base.size() != size || baseHash.toString().toLatin1() != expected)
      return false;
    bytes = base;
  } else {
    // Each zstd frame refers only to the corresponding verified file from the installed app.
    if (ZSTD_isError(ZSTD_DCtx_refPrefix(context, base.constData(), base.size())))
      return false;
    bytes.resize(size);
    const auto written = ZSTD_decompressDCtx(context, bytes.data(), bytes.size(), frame.data(), frame.size());
    if (ZSTD_isError(written) || written != size_t(size) || digest(bytes).toHex() != expected)
      return false;
  }

  // Only create files in the new, private tree. Never modify or hard-link installed files.
  QFile output(destination + '/' + path);
  return QDir().mkpath(QFileInfo(output).absolutePath()) && output.open(QIODevice::WriteOnly | QIODevice::NewOnly) &&
         output.write(bytes) == size && output.flush() && fchmod(output.handle(), mode) == 0;
}
} // namespace

bool muffin::MacUpdate::applyDelta(const QString& bundle, const QString& patch, const QString& destination,
                                   const UpdatePackage& package) {
  const auto& delta = *package.delta;
  QFile file(patch);
  if (delta.fromVersion != QCoreApplication::applicationVersion() || delta.size < 12 ||
      delta.size > UpdateDelta::maxSize || !file.open(QIODevice::ReadOnly) || file.size() != delta.size)
    return false;

  // scripts/macos_delta.py writes magic, big-endian JSON length, target file inventory, then frames.
  const auto bytes = file.read(delta.size + 1);
  if (bytes.size() != delta.size || digest(bytes) != delta.sha256 || !bytes.startsWith("MFDLT01\n"))
    return false;
  const auto length = qFromBigEndian<quint32>(bytes.constData() + 8);
  if (length > 1024 * 1024 || length > bytes.size() - 12)
    return false;
  const auto header = QJsonDocument::fromJson(bytes.mid(12, length)).object();
  const auto files = header.value(QStringLiteral("files")).toArray();
  const QString source = QDir(bundle).canonicalPath();
  if (source.isEmpty() || header.value(QStringLiteral("fromVersion")).toString() != delta.fromVersion ||
      header.value(QStringLiteral("version")).toString() != package.version || files.isEmpty() || files.size() > 4096 ||
      !QDir().mkdir(destination))
    return false;

  std::unique_ptr<ZSTD_DCtx, decltype(&ZSTD_freeDCtx)> context(ZSTD_createDCtx(), ZSTD_freeDCtx);
  if (!context)
    return false;
  auto remaining = QByteArrayView(bytes).sliced(12 + length);
  qint64 total = 0;
  for (const auto& item : files) {
    const auto record = item.toObject();
    const auto size = record.value(QStringLiteral("size")).toInteger(-1);
    const auto count = record.value(QStringLiteral("patchSize")).toInteger(-1);
    if (size < 0 || size > maxFile || total + size > 1024 * 1024 * 1024 || count < 0 || count > remaining.size() ||
        !restoreFile(record, source, destination, remaining.first(count), size, context.get()))
      return false;
    remaining = remaining.sliced(count);
    total += size;
  }
  return remaining.isEmpty();
}

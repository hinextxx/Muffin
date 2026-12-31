# Muffin 个人版

`hinextxx/Muffin` 的默认分支是 `personal`。开发、打包和发布都以它为准。`main` 只跟踪 [上游 main](https://github.com/jstzwj/Muffin/tree/main)。给上游贡献代码时，从最新的 `upstream/main` 新建独立分支，避免带入个人版配置。

## 同步上游

[Sync upstream](https://github.com/hinextxx/Muffin/actions/workflows/sync-upstream.yml) 每天计划在北京时间 04:17 运行。需要立即同步时，在 `personal` 上点 **Run workflow**。

1. 工作流检查历史，只允许快进更新本仓库的 `main`。历史分叉时会停止。
2. `main` 有未合入的提交时，工作流会创建或复用一条 `main → personal` 的 PR。工作流不会批准或合并 PR。
3. 审核代码和检查结果，尤其是工作流、更新地址、公钥和安装脚本。使用 **Create a merge commit** 保留上游历史，合并后保留 `main`。如有冲突，在基于 `personal` 的临时分支合入 `main` 并解决冲突，避免把个人版提交写进镜像分支。

同步完成后，在本机的 `personal` 分支运行 `git pull --ff-only origin personal`。本地跟踪上游可用 `git fetch upstream main`。如果 Actions 无法同步涉及工作流文件的提交，可在本地核对 `origin/main` 是 `upstream/main` 的祖先后，用有工作流写权限的账号执行 `git push origin refs/remotes/upstream/main:refs/heads/main`，再手动运行同步工作流。不要强推。

## 构建和下载

推送到 `personal` 会触发 [Personal builds](https://github.com/hinextxx/Muffin/actions/workflows/release.yml)。手动运行可选择单个平台或全部平台。在运行详情的 **Artifacts** 下载对应的预览包，保留 7 天。测试失败时仍可能上传用于排查的包，选用前请确认任务成功。

| 平台 | 产物 |
| --- | --- |
| Windows x64 / ARM64 | 每种架构提供 EXE、MSI 和便携 ZIP |
| macOS ARM64 | DMG、应用内更新用的 tar.gz，正式发布时还可能提供 .delta |
| Linux x64 | tar.gz |

个人版沿用 Muffin 的应用标识、设置和安装位置，安装可能覆盖已有版本。首次安装请手动下载。应用内更新只查询本仓库的正式发布。首次发布前检查更新可能提示连接失败。Windows 安装版和 Apple 芯片 Mac 的可写安装目录支持签名更新，其他平台通过发布页下载。

## macOS 增量更新

支持增量更新的客户端可以从最近 5 个个人正式版中的任一版本直接升级到最新版。客户端只下载与当前版本精确匹配的一个 `.delta`，无需安装中间版本。超出范围或没有匹配的差分包时，直接下载最新版完整包。已发布的 0.7.2102 及更早版本首次升级仍需下载完整包。DMG 用于手动安装。

发布任务按版本号从高到低选择最近 5 个不同的旧版 `personal-vX.Y.Z`，排除草稿和预发布。每个旧版的完整包单独验签，再与同一目标版本逐文件生成 zstd 差分并还原核对。差分包超过完整包的 70% 或超过 64 MiB 时跳过。某一版下载、验签或生成失败只跳过该版。所有可用差分包的文件名、起始版本、大小和 SHA-256 与完整包信息一起签名。

客户端在安装目录旁重建新应用，校验旧文件和新文件的摘要，再执行与完整更新相同的代码签名检查和启动测试。差分下载、校验或还原失败后，会自动尝试一次完整包，下载完成后再次等待用户确认重启。取消下载不会触发回退。增量更新节省网络流量，仍需为完整的新应用预留磁盘空间。

## 发布

1. 更新根目录的 `personal-version.txt`。使用递增的三段版本号，末段建议用上游补丁号乘以 100 再加个人修订号。例如上游 `0.7.21` 的第 1 个个人版为 `0.7.2101`。三段上限分别为 255、255、65535。
2. 在 `personal` 上提交并推送，检查四个平台的构建结果。普通推送和手动运行只生成预览包。
3. 确认要公开发布后，将形如 `personal-v0.7.2101` 的标签推送到本仓库。标签必须与该提交的版本一致，且提交已合入 `personal`。发布流程会重新构建并测试全部平台。
4. 四个平台都通过后，发布任务检查版本和九个包，为两个 Windows 安装程序和 macOS 更新包生成签名清单并验签，生成 `muffin-update.json` 和 `SHA256SUMS`。全部上传完成后，才将草稿公开为最新版本。上传中断时，先检查 Releases 中的草稿。

发布私钥由 `personal-release` 环境提供，仅允许 `personal-v*` 标签使用。只有签名步骤读取该密钥。仓库只保存个人版公钥 `resources/personal-update-public-key.txt`。更新清单签名与 Apple 公证、Windows Authenticode 代码签名各自独立。常规构建无需私钥。

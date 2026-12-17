# Solo fork 说明

本仓库是上游 [labazhou2024/chatlog-keeper](https://github.com/labazhou2024/chatlog-keeper) 的最小自有 fork，用于给 Solo 微信本地消息镜像的 `directory` 输出补充微信联系人头像字段 `avatar_url`。上游 v1.0.0/main 从未输出该字段。

## 当前补丁

- 上游基线：`41a2e54`（上游 v1.0.0 + 两次隐私检查修复）
- 分支：`solo/avatar-url`
- 版本号：`1.0.2`（fork 版本号，与发布 tag 对齐）
- 改动文件：
  - `chatlog_keeper/wechat_contacts.py`：独立查询可选 `small_head_url`/`big_head_url`，优先小图、缺值回退大图，不截断 URL；旧 `contact.db` 缺头像列仍可载入基本身份字段
  - `chatlog_keeper/wechat_db.py`：`read_conversation_directory` 仅对 `direct` 且非空头像输出 `avatar_url`
  - `chatlog_keeper/cli.py`：`_directory_wechat` 透传非空 `avatar_url`；新增 `prepare-key --source wechat --data-root <dir>` 单进程只读扫描、校验并写入既有 key 缓存
  - `chatlog_keeper/wechat_key_scan.py`：纯标准库 Windows 只读内存扫描器（`ReadProcessMemory`/`VirtualQueryEx`，无第三方依赖、不写微信内存、不输出密钥）
  - `tests/test_cli_directory.py`、`tests/test_cli_prepare_key.py`：头像字段测试与单进程 `prepare-key` 脱敏/失败路径测试
- 其余协议、CLI 行为与上游保持一致；扩展侧仍按域名白名单过滤并转为 HTTPS。
- `prepare-key` 失败只返回机器可读短码（如 `no_weixin_process`/`weixin_access_denied`/`no_oracle_db`/`no_key_candidate`），不回显密钥、路径或数据库内容。

## 发布与构建

- Windows 发布页：<https://github.com/qiuchengw/chatlog-keeper/releases>
- 发布资产：`chatlog-keeper.exe` 与 `chatlog-keeper.exe.sha256`
- 构建环境：Python 3.11.15、PyInstaller 6.20.0（与上游发布环境一致）
- 构建命令：

  ```bash
  python -m PyInstaller packaging/chatlog_keeper.spec --noconfirm --clean --distpath dist_exe
  ```

- 定向测试：`python -m pytest -q tests/test_cli_directory.py tests/test_cli_prepare_key.py tests/test_cli_set_key.py`
- 真机单进程取钥：`chatlog-keeper.exe prepare-key --source wechat --data-root <xwechat_files>`（保持微信登录运行；无需宿主 Python）

## 同步上游

- `origin`：`git@github.com:qiuchengw/chatlog-keeper.git`（本 fork）
- `upstream`：`https://github.com/labazhou2024/chatlog-keeper.git`（上游）
- 上游更新后：将本补丁重放到上游新 tag，重跑定向测试、重建 exe、更新发布页与 SHA256。
- 若上游合并该补丁并发布包含 `avatar_url` 的官方版本，可切回官方发行物并归档本 fork。

## 许可

沿用上游 MIT License（见 [LICENSE](LICENSE)）。

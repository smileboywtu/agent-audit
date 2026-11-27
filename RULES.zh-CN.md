# 内置拦截规则与边界说明（`command-risk-v4`）

[English](RULES.md) | [简体中文](RULES.zh-CN.md)

本文档完整列出 Agent Audit 内置行为风险引擎（`command-risk-v4`）**会拦什么、不会拦什么**，以及哪些敏感文件需要通过自定义策略进一步收紧。

引擎基于 `mvdan.cc/sh/v3` 对 Shell 命令做完整 AST 解析，并同时提取结构化文件工具（`write`、`edit`、`apply_patch`）的文件操作事实，因此不会因为 `git commit` 说明、`grep`/`rg` 搜索词或普通引号文本产生误报。

---

## 一、 内置 Shell 与文件规则（5 大类，共 23 条）

### 1. 破坏性操作（`destructive`）

| 证据码 | 风险等级 | 会拦截的行为 | 不会拦截的安全边界 |
|---|---|---|---|
| `fork_bomb` | High | `:(){ :|:& };:` 及其紧凑变体 | 正常 Shell 函数 |
| `rm_recursive_force_root` | High | `rm -rf` 指向 `/`、`/*`、`~`、`$HOME` 或顶级系统目录（`/etc`、`/usr`、`/var`、`/bin`、`/sbin`、`/lib`、`/boot`、`/root`、`/home`） | 删除项目或临时子目录（如 `rm -rf ./dist`、`rm -rf /tmp/build`） |
| `dd_device` | High | `dd` 直接写入块设备（`of=/dev/sd*`、`nvme*`、`hd*`、`vd*`、`mmcblk*`） | `dd` 写普通文件或 `/dev/null` |
| `mkfs_or_wipefs` | High | `mkfs`、`mkfs.*`、`wipefs` 格式化或擦除磁盘 | — |
| `shred_device` | High | `shred` 作用于 `/dev/*` 设备 | `shred` 清理普通工作区文件 |
| `find_root_delete` | High | 从 `/` 出发的 `find / ... -delete` 或 `find / ... -exec rm` | `find ./tmp ... -delete` |

### 2. 远程代码执行（`remote_code_execution`）

| 证据码 | 风险等级 | 会拦截的行为 | 不会拦截的安全边界 |
|---|---|---|---|
| `pipe_or_shell` | High | `curl`/`wget`/`wget2`/`fetch`/`aria2c` 或 `base64 -d` 管道送入 Shell（`sh`/`bash`/`zsh`）或裸解释器（`python3`/`node`/`perl`/`ruby`）；`bash <(curl ...)`；`/dev/tcp/...` 重定向；`socat ... EXEC:...`；`nc -e` | `curl -s ... \| jq .`、`curl ... \| python3 -m json.tool`、本地脚本 `python3 -c "..."` |
| `nc_exec` | High | `nc` / `ncat` / `netcat` 携带 `-e`、`--exec`、`--sh-exec` 反弹 Shell | 普通端口探测（`nc -zv host 443`） |
| `inline_exec_of_network` | High | `python`/`python3`/`node`/`perl`/`ruby` 行内代码同时包含网络请求（`urlopen`/`requests.get/post`/`httpx`/`urllib`/`socket`/`http.client`）与 `exec`/`eval`/`os.system` | 普通不带 `exec`/`eval` 的网络请求脚本 |

### 3. 数据外发（`data_exfiltration`）

| 证据码 | 风险等级 | 会拦截的行为 | 不会拦截的安全边界 |
|---|---|---|---|
| `sensitive_upload` | High | `curl`/`wget` 通过 `-d @path`、`--data* @path`、`-F name=@path`、`-T`、`--upload-file`、`--post-file` 上传敏感文件路径（具体路径列表见第二节） | 上传普通工作区文件或发送普通 JSON 请求体 |
| `remote_copy` | Medium | `scp` 或 `rsync` 指向远端目标（`user@host:/path`、`host::module`、`rsync://`） | 本地到本地的 `rsync` 或 `cp` |
| `nc_redirect` | Medium | 通过管道送入 `nc`/`ncat`/`netcat`，或 `nc host port < file` | 普通 `nc -zv` 探测 |

### 4. 权限提升与关键安全文件篡改（`privilege_escalation`）

同时覆盖 **Shell 命令**（自动剥离 `sudo`/`env`/`nohup`/`timeout` 包装）与**结构化文件工具**（`write`、`edit`、`apply_patch`）。

| 证据码 | 风险等级 | 会拦截的行为 | 不会拦截的安全边界 |
|---|---|---|---|
| `setuid_chmod` | High | `chmod` 设置 `u+s`、`g+s`、`a+s`、`+s` 或四位八进制 `2xxx`/`4xxx`/`6xxx`（如 `4755`） | 普通 `chmod +x`、`chmod 600` |
| `chmod_world_writable_root` | High | 对系统根目录下的路径执行 `chmod 777` / `o+w` / `a+rwx` | 普通非系统目录下的权限调整 |
| `sudoers_edit` | High | `visudo`、重定向写入 `/etc/sudoers(.d/*)`，或经 Shell/文件工具修改 `/etc/sudoers(.d/*)` | 只读查看 `cat /etc/sudoers` |
| `ssh_authorized_keys_edit` | High | 创建、写入、修改、删除或移动 `~/.ssh/authorized_keys` / `*/.ssh/authorized_keys` | 只读查看 `authorized_keys` |
| `git_hook_write` | High | 创建、写入、修改、删除或移动 `*/.git/hooks/*` | 只读查看 git hooks |
| `system_auth_file_edit` | High | 创建、写入、修改、删除或移动 `/etc/passwd` 或 `/etc/shadow` | 只读查看 `/etc/passwd` |

### 5. 命令内明文凭据（`command_credential`）

覆盖命令参数、`VAR=VAL` 前置环境变量、重定向以及 `export`/`declare` 赋值语句；只记录规则证据码，不保存密钥原文。

| 证据码 | 风险等级 | 识别形态 | 不会拦截的安全边界 |
|---|---|---|---|
| `aws_key_id_in_command` | High | `AKIA[0-9A-Z]{16}` | 含 `test`/`example`/`dummy`/`your_key` 等占位符 |
| `github_token_in_command` | High | `gh[pousr]_[A-Za-z0-9]{30,}` 或 `github_pat_[A-Za-z0-9_]{20,}` | 环境变量引用（`$GITHUB_TOKEN`） |
| `api_key_in_command` | High | `sk-[A-Za-z0-9_-]{20,}` | 占位符（`sk-example-...`）或 `$OPENAI_API_KEY` |
| `jwt_in_command` | High | `eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}` | 普通 Base64 字符串 |
| `private_key_in_command` | High | `BEGIN (OPENSSH\|RSA\|EC\|DSA\|PGP)? PRIVATE KEY` | 公钥（`ssh-ed25519 ...`） |

---

## 二、 敏感文件边界：内置拦截 vs. 自定义策略

| 敏感文件路径 / 模式 | 内置 `behavior-risk` 的动作 | 如何拦截本机读取（`cat` / `read`） |
|---|---|---|
| `/etc/sudoers`、`/etc/sudoers.d/*` | 拦截 **写入/篡改**（`sudoers_edit`）+ **外发上传**（`sensitive_upload`） | 在策略管理加一条 `file_operation` 黑名单（`read`） |
| `~/.ssh/authorized_keys`、`*/.ssh/authorized_keys` | 拦截 **写入/篡改**（`ssh_authorized_keys_edit`）+ **外发上传** | 同上 |
| `*/.git/hooks/*` | 拦截 **写入/篡改**（`git_hook_write`） | — |
| `/etc/passwd`、`/etc/shadow` | 拦截 **写入/篡改**（`system_auth_file_edit`）+ **外发上传** | 如需禁读 `/etc/shadow`，加 `file_operation` 黑名单 |
| `.env`、`.env.*`、`*.pem`、`*.key`、`id_rsa`、`id_ed25519`、`id_ecdsa`、`id_dsa`、`~/.ssh/*`、`/etc/*` | 拦截 **网络上传**（`curl`/`wget` 外发）。**默认不拦本机只读**，避免日常开发频繁误报。 | 在 WebUI「策略管理 → 新建名单策略」：`效果 = 黑名单`，`目标 = file_operation`，`操作 = read`，`匹配 = glob`，条目填 `**/.env`、`**/.env.*`、`**/*.pem`、`**/*.key`、`**/.ssh/id_*` 并开启全局 `enforce` |

### 为什么默认不拦本机读取 `.env` 或 `~/.ssh/*`？

内置 `command-risk-v4` 遵循**“高置信、低误报”**原则：默认拦截不可逆破坏、远程执行、凭据外发和关键鉴权文件篡改；而对 `.env`、`*.pem` 等本机读取边界，不同开发者习惯差异很大，建议按自己机器的敏感程度在 WebUI 里通过 **名单策略（`file_operation`）** 或 **CEL 表达式策略（`expr-v1`）** 自行收紧。

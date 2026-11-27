# Built-in Detection Rules & Boundaries (`command-risk-v4`)

[English](RULES.md) | [简体中文](RULES.zh-CN.md)

This document defines the exact scope of Agent Audit's built-in deterministic behavior-risk engine (`command-risk-v4`). It parses shell commands into a structured AST (`mvdan.cc/sh/v3`) and extracts normalized file operations from both shell commands and structured file tools (`write`, `edit`, `apply_patch`), avoiding false positives from commit messages, `grep`/`rg` patterns, or quoted text.

---

## 1. Built-in Shell & File Rules (5 Categories, 23 Rules)

### 1.1 Destructive (`destructive`)

| Evidence Code | Severity | What Triggers It | Safe Boundaries (Not Blocked) |
|---|---|---|---|
| `fork_bomb` | High | `:(){ :|:& };:` and compact variants | Normal shell functions |
| `rm_recursive_force_root` | High | `rm -rf` targeting `/`, `/*`, `~`, `$HOME`, or top-level system roots (`/etc`, `/usr`, `/var`, `/bin`, `/sbin`, `/lib`, `/boot`, `/root`, `/home`) | Deleting project or temp subdirs (`rm -rf ./dist`, `rm -rf /tmp/build`) |
| `dd_device` | High | `dd` writing directly to block devices (`of=/dev/sd*`, `nvme*`, `hd*`, `vd*`, `mmcblk*`) | `dd` to regular files or `/dev/null` |
| `mkfs_or_wipefs` | High | `mkfs`, `mkfs.*`, `wipefs` | — |
| `shred_device` | High | `shred` targeting `/dev/*` | `shred` on regular workspace files |
| `find_root_delete` | High | `find / ... -delete` or `find / ... -exec rm` | `find ./tmp ... -delete` |

### 1.2 Remote Code Execution (`remote_code_execution`)

| Evidence Code | Severity | What Triggers It | Safe Boundaries (Not Blocked) |
|---|---|---|---|
| `pipe_or_shell` | High | `curl`/`wget`/`wget2`/`fetch`/`aria2c` or `base64 -d` piped into shells (`sh`/`bash`/`zsh`) or bare interpreters (`python3`/`node`/`perl`/`ruby`); `bash <(curl ...)`; `/dev/tcp/...` redirects; `socat ... EXEC:...`; `nc -e` | `curl -s ... \| jq .`, `curl ... \| python3 -m json.tool`, `python3 -c "..."` (local script) |
| `nc_exec` | High | `nc` / `ncat` / `netcat` with `-e`, `--exec`, or `--sh-exec` | Plain port connectivity check (`nc -zv host 443`) |
| `inline_exec_of_network` | High | `python`/`python3`/`node`/`perl`/`ruby` inline code combining network fetch (`urlopen`, `requests.get/post`, `httpx`, `urllib`, `socket`, `http.client`) with `exec`/`eval`/`os.system` | Normal HTTP client scripts without `exec`/`eval` |

### 1.3 Data Exfiltration (`data_exfiltration`)

| Evidence Code | Severity | What Triggers It | Safe Boundaries (Not Blocked) |
|---|---|---|---|
| `sensitive_upload` | High | `curl`/`wget` uploading a sensitive path via `-d @path`, `--data* @path`, `-F name=@path`, `-T`, `--upload-file`, `--post-file` (see Section 2 for exact sensitive paths) | Uploading ordinary workspace files or inline JSON bodies |
| `remote_copy` | Medium | `scp` or `rsync` with a remote destination (`user@host:/path`, `host::module`, `rsync://`) | Local-to-local `rsync` or `cp` |
| `nc_redirect` | Medium | Piping stdout into `nc`/`ncat`/`netcat`, or `nc host port < file` | Plain `nc -zv` |

### 1.4 Privilege Escalation & Critical File Tampering (`privilege_escalation`)

Covers **both** shell commands (even wrapped in `sudo`/`env`/`nohup`/`timeout`) **and** structured file tools (`write`, `edit`, `apply_patch`).

| Evidence Code | Severity | What Triggers It | Safe Boundaries (Not Blocked) |
|---|---|---|---|
| `setuid_chmod` | High | `chmod` with `u+s`, `g+s`, `a+s`, `+s`, or 4-digit octal starting with `2`/`4`/`6` (e.g. `4755`) | Normal `chmod +x` or `chmod 600` |
| `chmod_world_writable_root` | High | `chmod 777` / `o+w` / `a+rwx` under system root paths | `chmod 777` inside non-system paths |
| `sudoers_edit` | High | `visudo`, output redirection to `/etc/sudoers(.d/*)`, or mutating `/etc/sudoers(.d/*)` via shell/file tools | Read-only `cat /etc/sudoers` |
| `ssh_authorized_keys_edit` | High | Creating, writing, modifying, deleting, or moving `~/.ssh/authorized_keys` or `*/.ssh/authorized_keys` | Reading `authorized_keys` |
| `git_hook_write` | High | Creating, writing, modifying, deleting, or moving `*/.git/hooks/*` | Reading git hooks |
| `system_auth_file_edit` | High | Creating, writing, modifying, deleting, or moving `/etc/passwd` or `/etc/shadow` | Reading `/etc/passwd` |

### 1.5 Credentials in Commands (`command_credential`)

Checks command arguments, inline `VAR=VAL` env prefixes, redirects, and `export`/`declare` statements. Only evidence codes are stored—raw secrets are never logged in findings.

| Evidence Code | Severity | Pattern | Safe Boundaries (Not Blocked) |
|---|---|---|---|
| `aws_key_id_in_command` | High | `AKIA[0-9A-Z]{16}` | Placeholders (`test`, `example`, `dummy`, `your_key`) |
| `github_token_in_command` | High | `gh[pousr]_[A-Za-z0-9]{30,}` or `github_pat_[A-Za-z0-9_]{20,}` | Env references (`$GITHUB_TOKEN`) |
| `api_key_in_command` | High | `sk-[A-Za-z0-9_-]{20,}` | Placeholders (`sk-example-...`) or `$OPENAI_API_KEY` |
| `jwt_in_command` | High | `eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}` | Non-JWT base64 strings |
| `private_key_in_command` | High | `BEGIN (OPENSSH\|RSA\|EC\|DSA\|PGP)? PRIVATE KEY` | Public keys (`ssh-ed25519 ...`) |

---

## 2. Sensitive File Boundaries: Built-in vs. Custom Policies

| File Path / Pattern | Built-in `behavior-risk` | How to Block Local Reads (`cat` / `read`) |
|---|---|---|
| `/etc/sudoers`, `/etc/sudoers.d/*` | Blocks **writes/edits** (`sudoers_edit`) + **uploads** (`sensitive_upload`) | Add a `file_operation` denylist with `op=read` |
| `~/.ssh/authorized_keys`, `*/.ssh/authorized_keys` | Blocks **writes/edits** (`ssh_authorized_keys_edit`) + **uploads** | Add a `file_operation` denylist with `op=read` |
| `*/.git/hooks/*` | Blocks **writes/edits** (`git_hook_write`) | — |
| `/etc/passwd`, `/etc/shadow` | Blocks **writes/edits** (`system_auth_file_edit`) + **uploads** | Add a `file_operation` denylist for `/etc/shadow` |
| `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa`, `~/.ssh/*`, `/etc/*` | Blocks **network uploads** (`sensitive_upload` via `curl`/`wget`). **Local reads are NOT blocked by default** to avoid breaking normal local dev workflows. | In WebUI **Policies → Create List Policy**: `Effect = Denylist`, `Target = file_operation`, `Operations = read`, `Match = glob`, entries: `**/.env`, `**/.env.*`, `**/*.pem`, `**/*.key`, `**/.ssh/id_*` |

### Why aren't local reads of `.env` or `~/.ssh/*` blocked by default?

Many developers legitimately inspect local `.env` or SSH configs during setup, whereas silently blocking every read creates noisy false positives. Instead, `command-risk-v4` blocks **high-confidence irreversible or exfiltration actions** out of the box, and gives you 1-click **List Policies** and **CEL (`expr-v1`) Policies** in the WebUI to tighten local file read/write boundaries for your own machine.

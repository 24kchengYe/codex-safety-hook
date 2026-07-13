# Codex Safety Hook

一个轻量、透明、跨 Windows/macOS 的 Codex `PreToolUse` 安全钩子。它在 shell 命令执行前识别高风险删除和磁盘操作，并通过 Codex 支持的 `deny` 机制把操作退回对话确认。

仓库不包含任何 Codex 会话、配置、日志、API Key、token 或 SSH 私钥。

## 保护范围

默认拦截：

- 递归、目录、通配符和批量删除；
- 常见包装壳命令中的删除，如 `bash -lc`、`sh -c`、`powershell -Command`、`cmd /c`；
- `find -delete`、`find -exec rm ...` 和 `xargs rm ...` 这类文件树删除入口；
- Python/Node 内联删除 API，以及 `os.system` / `subprocess` / `child_process` 这类间接执行删除；
- 用户目录、`.codex`、`.ssh`、`.git`、磁盘根目录与系统目录内的删除；
- `format`、`Format-Volume`、`diskutil eraseDisk`、`mkfs`、`dd` 等磁盘操作；
- `git reset --hard`、`git clean -fdx` 和 Docker prune；

默认放行：

- `Get-Process`、`Stop-Process`、`taskkill` 等进程管理；
- `Format-List`、`Format-Table`、`Get-Date -Format` 等 PowerShell 正常格式化；
- 明确的、非受保护位置的单文件删除；
- 使用 `rg`、`grep` 等搜索危险命令文本；
- 使用 `echo`、`printf`、`print` 等仅打印或记录危险命令文本。

钩子只保护由 Codex shell 工具发起的命令，不替代系统权限、备份或终端自身的安全措施。

## macOS 安装

Mac 已配置 GitHub SSH 时：

```zsh
git clone git@github.com:24kchengYe/codex-safety-hook.git
cd codex-safety-hook
python3 -m unittest discover -s tests -v
python3 install.py
```

安装器会：

1. 备份已有的 `~/.codex/hooks.json` 和同名 hook；
2. 安装脚本到 `~/.codex/hooks/destructive_command_guard.py`；
3. 只合并这一条 `PreToolUse`，保留其他 hooks；
4. 避免重复添加。

完成后重启 Codex；如界面提示，请在 `/hooks` 中检查并信任该 hook。

## Windows 安装

```powershell
git clone https://github.com/24kchengYe/codex-safety-hook.git
Set-Location codex-safety-hook
python -m unittest discover -s tests -v
python install.py
```

## 更新

```zsh
cd codex-safety-hook
git pull
python3 -m unittest discover -s tests -v
python3 install.py
```

Windows 将 `python3` 换成 `python`。

## 仅预览配置合并

```zsh
python3 install.py --dry-run
```

此命令不会写入 `~/.codex`。

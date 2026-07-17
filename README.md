# Codex Safety Hook

一个轻量、透明、跨 Windows/macOS 的 Codex `PreToolUse` 安全钩子。v2 在 shell 命令或 `apply_patch` 执行前做风险分层：低风险放行、中风险由本机原生弹窗一次性确认、高风险直接拒绝。

仓库不包含任何 Codex 会话、配置、日志、API Key、token 或 SSH 私钥。

这个项目主要解决“模型理解了任务，但在执行阶段误删文件”的问题。它不尝试判断模型是否可信，而是在真正执行工具调用前，按命令形态、目标路径和调用上下文增加一道本机护栏。

## 工作流程

```mermaid
flowchart TD
    A["Codex 发起 Bash 或 apply_patch"] --> B["PreToolUse 解析原始输入"]
    B --> C{"风险分层"}
    C -->|低风险| D["静默放行"]
    C -->|中风险| E{"绑定字段完整且输入可完整展示？"}
    E -->|否| F["拒绝：失败关闭"]
    E -->|是| G["Windows / macOS 原生确认框"]
    G -->|允许一次| H["原样返回当前 updatedInput"]
    G -->|拒绝或超时| F
    C -->|高风险| I["直接拒绝，不显示绕过按钮"]
```

## v2 风险分层

| 层级 | 行为 | 典型操作 |
|---|---|---|
| 低风险 | 直接放行 | 查询、格式化输出、普通进程管理、非删除型补丁，明确 `/tmp` 子路径清理 |
| 中风险 | 原生弹窗确认一次 | 单文件、目录、递归、通配符删除，`find/xargs` 删除，破坏性 Git/Docker 清理，删除文件的补丁 |
| 高风险 | 直接拒绝，不提供弹窗绕过 | 用户目录/根目录/当前目录/`.codex`/`.ssh`/`.git` 删除，磁盘格式化与分区，Python/Node 间接删除 |

一次性批准绑定当前原始 `command + cwd + session_id + turn_id + tool_name + tool_use_id`。允许后，hook 仅对当前工具调用返回原样 `updatedInput`；不保存密码、通用确认码、永久规则或可复用令牌。弹窗拒绝、超时、字段缺失、本机 UI 不可用、输入太长或包含双向控制字符而无法可靠展示，或 hook 自身解析/分类失败时一律拒绝。

Windows 使用置顶原生 Yes/No 对话框；macOS 使用系统 `osascript` 对话框。默认等待 25 秒，Codex hook 总超时为 35 秒。

### 为什么它不是“删除密码”

- 没有预设或持久化的密码，模型上下文里也没有可重复使用的秘密；
- 请求指纹由当前工具调用的原始输入和上下文生成；命令、目录、会话、回合或工具调用 ID 变化都会得到不同指纹；
- 用户点“允许一次”后，只为正在等待的这一次 `PreToolUse` 返回 `allow`；
- hook 不写批准文件、不缓存永久规则，也不提供“始终允许”。

### 失败关闭

以下情况不会退化为放行，而是统一返回 `deny`：

- hook 输入不是合法 JSON，或 `tool_input.command` 类型错误；
- 缺少 `session_id`、`turn_id`、`tool_use_id` 或 `cwd`；
- 原始输入太长，无法在弹窗中完整显示；
- 输入包含可能改变视觉顺序的 Unicode 双向控制字符；
- 弹窗被拒绝、超时、无法启动，或分类器发生异常。

## 保护范围

默认直接拒绝：

- 用户目录、`.codex`、`.ssh`、`.git`、磁盘根目录与系统目录内的删除；
- `format`、`Format-Volume`、`diskutil eraseDisk`、`mkfs`、`dd` 等磁盘操作；
- Python/Node 内联或间接删除 API。

默认要求一次性确认：

- 明确的单文件删除；
- 非受保护位置的目录、递归、通配符或批量删除；
- `find -delete`、`find -exec rm ...` 和 `xargs rm ...`；
- `git reset --hard`、`git clean -fdx` 和 Docker prune；
- `apply_patch` 中的 `*** Delete File`。

`bash -lc`、`sh -c`、`powershell -Command`、`cmd /c` 等包装壳会先被解包，再按照内部命令的实际风险分级。

默认放行：

- `Get-Process`、`Stop-Process`、`taskkill` 等进程管理；
- `Format-List`、`Format-Table`、`Get-Date -Format` 等 PowerShell 正常格式化；
- 使用 `rg`、`grep` 等搜索危险命令文本；
- 使用 `echo`、`printf`、`print` 等仅打印或记录危险命令文本。
- 明确 `/tmp` 子路径的清理，例如 `rm /tmp/file`、`rm -rf /tmp/codex-build`、`find /tmp/codex-build -delete`。

`/tmp` 例外只适用于明确子路径；`rm -rf /tmp`、`rm -rf /tmp/*`、`find /tmp -delete`、`xargs rm ...` 这类清空或目标不可见的删除仍然需要一次性确认。

钩子目前匹配 Codex 的 `Bash` 和 `apply_patch` 工具。按照 [Codex Hooks 官方说明](https://learn.chatgpt.com/docs/hooks#pretooluse)，`PreToolUse` 是防误操作护栏而不是完整安全边界：并非所有 shell 执行路径都能被拦截，也无法防范已被授权控制桌面的自动化，更不替代系统权限、备份或终端自身的安全措施。

## 环境要求

- Codex 已启用 hooks；
- Python 3.9 或更高版本；
- Windows 桌面会话，或带有 `/usr/bin/osascript` 的 macOS 桌面会话。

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
2. 安装 guard 与原生确认 helper 到 `~/.codex/hooks/`；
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

安装器会保留其他 hook，只替换本项目自己的 `PreToolUse` 条目；更新前会为现有脚本和 `hooks.json` 创建时间戳备份。

## 安装后验证

先运行完整测试：

```powershell
python -m unittest discover -s tests -v
```

macOS 把 `python` 换成 `python3`。

重启 Codex 并在 `/hooks` 中信任新定义后，可以用无破坏命令检查三层行为：

```powershell
# 低风险：不应弹窗，也不会真的结束进程
Stop-Process -Name Codex -WhatIf

# 中风险：应弹出一次性确认框；-WhatIf 保证不实际删除
Remove-Item C:\Temp\codex-v2-probe-never-created.txt -WhatIf
```

高风险分支由自动测试使用伪造 hook 输入验证，不建议用真实磁盘格式化或系统删除命令进行人工测试。

## 项目结构

```text
destructive_command_guard.py  风险分类、请求绑定与 allow/deny 输出
approval_prompt.py             Windows/macOS 原生一次性确认界面
install.py                     备份、安装并合并 hooks.json
tests/test_guard.py            分类、绑定和失败关闭测试
tests/test_approval_prompt.py  原生 UI 适配层测试
tests/test_installer.py        安装器幂等与保留其他 hooks 测试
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

## 已知边界

- 这是面向防误操作的本机护栏，不是针对恶意代理的强隔离沙箱；
- Codex 官方目前不支持 `permissionDecision: "ask"`，所以中风险确认由 hook 同步显示原生窗口，再使用 `allow + updatedInput` 放行当前调用；
- `PreToolUse` 尚不能覆盖所有可能产生相同效果的工具路径；重要数据仍应使用版本控制和独立备份；
- Linux 当前采用失败关闭，没有提供原生确认 UI。

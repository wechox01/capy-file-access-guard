# File Access Guard

一个 Capy Agent Hooks 插件，在工具执行前校验文件路径，阻止 Agent 访问配置目录之外的文件。

## 功能

- 拦截 `read`、`write`、`edit`、`apply_patch`、`bash`、`pr.create` 工具调用。
- 默认只允许访问当前工作目录。
- 校验路径前缀边界、`..` 路径穿越、符号链接逃逸，以及 Windows 路径大小写差异。
- shell 命令中校验绝对路径、相对路径、重定向目标、`cd` 目标，将 `$VAR`、`%VAR%` 环境变量按系统环境展开为真实路径后再校验（无法解析的变量直接拒绝），并拒绝命令替换。
- 校验失败时返回明确的拒绝原因，并采用 fail-closed 策略。

## 配置

可访问目录从插件数据目录（hook 上下文的 `ctx.pluginDataDir`）下的 `allowed-directories.json` 读取，该目录形如 `~/.capy/plugin-data/<installation-id>/`，格式参考 [allowed-directories.example.json](allowed-directories.example.json)：

```json
{
  "allowedDirectories": [
    "${workspace}",
    "$TMP"
  ]
}
```

`${workspace}` 在运行时展开为当前工作目录；`$VAR`、`%VAR%` 形式按系统环境展开，无法解析的条目会被忽略。也可以添加其他绝对目录，或移除不需要的目录。

配置文件位于设备上的 `~/.capy/plugin-data/<installation-id>/allowed-directories.json`。`<installation-id>` 是安装插件时生成的随机标识符，每个安装各不相同；若该目录下存在多个 ID，可查看其中已生成的 `allowed-directories.json` 内容来确认对应安装。

首次运行且 `allowed-directories.json` 不存在时，插件会按默认值创建该文件并继续使用默认值。修改 `allowed-directories.json` 后立即生效，不需要重新保存插件或在设备上重新批准 hook；文件无法解析或结构不正确时，插件会拒绝本次工具调用并返回具体的错误信息。

## 安装

1. 打开保存插件时生成的审核页面。
2. 选择仅自己可用及适用项目，确认添加插件。
3. 在设备上的 Settings → Devices → Plugin hooks 中批准该插件。
4. 新开线程后触发文件访问以验证拦截效果。

## 验证

本机已安装 Node.js 时，可运行：

```bash
node --test test/path-policy.test.ts
```

## 许可协议

本项目采用 GNU Lesser General Public License v3.0 或更高版本（LGPL-3.0-or-later）开源。

LGPL 允许专有软件通过插件接口与本项目组合使用，同时要求对本项目的修改继续以 LGPL 发布，并在分发时提供对应源代码。完整条款见 [LICENSE](LICENSE)（LGPL-3.0）与 [COPYING](COPYING)（GPL-3.0，LGPL-3.0 在其基础上补充条款）。

## 限制

Agent Hooks 不是操作系统沙箱。插件会校验工具参数与常见 shell 路径写法，但无法约束允许目录内脚本或程序自行访问的文件。不应将其作为隔离不可信代码的唯一安全边界。

# 选型和用户流程

调研采用项目官方使用说明，关注单人管理和迁移流程。没有使用或导入真实用户数据。

| 参考 | 借鉴的做法 | 本项目的选择 |
| --- | --- | --- |
| [Bitwarden · 管理密码库条目](https://bitwarden.com/help/managing-items/) | 以登录条目组织字段，按需查看、编辑，提供搜索和生成器 | 将服务名列表与敏感详情分开，加入本地搜索和随机密码生成。列表也单独用码。 |
| [1Password · 从 Chrome 迁移](https://support.1password.com/import-chrome/) | 提醒迁移期间的明文文件可能进入备份，导入后应删除 | 网页直接读取选中的 CSV，服务内存中解析，不保存上传文件。导出前要求明确确认。 |
| [Google · 导入密码](https://support.google.com/chrome/answer/13068232) | CSV 至少有 url、username、password 列，每次最多 3,000 条 | 额外保留 name 和 note，允许列换序、引号、多行备注及 UTF-8 BOM，整批校验，完全重复才跳过。 |
| [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) 与 [MCP 工具规范](https://modelcontextprotocol.io/specification/2025-06-18/server/tools) | 时间步验证、防止重复接受同一时间步和用户参与工具授权 | 每次敏感操作需要当前码。助手发起请求，用户在网页核对并批准，六位码不进入聊天。 |

这是部署在可信服务器上的个人工具。优先保证网页无需安装、服务只走回环、本地加密和每次明确授权。没有引入跨设备账户同步、密码自动填充、共享组织或后台批量读取。代价是从服务列表到查看密码通常需要等待一次换码，且恢复码必须自行保管。

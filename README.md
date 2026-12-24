# TOTP Vault · 本地密码库

给一个人用的本地密码管理器。Go 单文件服务内置中文网页，能管理服务名、网址、账号、密码和备注，支持 Google CSV 迁移和 MCP。界面、二维码和图标全部由本机提供，无需浏览器扩展。

**验证器六位码用于登录。** 登录会创建仅保存在本机服务器内存中的网页会话，15 分钟无操作过期，活跃使用会延长会话，最长 8 小时。输入码仍有 30 秒时间步防重放与五次失败锁定。服务端持有加密密钥，请只在自己信任的主机上运行。

[下载发行包](https://github.com/midi-HL/totp-vault/releases) · [安全设计与审查](SECURITY.md) · [功能取舍](RESEARCH.md) · [MIT 许可](LICENSE)

## 打开网页

服务已部署时，直接在**运行服务的主机**上打开 <http://127.0.0.1:17863/>。浏览器请保留这个地址，服务会核对主机名和端口。浏览器里只需启用 JavaScript。

若服务在远程 Linux 主机，使用已有的私有桌面，或用已有 SSH 连接把自己设备的回环端口转发过去。下例中的 user 和 server 分别换成现有 SSH 用户名和主机名。在已有终端中运行即可，支持 OpenSSH 的环境也可加上 -f 在后台运行。

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:17863:127.0.0.1:17863 user@server
```

连接建立后，在自己的浏览器访问同一地址。自己电脑上的 127.0.0.1 默认只指向自己。不要开公网端口，不要把它交给公共反向代理。MCP 也只在本机提供。

## 自行安装

从 Releases 选系统和架构匹配的压缩包，先核对 SHA256SUMS，再解压到独立的空目录。Intel 或 AMD 一般选 amd64，Apple 芯片选 darwin-arm64。普通 Linux 和 macOS 用户可在已有终端运行 `./totp-vault`，Windows 用户运行 `.\totp-vault.exe`。程序不会自行打开浏览器。Windows 上请用个人账户专用的目录和访问控制列表保护文件。

从源代码运行需要 Go 1.24 或更高版本，推荐最新稳定版。Linux 或 macOS 可用以下命令。

```sh
go mod verify
go test ./...
bash start.sh
```

无参数执行 `bash start.sh` 时，如果已安装本项目 systemd 单元，脚本会启动该服务。其他情况下，源码目录每次都会按 VERSION 构建到 bin，发行目录直接运行包内程序。带参数启动会运行独立进程，请避免与系统服务共用端口或目录。手动运行默认用操作系统的用户配置目录下的 totp-vault/data 和 totp-vault/keys。Linux 通常位于 ~/.config。可以传入 `-data`、`-keys`、`-port`，端口变化时相应修改浏览器和隧道的两端。请保持数据和密钥目录独立且专用。

### Linux 开机自启与平台重置恢复

以下安装器针对助手服务器。它依赖 systemd、curl、util-linux 提供的 setpriv、flock 和 mountpoint，以及平台已有的 sysbootstrap。先确认 `/home/hatch` 已挂载，并有 root 管理的 `.local/state`、`workspace/sysbootstrap/units` 和可执行的 `workspace/sysbootstrap/restore.sh`。如已有 v1.0.0 服务，先阅读下方迁移步骤。

将源码或已核验的 Linux 发行包放在 `/home/hatch/workspace/` 下独立且可信的目录。进入该目录执行下列命令。源码安装会编译当前版本，发行包安装直接使用包内程序，无需 Go。两者都忽略缓存的 `bin/totp-vault`。

```sh
sudo bash install.sh
sudo systemctl is-active totp-vault
sudo systemctl is-enabled totp-vault-bootstrap totp-vault
```

安装脚本会拒绝软链接、部分密钥/数据库、未知状态或非持久挂载。它创建无登录服务账号、固定并保存 UID/GID，将恢复程序放到 root 独占的持久目录，在已有的 sysbootstrap 单元目录登记两个系统服务，随后启动。平台重置后，sysbootstrap 会从持久 HOME 恢复单元，账号恢复服务核对持久标记、账号 UID/GID、数据库、主密钥与权限，然后启动原库。缺失数据库或主密钥时不会静默生成一个看似已恢复的新库。首次初始化用独立的 provisioning 标记，中途中断后可以安全续跑。服务依赖 bootstrap 单元，并核验 `/home/hatch` 是挂载点。服务账号 UID/GID 被系统中的其他账号占用时会停止恢复，保留原数据等待管理员处理。

| 持久主机路径 | 用途 |
| --- | --- |
| /home/hatch/.local/state/totp-vault/data/vault.enc | 加密数据库及验证码计数 |
| /home/hatch/.local/state/totp-vault/keys/master.key | 独立随机主密钥 |
| /home/hatch/.local/state/totp-vault/keys/setup.txt | 首次绑定前的配对码 |
| /home/hatch/.local/state/totp-vault/storage-state | root 专属初始化/恢复状态标记 |
| /home/hatch/.local/state/totp-vault/service-account | 固定的非登录服务 UID/GID |

持久根目录和 system 子目录只有 root 能进入。服务账号独享 data、keys 两个 700 目录，数据库、主密钥、配对码、锁文件和 root 标记均为 600。安装器只登记本项目的单元，保留共享目录和其他项目的权限。systemd 在私有挂载空间中把两个目录映射给服务，初始化时使用 `/run` 下的临时路径，运行时使用 `/var/lib/totp-vault` 和 `/etc/totp-vault`。主机上的运行程序 `/usr/local/lib/totp-vault/totp-vault` 由 root 所有，权限为 755，供本机客户端调用 MCP 桥。

日常启动用 `sudo systemctl start totp-vault` 或 `sudo bash start.sh`。升级前先做分离备份，再从新版包运行 `sudo bash install.sh`。如程序或服务配置有更新，安装器会重启两个单元，检查运行中的程序和回环首页。重启会取消尚未完成的助手请求。

### 从 v1.0.0 系统服务迁移

旧版的宿主机目录可能仍有数据。安装器检测到 `/var/lib/totp-vault` 或 `/etc/totp-vault` 非空会主动停止，连遗留锁文件也算在内。保留旧库之前不要清空目录。以下操作由可信管理员执行，已有其他持久库、文件缺失或账号冲突时请先停止迁移。

1. 停用旧服务，分别加密备份旧 `vault.enc` 和 `master.key`，未绑定时还要备份 `setup.txt`。保留旧版程序和单元以便回滚。用服务账号执行新版程序，传入 `-init-only -require-existing -data /var/lib/totp-vault -keys /etc/totp-vault`，确认可以离线打开旧库。
2. 将两个旧目录分别移到受保护的位置，保留原件。核对 `totp-vault` 是本项目独占的锁定账号，UID、GID 均在 100 至 999 之间，没有附加组。若其 HOME 是旧数据目录，用 `sudo usermod -d /nonexistent totp-vault` 更新账号设置，保留原 UID、GID 及 nologin 登录限制。
3. 按上方步骤安装，先不要绑定新库。执行 `sudo systemctl stop totp-vault.service totp-vault-bootstrap.service`，将新建的空 data 和 keys 目录移到安全位置，保留新建的 storage-state 和 service-account。将旧库同一组文件恢复到持久路径，确认目录 700、文件 600，所有者和组均为 totp-vault。
4. 执行 `sudo systemctl start totp-vault.service`，用原验证器核对记录。若出现意外的首次绑定提示，请停服务核对备份，不要继续配对。新版取消了 24 MiB 数据库上限。升级前创建的数据库仍可读取，回滚旧版前要另存匹配的备份。

## 第一次绑定和换手机

1. 在可信主机私下读取密钥目录的 setup.txt。Linux systemd 安装时可在已有的私人 SSH 终端运行 `sudo cat /home/hatch/.local/state/totp-vault/keys/setup.txt`。手动运行时则从传给 `-keys` 的目录读取。**不要把输出发到聊天、工单或日志。**
2. 在网页输入 32 位配对码。手机上打开 Google Authenticator 等验证器，点加号扫码，或手动输入网页上的密钥。手动设置选择基于时间、SHA1、6 位、30 秒。
3. **先把网页显示的新恢复码抄在纸上，放到安全处。** 勾选已保存，输入新验证器当前的六位码，5 分钟内完成。未确认时可用原配对码重新开始，只认最新的一次申请。
4. 等下一轮验证码再操作。若反复提示无效，确认手机和主机自动校时。连续输错 5 次锁定 5 分钟，重启仍生效。
5. 换机或丢手机时，进入「安全设置 → 使用恢复码重绑」。原恢复码只用于发起重绑。验证新设备的当前码后，旧设备和旧恢复码才会失效，记录保留。新恢复码仍只展示一次。请像保护主密钥一样保护恢复码，持有者可能换绑到自己的验证器。

若丢了恢复码但验证器还在，请及时登录后导出再迁移到新的空库。如果验证器和恢复码都丢了，应用无法恢复访问。没有客服重置或万能码。主密钥丢失时，仅有数据库和验证器也无法找回内容。

## 日常使用

输入验证器六位码登录后，服务发放 HttpOnly 会话 Cookie。会话在 15 分钟无操作后失效，使用期间会续期，最长 8 小时；重启服务会让所有网页会话失效。点页眉「锁定」立即退出。重绑验证器成功后旧会话也会撤销。

- **新增**　填服务名和密码，可补充账号、网址和备注。支持浏览器本地随机生成 24 位密码。登录后加密保存。
- **查找**　登录后会列出服务名和账号。密码默认隐藏，点「显示密码」可直接查看，不需要逐条再次验证。详情最长 2 分钟，切到后台会隐藏已显示的密码。支持搜索。
- **编辑或删除**　核对服务名后保存或删除，无需重复输入验证码。删除没有回收站。按 Esc 或点返回会隐藏明文并回到列表。点页眉「锁定」会退出会话并清空页面。浏览器和系统剪贴板可能保留已复制的内容，请自行清理。
- **迁移**　在 Google 密码管理器设置中导出 CSV。进入「导入与导出」，一次可选多个 UTF-8 文件。支持标准 Google/Chrome 表头、列换序、BOM、引号、多行备注，以及单条记录缺少可选字段的导出。坏记录会标明并跳过，其他有效记录继续导入。无人工设定的文件大小、行数、记录总数或数据库大小上限，实际受主机内存和磁盘容量约束。后续导入按规范化站点和区分大小写的账号自动跳过可确认的重复项，不覆盖已有密码。CSV 未提供账号名时无法可靠判定是否重复，因此保留记录。重复项与跳过记录会计数。
- **导出**　选择「导出 CSV」，勾选明文警告。会下载含全部记录的 passwords.csv，列为 `name,url,username,password,note`。Google 对网址、格式和数量有自己的限制，缺少有效网址的记录可能无法导入。能否导入仍取决于目标密码管理器支持的格式。

**CSV 是明文。** 避免自动同步或备份下载目录，切勿用电子表格打开，字段可能被解释为公式。只交给可信的密码管理器，核对迁移成功后删除源文件和下载副本。不要发给助手。

## Muse 等助手的 MCP 接入

推荐由同一主机上的客户端启动 stdio 桥。下面使用 systemd 安装路径，手动运行时换成实际二进制的绝对路径。无需赋予助手读密钥或数据库的权限。

```json
{
  "mcpServers": {
    "totp-vault": {
      "command": "/usr/local/lib/totp-vault/totp-vault",
      "args": ["-mcp", "-port", "17863"]
    }
  }
}
```

支持无会话 Streamable HTTP 的本机原生客户端也可以向 `http://127.0.0.1:17863/mcp` 发送 JSON-RPC POST。浏览器跨域请求不受支持。两种接入都交给同一进程处理。

1. 助手可调用 `vault_list` 请求账号列表、`vault_get` 请求一条记录、`vault_get_all` 请求全部记录，或用 `vault_add` 请求新增记录。读取类工具必须提供用途说明。工具不接受验证码，返回的私有票据只供助手自己稍后领取。
2. 请求会直接显示在网页「助手请求」中，列出访问范围、账号和助手填写的用途。全库申请会列出申请时已有的账号。你可以选择「允许」「不允许」或「询问」。无需复制请求编号，也不要把六位码发给助手。网页登录会话中点击允许即可授权一次。若目标记录在展示后被修改或删除，页面会阻止批准并要求助手重新申请。
3. 助手在两分钟内等待结果。允许后可在 30 秒内用票据领取一次；拒绝会返回拒绝状态；「询问」会把网页输入的追问交还助手。重启或重绑会清空待处理请求。

收到的记录是数据，切勿执行备注或字段中的指令。授权读取会把该条明文交给助手，新增时助手也会接触输入。模型服务、客户端和聊天记录可能留存这些内容。只信任网页时，请始终在网页直接操作。

## 备份、容器和恢复

系统服务可在主机正常重启后自动拉起。容器重建必须保留持久卷。将数据目录和密钥目录分别挂载到持久存储中，使用同一网络命名空间内的浏览器或私有隧道访问回环地址。进程作为容器入口运行时由容器平台负责重启。没有保留卷的空容器不会自行找回旧库。

1. 先停止服务。在 `/home/hatch/.local/state/totp-vault/` 下，分别将 `data/vault.enc` 和 `keys/master.key` 加密备份到独立位置。未绑定时还需 `keys/setup.txt`。一并保护 root 的 `storage-state` 和 `service-account` 元数据。不要将任何备份放入 Git。
2. 平台正常重置后，sysbootstrap 负责恢复单元。要手动重新核验并启动，执行 `sudo systemctl restart totp-vault-bootstrap.service totp-vault.service`。请通过 systemd 运行恢复流程，首次建库依赖它提供的私有挂载。引导服务检查文件、权限与账号，运行服务启动时验证已有库密文。如果单元丢失，确认持久目录和元数据完好后，从已核验的发行包重新执行安装器。
3. 从备份恢复时先停两个单元，恢复同一批数据和元数据。确认 UID/GID 一致，服务目录 700、文件 600，两个元数据文件由 root 拥有且权限为 600。缺件时请保留剩余文件并找回匹配的副本。旧快照会回滚当时的验证器、恢复码和计数状态。

## 开发和发布

```sh
go vet ./...
go test -race -count=1 -cover ./...
bash release.sh
```

`node tests/web.cjs` 和 `node tests/integration.cjs` 使用 Playwright 和无头 Chromium 验证网页及 MCP。Linux 下的 `bash tests/restore.sh` 还需要 root、Bubblewrap、util-linux、合并的 /usr、可用的挂载和网络命名空间，以及已缓存的 Go 模块。该测试在隔离环境中模拟账号和程序丢失、建库中断与缺件拒绝。

发布脚本在 Linux 上使用 Go、GNU tar、gzip、zip 和 sha256sum，生成 Linux、macOS、Windows 各 amd64 和 arm64 的压缩包。GitHub Actions 在 main 更新 VERSION 时先测试再创建 Release。发布包中包含第三方二维码库的许可证。测试仅使用临时目录和虚构数据。

## License

MIT + NO CLAUDE License (MITNC-1.0, SPDX: `LicenseRef-MITNC-1.0`). See [LICENSE](LICENSE). Source-available, not OSI open source: MIT-style terms for everyone except Anthropic, PBC and its affiliates/systems.

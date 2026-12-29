# 数据安全与出网审核工作台

原工作台使用 `/`，Apple 风格入口使用 `/apple/`。同一环境内共用原业务接口和会话。前端开发先读 [DESIGN.md](DESIGN.md)，构建与截图验收见 [Apple 入口说明](apple/DESIGN.md)。

## 测试和正式环境

同一台服务器并行运行两套工作台。服务名与库名容易混淆，操作前先核对目标。公网可达性还取决于云侧入站规则。

| 环境 | HTTPS 端口 | systemd 服务 | Java 回环地址 | 部署文件（相对 /opt/safe-dev） | MySQL 库 | 会话 Cookie |
|---|---|---|---|---|---|---|
| 测试 | 8443 | safe-lab | 127.0.0.2:18783 | test-current.jar、live-ui/ | safe_live | SAFE_LAB_TEST |
| 正式 | 443 | safe-live | 127.0.0.1:18783 | company.jar、company-ui/ | safe_company | SAFE_COMPANY |

- Nginx 分端口代理，分别限速登录并只转发对应会话。Java 校验各自的公网 Origin。测试进程以独立系统用户运行，在自己的挂载命名空间内把宿主机的 `/var/lib/safe-lab` 映射为程序预期的 `/var/lib/safe-live`。正式进程继续使用 `/var/lib/safe-live/company`。不要启用旧的切换覆盖文件 `zz-test.conf.disabled`。
- 生产只用 ECS 实例角色。发布前将绑定的角色名称（单行，非 ARN）写入公司目录 `/var/lib/safe-live/company/instance-role`，保留 `account.sha256`，停止旧的生产控制 AK 注入。Credentials SDK 使用 IMDSv2 自动刷新，首次接入和换发时经 STS 核对账号与角色。缺配置或验证失败时禁止回退，配置文件变更后需重启。测试仍单独接入测试 RAM 用户。未接通时可以登录，不能真实下发。禁止将公司 AK 接入测试服务。两个环境共享主机、Nginx 和 MySQL 实例，基础设施维护会影响两边。上线前在主机侧限制测试进程访问实例元数据，确认生产角色连通并检查历史 STS 角色信任关系后，再由管理员收回原控制用户的额外权限。

### Apple 入口的飞书登录

1. 在企业自建应用的安全设置中登记精确回调地址。生产使用 `https://218.244.136.138/apple/login.html`，测试使用 `https://218.244.136.138:8443/apple/login.html`。回调页应公开提供静态文件，禁止记录带授权码的查询串。保持原有 HTTPS、会话 Cookie 和同源校验。
2. 先备份本环境的库，再在该库执行 `db/mysql/feishu.sql`，确认服务账号可查询和插入绑定。测试、生产分别在各自的服务私有目录放置 `feishu.json`，宿主机路径分别为 `/var/lib/safe-lab/feishu.json`、`/var/lib/safe-live/company/feishu.json`。文件归该服务用户所有，权限 0600，禁止软链接和提交到 Git。字段为 `appId`、`appSecret` 和本公司的 `tenantKey`，由管理员确认。运行时无需通讯录或企业信息查询权限。
3. 通过 `GET /api/feishu/status` 检查配置是否已启用。缺配置时仍可密码登录。授权由 `POST /api/feishu/start` 发起，返回 Apple 登录页后通过 `POST /api/feishu/finish` 完成。所有提交都需要同源会话和 CSRF 校验。两个环境各自绑定，互不复制。
4. 飞书身份尚未绑定时，回调返回 `needsBinding` 及仅当前会话有效的一次性票据。本人在五分钟内确认「绑定并登录」，通过 `POST /api/login` 表单一起提交工作台账号、密码和 `feishuBinding` 票据。验密后检查双方唯一性，绑定失败不建立登录会话。普通密码登录不附票据，仍可在个人菜单自愿绑定。已绑定用户直接飞书登录。

测试站通过 V3 兑换授权码时出现 `F1-20049`，表示飞书未通过 PKCE 校验。登录与绑定暂用[飞书 V2 接口](https://open.feishu.cn/document/authentication-management/access-token/get-user-access-token)提交 JSON，保留 S256 和一次性回调校验。禁止重放授权码。V2 属于历史版本，参见[同类问题记录](https://github.com/larksuite/oapi-sdk-go/issues/230)。迁回 V3 前，使用不同的新授权分别验证扫码登录、快捷登录和绑定，再核对错误提示与原有绑定。机器人通知独立使用应用身份。

### 飞书审批通知和解绑

- 在企业自建应用启用机器人，开通 [以应用的身份发消息](https://open.feishu.cn/document/server-docs/im-v1/message/create) 权限 `im:message:send_as_bot`，将收件人纳入应用可用范围，发布应用版本。沿用本环境飞书登录配置。消息只包含环境、审批类别、编号、状态和本环境的 Apple 工作台入口。
- 测试、生产分别备份并执行新版 `db/mysql/feishu.sql`，即使已有绑定表也要执行。新增队列表和两个审批触发器。服务账号需要绑定表的查询、新增、删除权限及队列表的查询和更新权限。分别在服务环境设置 `SAFE_FEISHU_NOTIFICATIONS=true`，再更新服务。默认关闭。检查 `GET /api/feishu/status` 的 `notificationsEnabled`，它表示已配置投递，不保证机器人权限或实际送达。
- 查询 `SELECT state,COUNT(*) FROM feishu_outbox GROUP BY state` 核对当前投递。SENT 表示飞书接口接受，SKIPPED 表示状态或收件人不再匹配、超时等，FAILED 表示已重试到上限。回退时关闭投递并恢复原程序，保留绑定表；需要停用入队时移除本次新增的 `feishu_submit` 和 `feishu_decide` 触发器。
- 已绑定用户在个人菜单点击「解绑飞书」，复验本人工作台密码。解绑后保留当前会话，停止后续通知，可重新绑定。测试、生产的绑定互不影响。

### 测试与生产环境的 Pipeline 交付

订单在工作台创建，一个订单可多次交付。申请交付时直接从 Pipeline 批次列表按名称或编号搜索，勾选一个或多个批次。无需选择客户或项目。只有选中的批次计入该次交付。仅测试环境保留模拟批次入口。生产的 Pipeline 未配置、读取失败或没有可用批次时，不能改用手填或模拟清单。

测试与生产分别在服务私有目录配置 `pipeline.json`。测试宿主机路径为 `/var/lib/safe-lab/pipeline.json`，生产为 `/var/lib/safe-live/company/pipeline.json`。配置只包含 `username` 和 `password` 两个字符串，权限 0600，仅服务用户读取，不进工作树、静态目录或打包产物。生产配置须为独立文件，禁止软链接或复制测试配置。未配置时停用该环境的连接。服务端仅登录并查询客户和批次，不向 Pipeline 提交变更。Pipeline 交付按打包成功时长与批次总时长显示打包进度。历史打包不计入本次上传。申请不填写 GB。升级已有 MySQL 库时先执行 `db/mysql/pipeline-hours.sql`，再更新服务。脚本只扩展 `deliveries` 的计量方式，既有行保留原字节计划。新库使用 `schema.sql`。

真实联调用单独的 MySQL 交付验收库和空白数据，设置 `SAFE_DELIVERY_TEST_PASSWORD`，让 `SAFE_PIPELINE_FIXTURE` 指向仓库外的受限目录。该目录包含测试配置和一份只用于核对的 `sample.json`，仅含已知批次编号数组 `ids`。独立运行 `DeliveryGroupsTest#pipelineBinding`，与常规测试分库或每轮重建隔离库。仅提交待审申请并回读进度，不触发审批及云端写入。

### RAM 用户名升级

现有 MySQL 库先备份并执行 `db/mysql/ram-names.sql`，确认 `program_secrets.masked` 可保存 64 个字符。旧版本可继续使用扩展后的字段，回退应用时保留扩展列。首次从上版正式环境升级还需核对 `db/mysql/pipeline-hours.sql` 和 `db/mysql/oss-meter.sql`。现有身份不会自动改名。新建共享组使用 `safe-team-ram-项目拼音` 和 `safe-team-ak-项目拼音`。CTO 可在「云身份与绑定」登记归属或单独确认改名。详见[命名规则](成员职责开发设计.md#ram-用户和共享权限组命名)。

### 手动绑定凭据升级

现有 MySQL 库先备份，再单独执行 `db/mysql/keys.sql` 末尾的 `CREATE TABLE IF NOT EXISTS bound_credentials` 语句。其余建表语句仅供新库使用。回退应用时保留新增表和本环境的加密密钥。手动绑定不读取旧密码或 Secret，需由 CTO 在对应环境的账号详情中验密导入。详见[凭据托管与异常提示](成员职责开发设计.md#凭据托管与异常提示)。

### 从开发到发布

1. 在 dev 开发，在隔离数据上运行回归。只更新测试部署文件，只迁移测试库并重启 safe-lab。检查测试入口、身份范围及接口，记录验收提交和产物摘要。核对正式服务未受影响。
2. 用户要求发版后按 AGENTS.md 完成 PR、评审、验收和合并确认。若待发布代码已变化，重新验收。先备份公司库和旧部署文件，在隔离环境验证公司库迁移与回退方案。
3. 仅将验收通过的前后端产物发布到正式目录，保留公司配置和数据。核对公司库版本、业务数据和登录，确认控制身份状态。失败时停止发布，按本次备份和迁移兼容性回退，禁止用测试库覆盖公司库。

## 当前订单与交付

创建订单不授予云权限。新建及编辑重提交付使用 `delivery-shared-v4`。CEO 批准后按交付组下发共享 RAM 和独立项目 AK。生产只接受绑定 Pipeline 的交付，历史模拟批次不能获批或续权。

生产安全概览从工作台读取成员、订单、交付和待核查事项。CTO 打开概览或刷新时，`GET /api/cloud/oss-metrics` 只读查询最近一小时的 OSS 账号公网和内网流出量。无读数或调用失败时显示状态。按项目 AK 计量的下载量另取 OSS 日志。告警页展示站内异常，未配置外部推送。

遇到审批失败，先区分“未执行写入”和“可能部分生效”。一次审批包含多次云调用，数据库回滚不能撤销云端已完成的操作。详见[交付审批失败时如何判断授权状态](成员职责开发设计.md#交付审批失败时如何判断授权状态)。

当前工作台读写入口见 Java 的 `Ledger`（`/api/workspace`、`/api/workspace/version`、`/api/workspace/commands`）。[OpenAPI](api/openapi.json) 另含设计中的资源接口，不等同于已部署路由清单。[需求地图](需求地图.html) 保留历史示例和候选方案。

### 交付项目 AK 的 OSS 内网下载计量

按登录人可见的交付编号调用 `GET /api/deliveries/{batch}/oss-traffic`，例如 `GET /api/deliveries/REQ-105/oss-traffic`。接口从交付记录匹配项目 AK，返回 `batch`、`status` 和已核实的累计 `bytes`、`since`、`through`（时间为 Unix 毫秒）。未签发或未接入时不返回字节数。查询不存在或不可见的交付返回 404。页面使用 `/api/workspace` 中相同的 `ossMeter` 数据，避免逐单请求。不要传入 AK。

默认关闭。先在隔离环境验证，再接测试环境。每个环境独立配置，不能共用日志源、数据库或控制身份。

1. 在对应 MySQL 库的 `keys.sql` 之后执行可重复运行的 [oss-meter.sql](db/mysql/oss-meter.sql)。仅新增计量表。回退时停用日志源并保留此表。
2. 确认全部相关桶已接入 [OSS 实时日志查询](https://help.aliyun.com/zh/oss/user-guide/real-time-log-query)。每个桶只选一个日志源，避免重复投递到多个 Logstore 后重计。在 `oss_access_log` 主题下确认 `access_id`、`bucket`、`request_id`、`host`、`operation`、`http_status`、`response_body_length` 可用于 SQL 分析。日志保存期应覆盖回查时段和停机时间。未开启日志之前的流量无法还原。
3. 由本环境已核验的控制身份只读查询指定 Logstore，按 [SLS 查询权限说明](https://help.aliyun.com/zh/sls/resolve-common-errors-that-may-occur-when-i-query-and-analyze-logs) 配置相应日志库的 `log:GetLogStoreLogs`。存量 AK 首次匹配还需查询 RAM 用户及其 AK 列表。交付人员和项目 AK 无需读取日志。服务配置项 `safe.oss-logstores` 使用 `地域/Project/Logstore`，多个来源以英文逗号分隔，例如 `cn-hangzhou/example-project/oss-log-store`。部署时也可通过 Spring Boot 环境变量 `SAFE_OSS_LOGSTORES` 设置。只填日志位置，禁止填写密钥。重启后按既有方式接回控制身份。
4. 在隔离环境运行 `OssMeterTest`、接口回归和 MySQL 验证。使用测试数据核对内网整文件、分段、重复下载及公网对照，比较同一时段按桶和请求 ID 去重后的日志响应体字节数与详情读数。检查补发 AK 后累计、重复同步、查询失败保留读数，以及其他批次和已交付量不变。

后台约每 5 分钟查询一次，预留 3 分钟日志投递时间。首次接入的存量有效 AK 最多回查约 7 天，实际覆盖以可用日志为准。历史数据按时间窗口逐轮追赶。只有配置的日志源成功返回才更新读数。空结果只能表示该时段未匹配到日志，无法证明所有桶均已接入。

---

以下为历史环境与演示说明。当前开发、验证及发版遵循 [AGENTS.md](AGENTS.md)，本机不启动应用、构建、测试或 Docker。

## 服务器测试入口 · 2026-12-15

双击「连接服务器RAM.command」建立 SSH 隧道，使用 http://127.0.0.1:18780/ 打开服务器工作台。Mac 只负责转发，关闭本机 Java 服务后仍能访问。断开后重新运行连接脚本。请勿同时启动本地 RAM 测试版。连接时按终端提示完成 SSH 登录，网页沿用迁移时的工作台账号。

服务器上由 systemd 管理 safe-ram.service，监听回环地址，程序位于 /opt/safe-ram，数据库位于 /var/lib/safe-ram/ram-test。本地数据库仅保留为迁移备份，不再同步。控制 AK 在服务器进程内使用，重启后需通过受保护的本地套接字重新接入。未连接时可提交申请、驳回和操作交付台账。下文的本机启动方式仅适用于独立开发环境。


[交互式需求地图](需求地图.html) 可下载后用浏览器离线打开，按模块、关键词或实现进度查找功能及验收示例。候选方案与开发顺序仅供讨论。

## 历史演示版使用说明 · 2026-12-15

开发成员在工作台查看进度、日程、审批和通知，在项目管理中创建项目、选成员，在交付管理绑定看板示例批次。CEO 仅查看交付工作台、项目及交付泳道、待审批和延期申请。CTO 可管理权限、查看项目与交付、处理模拟告警和差额调查。登录后侧栏「查看原版示例」提供独立的原始 Demo，切换示例角色不会改动服务端数据。

在「权限与密钥」选择自己的 RAM 账号，点眼睛，输入工作台登录密码。控制台登录名和平台下发的密码显示 30 秒，点击眼睛或关闭弹窗即隐藏。平台无法获知用户在云端自行设置的新密码。管理员不能代查员工密码。

## Java 本机工作台

双击「启动本机后端.command」，打开 http://127.0.0.1:18779/ 。使用本机登录文件中的账号和密码，旧文件如写有 18767，请以本页地址为准。登录后沿用原 Demo 首页、账号卡片、项目表单、审批弹窗及时间线。退出后才能换人。

- Java 21、Maven 3.9、Spring Boot、SQLite。可执行 `mvn -B -ntp -f java/pom.xml package` 后运行 `java -jar java/target/safe-review-1.0.0.jar`。手动运行默认关闭云查询，启动脚本允许 CTO 手动只读查询。
- 账号和交付项目沿用旧库，权限审批另建本地记录。所有批准只用于本地预览。交付、审批和通知状态可保存，流量仍为模拟。仅供单人本机联调。
- 验收时用 wang 在「权限与密钥」申请项目权限，然后退出，用 cto 在「权限审批」修改后批准，重新用 wang 查看项目卡片。详见[开发设计](成员职责开发设计.md)。

## 独立 RAM 测试环境

`启动RAM测试.command` 启动 http://127.0.0.1:18780/ 。测试数据位于 `~/Library/Application Support/SafeReview/ram-test/`，包括独立的本机登录文件。启动时回车只允许申请及驳回。只有显式输入 yes 并从本机终端隐藏输入测试控制用户 ceshi 的凭证，才会接通写接口。不要把密钥放入源码、聊天或命令行参数。测试服务需预先设置账号指纹，详见[开发设计](成员职责开发设计.md)。18779 原版保持只读。员工需先申请独立的 RAM 账号。CTO 可从已批准的个人或项目 OSS 范围下发 15 分钟的临时会话，员工须在 10 分钟内领取。

## 旧 Python 后端 · 保留兼容验证

独立入口 http://127.0.0.1:18767/ 。仅在单人 Mac 上联调，不要转发端口、反代或用于共享部署。原静态 Demo 仍独立运行，不读取真实审批台账。

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt
.venv/bin/python -m backend
```

默认不连接云平台。需用钥匙串查询时运行 `.venv/bin/python -m backend --ram-read`。仅 CTO 本机测试账号可手动查询当前凭证身份，后台没有授权执行器和云写入队列。

首次启动生成的 SQLite 和测试账号文件「本机登录.txt」位于 `~/Library/Application Support/SafeReview/`，由当前系统用户独占。请勿分享该文件。使用 wang 发起立项，退出后用 cto 登录，打开申请，检查风险，再次输入本机测试密码确认。可在权限项目下查看本地名单。不要输入云密码、AK 或客户密钥。

运行接口回归用 `.venv/bin/python -m unittest backend.test_api -v`。测试使用独立临时目录和模拟只读查询，无需钥匙串。

## 本地预览

直接在浏览器打开 `index.html`，或在项目目录启动静态服务：

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

访问 `http://127.0.0.1:8000/`。无需安装前端依赖。右上角可以切换 CTO、CEO、开发成员王熠明或开发成员赵佳俊，同一标签页里的各角色共享演示记录，刷新会重置。

| 账号 | 演示入口 |
|---|---|
| CTO | `/?role=cto`，审批云权限、管理交付项目、调查公网流量差额。 |
| CEO | `/?role=ceo`，查看交付清单和客户目标，审批交付与临时凭证有效期。 |
| 开发成员 | `/?role=developer`，提交账号与权限申请、新建项目、绑定清单并提交交付。 |

## 后端接口设计与回归

[业务约束和接口目录](成员职责开发设计.md#生产接口) · [OpenAPI 3.1 JSON](api/openapi.json)

后端契约处于评审阶段。以下命令从统一文档生成可导入文件并执行离线测试。测试使用合成数据和临时 SQLite，无需生产网络或凭证。GitHub Actions 在推送和合并请求时运行同一测试，不自动替换生成文件。

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r api/requirements.txt
.venv/bin/python api/build.py
.venv/bin/python -m unittest discover -s api -v
```

## 开发文档

[统一开发文档](成员职责开发设计.md)维护所有功能的意义、操作规则、画面细节、生产接口及验收场景。

## 提交约定

每次新增、修改或删除功能，都在同一次提交更新开发文档对应内容。验证后用中文说明提交并推送到 GitHub 的 `main` 分支。

## 本机真实 RAM 授权

macOS 上运行 `/usr/bin/python3 ram_demo.py`，浏览器会自动打开「权限与密钥」。仅供单人本机查看，按 Ctrl+C 停止。只做接口核验可加 `--check`。需已在登录钥匙串配置服务 `safe.aliyun.ram.audit`、账户 `safe-reader` 的凭据（值格式为 AccessKey ID、英文冒号、AccessKey Secret）。建议使用最小查询权限。请勿将凭证写入仓库。

本机服务只监听 127.0.0.1:8765。使用启动时打开的浏览器会话，勿共享启动链接或浏览器。普通静态预览继续使用模拟数据。

## 开发与审查

按 [分支和 PR 约定](AGENTS.md) 开发。参见 [统一开发文档中的代码审查、MySQL 关系图和迁移计划](成员职责开发设计.md#mysql-84-目标结构设计阶段)、[建表脚本](db/mysql/schema.sql) 和 [隔离库测试](db/mysql/smoke.sql)。现有运行环境继续使用 SQLite。

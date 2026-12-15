# 数据安全与出网审核工作台

## 服务器测试入口 · 2026-12-15

双击「连接服务器RAM.command」建立 SSH 隧道，使用 http://127.0.0.1:18780/ 打开服务器工作台。Mac 只负责转发，关闭本机 Java 服务后仍能访问。断开后重新运行连接脚本。请勿同时启动本地 RAM 测试版。连接时按终端提示完成 SSH 登录，网页沿用迁移时的工作台账号。

服务器上由 systemd 管理 safe-ram.service，监听回环地址，程序位于 /opt/safe-ram，数据库位于 /var/lib/safe-ram/ram-test。本地数据库仅保留为迁移备份，不再同步。服务默认未加载控制 AK，允许提交、查看和驳回，真实下发暂不可用。下文的本机启动方式仅适用于独立开发环境。


[交互式需求地图](需求地图.html) 可下载后用浏览器离线打开，按模块、关键词或实现进度查找功能及验收示例。候选方案与开发顺序仅供讨论。

## Java 本机工作台

双击「启动本机后端.command」，打开 http://127.0.0.1:18779/ 。使用本机登录文件中的账号和密码，旧文件如写有 18767，请以本页地址为准。登录后沿用原 Demo 首页、账号卡片、项目表单、审批弹窗及时间线。退出后才能换人。

- Java 21、Maven 3.9、Spring Boot、SQLite。可执行 `mvn -B -ntp -f java/pom.xml package` 后运行 `java -jar java/target/safe-review-1.0.0.jar`。手动运行默认关闭云查询，启动脚本允许 CTO 手动只读查询。
- 账号和交付项目沿用旧库，权限审批另建本地记录。所有批准只用于本地预览。交付申请、CEO 交付审批、监控和通知仍为页面模拟。仅供单人本机联调。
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

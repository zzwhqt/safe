# Apple 风格工作台

生产和测试站均只开放 Apple 界面。沿用原有角色、授权、验密、下载、审批与审计流程。测试端口始终独立。

## 界面约定

以[项目设计规范](../DESIGN.md)和[截图验收技能](../.agents/skills/egress-apple-ui/SKILL.md)为准。参考 Apple 的[侧边栏](https://developer.apple.com/design/human-interface-guidelines/sidebars)、[图表](https://developer.apple.com/design/human-interface-guidelines/charts)和[可访问性](https://developer.apple.com/design/human-interface-guidelines/accessibility)。

- 构建时将 tokens.css 合入工作台与登录页。apple.css 负责主题和原组件的变量映射。登录使用系统外观。工作台默认跟随系统，允许在右上角切换。原有字段、风险提示和授权条件应保持可见。
- 视图只读取当前角色可见的数据，搜索使用 ⌘ K 或 Ctrl K。不引入新网络请求、独立授权规则或示例数据。图表必须说明时间范围和指标含义，未接入时保留原状态。

## 验证与发布

在服务器隔离工作区根目录运行下列命令。输出目录必须是新目录。浏览器验收依赖 Playwright 和 Chromium，所有网络请求由测试夹具拦截。

```sh
python3 apple/build.py out/apple
CAPTURE=1 CHROME=/path/to/chromium python3 apple/check.py out/apple
```

服务器自带的隔离 Chromium 需要设置 FONTCONFIG_FILE 指向其字体配置，并使用安装了 Playwright 的 Python。检查三种角色的导航、桌面与手机布局、权限和交付弹窗、登录与退出路径。重点核对手动绑定和平台开通并存、无结果、仅公司只读、多个 AK、验密提示和 CTO 操作记录。原始脚本的插入位置发生变化时构建会停止，先核对新版本的路由和渲染顺序。

制品为 out/apple 下的静态文件。将该子目录放到对应环境的 Spring 静态目录中。按所在环境的静态根目录和后端回环地址替换 locations.conf.in 中的 @UI@ 和 @BACKEND@，由对应 Nginx server 引入。只有登录页和登录脚本公开，其余资源由 Spring 校验会话。API 继续使用原来的限流、Cookie 过滤和 Origin 校验。

站点的 `.https` 配置负责旧入口跳转。`/` 和 `/index.html` 保留查询参数跳到 `/apple/`，旧登录页转到 `/apple/login.html`，仅保留改密提示 `changed=1`。Ink、Dusk 页面跳到 Apple，旧版脚本和样式返回 404。保持 `/demo/` 关闭，不再引入 Ink、Dusk 的静态预览配置。更新 `locations.conf.in` 对应的 Apple 路由时保留这些站点规则。

遵循仓库 AGENTS.md。先在测试端验收，正式发版使用同一份已验收制品。单独备份站点配置，验证配置后平滑重载。检查旧书签是否进入同一环境的 Apple 登录页、登录脚本是否可用、未登录业务接口是否仍返回 401。回退时恢复对应环境的站点备份。无需切换后端、迁移数据或复制环境配置。

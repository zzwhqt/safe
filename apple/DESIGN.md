# Apple 风格工作台

这是与现有界面并行的网页入口。使用同一份业务代码和同源接口，保留原有角色、授权、验密、下载、审批与审计流程。用户在两个生产入口之间共享登录，退出任意一个会影响另一个。测试端口始终独立。

## 界面约定

参考 Apple 的[布局](https://developer.apple.com/design/human-interface-guidelines/layout)、[侧边栏](https://developer.apple.com/design/human-interface-guidelines/sidebars)、[图表](https://developer.apple.com/design/human-interface-guidelines/charts)和[可访问性](https://developer.apple.com/design/human-interface-guidelines/accessibility)。以下尺寸沿用已确认的工作台预览。

- 使用系统字体和苹方。页标题 32px，分区标题 19px，正文 15px，辅助文字 13px。主操作用蓝色，状态保留文字。间距按 4px 递增，默认面板间距 20px、内边距 24px、圆角 20px。
- 主内容最大宽度 1440px。1240px 起压缩侧栏，1080px 起改为抽屉，860px 起主要面板单列，600px 起使用 16px 留白和 44px 触控区。移动端关闭抽屉可按 Escape 或点遮罩。
- 主题变量在 apple.css 中集中维护，同时映射原组件的颜色变量。登录使用系统外观。工作台默认跟随系统，允许在右上角切换。原有字段、风险提示和授权条件应保持可见。
- 视图只读取当前角色可见的数据，搜索使用 ⌘ K 或 Ctrl K。不引入新网络请求、独立授权规则或示例数据。图表必须说明时间范围和指标含义，未接入时保留原状态。

## 验证与发布

在服务器隔离工作区根目录运行下列命令。输出目录必须是新目录。浏览器验收依赖 Playwright 和 Chromium，所有网络请求由测试夹具拦截。

```sh
python3 apple/build.py out/apple
CAPTURE=1 CHROME=/path/to/chromium python3 apple/check.py out/apple
```

检查三种角色的导航、桌面与手机布局、权限和交付弹窗、登录与退出路径。检查仪表盘数据缺失和窄屏滚动。原始脚本的插入位置发生变化时构建会停止，先核对新版本的路由和渲染顺序。

制品为 out/apple 下的静态文件。将该子目录放到对应环境的 Spring 静态目录中。按所在环境的静态根目录和后端回环地址替换 locations.conf.in 中的 @UI@ 和 @BACKEND@，由对应 Nginx server 引入。只有登录页和登录脚本公开，其余资源由 Spring 校验会话。API 继续使用原来的限流、Cookie 过滤和 Origin 校验。

遵循仓库 AGENTS.md。先在测试端临时验收，生产使用同一份制品。单独备份站点配置，验证配置后平滑重载。比较新旧入口的未登录跳转、登录页面、受保护资源、接口状态及原文件摘要。回退时撤下新增的路由与子目录即可。无需切换后端、迁移数据或复制环境配置。

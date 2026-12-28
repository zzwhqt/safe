# 数据安全工作台 · 界面设计规范

修改前端前先读本页和[验收技能](.agents/skills/egress-apple-ui/SKILL.md)。新工作台采用 Apple 风格，面向每天查账号、处理权限、追踪交付的 CTO、项目成员和审批人。共用原生 HTML、CSS、JavaScript 与 Spring 接口。原入口复用业务组件，外观在 `/apple/` 独立加载。

## 布局与对齐

按[Apple 布局](https://developer.apple.com/design/human-interface-guidelines/layout)组织视图。同一行的姓名、账号和状态共享文字基线。导航、页面标题、上下文操作和当前对象分层。每个工作区最多突出一个主操作。破坏性操作单独放置，保留名称、影响范围、复验和结果。图表保留单位和采样窗口，数据缺失要明确说明。

| 可用宽度 | 导航与内容 | 权限页 |
| --- | --- | --- |
| 大于 1240px | 232px 侧栏，居中内容最大 1440px，边距 24 至 64px | 目录与详情并排，详情占剩余空间 |
| 1081 至 1240px | 压缩侧栏，缩小页边距 | 保持双栏，操作允许整组移行 |
| 861 至 1080px | 抽屉导航，遮罩与 Esc 均可关闭 | 双栏，自适应卡片列数 |
| 601 至 860px | 单列，标题和操作按空间分行 | 目录限制高度，详情紧随其后 |
| 不超过 600px | 16px 页面留白，触控高度至少 44px | 单列，长账号可折行，短按钮整行对齐 |

按内容可用宽度适配，参考 [Material 自适应窗口](https://developer.android.com/develop/ui/compose/layouts/adaptive/use-window-size-classes)。桌面采用[Ant Design 布局](https://ant.design/docs/spec/layout/)的固定导航与弹性内容结构，配合原生 Grid 和 Flex。不给旧组件再套一套栅格。

## 令牌

共用令牌在 [apple/tokens.css](apple/tokens.css)，主题与旧组件映射在 [apple/apple.css](apple/apple.css)。新组件先复用语义变量。沿用 [Fluent 2](https://fluent2.microsoft.design/layout) 的 4px 间距节奏，按 [Carbon](https://carbondesignsystem.com/elements/spacing/overview/) 和 [Atlassian](https://atlassian.design/foundations/spacing) 的做法集中命名与复用尺寸。下列数值是本项目约定。

| 用途 | 令牌及尺寸 |
| --- | --- |
| 间距 | `--s1` 至 `--s8` 对应 4、8、12、16、20、24、28、32px。图文 8px，同组控件 12px，面板间距 `--gap` 20px，内边距 `--pad` 24px |
| 文字 | 系统字体与苹方。页标题 `--title` 32px，分区 `--heading` 19px，正文 `--body-size` 15px，控件 `--size` 14px，辅助 `--caption` 13px。数值等宽，姓名和关键状态优先保留 |
| 容器 | 控件 `--radius-control` 12px，分组 `--radius-inset` 16px，面板 `--radius-card` 20px，主按钮为胶囊形。触控尺寸 `--tap` 桌面 40px、手机 44px |
| 颜色 | 分组底色、白色表面、细分隔线。蓝色用于选中和操作，警告与异常带文字。亮暗主题沿用 `--panel`、`--label`、`--muted`、`--line`、`--blue`、`--tint` |

焦点必须清晰，键盘能到达所有操作。弹窗保留标题、返回和可滚动正文，关闭后尽量回到触发位置。遵循系统减少动态效果偏好。长文本允许换行或提供完整详情，禁止靠遮挡和隐藏溢出掩盖问题。

## 业务信息

- 身份按用途归类。平台开通与手动绑定共享详情入口风格，标记来源。标明只读数据，分别显示登记、启停、继承和托管情况。每把 AK 保留脱敏尾号。搜索无结果时不显示上次选择的授权或删除操作。
- 权限来源、组成员影响、范围、过期时间与审批条件保留在原业务流程。凭据只走原验密下载，不在页面、剪贴板、截图或测试报告里出现明文。
- 在服务器隔离环境构建并截图。按[验收技能](.agents/skills/egress-apple-ui/SKILL.md)检查亮暗、桌面与手机、各角色、弹窗和异常状态。发现偏差先修，再用相同条件重截。部署和回退见 [Apple 入口说明](apple/DESIGN.md)。

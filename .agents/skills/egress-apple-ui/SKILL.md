---
name: egress-apple-ui
description: 修改或评审数据安全工作台的页面、表单、导航、图表、弹窗、样式或移动端布局时，按项目 Apple 设计规范实现并完成隔离浏览器截图验收。
---

# 工作台界面验收

1. 先读项目 [DESIGN.md](../../../DESIGN.md)、两级 AGENTS.md 和 [构建说明](../../../apple/DESIGN.md)。用 Hallmark 的应用模式规划信息层级，再按 Ponytail Full 实现。找到同一操作在原工作台的触发器、权限判断、接口和错误状态。
2. 复用已有组件与 [tokens.css](../../../apple/tokens.css)。保留原角色边界、验密、确认、告警、下载和操作记录。需要增加业务规则时先确认。
3. 更新 [check.py](../../../apple/check.py) 中的合成用例，覆盖改动的交互、失败和空状态。只在服务器隔离工作区用新目录构建，使用已配置 Playwright 的 Python 和 Chromium。

   ```sh
   python3 apple/build.py out/apple
   CAPTURE=1 CHROME=/path/to/chromium python3 apple/check.py out/apple
   ```

4. 查看实际截图中的长姓名、长账号、状态文字、按钮对齐、表单留白、亮暗对比和键盘焦点。检查桌面、平板、窄屏和布局切换边缘。验证弹窗可滚动关闭、导航返回、搜索无结果和重新选择。不能用页面宽度断言代替看图。
5. 修复问题，在新输出目录重建并复看同一截图。只保存隔离数据的截图，勿提交制品。同步业务文档，按 AGENTS.md 验证测试入口并记录实际覆盖范围和未验证项。

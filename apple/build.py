"""Build an independent /apple/ UI from this checkout. Run in an isolated directory."""
import re
import shutil
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
static = root / 'java/src/main/resources/static'
out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=False)


def replace(source, old, new, count=1):
    if source.count(old) != count:
        raise ValueError(f'原界面结构已变化，请核对 Apple 入口 {old}')
    return source.replace(old, new)


# Keep relative asset URLs, the same API paths, and the original business scripts.
for name in ['ink.css', 'ink.js', 'workspace-ui.js', 'policy-index.js']:
    shutil.copyfile(root / name, out / name)
shutil.copyfile(root / 'apple/apple.js', out / 'apple.js')
tokens = (root / 'apple/tokens.css').read_text()
(out / 'apple.css').write_text(tokens + (root / 'apple/apple.css').read_text())

index = (root / 'index.html').read_text()
mode = re.search(r'^const javaMode=.*;$', index, re.M).group()
index = replace(index, mode, 'const javaMode=true;')
index = replace(index, '</head>', '<link rel="stylesheet" href="apple.css">\n</head>')
index = replace(index, '<script src="workspace-ui.js', '<script src="apple.js"></script>\n<script src="workspace-ui.js')
index = replace(index, "bridge.src='/review.js?v=first-login-1'", "bridge.src='/apple/review.js?v=policy-summary-1'")
index = replace(index, 'href="ink.css?v=12"', 'href="ink.css?v=policy-summary-1"')
grant = '<button class="primary" data-direct-grant>'
index = replace(index, grant, '<button type="button" class="secondary" data-reset-member>重置密码</button>' + grant)
(out / 'index.html').write_text(index)

review = replace((root / 'review.js').read_text(), "'/login.html", "'/apple/login.html", 3)
# Supply the exact numbers from the already requested OSS response to the chart.
anchor = "  }catch(err){box.textContent='流量查询失败"
review = replace(review, anchor, '   window.appleTraffic(box,value);\n' + anchor)
(out / 'review.js').write_text(review)

login = (static / 'login.html').read_text()
login = replace(login, 'src="/login.js"', 'src="/apple/login.js"')
login = replace(login, '</style>', tokens + (root / 'apple/login.css').read_text() + '\n</style>')
(out / 'login.html').write_text(login)
script = replace((static / 'login.js').read_text(), "'/login.html'", "'/apple/login.html'")
script = replace(script, "location.replace('/')", "location.replace('/apple/')")
script += "\nif(!changed && location.protocol==='https:' && !location.port)document.querySelector('small').textContent='生产环境 · 使用工作台账号登录';\n"
(out / 'login.js').write_text(script)

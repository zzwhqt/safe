"""服务器验收环境专用，只读取登录凭证并检查本人可见的页面。"""
from pathlib import Path
from os import environ
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright

origin = environ["SAFE_ACCEPTANCE_ORIGIN"].rstrip("/")
if urlsplit(origin).scheme != "https" or not urlsplit(origin).hostname:
    raise ValueError("请指定可信的验收站点 HTTPS 地址")
users = {}
live = environ.get("SAFE_TEST_RAM") == "1"
for line in Path("/var/lib/safe-public/本机登录.txt").read_text().splitlines():
    name, role, username, password = line.split("  ")
    users[username] = (name, password)

with sync_playwright() as playwright:
    browser = playwright.chromium.launch(executable_path=environ.get("SAFE_BROWSER"))
    for username in ["wang", "zhao", "cto", "ceo", "zhou"]:
        name, password = users[username]
        page = browser.new_page(locale="zh-CN")
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.set_default_timeout(12000)
        page.goto(origin)
        if page.url != origin + "/login.html":
            raise RuntimeError("登录页地址不符合预期")
        page.locator('[name="username"]').fill(username)
        page.locator('[name="password"]').fill(password)
        with page.expect_response(origin + "/api/workspace") as result:
            page.locator('form button').click()
        assert result.value.status == 200
        assert result.value.json()["id"] == username
        page.locator("#signout").wait_for()
        assert name in page.locator(".account-control").inner_text()
        page.locator("#change-password").click()
        assert page.locator("#password-change input[type=password]").count()==3
        assert page.locator("#password-change input[name=username]").input_value()==username
        page.keyboard.press("Escape")
        assert ("真实下发" if live else "云操作模拟") in page.locator("aside .foot").inner_text()
        if username == "wang":
            for route in ["projects", "delivery", "access", "notifications"]:
                page.locator(f'nav [data-page="{route}"]').click()
                assert page.locator("#app").inner_text().strip()
                if live and route=="access":
                    page.get_by_role("button",name="个人 AK 申请",exact=True).click()
                    page.locator("#dialog-title").wait_for()
                    assert not page.locator("#personal-ak-form select[name=root]").count()
                    if page.locator("#personal-ak-form").count():
                        ak=page.locator("#personal-ak-form")
                        ak.locator(".catalog-rows").wait_for()
                        for name in ("AliyunOSSReadOnlyAccess","AliyunECSReadOnlyAccess"):
                            ak.locator("input[type=search]").fill(name)
                            ak.locator(f'[data-pick="{name}"]').click()
                            ak.locator(f'.grant-tile.added[data-key="{name}"]').wait_for()
                        assert ak.locator("[name=policy]").count()==2
                        ak.locator(".primary:enabled").wait_for()
                        doc=ak.locator("[data-document]").input_value().lower()
                        assert "oss:" in doc and "ecs:" in doc
                    page.keyboard.press("Escape")
                    if page.locator('[data-personal-edit]').count():
                        page.locator('[data-access-card]').first.click()
                        audit=page.locator('#dialog .ram-audit')
                        audit.locator('.audit-head').wait_for(timeout=30000)
                        assert not audit.locator('[data-toggle],[data-pick]').count()
                        assert audit.locator('.inherited-grants').count()==1
                        audit.locator('[data-recheck]').click()
                        audit.locator('.audit-head').wait_for(timeout=30000)
                        page.keyboard.press("Escape")
                        page.locator('[data-personal-edit]').first.click()
                        picker=page.locator('#ram-change [data-add]')
                    elif not any(g['status']=='待 CTO 审批' for g in result.value.json()['grants']):
                        page.locator('[data-action="grant"]').click()
                        page.locator("#ram-create [data-document]").wait_for()
                        picker=page.locator('#ram-create [data-list]')
                    else:
                        picker=None
                    if picker is not None:
                        picker.locator('input[type=search]').wait_for()
                        policy='AliyunRAMFullAccess'
                        picker.locator('input[type=search]').fill(policy)
                        if picker.locator(f'[data-pick="{policy}"]').count():
                            picker.locator(f'[data-pick="{policy}"]').click()
                            tile=picker.locator(f'.grant-tile.added[data-key="{policy}"]')
                            tile.wait_for()
                            assert not picker.locator(f'[data-pick="{policy}"]').count()
                            picker.locator('[data-only]').click()
                            tile.locator('[data-toggle]').click()
                            assert not tile.count()
                            picker.locator('[data-only]').click()
                            assert picker.locator(f'[data-pick="{policy}"]').count()==1
                        page.keyboard.press("Escape")
        elif username == "cto":
            if live:
                with page.expect_response(origin+"/api/cloud/metrics",timeout=45000) as metrics:
                    page.get_by_role("button",name="查询云端",exact=True).click()
                assert metrics.value.status==200
                assert "instances" in metrics.value.json() or "ecsError" in metrics.value.json()
            page.locator('nav [data-page="permission-review"]').click()
            assert page.locator('#app h2').all_text_contents()==['待审批','审批记录']
            ledger=result.value.json()
            expected={"待审批":set(),"审批记录":set()}
            for family,key in [('grants','grants'),('personal','personal'),('oss','oss'),('sharedAk','sharedAk'),('program','programKeys'),('projectRole','projectRoles')]:
                for row in ledger.get(key,[]):
                    lane='待审批' if row['status'] in ['待审批','待 CTO 审批'] else '审批记录'
                    expected[lane].add(f"{family}-{row['id']}")
            for lane,ids in expected.items():
                rows=page.locator(f'#app [aria-label="{lane}"] [data-approval]')
                assert rows.count()==len(ids) and set(rows.evaluate_all('xs=>xs.map(x=>x.dataset.approval)'))==ids
        page.locator("#signout").click()
        page.wait_for_url(origin + "/login.html")
        assert page.request.get(origin + "/api/workspace").status == 401
        assert not errors, errors
        print(username, "OK", flush=True)
        page.close()
    browser.close()

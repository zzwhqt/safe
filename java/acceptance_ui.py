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
        assert ("真实下发" if live else "云操作模拟") in page.locator("aside .foot").inner_text()
        if username == "wang":
            for route in ["projects", "delivery", "access", "notifications"]:
                page.locator(f'nav [data-page="{route}"]').click()
                assert page.locator("#app").inner_text().strip()
                if live and route=="access":
                    page.get_by_role("button",name="个人 AK 申请",exact=True).click()
                    page.locator("#personal-ak-form textarea").wait_for()
                    assert not page.locator("#personal-ak-form select").count()
                    page.keyboard.press("Escape")
                    if not result.value.json()["targets"]:
                        page.locator('[data-action="grant"]').click()
                        page.locator("#ram-create .primary:enabled").wait_for()
                        page.keyboard.press("Escape")
        elif username == "cto":
            if live:
                with page.expect_response(origin+"/api/cloud/metrics",timeout=45000) as metrics:
                    page.get_by_role("button",name="查询云端",exact=True).click()
                assert metrics.value.status==200
                assert "instances" in metrics.value.json() or "ecsError" in metrics.value.json()
            page.locator('nav [data-page="permission-review"]').click()
        page.locator("#signout").click()
        page.wait_for_url(origin + "/login.html")
        assert page.request.get(origin + "/api/workspace").status == 401
        assert not errors, errors
        print(username, "OK", flush=True)
        page.close()
    browser.close()

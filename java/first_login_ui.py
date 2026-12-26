"""离线首登回归。工作台资源来自本次构建，所有接口使用虚构响应。"""
from pathlib import Path
from playwright.sync_api import sync_playwright
import os

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = 'https://workspace.invalid'
USER = dict(id='lihong', account='lihong', name='示例员工', ramAccountId='ram-lihong',
            corporate=True, role='developer', initialPassword=True)
NORMAL = dict(USER, initialPassword=False, sandbox=True, projects=[], version=1,
              teamDirectory=[dict(login='lihong', name='示例员工', id='ram-lihong', supported=True)])

def check(browser, width):
    page = browser.new_page(viewport={'width': width, 'height': 740})
    page.set_default_timeout(4000)
    requests, errors = [], []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    workspace = USER

    def respond(route):
        req = route.request
        url = req.url.split('?')[0]
        resources = ['index.html', 'review.js', 'ink.css', 'ink.js', 'workspace-ui.js', 'policy-index.js']
        if url in [ORIGIN + '/' + f for f in resources] or url == ORIGIN + '/':
            return route.fulfill(path=ROOT / (url.split('/')[-1] or 'index.html'))
        if url == ORIGIN + '/api/csrf':
            return route.fulfill(json={'token': 'test-only'})
        if url == ORIGIN + '/api/workspace':
            return route.fulfill(json=workspace)
        if url == ORIGIN + '/api/workspace/version' and workspace is NORMAL:
            return route.fulfill(json={'version': 1})
        if url == ORIGIN + '/api/me/password':
            assert req.method == 'POST' and req.headers['x-csrf-token'] == 'test-only'
            assert set(req.post_data_json) == {'currentPassword', 'newPassword', 'confirmation'}
            requests.append('change')
            return route.fulfill(json={'changed': True})
        if url == ORIGIN + '/login.html':
            return route.fulfill(body='login', content_type='text/html')
        errors.append(url)
        return route.abort()

    page.route('**/*', respond)
    page.goto(ORIGIN)
    page.wait_for_selector('#password-change, main:not(:empty)')
    form = page.locator('#password-change')
    assert form.is_visible(), page.locator('main').inner_text()[:80]
    assert not page.locator('nav').is_visible()
    assert not page.locator('#change-password').count()
    assert not requests and not errors, errors
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    page.keyboard.press('Escape')
    page.get_by_role('button', name='修改工作台密码').click()
    form.locator('[name=currentPassword]').fill('example-old')
    form.locator('[name=newPassword]').fill('example-new')
    form.locator('[name=confirmation]').fill('incorrect')
    form.locator('button').click()
    assert '不一致' in form.locator('[role=alert]').inner_text()
    assert not requests
    form.locator('[name=confirmation]').fill('example-new')
    form.locator('button').click()
    page.wait_for_url(ORIGIN + '/login.html?changed=1')
    assert requests == ['change'] and not errors, errors
    workspace = NORMAL
    page.goto(ORIGIN)
    page.locator('nav [data-page=access]').click()
    page.wait_for_selector('nav [data-page=access][aria-current=page]')
    assert not page.locator('nav [data-page=permission-review]').is_visible()
    assert page.locator("nav [data-page=developer-home]").is_visible()
    assert not form.is_visible() and not errors, errors
    page.close()
    print('OK', width)

if __name__ == '__main__':
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv('CHROMIUM'))
        for size in (1280, 390):
            check(browser, size)
        browser.close()

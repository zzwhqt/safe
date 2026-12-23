"""在独立 MySQL 验收库运行。仅允许无云凭证的本机测试进程。"""
import os
from playwright.sync_api import sync_playwright

origin = "http://127.0.0.1:18781"
with sync_playwright() as engine:
    browser = engine.chromium.launch(executable_path=os.environ["SAFE_BROWSER"], args=["--no-sandbox"])
    page = browser.new_page()
    errors = []
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.set_default_timeout(10000)
    page.goto(origin + "/login.html")
    page.fill('[name=username]', 'wang')
    page.fill('[name=password]', os.environ["FIXTURE_PASS"])
    page.click('form button')
    page.wait_for_selector('#signout')
    page.click('nav [data-page=projects]')
    page.click('[data-action=new-project]')
    for name, value in [('name', '浏览器创建'), ('customer', '隔离验收'), ('amount', '0.01'), ('hours', '1')]:
        page.fill(f'#dialog [name={name}]', value)
    page.locator('#dialog [name=deadline]').evaluate("(el)=>{el.value='2029-01-01T10:00';el.dispatchEvent(new Event('change',{bubbles:true}))}")
    with page.expect_response('**/api/workspace/commands') as saved:
        page.click('#dialog [data-form=new-project] button.primary')
    assert saved.value.ok, saved.value.status
    page.locator('[data-submit-project]').click()
    assert page.input_value('[name=readSource]').splitlines() == [
        'oss://egoscale-v3/', 'oss://egoscale-v4/', 'oss://egoscale-v5/', 'oss://egoscale-v6/',
        'oss://egoscale-deliver/', 'oss://egoscale-tasks/raw/', 'oss://egoscale-tasks/undistort_raw/']
    page.locator('#dialog').get_by_text('包括其他项目的资源',exact=False).wait_for()
    page.fill('[name=readSource]', 'oss://sample/modified/')
    page.locator('[name=manifest]').focus()
    page.wait_for_selector('[name=manifest] option[value="SHARED-SAMPLE-02@v1"]',state='attached')
    page.select_option('[name=manifest]','SHARED-SAMPLE-02@v1')
    page.get_by_text('工时超出',exact=False).first.wait_for()
    page.fill('[name=title]','保留的草稿')
    page.keyboard.press('Escape')
    page.evaluate("()=>{closeDialog();openDeliveryForm(memberProjects.find(p=>p.name==='浏览器创建').id)}")
    page.wait_for_function("()=>document.querySelector('[name=manifest]').value==='SHARED-SAMPLE-02@v1'")
    assert page.input_value('[name=title]')=='保留的草稿'
    assert page.input_value('[name=readSource]')=='oss://sample/modified/'
    page.reload()
    page.wait_for_selector('#signout')
    page.click('nav [data-page=projects]')
    page.locator('[data-project-card]').filter(has_text='浏览器创建').first.wait_for()
    assert not errors, errors
    print('浏览器真实提交、超计划、草稿及刷新回查通过')
    for login in ("cto", "ceo"):
        role_page = browser.new_page()
        role_page.set_default_timeout(10000)
        role_page.on("pageerror", lambda err: errors.append(str(err)))
        role_page.goto(origin + "/login.html")
        role_page.fill('[name=username]', login)
        role_page.fill('[name=password]', os.environ["FIXTURE_PASS"])
        with role_page.expect_response("**/api/workspace") as opened:
            role_page.click('form button')
        assert opened.value.ok and opened.value.json()["role"] == login
        role_page.wait_for_selector('#signout')
        if login == "cto":
            role_page.click('nav [data-page=access]')
            # Isolated MySQL has no cloud operator. Render one failed task to check the recovery form without submitting it.
            role_page.evaluate("""()=>{state.executions=[{task:'fixture',state:'需核对',family:'program',subject:'测试组',
                actor:'cto',started:'2026-01-01',steps:[],request_ref:'1'}];reviewBridge.livePanel()}""")
            role_page.locator("[data-executions] summary").first.click()
            role_page.locator("[data-executions] details summary").first.click()
            role_page.click("[data-resolve]")
            assert role_page.locator("#dialog [name=evidence]").is_visible()
            assert not role_page.locator("#dialog form").evaluate("f=>f.checkValidity()")
        else:
            assert "executions" not in opened.value.json()
            assert not role_page.locator("[data-executions]").count()
        assert not errors, errors
        print(login, '页面检查通过')
    browser.close()

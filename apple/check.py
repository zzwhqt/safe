"""Offline acceptance. All requests, including login and cloud metrics, are intercepted."""
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
import json
import os
import sys
import time

base = 'https://isolated.invalid/apple/'
dist = Path(sys.argv[1]).resolve()
areas = {'cto':['overview','access','permission-review','projects','delivery','alerts'],
         'ceo':['ceo-home'], 'developer':['developer-home','access','projects','delivery','notifications']}


def fixture(role):
    members = [dict(name=name, login=login, id=uid, supported=True, console=i==0, ak=i==0)
               for i,(name,login,uid) in enumerate([('林青','linqing','ram-user-linqing'),
                   ('陈舟','chenzhou','ram-user-chenzhou'),('顾云','guyun','ram-user-guyun')])]
    deliveries = []
    for i,title in enumerate(['多视角采集数据','视频水印项目','室内场景数据']):
        batch = dict(id=i+11, name=title, status='formal_packaging', tasks=1200,
                     packagedSeconds=3600*(400-i*87), totalSeconds=3600*500)
        deliveries.append(dict(title=title, projectId='order-1', sender='林青', requester='林青',
            batch='REQ-'+str(121-i), status='待审批', totalHours=500, packagedHours=400-i*87,
            total=1200, max=2000, due='2028-12-26T18:00', plannedAt='2027-05-20T00:00',
            timeline=[dict(label='创建交付申请',at=1798156800000-i*1000,sequence=1,actor='林青',note='')],
            revision=1, target='', sourceManifest=dict(source='pipeline',batches=[batch],total=1200)))
    order = dict(id='order-1', ownerId='linqing', createdAt='2026-12-15T00:00:00Z',
            spec=dict(memberIds=[], name='场景采集', customer='示例客户', deadline='2028-12-30T00:00:00Z',
                      targetSeconds=3600*1500, targetBytes=6000000000000), deliveries=deliveries)
    user = members[0] if role=='developer' else dict(name='林舟',login=role,id=role)
    data=dict(id=user['login'],name=user['name'],role=role,account=user['login'],ramAccountId=user['id'],
                sandbox=True,corporate=True,version=1,pipelineVersion=0,connected=True,cloudState='隔离',
                projects=[order],teamDirectory=members,programMode=True,targets=[],eligible=[m['id'] for m in members],
                programKeys=[dict(id=80,root=1,project='场景采集',actor='林青',status='待审批',
                                  requestedAt=1798156800000)] if role=='cto' else [])
    if role in ('cto','developer'):
        data['targets']=[dict(id=members[0]['id'],name='safe-member-ram-linqing')]
        data['programKeys'].append(dict(id=81,applicant='linqing',keyState='Active',status='已批准',
            name='safe-member-ak-linqing',masked='LTAI****k832',requestedAt=1798156800000))
        data['oss']=[dict(root=40,id=40,name='视频水印项目',status='已批准',ids=[members[0]['id'],members[1]['id']],
            owners=[members[0]['id']],creator=5,createdAt=1798156800000,created='2026-12-25 12:00',
            owner='林青',rules=[],final=[],purpose='视频水印项目',reason='视频水印项目')]
        data['archivedRam']=[
            dict(uid='40',member='linqing',usage='memberRam',name='archive-lin',canApply=True,
                 keys=[dict(masked='LTAI••••a801',status='Active',created='2025-12-01')]),
            dict(uid='41',member='chenzhou',usage='memberAk',name='ingest-east',canApply=True,
                 keys=[dict(masked='LTAI••••m499',status='Inactive',created='2025-12-02'),
                       dict(masked='LTAI••••h531',status='Active',created='2025-12-04')]),
            dict(uid='42',root=40,usage='projectAk',name='media-team',canApply=True,
                 keys=[dict(masked='LTAI••••'+suffix,status=status,created='2025-12-03')
                       for suffix,status in [('x421','Active'),('p987','Inactive')]])]
        if role=='developer':
            data['archivedRam']=[x for x in data['archivedRam'] if x.get('member')!='chenzhou']
    return data


def login_flow(browser):
    """Exercise the real login scripts against a local, synthetic HTTP contract."""
    page=browser.new_page(viewport=dict(width=390,height=844),service_workers='block')
    page.set_default_timeout(3500)
    errors=[]
    writes=[]
    data=fixture('cto')
    page.on('pageerror',lambda e:errors.append(e.stack))
    def serve(route):
        req=route.request
        url=urlsplit(req.url)
        path=url.path
        if url.hostname=='isolated.invalid':
            if path.startswith('/apple/'):
                f=dist/(path[7:] or 'index.html')
                if f.parent==dist and f.is_file():
                    return route.fulfill(path=f)
            if path in ('/api/login','/api/logout','/api/me/password') and req.method=='POST':
                assert req.headers.get('x-csrf-token')=='fixture'
                writes.append(path)
                return route.fulfill(status=204)
            if req.method=='GET' and path.startswith('/api/'):
                if path=='/api/workspace' and not data:
                    return route.fulfill(status=401)
                return route.fulfill(json={'/api/csrf':dict(token='fixture'),'/api/workspace':data,
                    '/api/feishu/status':dict(enabled=True,canBind=True,bound=False),
                    '/api/workspace/version':dict(version=1,pipelineVersion=0)}.get(path,{}))
        errors.append('unknown request '+path)
        return route.abort()
    page.route('**/*',serve)
    L=page.locator
    page.goto('https://isolated.invalid:8443/apple/login.html')
    assert '测试环境' in L('small').first.inner_text()
    page.goto(base+'login.html')
    L('#feishu-login:enabled').wait_for()
    assert '生产环境' in L('small').first.inner_text()
    if os.getenv('CAPTURE'):
        page.screenshot(path='login.jpg',quality=88)
    L('[name=username]').fill('fixture')
    L('[name=password]').fill('demo-only')
    L('form button').click()
    try:
        L('.apple-ready').wait_for()
    except Exception:
        print('Login failed',errors,flush=True)
        raise
    L('[aria-label="打开导航"]').click()
    L('.ink-user summary').click()
    L('#signout').click()
    page.wait_for_url(base+'login.html')
    data=dict(id='fixture',initialPassword=True)
    page.goto(base)
    L('#password-change').wait_for()
    assert not L('nav').is_visible()
    for field,value in [('currentPassword','mock-old'),('newPassword','mock-new'),('confirmation','mock-new')]:
        L(f'[name={field}]').fill(value)
    L('#password-change button').click()
    page.get_by_text('工作台密码已更新', exact=False).wait_for()
    assert page.url==base+'login.html',page.url
    data={}
    page.goto(base)
    page.wait_for_url(base+'login.html')
    assert writes==['/api/login','/api/logout','/api/me/password'],writes
    assert not errors,errors
    print('OK login, signout, first password, expired session (simulated)',flush=True)
    page.close()


def feishu_flow(browser):
    page=browser.new_page(viewport=dict(width=1280,height=840),service_workers='block')
    page.set_default_timeout(4000)
    errors=[]
    data=fixture('cto')
    data['name']='技术负责人'
    status=dict(enabled=True,canBind=True,bound=False,binding='fixture-version')
    actions=[]
    submissions=[]
    page.on('pageerror',lambda e:errors.append(e.stack))
    def serve(route):
        req=route.request
        url=urlsplit(req.url)
        path=url.path
        if url.hostname=='accounts.feishu.cn':
            return route.fulfill(content_type='text/html',
                body=f'<script>location.replace("{base}login.html?state=test&code=fixture")</script>')
        if url.hostname=='isolated.invalid':
            if path.startswith('/apple/'):
                f=dist/(path[7:] or 'index.html')
                if f.parent==dist and f.is_file():
                    return route.fulfill(path=f)
            if req.method=='GET' and path.startswith('/api/'):
                return route.fulfill(json={'/api/csrf':dict(token='fixture'),'/api/workspace':data,
                    '/api/feishu/status':status,'/api/workspace/version':dict(version=1,pipelineVersion=0)}.get(path,{}))
            if req.method=='POST' and req.headers.get('x-csrf-token')=='fixture':
                if path=='/api/feishu/start':
                    actions.append(req.post_data_json['action'])
                    return route.fulfill(json=dict(url='https://accounts.feishu.cn/open-apis/authen/v1/authorize'))
                if path=='/api/feishu/unbind':
                    assert status['bound'] and req.post_data_json['binding']=='fixture-version'
                    if req.post_data_json['proof']!='fixture':
                        return route.fulfill(status=403,json=dict(message='工作台登录密码错误'))
                    status.update(bound=False,canBind=True)
                    return route.fulfill(json=dict(bound=False))
                if path=='/api/feishu/finish':
                    assert page.url==base+'login.html',page.url
                    if req.post_data_json['state']=='expired':
                        return route.fulfill(status=403,body='')
                    if req.post_data_json['state']=='profile':
                        return route.fulfill(status=502,json=dict(message='未能从飞书获取用户身份。（F2）'))
                    if not req.post_data_json['code']:
                        return route.fulfill(status=400,json=dict(message='未完成飞书授权。'))
                    assert req.post_data_json==dict(code='fixture',state='test')
                    if actions[-1]=='login' and not status['bound']:
                        return route.fulfill(json=dict(result='needsBinding',ticket='fixture-link'))
                    status.update(bound=True,canBind=actions[-1]=='bind')
                    return route.fulfill(json=dict(result='bound' if status['canBind'] else 'login'))
                if path=='/api/login':
                    fields=req.post_data_json
                    assert fields['feishuBinding']=='fixture-link' and fields['username']=='linqing'
                    submissions.append(path)
                    if len(submissions)==1:
                        return route.fulfill(status=401)
                    if len(submissions)==2:
                        return route.fulfill(status=409,content_type='text/plain;charset=UTF-8',
                            body='该工作台账号已绑定飞书，无法重复绑定。')
                    status.update(bound=True,canBind=True)
                    return route.fulfill(status=204)
        errors.append('unknown request '+path)
        return route.abort()
    page.route('**/*',serve)
    L=page.locator
    page.goto(base)
    L('.ink-user summary').click()
    L('#feishu-bind:enabled + #change-password').wait_for()
    if os.getenv('CAPTURE'):
        page.screenshot(path='feishu-menu.jpg',quality=88)
    L('#feishu-bind').click()
    try:
        page.get_by_text('飞书已绑定，下次可使用飞书登录').wait_for()
    except Exception:
        print('Binding flow failed',urlsplit(page.url).path,actions,errors,flush=True)
        raise
    L('.ink-user summary').click()
    assert L('#feishu-bind:enabled').inner_text()=='解绑飞书'
    status['canBind']=False
    page.goto(base+'login.html')
    L('#feishu-login:enabled').click()
    L('.apple-ready').wait_for()
    L('.ink-user summary').click()
    L('#feishu-bind:enabled').click()
    form=L('#feishu-unbind')
    form.get_by_text('取消').click()
    assert status['bound'] and not form.count()
    L('.ink-user summary').click()
    L('#feishu-bind').click()
    page.set_viewport_size(dict(width=390,height=820))
    form.locator('input').fill('wrong')
    form.get_by_text('确认解绑').click()
    form.get_by_text('工作台登录密码错误').wait_for()
    assert not form.locator('input').input_value() and status['bound']
    assert form.evaluate('e=>e.scrollWidth<=e.clientWidth+1')
    if os.getenv('CAPTURE'):
        page.screenshot(path='feishu-unbind.jpg',quality=88)
    form.locator('input').fill('fixture')
    form.get_by_text('确认解绑').click()
    page.get_by_text('飞书已解绑，当前登录保留').wait_for()
    assert page.url.startswith(base) and not status['bound'] and not form.count()
    L('#feishu-bind:enabled').wait_for(state='attached')
    assert L('#feishu-bind').inner_text()=='绑定飞书'
    page.goto(base+'login.html?error=access_denied&state=test')
    page.get_by_text('未完成飞书授权。').wait_for()
    assert L('form button').is_enabled() and page.url==base+'login.html'
    for state,reason in [('expired','工作台会话校验失败'),('profile','未能从飞书获取用户身份')]:
        page.goto(base+'login.html?code=fixture&state='+state)
        L('#message').filter(has_text=reason).wait_for()
        assert L('form button').is_enabled() and page.url==base+'login.html'
    status['bound']=False
    for i,(width,scheme) in enumerate([(320,'light'),(1280,'dark')]):
        page.set_viewport_size(dict(width=width,height=820))
        page.emulate_media(color_scheme=scheme)
        L('#feishu-login:enabled').click()
        page.get_by_role('button',name='绑定并登录').wait_for()
        assert page.url==base+'login.html' and L('[name=username]').evaluate('e=>e===document.activeElement')
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        if os.getenv('CAPTURE'):
            page.screenshot(path=f'link-{width}.jpg',quality=88)
        L('[name=username]').fill('linqing')
        if i==0:
            L('[name=password]').fill('wrong')
            L('form button').click()
            page.get_by_text('账号或密码不正确',exact=False).wait_for()
            assert L('[name=password]').input_value()==''
        L('[name=password]').fill('fixture')
        L('form button').click()
        if i==0:
            page.get_by_text('该工作台账号已绑定飞书，无法重复绑定。').wait_for()
            assert not L('input').count()
            if os.getenv('CAPTURE'):
                page.screenshot(path='link-conflict.jpg',quality=88)
            page.get_by_role('button',name='返回登录页').click()
            L('#feishu-login:enabled').wait_for()
            assert not L('[name=feishuBinding]').count()
        else:
            L('.apple-ready').wait_for()
            L('.ink-user summary').click()
            L('#feishu-bind:enabled').wait_for()
            assert L('#feishu-bind').inner_text()=='解绑飞书'
    assert actions==['bind','login','login','login'] and len(submissions)==3 and not errors,(actions,errors)
    print('OK Feishu binding, sign-in and cancellation (simulated)',flush=True)
    page.close()


def policy_search_flow(page,capture):
    page.locator('[data-team-menu="shared"]').click()
    form=page.locator('#team-form')
    query=form.get_by_role('searchbox',name='搜索权限')
    rows=form.locator('.catalog-rows')
    reason=form.locator('textarea[name=reason]')
    reason.fill('保留已填的申请原因')
    query.click()
    query.evaluate("el=>el.scrollIntoView({block:'center'})")
    before=[field.bounding_box()['y'] for field in (query,reason)]
    rows.evaluate('el=>el.scrollTop=el.scrollHeight')
    for word,count in [('Fixture',6),('OSS',1),('OSSzzz',0),('只读',1),('',6)]:
        query.fill(word)
        assert rows.locator('.catalog-line').count()==count
        after=[field.bounding_box()['y'] for field in (query,reason)]
        assert query.evaluate('el=>el===document.activeElement')
        assert after==before,(word,before,after)
        assert rows.evaluate('el=>el.scrollTop')==0
        if word=='OSS':
            query.press('Enter')
            assert query.evaluate('el=>el===document.activeElement')
            assert reason.input_value()=='保留已填的申请原因'
            capture('policy-search')
    form.get_by_role('button',name='下一页').click()
    assert rows.locator('.catalog-line').count()==2
    form.get_by_label('策略类型').select_option('System')
    assert rows.locator('.catalog-line').count()==6
    page.keyboard.press('Escape')


def oss_form_flow(page,capture,queries):
    page.evaluate("()=>reviewBridge.teamForm('shared',ossRequests[0])")
    form=page.locator('#team-form')
    form.locator('[data-oss-add]').click()
    sheet=form.locator('.oss-sheet')
    bucket=sheet.locator('[data-bucket]')
    result=sheet.locator('[data-bucket-result]')
    append=sheet.locator('[data-append]')
    protect=sheet.locator('[data-no-overwrite]')
    document=form.locator('[data-document]')
    cards=form.locator('.grant-tile')
    reads=[sheet.locator(f'[data-op][value={op}]') for op in ('GetBucketInfo','ListObjects','GetObject')]
    writes=[sheet.locator(f'[data-op][value={op}]') for op in ('PutObject','DeleteObject')]
    for op in reads+writes:
        op.check()
    protect.check()
    assert all(op.is_enabled() and op.is_checked() for op in reads)
    assert all(op.is_disabled() and not op.is_checked() for op in writes)
    protect.uncheck()
    assert all(op.is_enabled() for op in writes)
    assert all(op.is_checked() for op in reads)
    for op in reads:
        op.uncheck()
    protect.check()
    for op in reads:
        op.check()

    append.click()
    assert '仅上传不覆盖需要指定桶名' in result.inner_text()
    assert not queries and not cards.count()
    bucket.fill('11')
    append.click()
    assert result.inner_text()=='桶名需要 3 至 63 个字符，当前为 2 个。'
    assert not queries and not cards.count()
    capture('oss-bucket-length')
    bucket.fill('example-guard')
    sheet.locator('[data-prefix]').fill('camera/raw')
    append.click()
    result.filter(has_text='桶地域查询失败').wait_for()
    assert not cards.count() and not form.evaluate('f=>f.ossGuards')
    assert not json.loads(document.input_value())['Statement']
    capture('oss-region-error')
    append.click()
    cards.filter(has_text='cn-shanghai').scroll_into_view_if_needed()
    assert queries==['bucket=example-guard']*2
    assert form.evaluate('f=>f.ossGuards')==[dict(bucket='example-guard',prefix='camera/raw/',region='cn-shanghai')]
    arn='acs:oss:*:*:example-guard'
    assert json.loads(document.input_value())['Statement']==[
        dict(Effect='Allow',Action='oss:GetBucketInfo',Resource=arn),
        dict(Effect='Allow',Action='oss:ListObjects',Resource=arn,Condition={'StringLike':{'oss:Prefix':'camera/raw/*'}}),
        dict(Effect='Allow',Action=['oss:GetObject','oss:PutObject'],Resource=arn+'/camera/raw/*'),
        dict(Effect='Allow',Action='oss:ListBuckets',Resource='*')]
    # Bucket metadata and the scoped directory are optional. The generated list card has a purpose.
    assert form.locator('[data-note]').evaluate_all('xs=>xs.map(x=>x.required)')==[False,False,True]
    assert not form.locator('.note-flag:visible').count()
    purposes=form.evaluate("f=>f.policyNotes(JSON.parse(f.querySelector('[data-document]').value))")
    assert purposes[:3]==['','',''] and purposes[3]
    capture('oss-guard')
    page.keyboard.press('Escape')
    page.evaluate("()=>reviewBridge.teamForm('shared',ossRequests[0])")
    form.locator('[data-oss-add]').click()
    reads[1].check()
    reads[2].check()
    append.click()
    cards.filter(has_text='OSS · 全部桶').first.wait_for()
    form.locator('[data-oss-add]').click()
    assert not any(op.is_checked() for op in reads+writes)
    bucket.fill('example-v3')
    writes[1].check()
    append.click()
    assert json.loads(document.input_value())['Statement']==[
        dict(Effect='Allow',Action='oss:ListObjects',Resource='acs:oss:*:*:*'),
        dict(Effect='Allow',Action=['oss:GetObject'],Resource='acs:oss:*:*:*/*'),
        dict(Effect='Allow',Action='oss:ListBuckets',Resource='*'),
        dict(Effect='Allow',Action=['oss:DeleteObject'],Resource='acs:oss:*:*:example-v3/*')]
    assert queries==['bucket=example-guard']*2
    capture('oss-global')
    notes="f=>f.policyNotes(JSON.parse(f.querySelector('[data-document]').value))"
    original=form.evaluate(notes)
    assert original[2] and form.locator('.note-flag:visible').count()==2
    form.locator('[data-json-open]').click()
    if not document.is_visible():
        form.locator('[data-edit-json]').click()
    document.fill(document.input_value()+' ')
    page.keyboard.press('Escape')
    assert form.evaluate(notes)==original
    assert form.locator('.note-flag:visible').count()==2
    page.keyboard.press('Escape')


def rename_team_flow(page,data,navigate,capture,renames):
    old='多视角采集与视频水印质量核验项目华东区域联合工作组'
    new='视频水印质量核验组'
    clouds=['safe-team-ram-duoshijiaocaijiyushipinshuiyinzhiliangheyan',
            'safe-team-ak-duoshijiaocaijiyushipinshuiyinzhiliangheyan','media-review-archive']
    owner=data['teamDirectory'][0]['id']
    team=dict(root=90,id=91,name=old,status='已批准',ids=[owner],owners=[owner],owner='林青',
              created='2026-12-25 12:00',rules=[],final=[],purpose='采集质量核验')
    data['oss']=[dict(team,cloudTarget=clouds[0]),dict(team,id=90),
                 dict(team,root=92,id=92,name='采集筹备组',localOnly=True),
                 dict(team,root=93,id=93,name='订单交付组',deliveryProject='order-1')]
    data['sharedAk']=[dict(team,id=94,teamOp='sharedAk',cloudTarget=clouds[1])]
    data['linkedGroups']=[dict(root=90,uid='95',usage='shared',name=clouds[2])]
    page.goto(base)
    L=page.locator
    L('.apple-ready').wait_for()
    cto=data['role']=='cto'
    navigate('[data-apple-tab="groups"]' if cto else '[data-page="access"]')
    regular=L('.access-card[data-group-detail="91"]')
    (L('.access-card[data-group-detail="93"]') if cto else regular).click()
    L('.group-overview').wait_for()
    assert not L('[data-rename-team]').count()
    page.keyboard.press('Escape')
    if not cto:
        return

    form=L('#rename-team')
    name=form.locator('[name=newName]')
    proof=form.locator('[data-proof][type=password][required]')
    groups=form.locator('[data-rename-groups]')
    submit=form.locator('button.primary')
    confirmations=[]
    def confirm(dialog):
        confirmations.append(dialog.message)
        if len(confirmations)==1:
            dialog.dismiss()
        else:
            dialog.accept()
    page.on('dialog',confirm)
    for theme in ('dark','light'):
        if theme=='light':
            L('[aria-label="切换至浅色"]').click()
        regular.click()
        if theme=='dark':
            assert L('#dialog-title').inner_text()==old
            capture('rename-detail')
        L('[data-rename-team]').click()
        name.fill(' '+new+' ')
        preview=groups.inner_text()
        assert old in form.inner_text() and all(g in preview for g in clouds)
        assert form.evaluate("""f=>[f,f.closest('.dialog-content'),...f.querySelectorAll('p,section,button')].every(
            el=>el.scrollWidth<=el.clientWidth+1 && el.getBoundingClientRect().left>=-1 &&
                el.getBoundingClientRect().right<=innerWidth+1)""")
        capture('rename-team-'+theme)
        proof.fill('fixture-proof')
        submit.click()
        if theme=='dark':
            assert not renames and proof.input_value()=='' and len(confirmations)==1
            page.keyboard.press('Escape')
            assert L('#dialog-title').inner_text()==old
            page.keyboard.press('Escape')
    form.locator('.form-result').filter(has_text='云组名同步失败').wait_for()
    data['version']=2
    peer=page.context.new_page()
    peer.route('**/*',lambda route:route.fulfill(content_type='text/html',body='<title>peer</title>'))
    peer.goto(base)
    peer.evaluate("new BroadcastChannel('workspace-refresh').postMessage('refresh')")
    peer.close()
    page.bring_to_front()
    page.get_by_text('有更新，可继续编辑，提交时核对',exact=True).wait_for(state='attached')
    assert not L('#toast').filter(has_text='云组名同步失败').count()
    capture('conflict')
    assert name.input_value().strip()==new and not proof.input_value() and old in regular.inner_text()
    proof.fill('fixture-proof')
    submit.click()
    form.wait_for(state='detached')
    assert new in regular.inner_text()
    assert renames==[(dict(root=90,base=91,name=old,newName=new),'company-ram')]*2
    local=L('.access-card[data-group-detail="92"]')
    for channel in ('shared','sharedAk'):
        local.click()
        L(f'[data-team-menu="{channel}"]').click()
        form_json=L('#team-form')
        form_json.locator('[data-json-open]').click()
        area=form_json.locator('[data-document]')
        warn=form_json.locator('[data-json-error]')
        rule=dict(Effect='Allow',NotAction=['oss:DeleteObject','oss:DeleteObjectVersion','oss:DeleteBucket'],
                  Resource=['acs:oss:*:*:sample-bucket','acs:oss:*:*:sample-bucket/*'])
        for bad in (dict(rule,Action='oss:*'),dict(rule,Resource='*'),dict(rule,NotAction=[])):
            area.fill(json.dumps(dict(Version='1',Statement=[bad])))
            assert form_json.locator('button.primary').last.is_disabled()
            assert 'NotAction' in warn.inner_text()
        draft=dict(Version='1',Statement=[rule,dict(Effect='Allow',Action='oss:DeleteObject',
                                                     Resource='acs:oss:*:*:sample-bucket/tools/*')])
        area.fill(json.dumps(draft,indent=2))
        assert '未列出的操作' in warn.inner_text(),warn.inner_text()
        assert json.loads(area.input_value())==draft
        capture('oss-exclusion-'+channel)
        page.keyboard.press('Escape')
        assert '含排除操作' in form_json.inner_text()
        tiles=form_json.locator('.policy-tile')
        assert form_json.locator('.note-flag:visible').count()==2
        capture('shared-note-missing-'+channel)
        assert not form_json.evaluate('f=>f.checkValidity()')
        note=tiles.first.locator('[data-note]')
        note.wait_for()
        note.fill('   ')
        assert note.get_attribute('aria-invalid')=='true'
        note.fill('限定桶内操作')
        assert note.get_attribute('aria-invalid')=='false'
        page.keyboard.press('Escape')
        assert not tiles.first.locator('.note-flag').is_visible()
        assert tiles.last.locator('.note-flag').is_visible()
        assert form_json.evaluate("f=>f.policyNotes(JSON.parse(f.querySelector('[data-document]').value))")==['限定桶内操作','']
        tiles.last.locator('[data-toggle]').click()
        assert not form_json.locator('.note-flag:visible').count()
        page.keyboard.press('Escape')
        L('.group-overview').wait_for()
        page.keyboard.press('Escape')
        local.wait_for()
    local.click()
    L('[data-rename-team]').click()
    assert '仅修改工作台组名' in groups.inner_text()
    name.fill('采集准备组')
    capture('rename-empty')
    proof.fill('fixture-proof')
    submit.click()
    form.wait_for(state='detached')
    assert '采集准备组' in local.inner_text()
    assert renames[2:]==[(dict(root=92,base=92,name='采集筹备组',newName='采集准备组'),None)]
    assert len(confirmations)==3 and all(all(s in msg for s in [old,new,*clouds]) for msg in confirmations)
    page.remove_listener('dialog',confirm)


def key_list_flow(page,capture,inventory):
    L=page.locator
    L('[data-cloud-view=keys]').click()
    rows=L('[data-key-row]')
    rows.first.wait_for()
    assert rows.count()==4 and inventory['calls']==1
    assert '未归属' in rows.first.inner_text() and '平台创建' in rows.last.inner_text()
    assert not L('[data-cloud-list] [data-key-op],[data-cloud-list] [data-key-usage]').count()
    assert '手动绑定' in rows.nth(1).inner_text() and '已托管' in rows.nth(1).inner_text()
    assert '停用' in rows.nth(2).inner_text() and '未托管' in rows.first.inner_text()
    assert '1 个账号未完整读取' in L('[data-cloud-list] summary').inner_text()
    for width in [320,390,760,761,1080,1081,1440] if page.viewport_size['width']==1440 else [page.viewport_size['width']]:
        page.set_viewport_size(dict(width=width,height=940))
        assert L('[data-cloud-list]').evaluate('(el)=>el.scrollWidth<=el.clientWidth+1')
        assert rows.evaluate_all('rows=>rows.every(el=>el.scrollWidth<=el.clientWidth+1)')
    L('#toast').wait_for(state='hidden',timeout=6000)
    capture('all-keys')
    L('[aria-label="切换至深色"]').click()
    capture('all-keys-dark')
    L('[aria-label="切换至浅色"]').click()
    L('[data-key-filter=Inactive]').click()
    assert rows.count()==1 and '视频水印' in rows.first.inner_text()
    L('[data-key-filter=unassigned]').click()
    assert rows.count()==1 and 'pending' in rows.first.inner_text()
    L('[data-key-filter=all]').click()
    search=L('[aria-label="搜索密钥"]')
    for query,count in [('a123',2),('视频水印',2),('linqing',1),('无此归属',0)]:
        search.fill(query)
        assert rows.count()==count
    assert '没有匹配的密钥' in L('[data-key-results]').inner_text()
    search.fill('pending')
    rows.first.locator('[data-preview-index]').click()
    L('[data-account-preview] .policy-tile').first.wait_for()
    page.keyboard.press('Escape')
    inventory['mode']='error'
    L('[data-refresh-inventory]').click()
    L('[data-cloud-list] [role=alert]').wait_for()
    assert not rows.count()
    inventory['mode']='empty'
    L('[data-cloud-list] button').click()
    L('[data-key-results]').get_by_text('当前云账号暂无 AK').wait_for()
    inventory['mode']='normal'
    L('[data-refresh-inventory]').click()
    rows.first.wait_for()
    assert rows.count()==4
    L('[data-cloud-view=users]').click()


def key_card_request(route,role,access):
    req=route.request
    assert req.method=='POST' and req.headers.get('x-csrf-token')=='fixture'
    body=req.post_data_json
    op=body.pop('op')
    if op in ('login','loginIps'):
        if op=='login':
            return route.fulfill(json=dict(lastLoginAt='2026-12-23T04:15:00Z'))
        return route.fulfill(json=dict(days=7,ips=[dict(ip='2001:db8::12',at='2026-12-23T04:15:00Z')]))
    tail=body['masked'][-4:]
    state=access['states'][tail]
    if tail=='k832':
        target=dict(kind='program',ref='81',masked='LTAI****k832')
    else:
        target=dict(kind='bound',ref='42',revision=7,masked='LTAI••••'+tail,created='2025-12-03')
    cto=role=='cto'
    owner=role=='developer' and (tail=='k832' or access['owner'])
    usage=cto or (owner or access['reader']) and state!='unavailable'
    seq=len(access['writes'])+1
    stamp=f'fixture-{tail}-{seq}'
    allowed=dict(grant=owner and state in ('available','revoked'),revoke=owner and state=='granted',
                 download=cto and state=='granted')
    if op=='status':
        assert body==target
        return route.fulfill(json=dict(seq=seq,stamp=stamp,state=state,canUsage=usage,canRotate=cto and state!='unavailable',
            canGrant=allowed['grant'],canRevoke=allowed['revoke'],canDownload=allowed['download'],
            reason='AK 已停用或过期。' if state=='unavailable' else ''))
    if op=='ips':
        assert usage and body==target
        return route.fulfill(json=dict(days=7,start='2026-12-17T00:00:00Z',partial=True,
                                       ips=[dict(ip='192.0.2.33',at='2026-12-21T02:02:00Z')]))
    if op=='usage':
        assert usage and body==target
        if tail=='p987':
            if access.pop('fail_usage',False):
                return route.fulfill(status=503,json=dict(message='使用记录暂不可用'))
            if access.pop('ram_time',False):
                return route.fulfill(json=dict(lastUsedAt='2026-12-23T03:04:00Z',notice='时间来自 RAM',retry=True))
            return route.fulfill(json=dict(notice='暂无使用记录'))
        return route.fulfill(json=dict(lastUsedAt='2026-12-23T03:04:00Z',ipAt='2026-12-22T02:03:00Z',
                                       ip='192.0.2.81' if tail=='k832' else '192.0.2.42'))
    proof=body.pop('proof')
    assert allowed[op] and body==dict(target,seq=seq,stamp=stamp)
    if proof=='incorrect':
        return route.fulfill(status=403,json=dict(message='工作台登录密码错误'))
    assert proof=='fixture-proof'
    access['writes'].append((tail,op))
    if op=='download':
        return route.fulfill(json=dict(id='synthetic-'+tail,secret='fixture-only'))
    access['states'][tail]='granted' if op=='grant' else 'revoked'
    return route.fulfill(json={})


def key_sources():
    def policy(key,action,effect='Allow'):
        row=dict(Effect=effect,Action=[action],Resource='acs:oss:*:*:sample/fixture/*')
        if effect=='Deny':
            row['Condition']={'StringLike':{'oss:Prefix':'fixture/*'}}
        return dict(key='Custom/'+key,status='normal',version='v1',document=dict(Version='1',Statement=[row]))
    return [
        dict(membership='normal',policies=[policy('safe-lab-json-81','oss:GetObject'),
            policy('safe-lab-json-81-2','oss:DeleteObject','Deny'),policy('other','oss:PutObject')]),
        dict(group='team-a',label='一组',membership='normal',policies=[policy('team-a','oss:ListParts')]),
        dict(group='team-b',label='二组',membership='normal',policies=[policy('team-b','oss:AbortMultipartUpload')])]


def alert_rows():
    sources=[dict(s,complete=True) for s in key_sources()]
    report=dict(at='2026-12-26 12:00',sources=sources,warnings=[])
    return [
        dict(uid='701',name='safe-member-ak-linqing',ref='program-81',usage='memberAk',owner='林青',
             report=report,resources=[dict(sources[0]['policies'][0],resourceGroup='rg-demo')],
             level='异常',reasons=['个人账号直授','资源组直授']),
        dict(uid='40',name='archive-lin',usage='memberRam',owner='林青',report=report,resources=[],
             imported=True,level='异常',reasons=['控制台与 AK 混用','未继承组权限　一组']),
        dict(uid='42',name='media-team',usage='projectAk',owner='视频与多视角质量核验组',resources=[],
             imported=True,level='待确认',reasons=['没有启用的 AK']),
        dict(uid='703',name='safe-member-ram-test-long-account-for-monitoring-0123456789',usage='memberRam',
             owner='陈舟',resources=[],imported=True,level='未核实',reasons=['账号权限未核实'])]


def account_alert_flow(page,capture,inventory,navigate):
    panel=page.locator('[data-account-alerts]')
    rows=panel.locator('.dashboard-row')
    badge=page.locator('nav [data-page=alerts] [data-count]').first
    panel.locator('.head button:enabled').wait_for()
    assert '4 个需关注' in panel.inner_text() and rows.count()==4, panel.inner_text()
    assert badge.text_content()=='4' and not inventory['refresh']
    direct=rows.filter(has_text='safe-member-ak-linqing')
    assert '个人账号直授' in direct.inner_text() and '资源组直授' in direct.inner_text()
    assert '未继承组权限' in rows.filter(has_text='archive-lin').inner_text()
    assert '直授' not in rows.filter(has_text='项目 AK').inner_text()
    assert 'safe-member-ram-linqing' not in panel.inner_text() and 'operator' not in panel.inner_text()
    width=page.viewport_size['width']
    for size in ([320,600,700,701,860,1081,1440] if width==1440 else [width]):
        page.set_viewport_size(dict(width=size,height=940))
        assert rows.evaluate_all('(rows)=>rows.every(r=>r.scrollWidth<=r.clientWidth+1)'),size
    direct.focus()
    page.keyboard.press('Shift+Tab')
    page.keyboard.press('Tab')
    assert direct.evaluate('el=>el.matches(":focus-visible")')
    capture('account-alerts')
    direct.press('Enter')
    page.locator('#dialog[open] [data-policy-scope=direct]').wait_for()
    assert '组授权' in page.locator('#dialog').inner_text() and 'rg-demo' in page.locator('#dialog').inner_text()
    assert not page.locator('#dialog [data-proof],#dialog [data-vault-op]').count()
    capture('alert-detail')
    page.keyboard.press('Escape')
    page.locator('[aria-label="切换至深色"]').click()
    capture('alert-dark')
    page.locator('[aria-label="切换至浅色"]').click()
    for name,detail in [('archive-lin','#imported-account'),('safe-member-ak-linqing','[data-key-detail]'),
                        ('media-team','#imported-account')]:
        panel.locator('[data-alert-jump][aria-label$="'+name+'"]').click()
        page.locator('#app[data-view=access]').wait_for()
        page.locator('#dialog[open] '+detail).wait_for()
        page.keyboard.press('Escape')
        navigate('[data-page="alerts"]')
        panel.locator('.head button:enabled').wait_for()
    assert inventory['calls']==inventory['before']
    for mode in ('failed','clear'):
        panel.locator('.head button').click()
        panel.get_by_text('正在后台核对',exact=False).wait_for()
        assert rows.count()==4 and badge.text_content()=='4'
        inventory['finish']=mode
        page.evaluate("window.dispatchEvent(new Event('focus'))")
        panel.locator('.head button:enabled').wait_for(timeout=6000)
        if mode=='failed':
            assert '未完成' in panel.inner_text() and rows.count()==4
        else:
            assert '未发现异常' in panel.inner_text() and not rows.count()
            assert badge.evaluate('el=>el.hidden')
    assert inventory['refresh']==2 and inventory['calls']==inventory['before']
    inventory['mode']='normal'


def key_json_flow(page,capture,kind):
    box=page.locator('#dialog .ram-audit')
    merged=box.locator('[data-policy-scope]')
    merged.first.wait_for()
    assert merged.count()==2 and '云端原始策略' not in box.text_content()
    assert not box.locator('[data-copy-json],.rule-sheet pre').count()
    assert box.locator('pre.access-json').count()==2
    merged.last.scroll_into_view_if_needed()
    capture('key-json-'+kind)
    sources=key_sources()
    page.evaluate("""()=>{Object.defineProperty(navigator,'clipboard',{configurable:true,
        value:{writeText:async text=>{window.fixtureCopy=text}}})}""")
    try:
        for scope,items in [('direct',sources[:1]),('group',sources[1:])]:
            section=box.locator(f'[data-policy-scope={scope}]')
            rows=[p['document']['Statement'][0] for item in items for p in item['policies']]
            view=json.loads(section.locator('pre.access-json').text_content())
            assert view['Version']=='1' and len(view['Statement'])==len(rows)
            assert all(row in view['Statement'] for row in rows)
            section.locator('[data-copy-policy]').click()
            assert json.loads(page.evaluate('window.fixtureCopy'))==view
    finally:
        page.evaluate('()=>{delete navigator.clipboard;delete window.fixtureCopy}')


def key_card_flow(page,data,access,navigate,capture):
    L=page.locator
    card=L('[data-key-card]')
    usage=card.locator('[data-key-usage]')
    cto=data['role']=='cto'
    def access_page():
        page.goto(base)
        L('.apple-ready').wait_for()
        navigate('[data-page="access"]:not([data-apple-tab])')
    def project():
        L('.access-card[data-group-detail="40"]').click()
        L('[data-team-menu="api"]').click()
        L('[data-team-keys] [data-key-index="0"]').click()
    def check_card(ip,operation=None):
        usage.filter(has_text='11:04').wait_for()
        history=usage.locator('[data-ip-history]')
        if not history.evaluate('el=>el.open'):
            assert ip not in usage.inner_text()
            history.locator('summary').click()
        usage.filter(has_text=ip).wait_for()
        assert '192.0.2.33' in usage.inner_text() and '部分记录' in usage.inner_text()
        assert '11:04' in usage.inner_text() and '10:03' in usage.inner_text()
        assert card.locator('[data-key-op]').count()==int(bool(operation))
        if operation:
            assert card.locator(f'[data-key-op="{operation}"]').is_enabled()
        assert card.evaluate("""node=>[node,node.closest('.dialog-content'),node.closest('dialog')].every(
            el=>el.scrollWidth<=el.clientWidth+1 && el.getBoundingClientRect().right<=innerWidth+1)""")
        assert card.locator('[data-key-status]').evaluate("""el=>{
            const buttons=[...el.querySelectorAll('button')].map(b=>b.getBoundingClientRect())
            return buttons.every((a,i)=>buttons.slice(i+1).every(b=>
                Math.max(b.left-a.right,a.left-b.right,b.top-a.bottom,a.top-b.bottom)>=11))
        }""")
        card.scroll_into_view_if_needed()
    def submit(operation,proof_value='fixture-proof'):
        card.locator(f'[data-key-op="{operation}"]').click()
        form=L('form[data-key-proof]')
        proof=form.locator('[data-proof][type=password]')
        assert not proof.input_value()
        assert 'p987' not in form.inner_text()
        proof.fill(proof_value)
        submit=form.locator('button.primary')
        if proof_value=='incorrect':
            submit.click()
            L('#toast').filter(has_text='工作台登录密码错误').wait_for()
            assert not proof.input_value() and not access['writes']
            L('#dialog [data-action=return-dialog]').click()
        elif operation=='download':
            with page.expect_download() as event:
                submit.click()
            assert event.value.suggested_filename.endswith('.json') and not event.value.failure()
            assert 'fixture-only' not in L('body').inner_text()
        else:
            submit.click()
        form.wait_for(state='detached')
    def grant_and_revoke(ip):
        submit('grant')
        card.locator('[data-key-op=revoke]').wait_for()
        check_card(ip,'revoke')
        submit('revoke')
        card.locator('[data-key-op=grant]').wait_for()
        check_card(ip,'grant')

    access_page()
    L('.access-card[data-personal-key="81"]').click()
    check_card('192.0.2.81',None if cto else 'grant')
    assert '未授权' in card.locator('[data-key-status]').inner_text()
    capture('key-personal')
    assert card.locator('[data-rotate-ak]').count()==int(cto)
    if cto:
        card.locator('[data-rotate-ak]').click()
        form=L('[data-rotate-proof]')
        assert 'k832' in form.inner_text() and '旧 AK 将立即停用' in form.inner_text()
        capture('rotate')
        form.locator('[data-proof]').fill('fixture-proof')
        form.locator('button.primary').click()
        form.wait_for(state='detached')
        assert access.get('rotated')
        access_page()
        L('.access-card[data-personal-key="81"]').click()
        check_card('192.0.2.81')
    else:
        assert not L('[data-rotate-ak]').count()
    if cto:
        L('[data-inspect-resources]').click()
        L('[data-rg] [data-register-grants]').click()
        assert 'rg-demo' in L('#register-grants').inner_text()
        for _ in range(2):
            L('#dialog [data-action=return-dialog]').click()
        register=L('[data-register-grants]')
        register.scroll_into_view_if_needed()
        assert register.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        capture('grant-register-entry')
        register.click()
        form=L('#register-grants')
        assert '个人直授仍会告警' in form.inner_text() and '直接授权' in form.inner_text()
        form.locator('summary').first.click()
        assert 'oss:GetObject' in form.inner_text()
        assert form.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        capture('grant-register')
        form.locator('[data-proof]').fill('fixture-proof')
        form.locator('button.primary').click()
        form.get_by_text('账号或授权已变化',exact=False).wait_for()
        assert not form.locator('[data-proof]').input_value()
        L('#dialog [data-action=return-dialog]').click()
        L('[data-recheck]').first.click()
        register.click()
        form.locator('[data-proof]').fill('fixture-proof')
        form.locator('button.primary').click()
        L('.ram-audit .audit-tone.registered').first.wait_for()
        assert not register.count() and access['registered']
        assert '个人身份存在未通过组继承的直接授权' in L('.ram-audit').inner_text()
    else:
        assert not L('[data-register-grants]').count()
    key_json_flow(page,capture,'personal')
    if not cto:
        grant_and_revoke('192.0.2.81')
    page.keyboard.press('Escape')
    project()
    check_card('192.0.2.42','download' if cto else 'grant')
    assert 'p987' not in card.inner_text()
    capture('key-project')
    assert card.locator('[data-rotate-ak]').count()==int(cto)
    if cto:
        L('[data-register-grants]').click()
        assert 'media-team' in L('#register-grants').inner_text()
        L('#dialog [data-action=return-dialog]').click()
    key_json_flow(page,capture,'project')
    if cto:
        submit('download','incorrect')
        for _ in range(2):
            submit('download')
            card.locator('[data-key-op=download]').wait_for()
            check_card('192.0.2.42','download')
        assert access['writes']==[('x421','download')]*2
        access['states']['x421']='revoked'
        card.locator('[data-key-refresh]').click()
        card.locator('[data-key-status]').filter(has_text='已撤回').wait_for()
        check_card('192.0.2.42')
    else:
        grant_and_revoke('192.0.2.42')
        assert access['writes']==[(tail,op) for tail in ('k832','x421') for op in ('grant','revoke')]
        data['oss'][0].update(owners=['ram-user-chenzhou'],owner='陈舟')
        access.update(owner=False,reader=True)
        access_page()
        project()
        check_card('192.0.2.42')
        assert not L('[data-vault-op=visibility]').count()
    L('#dialog [data-action=return-dialog]').click()
    access['fail_usage']=cto
    access['ram_time']=cto
    L('[data-team-keys] [data-key-index="1"]').click()
    card.locator('[data-key-status]').filter(has_text='不可用').wait_for()
    if cto:
        usage.filter(has_text='使用记录暂不可用').wait_for()
        usage.get_by_role('button',name='重新查询使用记录').click()
        usage.filter(has_text='时间来自 RAM').wait_for()
        assert '11:04' in usage.inner_text() and '来源 IP 列表' in usage.inner_text()
        usage.get_by_role('button',name='重新查询使用记录').click()
        usage.filter(has_text='暂无使用记录').wait_for()
    else:
        assert not usage.inner_text().strip()
    assert not card.locator('[data-key-op]').count() and '192.0.2.' not in card.inner_text()
    assert '已停用或过期' in card.inner_text()
    card.scroll_into_view_if_needed()
    capture('key-unavailable')
    assert not card.locator('[data-rotate-ak]').count()
    if not cto:
        access['reader']=False
        access_page()
        project()
        card.locator('[data-key-refresh]').wait_for()
        assert not usage.inner_text().strip() and not card.locator('[data-key-op]').count()
        assert not L('[data-vault-op=download]').count()

    # Existing logins and keys must not hide the new-account actions.
    data['programKeys'].extend([
        dict(id=82,applicant='linqing',console=True,keyState='Active',status='已批准',
             name='safe-member-ram-linqing-2',masked='safe-member-ram-linqing-2'),
        dict(id=83,applicant='linqing',keyState='Active',status='已批准',
             name='safe-member-ak-linqing-2',masked='LTAI****k833')])
    access_page()
    for ref,kind in [(81,'AK'),(82,'RAM'),(83,'AK')]:
        L(f'.access-card[data-personal-key="{ref}"]').filter(has_text='个人 '+kind).wait_for()
    if not cto:
        icons=[L(f'.access-card[data-personal-key="{i}"] .access-icon').inner_html() for i in (81,82,83)]
        assert icons[0]==icons[2] and icons[0]!=icons[1]
        assert L('.access-card[data-personal-key="82"] strong').evaluate(
            "el=>getComputedStyle(el).color!==getComputedStyle(el.closest('.ink-black')).backgroundColor")
    capture('multi-account')
    L('.access-card[data-personal-key="82"]').click()
    activity=L('[data-login-activity]')
    activity.filter(has_text='12:15').wait_for()
    assert not activity.locator('details').evaluate('el=>el.open')
    activity.locator('summary').click()
    activity.filter(has_text='2001:db8::12').wait_for()
    capture('login-history')
    page.keyboard.press('Escape')
    if cto:
        L('[data-direct-grant]').click()
        for kind in ['ak','ram']:
            assert L(f'[data-grant-kind="{kind}"]').is_enabled()
    else:
        L('main [data-action="grant"]').click()
        L('#ram-create').wait_for()
        page.keyboard.press('Escape')
        L('[data-personal-ak]').click()
        L('#dialog-title').filter(has_text='AK').wait_for()


def run(browser, role, width):
    context=browser.new_context(viewport=dict(width=width,height=940),service_workers='block')
    # The isolated browser has no external network. Its mocked workspace is online.
    context.add_init_script("Object.defineProperty(navigator, 'onLine', {get: () => true})")
    page=context.new_page()
    page.set_default_timeout(3200)
    errors=[]
    data=fixture(role)
    if role=='cto':
        data['name']='技术负责人'
        if not data['targets']:
            data['targets']=[dict(id='ram-user-linqing',name='safe-member-ram-linqing')]
            data['programKeys'].append(dict(id=81,applicant='linqing',keyState='Active',status='已批准',
                name='safe-member-ak-linqing',masked='LTAI****k832',requestedAt=1798156800000))
    resets=[]
    removals=[]
    project_removals=[]
    owner_changes=[]
    renames=[]
    region_queries=[]
    traffic={'mode':'normal','queries':[]}
    catalog=[dict(key='System/'+name,name=name,type='System',version='v1',description=description)
             for name,description in [('AliyunOSSReadOnlyAccess','对象存储只读访问')]+
             [(f'FixturePolicy{i}','隔离验收策略') for i in range(7)]]
    inventory=dict(calls=0,mode='normal',refresh=0)
    alert_status=dict(revision=1,count=4,total=5,running=False,at='2026-12-26 12:00')
    if role=='cto':
        data['accountAlerts']=alert_status
    access=dict(states=dict(k832='available',x421='granted' if role=='cto' else 'available',p987='unavailable'),
                writes=[],owner=True,reader=False)
    ram_name='fixture-ram'
    bound_keys=[dict(masked='LTAI****a801',status='Active',created='2025-12-01'),
                dict(masked='LTAI****b402',status='Inactive',created='2025-12-02')]
    page.on('pageerror',lambda e:errors.append(e.stack))
    def serve(route):
        req=route.request
        url=urlsplit(req.url)
        path=url.path
        if url.hostname!='isolated.invalid':
            errors.append('external request '+path)
            return route.abort()
        if path=='/api/ram/security-group-alerts':
            assert role=='cto' and req.method=='GET'
            return route.fulfill(json=dict(status=dict(at='2026-12-30 10:00:00'),regions=2,groups=6,gaps=['cn-test'],
                rows=[dict(region='cn-hangzhou',id='sg-example-a',name='运维入口',rule='sgr-example-a',
                           source='0.0.0.0/0',protocol='TCP',ports='22/22',red=True),
                      dict(region='cn-beijing',id='sg-example-b',name='网站 <测试>',rule='sgr-example-b',
                           source='::/0',protocol='TCP',ports='443/443',red=False)]))
        if path=='/api/ram/weekly-traffic':
            assert role=='cto' and url.query in ('root=40','member=linqing','member=chenzhou')
            if url.query=='root=40':
                return route.fulfill(json={'status':'未接入 OSS 访问日志'})
            if url.query=='member=chenzhou':
                return route.fulfill(status=503,json={})
            first=time.strftime('%Y-%m-%d',time.gmtime(time.time()+8*3600-6*86400))
            return route.fulfill(json=dict(first=first,internet=[1,0,2,3,1,0,8],internal=[0,4,0,5,3,0,10]))
        if path=='/api/cloud/oss-metrics':
            assert role=='cto' and data['connected'] and url.query in ('hours=1','hours=6','hours=24','hours=168','hours=720')
            hours=int(url.query.split('=')[1])
            traffic['queries'].append(hours)
            if traffic['mode']=='failed':
                return route.fulfill(status=503,json={'message':'采集暂不可用'})
            end=1798156800000
            streams={}
            interval=3600 if hours>24 else 60
            result=dict(since=end-hours*3600000,through=end,periodSeconds=interval,samples=streams)
            for network,scale in [('UserInternetSend',1),('UserIntranetSend',4)]:
                values=[scale*10000000*(7+(i*7%9)+int(45/(1+abs(i%60-32)))) for i in range(3600*hours//interval)]
                if traffic['mode']=='gap':
                    values[60:120]=[None]*60
                if traffic['mode']=='partial':
                    values=[None]*len(values)
                    if scale==4: values[-1]=0
                streams[network]=values
                valid=[v for v in values if v is not None]
                result[network]=sum(valid) if valid else '暂无可计量数据'
            return route.fulfill(json=result)
        if path=='/api/ram/key-card':
            return key_card_request(route,role,access)
        if path=='/api/ram/project-removal-preview':
            assert role=='developer' and req.method=='POST' and req.headers.get('x-csrf-token')=='fixture'
            target=req.post_data_json
            assert target==dict(root=40,kind='bound',ref='42',console=False,masked='LTAI••••p987',keyCreated='2025-12-03')
            return route.fulfill(json=dict(target,project='视频水印项目',name='media-team',keyState='Inactive',stamp='fixture-selection'))
        if path=='/api/workspace/commands' and req.method=='POST' and req.post_data_json['action'].startswith('removeIdentity'):
            body=req.post_data_json
            assert body['proof']=='fixture-proof' and req.headers.get('idempotency-key')
            if role=='developer':
                assert body['action']=='removeIdentity' and 'x-confirm-cloud' not in req.headers
                assert body['data']==dict(root=40,kind='bound',ref='42',console=False,masked='LTAI••••p987',
                                          keyCreated='2025-12-03',stamp='fixture-selection',reason='业务结束')
            else:
                assert role=='cto' and body['action']=='removeIdentityReview' and req.headers.get('x-confirm-cloud')
                assert body['data']==dict(id=110,approve=True,note='',confirm='media-console')
            project_removals.append(body['action'])
            return route.fulfill(json=data)
        if role=='cto' and path=='/api/ram/removal-preview' and req.method=='POST':
            assert req.post_data_json==dict(uid='900') and req.headers.get('x-csrf-token')=='fixture'
            return route.fulfill(json=dict(name=ram_name,keys=bound_keys[:1],boundKeys=bound_keys,
                                           changed=True,ticket='fixture-token'))
        if role=='cto' and path=='/api/workspace/commands' and req.method=='POST':
            body=req.post_data_json
            if body['action']=='registerGrants':
                assert 'x-confirm-cloud' not in req.headers and req.headers.get('idempotency-key')
                assert req.headers.get('x-csrf-token')=='fixture' and body['proof']=='fixture-proof'
                assert body['data']==dict(scope='ram',account='program-81',stamp='fixture-'+str(access.get('attempts',0)))
                access['attempts']=access.get('attempts',0)+1
                if access['attempts']==1:
                    return route.fulfill(status=409,json=dict(message='账号或授权已变化，请重新核对'))
                access['registered']=True
                return route.fulfill(json=dict(data,syncResult='已同步到平台，云端授权保持不变'))
            if body['action']=='rotateAk':
                assert req.headers.get('x-confirm-cloud')=='company-ram' and req.headers.get('idempotency-key')
                assert req.headers.get('x-csrf-token')=='fixture' and body['proof']=='fixture-proof'
                assert body['data']==dict(kind='program',ref='81',masked='LTAI****k832',seq=1,stamp='fixture-k832-1')
                access['rotated']=True
                return route.fulfill(json=data)
            if body['action']=='renameTeam':
                assert body['proof']=='fixture-proof' and req.headers.get('x-csrf-token')=='fixture'
                change=body['data']
                renames.append((change,req.headers.get('x-confirm-cloud')))
                if len(renames)==1:
                    return route.fulfill(status=409,json=dict(message='云组名同步失败'))
                next(r for r in data['oss'] if r['id']==change['base'])['name']=change['newName']
                return route.fulfill(json=data)
            if body['action']=='team':
                assert body['proof']=='fixture-proof' and req.headers.get('x-confirm-cloud')=='local-members'
                change=body['data']
                assert change['op']=='members' and change['root']==40 and change['base']==40
                assert change['ids']==change['owners']==['ram-user-chenzhou']
                owner_changes.append(change)
                return route.fulfill(json=data)
            if body['action']=='deleteIdentity':
                assert body['proof']=='fixture-proof' and req.headers.get('x-confirm-cloud')=='company-ram'
                removals.append(body['data'])
                return route.fulfill(json=data)
            assert body['action']=='resetMemberPassword' and 'x-confirm-cloud' not in req.headers
            assert body['data']==dict(member='chenzhou',newPassword='fixture-new',confirmation='fixture-new')
            resets.append(body['data']['member'])
            if body.get('proof')!='fixture-proof':
                return route.fulfill(status=403,json=dict(message='工作台登录密码错误'))
            return route.fulfill(json=data)
        if path=='/api/ram/account-alerts':
            assert role=='cto'
            if req.method=='POST':
                assert req.headers.get('x-csrf-token')=='fixture'
                inventory['refresh']+=1
                alert_status.update(revision=alert_status['revision']+1,running=True,failed=False)
                return route.fulfill(json=alert_status)
            rows=alert_rows() if alert_status['count'] else []
            if rows and not data.get('corporate',True):
                policies=rows[0]['report']['sources'][0]['policies']
                policies.extend([
                    dict(key='grant-change',status='changed',document=dict(Statement=dict(
                        Effect='Allow',Action='oss:DeleteObjec?',Resource='acs:oss:*:*:sample/*',Condition={'demo':True}))),
                    dict(key='removed',status='missing',document=dict(Statement=dict(
                        Effect='Allow',Action='*',Resource='*')))])
            return route.fulfill(json=dict(status=alert_status,rows=rows))
        if path=='/api/workspace/version' and role=='cto':
            if inventory.get('finish'):
                failed=inventory.pop('finish')=='failed'
                alert_status.update(revision=alert_status['revision']+1,running=False,failed=failed,count=4 if failed else 0)
            return route.fulfill(json=dict(version=data['version'],pipelineVersion=0,accountAlerts=alert_status))
        if req.method=='GET' and path=='/api/ram/inventory':
            inventory['calls']+=1
            if inventory['mode']=='error':
                return route.fulfill(status=409,json=dict(message='清单暂不可用'))
            def ak(tail,status='Active'):
                return dict(masked='TEST••••'+tail,status=status,created='2026-12-01T06:10:00Z')
            users=[dict(name='pending',uid='800',keys=[ak('a123')],accountHasStoredAk=False),
                   dict(name='safe-project-ak-shipinshuiyin-jiaofuyuzhiliangheyan-xiangmuzhuanyong',uid='801',
                        keys=[ak('a123'),ak('b234','Inactive')],imported=True,owner='视频水印与多视角质量核验组',
                        usage='projectAk',accountHasStoredAk=True),
                   dict(name='safe-member-ak-linqing',uid='802',keys=[ak('c345')],managed=True,owner='林青',
                        usage='memberAk',accountHasStoredAk=True),
                   dict(name='pending-check',uid='803',warning='AK 未完整读取'),
                   dict(name='no-key',uid='804',keys=[])]
            return route.fulfill(json=dict(at='2026-12-26 12:00',users=[] if inventory['mode']=='empty' else users))
        if req.method=='GET' and path=='/api/ram/archived' and 'uid=800&' in url.query:
            def policy(name,*rows):
                return dict(key='Custom/'+name,document=dict(Statement=rows))
            read=dict(Effect='Allow',Action=['oss:ListObjects','oss:GetObject'],Resource='acs:oss:*:*:example/reports/*')
            deny=dict(Effect='Deny',Action='oss:DeleteObject',Resource='acs:oss:*:*:example/reports/*')
            policies=[
                policy('交付文件',read),
                policy('云服务器',dict(Effect='Allow',Action=['ecs:StartInstance','ecs:StopInstance','ecs:RebootInstance'],
                     Resource='*',Condition=dict(StringEquals={'acs:ResourceTag/team':'视频组'},DateLessThan={'acs:CurrentTime':'2027-08-15T00:00:00Z'}))),
                policy('删除保护',deny),policy('文件管理',read,deny),
                policy('其他规则',dict(Effect='Allow',NotAction='oss:GetObject',NotResource='acs:oss:*:*:private/*'))]
            return route.fulfill(json=dict(account=dict(keys=[]),warnings=[],sources=[dict(policies=policies)]))
        if path.startswith('/api/'):
            if req.method!='GET':
                errors.append('unexpected write '+path)
                return route.abort()
            if path=='/api/ram/oss-region':
                region_queries.append(url.query)
                if len(region_queries)==1:
                    return route.fulfill(status=409,json=dict(message='桶地域查询失败'))
                return route.fulfill(json=dict(region='cn-shanghai'))
            if path=='/api/ram/archived':
                account=next(x for x in data['archivedRam'] if url.query=='uid='+x['uid'])
                reader=role=='developer' and (access['owner'] or access['reader'])
                doc=key_sources()[0]['policies'][0]
                registration=dict(account=account['uid'],scope='bound',name=account['name'],stamp='bound-preview',
                                  sources=dict(direct=dict(label='直接授权',policies={doc['key']:doc})))
                return route.fulfill(json=dict(account=dict(account,revision=7),reader=reader,stored=True,registration=registration,
                    manager=role=='developer' and access['owner'] and 'root' in account,viewers=[],at='2026-12-26',
                    sources=key_sources(),warnings=[]))
            if path=='/api/ram/resource-groups':
                p=dict(key_sources()[0]['policies'][0],resourceGroup='rg-demo',status='extra')
                registration=dict(account='program-81',scope='resource',name='safe-member-ak-linqing',stamp='resource-preview',
                                  sources={'rg-demo':dict(label='rg-demo',policies={p['key']:p})})
                return route.fulfill(json=dict(versions=[],policies=[p],registration=registration))
            if path=='/api/ram/reconciliation' and url.query in ('account=program-81','account=program-82'):
                sources=key_sources()
                result=dict(sources=sources,warnings=[],at='2026-12-26')
                if url.query=='account=program-81':
                    result['issues']=['个人身份存在未通过组继承的直接授权']
                    p=sources[0]['policies'][0]
                    p['status']='registered' if access.get('registered') else 'extra'
                    if not access.get('registered'):
                        result['registration']=dict(account='program-81',scope='ram',name='safe-member-ak-linqing',
                            stamp='fixture-'+str(access.get('attempts',0)),
                            sources=dict(direct=dict(label='直接授权',policies={p['key']:p})))
                return route.fulfill(json=result)
            return route.fulfill(json={
                '/api/workspace':data,'/api/csrf':dict(token='fixture'),
                '/api/workspace/version':dict(version=data['version'],pipelineVersion=0),
                '/api/cto/events':[dict(actor='cto',action='createTeam',project='视频水印项目',seq=51,at=1798156800000)],
                '/api/ram/groups':[],
                '/api/ram/policies':dict(catalog=catalog,available=[p['key'] for p in catalog]),
                '/api/ram/system-policy-map':dict(entries=[dict(p,document=dict(Version='1',Statement=[
                    dict(Effect='Allow',Action='fixture:Read'+str(i),Resource='*')])) for i,p in enumerate(catalog)])
            }.get(path,{}))
        if path.startswith('/apple/'):
            if path=='/apple/alerts-lab.js' and (data.get('corporate') or url.port!=8443 or role!='cto'):
                errors.append('演练模块越过测试站边界')
                return route.abort()
            f=dist/(path[7:] or 'index.html')
            if f.parent==dist and f.is_file():
                return route.fulfill(path=f)
        errors.append('unknown path '+path)
        return route.abort()
    page.route('**/*',serve)
    L=page.locator
    def capture(key):
        if os.getenv('CAPTURE'):
            page.screenshot(path=f'{role}-{width}-{key}.jpg',quality=85,animations='disabled')
    def navigate(selector):
        if width<=1080:
            L('[aria-label="打开导航"]').click()
        L('nav '+selector).first.click()
    def check_width():
        problems=page.evaluate('''() => [...document.querySelectorAll(
          '#app, .apple-access-tools, #member-detail, #member-detail article, .archive-tabs, #dialog[open], .apple-create, #people, #app .split'
        )].filter(n=>n.clientWidth>0 && (n.scrollWidth>n.clientWidth+2 ||
          n.getBoundingClientRect().right>innerWidth+1 || n.getBoundingClientRect().left< -1))
          .map(n=>[n.id||n.className,n.clientWidth,n.scrollWidth])''')
        assert not problems,(role,width,problems)
    try:
        page.goto(base)
        L('.apple-ready').wait_for()
        if role=='cto':
            L('.apple-graph').wait_for()
            plot=L('.traffic-plot')
            period=L('[aria-label="OSS 流量时间范围"]')
            refresh=L('[data-company-traffic] .traffic-actions button')
            line=plot.locator('path').last
            assert line.get_attribute('d').count('C')==59 and traffic['queries']==[1]
            assert plot.locator('path').first.get_attribute('fill')=='url(#traffic-fade)'
            plot.hover(position={'x':plot.bounding_box()['width']*.54,'y':50})
            assert plot.get_attribute('aria-valuenow')=='32'
            assert L('.traffic-tip').is_visible() and L('.traffic-tip').text_content()==L('.traffic-readout').text_content()
            capture('curve')
            L('.traffic-total').last.click()
            plot.press('Home')
            assert plot.get_attribute('aria-valuenow')=='0'
            plot.press('ArrowRight')
            assert plot.get_attribute('aria-valuenow')=='1' and traffic['queries']==[1]
            for hours,points in [(6,72),(24,48)]:
                period.select_option(str(hours))
                L(f'.traffic-plot[aria-valuemax="{points-1}"]').wait_for()
                assert line.get_attribute('d').count('C')==points-1 and traffic['queries'][-1]==hours
                check_width()
            capture('traffic')
            traffic['mode']='gap'
            refresh.click()
            L('.traffic-gap').wait_for()
            assert line.get_attribute('d').count('M')==2
            plot.press('Home')
            plot.press('ArrowRight')
            plot.press('ArrowRight')
            assert L('.traffic-cursor.absent').count()==1 and '暂无数据' in L('.traffic-readout').inner_text()
            traffic['mode']='partial'
            refresh.click()
            L('.traffic-total:disabled').wait_for()
            assert L('.traffic-total').first.is_disabled() and '0 B' in L('.traffic-total').last.inner_text()
            assert '0 B' in L('.traffic-readout').inner_text() and 'C' not in line.get_attribute('d')
            plot.press('Home')
            assert '暂无数据' in L('.traffic-readout').inner_text()
            capture('traffic-partial')
            traffic['mode']='failed'
            refresh.click()
            L('[data-company-traffic] [role=status]').filter(has_text='保留上次结果').wait_for()
            assert L('.traffic-gap').count()==1
            traffic['mode']='normal'
            period.select_option('1')
            L('.traffic-plot[aria-valuemax="59"]').wait_for()
            L('.traffic-total').first.click()
            assert period.locator('option').all_text_contents()==['最近 1 小时','最近 6 小时','最近 24 小时','最近 7 天','最近 30 天']
            for hours,points in [(168,168),(720,30)]:
                period.select_option(str(hours))
                L(f'.traffic-plot[aria-valuemax="{points-1}"]').wait_for()
                assert traffic['queries'][-1]==hours and line.get_attribute('d').count('C')==points-1
                assert '日均' in L('.traffic-caption').inner_text() and '环比' not in L('.apple-graph').inner_text()
                plot.press('Home')
                assert plot.get_attribute('aria-valuenow')=='0'
                check_width()
                capture('direct-'+str(hours))
            traffic['mode']='gap'
            before=len(traffic['queries'])
            refresh.click()
            L('.traffic-gap').wait_for()
            assert traffic['queries'][before:]==[720] and '缺少 60 小时' in L('.traffic-gap').inner_text()
            assert '部分' in L('.traffic-total').first.inner_text() and '日均 —' in L('.traffic-caption').inner_text()
            assert line.get_attribute('d').count('M')==2
            capture('direct-gap')
            traffic['mode']='normal'
            period.select_option('1')
            L('.traffic-plot[aria-valuemax="59"]').wait_for()
            assert L('.apple-queue [data-approval]').count()==1
            assert L('.apple-deliveries .apple-progress strong').first.inner_text()=='80%'
            assert L('.apple-legend strong').all_text_contents()==['1','1','1']
        allowed=L('nav button:not([hidden])').evaluate_all('(a)=>[...new Set(a.map(x=>x.dataset.page))]')
        assert set(allowed)==set(areas[role]), allowed
        for view in areas[role]:
            if view=='alerts':
                inventory['before']=inventory['calls']
                assert L('nav [data-page=alerts] [data-count]').first.text_content()=='4'
            if view!=areas[role][0]:
                navigate('[data-page="'+view+'"]')
            L('#app[data-view="'+view+'"]').wait_for()
            capture(view)
            if role!='cto':
                assert not L('[data-reset-member]').count()
                assert not L('[data-cloud-view=keys]').count()
                assert not L('[data-account-alerts]').count()
            elif view=='alerts':
                account_alert_flow(page,capture,inventory,navigate)
                assert L('.ac-tabs button').all_text_contents()==['账号核对','安全组','行为监控']
                assert not L('.ac-modes,[data-case]').count()
                L('[data-security-tab]').click()
                L('.ac-security article').first.wait_for()
                assert '0.0.0.0/0' in L('.ac-security').inner_text()
                assert '演练' not in L('#app').inner_text()
                capture('company-groups')
                L('.ac-tabs button').last.click()
                L('[aria-label="搜索监控人员"]').fill('linqing')
                L('.ac-people .ac-member').click()
                L('[data-chart="downloads"] [role=slider]').wait_for()
                assert '权限描述' in L('.ac-profile').inner_text()
                assert '演练' not in L('.ac-profile').inner_text()
                capture('company-person')
                page.keyboard.press('Escape')
                L('.ac-tabs button').first.click()
            elif view=='access':
                assert L('.apple-identity strong').inner_text()=='技术负责人'
                assert L('.apple-identity small').inner_text()=='CTO'
                for size in ([1440,1280,1140,1081,1080,861,768,600,360,320] if width==1440 else [width]):
                    page.set_viewport_size(dict(width=size,height=940))
                    cards=L('.split .rights-card .access-card-heading')
                    assert cards.count()>=2
                    assert cards.evaluate_all('''items=>items.every(n=>{
                      const r=n.getBoundingClientRect(), card=n.closest('.rights-card').getBoundingClientRect();
                      return r.width>=84 && r.right<=card.right+1 && r.bottom<=card.bottom+1 &&
                        [...n.children].every(c=>!c.textContent || (c.clientHeight>0 && c.scrollWidth<=c.clientWidth+1 && c.scrollHeight<=c.clientHeight+1))
                    })'''),('权限卡片内容被挤压',size)
                    if size>1080:
                        assert L('.apple-identity').evaluate('n=>n.clientWidth>=80 && n.scrollHeight<=n.clientHeight+1 && n.getBoundingClientRect().bottom<=innerHeight'),size
                    if size==1081:
                        capture('compact')
                page.set_viewport_size(dict(width=width,height=940))
                L('#search').fill('no-such-employee')
                assert not L('[data-reset-member]').is_visible()
                L('#search').fill('')
                L('#people .pick').filter(has_text='陈舟').click()
                L('[data-remove-member]').click()
                removal=L('[data-remove-identity]')
                mode=removal.locator('select[name=mode]')
                assert mode.input_value()=='memberAll' and removal.get_attribute('data-local-only')=='false'
                assert '永久删除' in removal.inner_text()
                capture('remove-default')
                removal.locator('[name=confirm]').fill('chenzhou')
                removal.locator('[data-proof]').fill('fixture-proof')
                mode.select_option('memberOnly')
                assert removal.get_attribute('data-local-only')=='true' and '仍然有效' in removal.inner_text()
                assert not removal.locator('[name=confirm]').input_value() and not removal.locator('[data-proof]').input_value()
                page.keyboard.press('Escape')
                L('[data-remove-member]').click()
                assert mode.input_value()=='memberAll' and not removals
                page.keyboard.press('Escape')
                L('[data-reset-member]').click()
                form=L('#member-reset')
                assert 'chenzhou' in form.inner_text() and form.locator('[type=password]').count()==3
                capture('reset')
                form.locator('[data-proof]').fill('incorrect')
                form.locator('[name=newPassword]').fill('fixture-new')
                form.locator('[name=confirmation]').fill('fixture-other')
                form.locator('button').click()
                assert '不一致' in form.locator('[role=alert]').inner_text() and not resets
                form.locator('[name=confirmation]').fill('fixture-new')
                form.locator('button').click()
                form.locator('button:enabled').wait_for()
                assert resets==['chenzhou'] and form.is_visible()
                assert form.locator('input').evaluate_all('(fields)=>fields.every(f=>!f.value)')
                form.locator('[data-proof]').fill('fixture-proof')
                form.locator('[name=newPassword]').fill('fixture-new')
                form.locator('[name=confirmation]').fill('fixture-new')
                form.locator('button').click()
                form.wait_for(state='detached')
                assert resets==['chenzhou','chenzhou']
                # 两套 Apple 页的绑定入口不同，直接触发共用的删除按钮事件。
                L('#app').evaluate('''(app,name)=>{
                  const button=document.createElement('button');
                  Object.assign(button.dataset,{removeKind:'bound',removeRef:'900',removeName:name});
                  app.append(button); button.click(); button.remove();
                }''',ram_name)
                form=L('[data-remove-identity]')
                changed=form.locator('[name=confirmChanged]')
                changed.wait_for()
                assert not changed.is_checked()
                text=form.inner_text()
                assert text.count('a801')==2 and text.count('b402')==1
                assert form.evaluate("""node=>[node,node.closest('.dialog-content'),node.closest('dialog')].every(
                    el=>el.scrollWidth<=el.clientWidth+1 && el.getBoundingClientRect().right<=innerWidth+1)""")
                capture('remove-bound')
                confirm=form.locator('[name=confirm]')
                proof=form.locator('[data-proof]')
                confirm.fill(ram_name)
                proof.fill('fixture-proof')
                form.evaluate('f=>f.requestSubmit()')
                assert form.is_visible() and not removals
                changed.check()
                confirm.fill('wrong-ram')
                proof.fill('fixture-proof')
                form.evaluate('f=>f.requestSubmit()')
                assert form.is_visible() and not removals
                confirm.fill(ram_name)
                proof.fill('fixture-proof')
                form.locator('button.primary').click()
                form.wait_for(state='detached')
                assert removals==[dict(kind='bound',ref='900',confirm=ram_name,ticket='fixture-token',confirmChanged=True)]
                L('#people .pick').first.click()
                L('[data-archive-tab="inventory"]').click()
                key_list_flow(page,capture,inventory)
                L('.archive-preview[data-preview-index]').first.click()
                tiles=L('[data-account-preview] .policy-tile:visible')
                tiles.first.wait_for()
                assert tiles.count()==4
                assert '列举文件、下载' in tiles.first.inner_text() and 'example/reports' in tiles.first.inner_text()
                assert '启动、停止、重启' in tiles.nth(1).inner_text() and '视频组' in tiles.nth(1).inner_text()
                assert '到期 2027' in tiles.nth(1).inner_text()
                assert '拒绝' in tiles.nth(2).inner_text() and '含拒绝' in tiles.nth(3).inner_text()
                assert '删除' not in tiles.nth(3).locator('.policy-summary').inner_text()
                assert tiles.evaluate_all('(cards)=>cards.every(c=>c.scrollWidth<=c.clientWidth+1 && c.scrollHeight<=c.clientHeight+1)')
                capture('summary')
                L('[data-account-preview] [data-expand-cards]').click()
                assert tiles.count()==5 and '排除操作' in tiles.last.inner_text() and '排除资源' in tiles.last.inner_text()
                tiles.first.locator('[data-rule-view]').click()
                assert '资源范围' in L('.rule-sheet[open]').inner_text()
                L('.rule-sheet[open] [data-sheet-close]').click()
                page.keyboard.press('Escape')
                L('[data-archive-tab="people"]').click()
            overflowing=page.evaluate('''() => [...document.querySelectorAll('#app, #app > *, .toolbar')].filter(
              n=>n.scrollWidth>n.clientWidth+3 && n.clientWidth>0).map(n=>[n.className,n.clientWidth,n.scrollWidth])''')
            assert not overflowing, (role,width,view,overflowing)
            assert not errors, errors
        if role=='cto':
            navigate('[data-page="access"]:not([data-apple-tab])')
            assert L('#member-detail .rights-group').first.locator('article').count()==3
            assert '个人 AK' in L('#people .pick').nth(1).inner_text()
            assert '未登记' in L('#people .pick').nth(2).inner_text()
            check_width()
            if width==1440:
                for breakpoint in [1240,1081,1080,861,860,768,601,600,360,320]:
                    page.set_viewport_size(dict(width=breakpoint,height=940))
                    check_width()
                    if breakpoint in (320,860,1081):
                        capture(f'mobile-{breakpoint}')
                page.set_viewport_size(dict(width=width,height=940))
            L('[aria-label="切换至深色"]').click()
            capture('night')
            L('[aria-label="切换至浅色"]').click()
            for term,login in [('M499','chenzhou'),('ingest-east','chenzhou'),('k832','linqing'),
                               ('ARCHIVE-lin','linqing'),('a801','linqing'),('guyun','guyun')]:
                L('#search').fill(term)
                assert L('#people .pick').count()==1
                assert login in L('#member-detail > .head').inner_text()
            L('#search').fill('no-such-user')
            assert L('[data-remove-member],[data-direct-grant]').count()==0
            L('#search').fill('')
            L('#people .pick').first.click()
            L('[data-direct-grant]').click()
            L('[data-grant-kind="ram"]').wait_for()
            assert L('[data-grant-kind="ram"]').is_enabled() and L('[data-grant-kind="ak"]').is_enabled()
            capture('grant')
            page.keyboard.press('Escape')
            page.keyboard.press('Control+k')
            L('.apple-query input').fill('m499')
            L('.apple-hits button').first.click()
            assert '陈舟' in L('#member-detail > .head').inner_text()
            assert L('#member-detail .access-card[data-key-index]').count()==2
            L('[data-archive-tab="inventory"]').click()
            L('[data-bind-index]').first.wait_for()
            capture('inventory')
            for tab in ('groups','events'):
                navigate('[data-apple-tab="'+tab+'"]')
                L('[data-archive-tab="'+tab+'"][aria-pressed=true]').wait_for()
                assert 'view='+tab in page.url
                if tab=='events':
                    L('[data-entries] article').wait_for()
                    assert '创建项目组' in L('[data-entries]').inner_text()
                else:
                    L('.access-card[data-group-detail]').first.wait_for()
                capture(tab)
            page.reload()
            L('[data-entries] article').wait_for()
            page.keyboard.press('Control+k')
            L('.apple-query input').fill('水印项目')
            L('.apple-hits button').filter(has_text='组 ·').first.click()
            L('[data-team-menu="api"]').click()
            assert L('[data-team-keys] [data-key-index]').count()==2
            capture('multi')
            L('[data-team-keys] [data-key-index="1"]').click()
            L('[data-ram-actions]').wait_for()
            assert not L('[data-project-remove]').count()
            assert 'p987' in L('[data-bound]').inner_text()
            assert '只能托管一份凭据' in L('[data-bound]').inner_text()
            assert L('[data-vault-op="download"]').count()==0
            assert 'undefined' not in L('[data-bound]').inner_text()
            check_width()
            capture('bound')
            L('[data-ram-actions] > summary').click()
            L('[data-vault-op="store"]').click()
            L('[data-vault] [data-proof]').wait_for()
            assert '可能与所选 AK 不同' in L('[data-vault]').inner_text()
            check_width()
            page.reload()
            L('.apple-ready').wait_for()
            navigate('[data-page="access"]:not([data-apple-tab])')
            L('[data-create-member]').click()
            L('#dialog[open]').wait_for()
            capture('create')
            page.keyboard.press('Escape')
            oss_form_flow(page,capture,region_queries)
            navigate('[data-page="overview"]')
            L('.apple-item').first.click()
            L('#dialog[open]').wait_for()
            capture('detail')
            page.keyboard.press('Escape')
            L('[aria-label="切换至深色"]').click()
            capture('dark')
        if role=='developer':
            navigate('[data-page="access"]')
            assert L('[data-create-member],[data-archive-tab],[data-direct-grant]').count()==0
            L('.access-card[data-group-detail]').first.click()
            policy_search_flow(page,capture)
            L('[data-team-menu="api"]').click()
            L('[data-team-keys] [data-key-index="0"]').click()
            L('[data-ram-actions] > summary').click()
            assert L('[data-vault-op="store"]').count()==0
            L('[data-vault-op="download"]').click()
            L('[data-vault] [data-proof]').wait_for()
            assert '可能与所选 AK 不同' in L('[data-vault]').inner_text()
            check_width()
            capture('vault')
            page.reload()
            L('.apple-ready').wait_for()
        page.keyboard.press('Control+k')
        L('.apple-query input').fill('工作台' if role=='ceo' else '场景')
        L('.apple-hits button').first.wait_for()
        page.keyboard.press('Escape')
        assert not errors,errors
        if role=='cto' and width==1440:
            calls=inventory['calls']
            data['connected']=False
            page.reload()
            L('.apple-ready').wait_for()
            navigate('[data-page="alerts"]')
            L('[data-account-alerts] [role=status]').filter(has_text='未连接').wait_for()
            assert '未连接' in L('[data-account-alerts]').inner_text() and inventory['calls']==calls
            assert not L('.ac-modes').count()
            assert not L('[data-case]').count() and L('.ac-tabs button').count()==3
            L('[data-security-tab]').click()
            L('.ac-security [role=status]').filter(has_text='未连接').wait_for()
            assert L('.ac-security .head button').is_disabled()
            data['connected']=True
            data['corporate']=False
            data['archivedRam'].append(dict(uid='43',name='readonly-account',member='guyun',
                usage='memberRam',company=True,keys=[]))
            page.goto('https://isolated.invalid:8443/apple/?role=cto#access')
            navigate('[data-page="overview"]')
            L('.traffic-plot').wait_for()
            assert '公网流量对账' not in L('#app').inner_text()
            data['connected']=False
            page.reload()
            L('[data-company-traffic] [role=status]').filter(has_text='未连接').wait_for()
            assert L('.traffic-total strong').all_text_contents()==['—','—']
            assert not L('.traffic-plot').count()
            capture('traffic-offline')
            data['connected']=True
            navigate('[data-page="access"]')
            L('#search').fill('readonly-account')
            assert '仅公司只读' in L('#people').inner_text()
            assert '公司只读' in L('#member-detail').inner_text()
            assert not L('#member-detail [data-import-change]').count()
            assert '测试环境' in L('.apple-env').inner_text()
            L('#search').fill('')
            L('#people .pick').first.click()
            check_width()
            capture('lab')
        if role=='cto':
            data['corporate']=data['connected']=False
            data['targets'][0]['permissionDescription']='AI 摘要 · 对象存储读取　组授权 2 条'
            data['programKeys'][1]['permissionDescription']='对象存储列举、对象上传　直授 2 条 · 含条件限制'
            data['groupDirectory']=[dict(root=40,base=40,name='视频水印项目')]
            data['projects'][0]['deliveries'][0]['timeline'][0].update(actorId='linqing',at=int(time.time()*1000))
            data['executions']=[dict(actor='linqing',family='权限核对',started=time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime()),
                                     state='需核对',subject='隔离账号',task='check-1',request_ref='test-1',steps=[])]
            alert_status.update(count=4,running=False)
            page.goto('https://isolated.invalid:8443/apple/?role=cto#alerts')
            page.reload()
            L('.ac-results').wait_for()
            assert L('[data-case]').count()==13
            def monitor_capture(key):
                L('#toast').wait_for(state='hidden',timeout=6000)
                page.evaluate('window.scrollTo(0,0)')
                check_width()
                assert not page.evaluate("""() => [...document.querySelectorAll('.ac-block, .ac-list, .ac-ak, .ac-risk button')].some(n=>n.clientWidth && n.scrollWidth>n.clientWidth+2)""")
                capture('monitor-'+key)
            monitor_capture('overview')
            L('[data-segment="权限管理"]').click()
            assert L('[data-case]').count()==6
            L('.ac-list .secondary').click()
            check_width()
            capture('alerts-inbox')
            L('.ac-stats [data-level="紧急"]').click()
            assert L('[data-case]').count()==2
            search=L('[aria-label="搜索事件"]')
            search.fill('no-such-case')
            assert L('.ac-empty').is_visible()
            search.fill('198.51.100.26')
            L('[data-case]').click()
            assert not L('.ac-evidence details[open]').count()
            L('.ac-evidence summary').click()
            check_width()
            capture('alerts-detail')
            L('.ac-handle .secondary').click()
            L('[data-case]').click()
            L('.ac-handle .primary').click()
            assert L('.ac-handle [role=alert]').inner_text()
            L('.ac-handle textarea').fill('已核对 <b>模拟记录</b>')
            L('.ac-handle .primary').click()
            L('[data-case]').click()
            assert not L('.ac-detail b').count()
            L('.ac-handle textarea').fill('已复核')
            L('.ac-handle .primary').click()
            assert L('.ac-empty').is_visible()
            L('[aria-label="处理状态"]').select_option(label='已关闭')
            assert L('[data-case]').count()==1
            tabs=L('.ac-tabs button')
            tabs.nth(1).click()
            assert L('[data-case]').count()==6
            monitor_capture('rights')
            L('.ac-content [data-risk="1"]').click()
            assert '沈辰' in L('.ac-detail').inner_text() and '苏晴' in L('.ac-detail').inner_text()
            assert '陈远' not in L('.ac-detail').inner_text()
            capture('monitor-delete')
            page.keyboard.press('Escape')
            L('[data-segment="信息不同步"]').click()
            assert L('[data-case]').count()==2
            tabs.nth(2).click()
            assert L('[data-case]').count()==4
            monitor_capture('behavior')
            assert L('.ac-people .ac-member').count()==6 and L('.ac-projects .ac-member').count()==3
            if width==390:
                L('[aria-label="下一组项目"]').click()
                page.wait_for_function("document.querySelector('.ac-projects .ac-roster').scrollLeft>0")
                L('[aria-label="上一组项目"]').click()
            L('.ac-projects .ac-member').first.click()
            assert '项目行为详情' in L('#dialog').inner_text()
            assert L('.ac-week .traffic-plot').count()==2
            capture('weekly-project')
            page.keyboard.press('Escape')
            L('[aria-label="搜索监控人员"]').fill('6D9K')
            L('.ac-member').click()
            assert L('.ac-week [role=slider]').count()==2 and not L('.ac-profile details[open]').count()
            assert L('.ac-week .traffic-axis span').count()==14
            for path in L('.ac-week path[stroke]').all():
                assert 'C' in path.get_attribute('d')
            capture('person-detail')
            L('[data-chart="downloads"] button').nth(1).click()
            line=L('[data-chart="downloads"] [role=slider]')
            line.press('Home')
            assert '1 GB' in line.get_attribute('aria-valuetext')
            line.press('ArrowRight')
            assert '3 GB' in line.get_attribute('aria-valuetext')
            assert L('[data-chart="activity"] [role=slider]').get_attribute('aria-valuenow')=='6'
            check_width()
            L('.ac-profile summary').click()
            L('.ac-profile [data-notice]').click()
            assert '并发' in L('.ac-evidence').inner_text() or '出口' in L('.ac-detail').inner_text()
            L('.ac-handle .primary').click()
            L('[aria-label="搜索监控人员"]').fill('')
            L('[aria-label="人员状态"]').select_option(label='暂无记录')
            L('.ac-people .ac-member').click()
            assert not L('.ac-week').count()
            page.keyboard.press('Escape')
            L('[aria-label="人员状态"]').select_option(index=0)
            L('.ac-all summary').click()
            L('[data-segment="长期未使用"]').click()
            assert L('[data-case]').count()==1
            L('[data-inspect="A-111"]').click()
            assert '46 天' in L('.ac-detail').inner_text()
            page.keyboard.press('Escape')
            tabs.nth(3).click()
            monitor_capture('rules')
            assert L('[data-case]').count()==1
            L('[data-kind="2"]').click()
            assert L('[data-rule]').count()==23
            L('[aria-label="规则类型"]').select_option(label='全部规则')
            assert L('[data-rule]').count()==38
            L('[aria-label="规则类型"]').select_option(label='可试算')
            assert L('[data-rule]').count()==3
            check_width()
            capture('alerts-rules')
            L('[aria-label="搜索规则"]').fill('B16')
            L('[data-rule]').click()
            L('.ac-evidence input').fill('0')
            assert L('.ac-evidence .primary').is_disabled()
            L('.ac-evidence input').fill('80')
            assert '未命中' in L('.ac-evidence').inner_text()
            L('.ac-evidence .primary').click()
            L('[data-rule]').click()
            assert L('.ac-evidence input').input_value()=='80'
            page.keyboard.press('Escape')
            tabs.nth(4).click()
            assert '未连接' in L('.ac-content').inner_text()
            assert L('[data-case]').count()==1
            monitor_capture('sources')
            L('.ac-modes button').first.click()
            assert not L('[data-case]').count()
            L('.ac-live [data-risk="0"]').click()
            assert '林青' in L('.ac-detail').inner_text()
            page.keyboard.press('Escape')
            L('.ac-live [data-risk="1"]').click()
            assert 'grant-change' in L('.ac-detail').inner_text() and '有条件' in L('.ac-detail').inner_text()
            assert 'removed' not in L('.ac-detail').inner_text() and 'safe-lab-json-81-2' not in L('.ac-detail').inner_text()
            page.keyboard.press('Escape')
            L('[aria-label="核对分类"]').select_option(label='信息不同步')
            assert L('[data-alert-jump]:visible').count()==1
            L('[aria-label="核对分类"]').select_option(label='全部分类')
            L('[aria-label="搜索核对结果"]').fill('not-an-account')
            assert not L('[data-alert-jump]:visible').count()
            L('[aria-label="搜索核对结果"]').fill('')
            assert L('[data-alert-jump]:visible').count()==4
            capture('alerts-live')
            L('[data-security-tab]').click()
            L('.ac-security article').first.wait_for()
            assert L('.ac-security article').count()==2
            assert '网站 <测试>' in L('.ac-security').inner_text()
            check_width()
            capture('security-watch')
            L('.ac-risk-filter button').nth(1).click()
            assert L('.ac-security article').count()==1 and '0.0.0.0/0' in L('.ac-security article').inner_text()
            L('.ac-risk-filter button').last.click()
            assert '::/0' in L('.ac-security article').inner_text()
            tabs.last.click()
            assert L('.ac-people .ac-member').count()==len(data['teamDirectory']) and not L('[data-account-alerts]').is_visible()
            L('.ac-projects .ac-member').click()
            L('[data-weekly-traffic]').get_by_text('未接入 OSS 访问日志').wait_for()
            assert not L('[data-chart="downloads"]').count()
            page.keyboard.press('Escape')
            L('.ac-people .ac-member').filter(has_text='chenzhou').click()
            L('[data-weekly-traffic]').get_by_text('流量查询失败',exact=False).wait_for()
            page.keyboard.press('Escape')
            assert '苏晴' not in L('.ac-content').inner_text()
            L('[aria-label="搜索监控人员"]').fill('linqing')
            L('.ac-member').click()
            assert L('.ac-measures strong').all_text_contents()==['2','1','1']
            L('[data-chart="downloads"] [role=slider]').wait_for()
            assert '18 B' in L('[data-chart="downloads"] .traffic-readout').inner_text()
            assert '2 次' in L('[data-chart="activity"] .traffic-readout').inner_text()
            assert 'REQ-121' in L('.ac-profile').inner_text() and 'REQ-120' not in L('.ac-profile').inner_text()
            capture('person-live')
            assert '对象存储读取' in L('.ac-profile .permission-brief').inner_text()
            L('[data-accounts]').click()
            assert '林青' in L('#member-detail').inner_text()
            assert '对象存储读取' in L('#member-detail .permission-caption').first.inner_text()
            capture('watch-access')
            navigate('[data-page="alerts"]')
            tabs.first.click()
            L('.ac-modes button').last.click()
            page.evaluate("document.documentElement.classList.add('apple-dark')")
            tabs.nth(2).click()
            monitor_capture('dark')
            L('.ac-projects .ac-member').first.click()
            capture('weekly-dark')
            page.keyboard.press('Escape')
            capture('alerts-dark')
            page.reload()
            L('[data-case="A-108"]').wait_for()
        assert not errors,errors
        if role in ('cto','developer'):
            data=fixture(role)
            key_card_flow(page,data,access,navigate,capture)
            assert not errors,errors
            data=fixture(role)
            rename_team_flow(page,data,navigate,capture,renames)
            assert not errors,errors
            data=fixture(role)
            if role=='cto':
                data['identityRemovals']=[dict(id=110,project='视频水印项目',root=40,console=True,name='media-console',
                    keys=bound_keys,applicant='linqing',reason='业务结束',created='2026-12-27 12:30',status='待审批')]
            page.reload()
            L('.apple-ready').wait_for()
            if role=='developer':
                navigate('[data-page="access"]')
                L('.access-card[data-group-detail]').first.click()
                L('[data-team-menu="api"]').click()
                L('[data-team-keys] [data-key-index="1"]').click()
                L('[data-project-remove]').click()
                form=L('[data-project-removal]')
                form.locator('button[type=submit]:enabled').wait_for()
                assert 'p987' in form.inner_text() and 'x421' not in form.inner_text()
                form.locator('[name=reason]').fill('业务结束')
                submit=form.locator('button[type=submit]')
            else:
                navigate('[data-page="permission-review"]')
                L('[data-identity-review="110"]').click()
                form=L('[data-identity-decision]')
                assert all(k['masked'] in form.inner_text() for k in bound_keys)
                form.locator('[data-proof]').fill('fixture-proof')
                form.locator('[value=approve]').click()
                assert '删除对象' in form.locator('.form-result').inner_text() and not project_removals
                form.locator('[name=confirm]').fill('media-console')
                submit=form.locator('[value=approve]')
                page.once('dialog',lambda prompt:prompt.accept())
            check_width()
            capture('project-removal')
            form.locator('[data-proof]').fill('fixture-proof')
            submit.click()
            form.wait_for(state='detached')
            assert len(project_removals)==1 and not errors,(project_removals,errors)
            if role=='cto':
                data=fixture(role)
                data['oss'][0].update(ids=['ram-user-chenzhou'],owners=[],owner='待指定',cloudTarget='fixture-group')
                page.goto(base)
                L('.apple-ready').wait_for()
                navigate('[data-apple-tab="groups"]')
                L('.access-card[data-group-detail="40"]').click()
                form=L('#team-form')
                person=form.locator('[data-team-person="ram-user-chenzhou"]')
                person.select_option('owner')
                assert form.locator('[value=submit]').inner_text()=='确认变更负责人'
                person.select_option('member')
                assert not form.locator('[data-member-submit]').is_visible()
                person.select_option('owner')
                form.locator('[name=reason]').fill('补任组负责人')
                check_width()
                capture('first-owner')
                form.locator('[data-proof]').fill('fixture-proof')
                form.locator('[value=submit]').click()
                form.wait_for(state='detached')
                assert len(owner_changes)==1 and not errors,(owner_changes,errors)
        print('OK', role, width, allowed, flush=True)
    except Exception:
        capture('failure')
        print('Failed',role,width,errors,L('#app').inner_text()[:140],flush=True)
        raise
    finally:
        context.close()


with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.environ.get('CHROME'),args=['--disable-gpu'])
    login_flow(browser)
    feishu_flow(browser)
    for role in areas:
        for width in (1440,390,1024):
            run(browser,role,width)
    browser.close()

"""服务器验收环境专用，只读取登录凭证并检查本人可见的页面。"""
import json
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

def check_ram_archive(page):
    """在隔离浏览器使用虚构用户，拦截绑定、申请及审批写请求。"""
    user=dict(uid='mock-archive',name='external-reader',display='归档演示',keySet='mock',keys=[
        dict(masked='ABCD••••1234',status='Active'),dict(masked='ABCD••••5678',status='Inactive')])
    policy={'key':'Custom/read','status':'binding','version':'v1','document':{'Version':'1','Statement':[
        {'Effect':'Allow','Resource':'*','Action':'oss:GetObject'}]}}
    info=dict(account=user,stamp='fixture',warnings=[],sources=[dict(group='',policies=[policy]),
              dict(group='mock-team',label='mock-team',membership='normal',policies=[policy])])
    requests=[]
    def intercept(route):
        requests.append(route.request.post_data_json)
        route.fulfill(status=409,json={'message':'已拦截归档验收请求'})
    paths={
        '**/api/ram/groups':lambda r:r.fulfill(json=[dict(uid='team-id',name='existing-team')]),
        '**/api/ram/inventory':lambda r:r.fulfill(json=dict(users=[user,dict(uid='managed',name='internal',keys=[],owner='已托管')],at='2026-12-17 10:00')),
        '**/api/workspace/commands':intercept,
        '**/api/ram/archived?*':lambda r:r.fulfill(json=info),
        '**/api/ram/policies':lambda r:r.fulfill(json=dict(catalog=[],available=[]))}
    for url,handler in paths.items():
        page.route(url,handler)
    try:
        assert not page.locator('[data-archive-tab]').count()
        page.evaluate("""()=>{
          window.restoreArchive={role:state.role,page:state.page,archivedRam:state.archivedRam,importedChanges:state.importedChanges,
            groupDirectory:state.groupDirectory,linkedGroups:state.linkedGroups,accessTab:state.accessTab,connected:state.connected};
          state.role='cto';state.accessTab='people';state.connected=true;
          state.groupDirectory=[{root:888888,name:'测试项目'}];setDemoRoute('access');
        }""")
        # The live directory can be empty after onboarding is reset. Keep legacy person indices intact.
        page.evaluate("""()=>{
          window.restoreArchive.teamDirectory=state.teamDirectory;
          window.restoreArchive.person=state.person;
          state.teamDirectory=[];render();
        }""")
        assert page.get_by_text('暂无成员',exact=True).is_visible()
        assert page.locator('[data-create-member]').is_visible()
        assert not page.locator('#people [data-person],[data-direct-grant]').count()
        page.evaluate("""()=>{
          state.teamDirectory=window.restoreArchive.teamDirectory.filter(m=>m.login==='wang');render();
        }""")
        assert page.locator('#people [data-person]').count()==1
        assert page.evaluate("reviewBridge.directMember().login")=='wang'
        page.evaluate("()=>{state.teamDirectory=window.restoreArchive.teamDirectory;render()}")
        page.locator('[data-archive-tab=inventory]').click()
        page.locator('[data-bind-index]').wait_for()
        assert page.locator('[data-results] article').count()==1
        page.locator('[data-kind=all]').click()
        assert page.locator('[data-results] article').count()==2
        page.locator('[data-inventory] input').fill('5678')
        assert page.locator('[data-results] article').count()==1
        for width in [390,1440]:
            page.set_viewport_size({'width':width,'height':900})
            assert page.evaluate("()=>{const b=document.querySelector('[data-inventory]');return b.scrollWidth<=b.clientWidth+1}")
        page.locator('.archive-preview').click()
        page.locator('[data-direct] .grant-tile').first.wait_for()
        assert page.locator('[data-account-preview] .account-keys strong').count()==2
        assert page.locator('[data-account-preview] .grant-grid').count()==1
        assert page.locator('[data-account-preview] .grant-tile').count()==2
        assert '继承自 mock-team' in page.locator('[data-direct] .grant-tile').last.text_content()
        page.locator('[data-direct] [data-rule-view]').first.click()
        page.locator('.rule-sheet[open] .rule-breakdown').wait_for()
        assert not page.locator('[data-detach]').count()
        page.keyboard.press('Escape')
        page.keyboard.press('Escape')
        page.locator('[data-bind-index]').click()
        assert page.locator('#ram-archive .archive-keys span').count()==2
        page.locator('#ram-archive [name=owner]').select_option('wang')
        page.locator('#ram-archive [name=kind]').select_option('new')
        assert page.locator('#ram-archive [name=owner]').is_disabled()
        page.locator('#ram-archive [name=usage]').select_option('memberAk')
        page.locator('#ram-archive [name=login]').fill('newmember')
        page.locator('#ram-archive [name=displayName]').fill('新增成员')
        page.locator('#ram-archive [name=initial]').fill('fixture-only')
        page.locator('#ram-archive [data-proof]').fill('dummy')
        page.locator('#ram-archive button.primary').click()
        page.get_by_text('已拦截归档验收请求',exact=True).wait_for()
        assert requests[-1]['data']['newMember']['login']=='newmember'
        assert 'member' not in requests[-1]['data'] and 'root' not in requests[-1]['data']
        page.locator('#ram-archive .form-result').evaluate("x=>x.textContent=''")
        page.locator('#ram-archive [name=kind]').select_option('root')
        page.locator('#ram-archive [name=owner]').select_option('888888')
        page.locator('#ram-archive [name=usage]').select_option('projectRam')
        page.locator('#ram-archive [data-proof]').fill('dummy')
        page.locator('#ram-archive button.primary').click()
        page.get_by_text('已拦截归档验收请求',exact=True).wait_for()
        assert requests[-1]['action']=='archiveRam' and requests[-1]['data']['root']==888888
        assert requests[-1]['data']['usage']=='projectRam'
        page.keyboard.press('Escape')
        page.get_by_role('button',name='云用户组',exact=True).click()
        page.locator('[data-results] article').filter(has_text='existing-team').wait_for()
        page.locator('[data-bind-index]').click()
        assert page.locator('#ram-archive [name=kind] option').count()==2
        page.locator('#ram-archive [name=owner]').select_option('888888')
        page.locator('#ram-archive [name=usage]').select_option('sharedAk')
        page.locator('#ram-archive [data-proof]').fill('dummy')
        page.locator('#ram-archive button.primary').click()
        page.get_by_text('已拦截归档验收请求',exact=True).wait_for()
        assert requests[-1]['action']=='bindCloudTeam'
        assert requests[-1]['data']==dict(name='existing-team',uid='team-id',usage='sharedAk',root=888888)
        page.evaluate("""u=>{
            closeDialog();state.role='developer';state.accessTab='people';
            state.archivedRam=[{...u,member:'wang',owner:'王熠明',usage:'memberAk',canApply:true},
              {...u,uid:'other',root:888888,usage:'projectAk'},
              {...u,uid:'console',root:888888,usage:'projectRam'}];setDemoRoute('access');
        }""",user)
        assert page.locator('[data-import-view="mock-archive"][data-archive-ak]').count()==1
        assert 'ABCD****1234' in page.locator('[data-import-view="mock-archive"]').inner_text()
        assert not page.locator('#app [data-import-view="other"]').count()
        for op,uid,title in [('api','other','项目专用 AK'),('console','console','项目专用 RAM 账号')]:
            page.evaluate("""()=>reviewBridge.teamDetail({id:888888,root:888888,name:'测试项目',
              owners:[],ids:['ram-zhao-yu'],final:[],purpose:'验收',created:'2026-12-16 08:00:00'})""")
            assert '归档账号' not in page.locator('#dialog').inner_text()
            menu=page.locator(f'[data-team-menu="{op}"]')
            if op=='api':
                assert menu.count()==1 and '2 把' in menu.inner_text()
            menu.click()
            tiles=page.locator('[data-team-keys] .account-tile[data-import-view]')
            assert tiles.count()==(2 if op=='api' else 1)
            assert all(t.get_attribute('data-import-view')==uid for t in tiles.all())
            tile=tiles.last
            if op=='api':
                assert tiles.locator('strong').all_inner_texts()==['ABCD****1234','ABCD****5678']
                assert tiles.first.locator('small').first.inner_text()=='使用中'
                assert tile.locator('small').first.inner_text()=='已停用'
            assert not page.locator('[data-team-keys] .account-add').count()
            assert '暂无你可查看' not in page.locator('#dialog').inner_text()
            tile.click()
            page.locator('#imported-account [data-direct]').wait_for()
            assert page.locator('#dialog-title').inner_text()==title
            if op=='api':
                detail=page.locator('#imported-account [data-bound]')
                assert 'ABCD****5678' in detail.inner_text() and '已停用' in detail.inner_text()
                assert detail.locator('[data-ram-actions]').count()==1
                user['keys'].reverse()
                detail.locator('[data-recheck]').click()
                detail.locator('[data-direct] [data-recheck]').wait_for()
                assert 'ABCD****5678' in detail.inner_text()
                user['keys'].reverse()
            page.evaluate("closeDialog()")
        page.evaluate("""()=>{
          state.linkedGroups=[{uid:'team-id',root:888888,name:'existing-team',owner:'测试项目',usage:'sharedAk'}];
          reviewBridge.teamDetail({id:888888,root:888888,name:'测试项目',owners:['ram-zhao-yu'],
            ids:['ram-zhao-yu'],final:[],purpose:'验收',created:'2026-12-16 08:00:00'});
        }""")
        group=dict(account=dict(name='existing-team'),stamp='linked',memberCount=2,canApply=True,warnings=[],
                   sources=[dict(group='existing-team',label='测试项目',membership='normal',policies=[policy])])
        info.update(group)
        page.locator('[data-team-menu=sharedAk]').click()
        page.locator('[data-bound] .policy-tile').first.wait_for()
        assert not page.locator('[data-vault-op]').count()
        page.locator('[data-import-change="group:team-id"]').click()
        page.locator('[data-detach]').click()
        assert '全部 2 名云端成员' in page.locator('[data-bound]').inner_text()
        page.locator('#imported-account [name=reason]').fill('变更组策略')
        page.once('dialog',lambda dialog:dialog.accept())
        page.locator('#imported-account button.primary').click()
        page.get_by_text('已拦截归档验收请求',exact=True).wait_for()
        assert requests[-1]['action']=='imported' and requests[-1]['data']['uid']=='group:team-id'
        assert requests[-1]['data']['stamp']=='linked'
        info.clear()
        info.update(account=user,stamp='fixture',warnings=[],sources=[dict(group='',policies=[policy]),
                    dict(group='mock-team',label='测试项目',membership='normal',policies=[policy])])
        page.evaluate("closeDialog()")
        page.locator('[data-import-view="mock-archive"]').click()
        page.locator('[data-bound] [data-direct]').wait_for()
        assert '继承自 测试项目' in page.locator('[data-bound]').inner_text()
        page.evaluate("closeDialog()")
        page.locator('[data-import-change="mock-archive"]').click()
        assert '个人 AK' in page.locator('#dialog-title').inner_text()
        page.locator('[data-detach]').click()
        assert page.locator('[data-detach]').inner_text()=='恢复'
        page.locator('#imported-account [name=reason]').fill('解除绑定')
        page.locator('#imported-account button.primary').click()
        page.get_by_text('已拦截归档验收请求',exact=True).wait_for()
        assert requests[-1]['action']=='imported' and requests[-1]['data']['remove']==['Custom/read']
        page.evaluate("""p=>{
            closeDialog();state.role='cto';state.importedChanges=[{id:98801,name:'external-reader',uid:'mock-archive',applicant:'wang',
            reason:'解除绑定',keys:state.archivedRam[0].keys,stamp:'fixture',original:[p],requestedRemove:[p.key],
            requestedDocument:{Version:'1',Statement:[]},status:'待审批'}];setDemoRoute('permission-review');
        }""",policy)
        page.locator('[data-import-review="98801"]').click()
        page.locator('[data-detach]').wait_for()
        assert page.locator('[data-detach]').inner_text()=='恢复'
        page.locator('[data-detach]').click()
        assert page.locator('[data-detach]').inner_text()=='移除'
        page.locator('#imported-account [name=reason]').fill('验收')
        page.locator('#imported-account [data-proof]').fill('dummy')
        page.locator('#imported-account [value=reject]').click()
        page.get_by_text('已拦截归档验收请求',exact=True).wait_for()
        assert requests[-1]['action']=='importedReview' and not requests[-1]['data']['approve']
        print('Archive filters, responsive layout, binding, member request and CTO review PASS',flush=True)
    finally:
        for url,handler in paths.items():
            page.unroute(url,handler)
        page.evaluate("()=>{closeDialog();Object.assign(state,window.restoreArchive);setDemoRoute(state.page)}")

def check_delivery_scope(page):
    """只模拟申请和审批页面，所有写请求均在浏览器内截断。"""
    scope='oss://source/raw/\noss://source/output/\noss://egoscale-v4/'
    calls=[]
    def block(route):
        calls.append(route.request.post_data_json['data'])
        route.fulfill(status=409,json={'message':'已拦截审批'})
    page.route('**/api/workspace/commands',block)
    try:
        page.evaluate("""()=>{
          window.deliveryFixture={length:projects.length,memberLength:memberProjects.length,selected:state.project};
          memberProjects.push({id:'test',kind:'delivery',name:'明文范围验收',leaders:['wang'],participants:['wang','zhao','zhou'],
            ownerAccount:'zhao.yu',projectMemberAccounts:['lin.xiao','zhou.ming'],deadline:'2028-01-03T10:00',batches:[]});
          openDeliveryForm('test');
        }""")
        picker=page.locator('[data-viewer-mode]')
        assert picker.input_value()=='all'
        assert not page.locator('.viewer-all').count()
        assert page.locator('[name=title]').input_value()=='明文范围验收第1次交付'
        assert page.locator('[name=deliveryTags]').input_value()=='delivery_transfer_worker\nservice=delivery-packaging'
        page.locator('[name=manifest]').focus()
        page.locator('[name=manifest] option').nth(1).wait_for(state='attached')
        assert page.evaluate("async()=> (await fetchDemoBoardManifests(getProject('test'))).every(x=>!('bytes' in x || 'hours' in x))")
        assert not page.evaluate("()=>selectedBoardManifest(document.querySelector('[name=manifest]').form)")
        page.locator('[name=manifest]').select_option(index=1)
        assert '1,240' in page.locator('[data-manifest-summary]').inner_text()
        page.locator('[name=manifest]').select_option(index=2)
        assert page.evaluate("()=>selectedBoardManifest(document.querySelector('[name=manifest]').form).hours")==960
        page.evaluate("()=>reviewBridge.flow('new-delivery',{project:'test'})")
        assert calls.pop()['viewers']==['*']
        picker.select_option('selected')
        page.evaluate("()=>reviewBridge.flow('new-delivery',{project:'test'})")
        assert not calls and page.locator('.viewer-picker [role=alert]').is_visible()
        page.locator('[data-viewer][value=zhao]').check()
        assert not page.locator('.viewer-picker [role=alert]').is_visible()
        page.evaluate("()=>reviewBridge.flow('new-delivery',{project:'test'})")
        assert calls.pop()['viewers']==['zhao']
        page.keyboard.press('Escape')
        page.evaluate("()=>openDialog('交付申请','<form>'+deliveryScopeFields()+'</form>')")
        assert page.locator('[name=target]').evaluate('e=>!e.required && e.checkValidity()')
        page.locator('[name=readSource]').fill(scope)
        assert page.evaluate("()=>deliveryReadScopes('oss://egoscale-v4/')[0].prefix")==''
        assert page.evaluate("()=>!deliveryWriteScopes('oss://egoscale-v4/').length && !deliveryReadScopes('oss://egoscale-v4//').length")
        assert not page.locator('[data-whole-buckets]').count()
        page.locator('[name=readSource]').fill('oss://egoscale-v4/raw/')
        assert not page.locator('[data-whole-buckets]').count()
        assert not page.locator('#dialog input[type=checkbox]').count()
        assert '上传及分片上传管理' not in page.locator('#dialog').inner_text()
        page.keyboard.press('Escape')
        page.evaluate("""source=>{
          window.previousBatchIndex=state.project;
          const b={projectId:'test',batch:'demo-001',requestedHours:'8',sender:'王熠明',readSource:source,ossAccess:deliveryOssMode,viewers:['zhao'],
            title:'交付权限验收',plannedAt:'2028-01-01T10:00',due:'2028-01-02T10:00',
            total:2,max:2,target:'',manifest:{id:'demo',version:1,total:2,hours:1,bytes:2000000000}};
          state.project=projects.push(b)-1;
          openDeliveryApproval(b);
        }""",scope)
        assert page.locator('[name=hours]').input_value()=='8'
        assert not page.locator('#dialog .delivery-oss-notice,[data-approval-viewers]').count()
        assert '交付组共享 RAM' not in page.locator('#dialog').inner_text()
        assert 'oss://egoscale-v4/' in page.locator('#dialog').inner_text()
        page.locator('#dialog [name=password]').fill('test-only')
        page.once('dialog',lambda d:d.accept())
        page.locator('#dialog .decision-approved-text').click()
        page.get_by_text('已拦截审批',exact=True).wait_for()
        assert calls[0]['ossAccess']=='delivery-shared-v4'
        assert calls[0]['wholeBuckets']==['egoscale-v4']
        assert calls[0]['viewers']==['zhao']
        assert str(calls[0]['hours'])=='8'
        page.keyboard.press('Escape')
        page.evaluate("""()=>{
          const b=projects[state.project];
          Object.assign(b,{status:'待审批',deliveryTags:'team=blue',requesterAccount:currentAccountId(),
              sourceManifest:demoBoardRecords(getProject('test'))[0],timeline:[]});
          state.role='cto';
          state.grants.push({status:'待 CTO 审批'});
          navigationCounts();
          state.grants.pop();
        }""")
        assert int(page.locator('[data-page=permission-review] [data-count]').text_content())>=1
        page.evaluate("()=>{state.role='ceo';navigationCounts()}")
        assert int(page.locator('[data-page=ceo-home] [data-count]').text_content())>=1
        page.evaluate("()=>{state.role='developer';openDeliveryDetail(state.project)}")
        assert '待审批' in page.locator('#dialog-title').inner_text()
        detail=page.locator('.delivery-detail')
        assert detail.locator(':scope > .delivery-progress:first-child .card-progress').count()==2
        assert detail.locator('.delivery-info dt').all_inner_texts()==['编号','订单','订单负责人','传输负责人','审批人','批次交付截止时间','预计开始时间','订单截止时间']
        assert detail.locator(':scope > details > summary strong').all_text_contents()==['本批交付授权','清单与客户目标','交付时间线','交付监控']
        assert not detail.locator('details[open]').count()
        auth=detail.locator(':scope > details').first
        auth.locator('summary').first.click()
        assert 'team=blue' in auth.inner_text() and '批准后 8 小时' in auth.inner_text()
        assert auth.locator('dt').filter(has_text='OSS 授权范围').count()==1
        page.keyboard.press('Escape')
        page.evaluate("""()=>{
          state.role='developer';
          const b=projects[state.project];
          b.status='已撤回';
          if(!canReviseDelivery(b))throw Error('撤回后应可编辑');
          processDeliveryAction('revise-batch',b);
        }""")
        assert page.locator('[name=deliveryTags]').input_value()=='team=blue'
        assert page.locator('[name=requestedHours]').input_value()=='8'
        assert page.locator('[name=manifest]').input_value().endswith('@v2')
        page.keyboard.press('Escape')
        page.evaluate("()=>{const b=projects.pop();state.project=window.previousBatchIndex;delete b.ossAccess;openDeliveryApproval(b)}")
        assert not page.locator('#dialog .delivery-oss-notice').count()
        page.keyboard.press('Escape')
        print('Batch list/detail, compact approval and legacy scope PASS',flush=True)
    finally:
        page.evaluate("""()=>{
          const f=window.deliveryFixture;
          if(!f)return;
          closeDialog();projects.length=f.length;memberProjects.length=f.memberLength;state.project=f.selected;
          deliveryDrafts.delete('test');delete window.deliveryFixture;delete window.previousBatchIndex;delete window.batchTest;
        }""")
        page.unroute('**/api/workspace/commands',block)

def check_role_cards(page,version):
    """角色记录与凭据响应均为隔离样例，不扮演角色、不读取实际密码。"""
    def credentials(route):
        assert route.request.post_data_json=={'account':'ram-zhao-yu','proof':'test-only'}
        route.fulfill(json={'version':version,'login':'sample@example.invalid','password':'mock-only'})
    page.route('**/api/console-login',credentials)
    page.route('**/api/delivery-session',lambda r:r.abort())
    def show(role='developer',status='已生效',target='ram-zhao-yu',delivery=True):
        page.evaluate("""({role,status,target,delivery})=>{
          state.role=role;
          const r={id:98766,target,status,username:accountById(target).name,project:'测试角色',
            role:'role-example',arn:'acs:ram::123:role/role-example',tag:'example',permissions:['view'],history:[],
            policy:{Version:'1',Statement:[
              {Effect:'Allow',Action:['ecs:DescribeInstances','ecs:DescribeInstanceStatus','ecs:DescribeInstanceMonitorData'],
                Resource:'*',Condition:{StringEquals:{'acs:ResourceTag/SafeProject':'example'},DateLessThan:{'acs:CurrentTime':'2030-01-01T00:00:00Z'}}},
              {Effect:'Allow',Action:['oss:GetObject'],Resource:'acs:oss:*:*:demo/dir/*'},
              {Effect:'Allow',Action:['oss:ListObjects'],Resource:'acs:oss:*:*:demo',Condition:{StringLike:{'oss:Prefix':'dir/*'}}}
            ]}};
          if(delivery){
            r.batch='test';
            r.policy.Statement[1].Action.push('oss:PutObject','oss:ListParts','oss:AbortMultipartUpload');
            r.policy.Statement.push({Effect:'Allow',Action:['oss:ListMultipartUploads'],Resource:'acs:oss:*:*:demo'});
            r.policy.Statement.push({Effect:'Allow',Action:['oss:GetObject','oss:PutObject'],Resource:'acs:oss:*:*:egoscale-v4/*'},
              {Effect:'Allow',Action:['oss:ListObjects'],Resource:'acs:oss:*:*:egoscale-v4'});
          }
          state.projectRoles.unshift(r);
          const b=document.createElement('button');b.dataset.roleInfo=r.id;app.append(b);b.click();b.remove();
          state.projectRoles.shift();
        }""",dict(role=role,status=status,target=target,delivery=delivery))
    try:
        show()
        cards=page.locator('[data-role-cards] .policy-tile')
        assert cards.count()==4 and '查看实例和监控' in cards.first.inner_text()
        assert 'OSS · demo/dir/' in cards.nth(1).inner_text() and cards.nth(1).locator('.rule-breakdown li').count()==2
        assert '中止分片上传' in cards.nth(1).text_content() and '整桶任务列表 / demo' in cards.nth(2).inner_text()
        assert 'egoscale-v4/（整桶）' in cards.last.inner_text() and cards.last.locator('.rule-breakdown li').count()==2
        assert 'acs:ResourceTag' not in page.locator('#dialog').inner_text()
        assert '绑定批次' in page.locator('#dialog').inner_text()
        assert page.locator('.role-info dt').all_text_contents()==['成员账号','状态','角色名','主账号 UID','审批人','有效期','申请原因','绑定批次']
        assert page.locator('.role-info dd').all_text_contents()[2:4]==['role-example','123']
        assert 'acs:ram::' not in page.locator('#dialog').inner_text()
        assert page.locator('.role-login h3').inner_text()=='所属 RAM 账号'
        assert not page.locator('#dialog details[open]').count()
        assert not page.locator('#dialog [data-cloud-session]').count()
        download=page.locator('#dialog [data-credential-download]')
        password=page.locator('#dialog [data-credential-value=password]')
        assert '••' in password.inner_text()
        download.click()
        page.locator('#dialog [name=password]').fill('test-only')
        with page.expect_download() as saved:
            page.locator('#dialog form .primary').click()
        assert json.loads(saved.value.path().read_text())==dict(login='sample@example.invalid',password='mock-only')
        saved.value.delete()
        assert 'mock-only' not in page.locator('#dialog').text_content()
        cards.first.locator('[data-rule-view]').click()
        details=page.locator('.rule-sheet[open] .rule-breakdown').inner_text()
        assert '查看实例状态' in details and 'SafeProject = example' in details and '2030-01-01 08:00:00' in details
        page.keyboard.press('Escape')
        assert '••' in password.inner_text()
        page.keyboard.press('Escape')
        show(delivery=False)
        assert cards.count()==2 and '上传' not in cards.last.inner_text()
        assert page.locator('.role-info dd').last.inner_text()=='—'
        assert download.count()==1 and not page.locator('#dialog [data-cloud-session]').count()
        page.keyboard.press('Escape')
        for args in [dict(role='cto',status='待审批',delivery=False),dict(role='cto'),dict(status='已撤销'),dict(target='ram-lin-xiao')]:
            show(**args)
            assert cards.count()==(4 if args.get('delivery',True) else 2) and download.count()==0 and not page.locator('#dialog [data-cloud-session]').count()
            if args.get('status')=='待审批':
                assert page.locator('#dialog input[name=right]:checked').input_value()=='view'
                assert page.locator('#dialog button[value=reject]').count()==1
            page.keyboard.press('Escape')
        print('Role cards + masked personal RAM + eligibility PASS',flush=True)
    finally:
        page.unroute('**/api/console-login')
        page.unroute('**/api/delivery-session')
        page.evaluate("()=>{state.role='developer'}")

def check_policy_diff(page):
    """故意挂起对账，模拟审批和手写策略，绝不提交。"""
    key='Custom/safe-lab-json-98765'
    def doc(name):
        return dict(Version='1',Statement=[dict(Effect='Allow',Action='oss:GetObject',Resource='acs:oss:*:*:demo/'+name)])
    old=doc('aaaa')
    src=dict(group='',membership='normal',policies=[dict(key=key,status='normal',document=old)])
    data=dict(at='测试',sources=[src],warnings=[])
    routes=['**/api/ram/policies','**/api/ram/policy-document?key=*','**/api/ram/reconciliation?account=ram-zhao-yu']
    held=[]
    page.route(routes[0],lambda r:r.fulfill(json=dict(available=[],catalog=[])))
    page.route(routes[1],lambda r:r.fulfill(json=old))
    page.route(routes[2],lambda r:held.append(r))
    try:
        page.evaluate("""r=>{
            state.role='cto';
            reviewBridge.ramChange(accountById('ram-zhao-yu'),r);
        }""",dict(id=98766,actor='测试申请人',created='2026-12-16',reason='对比测试',before=[key],requestedDocument=doc('aabc')))
        spinner=page.locator('#dialog .policy-loader')
        spinner.wait_for()
        page.locator('#ram-change [data-document]').wait_for(state='attached')
        assert not page.locator('#ram-change').is_visible()
        assert not page.locator('#dialog-title').is_visible()
        held.pop().fulfill(json=data)
        spinner.wait_for(state='detached')
        editor=page.locator('#ram-change .policy-json')
        diff=editor.locator('[data-policy-diff]')
        area=editor.locator('[data-document]')
        def preview_draft():
            return diff.locator('pre').evaluate("""p=>{
                const copy=p.cloneNode(true);
                copy.querySelectorAll('del').forEach(el=>el.remove());
                return copy.textContent;
            }""")
        assert not diff.is_visible() and 'JSON 变更对比' not in page.locator('#ram-change').inner_text()
        page.locator('#ram-change [data-json-open]').click()
        diff.wait_for()
        assert not area.is_visible()
        assert diff.locator('pre del').all_text_contents()==['aa']
        assert diff.locator('pre ins').all_text_contents()==['bc']
        assert preview_draft()==area.input_value()
        toggle=editor.locator('[data-edit-json]')
        assert toggle.inner_text()=='编辑'
        toggle.click()
        assert toggle.inner_text()=='查看差异'
        assert not diff.is_visible() and json.loads(area.input_value())==doc('aabc')
        editor.locator('[data-pretty]').click()
        assert area.is_visible() and not diff.is_visible()
        page.keyboard.press('Escape')
        page.locator('#ram-change [data-json-open]').click()
        assert area.is_visible() and toggle.inner_text()=='查看差异'
        toggle.click()
        assert toggle.inner_text()=='编辑'
        assert diff.is_visible() and not area.is_visible()
        page.keyboard.press('Escape')
        page.locator('#ram-change .grant-tile.added [data-toggle]').click()
        assert not diff.locator('pre ins').count()
        assert 'aaaa' in ''.join(diff.locator('pre del').all_text_contents())
        assert preview_draft()==area.input_value()
        page.locator('#ram-change .grant-tile.removed [data-toggle]').click()
        page.locator('#ram-change [data-json-open]').click()
        assert not diff.is_visible()
        assert area.is_visible()
        assert json.loads(area.input_value())==old
        area.fill(json.dumps(doc('aabc')))
        assert diff.locator('pre ins').all_text_contents()==['bc']
        area.fill(json.dumps(old,sort_keys=True))
        assert not diff.is_visible()
        for escaped in (False,True):
            raw=json.dumps(doc('<em>新</em>'),ensure_ascii=escaped)
            area.fill(raw)
            area.blur()
            assert area.is_visible() and toggle.inner_text()=='查看差异'
            toggle.click()
            assert diff.is_visible() and toggle.inner_text()=='编辑'
            assert not diff.locator('em').count()
            assert preview_draft()==area.input_value()==raw
            editor.locator('[data-edit-json]').click()
        area.fill('{')
        toggle.click()
        assert area.is_visible() and area.input_value()=='{' and toggle.inner_text()=='查看差异'
        assert not diff.is_visible() and page.locator('#ram-change .primary').is_disabled()
        page.keyboard.press('Escape')
        page.keyboard.press('Escape')
        # Reproduce a ten-statement application with differently ordered cloud keys.
        # Keep this ordering fixture valid under the tag conflict rules.
        actions=['ecs:DescribeRegions','ecs:DescribeZones','ecs:DescribeInstanceTypes',['vpc:DescribeVpcs','vpc:DescribeVSwitches'],
                 ['oss:Get*','oss:List*'],['ram:Get*','ram:List*','ram:GenerateCredentialReport'],
                 ['accessanalyzer:Get*','accessanalyzer:List*'],
                 ['ecs:DescribeInstances','ecs:StartInstance','ecs:StopInstance','ecs:RebootInstance','ecs:DeleteInstance'],
                 'asrs:*','ram:CreateServiceLinkedRole']
        rows=[dict(Action=a,Effect='Allow',Resource='*') for a in actions]
        rows[7].update(Resource=['acs:ecs:cn-beijing:123:instance/*'],Condition={'StringEquals':{'acs:ResourceTag/test':'1'}})
        rows[9]['Condition']={'StringEquals':{'ram:ServiceName':'hcs-hgw.aliyuncs.com'}}
        old=json.loads(json.dumps(dict(Version='1',Statement=rows[:8]),sort_keys=True))
        src['policies'][0]['document']=old
        page.evaluate("""r=>{reviewBridge.ramChange(accountById('ram-zhao-yu'),r)}""",
                      dict(id=98767,actor='测试',reason='顺序测试',before=[key],requestedDocument=dict(Version='1',Statement=rows)))
        area.wait_for(state='attached')
        held.pop().fulfill(json=data)
        spinner.wait_for(state='detached')
        page.locator('#ram-change [data-json-open]').click()
        original=preview_draft()
        assert original==area.input_value() and not diff.locator('del').count()
        assert 'asrs:*' in ''.join(diff.locator('ins').all_text_contents())
        editor.locator('[data-edit-json]').click()
        assert area.input_value()==original and len(json.loads(original)['Statement'])==10
        custom=json.dumps(json.loads(original),indent=4,sort_keys=True)
        area.fill(custom)
        area.blur()
        assert not diff.is_visible() and toggle.inner_text()=='查看差异'
        toggle.click()
        assert diff.is_visible() and toggle.inner_text()=='编辑'
        assert preview_draft()==custom and not diff.locator('del').count()
        page.keyboard.press('Escape')
        page.keyboard.press('Escape')
        page.evaluate("""()=>{
            state.role='developer';
            openDialog('验证关闭','<section data-test-audit></section>');
            reviewBridge.keyDetails(dialog.querySelector('[data-test-audit]'),accountById('ram-zhao-yu'));
        }""")
        spinner.wait_for()
        page.keyboard.press('Escape')
        page.evaluate("()=>openDialog('新窗口','<p>内容不变</p>')")
        held.pop().fulfill(json=data)
        assert page.locator('#dialog-title').inner_text()=='新窗口'
        page.keyboard.press('Escape')
        page.evaluate("""()=>{
            openDialog('验证失败','<section data-test-audit></section>');
            reviewBridge.keyDetails(dialog.querySelector('[data-test-audit]'),accountById('ram-zhao-yu'));
        }""")
        spinner.wait_for()
        held.pop().fulfill(status=409,json={'message':'测试加载错误'})
        page.locator('#dialog [data-recheck]').wait_for()
        assert not spinner.count() and '测试加载错误' in page.locator('#dialog').inner_text()
        page.keyboard.press('Escape')
        page.evaluate("""([prior,next])=>{
            state.role='cto';
            state.programKeys.unshift({id:900001,approvedDocument:prior},
                {id:900002,previousGrant:900001,targetKey:900001,status:'待审批',requestedDocument:next,applicant:'wang'});
            const btn=document.createElement('button');
            btn.dataset.programReview='900002'; app.append(btn); btn.click();btn.remove();
            state.programKeys.splice(0,2);
        }""",[doc('aaaa'),doc('aabc')])
        assert page.locator('[data-program-detail] details pre ins').all_text_contents()==['bc']
        assert page.locator('[data-program-detail] pre').count()==1
        page.keyboard.press('Escape')
        print('Permission loading + inline diff + stale response + failure PASS',flush=True)
    finally:
        page.evaluate("()=>{state.role='developer'}")
        for url in routes:
            page.unroute(url)

def check_team_inline(page):
    scope=dict(tags={'SafeProject':'demo'},sources=['共享 RAM 权限','项目专用 AK'])
    def fleet(r):
        r.fulfill(json=[dict(InstanceId='i-test',RegionId='cn-test',scopes=[scope])] if 'region=' in r.request.url else dict(scopes=[scope],regions=[dict(id='cn-test')]))
    page.route('**/api/ram/group-instances*',fleet)
    page.route('**/api/workspace/commands',lambda r:r.fulfill(status=409,json={'message':'测试拦截'}))
    page.evaluate("""()=>{
      const g={id:98761,root:98761,owner:'测试',owners:['ram-zhou-ming'],ids:['ram-zhou-ming','ram-lin-xiao'],
       teamOp:'create',status:'已批准',purpose:'测试项目',name:'组内编辑',created:'2026-12-16 08:00:00',final:[]};
      reviewBridge.teamDetail(g)
    }""")
    assert page.locator('[data-team-menu]').count()==6
    page.locator('.person-plus').click()
    assert page.locator('.roster-list').is_visible()
    page.locator('[data-remove-person="ram-lin-xiao"]').click()
    assert page.locator('[data-member-submit]').is_visible()
    page.locator('[data-restore="ram-lin-xiao"]').click()
    assert not page.locator('[data-member-submit]').is_visible()
    page.locator('[data-team-person="ram-lin-xiao"]').select_option('owner')
    page.locator('[data-member-submit] textarea').fill('测试')
    page.locator('[data-member-submit] [type=reset]').click()
    assert not page.locator('[data-member-submit]').is_visible()
    assert page.locator('[data-team-person="ram-lin-xiao"]').input_value()=='member'
    page.locator('[data-team-person="ram-lin-xiao"]').select_option('owner')
    assert not page.locator('[data-member-submit] textarea').input_value()
    page.locator('[data-member-submit] textarea').fill('测试')
    page.locator('[data-member-submit] .primary').click()
    page.locator('#toast:text("测试拦截")').wait_for()
    page.locator('.group-fleet>summary').click()
    page.locator('.scope-row summary span:text("1 台")').wait_for()
    assert not page.locator('.machine-card').is_visible()
    page.locator('.scope-row summary').click()
    assert page.locator('.machine-card').is_visible()
    snapshot=page.request.get(origin+'/api/workspace').json()
    page.route('**/api/workspace/commands',lambda r:r.fulfill(json=snapshot))
    page.once('dialog',lambda d:d.accept())
    page.evaluate("""()=>{
      state.role='cto';state.connected=true;
      openDialog('模拟审批','<form><input data-proof type="password" value="fixture"></form>');
      reviewBridge.send('ossReview',{id:98761,approve:true},dialog.querySelector('form'));
      if(!document.getElementById('request-progress').matches(':popover-open'))throw Error('缺少加载提示');
    }""")
    page.locator('#toast:text("权限已变更")').wait_for()
    assert not page.locator('#request-progress').is_visible()
    assert page.locator('#toast').evaluate("e=>Math.abs(e.getBoundingClientRect().top+e.offsetHeight/2-innerHeight/2)<2")
    print('人员增删入口、恢复、角色变更、居中提示、标签来源和实例折叠通过')

def check_delivery_group(page,version):
    """交付组沿用普通组入口。验证负责人设置、授权成员只读与未授权空态。"""
    def audit(route):
        policies=[dict(key='Custom/mock-'+str(i),status='normal',document=dict(Version='1',
                  Statement=[dict(Effect='Allow',Action='oss:GetObject',Resource='acs:oss:*:*:demo/path'+str(i)+'/*')])) for i in range(6)]
        route.fulfill(json=dict(at='测试',warnings=[],sources=[
            dict(group='',membership='normal',policies=policies[:3]),
            dict(group='mock',label='测试组',membership='normal',policies=policies[3:])]))
    page.route('**/api/ram/reconciliation?account=program-98762',audit)
    def status(route):
        assert route.request.post_data_json==dict(kind='program',ref='98762',masked='mock****0001',op='status')
        route.fulfill(json=dict(state='available',seq=0,stamp='fixture',canUsage=False,canGrant=False,canDownload=False,canRevoke=False))
    page.route('**/api/ram/key-card',status)
    page.evaluate("""()=>{
      const g={id:98761,root:98761,owner:'王熠明',creator:1,owners:['ram-zhao-yu'],
       ids:['ram-zhao-yu','ram-lin-xiao'],lockedIds:['ram-lin-xiao'],deliveryProject:'group-check',
       deliveryBatch:'REQ-demo',teamOp:'create',status:'已批准',purpose:'测试项目',name:'测试交付',
       created:'2026-12-16 08:00:00',at:'2026-12-16 08:00:00',by:'yuan.rizheng',personal:false,final:[]};
      ossRequests.unshift(g);
      state.programKeys.unshift({id:98762,applicant:'wang',root:g.root,batch:g.deliveryBatch,project:g.name,
       status:'已批准',keyState:'Active',masked:'mock****0001',purpose:'交付自动下发',created:g.created,by:g.by});
      state.projectRoles.unshift({id:98763,root:g.root,batch:g.deliveryBatch,target:'ram-zhao-yu',status:'已生效',project:g.name});
      render();
    }""")
    try:
        toggle=page.locator('[data-delivery-filter]')
        toggle.click()
        assert toggle.get_attribute('aria-pressed')=='true'
        assert page.locator('.ink-groups .access-card:visible:not([data-delivery-group])').count()==0
        search=page.locator('.ink-groups input[type=search]')
        search.fill('没有匹配的测试组')
        assert page.locator('.ink-groups .ink-empty').is_visible()
        search.fill('测试交付')
        assert page.locator('[data-group-detail="98761"]').first.is_visible()
        search.fill('')
        toggle.click()
        assert toggle.get_attribute('aria-pressed')=='false'
        page.locator('[data-group-detail="98761"]').first.click()
        assert page.locator('[data-team-menu]').count()==6
        assert not page.locator('.group-fleet').evaluate('e=>e.open')
        assert not page.locator('[data-request-tag]').count()
        page.locator('[data-team-menu="service"]').click()
        assert page.locator('[data-new-service]').count()==1
        page.locator('[data-action=return-dialog]').click()
        page.locator('[data-team-menu="sts"]').click()
        assert '默认不签发' in page.locator('#dialog').inner_text()
        assert not page.locator('#dialog [data-sts]').count()
        page.locator('[data-action=return-dialog]').click()
        page.evaluate("""()=>{
          const g=ossRequests[0];
          state.role='cto';
          g.cloudPolicy='safe-lab-p-98761';
          g.approvedDocument={Version:'1',Statement:[
            {Action:'oss:GetObject',Effect:'Allow',Resource:'acs:oss:*:*:example/*'},
            {Action:'ecs:StartInstance',Effect:'Allow',Resource:'*',Condition:{StringEquals:{'acs:ResourceTag/SafeProject':'delivery-req-demo'}}}
          ]};
        }""")
        page.locator('[data-team-menu="sts"]').click()
        page.locator('#dialog [data-sts]').first.click()
        assert page.locator('[data-session-mode]').input_value()=='OSS'
        page.locator('[data-session-mode]').select_option('ECS')
        page.locator('[data-session-key]').fill('Env')
        page.locator('[data-session-value]').fill('prod')
        scope=page.locator('[data-session-preview] .access-json').last.text_content()
        assert 'oss:GetObject' not in scope and 'ecs:StartInstance' in scope
        assert json.loads(scope)['Statement'][0]['Condition']['StringEquals']=={
            'acs:ResourceTag/Env':'prod','acs:ResourceTag/SafeProject':'delivery-req-demo'}
        page.locator('[data-action=return-dialog]').click()
        page.locator('[data-action=return-dialog]').click()
        page.evaluate("()=>{state.role='developer';delete ossRequests[0].cloudPolicy;delete ossRequests[0].approvedDocument}")
        print('Delivery tag and optional scoped STS preview PASS')
        assert not page.locator('[data-delete-team]').count()
        assert not page.locator('#app [data-role-info="98763"]').count()
        page.locator('.person-plus').click()
        assert page.locator('.roster-list').evaluate("e=>getComputedStyle(e).overflowY")=='auto'
        assert '不能变更' in page.locator('[data-person-card="ram-lin-xiao"]').inner_text()
        assert not page.locator('[data-remove-person="ram-lin-xiao"]').count()
        assert not page.locator('[data-team-person="ram-zhao-yu"],[data-remove-person="ram-zhao-yu"]').count()
        assert '另一位' in page.locator('[data-person-card="ram-zhao-yu"]').inner_text()
        page.locator('.person-plus').click()
        page.locator('[data-team-menu="api"]').click()
        assert 'mock****0001' in page.locator('#dialog').inner_text()
        page.locator('[data-account-id="98762"]').click()
        cards=page.locator('[data-account-detail] .policy-tile:visible')
        cards.first.wait_for()
        assert cards.count()==4 and page.locator('[data-account-detail] .grant-grid').count()==1
        page.locator('[data-expand-cards]').click()
        assert cards.count()==6
        page.locator('[data-expand-cards]').click()
        assert cards.count()==4
        page.locator('[data-account-detail] .row details>summary').click()
        assert 'SafeProject = delivery-req-demo' in page.locator('#dialog').inner_text()
        assert page.locator('[data-program="show"]').count()==1
        def download_key(route):
            assert route.request.post_data_json==dict(account='98762',proof='test-only')
            route.fulfill(json=dict(id='sample-id',secret='sample-key',version=version))
        page.route('**/api/program/reveal',download_key,times=1)
        page.locator('[data-program="show"]').click()
        page.locator('#program-form [data-proof]').fill('test-only')
        with page.expect_download() as saved:
            page.locator('#program-form .primary').click()
        assert json.loads(saved.value.path().read_text())==dict(AccessKeyId='sample-id',AccessKeySecret='sample-key')
        saved.value.delete()
        assert 'sample-key' not in page.locator('#dialog').text_content()
        page.locator('[data-program="visibility"]').click()
        assert page.locator('[data-viewer-mode]').input_value()=='owners'
        page.locator('[data-viewer-mode]').select_option('selected')
        assert page.locator('[data-viewer]').count()==1
        page.locator('[data-viewer][value=zhao]').check()
        assert page.locator('[data-proof]').is_visible()
        saves=[]
        def intercept(route):
            saves.append(route.request.post_data_json['data'])
            route.fulfill(status=409,json={'message':'已拦截设置'})
        page.route('**/api/workspace/commands',intercept)
        try:
            page.locator('[data-proof]').fill('dummy')
            page.get_by_text('保存可见范围',exact=True).click()
            page.get_by_text('已拦截设置',exact=True).wait_for()
            assert saves==[dict(operation='visibility',id=98762,viewers=['zhao'],approve=False)]
        finally:
            page.unroute('**/api/workspace/commands',intercept)
        page.locator('[data-action=return-dialog]').click()
        page.locator('[data-action=return-dialog]').click()
        page.evaluate("()=>{ossRequests[0].owners=['ram-lin-xiao'];state.programKeys[0].viewers=['*'];reviewBridge.teamDetail(ossRequests[0])}")
        page.locator('[data-team-menu="api"]').click()
        page.locator('[data-account-id="98762"]').click()
        assert page.locator('[data-program="show"]').count()==1
        assert not page.locator('[data-program="visibility"],[data-program="change"],[data-program="request"]').count()
        page.locator('[data-action=return-dialog]').click()
        page.evaluate("()=>{state.programKeys[0].root=0;reviewBridge.teamDetail(ossRequests[0])}")
        page.locator('[data-team-menu="api"]').click()
        assert '暂无你可查看' in page.locator('#dialog').inner_text()
        assert not page.locator('[data-program="show"]').count()
        page.evaluate("""()=>{
            const g=ossRequests[0];delete g.deliveryProject;delete g.deliveryBatch;delete g.lockedIds;
            g.name='普通权限项目';g.rules=[];g.requestedDocument={Version:'1',Statement:[]};
            reviewBridge.teamDetail(g)
        }""")
        assert not page.locator('[data-delete-team]').count()
        page.evaluate("()=>{const g=ossRequests[0];g.owners.push('ram-zhao-yu');reviewBridge.teamDetail(g)}")
        page.locator('[data-remove-person="ram-lin-xiao"]').click()
        assert not page.locator('[data-remove-person="ram-zhao-yu"]').count()
        page.locator('[data-restore="ram-lin-xiao"]').click()
        assert page.locator('[data-remove-person="ram-zhao-yu"]').count()==1
        page.locator('[data-delete-team]').click()
        assert page.locator('#delete-team [data-proof]').is_visible()
        assert '普通权限项目' in page.locator('#delete-team').inner_text()
        page.route('**/api/workspace/commands',intercept)
        try:
            page.locator('#delete-team .decision-rejected-text').click()
            assert len(saves)==1
            page.locator('#delete-team [data-proof]').fill('dummy')
            page.locator('#delete-team .decision-rejected-text').click()
            page.get_by_text('已拦截设置',exact=True).wait_for()
            assert saves[1]==dict(root=98761,base=98761)
        finally:
            page.unroute('**/api/workspace/commands',intercept)
        print('Delivery group, sole owner, credential viewers and project deletion dialog PASS',flush=True)
    finally:
        page.evaluate("""()=>{
          closeDialog();ossRequests.shift();state.programKeys.shift();state.projectRoles.shift();render();
        }""")
        page.unroute('**/api/ram/reconciliation?account=program-98762',audit)
        page.unroute('**/api/ram/key-card',status)

def check_group_cards(page):
    """仅使用隔离组与只读接口桩，核对时不能覆盖编辑草稿。"""
    scope='acs:oss:*:*:example-video'
    approved={'Version':'1','Statement':[
        {'Effect':'Allow','Action':['oss:ListObjects'],'Resource':[scope]},
        {'Effect':'Allow','Action':['oss:GetObject'],'Resource':[scope+'/*']}]}
    policy={'key':'Custom/safe-lab-p-98765','version':'v1','status':'normal','document':approved,'approved':approved}
    src={'group':'safe-lab-g-98765','label':'测试组','membership':'normal','policies':[policy]}
    def reconcile(route):
        route.fulfill(json={'at':'2026-12-16 12:30:00','sources':[src],'warnings':[]})
    def catalog(route):
        route.fulfill(json={'available':[],'catalog':[]})
    url="**/api/ram/reconciliation?account=group-98765"
    page.route(url,reconcile)
    page.route("**/api/ram/policies",catalog)
    try:
        page.evaluate("""doc=>reviewBridge.teamForm('shared',{id:98765,root:98765,name:'测试组',
            owner:'测试成员',creator:1,owners:['ram-zhao-yu'],ids:['ram-zhao-yu'],
            cloudTarget:'safe-lab-g-98765',cloudPolicy:'safe-lab-p-98765',approvedDocument:doc})""",approved)
        form=page.locator('#team-form')
        tile=form.locator('.grant-tile')
        tile.locator('.audit-tone.normal').wait_for()
        assert tile.count()==1 and '2 项操作' in tile.inner_text()
        assert '列举文件' in tile.text_content() and '下载' in tile.text_content()
        assert not form.locator('.audit-diff,.inherited-grants').count()
        tile.locator('[data-toggle]').click()
        draft=form.locator('[data-document]')
        assert not json.loads(draft.input_value())['Statement']
        assert 'oss:GetObject' in ''.join(form.locator('[data-policy-diff] pre del').all_text_contents())
        assert not form.locator('[data-policy-diff] pre ins').count()
        policy.update(status='changed',document={'Version':'1','Statement':approved['Statement'][:1]})
        form.locator('[data-recheck]').click()
        form.locator('.audit-diff summary').wait_for()
        assert tile.count()==1 and '恢复' in tile.inner_text()
        tile.locator('[data-toggle]').click()
        assert tile.locator('.audit-tone.changed').count()==1
        assert json.loads(draft.input_value())==approved
        form.locator('.audit-diff summary').click()
        assert not form.locator('.audit-diff pre').count()
        assert form.locator('.audit-diff .rule-breakdown').count()==2
        assert json.loads(form.locator('[data-policy-scope=group] pre').text_content())==policy['document']
        policy.update(status='missing')
        policy.pop('document')
        form.locator('[data-recheck]').click()
        tile.locator('.audit-tone.missing').wait_for()
        assert tile.count()==1 and json.loads(draft.input_value())==approved
        tile.locator('[data-rule-view]').click()
        tile.locator('[data-note]').fill('交付视频下载')
        tile.locator('[data-expire]').fill('2030-01-02T09:30')
        assert all(s['Condition']['DateLessThan']['acs:CurrentTime']=='2030-01-02T01:30:00.000Z'
                   for s in json.loads(draft.input_value())['Statement'])
        assert form.evaluate("f=>f.policyNotes(JSON.parse(f.querySelector('[data-document]').value))")==['交付视频下载']*2
        tile.locator('[data-expire]').fill('')
        page.keyboard.press('Escape')
        assert json.loads(draft.input_value())==approved
        print('Shared card use and Beijing expiry PASS')
        page.evaluate("()=>{state.tagRequests=[{id:98766,root:98765,tags:['alpha','beta'],status:'已批准'}]}")
        page.keyboard.press("Escape")
        page.route("**/api/ram/ecs-resources?*",lambda r:r.fulfill(json={'account':'123','items':[{'id':'cn-beijing','name':'北京'}]}))
        page.evaluate("""doc=>reviewBridge.teamForm('shared',{id:98765,root:98765,name:'测试组',
            owner:'测试成员',creator:1,owners:['ram-zhao-yu'],ids:['ram-zhao-yu'],
            cloudPolicy:'safe-lab-p-98765',approvedDocument:doc})""",approved)
        form.locator('[data-ecs-add]').click()
        picker=page.locator('[data-ecs-builder]')
        picker.locator('[data-ecs-region]').select_option('cn-beijing')
        picker.locator('[data-ecs-op]').first.check()
        picker.locator('[data-add-tag]').click()
        picker.locator('[data-tag-key]').fill('Project')
        picker.locator('[data-tag-value]').fill('alpha、beta')
        picker.locator('.primary').click()
        assert json.loads(draft.input_value())['Statement'][-7]['Condition']['StringEquals']['acs:ResourceTag/Project']==['alpha','beta']
        rows=json.loads(draft.input_value())['Statement'][:-6]
        assert 'vpc:DescribeVpcs' in rows[-3]['Action'] and 'ecs:DescribeInstances' not in rows[-3]['Action']
        assert rows[-2]['Action']=='ecs:DescribeInstances'
        assert rows[-2]['Resource']=='*' and rows[-2]['Condition']['StringEquals']=={'acs:RequestTag/Project':['alpha','beta']}
        assert rows[-1]['Action']==['ecs:StartInstance']
        print('Shared RAM card scope PASS')
        page.keyboard.press("Escape")
        legacy={'Version':'1','Statement':[dict(rows[-1],Action=['ecs:DescribeInstances','ecs:StopInstance'])]}
        page.evaluate("""doc=>reviewBridge.teamForm('shared',{id:98765,root:98765,name:'测试组',
            owner:'测试成员',creator:1,owners:['ram-zhao-yu'],ids:['ram-zhao-yu'],
            cloudPolicy:'safe-lab-p-98765',approvedDocument:doc})""",legacy)
        form.locator('.policy-tile:has([data-add-reads]) [data-rule-view]').first.click()
        form.locator('[data-add-reads]').click()
        form.locator('.policy-tile:has([data-note]) [data-rule-view]').first.click()
        form.locator('[data-note]').fill('核对实例')
        page.keyboard.press('Escape')
        new=json.loads(draft.input_value())
        assert new['Statement'][-1]==legacy['Statement'][0]
        assert 'vpc:DescribeVpcs' in new['Statement'][0]['Action']
        assert form.evaluate("f=>f.policyNotes(JSON.parse(f.querySelector('[data-document]').value))")==['核对实例']*3
        page.keyboard.press("Escape")
        page.evaluate("""doc=>{
            state.role='cto';
            const base={id:98765,root:98765,name:'测试组',owner:'测试成员',creator:1,owners:['ram-zhao-yu'],ids:['ram-zhao-yu']};
            return reviewBridge.teamForm('shared',base,{...base,id:98766,requestedScope:{Project:['alpha','beta']},
              requestedDocument:doc,requestedNotes:['核对实例','核对实例','核对实例'],purpose:'核对',created:'2026-12-18 10:30'});
        }""",new)
        assert form.locator('[data-tag-value]').input_value()=='alpha、beta'
        assert form.locator('[data-card-tags]').count()==1 and json.loads(draft.input_value())==new
        assert form.locator('[data-note]').input_value()=='核对实例'
        page.evaluate("()=>{state.role='developer'}")
        form.locator('.policy-tile:has([data-upgrade-list]) [data-rule-view]').first.click()
        form.locator('[data-upgrade-list]').click()
        upgraded=json.loads(draft.input_value())['Statement']
        assert 'ecs:DescribeInstances' in upgraded[0]['Action'] and upgraded[0]['Resource']=='*'
        assert upgraded[-1]==legacy['Statement'][0]
        print('Legacy upgrade and CTO tag review PASS')
        page.keyboard.press("Escape")
        page.evaluate("""()=>reviewBridge.teamForm('shared',{id:98765,root:98765,name:'测试组',
            owner:'测试成员',creator:1,owners:['ram-zhao-yu'],ids:['ram-zhao-yu'],
            approvedDocument:{Version:'1',Statement:[
              {Effect:'Allow',Action:state.creationReads,Resource:'*'},
              {Effect:'Allow',Action:['ecs:RunInstances','ecs:CreateInstance'],Resource:'*',Condition:{StringEquals:{'acs:RequestTag/test':'cash'}}}
            ]}})""")
        form.locator('.policy-tile:has([data-tag-reads]) [data-rule-view]').first.click()
        form.locator('[data-tag-reads]').click()
        assert {'tag:ListTagKeys','tag:ListTagValues'}<=set(json.loads(draft.input_value())['Statement'][0]['Action'])
        assert not form.locator('[data-tag-reads]').count()
        assert form.locator('[data-add-reads]').inner_text()=='补齐协议与查询权限'
        form.locator('.policy-tile:has([data-add-reads]) [data-rule-view]').first.click()
        form.locator('[data-add-reads]').click()
        upgraded=json.loads(draft.input_value())['Statement']
        assert 'ecs:ModifyUserBusinessBehavior' in upgraded[0]['Action']
        assert upgraded[1]['Condition']['StringEquals']=={'acs:RequestTag/test':'cash'}
        form.locator('.grant-tile [data-toggle]').first.click()
        form.locator('[data-ecs-add]').click()
        picker.locator('[data-full-ecs]').check()
        release=picker.locator('[value="ecs:DeleteInstance"]')
        assert release.is_enabled() and not release.is_checked()
        release.check()
        picker.locator('[data-add-tag]').click()
        picker.locator('[data-tag-key]').fill('test')
        picker.locator('[data-tag-value]').fill('cash')
        picker.locator('.primary').click()
        form.locator('.policy-tile:has([data-expire]) [data-rule-view]').first.click()
        form.locator('[data-expire]').first.fill('2030-01-01T10:00')
        page.keyboard.press('Escape')
        final=json.loads(draft.input_value())
        page.keyboard.press("Escape")
        page.evaluate("""doc=>{
            state.role='cto';
            const base={id:98765,root:98765,name:'测试组',owner:'测试成员',creator:1,owners:['ram-zhao-yu'],ids:['ram-zhao-yu']};
            return reviewBridge.teamForm('shared',base,{...base,id:98766,requestedDocument:doc,
                requestedNotes:Array(doc.Statement.length).fill('管理授权'),purpose:'测试',created:'2026-12-18 10:30'});
        }""",final)
        assert '标签范围内完整管理' in form.locator('.grant-tile.added').first.inner_text()
        assert 'test = cash' in form.locator('.grant-tile.added').first.inner_text()
        assert 'Workbench' in form.locator('.grant-tile.added').first.text_content()
        assert form.locator('[data-expire]').first.input_value()=='2030-01-01T10:00'
        assert json.loads(draft.input_value())==final
        assert form.locator('[data-release]').is_checked()
        form.locator('.policy-tile:has([data-release]) [data-rule-view]').first.click()
        form.locator('[data-release]').uncheck()
        changed=json.loads(draft.input_value())['Statement']
        assert changed[5]['Effect']=='Deny' and changed[5]['Condition']==changed[3]['Condition']
        assert changed[:5]==final['Statement'][:5]
        page.evaluate("()=>{state.role='developer'}")
        page.keyboard.press("Escape")
        page.evaluate("""doc=>reviewBridge.teamForm('shared',{id:98765,root:98765,name:'旧授权',
            owner:'测试成员',creator:1,owners:['ram-zhao-yu'],ids:['ram-zhao-yu'],approvedDocument:doc})""",
            dict(Version='1',Statement=changed[:5]))
        assert form.locator('.primary').is_disabled()
        form.locator('.policy-tile:has([data-migrate-release]) [data-rule-view]').first.click()
        form.locator('[data-migrate-release]').click()
        assert json.loads(draft.input_value())['Statement']==changed[:6]
        page.keyboard.press("Escape")
        page.evaluate("""doc=>reviewBridge.teamForm('shared',{id:98765,root:98765,name:'旧完整管理',
            owners:['ram-zhao-yu'],ids:['ram-zhao-yu'],approvedDocument:doc})""",
            dict(Version='1',Statement=changed[:12]))
        form.locator('.policy-tile:has([data-workbench]) [data-rule-view]').first.click()
        form.locator('[data-workbench]').click()
        assert json.loads(draft.input_value())['Statement']==changed[:14]
        page.keyboard.press("Escape")
        page.evaluate("""doc=>reviewBridge.teamForm('shared',{id:98765,root:98765,name:'单入口',
            owners:['ram-zhao-yu'],ids:['ram-zhao-yu'],approvedDocument:doc})""",
            dict(Version='1',Statement=changed[:13]))
        form.locator('.policy-tile:has([data-workbench]) [data-rule-view]').first.click()
        form.locator('[data-workbench]').click()
        assert json.loads(draft.input_value())['Statement']==changed[:14]
        assert not form.locator('[data-workbench]').count()
        page.keyboard.press("Escape")
        old=json.loads(json.dumps(changed[:14]))
        old[0]['Action'].remove('ecs-workbench:ChatMessages')
        page.evaluate("""doc=>reviewBridge.teamForm('shared',{id:98765,root:98765,name:'旧版登录',
            owners:['ram-zhao-yu'],ids:['ram-zhao-yu'],approvedDocument:doc})""",dict(Version='1',Statement=old))
        form.locator('.policy-tile:has([data-workbench]) [data-rule-view]').first.click()
        form.locator('[data-workbench]').click()
        assert json.loads(draft.input_value())['Statement']==changed[:14]
        print('Release opt-in, CTO removal and legacy change PASS')
        print('Legacy behavior, CTO full management and expiry PASS',flush=True)
        page.unroute("**/api/ram/ecs-resources?*")
        page.evaluate("()=>{state.tagRequests=[]}")
        page.keyboard.press("Escape")
    finally:
        page.unroute(url,reconcile)
        page.unroute("**/api/ram/policies",catalog)

def check_preset_card(page):
    """同一预设在共享 AK 编辑和个人 AK 只读入口展示一致，改动内容不得误配。"""
    approved={'Version':'1','Statement':[
        {'Effect':'Allow','Action':'asrs:*','Resource':'*'},
        {'Effect':'Allow','Action':'ram:CreateServiceLinkedRole','Resource':'*',
         'Condition':{'StringEquals':{'ram:ServiceName':'hcs-hgw.aliyuncs.com'}}}]}
    def catalog(route):
        route.fulfill(json={'available':['ASRSFullAccess'],'catalog':[{'key':'ASRSFullAccess','name':'ASRSFullAccess','type':'System'}]})
    def template(route):
        route.fulfill(json=approved)
    page.route('**/api/ram/policies',catalog)
    page.route('**/api/ram/policy-document?key=ASRSFullAccess',template)
    policy={'key':'Custom/safe-lab-ak-p-98765','version':'v1','status':'normal','document':approved,'approved':approved}
    src={'group':'safe-lab-ak-g-98765','label':'测试组','membership':'normal','policies':[policy]}
    def reconcile(route):
        route.fulfill(json={'at':'2026-12-16 12:30:00','sources':[src],'warnings':[]})
    page.route("**/api/ram/reconciliation?*",reconcile)
    try:
        page.evaluate("""doc=>{
         const group={id:98765,root:98765,name:'测试组',owners:['ram-zhao-yu'],ids:['ram-zhao-yu']};
         state.sharedAk.unshift({...group,status:'已批准',policies:['ASRSFullAccess'],cloudPolicy:'safe-lab-ak-p-98765',cloudTarget:'safe-lab-ak-g-98765',approvedDocument:doc});
         return reviewBridge.teamForm('sharedAk',group);
        }""",approved)
        def inspect():
            tile=page.locator('#dialog .policy-tile')
            tile.locator('.audit-tone.normal').wait_for()
            title=tile.locator('strong').first.inner_text()
            assert tile.count()==1 and title=='混合云存储设备管理权限'
            assert 'ASRSFullAccess' in tile.text_content() and 'ram:' not in tile.inner_text()
            assert '2 项操作' in tile.inner_text()
            tile.locator('[data-rule-view]').click()
            assert page.locator('#dialog .rule-breakdown li').count()==2
            body=page.locator('.rule-sheet[open]').inner_text()
            assert '创建服务关联角色' in body and 'hcs-hgw.aliyuncs.com' in body
            assert 'StringEquals' not in body and 'ram:CreateServiceLinkedRole' not in body
            assert not page.locator('.rule-sheet[open] pre').count()
            assert json.loads(page.locator('#dialog [data-policy-scope=group] pre').text_content())==approved
            page.keyboard.press('Escape')
        inspect()
        assert not page.locator('#team-form [data-document]').is_visible()
        assert json.loads(page.locator('#team-form [data-document]').input_value())==approved
        page.keyboard.press("Escape")
        page.evaluate("""()=>{
         openDialog('个人 AK','<section data-test-audit></section>',{wide:true});
         return reviewBridge.keyDetails(dialog.querySelector('[data-test-audit]'),null,{id:98765});
        }""")
        assert page.locator('#dialog [data-toggle]').count()==0
        inspect()
        policy.update(status='changed',document={'Version':'1','Statement':approved['Statement'][:1]})
        page.locator('#dialog [data-recheck]').click()
        page.locator('#dialog .grant-tile.changed').wait_for()
        assert 'ASRSFullAccess' not in page.locator('#dialog .grant-tile').inner_text()
        page.keyboard.press("Escape")
    finally:
        page.unroute("**/api/ram/reconciliation?*",reconcile)
        page.unroute('**/api/ram/policies',catalog)
        page.unroute('**/api/ram/policy-document?key=ASRSFullAccess',template)
        page.evaluate("()=>state.sharedAk.shift()")

def check_merged_policy(page):
    key='Custom/safe-lab-json-98765'
    rows=[dict(Effect='Allow',Action='ecs:DescribeInstances',Resource='*'),
          dict(Effect='Deny',Action=['oss:DeleteObject'],Resource='acs:oss:*:*:sample/*',
               Condition={'StringLike':{'oss:Prefix':'raw/*'}})]
    parts=[dict(key=key+suffix,status='normal',version='v1',document=dict(Version='1',Statement=[row]))
           for suffix,row in zip(['','-2'],rows)]
    sources=[dict(group='',membership='normal',policies=parts[::-1])]
    url='**/api/ram/reconciliation?account=program-98765'
    def reconcile(route):
        route.fulfill(json=dict(at='测试',sources=sources,warnings=[]))
    page.route(url,reconcile)
    try:
        page.evaluate("""async ()=>{
          Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{window.testCopy=t}}});
          openDialog('项目 AK','<section id="merge-test"></section>',{wide:true});
          await reviewBridge.keyDetails(dialog.querySelector('#merge-test'),null,{id:98765});
        }""")
        box=page.locator('#merge-test')
        copy=box.locator('[data-copy-policy]:enabled')
        assert box.locator('.grant-grid').count()==1
        assert box.locator('.grant-tile').count()==2
        copy.click()
        assert json.loads(page.evaluate('window.testCopy'))==dict(Version='1',Statement=rows)
        assert box.locator('[data-policy-scope=direct] pre.access-json').count()==1
        assert not box.locator('[data-policy-scope=group],[data-policy-scope] [data-copy-json]').count()
        assert '云端原始策略' not in box.text_content()
        page.evaluate('()=>{navigator.clipboard.writeText=async()=>{throw Error()}}')
        copy.click()
        assert json.loads(page.evaluate('getSelection().toString()'))['Statement']==rows
        def refresh():
            box.locator('[data-recheck]').click()
            box.locator('.audit-head').wait_for()
        parts[1].update(status='changed',approved=dict(Version='1',Statement=[]))
        refresh()
        assert box.locator('.audit-diff').count()==1 and copy.count()==1
        sources.append(dict(group='another',label='其他组',membership='normal',policies=[sources[0]['policies'].pop()]))
        refresh()
        assert copy.count()==2
        for scope,row in [('direct',rows[1]),('group',rows[0])]:
            view=box.locator(f'[data-policy-scope={scope}] pre.access-json')
            assert json.loads(view.text_content())==dict(Version='1',Statement=[row])
        assert box.locator('.grant-grid').count()==1
        assert box.locator('.grant-tile').count()==2
        sources[0]['policies'].append(sources.pop()['policies'][0])
        parts[1].pop('document')
        parts[1]['status']='missing'
        refresh()
        assert copy.count()==0 and box.locator('.audit-diff').count()==1
    finally:
        page.unroute(url,reconcile)
        page.keyboard.press('Escape')

    # 共享权限编辑器已经按整份批准记录生成卡片，对账分片不能再生成第二组。
    url='**/api/ram/reconciliation?account=group-98765'
    key='Custom/safe-lab-p-98765'
    parts=[dict(key=key+suffix,status='normal',version='v1',approved=doc,document=doc)
           for suffix,doc in zip(['','-2'],[dict(Version='1',Statement=[row]) for row in rows])]
    sources[:]=[dict(group='safe-lab-g-98765',label='测试组',membership='normal',policies=parts[::-1])]
    page.route(url,reconcile)
    try:
        page.evaluate("""doc=>{
          navigator.clipboard.writeText=async t=>{window.testCopy=t};
          return reviewBridge.teamForm('shared',{id:98765,root:98765,name:'测试组',
            owners:['ram-zhao-yu'],ids:['ram-zhao-yu'],cloudTarget:'safe-lab-g-98765',
            cloudPolicy:'safe-lab-p-98765',approvedDocument:doc,sharedDelivery:true});
        }""",dict(Version='1',Statement=rows))
        box=page.locator('#team-form')
        box.locator('.audit-head').wait_for()
        copy=box.locator('[data-copy-policy]')
        assert box.locator('.grant-grid').count()==1 and box.locator('.policy-tile').count()==2
        assert '空策略' not in box.inner_text() and '授权来源与策略 JSON' not in box.inner_text()
        assert not box.locator('[data-ecs-groups],[data-policy-scope=direct]').count()
        assert box.locator('[data-policy-scope=group]').count()==1
        copy.click()
        assert json.loads(page.evaluate('window.testCopy'))==dict(Version='1',Statement=rows)
        title=box.locator('.scope-title strong').filter(has_text='为项目申请可用标签')
        title.click()
        assert not box.locator('[data-tag-key]').count()
        add=box.locator('.scope-title [data-add-tag]')
        assert add.inner_text()=='添加'
        add.click()
        assert box.locator('[data-tag-key]').count()==1
        box.locator('[data-tag-rows] button').click()
        draft=box.locator('[data-document]')
        assert not box.locator('[data-policy-diff] :is(del,ins)').count()
        box.locator('[data-toggle]').first.click()
        edited=draft.input_value()
        parts[1].update(status='changed',document=dict(Version='1',Statement=[rows[0]]))
        refresh()
        assert box.locator('.audit-diff').count()==1 and copy.count()==1
        copy.click()
        assert json.loads(page.evaluate('window.testCopy'))['Statement']==[rows[0],rows[0]]
        assert box.locator('.policy-tile').last.locator('.audit-tone.changed').count()==1
        assert draft.input_value()==edited
        parts[1].pop('document')
        parts[1]['status']='missing'
        refresh()
        assert copy.count()==0 and box.locator('.audit-diff').count()==1
        assert box.locator('.policy-tile').last.locator('.audit-tone.missing').count()==1
        assert draft.input_value()==edited
        parts[1]['status']='unknown'
        refresh()
        assert copy.count()==0 and box.locator('.policy-tile').last.locator('.audit-tone.unknown').count()==1
        parts[1].update(status='extra',document=parts[1].pop('approved'))
        refresh()
        assert copy.count()==1 and box.locator('.ram-audit .policy-tile').count()==1
        assert box.locator('.audit-diff').count()==1 and draft.input_value()==edited
        print('Shared grant split, cloud order, tags, changes, missing, unknown and extra PASS')
    finally:
        page.evaluate("()=>{delete navigator.clipboard;delete window.testCopy}")
        page.keyboard.press('Escape')
        page.unroute(url,reconcile)

def check_library(page,lib):
    entries=lib['entries']
    assert len(entries)==lib['total']>0
    # Replay each template as hand-written JSON, then as an explicit selection.
    policies=[dict(key='Custom/manual-'+str(i),status='normal',document=p['document']) for i,p in enumerate(entries)]
    source=dict(label='个人',group='',membership='normal',policies=policies)
    def reconcile(route):
        route.fulfill(json=dict(at='测试',sources=[source],warnings=[]))
    url='**/api/ram/reconciliation?account=program-9999999'
    page.route(url,reconcile)
    try:
        def cards():
            page.evaluate("""async ()=>{
              openDialog('模板核对','<section id="library-test"></section>',{wide:true});
              await reviewBridge.keyDetails(dialog.querySelector('#library-test'),null,{id:9999999});
            }""")
            result=page.locator('#library-test .policy-tile').evaluate_all("""gs=>gs.map(g=>({
                  count:g.querySelectorAll('[data-rule-view]').length,
              label:g.querySelector('strong')?.textContent,
                  name:g.querySelector('[data-preset]')?.textContent||g.querySelector('.tile-open strong').textContent}))""")
            page.keyboard.press('Escape')
            return result
        manual=cards()
        assert len(manual)==len(entries),len(manual)
        ambiguous=[]
        for p,c in zip(entries,manual):
            assert c['count']==1 and (c['name']==p['key'] or c['label']==p['key'] or p['key'] in c['name'].split('、')),(p['key'],c)
            if c['label']=='多项预设规则相同':ambiguous.append(p['key'])
        print('JSON',len(manual),'unique',len(manual)-len(ambiguous),'ambiguous',len(ambiguous),flush=True)
        page.evaluate("""entries=>{
          state.programKeys.unshift(...entries.map((p,i)=>({id:i+400000,policies:[p.key]})));
        }""",entries)
        for i,row in enumerate(policies):
            row['key']='Custom/safe-lab-json-'+str(400000+i)
        selected=cards()
        assert len(selected)==len(entries)
        assert all(c['count']==1 and p['key'] in (c['name'],c['label']) for p,c in zip(entries,selected))
        print('selected presets',len(selected),flush=True)
        for row,p in zip(policies,entries):
            row['key']='System/'+p['key']
        named=cards()
        assert len(named)==len(entries)
        assert all(c['count']==1 and p['key'] in (c['name'],c['label']) for p,c in zip(entries,named))
        print('system bindings',len(named),flush=True)
    finally:
        page.unroute(url,reconcile)
        page.evaluate("n=>{if(state.programKeys[0]?.id===400000)state.programKeys.splice(0,n)}",len(entries))

def check_permission_history(page):
    history=page.evaluate("""()=>{
        const base={root:99760,id:99760,name:'测试组',owner:'模拟成员',ids:['a','b','c'],owners:['a'],
            teamOp:'create',localOnly:true,purpose:'测试',created:'2026-12-17 10:00'};
        const row={...base,id:99761,previous:99760,teamOp:'members',membership:true,direct:true,status:'已批准',
            by:'cto.chenming',ids:['a','b','d'],owners:['b'],at:'2026-12-18 10:00',rosterNames:{a:'甲',b:'乙',c:'丙',d:'丁'}};
        ossRequests.unshift(row,base);
        try{return timelineMarkup('操作时间线',projectPermissionEvents(row))}
        finally{ossRequests.splice(0,2)}
    }""")
    for text in ['新增成员　丁','移除成员　丙','甲　负责人 → 成员','乙　成员 → 负责人','cto.chenming']:
        assert text in history,text
    print('CTO roster history PASS')
    page.evaluate("""()=>{
        const row=(...Action)=>({Effect:'Allow',Resource:'acs:oss:*:*:example/history/*',Action});
        const doc=(...actions)=>({Version:'1',Statement:[row(...actions)]});
        const base={root:99771,id:99771,name:'时间线验收',owner:'测试人员',ids:['ram-zhao-yu'],creator:1,
            created:'2026-12-17 10:00',at:'2026-12-17 10:01',purpose:'只读',by:'审批人',status:'已批准',
            teamOp:'create',rules:[],final:[],requestedDocument:doc('oss:GetObject'),approvedDocument:doc('oss:GetObject')};
        const change={...base,id:99772,previous:99771,teamOp:'shared',created:'2026-12-18 10:00',at:'2026-12-18 10:01',
            requestedDocument:doc('oss:PutObject','oss:DeleteObject'),approvedDocument:doc('oss:PutObject')};
        ossRequests.unshift(change,base);
        const ak={...change,id:99773,teamOp:'sharedAk',prior:0,created:'2026-12-18 11:00',at:'2026-12-18 11:01',
            status:'已驳回',approvedDocument:null};
        state.sharedAk.unshift(ak);
        try{openDialog('权限历史',timelineMarkup('操作时间线',projectPermissionEvents(change)))}
        finally{ossRequests.splice(0,2);state.sharedAk.shift()}
    }""")
    timeline=page.locator('#dialog .business-timeline')
    timeline.locator('summary').first.click()
    request=timeline.locator('.timeline-list>li').filter(has_text='申请共享权限变更')
    assert not request.locator('.permission-change[open]').count()
    request.locator('.permission-change summary').click()
    assert '新增 2 项，移除 1 项' in request.inner_text() and 'example/history' in request.inner_text()
    decision=timeline.locator('.timeline-list>li').filter(has_text='批准共享权限变更')
    assert '最终批准 · 新增 1 项，移除 1 项' in decision.inner_text()
    assert '审批调整 · 新增 0 项，移除 1 项' in decision.inner_text()
    rejected=timeline.locator('.timeline-list>li').filter(has_text='驳回共享 AK 权限')
    assert '申请变更' in rejected.inner_text() and '最终批准' not in rejected.inner_text()
    page.keyboard.press('Escape')
    print('Permission timeline and approval changes PASS',flush=True)

def check_oss_browser(page):
    check_permission_history(page)
    page.evaluate("()=>reviewBridge.teamForm('create')")
    assert page.locator('#team-form input,#team-form textarea').count()==2
    assert not page.locator('#team-form [data-document]').count()
    assert page.locator('#team-form > footer button').all_inner_texts()==['创建组','取消']
    page.locator('#team-form [data-action=cancel-form]').click()
    assert not page.locator('#dialog').is_visible()
    page.evaluate("()=>reviewBridge.teamForm('shared',{id:98765,root:98765,name:'测试组',ids:['ram-zhou-ming'],owners:['ram-zhou-ming'],final:[]})")
    form=page.locator('#team-form')
    form.locator('[data-oss-add]').click()
    def rows():
        return json.loads(form.locator('[data-document]').input_value())['Statement']
    assert not form.locator('[data-browser-read],[data-list-buckets],[data-pick-filter],[data-only]').count()
    sheet=form.locator('.oss-sheet')
    assert sheet.locator('[data-sheet-close]').inner_text()=='返回'
    assert sheet.locator('footer button').all_inner_texts()==['添加权限卡片','取消']
    sheet.locator('[data-bucket]').fill('example-draft')
    sheet.locator('[data-op][value=PutObject]').check()
    sheet.locator('[data-sheet-close]').click()
    assert not rows()
    form.locator('[data-oss-add]').click()
    assert sheet.locator('[data-bucket]').input_value()=='example-draft'
    sheet.locator('[data-oss-cancel]').click()
    assert not sheet.is_visible() and not rows()
    form.locator('[data-oss-add]').click()
    assert not sheet.locator('[data-bucket]').input_value() and not sheet.locator('input:checked').count()
    for action in ['GetBucketInfo','GetObject','ListObjects']:
        form.locator(f'[data-op][value={action}]').check()
    assert form.locator('[data-op]:checked').count()==3
    for version in range(3,7):
        if version>3:form.locator('[data-oss-add]').click()
        name='example-v'+str(version)
        form.locator('[data-bucket]').fill(name)
        form.locator('[data-append]').click()
        assert rows().count(dict(Effect='Allow',Action='oss:ListBuckets',Resource='*'))==1
        bucket,files=[s for s in rows() if s['Action']!='oss:ListBuckets'][-2:]
        assert bucket==dict(Effect='Allow',Action=['oss:ListObjects','oss:GetBucketInfo'],Resource='acs:oss:*:*:'+name)
        assert files==dict(Effect='Allow',Action=['oss:GetObject'],Resource=bucket['Resource']+'/*')
    assert len(rows())==9 and rows().count(dict(Effect='Allow',Action='oss:ListBuckets',Resource='*'))==1
    form.locator('.grant-tile').filter(has_text='OSS 全部桶名').locator('[data-toggle]').click()
    assert len(rows())==8
    form.locator('[data-oss-add]').click()
    form.locator('[data-bucket]').fill('example-dir')
    form.locator('[data-prefix]').fill('camera/raw/')
    form.locator('[data-append]').click()
    assert rows().count(dict(Effect='Allow',Action='oss:ListBuckets',Resource='*'))==1
    info,listing,files=[s for s in rows() if s['Action']!='oss:ListBuckets'][-3:]
    assert info==dict(Effect='Allow',Action='oss:GetBucketInfo',Resource='acs:oss:*:*:example-dir')
    assert listing['Condition']=={'StringLike':{'oss:Prefix':'camera/raw/*'}}
    assert files['Resource']==info['Resource']+'/camera/raw/*'
    while form.locator('.grant-tile').count()>1:
        form.locator('.grant-tile [data-toggle]').first.click()
    assert not rows()
    page.keyboard.press('Escape')
    page.evaluate("()=>reviewBridge.teamForm('shared',{id:98765,root:98765,name:'测试组',ids:['ram-zhou-ming'],owners:['ram-zhou-ming'],final:[]})")
    form.locator('[data-oss-add]').click()
    form.locator('[data-no-overwrite]').check()
    assert not form.locator('[data-region]').count()
    form.locator('[data-bucket]').fill('example-guard')
    query='**/api/ram/oss-region?bucket=example-guard'
    page.route(query,lambda r:r.fulfill(status=409,json={'message':'桶地域查询失败'}),times=1)
    form.locator('[data-append]').click()
    form.locator('[data-bucket-result]').filter(has_text='桶地域查询失败').wait_for()
    assert not rows()
    page.route(query,lambda r:r.fulfill(json={'region':'cn-shanghai'}),times=1)
    form.locator('[data-append]').click()
    form.locator('.grant-tile').filter(has_text='cn-shanghai').wait_for()
    assert form.evaluate("f=>f.ossGuards")==[dict(bucket='example-guard',prefix='',region='cn-shanghai')]
    assert rows()[0]['Action']==['oss:PutObject']
    page.keyboard.press('Escape')
    print('OSS Browser four buckets, list, removal, prefix PASS',flush=True)

def check_fleet(page):
    path='**/api/ram/group-instances?*'
    scope={'tags':{'Project':'alpha'}}
    item=dict(InstanceId='i-mock',InstanceName='测试机器',RegionId='cn-test',ZoneId='cn-test-a',Status='Running',Cpu=8,Memory=16384,scopes=[scope])
    def mock(route):
        url=route.request.url
        if 'instance=' in url:
            route.fulfill(json=dict(item,StartTime='2026-01-01T00:00Z',now='2026-01-01T01:05:00Z',operator='mock-user'))
        elif 'region=' in url:
            route.fulfill(json=[item])
        else:
            bill=dict(today=1.2,total=3.45,month=3.45,items={'计算':3.45},days={'2026-01-01':3.45},lastSeen='2026-01-01')
            route.fulfill(json=dict(scopes=[scope],regions=[dict(id='cn-test')],billing=dict(today=1.2,month=3.45,total=3.45,machines={'i-mock':bill},tags={'Project = alpha':3.45})))
    page.route(path,mock)
    try:
        page.evaluate("""()=>reviewBridge.teamDetail({root:99999,id:99999,name:'模拟实例组',ids:['ram-zhao-yu'],owners:['ram-zhao-yu'],purpose:'只读测试'})""")
        card=page.locator('.machine-card')
        card.wait_for()
        assert 'Project = alpha' in page.locator('[data-fleet]').inner_text()
        assert '8 核 / 16 GiB' in card.inner_text()
        assert '累计 ¥3.45' in card.inner_text() and '今日 ¥1.20' in card.inner_text()
        card.click()
        details=page.locator('.machine-spec').inner_text()
        assert '计算费用' in details and '¥3.45' in page.locator('.cost-bar').inner_text()
        assert 'mock-user' in details and '1 小时 5 分钟' in details and '内网 IP' not in details
        page.locator('[data-action=return-dialog]').click()
        card.wait_for()
        page.keyboard.press('Escape')
        print('Group instance cards PASS')
    finally:
        page.unroute(path,mock)

def check_ecs(page):
    """隔离清单。只验证草稿、回显和分离审批，不执行云写入。"""
    from urllib.parse import parse_qs
    def resources(route):
        kind=parse_qs(urlsplit(route.request.url).query)['kind'][0]
        key={'region':'cn-hangzhou','group':'rg-test','instance':'i-test','disk':'d-test',
             'snapshot':'s-test','vpc':'vpc-test','type':'ecs.test.large','image':'m-test','securitygroup':'sg-test'}[kind]
        route.fulfill(json={'account':'123','items':[{'id':key,'name':'演示资源'}]})
    path='**/api/ram/ecs-resources?*'
    group='**/api/ram/resource-groups?*'
    page.route(path,resources)
    page.route(group,lambda r:r.fulfill(json={'versions':[{'id':1,'resourceGroup':'rg-test','permissions':['ecs:StartInstance']}],'policies':[]}))
    try:
        page.evaluate("()=>reviewBridge.teamForm('shared',{id:98765,root:98765,name:'测试组',ids:['ram-zhou-ming'],owners:['ram-zhou-ming'],final:[]})")
        form=page.locator('#team-form')
        area=form.locator('[data-document]')
        picker=page.locator('[data-ecs-builder]')
        form.locator('[name=reason]').fill('保留上一层草稿')
        form.locator('[data-ecs-add]').click()
        assert picker.locator('footer button').all_inner_texts()==['添加权限卡片','取消']
        picker.locator('[data-ecs-region] option[value=cn-hangzhou]').wait_for(state='attached')
        assert picker.locator('[data-add-tag]').is_visible()
        hint=picker.locator('.ecs-full .scope-hint')
        hint.hover()
        help_text=hint.evaluate("e=>getComputedStyle(e,'::after').content")
        assert all(text in help_text for text in ('镜像','快照','安全组','密钥对','释放实例需单独勾选'))
        hint.click()
        assert not picker.locator('[data-full-ecs]').is_checked()
        assert not picker.locator('[data-full-help]').is_visible()
        for tip in ('默认仅按授权标签查询','含实例查询和网络','动态资源组授权在账号','指定标签后，查看实例','同键多值用顿号','未指定卡片或申请标签时'):
            assert tip not in picker.text_content()
        picker.locator('[data-ecs-op]').first.check()
        picker.locator('[data-action=cancel-form]').click()
        assert form.locator('[name=reason]').input_value()=='保留上一层草稿'
        assert not json.loads(area.input_value())['Statement']
        form.locator('[name=reason]').fill('')
        def choose(kind,mode,targets):
            form.locator('[data-ecs-add]').click()
            picker.locator('[data-ecs-kind]').select_option('instance' if kind=='create' else kind)
            picker.locator('[data-ecs-region]').select_option('cn-hangzhou')
            if kind in ('instance','create') and mode!='tag':
                picker.locator('[data-view-all]').check()
            if mode and mode!='tag':
                picker.locator('[data-ecs-mode]').select_option(mode)
            picker.locator('[data-create-instance]' if kind=='create' else '[data-ecs-op]').first.check()
            if kind=='create':
                picker.locator('details summary').click()
            if mode=='tag':
                picker.locator('[data-add-tag]').click()
                picker.locator('[data-tag-key]').fill('Project')
                picker.locator('[data-tag-value]').fill('alpha')
            for t in targets:
                picker.locator(f'[data-kind="{t}"] input[type=checkbox]').check()
            if kind=='create':
                picker.locator('[data-image-source]').select_option('System')
            picker.locator('.primary').click()
            if mode=='tag':
                form.locator('.grant-tile').filter(has_text='安全组管理').last.locator('[data-toggle]').click()
            return json.loads(area.input_value())['Statement'][-1] if area.input_value() else None
        prefix='acs:ecs:cn-hangzhou:123:'
        def automatic(kind):
            form.locator('[data-ecs-add]').click()
            assert not picker.locator('[data-view-all]').is_checked()
            if kind:picker.locator(kind).check()
            picker.locator('.primary').click()
            rows=json.loads(area.input_value())['Statement']
            tags={v for row in rows for k,v in row.get('Condition',{}).get('StringEquals',{}).items() if k.endswith('/SafeProject')}
            assert len(tags)==1 and next(iter(tags)).startswith('ecs-')
            if kind=='[data-full-ecs]':
                assert rows[12]==dict(rows[3],Action='ecs-workbench:LoginECSInstance')
            else:assert 'ecs-workbench' not in json.dumps(rows)
            for _ in range(form.locator('.grant-tile.added').count()):
                form.locator('.grant-tile.added [data-toggle]').first.click()
            return next(iter(tags))
        assert len({automatic(k) for k in ['', '[data-create-instance]', '[data-full-ecs]', '[data-full-ecs]']})==4
        form.locator('[data-ecs-add]').click()
        picker.locator('[data-view-all]').check()
        picker.locator('.primary').click()
        assert json.loads(area.input_value())['Statement'][-1]==dict(Effect='Allow',Action='ecs:DescribeInstances',Resource='*')
        form.locator('.grant-tile.added [data-toggle]').first.click()
        form.locator('[data-ecs-add]').click()
        picker.locator('[data-add-tag]').click()
        picker.locator('[data-tag-key]').fill('Project')
        picker.locator('[data-tag-value]').fill('alpha')
        picker.locator('.primary').click()
        scoped=json.loads(area.input_value())['Statement']
        assert scoped[1]==dict(Effect='Allow',Action='ecs:DescribeInstances',Resource='*',Condition={'StringEquals':{'acs:RequestTag/Project':'alpha'}})
        assert 'ecs:DescribeNetworkInterfaces' not in json.dumps(scoped)
        assert scoped[3]['Action']==['ecs:DescribeSecurityGroupAttribute']
        form.locator('.grant-tile.added [data-toggle]').last.click()
        assert 'ecs:DescribeInstances' not in scoped[0]['Action']
        form.locator('.grant-tile.added [data-toggle]').first.click()
        form.locator('[data-ecs-add]').click()
        assert not picker.locator('[data-ecs-kind] option[value=create]').count()
        picker.locator('[data-full-ecs]').check()
        picker.locator('[data-add-tag]').click()
        picker.locator('[data-tag-key]').fill('test')
        picker.locator('[data-tag-value]').fill('cash')
        picker.locator('.primary').click()
        rows=json.loads(area.input_value())['Statement']
        assert 'ecs:DescribeSnapshotBusinessStatus' in rows[0]['Action']
        assert 'ecs-workbench:ChatMessages' in rows[0]['Action'] and rows[0]['Resource']=='*' and 'Condition' not in rows[0]
        assert len(rows)==21 and 'ecs:ModifyUserBusinessBehavior' in rows[0]['Action']
        assert 'ecs:ListTagResources' in rows[0]['Action']
        assert {op for op in rows[0]['Action'] if op.startswith('tag:')}=={'tag:ListTagKeys','tag:ListTagValues'}
        assert rows[1]['Condition']['StringEquals']=={'acs:RequestTag/test':'cash'}
        assert rows[2]==dict(Effect='Allow',Action='ecs:DescribeInstances',Resource='*',Condition=rows[1]['Condition'])
        assert rows[3]['Action']=='ecs:*' and rows[3]['Condition']['StringEquals']=={'acs:ResourceTag/test':'cash'}
        assert rows[4]['Effect']=='Deny' and len(rows[4]['Action'])==6
        assert {'ecs:AttachKeyPair','ecs:DetachKeyPair'}<=set(rows[4]['Action'])
        assert 'ecs:DeleteKeyPairs' not in rows[4]['Action']
        for rule,op,kind in zip(rows[6:12],['CreateImage','CreateImage','CreateSnapshot','CreateSnapshot','DeleteImage','DeleteKeyPairs'],['instance','image','disk','snapshot','image','keypair'],strict=True):
            assert rule['Action']=='ecs:'+op and rule['Resource'].endswith(':'+kind+'/*')
            assert rule['Condition']==rows[1 if op.startswith('Create') and kind in ('image','snapshot') else 3]['Condition']
        assert not {'ecs:CreateKeyPair','ecs:ImportKeyPair'}.intersection(rows[0]['Action'])
        assert rows[-1]==dict(Effect='Allow',Action=['ecs:CreateKeyPair','ecs:ImportKeyPair'],Resource='acs:ecs:*:123:keypair/*',Condition=rows[1]['Condition'])
        assert rows[5]['Effect']=='Deny' and rows[5]['Condition']==rows[3]['Condition']
        assert set(rows[5]['Action'])=={'ecs:DeleteInstance','ecs:DeleteInstances','ecs:ModifyInstanceAutoReleaseTime'}
        assert not form.locator('[data-release]').is_checked()
        form.locator('.policy-tile:has([data-release]) [data-rule-view]').first.click()
        form.locator('[data-release]').check()
        assert json.loads(area.input_value())['Statement'][5]['Effect']=='Allow'
        form.locator('.policy-tile:has([data-release]) [data-rule-view]').first.click()
        form.locator('[data-release]').uncheck()
        assert json.loads(area.input_value())['Statement']==rows
        assert form.locator('.grant-tile').count()==3
        assert rows[3]['Resource'].endswith(':instance/*')
        assert rows[12]==dict(rows[3],Action='ecs-workbench:LoginECSInstance')
        assert rows[13]==dict(rows[3],Action='ecs-workbench:LoginInstance',Resource='acs:ecs-workbench:*:123:workbench/*')
        assert rows[14]==dict(Effect='Allow',Action=['ecs:DescribeSecurityGroups','ecs:DescribeNetworkInterfaces'],Resource='*')
        assert '可查询所有项目的网卡' in form.locator('.grant-tile').nth(1).text_content()
        assert 'ecs:AuthorizeSecurityGroup' in rows[15]['Action'] and 'ecs:DeleteSecurityGroup' in rows[15]['Action'] and rows[15]['Condition']==rows[3]['Condition']
        assert rows[16]['Condition']==rows[1]['Condition']
        binds=['ecs:JoinSecurityGroup','ecs:LeaveSecurityGroup']
        assert rows[17]['Action']==binds and rows[17]['Condition']==rows[3]['Condition']
        assert rows[17]['Resource']==['acs:ecs:*:123:instance/*']
        assert not {'ecs:JoinSecurityGroup','ecs:ModifyInstanceAttribute'}.intersection(rows[15]['Action'])
        assert rows[15]['Resource']=='acs:ecs:*:123:securitygroup/*'
        assert rows[18]==dict(Action=binds+['ecs:ModifyInstanceAttribute'],Effect='Allow',Resource='acs:ecs:*:123:securitygroup/*')
        assert '支持控制台换绑' in form.locator('.grant-tile').nth(1).text_content()
        for tile in form.locator('.policy-tile:has([data-note])').all():
            tile.locator('[data-rule-view]').click()
            tile.locator('[data-note]').fill('按标签管理')
            page.keyboard.press('Escape')
        for tile in form.locator('.policy-tile:has([data-expire])').all():
            tile.locator('[data-rule-view]').click()
            tile.locator('[data-expire]').fill('2030-01-01T10:00')
            page.keyboard.press('Escape')
        assert all(s['Condition']['DateLessThan'] for s in json.loads(area.input_value())['Statement'])
        assert form.evaluate("f=>f.policyNotes(JSON.parse(f.querySelector('[data-document]').value))")==['按标签管理']*21
        for _ in range(3):form.locator('.grant-tile [data-toggle]').first.click()
        form.locator('[data-ecs-add]').click()
        picker.locator('[data-create-instance]').check()
        picker.locator('[value="ecs:StartInstance"]').check()
        picker.locator('[data-add-tag]').click()
        picker.locator('[data-tag-key]').fill('test')
        picker.locator('[data-tag-value]').fill('cash')
        picker.locator('.primary').click()
        assert form.locator('.grant-tile').count()==4
        combined=json.loads(area.input_value())['Statement']
        assert len(combined)==13 and combined[1]==combined[4]==rows[2] and combined[-1]==rows[-1]
        for _ in range(4):
            form.locator('.grant-tile [data-toggle]').first.click()
        print('ECS tagged full mode and combined create PASS',flush=True)
        choose('instance','tag',[])
        form.locator('[data-add-tag]').click()
        form.locator('[data-tag-key]').fill('Project')
        form.locator('[data-tag-value]').fill('alpha、beta')
        assert json.loads(area.input_value())['Statement'][-1]['Condition']['StringEquals']=={'acs:ResourceTag/Project':'alpha'}
        form.locator('[data-tag-value]').fill('beta')
        assert not area.input_value() and form.locator('.primary').is_disabled()
        form.locator('[data-tag-value]').fill('alpha、beta')
        form.locator('.policy-tile:has([data-card-tags]) [data-rule-view]').first.click()
        form.locator('[data-card-tags]').click()
        page.locator('#dialog [data-tag-value]').fill('beta、gamma')
        page.locator('[data-save-tags]').click()
        assert json.loads(area.input_value())['Statement'][-1]['Condition']['StringEquals']=={'acs:ResourceTag/Project':'beta'}
        form.locator('[data-tag-rows] button').click()
        assert json.loads(area.input_value())['Statement'][-1]['Condition']['StringEquals']=={'acs:ResourceTag/Project':['beta','gamma']}
        form.locator('.grant-tile.added [data-toggle]').first.click()
        print('Card and application intersection PASS',flush=True)
        assert choose('instance','ids',['instance'])['Resource']==[prefix+'instance/i-test']
        form.locator('.grant-tile.added [data-toggle]').first.click()
        assert choose('instance','tag',[])['Condition']=={'StringEquals':{'acs:ResourceTag/Project':'alpha'}}
        choose('instance','all',[])
        assert any('acs:ResourceTag/SafeProject' in str(s) for s in json.loads(area.input_value())['Statement'])
        for _ in range(2):form.locator('.grant-tile.added [data-toggle]').last.click()
        assert choose('disk',None,['instance','disk'])['Resource']==[prefix+'instance/i-test',prefix+'disk/d-test']
        assert choose('make','snapshot',['snapshot'])['Resource']==[prefix+'image/*',prefix+'snapshot/s-test']
        assert choose('image',None,['image'])['Resource']==[prefix+'image/m-test']
        assert choose('securitygroup',None,['securitygroup'])['Resource']==[prefix+'securitygroup/sg-test']
        choose('create',None,['type','vpc'])
        create=next(s for s in json.loads(area.input_value())['Statement'] if 'ecs:RunInstances' in s['Action'])
        assert create['Condition']['StringEquals'].pop('acs:RequestTag/SafeProject').startswith('ecs-')
        for _ in range(2):form.locator('.grant-tile.added [data-toggle]').last.click()
        assert create['Resource']=='*' and create['Condition']['StringEquals']=={
            'vpc:VPC':['acs:vpc:cn-hangzhou:123:vpc/vpc-test'],'ecs:InstanceType':['ecs.test.large'],'ecs:ImageSource':'System'}
        form.locator('[data-json-open]').click()
        raw=area.input_value()
        form.locator('[data-edit-json]').click()
        area.fill(json.dumps(json.loads(raw),sort_keys=True))
        cards=form.locator('.grant-tile')
        assert cards.count()==6 and 'Project = alpha' in cards.first.inner_text()
        page.keyboard.press('Escape')
        cards.first.locator('[data-rule-view]').click()
        assert '已有资源标签 Project = alpha' in page.locator('.rule-sheet[open] .rule-breakdown').inner_text()
        page.keyboard.press('Escape')
        assert json.loads(area.input_value())==json.loads(raw)
        for action in ['ecs:*','*']:
            form.locator('[data-json-open]').click()
            area.fill(json.dumps({'Version':'1','Statement':[{'Effect':'Allow','Action':action,'Resource':'*'}]}))
            assert not form.locator('.primary').is_disabled()
            page.keyboard.press('Escape')
            form.locator('[data-add-tag]').click()
            form.locator('[data-tag-key]').fill('Project')
            form.locator('[data-tag-value]').fill('alpha')
            assert form.locator('.primary').is_disabled() and not area.input_value()
            form.locator('[data-tag-rows] button').click()
            assert json.loads(area.input_value())['Statement'][0]['Action']==action
        page.keyboard.press('Escape')
        if page.locator('[data-personal-edit]').count():
            page.locator('[data-personal-edit]').first.click()
            page.locator('#ram-change [data-ecs-add]').click()
            page.locator('[data-resource-group]').click()
            page.locator('[data-rg] select').select_option('rg-test')
            assert page.locator('[data-rg] [data-ecs-op]:checked').input_value()=='ecs:StartInstance'
            page.locator('[data-rg] [value="ecs:StopInstance"]').check()
            page.locator('[data-rg] form summary').click()
            assert 'StopInstance' in ''.join(page.locator('[data-rg] form details pre ins').all_text_contents())
            page.locator('[data-action=return-dialog]').click()
            page.locator('[data-action=return-dialog]').click()
            page.keyboard.press('Escape')
        print('ECS forms, JSON, cards PASS')
    finally:
        page.unroute(path,resources)
        page.unroute(group)

def check_manual_rules(page,lib):
    doc=next(x['document'] for x in lib['entries'] if x['key']=='ASRSFullAccess')
    page.evaluate("()=>reviewBridge.teamForm('shared',{id:98765,root:98765,name:'测试组',ids:['ram-zhou-ming'],owners:['ram-zhou-ming'],final:[]})")
    form=page.locator('#team-form')
    form.locator('[data-json-open]').click()
    area=form.locator('[data-document]')
    area.fill(json.dumps(doc))
    toggle=form.locator('[data-edit-json]')
    assert toggle.inner_text()=='查看差异'
    toggle.click()
    assert not area.is_visible() and toggle.inner_text()=='编辑'
    assert not form.locator('[data-policy-diff] pre del').count()
    assert 'asrs:*' in ''.join(form.locator('[data-policy-diff] pre ins').all_text_contents())
    tile=form.locator('.grant-grid .grant-tile')
    assert tile.count()==1 and 'ASRSFullAccess' in tile.text_content()
    assert not form.locator('[name=policy]').count()
    custom=json.loads(json.dumps(doc))
    custom['Statement'][0]['Resource']='acs:asrs:*:*:example'
    custom['Statement'][1]['Condition']['StringEquals']['ram:ServiceName']='example.invalid'
    toggle.click()
    area.fill(json.dumps(custom))
    assert tile.count()==2 and '混合云存储设备自定义权限' in tile.first.inner_text()
    assert 'ASRSFullAccess' not in form.locator('.grant-grid').inner_text()
    assert json.loads(area.input_value())==custom
    page.keyboard.press('Escape')
    page.keyboard.press('Escape')
    print('manual JSON and custom scope PASS')
def check_order_sync(page):
    page.locator('nav [data-page=projects]').click()
    assert page.locator('#crumb').inner_text()=='订单管理'
    page.locator('[data-action=new-project]').click()
    name=page.locator('#dialog input[name=name]')
    name.fill('未提交的订单')
    snapshot=page.request.get(origin+'/api/workspace').json()
    snapshot['version']+=1
    spec=dict(name='同步订单一',customer='隔离样例',deadline='2030-01-01T10:00:00+08:00',targetSeconds=3600,targetBytes=1000000000,memberIds=[])
    snapshot['projects']=[dict(id='test-sync',ownerId='zhou',spec=spec,createdAt='2026-01-01T00:00:00Z',deliveries=[])]
    page.route('**/api/workspace',lambda r:r.fulfill(json=snapshot))
    page.route('**/api/workspace/version',lambda r:r.fulfill(json={'version':snapshot['version']}))
    page.get_by_text('有更新，结束编辑后同步',exact=True).wait_for(state='attached')
    assert name.input_value()=='未提交的订单'
    page.keyboard.press('Escape')
    page.wait_for_function("()=>memberProjects.some(p=>p.name==='同步订单一')")
    page.evaluate("()=>{workFilterState.projects.status='all';render()}")
    page.locator('[data-project-card="test-sync"]').click()
    assert '订单负责人' in page.locator('#dialog').inner_text()
    spec['name']='同步订单二'
    snapshot['version']+=1
    page.wait_for_function("()=>document.querySelector('#dialog-title').textContent.includes('同步订单二')")
    assert '同步订单二' in page.locator('[data-project-card="test-sync"]').inner_text()
    print('订单名称、后台同步、编辑保护、详情同步通过')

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
        new_password=page.locator("#password-change [name=newPassword]")
        assert new_password.get_attribute("minlength")=="8"
        assert new_password.get_attribute("maxlength")=="128"
        new_password.fill("x"*7)
        assert not new_password.evaluate("field=>field.checkValidity()")
        for length in (8,128):
            new_password.fill("x"*length)
            assert new_password.evaluate("field=>field.checkValidity()")
        assert page.locator("#password-change input[name=username]").input_value()==username
        page.keyboard.press("Escape")
        assert ("真实下发" if live else "云操作模拟") in page.locator("aside .foot").inner_text()
        if username == "wang":
            for route in ["projects", "delivery", "access", "notifications"]:
                page.locator(f'nav [data-page="{route}"]').click()
                assert page.locator("#app").inner_text().strip()
                if live and route=="access":
                    lib=page.request.get(origin+'/api/ram/system-policy-map').json()
                    check_library(page,lib)
                    check_manual_rules(page,lib)
                    check_role_cards(page,result.value.json()['version'])
                    check_delivery_scope(page)
                    check_delivery_group(page,result.value.json()['version'])
                    check_ram_archive(page)
                    check_policy_diff(page)
                    check_ecs(page)
                    check_group_cards(page)
                    check_merged_policy(page)
                    check_preset_card(page)
                    ak_apply=page.get_by_role("button",name="个人 AK 申请",exact=True)
                    if page.locator('[data-personal-key]').count():
                        assert not ak_apply.count()
                    else:
                        ak_apply.click()
                        page.locator("#dialog-title").wait_for()
                        assert not page.locator("#dialog [data-document],#dialog [name=reason]").count()
                        page.keyboard.press("Escape")
                    assert not page.locator('[data-personal-edit]').count()
                    if page.locator('[data-access-card]').count():
                        page.locator('[data-access-card]').first.click()
                        audit=page.locator('#dialog .ram-audit')
                        audit.locator('.audit-head').wait_for(timeout=30000)
                        assert not audit.locator('[data-toggle],[data-pick]').count()
                        assert audit.locator('.grant-grid').count()<=1
                        assert audit.locator('.grant-tile:visible').count()<=4
                        assert not page.locator('main [data-action="grant"]').count()
                        audit.locator('[data-recheck]').click()
                        audit.locator('.audit-head').wait_for(timeout=30000)
                        page.keyboard.press("Escape")
                    else:
                        page.locator('[data-action="grant"]').click()
                        assert not page.locator("#ram-create [data-document]").count()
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
            for family,key in [('workload','workloads'),('grants','grants'),('personal','personal'),('oss','oss'),('sharedAk','sharedAk'),('program','programKeys'),('projectRole','projectRoles'),('ecsGroup','ecsGroups')]:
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

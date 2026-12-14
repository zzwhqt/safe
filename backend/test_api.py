"""Exercise the local application with disposable SQLite and fake cloud reads."""
import concurrent.futures
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
import uuid

from backend.app import create_app, validate
from backend.store import initialize, digest
from ram_demo import SERVICES

HOST="127.0.0.1:18767"
ORIGIN="http://"+HOST
PERSONAL="/api/cloud-permission-requests"
GROUP="/api/project-group-requests"
RULE={"effect":"Allow","actions":["oss:GetObject"],"resources":["acs:oss:*:*:demo-bucket/raw/*"]}


class Workflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        folder=Path(cls.tmp.name)
        cls.file=initialize(folder)
        cls.passwords={x.split()[-2]:x.split()[-1] for x in (folder/"本机登录.txt").read_text().splitlines()[2:]}
        cls.reader=Mock(return_value={"user":"test"})
        cls.app=create_app(cls.file,cls.reader)
        cls.sessions={}

    def login(self,user,fresh=False):
        if not fresh and user in self.sessions:
            return self.sessions[user]
        c=self.app.test_client()
        r=c.post("/api/local/login",base_url=ORIGIN,headers={"Origin":ORIGIN},
                 json=dict(user=user,password=self.passwords[user]))
        self.assertEqual(r.status_code,200)
        s=c.get("/api/session",base_url=ORIGIN).json
        validate("Session",s)
        if not fresh:
            self.sessions[user]=(c,s["csrf"])
        return c,s["csrf"]

    def call(self,user,path,data=None,method=None,status=200,key=None,credentials=None):
        c,csrf=credentials or self.login(user)
        r=c.open(path,method=method or ("POST" if data is not None else "GET"),
                 base_url=ORIGIN,json=data,headers={"Origin":ORIGIN,"X-CSRF-Token":csrf,
                    "Idempotency-Key":key or uuid.uuid4().hex,"X-Safe-Read":"1"})
        self.assertEqual(r.status_code,status,(path,r.get_data(as_text=True)[:160]))
        self.assertEqual(r.headers["Cache-Control"],"no-store")
        if status==204:
            return
        if status>=400:
            validate("Error",r.json)
        return r.json

    def personal(self):
        row=self.call("wang",PERSONAL,dict(operation="change",description="测试",rules=[RULE]),status=201)
        validate("Request",row)
        return row

    def ticket(self,r,action="approve",credentials=None):
        family=PERSONAL if "personal" in r else GROUP
        path=family+"/"+r["id"]+("/review" if "personal" in r else "/decision")
        data=dict(version=r["version"],snapshot=r["snapshot"],decision=action,note="审核 ✓")
        info=dict(action=action,target=r["id"],version=r["version"],proof=self.passwords["cto"],
                  digest=digest(["POST",path,r["version"],data]))
        data["ticket"]=self.call("cto","/api/step-ups",info,status=201,credentials=credentials)["ticket"]
        return path,data

    def approve(self,r):
        path=(PERSONAL if "personal" in r else GROUP)+"/"+r["id"]
        self.call("cto",path+"/evaluate",dict(version=r["version"]))
        url,data=self.ticket(r)
        result=self.call("cto",url,data)
        self.assertEqual((result["state"],result["execution"]),("approved","none"))
        self.assertNotIn("jobId",result)
        validate("Request",result)
        return result

    def test_login_logout_and_csrf(self):
        c,_=self.login("wang",fresh=True)
        self.assertEqual(c.post(PERSONAL,base_url=ORIGIN,json={},headers={"Origin":ORIGIN}).status_code,403)
        self.assertEqual(c.delete("/api/session",base_url=ORIGIN,headers={
            "Origin":ORIGIN,"X-CSRF-Token":_}).status_code,204)
        self.assertEqual(c.get("/api/session",base_url=ORIGIN).status_code,401)

    def test_access_and_closed_payload(self):
        row=self.personal()
        self.call("zhao",PERSONAL+"/"+row["id"],status=404)
        self.call("zhao","/api/audit-events?objectType=request&objectId="+row["id"],status=404)
        self.call("wang",PERSONAL,dict(operation="change",description="申请",reviewerId="cto"),status=400)
        self.call("ceo",PERSONAL,status=403)
        self.call("wang",PERSONAL,dict(operation="change",description="申请",
            rules=[dict(RULE,actions=["other:unknown"])]),status=422)

    def test_draft_conflict_and_ticket_scope(self):
        row=self.personal()
        base=PERSONAL+"/"+row["id"]
        url,old=self.ticket(row)
        self.call("wang",url,old,status=403)
        self.call("cto",url,old,status=409)
        new=self.call("cto",base+"/draft",dict(version=1,note="小范围",rules=[RULE]),method="PUT")
        self.call("cto",url,old,status=409)
        self.call("cto",base+"/evaluate",dict(version=2))
        _,data=self.ticket(new)
        self.call("cto",url,dict(data,note="changed"),status=403)
        self.call("cto",url,data,credentials=self.login("cto",fresh=True),status=403)
        self.call("cto",url,data,key="same")
        self.call("cto",url,data,key="same")
        self.call("cto",url,data,status=409)
        events=self.call("wang","/api/audit-events?objectType=request&objectId="+row["id"])
        self.assertEqual([e["action"] for e in events["items"]],["submit","draft","evaluate","approve"])
        self.assertEqual(events["items"][-1]["reviewerId"],"cto")

    def test_group_membership_and_persistence(self):
        row=self.call("wang",GROUP,dict(name="测试",purpose="测试",rules=[RULE],identityIds=["wang","zhao"]),status=201)
        self.approve(row)
        base="/api/permission-groups/"+row["id"]
        url=base+"/membership-requests"
        spec=dict(version=1,add=["zhou"],remove=["zhao"],reason="人员调整")
        self.call("zhao",url,spec,status=403)
        self.call("wang",url,dict(spec,remove=["wang"]),status=422)
        pending=self.call("wang",url,spec,status=201)
        self.call("wang",url,spec,status=409)
        self.call("zhou",base,status=404)
        self.approve(pending)
        self.call("zhao",base,status=404)
        plan=self.call("zhou",base)
        self.assertEqual(plan["identityIds"],["wang","zhou"])
        self.assertFalse(plan["shared"][0]["verified"])
        validate("Group",plan)
        with patch.object(self,"app",create_app(self.file)):
            self.call("wang",base,credentials=self.login("wang",fresh=True))

    def test_parallel_decisions(self):
        row=self.personal()
        self.call("cto",PERSONAL+"/"+row["id"]+"/evaluate",dict(version=1))
        barrier=threading.Barrier(2,timeout=5)
        def run(action):
            c,csrf=self.login("cto",fresh=True)
            url,data=self.ticket(row,action,(c,csrf))
            barrier.wait()
            return c.post(url,base_url=ORIGIN,json=data,headers={
                "Origin":ORIGIN,"X-CSRF-Token":csrf,"Idempotency-Key":action}).status_code
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            self.assertEqual(sorted(pool.map(run,["approve","reject"])),[200,409])

    def test_project(self):
        spec=dict(name="项目",customer="客户",targetBytes=1200,targetSeconds=60,
                  deadline="2027-01-01T00:00:00Z",memberIds=["zhao"])
        p=self.call("wang","/api/projects",spec,status=201)
        validate("Project",p)
        self.call("zhou","/api/projects/"+p["id"],status=404)
        self.assertEqual(self.call("zhao","/api/projects/"+p["id"])["ownerId"],"wang")

    def test_read_only_boundary(self):
        self.assertEqual({a for _,actions in SERVICES.values() for a in actions},
            {"GetCallerIdentity","ListPoliciesForUser","ListGroupsForUser","ListPoliciesForGroup",
             "GetPolicy","GetPolicyVersion","ListPolicyAttachments"})
        self.reader.reset_mock()
        self.approve(self.personal())
        self.call("wang","/api/my-ram",status=403)
        self.call("cto","/api/cloud-identities/demo/direct",{},status=404)
        self.call("cto","/api/my-ram",{},status=404)
        self.reader.assert_not_called()
        self.assertEqual(self.call("cto","/api/my-ram")["user"],"test")
        self.reader.assert_called_once_with()

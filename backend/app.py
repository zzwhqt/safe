"""Local workflow server. All decisions are records only, never cloud commands."""
from functools import wraps
import json
import re
import secrets
import sqlite3
import time
import uuid

from flask import Flask, g, request, jsonify, send_from_directory
from jsonschema import Draft202012Validator, FormatChecker
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash

from .store import ROOT, connect, digest, dump, now

SPEC = json.loads((ROOT / "api/openapi.json").read_text(encoding="utf8"))
COOKIE = "safe_review_session"
FAMILIES = ("cloud-permission-requests", "project-group-requests")
OPS = {"oss:GetObject", "oss:PutObject", "oss:DeleteObject", "oss:ListObjects"}


class Problem(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message


def require(ok, status=422, code="INVALID", message="请检查输入内容"):
    if not ok:
        raise Problem(status, code, message)


def allowed(ok):
    require(ok, 403, "FORBIDDEN", "当前身份不能执行该操作")


def found(ok):
    require(ok, 404, "NOT_FOUND", "记录不存在或不可见")


def conflict(ok):
    require(ok, 409, "CONFLICT", "记录已变化、重复提交或仍有待审申请，请刷新")


def validate(name, data):
    validator = Draft202012Validator(
        {"components": SPEC["components"], "$ref": "#/components/schemas/"+name},
        format_checker=FormatChecker())
    require(validator.is_valid(data), 400, "BAD_INPUT", "字段缺失、类型不正确或包含额外字段")


def unique_fields(pairs):
    data = dict(pairs)
    require(len(data) == len(pairs), 400, "DUPLICATE_FIELD", "字段重复")
    return data


def body():
    require(request.mimetype == "application/json", 400, "CONTENT_TYPE", "需要 JSON")
    try:
        data = json.loads(request.get_data().decode(), object_pairs_hook=unique_fields,
                          parse_constant=lambda _: require(False))
        require(isinstance(data, dict))
        dump(data).encode()
    except (ValueError, RecursionError):
        raise Problem(400, "BAD_JSON", "无效的 JSON")
    return data


def query(sql, *values):
    return g.db.execute(sql, values)


def one(sql, *values):
    return query(sql, *values).fetchone()


def roles(*names):
    allowed(g.user["role"] in names)


def audit(target, action, payload):
    query("INSERT INTO events(target,actor,action,at,trace,payload) VALUES(?,?,?,?,?,?)",
          target, g.user["id"], action, now(), g.trace, dump(payload))


def write(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        key = request.headers.get("Idempotency-Key", "")
        require(re.fullmatch(r"[a-zA-Z0-9_.:-]{1,128}", key), 400, "KEY", "缺少幂等键")
        actor = g.user["id"]
        payload = body()
        fp = digest([request.method, request.path, payload])
        saved = one("SELECT * FROM retries WHERE actor=? AND key=?", actor, key)
        if saved:
            conflict(fp == saved["fingerprint"])
            return jsonify(json.loads(saved["body"])), saved["status"]
        result, status = fn(payload, *args, **kwargs)
        query("INSERT INTO retries VALUES(?,?,?,?,?)", actor, key, fp, status, dump(result))
        return jsonify(result), status
    return wrapped


def snapshot(row):
    return digest({k:v for k,v in row.items() if k not in ("assessment","snapshot")})


def load_entry(family, rid):
    row = one("SELECT * FROM entries WHERE id=? AND family=?", rid, family)
    found(row and (g.user["role"] == "cto" or g.user["id"] == row["applicant"]))
    return json.loads(row["data"])


def save(row, action):
    query("UPDATE entries SET stage=?,data=? WHERE id=?", row["state"], dump(row), row["id"])
    audit(row["id"], action, row)


def submit(family, kind, spec, target=None):
    actor = g.user["id"]
    rid = uuid.uuid4().hex
    row = dict(id=rid, kind=kind, version=1, applicantId=actor, state="pending",
               execution="none", **{kind: spec})
    if target:
        row["targetId"] = target
    row["snapshot"] = snapshot(row)
    query("INSERT INTO entries VALUES(?,?,?,?,?,?)", rid, family, actor, "pending", dump(row), now())
    audit(rid, "submit", row)
    return row, 201


def check_rules(rules):
    require(len(rules) <= 30)
    for rule in rules:
        actions = set(rule["actions"])
        require(actions <= OPS)
        listing = "oss:ListObjects" in actions
        require(not listing or len(actions)==1)
        require("prefixes" not in rule or listing)
        for prefix in rule.get("prefixes", []):
            require(re.fullmatch(r"[\w.-]+(?:/[\w.-]+)*/\*", prefix)
                    and not {".",".."} & set(prefix.split("/")))
        for resource in rule["resources"]:
            bucket = r"acs:oss:\*:\*:[a-z0-9][a-z0-9-]{1,61}[a-z0-9]"
            pattern = bucket if listing else bucket+r"/(?:[\w.-]+/)*\*"
            require(re.fullmatch(pattern, resource) and not {".",".."} & set(resource.split("/")),
                    422, "SCOPE", "仅支持明确的 OSS 桶和目录")


def evaluate(row):
    original = row[row["kind"]]
    spec = row.get("draft", original)
    risks = []
    for rule in spec.get("rules", []):
        if rule["effect"] == "Deny":
            risks.append("显式拒绝可能覆盖其他来源的授权")
        if "oss:DeleteObject" in rule["actions"]:
            risks.append("涉及对象删除")
        if "oss:PutObject" in rule["actions"]:
            risks.append("上传可能覆盖同名文件")
        if any(s.count("/") == 1 for s in rule["resources"]) or (
                "oss:ListObjects" in rule["actions"] and not rule.get("prefixes")):
            risks.append("涉及整个桶")
    if row["kind"]=="roster":
        risks.append("变更项目名单，请核对增减人员")
    if row["kind"]=="personal" and not spec.get("rules"):
        risks.append("仅审核文字意向，未解析实际授权范围")
    return dict(version=row["version"], snapshot=row["snapshot"], risks=sorted(set(risks)), blocked=False)


def review_target(family, rid, data):
    roles("cto")
    row = load_entry(family, rid)
    allowed(row["applicantId"] != g.user["id"])
    conflict(row["state"] == "pending" and data["version"] == row["version"])
    return row


def read_group(gid):
    base = one("SELECT data FROM entries WHERE id=? AND family=? AND stage='approved'",
               gid, FAMILIES[1])
    found(base)
    root = json.loads(base[0])
    found(root["kind"]=="group")
    members = root["group"]["identityIds"][:]
    rules = root.get("draft",root["group"])["rules"]
    version, pending = 1, False
    for change in query("SELECT data FROM entries WHERE family=? AND stage!='rejected' ORDER BY rowid",FAMILIES[1]):
        row = json.loads(change[0])
        if row.get("targetId")!=gid:
            continue
        if row["state"]=="pending":
            pending=True
            continue
        version+=1
        if row["kind"]=="roster":
            members = [m for m in members if m not in row["roster"]["remove"]] + row["roster"]["add"]
        else:
            rules = row.get("draft",row["change"])["rules"]
    found(g.user["role"]=="cto" or g.user["id"] in members)
    return dict(id=gid,name=root["group"]["name"],leaderId=root["applicantId"],version=version,
                identityIds=members,shared=[dict(id=gid,source="group",sourceId=gid,
                name="本地拟议方案",rules=rules,verified=False)]),pending


def check_people(ids):
    eligible={r[0] for r in query("SELECT id FROM users WHERE role='developer'")}
    require(set(ids)<=eligible and len(ids)==len(set(ids)))


def create_app(file, reader=None, host="127.0.0.1:18767"):
    app=Flask(__name__, static_folder=None)
    app.config.update(MAX_CONTENT_LENGTH=131072)

    @app.before_request
    def authorize():
        g.trace=uuid.uuid4().hex
        require(request.host==host,403,"HOST","仅限本机")
        if request.path in ("/","/ui.js","/ui.css"):
            return
        writing=request.method not in ("GET","HEAD")
        if writing:
            allowed(request.headers.get("Origin")=="http://"+host)
        g.db=connect(file)
        query("BEGIN IMMEDIATE" if writing else "BEGIN")
        if request.path=="/api/local/login":
            return
        g.sid=digest(request.cookies.get(COOKIE,""))
        g.user=one("""SELECT u.id,u.name,u.role,s.csrf FROM sessions s JOIN users u ON u.id=s.actor
                      WHERE s.sid=? AND expires>?""",g.sid,time.time())
        require(g.user,401,"LOGIN","请重新登录")
        if writing:
            allowed(request.headers.get("X-CSRF-Token")==g.user["csrf"])

    @app.after_request
    def finish(response):
        if "db" in g:
            if response.status_code<400:
                g.db.commit()
            else:
                g.db.rollback()
        response.headers.update({"Cache-Control":"no-store","X-Request-Id":g.trace,
            "X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer",
            "Content-Security-Policy":"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
        return response

    @app.teardown_request
    def close(exc):
        if "db" in g:
            g.db.close()

    @app.errorhandler(Exception)
    def error(exc):
        if not isinstance(exc,Problem):
            code=exc.code if isinstance(exc,HTTPException) else 503 if isinstance(exc,sqlite3.OperationalError) else 500
            exc=Problem(code,"ERROR","请求无法处理")
        return jsonify(code=exc.code,message=exc.message,requestId=g.trace,retryable=exc.status in (429,503)),exc.status

    @app.get("/")
    @app.get("/ui.js")
    @app.get("/ui.css")
    def page():
        return send_from_directory(ROOT/"backend",request.path[1:] or "review.html")

    def verify(user,pw):
        require(isinstance(pw,str) and 0<len(pw)<=128 and isinstance(user,str))
        query("DELETE FROM failures WHERE at<?",time.time()-300)
        require(one("SELECT COUNT(*) FROM failures")[0]<15,429,"RATE","请稍后再试")
        record=one("SELECT * FROM users WHERE id=?",user)
        fallback=one("SELECT password FROM users LIMIT 1")[0]
        if not check_password_hash(record["password"] if record else fallback,pw) or not record:
            query("INSERT INTO failures VALUES(?,?)",user[:64],time.time())
            g.db.commit()
            raise Problem(401,"BAD_LOGIN","账号或密码有误")
        return record

    @app.post("/api/local/login")
    def login():
        data=body()
        require(set(data)=={"user","password"})
        record=verify(data["user"],data["password"])
        token=secrets.token_urlsafe(32)
        query("DELETE FROM sessions WHERE expires<=? OR sid=?",time.time(),digest(request.cookies.get(COOKIE,"")))
        query("INSERT INTO sessions VALUES(?,?,?,?)",digest(token),record["id"],secrets.token_urlsafe(32),time.time()+3600)
        res=jsonify(name=record["name"])
        res.set_cookie(COOKIE,token,httponly=True,samesite="Strict",max_age=3600)
        return res

    @app.get("/api/session")
    def session():
        return jsonify(memberId=g.user["id"],name=g.user["name"],roles=[g.user["role"]],
                       csrf=g.user["csrf"],serverTime=now(),menus=["projects"] if g.user["role"]=="ceo" else ["access","projects"])

    @app.delete("/api/session")
    def logout():
        query("DELETE FROM sessions WHERE sid=?",g.sid)
        res=app.response_class(status=204)
        res.delete_cookie(COOKIE)
        return res

    @app.get("/api/my-ram")
    def live():
        roles("cto")
        allowed(request.headers.get("X-Safe-Read")=="1")
        require(reader,503,"OFFLINE","本机未启用只读查询")
        g.db.commit()
        try:
            return jsonify(reader())
        except Exception:
            raise Problem(503,"CLOUD","查询失败，未返回模拟数据")

    @app.get("/api/members")
    def directory():
        roles("cto","developer")
        return jsonify(items=[dict(id=r["id"],name=r["name"],status="active",version=1)
            for r in query("SELECT id,name FROM users WHERE role='developer'")
            if request.args.get("query","") in r["name"]])

    @app.get("/api/permission-groups")
    def groups():
        roles("cto","developer")
        items=[]
        for record in query("SELECT id,data FROM entries WHERE stage='approved' AND family=?",FAMILIES[1]):
            if json.loads(record["data"])["kind"]!="group":
                continue
            try:
                items.append(read_group(record["id"])[0])
            except Problem as exc:
                if exc.status!=404:
                    raise
        return jsonify(items=items)

    @app.get("/api/permission-groups/<gid>")
    def group(gid):
        roles("cto","developer")
        return jsonify(read_group(gid)[0])

    @app.post("/api/permission-groups/<gid>/<op>")
    @write
    def group_change(data,gid,op):
        roles("developer")
        group,pending=read_group(gid)
        if op=="membership-requests":
            allowed(group["leaderId"]==g.user["id"])
            validate("Roster",data)
            add,remove,old=set(data["add"]),set(data["remove"]),set(group["identityIds"])
            check_people(data["add"])
            require(not add & old and remove<=old and group["leaderId"] not in remove)
            kind="roster"
        else:
            found(op=="policy-requests")
            validate("RuleChange",data)
            check_rules(data["rules"])
            kind="change"
        conflict(not pending and data["version"]==group["version"])
        return submit(FAMILIES[1],kind,data,gid)


    @app.post("/api/<family>")
    @write
    def apply(data,family):
        found(family in FAMILIES)
        roles("developer")
        if family==FAMILIES[0]:
            validate("GrantInput",data)
            require(set(data)<={"description","operation","rules"})
            check_rules(data.get("rules",[]))
            return submit(family,"personal",data)
        validate("GroupInput",data)
        check_people(data["identityIds"])
        require(g.user["id"] in data["identityIds"])
        check_rules(data["rules"])
        names = [json.loads(r[0]).get("group",{}).get("name","").strip().casefold()
                 for r in query("SELECT data FROM entries WHERE family=? AND stage!='rejected'",family)]
        conflict(data["name"].strip().casefold() not in names)
        return submit(family,"group",data)

    @app.get("/api/<family>")
    @app.get("/api/<family>/<rid>")
    def entries(family,rid=None):
        found(family in FAMILIES)
        roles("developer","cto")
        if rid:
            return jsonify(load_entry(family,rid))
        args=[family]
        sql="SELECT rowid,data FROM entries WHERE family=?"
        if g.user["role"]!="cto":
            sql+=" AND applicant=?"
            args.append(g.user["id"])
        if request.args.get("state"):
            sql+=" AND stage=?"
            args.append(request.args["state"])
        return page_rows(sql,args)

    def page_rows(sql,args):
        cursor=request.args.get("cursor","9223372036854775807")
        limit=request.args.get("limit","20")
        require(cursor.isascii() and cursor.isdigit() and len(cursor)<=19 and int(cursor)<=2**63-1
                and limit.isascii() and limit.isdigit() and len(limit)<=3 and 1<=int(limit)<=100)
        size=int(limit)
        rows=query(sql+" AND rowid<? ORDER BY rowid DESC LIMIT ?",*args,int(cursor),size+1).fetchall()
        result=dict(items=[json.loads(r["data"]) for r in rows[:size]])
        if len(rows)>size:
            result["nextCursor"]=str(rows[size-1][0])
        return jsonify(result)

    @app.put("/api/<family>/<rid>/draft")
    @write
    def draft(data,family,rid):
        validate("Proposal",data)
        row=review_target(family,rid,data)
        require(row["kind"]!="roster" and set(data)=={"rules","note","version"})
        require(data["rules"] or row["kind"]=="change")
        check_rules(data["rules"])
        row["draft"]=data
        row["version"]+=1
        row.pop("assessment",None)
        row["snapshot"]=snapshot(row)
        save(row,"draft")
        return row,200

    @app.post("/api/<family>/<rid>/evaluate")
    @write
    def assess(data,family,rid):
        validate("Evaluate",data)
        row=review_target(family,rid,data)
        row["assessment"]=evaluate(row)
        save(row,"evaluate")
        return row["assessment"],200

    @app.post("/api/step-ups")
    def confirm():
        roles("cto")
        info=body()
        validate("Challenge",info)
        require(info["action"] in ("approve","reject"))
        verify(g.user["id"],info["proof"])
        ticket=secrets.token_urlsafe(32)
        expiry=int(time.time())+120
        query("DELETE FROM tickets WHERE expires<=?",time.time())
        query("INSERT INTO tickets VALUES(?,?,?,?,?,?,?)",digest(ticket),g.sid,info["target"],
              info["version"],info["digest"],info["action"],expiry)
        from datetime import datetime, timezone
        return jsonify(ticket=ticket,expiresAt=datetime.fromtimestamp(expiry,timezone.utc).isoformat()),201

    @app.post("/api/<family>/<rid>/<action>")
    @write
    def decide(data,family,rid,action):
        found((family,action) in zip(FAMILIES,("review","decision")))
        validate("Decision",data)
        row=review_target(family,rid,data)
        conflict(data["snapshot"]==row["snapshot"]==snapshot(row))
        approve=data["decision"]=="approve"
        if approve:
            conflict(row.get("assessment")==evaluate(row) and not row["assessment"]["blocked"])
            if row.get("targetId"):
                group,_=read_group(row["targetId"])
                conflict(group["version"]==row[row["kind"]]["version"])
        signed={k:v for k,v in data.items() if k!="ticket"}
        fp=digest(["POST",request.path,data["version"],signed])
        changed=query("""DELETE FROM tickets WHERE ticket=? AND sid=? AND target=? AND version=?
                         AND digest=? AND action=? AND expires>?""",digest(data["ticket"]),g.sid,
                      rid,data["version"],fp,data["decision"],time.time()).rowcount
        allowed(changed==1)
        row.update(state="approved" if approve else "rejected",reviewerId=g.user["id"],decidedAt=now())
        if data.get("note"):
            row["note"]=data["note"]
        save(row,data["decision"])
        return row,200

    @app.get("/api/audit-events")
    def events():
        roles("developer","cto")
        target=request.args.get("objectId")
        require(request.args.get("objectType")=="request" and target)
        obj=one("SELECT family FROM entries WHERE id=?",target)
        found(obj)
        load_entry(obj[0],target)
        return jsonify(items=[dict(id=str(r["seq"]), sequence=r["seq"],at=r["at"],action=r["action"],
              actorId=r["actor"],actorName=r["name"],subjectId=target,requestId=r["trace"],
              result=json.loads(r["payload"])["state"],
              **({"reviewerId":r["actor"]} if r["action"] in ("approve","reject") else {}))
              for r in query("""SELECT e.*,u.name FROM events e JOIN users u ON u.id=e.actor
                                WHERE target=? ORDER BY seq""",target)])

    @app.post("/api/projects")
    @write
    def new_project(data):
        roles("developer","cto")
        validate("ProjectInput",data)
        check_people(data["memberIds"])
        owner=g.user["id"]
        require(owner not in data["memberIds"])
        pid=uuid.uuid4().hex
        spec=dict(spec=data,createdAt=now())
        try:
            query("INSERT INTO projects VALUES(?,?,?,?,?)",pid,data["name"].strip().casefold(),owner,1,dump(spec))
        except sqlite3.IntegrityError:
            conflict(False)
        audit(pid,"create_project",spec)
        return project_view(one("SELECT * FROM projects WHERE id=?",pid)),201

    def project_view(row):
        record=json.loads(row["spec"])
        spec=record["spec"]
        if g.user["role"]=="developer" and g.user["id"] not in [row["owner"],*spec["memberIds"]]:
            return None
        progress=dict(targetBytes=spec["targetBytes"],deliveredBytes=0,pendingBytes=0,
                      unplannedBytes=spec["targetBytes"],excessBytes=0,targetSeconds=spec["targetSeconds"],
                      deliveredSeconds=0,pendingSeconds=0,asOf=record["createdAt"],evidence="unknown")
        progress["digest"]=digest(progress)
        return dict(id=row["id"],version=row["version"],ownerId=row["owner"],status="planned",
                    progress=progress,updatedAt=record["createdAt"],**record)

    @app.get("/api/projects")
    @app.get("/api/projects/<pid>")
    def projects(pid=None):
        roles("developer","cto","ceo")
        if pid:
            row=one("SELECT * FROM projects WHERE id=?",pid)
            result=row and project_view(row)
            found(result)
            return jsonify(result)
        q=request.args.get("query","").casefold()
        return jsonify(items=[p for r in query("SELECT * FROM projects ORDER BY rowid DESC")
                       if (p:=project_view(r)) and q in r["title"] and
                       request.args.get("status","all") in ("planned","all")])
    return app

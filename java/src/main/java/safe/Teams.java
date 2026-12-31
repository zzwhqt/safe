package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.*;
import static safe.Ledger.*;

final class Teams {
    static boolean sameRoster(ObjectNode base,ObjectNode next){
        return !base.has("deliveryProject")&&!base.has("deliveryBatch")&&!base.path("sharedDelivery").asBoolean()
            &&new HashSet<>(strings(base.path("ids"))).equals(new HashSet<>(strings(next.path("ids"))));
    }

    // MySQL rebuilds console bindings on every approved OSS revision. A role edit must
    // retain the actual bindings and their approval IDs, even for unsynced members.
    static void saveOwners(Ledger l,ObjectNode row,Runnable save){
        int root=row.get("root").asInt();
        long scope=l.db.queryForObject("select id from permission_projects where root_request=? and archived_at is null for update",Long.class,root);
        var roster=l.db.queryForList("""
            select m.account_ref from member_accounts m join permission_members pm on pm.member_id=m.id
            where pm.scope_id=?
            """,String.class,scope);
        current(new HashSet<>(roster).equals(new HashSet<>(strings(row.get("ids")))));
        var bindings=l.db.query("""
            select scope_id,group_or_role_id,account_id,approval_id,expires_at,member_id,cloud_uid,target_kind,account_kind
            from principal_bindings where scope_id=? and target_kind='CONSOLE_GROUP' for update
            """,(rs,i)->new Object[]{rs.getLong(1),rs.getLong(2),rs.getLong(3),rs.getLong(4),rs.getTimestamp(5),
                rs.getLong(6),rs.getString(7),rs.getString(8),rs.getString(9)},scope);
        save.run();
        l.db.update("delete from principal_bindings where scope_id=? and target_kind='CONSOLE_GROUP'",scope);
        if(!bindings.isEmpty())l.db.batchUpdate("""
            insert into principal_bindings(scope_id,group_or_role_id,account_id,approval_id,expires_at,member_id,cloud_uid,target_kind,account_kind)
            values(?,?,?,?,?,?,?,?,?)
            """,bindings);
    }

    static boolean conflicts(ObjectNode other,int root,boolean members){
        return other.path("root").asInt()==root&&"待审批".equals(other.path("status").asText())
            &&other.path("membership").asBoolean()==members;
    }
    // Retain the approved change on the other track, never reapply its earlier snapshot.
    static void align(Ledger l,ObjectNode request,ObjectNode last){
        int root=request.path("root").asInt(),prev=request.path("previous").asInt();
        boolean members=request.path("membership").asBoolean();
        var cursor=last;
        var seen=new HashSet<Integer>();
        while(cursor.path("id").asInt()!=prev){
            current(seen.add(cursor.path("id").asInt())&&cursor.path("root").asInt()==root
                &&cursor.has("previous")&&cursor.path("membership").asBoolean()!=members);
            cursor=l.find("oss",cursor.get("previous").asInt());
        }
        if(members){
            request.put("localOnly",last.path("localOnly").asBoolean());
            if("members".equals(request.path("teamOp").asText())&&sameRoster(last,request)){
                current(!new HashSet<>(owners(l,last)).equals(new HashSet<>(owners(l,request))));
                request.put("ownersOnly",true);
                for(String key:List.of("cloudTarget","cloudPolicy"))if(last.has(key))request.set(key,last.get(key));
            }
            request.set("rules",last.get("final"));
            for(String key:List.of("sharedDelivery","deliveryTags","until","deliveryActive","approvedDocument","approvedGuards","approvedNotes","policies")){
                if(last.has(key))request.set(key,last.get(key));else request.remove(key);
            }
            if(!request.has("owners"))request.set("owners",l.mapper.valueToTree(owners(l,last)));
        }else{
            current(l.owns(last,request.get("creator").asInt()));
            request.set("ids",last.get("ids"));
            request.set("owners",l.mapper.valueToTree(owners(l,last)));
        }
        if(prev!=last.get("id").asInt())request.put("submittedAgainst",prev).put("previous",last.get("id").asInt());
    }
    record Candidate(String id,String name,String login,boolean console,boolean ak,boolean supported){
        boolean eligible(){return supported;}
    }
    // Team rosters contain member IDs. One member may now have several managed logins.
    static Map<String,String> consoles(Ledger l){
        var accounts=new LinkedHashMap<String,String>();
        l.db.query("""
            select t.id,t.id from test_targets t join console_logins c on t.uid=c.uid
            where t.created=1 and c.active=1
            union all
            select concat('program-',k.request_id),m.account_ref from program_secrets k
            join principals p on p.external_id=k.uid and p.kind='PERSON_CONSOLE' and p.disabled_at is null and p.cloud_uid=?
            join member_accounts m on m.id=p.member_id and m.login=k.owner_login
            where k.scope_id is null and k.state='Active'
            """,rs->{accounts.put(rs.getString(1),rs.getString(2));},l.test.pin);
        return accounts;
    }
    static String consoleName(Ledger l,String id){
        if(!id.startsWith("program-"))return l.test.checkUser(l,id);
        var row=l.find("program",Integer.parseInt(id.substring(8)));
        current(row.path("console").asBoolean()&&row.path("root").asInt()==0);
        String name=RamNames.recorded(row);
        String uid=l.db.queryForObject("select uid from program_secrets where request_id=? and username=? and state='Active' and scope_id is null",
            String.class,row.get("id").asInt(),name);
        new RamArchive(l).checkUser(name,uid);
        return name;
    }
    static List<Candidate> directory(Ledger l){
        var logins=consoles(l).values();
        var keys=l.db.queryForList("""
            select distinct k.owner_login from program_secrets k join principals p on p.external_id=k.uid
            where p.kind='PERSON_API' and p.cloud_uid=? and p.disabled_at is null and k.scope_id is null and k.state='Active'
            """,String.class,l.test.pin);
        return l.db.query("select id,login,display_name from members where enabled=1 order by id",(rs,i)->{
            String login=rs.getString("login");
            int index=PEOPLE.indexOf(login);
            String id=index>=0?TestRam.IDS.get(index):"member-"+rs.getLong("id");
            return new Candidate(id,rs.getString("display_name"),login,logins.contains(id),keys.contains(login),index>=0);
        });
    }
    static List<String> eligible(Ledger l){
        return directory(l).stream().filter(Candidate::eligible).map(Candidate::id).toList();
    }
    static List<String> owners(Ledger l,ObjectNode r){
        return r.has("owners")?strings(r.get("owners")):List.of(TestRam.IDS.get(l.find("oss",r.get("root").asInt()).get("creator").asInt()));
    }
    static void validate(List<String> ids,List<String> owners,List<String> old,List<String> eligible){
        check(!owners.isEmpty()&&ids.containsAll(owners)&&TestRam.IDS.containsAll(ids));
        for(String id:ids)if(!old.contains(id)&&!eligible.contains(id))
            throw new Problem(422,"请选择已启用的工作台成员");
    }
    static void checkEntry(Ledger l,ObjectNode r){
        var old=r.has("previous")?strings(l.find("oss",r.get("previous").asInt()).get("ids")):List.<String>of();
        validate(strings(r.get("ids")),owners(l,r),old,eligible(l));
        if(r.path("membership").asBoolean()){
            var before=owners(l,l.latest(r.get("root").asInt()));
            if(before.size()==1&&!owners(l,r).contains(before.getFirst()))
                throw new Problem(422,"唯一项目负责人不能移除或降级，请先增加负责人并等待审批通过");
            DeliveryGroups.guardRoles(l,r);
        }
    }
    static String firstOwner(Ledger l,ObjectNode team){
        var leaders=owners(l,team);
        TestRam.require(!leaders.isEmpty(),"请先在项目成员中指定负责人");
        return leaders.getFirst();
    }
    static int createByCto(Ledger l,String actor,ObjectNode data,String proof,boolean binding){
        allow(l.live()&&"cto".equals(actor));
        l.recheck(actor,proof);
        fields(data,"name purpose owner");
        boolean deferred=binding&&(!data.hasNonNull("owner")||data.path("owner").isTextual()&&data.get("owner").asText().isBlank());
        String login=deferred?actor:text(data,"owner",64);
        int person=PEOPLE.indexOf(login);
        if(!deferred)requireEligible(l,person);
        int id=DeliveryGroups.next(l);
        var row=l.mapper.createObjectNode().put("id",id).put("created",time()).put("direct",true)
            .put("creatorLogin",login).put("by",CTO).put("decisionOrder",l.version()+1);
        var request=data.deepCopy().retain("name","purpose").put("op","create");
        if(deferred){
            row.put("root",id).put("name",newName(l,request)).put("purpose",text(request,"purpose",500))
                .put("owner","待指定").put("personal",false).put("teamOp","create").put("submitOrder",l.version()+1);
            row.putArray("ids");row.putArray("owners");row.putArray("rules");
            localTeam(row);
        }else{
            submit(l,person,request,row);
            checkEntry(l,row);
        }
        l.db.update("insert into java_requests values(?,'oss',?)",id,row.toString());
        sync(l,row);
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,"createTeam",""+id,java.time.Instant.now().toString(),row.toString());
        return id;
    }
    private static String newName(Ledger l,ObjectNode d){
        String name=text(d,"name",64);
        checkName(l,name,0);
        return name;
    }
    static void checkName(Ledger l,String name,int except){
        for(var x:l.list("oss"))if(!x.path("personal").asBoolean()&&x.path("root").asInt()!=except&&
            !Set.of("已撤回","已驳回").contains(x.path("status").asText())&&name.equalsIgnoreCase(x.path("name").asText()))
            throw new Problem(409,"已有同名项目组，请更换名称");
    }
    private static void localTeam(ObjectNode r){
        r.put("localOnly",true).put("status","已批准").put("at",time()).putArray("final");
    }
    private static void requireEligible(Ledger l,int person){
        TestRam.require(person>=0&&eligible(l).contains(TestRam.IDS.get(person)),"请选择已启用的工作台成员作为组负责人");
    }
    static void submit(Ledger l,int person,ObjectNode d,ObjectNode r){
        allow(l.live()&&person>=0);
        String self=TestRam.IDS.get(person);
        int root=d.path("root").asInt();
        String op=text(d,"op",20);
        ObjectNode base=root>0?l.latest(root):null;
        var ids=new ArrayList<String>();
        var leaders=new ArrayList<String>();
        String name;
        if(base==null){
            check(op.equals("create"));
            name=newName(l,d);

            root=r.get("id").asInt();
            ids.add(self);leaders.add(self);
        }else{
            allow(!base.path("personal").asBoolean());
            current(base.get("id").asInt()==d.path("base").asInt());
            for(var x:l.list("oss"))if(conflicts(x,root,!op.equals("shared")))
                throw new Problem(409,op.equals("shared")?"已有共享权限申请待审批":"已有人员变更待审批");
            name=base.get("name").asText();
            r.put("previous",base.get("id").asInt());
            for(String k:List.of("deliveryProject","deliveryBatch","sharedDelivery","deliveryTags","until","deliveryActive"))if(base.has(k))r.set(k,base.get(k));
            ids.addAll(strings(base.get("ids")));leaders.addAll(owners(l,base));
            switch(op){
                case "join"->{check(!ids.contains(self));ids.add(self);}
                case "members"->{
                    allow(leaders.contains(self)||r.path("direct").asBoolean()&&leaders.isEmpty());
                    var next=strings(d.path("ids"));var owners=strings(d.path("owners"));
                    check(!new HashSet<>(ids).equals(new HashSet<>(next))||!new HashSet<>(leaders).equals(new HashSet<>(owners)));
                    ids.clear();ids.addAll(next);leaders.clear();leaders.addAll(owners);
                }
                case "shared"->allow(ids.contains(self));
                default->throw new Problem(422,"未知组操作");
            }
        }
        r.put("teamOp",op).put("root",root).put("name",name).put("personal",false).put("creator",person)
            .put("owner",NAMES.get(PEOPLE.get(person))).put("purpose",text(d,"purpose",500)).put("submitOrder",l.version()+1);
        r.set("ids",l.mapper.valueToTree(ids));r.set("owners",l.mapper.valueToTree(leaders));
        if(base!=null)r.set("priorOwners",l.mapper.valueToTree(owners(l,base)));
        r.putArray("rules");
        if(op.equals("create")&&!d.has("document")){
            fields(d,"op name purpose");
            localTeam(r);
        }else if(op.equals("join")||op.equals("members")){
            r.put("membership",true).set("rules",base.get("final"));
            r.set("priorIds",base.get("ids"));
            var names=r.putObject("rosterNames");
            var all=new LinkedHashSet<>(strings(base.get("ids")));
            all.addAll(ids);
            for(String id:all){
                var personId=RAM.get(id);
                if(personId!=null){
                    var login=PEOPLE.get(personId);
                    names.put(id,NAMES.get(login)+" ("+login+")");
                }
            }
            if(base.has("approvedDocument"))r.set("approvedDocument",base.get("approvedDocument"));
            if(base.has("approvedNotes"))r.set("approvedNotes",base.get("approvedNotes"));
            if(base.has("approvedGuards"))r.set("approvedGuards",base.get("approvedGuards"));
        }else{
            PolicyDraft.shared(d,r,false,DeliveryGroups.previousPolicy(l,r));
            l.test.validateConsole(strings(d.path("policies")));
            r.set("requestedPolicies",d.get("policies"));
            InstanceTags.validate(l,r,r,false);
        }
    }
    // The approved roster may contain members who did not yet have a console login.
    static List<String> boundConsoles(Ledger l,ObjectNode team){
        return l.db.queryForList("""
            select coalesce(t.id,concat('program-',k.request_id)) from principal_bindings b join principals g on g.id=b.group_or_role_id
            join principals p on p.id=b.account_id left join test_targets t on t.uid=p.external_id
            left join program_secrets k on k.uid=p.external_id and k.scope_id is null
            join permission_projects s on s.id=b.scope_id
            where b.target_kind='CONSOLE_GROUP' and g.cloud_uid=? and g.external_id=? and s.root_request=?
            """,String.class,l.test.pin,TestRam.group(team),team.get("root").asInt());
    }
    static String syncPermissions(Ledger l,String actor,ObjectNode data,String proof,String confirmation){
        allow(l.live()&&l.test.confirmation().equals(confirmation));
        fields(data,"root base");
        int root=data.path("root").asInt();
        var team=l.latest(root);
        int person=PEOPLE.indexOf(actor);
        allow(!team.path("personal").asBoolean()&&("cto".equals(actor)||person>=0&&
            l.owns(team,person)&&owners(l,team).contains(TestRam.IDS.get(person))));
        current(team.path("id").equals(data.path("base")));
        l.recheck(actor,proof);
        var event=l.mapper.createObjectNode().put("root",root).put("name",team.get("name").asText())
            .put("status","已批准").put("base",team.get("id").asInt());
        l.test.apply(l,"syncTeam",event);
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,"syncTeam",""+root,java.time.Instant.now().toString(),event.toString());
        return event.get("note").asText();
    }
    static void inheritConsole(Ledger l,String id){
        var seen=new HashSet<Integer>();
        for(var team:l.list("oss")){
            if(!"已批准".equals(team.path("status").asText())||team.path("personal").asBoolean()||
               !seen.add(team.path("root").asInt())||team.path("localOnly").asBoolean()||
               team.path("cloudPolicy").asText().isEmpty()||!strings(team.get("ids")).contains(id))continue;
            var audit=new RamAudit(l);
            TestRam.groupDocs(team).forEach((key,doc)->verify(audit,key,doc));
            if(team.has("approvedGuards"))OssGuard.preflight(l.test,team);
            l.test.syncOss(l,team,true);
        }
    }
    static void applySync(Ledger l,ObjectNode event){
        var ram=l.test;
        int root=event.get("root").asInt();
        var team=l.latest(root);
        var ids=strings(team.get("ids"));
        TestRam.require(eligible(l).containsAll(ids),"组内有已停用或无效成员，请先核对名单");
        var grant=SharedKeys.active(l).get(root);
        boolean console=!team.path("localOnly").asBoolean()&&!team.path("cloudPolicy").asText().isBlank();
        boolean ak=grant!=null&&!grant.path("cloudPolicy").asText().isBlank();
        TestRam.require(console||ak,"本组暂无已批准的共享权限");
        var audit=new RamAudit(l);
        if(console){
            TestRam.groupDocs(team).forEach((key,doc)->verify(audit,key,doc));
            if(team.has("approvedGuards"))OssGuard.preflight(ram,team);
        }
        if(ak){
            TestRam.groupDocs(grant).forEach((key,doc)->verify(audit,key,doc));
            if(grant.has("approvedGuards"))OssGuard.preflight(ram,grant);
        }
        var summary=new ArrayList<String>();
        if(console){
            int count=ram.syncOss(l,team.deepCopy(),true);
            summary.add("个人 RAM "+count+" 个");
        }
        if(ak){
            int count=SharedKeys.reconcile(l,ram,grant,ids,false,true);
            SharedKeys.record(l,grant,false);
            summary.add("个人 AK "+count+" 把");
        }
        event.put("note","已同步 "+String.join("，",summary)+"，未开通的身份已跳过");
    }
    private static void verify(RamAudit audit,String key,com.fasterxml.jackson.databind.JsonNode expected){
        var actual=audit.version(key).get("document");
        TestRam.require(expected!=null&&actual!=null&&RamAudit.equivalent(expected,actual),"云端策略与已批准内容无法核对，请联系 CTO");
    }
    static void sync(Ledger l,ObjectNode r){
        if(!r.has("owners")||!"已批准".equals(r.path("status").asText()))return;
        int root=r.get("root").asInt();
        for(String id:strings(r.get("ids"))){
            l.db.update("""
                update permission_members pm join permission_projects p on pm.scope_id=p.id
                join members m on pm.member_id=m.id set pm.is_owner=? where p.root_request=? and m.login=?
                """,owners(l,r).contains(id),root,PEOPLE.get(RAM.get(id)));
        }
        if(!r.path("membership").asBoolean()&&r.has("approvedDocument")){
            var parts=TestRam.groupDocs(r);
            if(parts.isEmpty())return;
            var docs=parts.entrySet().iterator();
            l.db.update("update policy_grants g join approvals a on g.approval_id=a.id set g.document=? where a.request_id=?",
                docs.next().getValue().toString(),r.get("id").asInt());
            while(docs.hasNext()){
                var part=docs.next();
                current(l.db.update("""
                insert into policy_grants(principal_id,approval_id,policy_name,policy_version,document,valid_from)
                select g.principal_id,g.approval_id,?,g.policy_version,?,g.valid_from
                from policy_grants g join approvals a on g.approval_id=a.id where a.request_id=? and g.policy_name=?
                """,part.getKey().substring(7),part.getValue().toString(),r.get("id").asInt(),r.get("cloudPolicy").asText())==1);
            }
        }
    }
}

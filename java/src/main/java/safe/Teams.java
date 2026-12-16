package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.*;
import static safe.Ledger.*;

final class Teams {
    static List<String> eligible(Ledger l){
        var eligible=new ArrayList<String>();
        var logins=l.db.queryForList("""
            select distinct t.id from test_targets t join console_logins c on t.uid=c.uid
            where t.created=1 and c.active=1
            """,String.class);
        var keys=l.db.queryForList("select distinct owner_login from program_secrets where scope_id is null and state='Active'",String.class);
        for(int i=0;i<PEOPLE.size();i++)if(logins.contains(TestRam.IDS.get(i))&&keys.contains(PEOPLE.get(i)))eligible.add(TestRam.IDS.get(i));
        return eligible;
    }
    static List<String> owners(Ledger l,ObjectNode r){
        return r.has("owners")?strings(r.get("owners")):List.of(TestRam.IDS.get(l.find("oss",r.get("root").asInt()).get("creator").asInt()));
    }
    static void validate(List<String> ids,List<String> owners,List<String> old,List<String> eligible){
        check(!owners.isEmpty()&&ids.containsAll(owners)&&TestRam.IDS.containsAll(ids));
        for(String id:ids)if(!old.contains(id)&&!eligible.contains(id))
            throw new Problem(422,"成员需先开通个人 RAM 控制台账号及启用个人 AK");
    }
    static void checkEntry(Ledger l,ObjectNode r){
        var old=r.has("previous")?strings(l.find("oss",r.get("previous").asInt()).get("ids")):List.<String>of();
        validate(strings(r.get("ids")),owners(l,r),old,eligible(l));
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
            name=text(d,"name",64);
            for(var x:l.list("oss"))current(x.path("personal").asBoolean()||x.path("status").asText().equals("已驳回")||!name.equalsIgnoreCase(x.path("name").asText()));
            root=r.get("id").asInt();
            ids.add(self);leaders.add(self);
        }else{
            allow(!base.path("personal").asBoolean());
            current(base.get("id").asInt()==d.path("base").asInt());
            for(var x:l.list("oss"))if(x.path("root").asInt()==root)current(!"待审批".equals(x.path("status").asText()));
            name=base.get("name").asText();
            r.put("previous",base.get("id").asInt());
            ids.addAll(strings(base.get("ids")));leaders.addAll(owners(l,base));
            switch(op){
                case "join"->{check(!ids.contains(self));ids.add(self);}
                case "members"->{
                    allow(leaders.contains(self));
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
        if(op.equals("join")||op.equals("members")){
            r.put("membership",true).set("rules",base.get("final"));
            if(base.has("approvedDocument"))r.set("approvedDocument",base.get("approvedDocument"));
            if(base.has("approvedGuards"))r.set("approvedGuards",base.get("approvedGuards"));
        }else{
            PolicyDraft.save(d,r,false,true);
            l.test.validateConsole(strings(d.path("policies")));
            r.set("requestedDocument",d.get("document"));r.set("requestedPolicies",d.get("policies"));
        }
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
        if(!r.path("membership").asBoolean()&&r.has("approvedDocument"))
            l.db.update("update policy_grants g join approvals a on g.approval_id=a.id set g.document=? where a.request_id=?",
                r.get("approvedDocument").toString(),r.get("id").asInt());
    }
}

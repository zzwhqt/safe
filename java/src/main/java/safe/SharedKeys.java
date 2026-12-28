package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.*;
import static safe.Ledger.*;
import static safe.TestRam.*;
import static safe.TestRam.Op.*;

final class SharedKeys {
    static final String FAMILY="sharedAk";
    static String group(ObjectNode r){return r.path("cloudTarget").asText("safe-lab-ak-g-"+r.get("root").asInt());}
    static Map<Integer,ObjectNode> active(Ledger l){
        var map=new TreeMap<Integer,ObjectNode>();
        for(var r:l.list(FAMILY))if("已批准".equals(r.path("status").asText()))
            map.putIfAbsent(r.get("root").asInt(),r);
        return map;
    }
    static void request(Ledger l,int person,ObjectNode d,ObjectNode r){
        allow(l.live()&&person>=0);
        int root=d.path("root").asInt();
        var team=l.latest(root);
        allow(!team.path("personal").asBoolean()&&l.owns(team,person));
        current(team.get("id").equals(d.path("base")));
        for(var x:l.list(FAMILY))if(x.path("root").asInt()==root)current(!"待审批".equals(x.path("status").asText()));
        var last=active(l).get(root);
        int prior=last==null?0:last.get("id").asInt();
        current(prior==d.path("prior").asInt());
        PolicyDraft.shared(d,r,false);
        InstanceTags.validate(l,team,r,false);
        l.test.validateConsole(strings(d.path("policies")));
        r.put("root",root).put("prior",prior).put("teamOp","sharedAk").put("name",team.get("name").asText())
            .put("creator",person).put("owner",NAMES.get(PEOPLE.get(person))).put("purpose",text(d,"purpose",500));
        r.set("ids",team.get("ids"));r.set("requestedPolicies",d.get("policies"));
    }
    static void approve(Ledger l,ObjectNode r,ObjectNode d){
        allow(l.live());
        int root=r.get("root").asInt();
        var team=l.latest(root);
        current(l.owns(team,r.get("creator").asInt()));
        var prior=active(l).get(root);
        current((prior==null?0:prior.get("id").asInt())==r.get("prior").asInt());
        PolicyDraft.shared(d,r,true);
        InstanceTags.validate(l,team,r,true);
        l.test.validateConsole(strings(d.path("policies")));
        r.set("ids",team.get("ids"));r.set("policies",d.get("policies"));
    }
    static Set<String> desired(Ledger l,List<String> ids,TestRam ram){
        var result=new TreeSet<String>();
        for(var rec:l.db.queryForList("""
            select k.request_id,k.username,k.owner_login,k.uid from program_secrets k
            join principals p on p.external_id=k.uid and p.cloud_uid=? and p.kind='PERSON_API' and p.disabled_at is null
            where k.scope_id is null and k.state='Active'
            """,ram.pin)){
            int i=PEOPLE.indexOf(rec.get("owner_login"));
            if(i<0||!ids.contains(IDS.get(i)))continue;
            String name=rec.get("username").toString();
            require((name.equals("safe-lab-api-"+rec.get("request_id"))||name.startsWith("safe-member-ak-")&&RamNames.program(name))&&rec.get("uid").equals(
                ram.call(GetUser,"UserName",name).at("/User/UserId").asText()),"个人 AK 身份已变化");
            result.add(name);
        }
        return result;
    }
    static void reconcile(Ledger l,TestRam ram,ObjectNode r,List<String> ids,boolean change){
        reconcile(l,ram,r,ids,change,false);
    }
    static int reconcile(Ledger l,TestRam ram,ObjectNode r,List<String> ids,boolean change,boolean repair){
        int root=r.get("root").asInt();

        ObjectNode last=change?active(l).get(root):r;
        String g=last==null?RamNames.team(l,ram,r.get("name").asText(),false):group(last);
        String old=last==null?"":last.path("cloudPolicy").asText();
        String next=change?(r.at("/approvedDocument/Statement").isEmpty()?"":"safe-lab-ak-p-"+r.get("id").asInt()):old;
        var prior=TestRam.groupDocs(last);
        var planned=change?PolicyDraft.named(next,r.get("approvedDocument")):prior;
        Set<String> desired=next.isEmpty()?Set.of():desired(l,ids,ram);
        if(last==null)ram.write(CreateGroup,"GroupName",g);
        var actual=ram.names(ListUsersForGroup,"GroupName",g,"Users","User");
        var expected=l.db.queryForList("""
            select k.username from principal_bindings b join principals p on b.account_id=p.id
            join program_secrets k on p.external_id=k.uid join principals g on g.id=b.group_or_role_id
            where g.cloud_uid=? and g.external_id=? and b.target_kind='API_GROUP'
            """,String.class,ram.pin,g);
        require(repair?expected.containsAll(actual)&&desired.containsAll(expected):actual.equals(new HashSet<>(expected)),"共享 AK 组成员已变化，请核对");
        require(ram.names(ListPoliciesForGroup,"GroupName",g,"Policies","Policy").equals(prior.keySet()),"共享 AK 策略已变化");
        for(String n:desired)if(change||!actual.contains(n))OssGuard.apply(ram,n,r);
        if(change)ram.createPolicies(planned);
        for(String n:actual)if(!desired.contains(n))ram.write(RemoveUserFromGroup,"GroupName",g,"UserName",n);
        if(change)for(String key:prior.keySet())ram.write(DetachPolicyFromGroup,"GroupName",g,"PolicyType","Custom","PolicyName",key.substring(7));
        for(String n:desired)if(!actual.contains(n))ram.write(AddUserToGroup,"GroupName",g,"UserName",n);
        if(change)for(String key:PolicyDraft.attachmentOrder(planned))ram.write(AttachPolicyToGroup,"GroupName",g,"PolicyType","Custom","PolicyName",key.substring(7));
        require(ram.names(ListUsersForGroup,"GroupName",g,"Users","User").equals(desired)
            &&ram.names(ListPoliciesForGroup,"GroupName",g,"Policies","Policy").equals(planned.keySet()),"共享 AK 回读不一致");
        if(change)r.put("cloudPolicy",next).put("cloudTarget",g);
        l.db.update("delete b from principal_bindings b join principals g on b.group_or_role_id=g.id where g.cloud_uid=? and g.external_id=? and b.target_kind='API_GROUP'",ram.pin,g);
        return desired.size();
    }
    static void record(Ledger l,ObjectNode r,boolean change){
        int root=r.get("root").asInt();
        String g=group(r),pin=l.test.pin;
        long scope=l.db.queryForObject("select id from permission_projects where root_request=?",Long.class,root);
        long aid=l.db.queryForObject("select id from approvals where request_id=? and decision='APPROVED'",Long.class,r.get("id").asInt());
        if(change)l.db.update("insert into principals(cloud_uid,external_id,kind,scope_id) values(?,?,'API_GROUP',?) on duplicate key update disabled_at=null",pin,g,scope);
        long pid=l.db.queryForObject("select id from principals where cloud_uid=? and external_id=? and scope_id=? and kind='API_GROUP'",Long.class,pin,g,scope);
        if(change)l.db.update("update policy_grants set revoked_at=utc_timestamp(6) where principal_id=? and revoked_at is null",pid);
        if(r.path("cloudPolicy").asText().isEmpty())return;
        if(change)TestRam.groupDocs(r).forEach((key,doc)->l.db.update("insert into policy_grants(principal_id,approval_id,policy_name,policy_version,document,valid_from) values(?,?,?,'Custom',?,utc_timestamp(6))",pid,aid,key.substring(7),doc.toString()));
        l.db.update("""
            insert into principal_bindings(scope_id,group_or_role_id,account_id,approval_id,member_id,cloud_uid,target_kind,account_kind)
            select ?,?,p.id,?,p.member_id,p.cloud_uid,'API_GROUP','PERSON_API'
            from permission_members m join principals p on p.member_id=m.member_id and p.kind='PERSON_API'
            join program_secrets k on k.uid=p.external_id and k.scope_id is null and k.state='Active'
            where m.scope_id=? and p.cloud_uid=?
            """,scope,pid,aid,scope,pin);
    }
    static void keyChanged(Ledger l,TestRam ram,String owner){
        for(var r:active(l).values()){
            var team=l.latest(r.get("root").asInt());
            if(!l.owns(team,PEOPLE.indexOf(owner))||r.path("cloudPolicy").asText().isEmpty())continue;
            reconcile(l,ram,r,strings(team.get("ids")),false);
            record(l,r,false);
        }
    }
}

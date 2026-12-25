package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.util.*;
import static safe.Ledger.*;
import static safe.TestRam.require;

final class IdentityRemoval {
    static void command(Ledger l,String actor,ObjectNode data,String proof,String confirmation){
        allow(l.live()&&"cto".equals(actor));
        l.recheck(actor,proof);
        fields(data,"kind ref confirm");
        String kind=text(data,"kind",20),ref=text(data,"ref",128);
        check(Set.of("memberOnly","memberAll","console","program","bound").contains(kind));
        var event=data.deepCopy().put("status","已批准").put("target",ref);
        boolean member=kind.startsWith("member");
        if(member){
            current(ref.equals(text(data,"confirm",128)));
            PersonalIdentity.member(l,event.put("member",ref));
            allow(!Set.of("ceo","cto").contains(ref));
            require(l.db.queryForObject("""
                select count(*) from approvals a join members m on a.applicant_id=m.id
                where m.login=? and a.decision='PENDING'
                """,Integer.class,ref)==0,"请先处理该成员的待审批申请");
        }
        if(!kind.equals("memberOnly")){
            allow(l.test.confirmation().equals(confirmation));
            l.test.apply(l,"deleteIdentity",event);
        }
        if(member){
            long id=LiveProjects.member(l,ref);
            current(l.db.update("update members set enabled=0 where id=? and enabled=1",id)==1);
            l.db.update("update session_tickets set used=1 where actor=?",ref);
            if(kind.equals("memberOnly")){
                // Detach local records only. Never call RAM in this mode.
                l.db.update("delete from principal_bindings where member_id=?",id);
                l.db.update("update principals set disabled_at=utc_timestamp(6) where member_id=? and disabled_at is null",id);
                l.db.update("update program_secrets set state='Deleted' where owner_login=? and scope_id is null",ref);
                l.db.update("update console_logins c join test_targets t on c.uid=t.uid set c.active=0 where t.id=?",DeliveryGroups.account(ref));
                l.db.update("delete from test_targets where id=?",DeliveryGroups.account(ref));
            }
            l.db.update("delete from permission_members where member_id=?",id);
            for(var item:new RamArchive(l).imported().values())if(ref.equals(item.path("member").asText()))
                l.db.update("delete from bound_credentials where uid=?",item.get("uid").asText());
            l.db.update("""
                insert into java_events(actor,action,target,at,snapshot)
                select 'cto','unbindRam',target,?,snapshot from java_events where seq in
                  (select max(seq) from java_events where action in ('archiveRam','unbindRam') group by target)
                  and action='archiveRam' and snapshot->>'$.member'=?
                """,Instant.now().toString(),ref);
        }
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,"deleteIdentity",ref,Instant.now().toString(),event.toString());
    }

    // Preserve original approval records and stable person indices for the audit timeline.
    static void filterRoster(Ledger l,List<ObjectNode> rows){
        var removed=new HashSet<>(l.db.queryForList("""
            select a.account_ref from member_accounts a join members m on m.id=a.id
            where m.enabled=0 and exists(select 1 from java_events e where e.action='deleteIdentity'
              and e.snapshot->>'$.member'=a.login)
            """,String.class));
        if(removed.isEmpty())return;
        for(var r:rows)if(!r.path("personal").asBoolean()&&"已批准".equals(r.path("status").asText())){
            var ids=strings(r.get("ids"));
            if(Collections.disjoint(ids,removed))continue;
            var leaders=r.has("owners")?strings(r.get("owners")):List.of(TestRam.IDS.get(r.path("creator").asInt()));
            r.set("ids",l.mapper.valueToTree(ids.stream().filter(x->!removed.contains(x)).toList()));
            r.set("owners",l.mapper.valueToTree(leaders.stream().filter(x->!removed.contains(x)).toList()));
        }
    }

    static void apply(Ledger l,ObjectNode event){
        String ref=event.get("ref").asText(),kind=event.get("kind").asText();
        boolean all=kind.equals("memberAll");
        var archive=new RamArchive(l);
        var actions=new ArrayList<Runnable>();
        var names=event.putArray("accounts");
        if(all||kind.equals("console")){
            String id=all?DeliveryGroups.account(ref):ref;
            var t=l.test.targets(l.db).get(id);
            if(t!=null){
                require(t.path("created").asBoolean()&&RAM.containsKey(id),"仅可删除成员专用身份");
                for(var role:l.list(ProjectRoles.FAMILY))if(id.equals(role.path("target").asText()))
                    require(!ProjectRoles.live(role),"请先回收该成员的项目角色");
                String uid=t.get("uid").asText(),name=t.get("name").asText();
                names.add(name);
                archive.planUser(name,uid,actions);
                retire(l,uid);
                l.db.update("delete from console_logins where uid=?",uid);
                current(l.db.update("delete from test_targets where id=? and uid=?",id,uid)==1);
            }
        }
        if(all||kind.equals("program")){
            if(!all)check(ref.matches("[1-9][0-9]{0,8}"));
            var records=l.db.queryForList("select * from program_secrets where state<>'Deleted' and "+
                (all?"owner_login=? and scope_id is null":"request_id=?")+" for update",ref);
            for(var rec:records){
                int id=((Number)rec.get("request_id")).intValue();
                var row=l.find("program",id);
                require(!row.has("batch")&&!row.has("targetKey")&&!row.path("sharedDelivery").asBoolean(),"请从交付流程回收交付身份");
                String uid=rec.get("uid").toString(),name=rec.get("username").toString();
                current(name.equals(RamNames.recorded(row))&&row.path("applicant").asText().equals(rec.get("owner_login")));
                names.add(name);
                archive.planUser(name,uid,actions);
                retire(l,uid);
                l.db.update("update program_secrets set state='Deleted',nonce=null,ciphertext=null where request_id=?",id);
            }
        }
        if(all||kind.equals("bound")){
            for(var item:archive.imported().values()){
                String uid=item.get("uid").asText();
                if(!ref.equals(all?item.path("member").asText():uid))continue;
                if(item.has("root"))require(!l.latest(item.get("root").asInt()).has("deliveryBatch"),"请从交付流程回收交付身份");
                names.add(item.get("name").asText());
                archive.planRemoval(item,actions);
                l.db.update("delete from bound_credentials where uid=?",uid);
                l.db.update("insert into java_events(actor,action,target,at,snapshot) values('cto','unbindRam',?,?,?)",
                    archive.namespace()+"/"+uid,Instant.now().toString(),item.toString());
            }
        }
        if(!all)current(names.size()==1&&names.get(0).asText().equals(event.get("confirm").asText()));
        actions.forEach(Runnable::run);
    }

    private static void retire(Ledger l,String uid){
        long id=l.db.queryForObject("""
            select id from principals where cloud_uid=? and external_id=? and disabled_at is null
            and kind in ('PERSON_CONSOLE','PERSON_API','PROJECT_CONSOLE','PROJECT_API') for update
            """,Long.class,l.test.pin,uid);
        l.db.update("delete from principal_bindings where account_id=?",id);
        l.db.update("update credentials set revoked_at=utc_timestamp(6) where principal_id=? and revoked_at is null",id);
        l.db.update("update policy_grants set revoked_at=utc_timestamp(6) where principal_id=? and revoked_at is null",id);
        l.db.update("update principals set disabled_at=utc_timestamp(6) where id=?",id);
    }
}

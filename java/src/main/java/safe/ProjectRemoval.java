package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.util.*;
import static safe.Ledger.*;
import static safe.TestRam.Op.*;
import static safe.TestRam.require;

final class ProjectRemoval {
    static void delete(Ledger l,String actor,ObjectNode data,String proof,String confirmation){
        allow(l.live()&&PEOPLE.contains(actor)&&"test-ram".equals(confirmation));
        fields(data,"root base");
        check(data.path("root").isInt()&&data.path("base").isInt());
        int root=data.path("root").asInt();
        check(root>0);
        var team=l.latest(root);
        current(team.get("id").equals(data.path("base")));
        allow(!team.path("personal").asBoolean()&&!team.has("deliveryProject")&&!team.has("deliveryBatch"));
        long scope=ProgramKeys.owned(l,root,actor);
        for(var role:l.list(Workloads.FAMILY))if(role.path("root").asInt()==root)
            require(!Workloads.active(role),"请先撤销项目服务角色，避免留下实例绑定");
        require(l.db.queryForObject("""
            select count(*) from java_events where action='archiveRam' and target like 'company/%'
            and snapshot->>'$.root'=?
            """,Integer.class,""+root)==0,"项目关联了公司只读账号，不能从测试环境删除");
        current(l.db.queryForObject("""
            select count(*) from permission_projects where id=? and delivery_id is null and archived_at is null
            """,Integer.class,scope)==1);
        l.recheck(actor,proof);
        var event=l.mapper.createObjectNode().put("id",root).put("root",root).put("scope",scope)
            .put("name",team.get("name").asText()).put("actor",actor).put("status","已批准");
        // Resource group requests identify their subject by target, not root.
        l.db.update("""
            update approvals a join java_requests j on j.id=a.request_id
            set a.scope_id=? where a.scope_id is null and (
              (j.family in ('oss','program','projectRole','sharedAk','imported') and j.data->>'$.root'=?)
              or (j.family='ecsGroup' and (j.data->>'$.target' in (?,?) or j.data->>'$.target' in
                (select concat('program-',request_id) from program_secrets where scope_id=?))))
            """,scope,""+root,"group-"+root,"sharedAk-"+root,scope);
        int cancelled=l.db.update("""
            update approvals set decision='WITHDRAWN',decided_at=utc_timestamp(6),reason='项目已删除'
            where scope_id=? and decision='PENDING'
            """,scope);
        event.put("cancelled",cancelled);
        require(l.db.queryForObject("""
            select count(*) from java_requests j left join approvals a on a.request_id=j.id
            where j.family in ('oss','sharedAk','program','projectRole','imported') and j.data->>'$.root'=?
            and (a.scope_id is null or a.scope_id<>?)
            """,Integer.class,""+root,scope)==0,"项目审批归属不完整，请先核对");
        l.test.apply(l,"deleteTeam",event);
        l.db.update("update session_tickets t join approvals a on t.grant_id=a.request_id set t.used=1 where a.scope_id=?",scope);
        l.db.update("update program_secrets set state='Deleted',nonce=null,ciphertext=null where scope_id=?",scope);
        l.db.update("update credentials c join principals p on p.id=c.principal_id set c.revoked_at=utc_timestamp(6) where p.scope_id=? and c.revoked_at is null",scope);
        l.db.update("update policy_grants g join principals p on p.id=g.principal_id set g.revoked_at=utc_timestamp(6) where p.scope_id=? and g.revoked_at is null",scope);
        l.db.update("update principals set disabled_at=utc_timestamp(6) where scope_id=? and disabled_at is null",scope);
        l.db.update("delete from principal_bindings where scope_id=?",scope);
        l.db.update("delete from permission_members where scope_id=?",scope);
        current(l.db.update("update permission_projects set archived_at=utc_timestamp(6) where id=? and archived_at is null",scope)==1);
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,"删除权限项目",""+root,Instant.now().toString(),event.put("status","已删除").toString());
    }

    // Verify all managed identities before the first cloud write. TestRam.apply journals the entire operation.
    static void reclaim(Ledger l,ObjectNode event){
        int root=event.get("root").asInt();
        long scope=event.get("scope").asLong();
        var ram=l.test;
        var actions=new ArrayList<Runnable>();
        var team=l.latest(root);
        var users=new HashSet<String>();
        var archive=new RamArchive(l);
        for(var item:archive.imported().values())if(item.path("root").asInt()==root)
            archive.planRemoval(item,actions);
        for(String id:strings(team.get("ids")))users.add(ram.checkUser(l,id));
        group(l,actions,team,TestRam.group(team),"group-"+root,users);
        var shared=SharedKeys.active(l).get(root);
        if(shared!=null){
            var keys=l.db.queryForList("""
                select k.username from principal_bindings b join principals p on p.id=b.account_id
                join program_secrets k on k.uid=p.external_id where b.scope_id=? and b.target_kind='API_GROUP'
                """,String.class,scope);
            group(l,actions,shared,SharedKeys.group(root),"sharedAk-"+root,new HashSet<>(keys));
        }
        var secrets=l.db.queryForList("select * from program_secrets where scope_id=? for update",scope);
        var issued=new HashSet<Integer>();
        for(var request:l.list("program"))if(request.path("root").asInt()==root&&!request.has("targetKey")&&request.has("keyState"))
            issued.add(request.get("id").asInt());
        require(issued.size()==secrets.size()&&secrets.stream().allMatch(k->issued.contains(((Number)k.get("request_id")).intValue())),
            "项目凭证清单不完整，请先核对");
        for(var rec:secrets)
            account(l,actions,rec,root);
        for(var r:l.list(ProjectRoles.FAMILY)){
            if(r.path("root").asInt()!=root||!r.has("arn")||!ProjectRoles.live(r))continue;
            String role=r.get("role").asText();
            require(role.matches("safe-project-"+root+"-[a-f0-9]{8}")&&!r.has("programId"),"项目角色归属异常");
            String user=ram.checkUser(l,r.get("target").asText());
            require(ram.direct(user).contains("Custom/"+role+"-switch")&&
                ram.names(ListPoliciesForRole,"RoleName",role,"Policies","Policy").equals(Set.of("Custom/"+role+"-access")),"项目角色绑定已变化");
            actions.add(()->{
                ProjectRoles.sync(ram,l,r.put("revoke",true));
                ram.write(DeleteRole,"RoleName",role);
            });
        }
        var sessions=l.db.queryForList("""
            select distinct s.policy,s.role from session_roles s join java_requests j on j.data->>'$.cloudPolicy'=s.policy
            join approvals a on a.request_id=j.id where a.scope_id=? and j.family='oss'
            """,scope);
        for(var session:sessions){
            String role=session.get("role").toString(),policy=session.get("policy").toString();
            require(role.startsWith("safe-lab-sts-")&&ram.names(ListPoliciesForRole,"RoleName",role,"Policies","Policy")
                .equals(Set.of("Custom/"+policy)),"临时授权角色已变化");
            actions.add(()->{
                ram.write(DetachPolicyFromRole,"RoleName",role,"PolicyType","Custom","PolicyName",policy);
                ram.write(DeleteRole,"RoleName",role);
                l.db.update("delete from session_roles where policy=?",policy);
            });
        }
        actions.forEach(Runnable::run);
    }

    static void group(Ledger l,List<Runnable> actions,ObjectNode grant,String name,String target,Set<String> users){
        var ram=l.test;
        String policy=grant.path("cloudPolicy").asText();
        require(name.equals(grant.path("cloudTarget").asText())&&
            ram.names(ListUsersForGroup,"GroupName",name,"Users","User").equals(users)&&
            ram.names(ListPoliciesForGroup,"GroupName",name,"Policies","Policy").equals(policy.isEmpty()?Set.of():Set.of("Custom/"+policy)),
            "项目组的成员或授权已变化，请先核对");
        resources(l,actions,target,name,true);
        actions.add(()->{
            if(!policy.isEmpty())ram.write(DetachPolicyFromGroup,"GroupName",name,"PolicyType","Custom","PolicyName",policy);
            for(String user:users)ram.write(RemoveUserFromGroup,"GroupName",name,"UserName",user);
            require(ram.names(ListUsersForGroup,"GroupName",name,"Users","User").isEmpty()&&
                ram.names(ListPoliciesForGroup,"GroupName",name,"Policies","Policy").isEmpty(),"项目组回收结果不一致");
            ram.write(DeleteGroup,"GroupName",name);
        });
    }

    static void account(Ledger l,List<Runnable> actions,Map<String,Object> rec,int root){
        var ram=l.test;
        int id=((Number)rec.get("request_id")).intValue();
        var key=l.find("program",id);
        String name="safe-lab-api-"+id;
        require(key.path("root").asInt()==root&&!key.has("targetKey")&&name.equals(rec.get("username"))&&
            !name.equalsIgnoreCase(ram.operator)&&rec.get("uid").equals(ram.call(GetUser,"UserName",name).at("/User/UserId").asText()),
            "项目账号归属已变化");
        var last=ProgramKeys.latest(l,key);
        var expected=new HashSet<String>();
        for(String p:strings(last.has("bindings")?last.get("bindings"):last.get("policies")))expected.add(TestRam.binding(p));
        require(ram.direct(name).equals(expected)&&ram.names(ListGroupsForUser,"UserName",name,"Groups","Group").isEmpty(),
            "项目账号存在未核对的授权或组");
        boolean console=key.path("console").asBoolean();
        String kid=console||"Deleted".equals(rec.get("state"))?"":ProgramKeys.decrypt(l,rec).path("AccessKeyId").asText();
        var reply=ram.call(ListAccessKeys,"UserName",name);
        var keys=reply.at("/AccessKeys/AccessKey");
        require(keys.isArray()&&!reply.path("IsTruncated").asBoolean()&&(kid.isEmpty()?keys.isEmpty():
            keys.size()==1&&kid.equals(keys.get(0).path("AccessKeyId").asText())),"项目密钥已变化，请先核对");
        if(console)ram.call(GetLoginProfile,"UserName",name);
        resources(l,actions,"program-"+id,name,false);
        actions.add(()->{
            if(console)ram.write(DeleteLoginProfile,"UserName",name);
            if(!kid.isEmpty())ram.write(DeleteAccessKey,"UserName",name,"UserAccessKeyId",kid);
            for(String p:expected){
                var pair=p.split("/",2);
                ram.write(DetachPolicyFromUser,"UserName",name,"PolicyType",pair[0],"PolicyName",pair[1]);
            }
            require(ram.direct(name).isEmpty(),"项目账号仍有授权");
            ram.write(DeleteUser,"UserName",name);
            try{
                ram.call(GetUser,"UserName",name);
                throw TestRam.blocked("项目账号仍可查到");
            }catch(Problem e){
                if(!"GetUser · EntityNotExist.User".equals(e.getMessage()))throw e;
            }
        });
    }

    static void resources(Ledger l,List<Runnable> actions,String target,String name,boolean group){
        var ram=l.test;
        var grants=EcsGroups.latest(l,target);
        if(grants.isEmpty())return;
        String uid=group?ram.call(GetGroup,"GroupName",name).at("/Group/GroupId").asText():
            ram.call(GetUser,"UserName",name).at("/User/UserId").asText();
        var who=new EcsGroups.Subject(name+(group?"@group.":"@")+ram.call(GetAccountAlias).path("AccountAlias").asText()+".onaliyun.com",
            group?"IMSGroup":"IMSUser",uid);
        var expected=new TreeMap<String,Set<String>>();
        grants.forEach((rg,grant)->{
            String policy=grant.path("cloudPolicy").asText();
            if(policy.isEmpty())return;
            require(!uid.isBlank()&&uid.equals(grant.path("uid").asText())&&who.name().equals(grant.path("principal").asText())
                &&policy.equals("safe-lab-rg-"+grant.get("id").asInt()),"资源组绑定已变化");
            expected.put(rg,Set.of("Custom/"+policy));
        });
        require(EcsGroups.bindings(ram,who).equals(expected),"资源组授权已变化，请先核对");
        actions.add(()->{
            expected.forEach((rg,policies)->EcsGroups.bind(ram,who,rg,grants.get(rg).get("cloudPolicy").asText(),false));
            require(EcsGroups.bindings(ram,who).isEmpty(),"资源组授权回收结果不一致");
        });
    }
}

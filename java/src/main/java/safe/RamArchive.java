package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.*;
import java.util.*;
import java.time.Instant;
import java.security.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static safe.Ledger.*;
import static safe.TestRam.Op.*;
import static safe.TestRam.require;

/** A binding follows a RAM user ID. Never persist cloud secrets or turn an imported user into a login. */
final class RamArchive {
    static final String FAMILY="imported";
    final Ledger l;
    final TestRam ram;
    RamArchive(Ledger l){this.l=l;ram=l.test;}

    static String hash(String id){
        try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(id.getBytes(UTF_8)));}
        catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
    static String mask(String id){return id.substring(0,4)+"••••"+id.substring(id.length()-4);}
    List<String> keyIds(String name,ArrayNode display){
        var response=ram.call(ListAccessKeys,"UserName",name);
        var rows=response.at("/AccessKeys/AccessKey");
        require(rows.isArray()&&!response.path("IsTruncated").asBoolean(),"AK 清单不完整");
        var ids=new TreeSet<String>();
        for(var row:rows){
            String id=row.path("AccessKeyId").asText(),status=row.path("Status").asText();
            require(id.length()>8&&!id.contains("*")&&ids.add(id)&&Set.of("Active","Inactive").contains(status),"AK 信息不完整");
            if(display!=null)display.addObject().put("masked",mask(id)).put("status",status)
                .put("created",row.path("CreateDate").asText()).put("fingerprint",hash(id+":"+status));
        }
        return List.copyOf(ids);
    }
    void keys(ObjectNode user){
        var keys=user.putArray("keys");
        keyIds(user.get("name").asText(),keys);
        var fingerprints=new TreeSet<String>();
        for(var key:keys)fingerprints.add(((ObjectNode)key).remove("fingerprint").asText());
        user.put("keySet",hash(String.join(",",fingerprints)));
    }
    Map<String,ObjectNode> imported(){
        var out=new LinkedHashMap<String,ObjectNode>();
        var projects=new HashMap<Integer,String>();
        l.db.query("select root_request,name from permission_projects where root_request is not null and archived_at is null",
            rs->{projects.put(rs.getInt(1),rs.getString(2));});
        l.db.query("select seq,snapshot from java_events where action='archiveRam' and target like ? order by seq",
            rs->{
                var item=l.parse(rs.getString(2)).put("revision",rs.getLong(1));
                int root=item.path("root").asInt();
                if(root>0&&!projects.containsKey(root))return;
                if(root>0)item.put("owner",projects.get(root));
                out.put(item.get("uid").asText(),item);
            },ram.pin+"/%");
        return out;
    }
    Map<String,String> managed(){
        var owners=new HashMap<String,String>();
        l.db.query("""
            select p.external_id,coalesce(m.display_name,s.name,'系统托管') from principals p
            left join members m on m.id=p.member_id left join permission_projects s on s.id=p.scope_id
            where p.cloud_uid=? and p.kind in ('PERSON_CONSOLE','PERSON_API','PROJECT_CONSOLE','PROJECT_API')
            """,rs->{owners.put(rs.getString(1),rs.getString(2));},ram.pin);
        ram.targets(l.db).forEach((id,t)->{
            String uid=t.path("uid").asText();
            if(!uid.isBlank())owners.putIfAbsent(uid,"系统托管");
        });
        l.db.query("select uid from program_secrets",rs->{owners.putIfAbsent(rs.getString(1),"系统托管");});
        return owners;
    }
    void checkUser(String name,String uid){
        require(!name.isBlank()&&!name.equalsIgnoreCase(ram.operator)&&!uid.isBlank(),"控制账号不可归档或变更");
        var current=ram.call(GetUser,"UserName",name).path("User");
        require(name.equals(current.path("UserName").asText())&&uid.equals(current.path("UserId").asText()),"RAM 身份已变化，请刷新核对");
    }
    ObjectNode inventory(String actor){
        allow(l.live()&&actor.equals("cto"));
        ram.verifyOperator();
        var result=l.mapper.createObjectNode();
        var users=result.putArray("users");
        var archived=imported();
        var managed=managed();
        var seen=new HashSet<String>();
        var pages=new HashSet<String>();
        String marker="";
        do{
            require(pages.add(marker),"用户清单分页重复");
            var response=marker.isEmpty()?ram.call(ListUsers,"MaxItems","1000"):ram.call(ListUsers,"MaxItems","1000","Marker",marker);
            var rows=response.at("/Users/User");
            require(rows.isArray()&&response.hasNonNull("IsTruncated"),"RAM 用户清单不完整");
            for(var row:rows){
                String name=row.path("UserName").asText(),uid=row.path("UserId").asText();
                require(!name.isBlank()&&!uid.isBlank()&&seen.add(uid),"RAM 身份信息不完整，请刷新");
                var item=users.addObject().put("uid",uid).put("name",name).put("display",row.path("DisplayName").asText());
                if(name.equalsIgnoreCase(ram.operator))item.put("owner","系统控制账号").put("protected",true);
                else if(managed.containsKey(uid))item.put("owner",managed.get(uid)).put("managed",true);
                else if(archived.containsKey(uid)){
                    var old=archived.get(uid);
                    item.put("owner",old.get("owner").asText()).put("imported",true).put("root",old.path("root").asInt());
                    if(!name.equals(old.get("name").asText()))item.put("warning","账号已更名，请核对");
                }
                try{keys(item);}catch(Problem e){item.remove("keys");item.put("warning","AK 未完整读取");}
            }
            if(!response.path("IsTruncated").asBoolean())break;
            marker=response.path("Marker").asText();require(!marker.isBlank(),"用户清单缺少下一页标记");
        }while(true);
        return result.put("at",time());
    }
    void bind(String actor,ObjectNode data,String proof){
        allow(l.live()&&actor.equals("cto"));
        fields(data,"name uid keySet member root");
        l.recheck(actor,proof);
        String uid=text(data,"uid",80),name=text(data,"name",64);
        ram.verifyOperator();
        checkUser(name,uid);
        require(!managed().containsKey(uid)&&!imported().containsKey(uid),"该账号已有归属，请刷新");
        var item=l.mapper.createObjectNode().put("name",name).put("uid",uid).put("at",time()).put("by",actor);
        keys(item);
        require(item.path("keySet").equals(data.path("keySet")),"AK 名单已变化，请重新核对");
        check(data.has("member")!=data.has("root"));
        if(data.has("member")){
            String member=text(data,"member",64);
            check(PEOPLE.contains(member));
            current(l.db.queryForObject("select count(*) from members where login=? and enabled=1",Integer.class,member)==1);
            item.put("member",member).put("owner",NAMES.get(member));
        }else{
            check(data.path("root").isInt()&&data.get("root").asInt()>0);
            int root=data.get("root").asInt();
            var team=l.latest(root);
            allow(!team.path("personal").asBoolean());
            current(l.db.queryForObject("select count(*) from permission_projects where root_request=? and archived_at is null",Integer.class,root)==1);
            item.put("root",root).put("owner",team.get("name").asText());
        }
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,"archiveRam",ram.pin+"/"+uid,Instant.now().toString(),item.toString());
    }
    boolean canApply(ObjectNode item,String actor){
        if(!PEOPLE.contains(actor))return false;
        if(item.has("member"))return actor.equals(item.get("member").asText());
        var group=l.latest(item.get("root").asInt());
        return Teams.owners(l,group).contains(DeliveryGroups.account(actor));
    }
    void workspace(Map<String,Object> result,String actor,Set<Integer> visible){
        boolean cto=actor.equals("cto");
        result.put("archivedRam",imported().values().stream()
            .filter(x->cto||actor.equals(x.path("member").asText())||visible.contains(x.path("root").asInt()))
            .map(x->x.put("canApply",canApply(x,actor))).toList());
        result.put("importedChanges",l.list(FAMILY).stream().filter(r->cto||actor.equals(r.path("applicant").asText())).toList());
    }
    ObjectNode account(String uid,String actor,boolean write){
        var item=imported().get(uid);
        allow(item!=null);
        boolean member=item.has("root")&&l.owns(l.latest(item.get("root").asInt()),PEOPLE.indexOf(actor));
        allow(write?canApply(item,actor):actor.equals("cto")||member||actor.equals(item.path("member").asText()));
        require(!managed().containsKey(uid),"身份已转为系统托管，请刷新");
        ram.verifyOperator();
        checkUser(item.get("name").asText(),uid);
        keys(item);
        return item;
    }
    ObjectNode details(String actor,String uid){
        allow(l.live()&&(actor.equals("cto")||PEOPLE.contains(actor)));
        return readPermissions(account(uid,actor,false));
    }
    ObjectNode readPermissions(ObjectNode item){
        var audit=new RamAudit(l);
        var result=audit.inspectUser(item.get("name").asText());
        for(var src:result.path("sources")){
            ((ObjectNode)src).put("membership","normal");
            for(var p:src.path("policies"))((ObjectNode)p).put("status",p.has("document")?"cloud":"unknown");
        }
        result.set("account",item);
        return result.put("stamp",stamp(item,result.at("/sources/0/policies")));
    }
    static String stamp(ObjectNode item,JsonNode policies){
        var versions=new TreeMap<String,String>();
        for(var p:policies)versions.put(p.get("key").asText(),p.path("version").asText());
        return hash(item.get("revision").asText()+"|"+item.get("keySet").asText()+"|"+versions);
    }
    ObjectNode snapshot(String actor,String uid,String stamp){
        var item=account(uid,actor,true);
        var audit=new RamAudit(l);
        audit.inspect("",item.get("name").asText(),true,true);
        require(audit.warnings.isEmpty(),"无法完整读取直接授权，请重试");
        var policies=audit.sources.get(0).get("policies");
        for(var p:policies)((ObjectNode)p).put("status","cloud");
        require(stamp.equals(stamp(item,policies)),"账号、AK 或授权已变更，请重新核对后申请");
        item.set("policies",policies);
        return item;
    }
    void draft(ObjectNode data,ObjectNode row,boolean approve){
        var remove=strings(data.path("remove"));
        var before=strings(row.get("before"));
        check(before.containsAll(remove));
        PolicyDraft.save(data,row,approve,true);
        require(!remove.isEmpty()||!data.at("/document/Statement").isEmpty(),"请选择移除的策略或添加权限");
        var policies=strings(data.path("policies"));
        if(!policies.isEmpty())ram.validateConsole(policies);
        row.set(approve?"remove":"requestedRemove",data.get("remove"));
        row.set(approve?"policies":"requestedPolicies",data.get("policies"));
    }
    void request(String actor,ObjectNode data,ObjectNode row){
        allow(l.live()&&PEOPLE.contains(actor));
        fields(data,"uid stamp document policies guards remove reason");
        String uid=text(data,"uid",80),stamp=text(data,"stamp",64);
        for(var x:l.list(FAMILY))if(uid.equals(x.path("uid").asText()))
            require(!"待审批".equals(x.path("status").asText()),"此账号已有待审批申请");
        var item=snapshot(actor,uid,stamp);
        row.put("applicant",actor).put("uid",uid).put("stamp",stamp).put("reason",text(data,"reason",500))
            .put("name",item.get("name").asText()).put("assignedTo",item.get("owner").asText());
        if(item.has("root"))row.set("root",item.get("root"));
        row.set("keys",item.get("keys"));
        row.set("original",item.get("policies"));
        var before=row.putArray("before");
        item.get("policies").forEach(p->before.add(p.get("key").asText()));
        draft(data,row,false);
    }
    void planRemoval(ObjectNode item,List<Runnable> actions){
        String uid=item.get("uid").asText(),name=item.get("name").asText();
        require(!managed().containsKey(uid),"归档账号同时存在托管记录，请核对");
        checkUser(name,uid);
        var keys=keyIds(name,null);
        var direct=ram.direct(name);
        var groups=ram.names(ListGroupsForUser,"UserName",name,"Groups","Group");
        String alias=ram.call(GetAccountAlias).path("AccountAlias").asText();
        require(!alias.isBlank(),"未取得云账号别名");
        var subject=new EcsGroups.Subject(name+"@"+alias+".onaliyun.com","IMSUser",uid);
        var bindings=EcsGroups.bindings(ram,subject);
        boolean hasLogin;
        try{
            ram.call(GetLoginProfile,"UserName",name);
            hasLogin=true;
        }catch(Problem e){
            if(!e.getMessage().matches("GetLoginProfile · EntityNotExist\\.(User\\.)?LoginProfile"))throw e;
            hasLogin=false;
        }
        boolean console=hasLogin;
        actions.add(()->{
            checkUser(name,uid);
            if(console)ram.write(DeleteLoginProfile,"UserName",name);
            for(String id:keys)ram.write(DeleteAccessKey,"UserName",name,"UserAccessKeyId",id);
            for(String group:groups)ram.write(RemoveUserFromGroup,"GroupName",group,"UserName",name);
            bindings.forEach((rg,policies)->policies.forEach(key->{
                var pair=key.split("/",2);
                ram.write(DetachPolicy,"ResourceGroupId",rg,"PrincipalName",subject.name(),"PrincipalType",subject.type(),
                    "PolicyType",pair[0],"PolicyName",pair[1]);
            }));
            for(String key:direct)detach(name,key);
            require(ram.direct(name).isEmpty()&&EcsGroups.bindings(ram,subject).isEmpty()&&keyIds(name,null).isEmpty(),
                "归档账号仍有授权或 AK");
            ram.write(DeleteUser,"UserName",name);
            try{
                ram.call(GetUser,"UserName",name);
                throw TestRam.blocked("归档账号仍可查到");
            }catch(Problem e){
                if(!"GetUser · EntityNotExist.User".equals(e.getMessage()))throw e;
            }
        });
    }
    void detach(String name,String key){
        String[] pair=key.split("/",2);
        ram.write(DetachPolicyFromUser,"UserName",name,"PolicyType",pair[0],"PolicyName",pair[1]);
    }
    void apply(ObjectNode row){
        var item=snapshot(row.get("applicant").asText(),row.get("uid").asText(),row.get("stamp").asText());
        String name=item.get("name").asText();
        current(name.equals(row.get("name").asText()));
        var expected=new TreeSet<>(strings(row.get("before")));
        current(expected.equals(ram.direct(name)));
        var remove=strings(row.get("remove"));
        check(expected.containsAll(remove));
        var doc=row.get("approvedDocument");
        OssGuard.apply(ram,name,row);
        if(!doc.path("Statement").isEmpty()){
            String policy="safe-lab-json-"+row.get("id").asInt();
            ram.write(CreatePolicy,"PolicyName",policy,"PolicyDocument",doc.toString());
            ram.write(AttachPolicyToUser,"UserName",name,"PolicyType","Custom","PolicyName",policy);
            expected.add("Custom/"+policy);
        }
        for(String key:remove){
            detach(name,key);
            expected.remove(key);
        }
        require(expected.equals(ram.direct(name)),"归档账号直接授权回读不一致");
        row.set("bindings",l.mapper.valueToTree(expected));
    }
}

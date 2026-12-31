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
    final CompanyRam company;
    RamArchive(Ledger l){this(l,null);}
    RamArchive(Ledger l,CompanyRam company){this.l=l;this.company=company;ram=l.test;}
    JsonNode read(TestRam.Op op,String... args){
        return company==null?ram.call(op,args):company.call(op,args);
    }
    void identify(){
        if(company==null)ram.verifyOperator();else company.identify();
    }
    boolean protectedOperator(String name){
        return company==null?ram.protectedOperator(name):name.equalsIgnoreCase(company.operator());
    }
    String namespace(){return company==null?ram.pin:"company/"+company.pin();}

    static String hash(String id){
        try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(id.getBytes(UTF_8)));}
        catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
    static String mask(String id){return id.substring(0,4)+"••••"+id.substring(id.length()-4);}
    JsonNode cloudKeys(String name){
        var response=read(ListAccessKeys,"UserName",name);
        var rows=response.at("/AccessKeys/AccessKey");
        require(rows.isArray()&&!response.path("IsTruncated").asBoolean(),"AK 清单不完整");
        var ids=new TreeSet<String>();
        for(var row:rows){
            String id=row.path("AccessKeyId").asText(),status=row.path("Status").asText();
            require(id.length()>8&&!id.contains("*")&&ids.add(id)&&Set.of("Active","Inactive").contains(status),"AK 信息不完整");
        }
        return rows;
    }
    List<String> keyIds(String name,ArrayNode display){
        var ids=new TreeSet<String>();
        for(var row:cloudKeys(name)){
            String id=row.get("AccessKeyId").asText(),status=row.get("Status").asText();
            ids.add(id);
            if(display!=null)display.addObject().put("masked",mask(id)).put("status",status)
                .put("created",row.path("CreateDate").asText()).put("fingerprint",hash(id+":"+status));
        }
        return List.copyOf(ids);
    }
    List<String> keys(ObjectNode user){
        var keys=user.putArray("keys");
        var ids=keyIds(user.get("name").asText(),keys);
        var fingerprints=new TreeSet<String>();
        // Keep retired keys in the cloud comparison, but not in the bound account's cards.
        for(var it=keys.iterator();it.hasNext();){
            String fingerprint=((ObjectNode)it.next()).remove("fingerprint").asText();
            fingerprints.add(fingerprint);
            if(fingerprint.equals(user.path("retiredFingerprint").asText()))it.remove();
        }
        user.put("keySet",hash(String.join(",",fingerprints)));
        return ids;
    }
    Map<String,ObjectNode> imported(){
        var out=new LinkedHashMap<String,ObjectNode>();
        var projects=new HashMap<Integer,String>();
        l.db.query("select root_request,name from permission_projects where root_request is not null and archived_at is null",
            rs->{projects.put(rs.getInt(1),rs.getString(2));});
        l.db.query("select seq,snapshot,action from java_events where action in ('archiveRam','unbindRam') and target like ? order by seq",
            rs->{
                var item=l.parse(rs.getString(2)).put("revision",rs.getLong(1));
                if("unbindRam".equals(rs.getString(3))){out.remove(item.path("uid").asText());return;}
                int root=item.path("root").asInt();
                if(root>0&&!projects.containsKey(root))return;
                if(root>0)item.put("owner",projects.get(root));
                out.put(item.get("uid").asText(),item);
            },namespace()+"/%");
        return out;
    }
    Map<String,String> managed(){
        if(company!=null)return Map.of();
        var owners=new HashMap<String,String>();
        l.db.query("""
            select p.external_id,coalesce(m.display_name,s.name,'系统托管') from principals p
            left join members m on m.id=p.member_id left join permission_projects s on s.id=p.scope_id
            where p.cloud_uid=? and p.disabled_at is null and p.kind in ('PERSON_CONSOLE','PERSON_API','PROJECT_CONSOLE','PROJECT_API')
            """,rs->{owners.put(rs.getString(1),rs.getString(2));},ram.pin);
        ram.targets(l.db).forEach((id,t)->{
            String uid=t.path("uid").asText();
            if(!uid.isBlank())owners.putIfAbsent(uid,"系统托管");
        });
        l.db.query("select uid from program_secrets where state<>'Deleted'",rs->{owners.putIfAbsent(rs.getString(1),"系统托管");});
        return owners;
    }
    void checkUser(String name,String uid){
        require(!protectedOperator(name),"连接账号不可归档或变更");
        verifyIdentity(name,uid);
    }
    private void verifyIdentity(String name,String uid){
        check(!name.isBlank()&&!uid.isBlank());
        var current=read(GetUser,"UserName",name).path("User");
        require(name.equals(current.path("UserName").asText())&&uid.equals(current.path("UserId").asText()),"RAM 身份已变化，请刷新核对");
    }
    void previewKeys(ObjectNode item){
        try{keys(item);}
        catch(Problem e){
            item.remove(List.of("keys","keySet"));
            item.put("warning","AK 未完整读取");
        }
    }
    ObjectNode preview(String actor,String uid,String name){
        allow(l.live()&&actor.equals("cto"));
        identify();
        verifyIdentity(name,uid);
        var item=l.mapper.createObjectNode().put("uid",uid).put("name",name);
        if(company!=null)item.put("company",true);
        previewKeys(item);
        return readPermissions(item);
    }
    ObjectNode inventory(String actor){
        allow(l.live()&&actor.equals("cto"));
        identify();
        var result=l.mapper.createObjectNode().put("company",company!=null);
        var users=result.putArray("users");
        var archived=imported();
        var managed=managed();
        var types=new HashMap<String,String>();
        // A stored credential belongs to the account. A masked suffix cannot identify a particular AK.
        var stored=new HashSet<String>();
        if(company==null)stored.addAll(l.db.queryForList("""
            select p.external_id from principals p join credentials c on c.principal_id=p.id
            where p.cloud_uid=? and p.disabled_at is null and c.kind='AK' and c.revoked_at is null
            union select uid from bound_credentials
            """,String.class,ram.pin));
        if(company==null)l.db.query("""
            select external_id,kind from principals where cloud_uid=? and disabled_at is null
            and kind in ('PERSON_CONSOLE','PERSON_API','PROJECT_CONSOLE','PROJECT_API')
            """,rs->{
                String kind=rs.getString(2);
                types.put(rs.getString(1),(kind.startsWith("PERSON")?"member":"project")+(kind.endsWith("API")?"Ak":"Ram"));
            },ram.pin);
        var seen=new HashSet<String>();
        var pages=new HashSet<String>();
        String marker="";
        do{
            require(pages.add(marker),"用户清单分页重复");
            var response=marker.isEmpty()?read(ListUsers,"MaxItems","1000"):read(ListUsers,"MaxItems","1000","Marker",marker);
            var rows=response.at("/Users/User");
            require(rows.isArray()&&response.hasNonNull("IsTruncated"),"RAM 用户清单不完整");
            for(var row:rows){
                String name=row.path("UserName").asText(),uid=row.path("UserId").asText();
                require(!name.isBlank()&&!uid.isBlank()&&seen.add(uid),"RAM 身份信息不完整，请刷新");
                var item=users.addObject().put("uid",uid).put("name",name).put("display",row.path("DisplayName").asText());
                if(company!=null)item.put("company",true);
                if(protectedOperator(name))item.put("owner",company==null?"系统控制账号":"公司查询账号").put("protected",true);
                else if(managed.containsKey(uid)){
                    item.put("owner",managed.get(uid)).put("managed",true);
                    if(types.containsKey(uid))item.put("usage",types.get(uid));
                }
                else if(archived.containsKey(uid)){
                    var old=archived.get(uid);
                    if(old.has("usage"))item.set("usage",old.get("usage"));
                    item.put("owner",old.get("owner").asText()).put("imported",true).put("root",old.path("root").asInt());
                    if(!name.equals(old.get("name").asText()))item.put("warning","账号已更名，请核对");
                }
                if(company==null&&!item.path("protected").asBoolean())
                    item.put("accountHasStoredAk",BoundCredentials.ak(item)&&stored.contains(uid));
                previewKeys(item);
            }
            if(!response.path("IsTruncated").asBoolean())break;
            marker=response.path("Marker").asText();require(!marker.isBlank(),"用户清单缺少下一页标记");
        }while(true);
        return result.put("at",time());
    }
    void bind(String actor,ObjectNode data,String proof){
        allow(l.live()&&actor.equals("cto"));
        fields(data,"name uid keySet member root usage");
        l.recheck(actor,proof);
        String uid=text(data,"uid",80),name=text(data,"name",64);
        identify();
        checkUser(name,uid);
        require(!managed().containsKey(uid)&&!imported().containsKey(uid),"该账号已有归属，请刷新");
        var item=l.mapper.createObjectNode().put("name",name).put("uid",uid).put("at",time()).put("by",actor);
        if(company!=null)item.put("company",true);
        keys(item);
        loginState(item);
        require(item.path("keySet").equals(data.path("keySet")),"AK 名单已变化，请重新核对");
        check(data.has("member")!=data.has("root"));
        item.put("ownershipOnly",true);
        if(data.has("usage")){
            String usage=text(data,"usage",24);
            check((data.has("member")?Set.of("memberRam","memberAk"):Set.of("projectRam","projectAk")).contains(usage));
            require(!usage.endsWith("Ak")||!item.path("keys").isEmpty(),"该 RAM 用户名下没有 AK");
            item.put("usage",usage);
        }
        if(data.has("member")){
            String member=text(data,"member",64);
            check(!Set.of("ceo","cto").contains(member));
            current(l.db.queryForObject("select count(*) from members where login=? and enabled=1",Integer.class,member)==1);
            item.put("member",member).put("owner",l.db.queryForObject("select display_name from members where login=?",String.class,member));
        }else{
            check(data.path("root").isInt()&&data.get("root").asInt()>0);
            int root=data.get("root").asInt();
            var team=l.latest(root);
            allow(!team.path("personal").asBoolean());
            current(l.db.queryForObject("select count(*) from permission_projects where root_request=? and archived_at is null",Integer.class,root)==1);
            item.put("root",root).put("owner",team.get("name").asText());
        }
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,"archiveRam",namespace()+"/"+uid,Instant.now().toString(),item.toString());
        if(company==null&&!ram.corporate&&org.springframework.transaction.support.TransactionSynchronizationManager.isSynchronizationActive())
            org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(
                new org.springframework.transaction.support.TransactionSynchronization(){
                    @Override public void afterCommit(){l.accountAlerts.afterRegistration();}
                });
    }
    boolean canApply(ObjectNode item,String actor){
        if("cto".equals(actor))return true;
        if(!PEOPLE.contains(actor))return false;
        if(item.has("member"))return actor.equals(item.get("member").asText());
        var group=l.latest(item.get("root").asInt());
        return Teams.owners(l,group).contains(DeliveryGroups.account(actor));
    }
    void workspace(Map<String,Object> result,String actor,Set<Integer> visible){
        boolean cto=actor.equals("cto");
        var items=new ArrayList<>(imported().values());
        if(l.company!=null&&l.company.pin()!=null)items.addAll(new RamArchive(l,l.company).imported().values());
        result.put("archivedRam",items.stream()
            .filter(x->cto||actor.equals(x.path("member").asText())||visible.contains(x.path("root").asInt()))
            .map(x->{
                if(!l.test.corporate&&!x.path("company").asBoolean())l.descriptions.attach(x,"uid-"+x.path("uid").asText());
                return x.put("canApply",!x.path("company").asBoolean()&&canApply(x,actor));
            }).toList());
        result.put("importedChanges",l.list(FAMILY).stream().filter(r->cto||actor.equals(r.path("applicant").asText())).toList());
    }
    ObjectNode account(String uid,String actor,boolean write){
        var item=verifiedAccount(uid,actor,write);
        keys(item);
        return item;
    }
    ObjectNode verifiedAccount(String uid,String actor,boolean write){
        allow(!write||company==null);
        if(company!=null)company.identify();
        var item=imported().get(uid);
        allow(item!=null);
        boolean member=item.has("root")&&l.owns(l.latest(item.get("root").asInt()),PEOPLE.indexOf(actor));
        allow(write?canApply(item,actor):actor.equals("cto")||member||actor.equals(item.path("member").asText()));
        require(!managed().containsKey(uid),"身份已转为系统托管，请刷新");
        identify();
        checkUser(item.get("name").asText(),uid);
        return item;
    }
    void loginState(ObjectNode item){
        try{
            read(GetLoginProfile,"UserName",item.get("name").asText());
            item.put("consoleEnabled",true);
        }catch(Problem e){
            item.remove("consoleEnabled");
            if(e.getMessage().endsWith(".LoginProfile"))item.put("consoleEnabled",false);
        }
    }
    ObjectNode details(String actor,String uid){
        allow(l.live()&&(actor.equals("cto")||PEOPLE.contains(actor)));
        var item=account(uid,actor,false);
        loginState(item);
        var result=readPermissions(item,actor);
        if(company==null)BoundCredentials.describe(l,actor,item,result);
        return result;
    }
    ObjectNode readPermissions(ObjectNode item){return readPermissions(item,null);}
    ObjectNode readPermissions(ObjectNode item,String actor){
        var audit=new RamAudit(l,company);
        var result=audit.inspectUser(item.get("name").asText());
        if(actor!=null)audit.labelLinked(actor);
        for(var src:result.path("sources")){
            ((ObjectNode)src).put("membership","normal");
            for(var p:src.path("policies"))((ObjectNode)p).put("status",p.has("document")?"cloud":"unknown");
        }
        result.set("account",item);
        if(item.has("member")){
            if(!item.path("keys").isEmpty()){
                if(!item.has("consoleEnabled"))result.withArray("warnings").add("未核实控制台登录状态");
                if(item.path("consoleEnabled").asBoolean())result.withArray("issues").add("个人身份同时具有控制台登录和 AK");
            }
            RamAudit.personalFindings(result);
        }
        // A read-only inventory preview has no binding revision and cannot supply a change stamp.
        if(item.has("revision"))result.put("stamp",stamp(item,result.at("/sources/0/policies")));
        return result;
    }
    static String stamp(ObjectNode item,JsonNode policies){
        var versions=new TreeMap<String,String>();
        for(var p:policies)versions.put(p.get("key").asText(),p.path("version").asText());
        return hash(item.get("revision").asText()+"|"+item.get("keySet").asText()+"|"+versions);
    }
    ObjectNode snapshot(String actor,String uid,String stamp){
        if(uid.startsWith("group:")){
            var report=CloudTeams.details(l,actor,uid,true);
            require(report.path("warnings").isEmpty()&&stamp.equals(report.path("stamp").asText()),
                "云组、成员或授权有变化，请重新核对后申请");
            var group=(ObjectNode)report.get("account");
            group.set("policies",report.at("/sources/0/policies"));
            return group;
        }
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
        if(row.path("linkedGroup").asBoolean())
            require(data.path("guards").isEmpty(),"云组仅变更 RAM 策略，请勿同时修改 OSS 桶配置");
        PolicyDraft.save(data,row,approve,true);
        if(row.has("root"))InstanceTags.validate(l,l.latest(row.get("root").asInt()),row,approve);
        require(!remove.isEmpty()||!data.at("/document/Statement").isEmpty(),"请选择移除的策略或添加权限");
        var policies=strings(data.path("policies"));
        if(!policies.isEmpty())ram.validateConsole(policies);
        row.set(approve?"remove":"requestedRemove",data.get("remove"));
        row.set(approve?"policies":"requestedPolicies",data.get("policies"));
    }
    void request(String actor,ObjectNode data,ObjectNode row){
        allow(l.live()&&(PEOPLE.contains(actor)||"cto".equals(actor)));
        fields(data,"uid stamp document policies guards remove reason");
        String uid=text(data,"uid",80),stamp=text(data,"stamp",64);
        for(var x:l.list(FAMILY))if(uid.equals(x.path("uid").asText()))
            require(!"待审批".equals(x.path("status").asText()),"此账号已有待审批申请");
        var item=snapshot(actor,uid,stamp);
        row.put("applicant",actor).put("uid",uid).put("stamp",stamp).put("reason",text(data,"reason",500))
            .put("name",item.get("name").asText()).put("assignedTo",item.get("owner").asText());
        if(item.has("root"))row.set("root",item.get("root"));
        if(uid.startsWith("group:"))row.put("linkedGroup",true).put("usage",item.path("usage").asText());
        else row.set("keys",item.get("keys"));
        row.set("original",item.get("policies"));
        var before=row.putArray("before");
        item.get("policies").forEach(p->before.add(p.get("key").asText()));
        draft(data,row,false);
    }
    void planRemoval(ObjectNode item,List<Runnable> actions){
        planRemoval(item,actions,item.path("keySet").asText(null));
    }
    void planRemoval(ObjectNode item,List<Runnable> actions,String expected){
        allow(company==null&&!item.path("company").asBoolean());
        String uid=item.get("uid").asText(),name=item.get("name").asText();
        require(!managed().containsKey(uid),"归档账号同时存在托管记录，请核对");
        planUser(name,uid,actions,expected);
    }
    void planUser(String name,String uid,List<Runnable> actions){
        planUser(name,uid,actions,null);
    }
    private List<String> removalKeys(String name,String expected){
        if(expected==null)return keyIds(name,null);
        var snapshot=l.mapper.createObjectNode().put("name",name);
        var ids=keys(snapshot);
        require(expected.equals(snapshot.get("keySet").asText()),"AK 清单或启停状态已变化，请重新核对");
        return ids;
    }
    void planUser(String name,String uid,List<Runnable> actions,String expected){
        allow(company==null);
        checkUser(name,uid);
        var keys=removalKeys(name,expected);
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
            require(keys.equals(removalKeys(name,expected)),"密钥清单已变化");
            if(console)ram.write(DeleteLoginProfile,"UserName",name);
            for(String id:keys)ram.write(DeleteAccessKey,"UserName",name,"UserAccessKeyId",id);
            var remaining=ram.names(ListGroupsForUser,"UserName",name,"Groups","Group");
            require(groups.containsAll(remaining),"用户组成员关系已变化");
            for(String group:remaining)ram.write(RemoveUserFromGroup,"GroupName",group,"UserName",name);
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
    void verifyGroup(ObjectNode row,ObjectNode original,Set<String> expected,Map<String,JsonNode> planned){
        var report=CloudTeams.details(l,row.get("applicant").asText(),row.get("uid").asText(),true);
        require(report.path("warnings").isEmpty()&&original.get("memberStamp").equals(report.at("/account/memberStamp")),
            "云组或成员已变化，已停止变更");
        var remaining=new TreeSet<>(expected);
        var previous=new HashMap<String,JsonNode>();
        for(var policy:original.get("policies"))previous.put(policy.get("key").asText(),policy);
        for(var policy:report.at("/sources/0/policies")){
            String key=policy.get("key").asText();
            require(remaining.remove(key)&&policy.has("document")&&(planned.containsKey(key)?
                RamAudit.equivalent(planned.get(key),policy.get("document")):policy.equals(previous.get(key))),
                "云组授权或策略正文与审批不一致，已停止变更");
        }
        require(remaining.isEmpty(),"云组授权回读缺失，已停止变更");
    }
    // Read only. A failed RPC can still have changed the cloud, including after this observation.
    void recordGroupFailure(ObjectNode row){
        String name=row.get("name").asText(),uid=row.get("uid").asText().substring("group:".length());
        CloudTeams.verify(ram,name,uid);
        var before=new TreeSet<>(strings(row.get("before")));
        var now=new TreeSet<>(ram.names(ListPoliciesForGroup,"GroupName",name,"Policies","Policy"));
        CloudTeams.verify(ram,name,uid);
        var added=new TreeSet<>(now);
        added.removeAll(before);
        before.removeAll(now);
        ram.writeStep("云组失败后回读",name,"相对审批前新增 "+added+"，缺少 "+before);
    }
    void apply(ObjectNode row){
        allow(company==null&&!row.path("company").asBoolean());
        var item=snapshot(row.get("applicant").asText(),row.get("uid").asText(),row.get("stamp").asText());
        String name=item.get("name").asText();
        current(name.equals(row.get("name").asText()));
        var expected=new TreeSet<>(strings(row.get("before")));
        boolean group=row.path("linkedGroup").asBoolean();
        current(group==row.path("uid").asText().startsWith("group:"));
        String target=group?"GroupName":"UserName";
        current(expected.equals(group?ram.names(ListPoliciesForGroup,target,name,"Policies","Policy"):ram.direct(name)));
        var remove=strings(row.get("remove"));
        check(expected.containsAll(remove));
        var doc=row.get("approvedDocument");
        if(!group)OssGuard.apply(ram,name,row);
        var planned=PolicyDraft.named("safe-lab-json-"+row.get("id").asInt(),doc);
        ram.createPolicies(planned);
        if(group)snapshot(row.get("applicant").asText(),row.get("uid").asText(),row.get("stamp").asText());
        for(String key:PolicyDraft.attachmentOrder(planned)){
            ram.write(group?AttachPolicyToGroup:AttachPolicyToUser,target,name,"PolicyType","Custom","PolicyName",key.substring(7));
            expected.add(key);
        }
        if(group&&!planned.isEmpty()&&!remove.isEmpty())verifyGroup(row,item,expected,planned);
        for(String key:remove){
            if(group){
                var pair=key.split("/",2);
                ram.write(DetachPolicyFromGroup,target,name,"PolicyType",pair[0],"PolicyName",pair[1]);
            }else detach(name,key);
            expected.remove(key);
        }
        if(group)verifyGroup(row,item,expected,planned);
        else require(expected.equals(ram.direct(name)),"授权回读不一致");
        row.set("bindings",l.mapper.valueToTree(expected));
    }
}

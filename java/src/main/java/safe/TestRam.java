package safe;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.net.*;
import java.net.http.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import static java.nio.charset.StandardCharsets.UTF_8;
import static safe.Ledger.*;

@Component
class TestRam {
    enum Op {
        ListGroups,UpdateGroup,ListUsers,ListPolicies,GetPolicy,GetPolicyVersion,DeleteLoginProfile,DeleteGroup,DeleteRole,
        DescribeInstanceRamRole,AttachInstanceRamRole,DetachInstanceRamRole,DeletePolicy,
        UpdateUser,CreateAccessKey,UpdateAccessKey,DeleteAccessKey,ListAccessKeys,DescribeInstances,DescribeMetricList,LookupEvents,GetAccessKeyLastUsedInfo,GetAccessKeyLastUsed,SearchResources,DescribeInstanceBill,
        DescribeRegions,DescribeDisks,DescribeSnapshots,DescribeImages,DescribeSecurityGroups,DescribeSecurityGroupAttribute,DescribeInstanceTypes,DescribeVpcs,
        ListResourceGroups,ListPolicyAttachments,AttachPolicy,DetachPolicy,GetGroup,GetRole,
        CreatePolicyVersion,DetachPolicyFromRole,GetLoginProfile,CreateLoginProfile,GetAccountAlias,GetCallerIdentity,AssumeRole,CreateRole,AttachPolicyToRole,ListPoliciesForRole,GetUser,ListPoliciesForUser,ListGroupsForUser,CreateUser,DeleteUser,
        AttachPolicyToUser,DetachPolicyFromUser,CreateGroup,ListUsersForGroup,AddUserToGroup,
        RemoveUserFromGroup,ListPoliciesForGroup,CreatePolicy,AttachPolicyToGroup,DetachPolicyFromGroup
    }
    static final Set<String> SYSTEM=Set.of("AliyunOSSReadOnlyAccess","AliyunECSReadOnlyAccess");
    static final List<String> IDS=new java.util.concurrent.CopyOnWriteArrayList<>(List.of("ram-lin-xiao","ram-zhao-yu","ram-zhou-ming","ram-xiaoyang","ram-lihong"));
    final boolean enabled;
    final Path home;
    final boolean corporate;
    private String instanceRole;
    private com.aliyun.credentials.Client roleProvider;
    private volatile String verifiedKey;
    static final class Session {
        final String id,secret,token;
        private Session(String id,String secret,String token){this.id=id;this.secret=secret;this.token=token;}
        static Session temporary(String id,String secret,String token){
            require(id!=null&&!id.isBlank()&&secret!=null&&!secret.isBlank()&&
                token!=null&&!token.isBlank(),"实例角色临时凭据不完整");
            return new Session(id,secret,token);
        }
    }
    static String rolePrincipal(JsonNode identity,String pin,String role){
        String uid=identity.path("AccountId").asText();
        String base="acs:ram::"+uid+":";
        String[] parts=identity.path("Arn").asText().split("/",-1);
        require(uid.matches("[0-9]+")&&RamArchive.hash(uid).equals(pin)&&
            "AssumedRoleUser".equals(identity.path("IdentityType").asText())&&
            parts.length==3&&parts[0].equals(base+"assumed-role")&&
            parts[1].equalsIgnoreCase(role)&&!parts[2].isBlank(),"公司云账号或实例角色不匹配");
        return base+"role/"+parts[1].toLowerCase(Locale.ROOT);
    }
    Session session(){
        if(!corporate){
            require(enabled&&key!=null&&secret!=null,"未连接测试控制用户。请先核对测试环境配置。");
            return new Session(key,new String(secret),null);
        }
        return roleSession(false);
    }
    private synchronized Session roleSession(boolean verify){
        require(roleProvider!=null,"请配置公司 ECS 实例角色");
        try{
            var c=roleProvider.getCredential();
            var s=Session.temporary(c.getAccessKeyId(),c.getAccessKeySecret(),c.getSecurityToken());
            // Check each renewed session before using that same snapshot for any cloud operation.
            if(verify||!s.id.equals(verifiedKey)){
                operatorArn=rolePrincipal(rpc(s,Op.GetCallerIdentity),pin,instanceRole);
                verifiedKey=s.id;
                operator="role/"+instanceRole;
            }
            return s;
        }catch(Exception e){
            verifiedKey=null;
            operator=null;
            operatorArn=null;
            if(e instanceof Problem p)throw p;
            throw blocked("公司实例角色暂不可用");
        }
    }
    @org.springframework.scheduling.annotation.Scheduled(initialDelay=1000,fixedDelay=60000)
    void refreshRole(){
        if(roleProvider!=null)try{roleSession(false);}catch(Problem ignored){/* status reports disconnected */}
    }
    String accountId(){
        String arn=operatorArn;
        require(arn!=null&&arn.matches("acs:ram::[0-9]+:(user|role)/[^/]+"),"控制身份未核验，请检查云连接");
        return arn.split(":")[3];
    }
    String accountArn(){return "acs:ram::"+accountId();}
    private String extraTestName,extraTestPin;
    boolean protectedOperator(String name){
        return name.equalsIgnoreCase(operator)||(!corporate&&
            (name.equalsIgnoreCase("ceshi")||name.equalsIgnoreCase(extraTestName)));
    }
    String confirmation(){return corporate?"company-ram":"test-ram";}
    final ObjectMapper json;
    final HttpClient http=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(6)).build();
    String key;
    char[] secret;
    volatile String operator;
    volatile String operatorArn;
    String pin;
    boolean writing;
    private volatile Thread receiptOwner;
    final List<String> receipts=new ArrayList<>();
    TestRam(ObjectMapper json,@Value("${safe.sandbox:false}") boolean enabled,
            @Value("${safe.home}") String folder,@Value("${server.port}") int port,
            @Value("${safe.prompt:false}") boolean prompt) throws Exception {
        this.enabled=enabled;
        this.json=json;
        home=Path.of(folder);
        corporate=home.equals(Path.of("/var/lib/safe-live/company"));
        if(corporate&&(!enabled||prompt))throw new IllegalStateException("公司模式必须使用受控连接");
        if(!enabled){
            if(port==18780||home.getFileName().toString().equals("ram-test"))throw new IllegalStateException("测试目录只能用于测试模式");
            return;
        }
        if(!(port==18780&&home.getFileName().toString().equals("ram-test")) &&
           !(port==18783&&(corporate||home.equals(Path.of("/var/lib/safe-live")))&&Boolean.getBoolean("safe.operatorSocket")))
            throw new IllegalStateException("测试环境必须使用独立端口及目录");
        if(corporate&&!Files.exists(home.resolve("account.sha256")))return;
        pin=Files.readString(home.resolve("account.sha256")).trim();
        if(corporate)require(!pin.equals(Files.readString(home.getParent().resolve("account.sha256")).strip()),"公司账号与测试账号不能相同");
        if(!pin.matches("[0-9a-f]{64}"))throw new IllegalStateException("未固定测试账号");
        if(corporate){
            Path file=home.resolve("instance-role");
            if(!Files.exists(file))return;
            instanceRole=Files.readString(file).strip();
            require(instanceRole.matches("[a-zA-Z0-9.@_-]{1,64}"),"公司实例角色名无效");
            roleProvider=new com.aliyun.credentials.Client(new com.aliyun.credentials.models.Config()
                .setType("ecs_ram_role").setRoleName(instanceRole).setDisableIMDSv1(true));
            return;
        }
        Path extra=home.resolve("test-operator");
        if(Files.exists(extra)){
            String[] fields=Files.readString(extra).strip().split(" ");
            require(fields.length==2&&fields[0].matches("[a-zA-Z0-9@._-]{1,64}")&&
                !fields[0].toLowerCase(Locale.ROOT).matches("safe-(lab|member|project)-.*")&&fields[1].matches("[0-9a-f]{64}"),
                "额外测试控制身份配置无效");
            extraTestName=fields[0];
            extraTestPin=fields[1];
        }
        if(prompt){
            var console=Objects.requireNonNull(System.console(),"请从终端启动");
            key=new String(console.readPassword("测试控制用户 AccessKey ID（隐藏）: ")).strip();
            secret=console.readPassword("测试控制用户 AccessKey Secret（隐藏）: ");
            verifyOperator();
            var target=call(Op.GetUser,"UserName",operator).path("User");
            require(target.path("UserName").asText().equals(operator)&&!target.path("UserId").asText().isBlank(),"请核对测试控制身份");
            direct(operator);
        }
    }
    static Problem blocked(String detail){return new Problem(409,detail);}
    static void require(boolean ok,String reason){if(!ok)throw blocked(reason);}
    JsonNode call(Op op,String... args) {
        if(corporate&&op!=Op.SearchResources&&op!=Op.LookupEvents&&!op.name().matches("(Get|List|Describe).*|AssumeRole"))
            require(writing&&receiptOwner==Thread.currentThread(),"公司云写入只能在审批执行中进行");
        return rpc(session(),op,args);
    }
    private JsonNode rpc(Session session,Op op,String... args){
        boolean sts=op==Op.GetCallerIdentity||op==Op.AssumeRole;
        var p=new TreeMap<String,String>();
        for(int i=0;i<args.length;i+=2)p.put(args[i],args[i+1]);
        String auditRegion=op==Op.LookupEvents?p.remove("AuditRegion"):"cn-hangzhou";
        if(op==Op.LookupEvents)require(auditRegion!=null&&auditRegion.matches("[a-z]{2}-[a-z0-9-]{2,28}"),"审计地域无效");
        boolean search=op==Op.SearchResources,trail=op==Op.LookupEvents||op==Op.GetAccessKeyLastUsedInfo,cms=op==Op.DescribeMetricList,vpc=op==Op.DescribeVpcs;
        boolean bill=op==Op.DescribeInstanceBill;
        boolean ecs=op.name().startsWith("Describe")&&!bill&&!cms&&!vpc||op==Op.AttachInstanceRamRole||op==Op.DetachInstanceRamRole;
        boolean rm=Set.of(Op.ListResourceGroups,Op.ListPolicyAttachments,Op.AttachPolicy,Op.DetachPolicy).contains(op);
        p.putAll(Map.of("Version",bill?"2017-12-14":search?"2022-12-01":trail?"2020-07-06":rm?"2020-03-31":ecs?"2014-05-26":vpc?"2016-04-28":cms?"2019-01-01":sts?"2015-04-01":"2015-05-01","Action",op.name(),"Format","JSON",
            "AccessKeyId",session.id,"Timestamp",Instant.now().truncatedTo(ChronoUnit.SECONDS).toString(),
            "SignatureVersion","1.0","SignatureMethod","HMAC-SHA1","SignatureNonce",UUID.randomUUID().toString()));
        if(session.token!=null)p.put("SecurityToken",session.token);
        var q=new StringJoiner("&");
        p.forEach((k,v)->q.add(RamReader.enc(k)+"="+RamReader.enc(v)));
        try{
            var mac=Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec((session.secret+"&").getBytes(UTF_8),"HmacSHA1"));
            String sig=Base64.getEncoder().encodeToString(mac.doFinal(("POST&%2F&"+RamReader.enc(q.toString())).getBytes(UTF_8)));
            var req=HttpRequest.newBuilder(URI.create(bill?"https://business.aliyuncs.com/":search?"https://resourcecenter.aliyuncs.com/":trail?"https://actiontrail."+auditRegion+".aliyuncs.com/":rm?"https://resourcemanager.aliyuncs.com/":ecs?"https://ecs.aliyuncs.com/":vpc?"https://vpc.aliyuncs.com/":cms?"https://metrics.cn-hangzhou.aliyuncs.com/":sts?"https://sts.aliyuncs.com/":"https://ram.aliyuncs.com/"))
                .timeout(Duration.ofSeconds(12)).header("Content-Type","application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(q+"&Signature="+RamReader.enc(sig))).build();
            boolean mutation=!op.name().matches("(Get|List|Describe).*|LookupEvents|SearchResources|AssumeRole");
            String object=java.util.stream.Stream.of("GroupName","UserName","RoleName","PolicyName","ResourceGroupId","InstanceIds")
                .map(p::get).filter(Objects::nonNull).findFirst().orElse("");
            if(mutation){
                require(writing&&receiptOwner==Thread.currentThread(),"云端写入必须关联审批");
                writeStep(op.name(),object,"");
                mutationAttempted=true;
            }
            var response=http.send(req,HttpResponse.BodyHandlers.ofByteArray());
            var result=json.readTree(response.body());
            if(mutation)writeStep(op.name(),object,result.path("RequestId").asText("缺少回执")+" "+result.path("Code").asText(String.valueOf(response.statusCode())));
            String code=result.path("Code").asText("Unknown").replaceAll("[^A-Za-z0-9._-]","");
            if((op==Op.GetAccessKeyLastUsedInfo||op==Op.GetAccessKeyLastUsed)&&
                (response.statusCode()==403||code.matches("(?i)(Forbidden|AccessDenied|Unauthorized|NoPermission)([.].*)?")))
                throw new Problem(403,"云端拒绝查询");
            if(response.statusCode()!=200||(result.has("Code")&&!((cms&&code.equals("200")||bill&&code.equals("Success"))&&result.path("Success").asBoolean())))throw blocked(op.name()+" · "+code);
            require(result.hasNonNull("RequestId"),"缺少云端回执");
            if(receiptOwner==Thread.currentThread()&&!ecs&&!cms)receipts.add(op.name()+" "+result.get("RequestId").asText());
            return result;
        }catch(Problem e){throw e;}catch(Exception e){throw blocked(op.name()+" 未取得有效回执");}
    }
    void verifyOperator(){
        if(corporate){roleSession(true);return;}
        var identity=call(Op.GetCallerIdentity);
        try{
            String uid=identity.path("AccountId").asText();
            String hash=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(uid.getBytes(UTF_8)));
            String arn=identity.path("Arn").asText(),prefix="acs:ram::"+uid+":user/";
            require(hash.equals(pin)&&arn.startsWith(prefix)&&identity.path("IdentityType").asText().equals("RAMUser"),"控制用户不属于已核实的云账号");
            String name=arn.substring(prefix.length());
            String userId=identity.path("UserId").asText("");
            boolean allowed=
                name.equals("ceshi")||(name.equals(extraTestName)&&!userId.isBlank()&&
                    RamArchive.hash(arn+"|"+userId).equals(extraTestPin));
            require(allowed,"仅允许指定的控制身份");
            require(operator==null||operator.equals(name),"控制身份已变化");
            operator=name;operatorArn=arn;
        }catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
    private volatile Thread pendingOwner;
    private ExecutionLog execution;
    // Caller holds the cloud_context lock. A rollback leaves the independent execution log blocking further writes.
    void clearVerifiedJournal(String task){
        require(pendingOwner==null,"云端操作仍在执行");
        Path journal=home.resolve("pending.json");
        if(Files.notExists(journal))return;
        try{
            require(task.equals(json.readTree(Files.readString(journal)).path("task").asText()),"执行记录编号不一致");
            Files.delete(journal);
        }catch(java.io.IOException e){throw blocked("无法核对或清除本次执行标记");}
    }
    void ossLock(String bucket){
        if(execution!=null){
            require(receiptOwner==Thread.currentThread(),"OSS 修改未在审批线程内执行");
            execution.ledger.db.update("insert into oss_write_lock(bucket) values(?) on duplicate key update bucket=bucket",bucket);
        }
    }
    void writeStep(String op,String object,String receipt){
        if(execution!=null&&receiptOwner==Thread.currentThread())execution.step(op,object,receipt);
    }
    String status(){
        return status(Files.exists(home.resolve("pending.json")));
    }
    private String status(boolean pending){
        if(pending)return pendingOwner!=null?"云端变更正在执行，请稍后刷新":"上次执行结果需人工核对，已暂停写入";
        if(corporate)return operator==null?"公司实例角色未连接，暂不能下发":"已连接实例角色 "+instanceRole;
        return operator==null?"未连接控制用户，暂不能下发":"已连接控制账号 "+operator;
    }
    private void reportStatus(Map<String,Object> result){
        boolean pending=Files.exists(home.resolve("pending.json"));
        result.put("connected",operator!=null&&!pending);
        result.put("cloudState",status(pending));
    }
    void workspaceStatus(Map<String,Object> result){
        reportStatus(result);
        // The controller constructs the response inside the same transaction as the cloud write.
        if(pendingOwner==Thread.currentThread()){
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization(){
                @Override public void afterCompletion(int status){reportStatus(result);}
            });
        }
    }
    static ObjectNode document(JsonNode rules){
        var doc=JsonNodeFactory.instance.objectNode().put("Version","1");
        var list=doc.putArray("Statement");
        for(var rule:Ledger.rules(rules,true)){
            String arn="acs:oss:*:*:"+rule.get("bucket").asText(),path=rule.get("path").asText();
            var actions=strings(rule.get("actions"));
            String effect=rule.get("effect").asText();
            if(actions.remove("ListObjects")){
                var stmt=list.addObject().put("Effect",effect);
                stmt.putArray("Action").add("oss:ListObjects");
                stmt.putArray("Resource").add(arn);
                if(!path.isEmpty())stmt.putObject("Condition").putObject("StringLike").putArray("oss:Prefix").add(path+"*");
            }
            if(!actions.isEmpty()){
                var stmt=list.addObject().put("Effect",effect);
                var a=stmt.putArray("Action");
                actions.forEach(v->a.add("oss:"+v));
                stmt.putArray("Resource").add(arn+"/"+path+"*");
            }
        }
        return doc;
    }
    Set<String> names(Op op,String key,String value,String collection,String element){
        var data=call(op,key,value);
        require(!data.path("IsTruncated").asBoolean()&&data.path(collection).path(element).isArray(),"清单不完整，已停止变更");
        Set<String> out=new HashSet<>();
        for(var row:data.get(collection).get(element)){
            String n=row.path(element+"Name").asText();
            require(!n.isBlank(),"资源名缺失");
            if(element.equals("Policy"))n=row.path("PolicyType").asText()+"/"+n;
            out.add(n);
        }
        return out;
    }
    Set<String> direct(String name){
        return names(Op.ListPoliciesForUser,"UserName",name,"Policies","Policy");
    }
    record Policy(String key,String name,String type,String description,String version,boolean managed){}
    private Map<String,Policy> catalog=Map.of();
    private volatile long catalogUntil;
    synchronized Map<String,Policy> catalog(boolean refresh){
        if(!refresh&&System.nanoTime()<catalogUntil&&!catalog.isEmpty())return catalog;
        verifyOperator();
        var pages=new HashSet<String>();
        var entries=new TreeMap<String,Policy>();
        String marker="";
        while(true){
            require(pages.add(marker),"策略目录分页标记重复，请重试");
            var response=marker.isEmpty()?call(Op.ListPolicies,"MaxItems","1000"):
                call(Op.ListPolicies,"MaxItems","1000","Marker",marker);
            var rows=response.at("/Policies/Policy");
            require(rows.isArray()&&response.has("IsTruncated"),"云端策略目录不完整");
            for(var row:rows){
                String type=row.path("PolicyType").asText(),name=row.path("PolicyName").asText();
                require(Set.of("System","Custom").contains(type)&&!name.isBlank(),"策略信息不完整");
                boolean custom=type.equals("Custom");
                String key=custom?"Custom/"+name:name;
                boolean managed=custom&&(name.startsWith("safe-lab-")||name.startsWith("safe-project-")||name.startsWith("safe-delivery-"));
                entries.put(key,new Policy(key,name,type,row.path("Description").asText(""),row.path("DefaultVersion").asText(),managed));
            }
            if(!response.path("IsTruncated").asBoolean())break;
            marker=response.path("Marker").asText();
            require(!marker.isBlank(),"策略目录缺少下一页标记");
        }
        require(!entries.isEmpty(),"策略目录为空，请检查控制用户权限");
        catalog=Collections.unmodifiableMap(entries);
        catalogUntil=System.nanoTime()+Duration.ofMinutes(3).toNanos();
        return catalog;
    }
    void validateSelection(Collection<String> keys,Collection<String> before){
        validateConsole(keys.stream().filter(k->!before.contains(k)).toList());
    }
    void validateConsole(Collection<String> keys){
        if(keys.isEmpty())return;
        var options=catalog(false);
        for(String key:keys)require(options.containsKey(key)&&!options.get(key).managed(),"策略已失效或属于项目专用授权，请刷新目录");
    }
    static String binding(String key){return key.startsWith("Custom/")?key:"System/"+key;}
    void changeConsole(String name,Set<String> before,Set<String> after){
        require(RamNames.personal(name)&&!name.equalsIgnoreCase(operator),"仅可修改受管控制台账号");
        changePolicies(name,before,after,false);
    }
    void attachProgramPolicies(String name,Set<String> after){
        require(RamNames.program(name)&&!name.equalsIgnoreCase(operator)&&!after.isEmpty(),"请核对程序身份及授权");
        changePolicies(name,Set.of(),after,true);
    }
    private void changePolicies(String name,Set<String> before,Set<String> after,boolean newProgram){
        validateConsole(after);
        var options=catalog(false);
        var original=direct(name);
        require(!newProgram||original.isEmpty(),"新程序账号已有授权，请核对");
        var expected=new HashSet<>(original);
        for(String key:before)require(original.contains(binding(key)),"个人策略已变化，请重新核对");
        for(String key:before)if(!after.contains(key)){
            var policy=options.get(key);
            require(policy!=null&&!policy.managed(),"策略来源无法核对");
            write(Op.DetachPolicyFromUser,"UserName",name,"PolicyType",policy.type(),"PolicyName",policy.name());
            expected.remove(binding(key));
        }
        for(String key:after)if(!before.contains(key)){
            var policy=options.get(key);
            require(!original.contains(binding(key)),"该权限已通过其他来源直接绑定");
            write(Op.AttachPolicyToUser,"UserName",name,"PolicyType",policy.type(),"PolicyName",policy.name());
            expected.add(binding(key));
        }
        require(expected.equals(direct(name)),"云端策略回读不一致");
    }
    void write(Op op,String... args){
        require(writing,"没有执行中的审批");
        mutationAttempted=true;
        call(op,args);
    }
    void changeSystem(String name,Set<String> before,Set<String> after){
        require(RamNames.personal(name)&&!name.equalsIgnoreCase(operator),"不能修改控制用户");
        require(SYSTEM.containsAll(before)&&SYSTEM.containsAll(after),"仅支持测试白名单中的系统策略");
        var original=direct(name);
        var expected=new HashSet<>(original);
        for(String p:SYSTEM){
            require(before.contains(p)==original.contains("System/"+p),"个人策略与审批前记录不一致，请核对云端");
            if(after.contains(p))expected.add("System/"+p);else expected.remove("System/"+p);
        }
        for(String p:before)if(!after.contains(p))write(Op.DetachPolicyFromUser,"UserName",name,"PolicyType","System","PolicyName",p);
        for(String p:after)if(!before.contains(p))write(Op.AttachPolicyToUser,"UserName",name,"PolicyType","System","PolicyName",p);
        require(expected.equals(direct(name)),"云端策略回读不一致");
    }
    void initialize(org.springframework.jdbc.core.JdbcTemplate db){
        boolean sqlite=!corporate&&!home.equals(Path.of("/var/lib/safe-live"));
        if(sqlite)db.execute("create table if not exists test_targets(id text primary key,name text unique,uid text,created integer,policies text)");
        // The former demo mapping never represented a managed RAM user.
        if(db.queryForObject("select count(*) from test_targets where name='ceshi'",Integer.class)>0){
            require(db.queryForObject("select count(*) from java_requests",Integer.class)==0,
                    "旧身份存在历史申请，需核对后迁移");
            db.update("delete from test_targets where name='ceshi' and created=0 and policies='[]'");
        }
        require(db.queryForObject("select count(*) from test_targets where lower(name)='ceshi'",Integer.class)==0,
                "控制用户不能用作成员");
        if(extraTestName!=null)
            require(db.queryForObject("select count(*) from test_targets where lower(name)=lower(?)",Integer.class,extraTestName)==0,
                "额外测试控制用户不能用作成员");
        if(!sqlite)return;
        db.execute("create table if not exists session_roles(policy text primary key,role text unique)");
        db.execute("create table if not exists session_tickets(id text primary key,actor text,grant_id integer,uid text,deadline integer,used integer)");
    }
    Map<String,ObjectNode> targets(org.springframework.jdbc.core.JdbcTemplate db){
        Map<String,ObjectNode> out=new TreeMap<>();
        db.query("select * from test_targets",rs->{
            var a=json.createObjectNode().put("id",rs.getString("id")).put("name",rs.getString("name"))
                .put("uid",rs.getString("uid")).put("created",rs.getInt("created")!=0);
            try{a.set("policies",json.readTree(rs.getString("policies")));}catch(Exception e){throw new IllegalStateException(e);}
            out.put(a.get("id").asText(),a);
        });
        return out;
    }
    String checkUser(Ledger ledger,String id){
        var t=targets(ledger.db).get(id);
        require(t!=null,"该成员还没有测试 RAM 账号");
        String name=t.get("name").asText();
        require(t.get("created").asBoolean()&&RamNames.personal(name)&&!name.equalsIgnoreCase(operator),"只能修改系统创建的测试用户");
        var user=call(Op.GetUser,"UserName",name).path("User");
        String uid=user.path("UserId").asText();
        require(!uid.isBlank()&&name.equals(user.path("UserName").asText()),"无法确认目标用户");
        if(t.get("uid").asText().isEmpty())ledger.db.update("update test_targets set uid=? where id=?",uid,id);
        else require(t.get("uid").asText().equals(uid),"目标账号已被替换");
        return name;
    }
    static String group(ObjectNode row){return row.path("cloudTarget").asText("safe-lab-g-"+row.get("root").asInt());}
    static String policy(ObjectNode row){return "safe-lab-p-"+row.get("id").asInt();}
    static Map<String,JsonNode> groupDocs(ObjectNode row){
        if(row==null||row.path("cloudPolicy").asText().isBlank())return Map.of();
        String name=row.get("cloudPolicy").asText();
        if(!row.hasNonNull("approvedDocument")&&!row.hasNonNull("final"))return Map.of("Custom/"+name,NullNode.instance);
        return PolicyDraft.named(name,row.hasNonNull("approvedDocument")?row.get("approvedDocument"):document(row.get("final")));
    }
    void createPolicies(Map<String,JsonNode> planned){
        for(var entry:planned.entrySet()){
            write(Op.CreatePolicy,"PolicyName",entry.getKey().substring(7),"PolicyDocument",entry.getValue().toString());
            catalogUntil=0;
        }
    }
    void syncOss(Ledger ledger,ObjectNode row){
        syncOss(ledger,row,false);
    }
    int syncOss(Ledger ledger,ObjectNode row,boolean repair){
        var before=repair?row:row.has("previous")?ledger.find("oss",row.get("previous").asInt()):null;
        if(before!=null&&before.path("localOnly").asBoolean())before=null;
        var ids=strings(row.get("ids"));
        boolean personal=row.get("personal").asBoolean(),membership=repair||row.path("membership").asBoolean();
        boolean team=ledger.live()&&!personal;
        if(team){
            var roster=ids;
            ids=Teams.consoles(ledger).entrySet().stream().filter(e->roster.contains(e.getValue())).map(Map.Entry::getKey).toList();
        }
        var oldIds=before==null?List.<String>of():team?Teams.boundConsoles(ledger,before):strings(before.get("ids"));
        var users=new HashMap<String,String>();
        for(String id:new HashSet<>(java.util.stream.Stream.concat(ids.stream(),oldIds.stream()).toList()))
            users.put(id,team?Teams.consoleName(ledger,id):checkUser(ledger,id));

        String target=personal?users.get(ids.getFirst()):before==null?RamNames.team(ledger,this,row.get("name").asText(),true):group(before);
        String kind=personal?"UserName":"GroupName";
        String previous=before==null?"":before.path("cloudPolicy").asText();
        var doc=row.has("approvedDocument")?row.get("approvedDocument"):document(row.get("final"));
        String next=membership?previous:doc.path("Statement").isEmpty()?"":policy(row);
        var prior=groupDocs(before);
        var planned=membership?prior:PolicyDraft.named(next,doc);
        if(!personal){
            if(before==null)write(Op.CreateGroup,"GroupName",target);
            var actual=names(Op.ListUsersForGroup,kind,target,"Users","User");
            if(repair){
                require(ids.containsAll(oldIds),"已绑定账号不在当前可同步名单中，请先核对");
                oldIds=oldIds.stream().filter(id->actual.contains(users.get(id))).toList();
            }
            require(actual.equals(new HashSet<>(oldIds.stream().map(users::get).toList())),
                    "项目组已有其他成员或云端名单已变动");
        }
        var query=personal?Op.ListPoliciesForUser:Op.ListPoliciesForGroup;
        var expected=names(query,kind,target,"Policies","Policy");
        if(!personal)require(expected.equals(prior.keySet()),"项目策略已变动");
        if(!previous.isEmpty())require(expected.containsAll(prior.keySet()),"原策略不存在");
        if(row.path("sharedDelivery").asBoolean()&&row.path("deliveryActive").asBoolean()
            &&doc.path("Statement").valueStream().anyMatch(s->s.path("Action").toString().contains("\"oss:PutObject\"")))
            for(String id:ids)if(!membership||!oldIds.contains(id))
                protectDelivery(json.createObjectNode().set("policy",doc),call(Op.GetUser,"UserName",users.get(id)).at("/User/UserId").asText());
        if(!personal&&row.has("approvedGuards"))for(String id:ids)
            if(!membership||!oldIds.contains(id))OssGuard.apply(this,users.get(id),row);
        if(!membership){
            createPolicies(planned);
            for(String key:prior.keySet()){
                write(personal?Op.DetachPolicyFromUser:Op.DetachPolicyFromGroup,kind,target,"PolicyType","Custom","PolicyName",key.substring(7));
                expected.remove(key);
            }
            for(String key:PolicyDraft.attachmentOrder(planned)){
                write(personal?Op.AttachPolicyToUser:Op.AttachPolicyToGroup,kind,target,"PolicyType","Custom","PolicyName",key.substring(7));
                expected.add(key);
            }
        }
        if(!personal){
            for(String id:oldIds)if(!ids.contains(id))write(Op.RemoveUserFromGroup,kind,target,"UserName",users.get(id));
            for(String id:ids)if(!oldIds.contains(id))write(Op.AddUserToGroup,kind,target,"UserName",users.get(id));
            require(names(Op.ListUsersForGroup,kind,target,"Users","User").equals(new HashSet<>(ids.stream().map(users::get).toList())),
                    "云端成员回读不一致");
        }
        require(names(query,kind,target,"Policies","Policy").equals(expected),"云端绑定回读不一致");
        row.put("cloudPolicy",next).put("cloudTarget",target);
        if(repair){
            // Record late-opened identities against the existing approval, without issuing a new grant.
            ledger.db.update("""
                insert into principal_bindings(scope_id,group_or_role_id,account_id,approval_id,member_id,cloud_uid,target_kind,account_kind)
                select g.scope_id,g.id,p.id,a.id,p.member_id,g.cloud_uid,'CONSOLE_GROUP','PERSON_CONSOLE'
                from principals g join approvals a on a.scope_id=g.scope_id and a.request_id=? and a.decision='APPROVED'
                join permission_members m on m.scope_id=g.scope_id
                join principals p on p.member_id=m.member_id and p.cloud_uid=g.cloud_uid and p.kind='PERSON_CONSOLE' and p.disabled_at is null
                left join test_targets t on t.uid=p.external_id and t.created=1 left join console_logins c on c.uid=t.uid and c.active=1
                left join program_secrets k on k.uid=p.external_id and k.scope_id is null and k.state='Active' and k.owner_login=(select login from members where id=p.member_id)
                where g.cloud_uid=? and g.external_id=? and g.kind='CONSOLE_GROUP' and g.disabled_at is null
                and (c.uid is not null or k.uid is not null)
                and not exists(select 1 from principal_bindings b where b.group_or_role_id=g.id and b.account_id=p.id)
                """,row.get("id").asInt(),pin,target);
            require(new HashSet<>(Teams.boundConsoles(ledger,row)).equals(new HashSet<>(ids)),"共享 RAM 绑定记录不一致");
        }
        return ids.size();
    }
    void protectUploads(ObjectNode row,String uid){
        var doc=row.path("approvedDocument");
        if(doc.path("Statement").valueStream().anyMatch(s->"Allow".equals(s.path("Effect").asText())&&s.path("Action").toString().contains("\"oss:PutObject\"")))
            protectDelivery(json.createObjectNode().set("policy",doc),uid);
    }
    void preflightDelivery(ObjectNode row){
        var store=new OssGuard.Cloud(this);
        var checked=new HashSet<String>();
        for(var scope:deliveryScopes(row))if(checked.add(scope.bucket())){
            try{
                OssGuard.version(store,scope);
                OssGuard.rules(store.get(scope,"overwriteConfig"));
            }catch(Ledger.Problem e){throw e;}
            catch(Exception e){throw blocked("无法核实桶的禁止覆盖配置 "+scope.bucket());}
        }
    }
    void protectDelivery(ObjectNode row,String principal){
        var store=new OssGuard.Cloud(this);
        try{
            for(var scope:deliveryScopes(row))OssGuard.ensure(store,scope,principal);
        }catch(Ledger.Problem e){throw e;}
        catch(Exception e){throw blocked("交付禁止覆盖配置未核实，已停止下发");}
    }
    List<OssGuard.Scope> deliveryScopes(ObjectNode row){
        var regions=new HashMap<String,String>();
        var scopes=new ArrayList<OssGuard.Scope>();
        for(var s:row.path("policy").path("Statement")){
            if(!"Allow".equals(s.path("Effect").asText())||!s.path("Action").toString().contains("\"oss:PutObject\""))continue;
            for(String path:s.path("Resource").isArray()?strings(s.get("Resource")):List.of(s.path("Resource").asText())){
                require(path.startsWith("acs:oss:*:*:")&&path.endsWith("/*"),"交付 OSS 范围无效");
                var parts=path.substring("acs:oss:*:*:".length(),path.length()-1).split("/",2);
                String region=regions.computeIfAbsent(parts[0],bucket->OssGuard.lookup(this,bucket));
                require(parts[1].length()<=1023,"禁止覆盖目录过长");
                scopes.add(new OssGuard.Scope(parts[0],parts[1],region));
            }
        }
        require(!scopes.isEmpty(),"未找到交付上传范围");
        return scopes;
    }
    Set<String> replaceDocument(String name,Set<String> before,ObjectNode row,boolean api){
        require(!name.equalsIgnoreCase(operator)&&(api?RamNames.program(name):
            RamNames.personal(name)),"授权目标不匹配");
        var doc=row.path("approvedDocument");
        if(before.isEmpty())require(!doc.path("Statement").isEmpty(),"申请权限不能为空");
        String policy="safe-lab-json-"+row.get("id").asInt();
        var planned=PolicyDraft.named(policy,doc);
        var expected=new HashSet<>(direct(name));
        var owned=new HashSet<String>();
        for(var key:before)owned.add(binding(key));
        require(expected.containsAll(owned)&&(!api||expected.equals(owned)),"原授权已变化，请刷新核对");
        OssGuard.apply(this,name,row);
        require(Collections.disjoint(expected,planned.keySet()),"策略名称冲突");
        createPolicies(planned);
        for(var key:owned){
            var pair=key.split("/",2);
            write(Op.DetachPolicyFromUser,"UserName",name,"PolicyType",pair[0],"PolicyName",pair[1]);
            expected.remove(key);
        }
        for(String key:PolicyDraft.attachmentOrder(planned)){
            write(Op.AttachPolicyToUser,"UserName",name,"PolicyType","Custom","PolicyName",key.substring(7));
            expected.add(key);
        }
        require(expected.equals(direct(name)),"云端授权回读不一致");
        Set<String> result=planned.keySet();
        row.set("bindings",json.valueToTree(result));
        return result;
    }
    void account(Ledger ledger,String family,ObjectNode row){
        boolean personal=family.equals("personal");
        String action=personal?"personal":row.get("operation").asText();
        JsonNode review=personal?row:row.get("review");
        String id=IDS.get(row.get("person").asInt());
        var db=ledger.db;
        var t=targets(db).get(id);
        String name;
        Set<String> before=new TreeSet<>(),after=new TreeSet<>();
        if(action.equals("create")){
            require(t==null,"此成员已绑定一个测试用户");
            name=review.get("account").asText();
            require(RamNames.personal(name)&&name.startsWith("safe-member-ram-"),"个人 RAM 用户名不匹配");
            after.addAll(strings(review.get("policies")));
            validateConsole(after);
            write(Op.CreateUser,"UserName",name);
            db.update("insert into test_targets values(?,?,'',1,'[]')",id,name);
            checkUser(ledger,id);
        }else{
            require(t!=null&&id.equals(review.get("account").asText()),"未匹配测试账号");
            name=checkUser(ledger,id);
            before.addAll(strings(t.get("policies")));
            if(action.equals("close")){
                var attached=direct(name);
                boolean basic=attached.size()==1&&attached.equals(before)&&ledger.list("grants").stream().anyMatch(g->
                    g.path("basic").asBoolean()&&(id.equals(g.path("targetAccount").asText())||name.equals(g.path("cloudTarget").asText()))&&
                    attached.contains("Custom/safe-lab-json-"+g.path("id").asInt()));
                require(t.get("created").asBoolean()&&(attached.isEmpty()||basic)&&
                    names(Op.ListGroupsForUser,"UserName",name,"Groups","Group").isEmpty(),"只能注销本系统创建且无策略、无组的测试用户");
                if(basic){
                    var keys=call(Op.ListAccessKeys,"UserName",name);
                    require(keys.at("/AccessKeys/AccessKey").isArray()&&keys.at("/AccessKeys/AccessKey").isEmpty(),"请先处理账号下的 AK");
                    write(Op.DeleteLoginProfile,"UserName",name);
                    write(Op.DetachPolicyFromUser,"UserName",name,"PolicyType","Custom","PolicyName",attached.iterator().next().substring(7));
                }
                write(Op.DeleteUser,"UserName",name);
                try{
                    call(Op.GetUser,"UserName",name);
                    throw blocked("用户仍可查到");
                }catch(Problem e){
                    if(!"GetUser · EntityNotExist.User".equals(e.getMessage()))throw e;
                }
                db.update("delete from console_logins where uid=?",t.get("uid").asText());
                db.update("delete from test_targets where id=?",id);
                row.put("cloudTarget",name);
                return;
            }
            if(personal)after.addAll(strings(row.get("final")));
            else{
                after.addAll(before);
                var selected=strings(review.get("policies"));
                if(review.get("direction").asText().equals("attach"))after.addAll(selected);else after.removeAll(selected);
            }
        }
        if(row.has("approvedDocument")){
            after=replaceDocument(name,before,row,false);
            if(personal)row.set("final",row.get("bindings"));
        }else changeConsole(name,before,after);
        if(action.equals("create"))ConsoleLogin.create(this,db,id);
        db.update("update test_targets set policies=? where id=?",json.valueToTree(after).toString(),id);
        row.put("cloudTarget",name);
        if(ledger.live()&&action.equals("create")){
            db.update("call sync_console(?,?,?)",id,targets(db).get(id).get("uid").asText(),json.valueToTree(after).toString());
            Teams.inheritConsole(ledger,id);
        }
    }
    String sessionPolicy(ObjectNode grant){
        String policy=grant.path("cloudPolicy").asText();
        require(policy.matches("safe-lab-p-[0-9]+"),"没有已下发的 OSS 策略");
        String doc=grant.has("sessionDocument")?grant.get("sessionDocument").toString():
            grant.has("approvedDocument")?sessionScope(grant).toString():document(grant.path("final")).toString();
        require(doc.getBytes(UTF_8).length<2048,"会话策略过长，请缩小范围");
        require(doc.contains("\"Effect\":\"Allow\""),"策略没有允许的操作");
        return doc;
    }
    static ObjectNode sessionScope(ObjectNode grant){
        var scope=((ObjectNode)grant.get("approvedDocument")).deepCopy();
        var statements=scope.putArray("Statement");
        for(var s:grant.at("/approvedDocument/Statement")){
            if("Deny".equals(s.path("Effect").asText())){statements.add(s);continue;}
            if(matchesAll(s.path("Action"),"oss:[A-Za-z*]+")&&
               matchesAll(s.path("Resource"),"acs:oss:[^:]*:[^:]*:[a-z0-9][a-z0-9-]{1,61}[a-z0-9](/.*)?"))statements.add(s);
        }
        return scope;
    }
    static boolean matchesAll(JsonNode n,String pattern){
        if(n.isTextual())return n.asText().matches(pattern);
        if(!n.isArray()||n.isEmpty())return false;
        for(var v:n)if(!v.isTextual()||!v.asText().matches(pattern))return false;
        return true;
    }
    void checkBinding(Ledger ledger,ObjectNode grant,String id){
        sessionPolicy(grant);
        require(strings(grant.get("ids")).contains(id),"不属于该授权范围");
        String name=checkUser(ledger,id);
        if(grant.get("personal").asBoolean()){
            require(direct(name).containsAll(groupDocs(grant).keySet()),"账号已解绑该策略");
        }else{
            String g=group(grant);
            require(names(Op.ListUsersForGroup,"GroupName",g,"Users","User").contains(name)
                &&names(Op.ListPoliciesForGroup,"GroupName",g,"Policies","Policy").equals(groupDocs(grant).keySet()),
                "云端成员或授权已变化");
        }
    }
    ObjectNode trust(){
        var doc=json.createObjectNode().put("Version","1");
        var stmt=doc.putArray("Statement").addObject().put("Effect","Allow").put("Action","sts:AssumeRole");
        stmt.putObject("Principal").putArray("RAM").add(operatorArn);
        return doc;
    }
    void prepare(Ledger ledger,ObjectNode ticket){
        var g=ledger.find("oss",ticket.get("grant").asInt());
        if(ticket.has("tagKey"))InstanceTags.session(g,ticket.get("tagKey").asText(),ticket.get("tagValue").asText(),InstanceTags.approved(ledger,g));
        String id=ticket.get("target").asText();
        checkBinding(ledger,g,id);
        String policy=g.get("cloudPolicy").asText();
        var db=ledger.db;
        var roles=db.queryForList("select role from session_roles where policy=?",String.class,policy);
        String role;
        if(roles.isEmpty()){
            role="safe-lab-sts-"+UUID.randomUUID().toString().substring(0,12);
            write(Op.CreateRole,"RoleName",role,"AssumeRolePolicyDocument",trust().toString());
            for(String part:PolicyDraft.attachmentOrder(groupDocs(g)))
                write(Op.AttachPolicyToRole,"RoleName",role,"PolicyType","Custom","PolicyName",part.substring(7));
            db.update("insert into session_roles values(?,?)",policy,role);
        }else role=roles.getFirst();
        require(names(Op.ListPoliciesForRole,"RoleName",role,"Policies","Policy").equals(groupDocs(g).keySet()),
                "角色策略回读不一致");
        long until=Instant.now().plusSeconds(600).getEpochSecond();
        db.update("insert into session_tickets values(?,?,?,?,?,0)",ticket.get("id").asText(),
                PEOPLE.get(RAM.get(id)),g.get("id").asInt(),targets(db).get(id).get("uid").asText(),until);
        ticket.put("role",role).put("deadline",until);
    }
    ObjectNode assume(String role,String actor,ObjectNode grant,String ticket){
        String arn=accountArn()+":role/"+role;
        var result=call(Op.AssumeRole,"RoleArn",arn,"RoleSessionName","safe-"+actor+"-"+ticket.substring(0,12),
                        "DurationSeconds","900","Policy",sessionPolicy(grant));
        var creds=result.path("Credentials");
        var out=json.createObjectNode();
        for(String field:List.of("AccessKeyId","AccessKeySecret","SecurityToken","Expiration")){
            require(!creds.path(field).asText().isBlank(),"STS 返回不完整");
            out.put(field,creds.get(field).asText());
        }
        require(!out.get("AccessKeyId").asText().equals(corporate?verifiedKey:key),"异常凭证");
        return out;
    }

    void apply(Ledger ledger,String family,ObjectNode row){
        if(!enabled||!row.path("status").asText().equals("已批准"))return;
        if("oss".equals(family)&&row.path("localOnly").asBoolean()&&
            (!row.path("membership").asBoolean()||!SharedKeys.active(ledger).containsKey(row.path("root").asInt())))return;
        verifyOperator();
        Path journal=home.resolve("pending.json");
        require(!Files.exists(journal),status(true));
        require(TransactionSynchronizationManager.isSynchronizationActive(),"云端变更需要数据库事务");
        RamNames.prepare(ledger,family,row);
        final var task=ledger.live()?new ExecutionLog(ledger,family,row):null;
        var intent=json.createObjectNode().put("operator",operator).put("family",family).put("time",Instant.now().toString());
        if(task!=null)intent.put("task",task.id);
        intent.set("approval",row.deepCopy());
        try{Files.writeString(journal,intent.toString(),StandardOpenOption.CREATE_NEW);}
        catch(Exception e){
            if(task!=null)task.finish(false,false,"本地执行记录不可用");
            throw blocked("无法建立执行记录");
        }
        execution=task;
        pendingOwner=Thread.currentThread();
        var cleanup=new TransactionSynchronization(){
            boolean verified,changed;
            String reason="";
            @Override public void afterCompletion(int status){
                try{
                    if(task!=null)task.finish(verified&&status==STATUS_COMMITTED,changed,reason);
                }finally{if(pendingOwner==Thread.currentThread())pendingOwner=null;}
                if(verified&&status==STATUS_COMMITTED||!changed){
                    try{Files.deleteIfExists(journal);}
                    catch(java.io.IOException e){
                        org.slf4j.LoggerFactory.getLogger(TestRam.class).error("审批已提交，执行记录未清除，暂停后续写入",e);
                    }
                }
                if(task!=null&&!corporate&&verified&&status==STATUS_COMMITTED
                    &&!family.equals("session")&&!family.equals(GrantRegistry.INHERIT))ledger.accountAlerts.afterRegistration();
            }
        };
        TransactionSynchronizationManager.registerSynchronization(cleanup);
        receipts.clear();
        receiptOwner=Thread.currentThread();
        writing=true;
        try{
            if(row.has("approvedGuards")&&(!family.equals("program")||"approve".equals(row.path("operation").asText())))
                OssGuard.preflight(this,row);
            if(family.equals("program")){
                ProgramKeys.execute(this,ledger,row);
                if(row.path("root").asInt()==0&&!row.has("targetKey")&&!row.path("operation").asText().equals("delete")){
                    if(row.path("console").asBoolean())Teams.inheritConsole(ledger,DeliveryGroups.account(row.get("applicant").asText()));
                    else SharedKeys.keyChanged(ledger,this,row.get("applicant").asText());
                }
            }
            else if(family.equals("rotateAk"))AkRotation.apply(ledger,row);
            else if(family.equals(GrantRegistry.INHERIT))GrantRegistry.applyInheritance(ledger,row);
            else if(family.equals("syncTeam"))Teams.applySync(ledger,row);
            else if(family.equals(TeamRename.ACTION))TeamRename.apply(this,row);
            else if(family.equals("renameCloudTeam"))CloudTeams.rename(ledger,row);
            else if(family.equals(RamRename.ACTION))RamRename.apply(ledger,row);
            else if(family.equals(RamArchive.FAMILY))new RamArchive(ledger).apply(row);
            else if(family.equals(EcsGroups.FAMILY))EcsGroups.sync(this,ledger,row);
            else if(family.equals(SharedKeys.FAMILY))SharedKeys.reconcile(ledger,this,row,strings(row.get("ids")),true);
            else if(family.equals(Workloads.FAMILY))Workloads.sync(this,ledger,row);
            else if(family.equals(DeliveryGroups.SHARED))DeliveryGroups.syncShared(this,ledger,row);
            else if(family.equals(ProjectRoles.FAMILY))ProjectRoles.sync(this,ledger,row);
            else if(family.equals("deleteTeam"))ProjectRemoval.reclaim(ledger,row);
            else if(family.equals("deleteIdentity"))IdentityRemoval.apply(ledger,row);
            else if(family.equals(ProjectIdentityRemoval.FAMILY))ProjectIdentityRemoval.apply(ledger,row);
            else if(family.equals("session"))prepare(ledger,row);
            else if(family.equals("oss")){
                if(!row.path("localOnly").asBoolean())syncOss(ledger,row);
                if(ledger.live()&&row.path("membership").asBoolean()){
                    var grant=SharedKeys.active(ledger).get(row.get("root").asInt());
                    if(grant!=null)SharedKeys.reconcile(ledger,this,grant,strings(row.get("ids")),false);
                    if(row.has("deliveryProject"))DeliveryGroups.syncRoster(ledger,this,row);
                }
            }
            else account(ledger,family,row);
            row.put("cloudOperator",operator).put("cloudAt",Instant.now().toString()).set("receipts",json.valueToTree(receipts));
            cleanup.verified=true;
        }catch(RuntimeException e){
            String detail=e instanceof Problem?e.getMessage():"执行异常";
            cleanup.reason=detail;
            boolean changed=mutationAttempted;
            if(changed&&family.equals(RamArchive.FAMILY)&&row.path("linkedGroup").asBoolean()){
                try{new RamArchive(ledger).recordGroupFailure(row);}
                catch(RuntimeException unavailable){
                    cleanup.reason=detail+"，云组回读不完整，请人工核对";
                }
            }
            try{
                intent.put("failure",cleanup.reason).set("receipts",json.valueToTree(receipts));
                Files.writeString(journal,intent.toString());
                if(!changed)Files.delete(journal);
            }catch(Exception ignored){}
            throw blocked(cleanup.reason+(changed?"。可能部分生效，已暂停写入，请核对云端。":"。未执行写入。"));
        }finally{cleanup.changed=mutationAttempted;execution=null;receiptOwner=null;writing=false;mutationAttempted=false;}
    }
    boolean mutationAttempted;
}

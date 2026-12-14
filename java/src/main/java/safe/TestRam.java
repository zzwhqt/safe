package safe;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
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
        GetCallerIdentity,GetUser,ListPoliciesForUser,ListGroupsForUser,CreateUser,DeleteUser,
        AttachPolicyToUser,DetachPolicyFromUser,CreateGroup,ListUsersForGroup,AddUserToGroup,
        RemoveUserFromGroup,ListPoliciesForGroup,CreatePolicy,AttachPolicyToGroup,DetachPolicyFromGroup
    }
    static final Set<String> SYSTEM=Set.of("AliyunOSSReadOnlyAccess","AliyunECSReadOnlyAccess");
    static final List<String> IDS=List.of("ram-lin-xiao","ram-zhao-yu","ram-zhou-ming");
    final boolean enabled;
    final Path home;
    final ObjectMapper json;
    final HttpClient http=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(6)).build();
    String key;
    char[] secret;
    String operator;
    String initialUid;
    String pin;
    boolean writing;
    final List<String> receipts=new ArrayList<>();
    TestRam(ObjectMapper json,@Value("${safe.sandbox:false}") boolean enabled,
            @Value("${safe.home}") String folder,@Value("${server.port}") int port,
            @Value("${safe.prompt:false}") boolean prompt) throws Exception {
        this.enabled=enabled;
        this.json=json;
        home=Path.of(folder);
        if(!enabled){
            if(port==18780||home.getFileName().toString().equals("ram-test"))throw new IllegalStateException("测试目录只能用于测试模式");
            return;
        }
        if(port!=18780||!home.getFileName().toString().equals("ram-test"))throw new IllegalStateException("测试环境必须使用独立端口及目录");
        pin=Files.readString(home.resolve("account.sha256")).trim();
        if(!pin.matches("[0-9a-f]{64}"))throw new IllegalStateException("未固定测试账号");
        if(prompt){
            var console=Objects.requireNonNull(System.console(),"请从终端启动");
            key=new String(console.readPassword("测试控制用户 AccessKey ID（隐藏）: ")).strip();
            secret=console.readPassword("测试控制用户 AccessKey Secret（隐藏）: ");
            verifyOperator();
            var target=call(Op.GetUser,"UserName","ceshi").path("User");
            require(target.path("UserName").asText().equals("ceshi")&&!target.path("UserId").asText().isBlank(),"请核对测试目标身份");
            direct("ceshi");
            initialUid=target.get("UserId").asText();
        }
    }
    static Problem blocked(String detail){return new Problem(409,detail);}
    static void require(boolean ok,String reason){if(!ok)throw blocked(reason);}
    JsonNode call(Op op,String... args) {
        require(enabled&&secret!=null,"未连接测试控制用户。请先核对测试环境配置。");
        boolean sts=op==Op.GetCallerIdentity;
        var p=new TreeMap<String,String>();
        for(int i=0;i<args.length;i+=2)p.put(args[i],args[i+1]);
        p.putAll(Map.of("Version",sts?"2015-04-01":"2015-05-01","Action",op.name(),"Format","JSON",
            "AccessKeyId",key,"Timestamp",Instant.now().truncatedTo(ChronoUnit.SECONDS).toString(),
            "SignatureVersion","1.0","SignatureMethod","HMAC-SHA1","SignatureNonce",UUID.randomUUID().toString()));
        var q=new StringJoiner("&");
        p.forEach((k,v)->q.add(RamReader.enc(k)+"="+RamReader.enc(v)));
        try{
            var mac=Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec((new String(secret)+"&").getBytes(UTF_8),"HmacSHA1"));
            String sig=Base64.getEncoder().encodeToString(mac.doFinal(("POST&%2F&"+RamReader.enc(q.toString())).getBytes(UTF_8)));
            var req=HttpRequest.newBuilder(URI.create(sts?"https://sts.aliyuncs.com/":"https://ram.aliyuncs.com/"))
                .timeout(Duration.ofSeconds(12)).header("Content-Type","application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(q+"&Signature="+RamReader.enc(sig))).build();
            var response=http.send(req,HttpResponse.BodyHandlers.ofByteArray());
            var result=json.readTree(response.body());
            String code=result.path("Code").asText("Unknown").replaceAll("[^A-Za-z0-9._-]","");
            if(response.statusCode()!=200||result.has("Code"))throw blocked(op.name()+" · "+code);
            require(result.hasNonNull("RequestId"),"缺少云端回执");
            if(writing)receipts.add(op.name()+" "+result.get("RequestId").asText());
            return result;
        }catch(Problem e){throw e;}catch(Exception e){throw blocked(op.name()+" 未取得有效回执");}
    }
    void verifyOperator(){
        var identity=call(Op.GetCallerIdentity);
        try{
            String uid=identity.path("AccountId").asText();
            String hash=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(uid.getBytes(UTF_8)));
            String arn=identity.path("Arn").asText(),prefix="acs:ram::"+uid+":user/";
            require(hash.equals(pin)&&arn.startsWith(prefix)&&identity.path("IdentityType").asText().equals("RAMUser"),"控制用户不属于已核实的测试账号");
            String name=arn.substring(prefix.length());
            require(!name.equalsIgnoreCase("ceshi")&&!name.startsWith("safe-lab-"),"控制身份必须与被授权用户分开");
            require(operator==null||operator.equals(name),"控制身份已变化");
            operator=name;
        }catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
    String status(){
        if(Files.exists(home.resolve("pending.json")))return "上次执行结果需人工核对，已暂停写入";
        return operator==null?"未连接控制用户，暂不能下发":"已连接测试控制用户";
    }
    ObjectNode document(JsonNode rules){
        var doc=json.createObjectNode().put("Version","1");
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
        require(doc.toString().getBytes(UTF_8).length<=6144,"策略过长，请缩小范围");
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
    void write(Op op,String... args){
        require(writing,"没有执行中的审批");
        mutationAttempted=true;
        call(op,args);
    }
    void changeSystem(String name,Set<String> before,Set<String> after){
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
        db.execute("create table if not exists test_targets(id text primary key,name text unique,uid text,created integer,policies text)");
        db.update("insert or ignore into test_targets values('ram-zhao-yu','ceshi','',0,'[]')");
        if(initialUid!=null){
            db.update("update test_targets set uid=? where name='ceshi' and uid=''",initialUid);
            require(initialUid.equals(targets(db).get("ram-zhao-yu").get("uid").asText()),"测试目标身份已变动");
        }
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
        require(!name.equalsIgnoreCase(operator),"不能修改控制用户");
        var user=call(Op.GetUser,"UserName",name).path("User");
        String uid=user.path("UserId").asText();
        require(!uid.isBlank()&&name.equals(user.path("UserName").asText()),"无法确认目标用户");
        if(t.get("uid").asText().isEmpty())ledger.db.update("update test_targets set uid=? where id=?",uid,id);
        else require(t.get("uid").asText().equals(uid),"目标账号已被替换");
        return name;
    }
    static String group(ObjectNode row){return "safe-lab-g-"+row.get("root").asInt();}
    static String policy(ObjectNode row){return "safe-lab-p-"+row.get("id").asInt();}
    void syncOss(Ledger ledger,ObjectNode row){
        var before=row.has("previous")?ledger.find("oss",row.get("previous").asInt()):null;
        var ids=strings(row.get("ids"));
        var oldIds=before==null?List.<String>of():strings(before.get("ids"));
        var users=new HashMap<String,String>();
        for(String id:new HashSet<>(java.util.stream.Stream.concat(ids.stream(),oldIds.stream()).toList()))
            users.put(id,checkUser(ledger,id));
        boolean personal=row.get("personal").asBoolean(),membership=row.path("membership").asBoolean();
        String target=personal?users.get(ids.getFirst()):group(row);
        String kind=personal?"UserName":"GroupName";
        String previous=before==null?"":before.path("cloudPolicy").asText();
        String next=membership?previous:row.get("final").isEmpty()?"":policy(row);
        ObjectNode doc=document(row.get("final"));
        if(!personal){
            if(before==null)write(Op.CreateGroup,"GroupName",target);
            require(names(Op.ListUsersForGroup,kind,target,"Users","User").equals(new HashSet<>(oldIds.stream().map(users::get).toList())),
                    "项目组已有其他成员或云端名单已变动");
        }
        var query=personal?Op.ListPoliciesForUser:Op.ListPoliciesForGroup;
        var expected=names(query,kind,target,"Policies","Policy");
        if(!personal)require(expected.equals(previous.isEmpty()?Set.of():Set.of("Custom/"+previous)),"项目策略已变动");
        if(!previous.isEmpty())require(expected.contains("Custom/"+previous),"原策略不存在");
        if(!membership){
            if(!next.isEmpty())write(Op.CreatePolicy,"PolicyName",next,"PolicyDocument",doc.toString());
            if(!previous.isEmpty()){
                write(personal?Op.DetachPolicyFromUser:Op.DetachPolicyFromGroup,kind,target,"PolicyType","Custom","PolicyName",previous);
                expected.remove("Custom/"+previous);
            }
            if(!next.isEmpty()){
                write(personal?Op.AttachPolicyToUser:Op.AttachPolicyToGroup,kind,target,"PolicyType","Custom","PolicyName",next);
                expected.add("Custom/"+next);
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
            require(name.matches("safe-lab-[a-z0-9-]{1,32}"),"测试用户名必须以 safe-lab- 开头");
            after.addAll(strings(review.get("policies")));
            require(SYSTEM.containsAll(after),"策略不在测试白名单");
            write(Op.CreateUser,"UserName",name);
            db.update("insert into test_targets values(?,?,'',1,'[]')",id,name);
            checkUser(ledger,id);
        }else{
            require(t!=null&&id.equals(review.get("account").asText()),"未匹配测试账号");
            name=checkUser(ledger,id);
            before.addAll(strings(t.get("policies")));
            if(action.equals("close")){
                require(t.get("created").asBoolean()&&direct(name).isEmpty()&&
                    names(Op.ListGroupsForUser,"UserName",name,"Groups","Group").isEmpty(),"只能注销本系统创建且无策略、无组的测试用户");
                write(Op.DeleteUser,"UserName",name);
                try{
                    call(Op.GetUser,"UserName",name);
                    throw blocked("用户仍可查到");
                }catch(Problem e){
                    if(!"GetUser · EntityNotExist.User".equals(e.getMessage()))throw e;
                }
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
        changeSystem(name,before,after);
        db.update("update test_targets set policies=? where id=?",json.valueToTree(after).toString(),id);
        row.put("cloudTarget",name);
    }
    void apply(Ledger ledger,String family,ObjectNode row){
        if(!enabled||!row.path("status").asText().equals("已批准"))return;
        verifyOperator();
        Path journal=home.resolve("pending.json");
        require(!Files.exists(journal),status());
        var intent=json.createObjectNode().put("operator",operator).put("family",family).put("time",Instant.now().toString());
        intent.set("approval",row.deepCopy());
        try{Files.writeString(journal,intent.toString(),StandardOpenOption.CREATE_NEW);}
        catch(Exception e){throw blocked("无法建立测试执行记录");}
        receipts.clear();
        writing=true;
        try{
            if(family.equals("oss"))syncOss(ledger,row);
            else account(ledger,family,row);
            row.put("cloudOperator",operator).put("cloudAt",Instant.now().toString()).set("receipts",json.valueToTree(receipts));
            org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(
                new org.springframework.transaction.support.TransactionSynchronization(){
                    public void afterCommit(){try{Files.delete(journal);}catch(Exception ignored){}}
                });
        }catch(RuntimeException e){
            String detail=e instanceof Problem?e.getMessage():"执行异常";
            boolean changed=mutationAttempted;
            try{
                intent.put("failure",detail).set("receipts",json.valueToTree(receipts));
                Files.writeString(journal,intent.toString());
                if(!changed)Files.delete(journal);
            }catch(Exception ignored){}
            throw blocked(detail+(changed?"。可能部分生效，已暂停写入，请核对云端。":"。未执行写入。"));
        }finally{writing=false;mutationAttempted=false;}
    }
    boolean mutationAttempted;
}

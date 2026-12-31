package safe;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.*;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.transaction.support.TransactionTemplate;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

class DeliveryGroupsTest {
    @TempDir Path temp;
    final ObjectMapper json=new ObjectMapper();
    final MockHttpSession session=new MockHttpSession();
    Ledger l;
    TransactionTemplate tx;
    // This fixture has no network path to RAM. An unexpected API call fails the test.
    class Cloud extends TestRam {
        final Map<String,Set<String>> bindings=new HashMap<>(),people=new HashMap<>();
        final Set<String> rotated=new HashSet<>();
        final Map<String,String> keys=new HashMap<>(),originalNames=new HashMap<>(),groupIds=new HashMap<>();
        String failRename,noLogin;
        boolean readOnly,denyTrail,denyRamTime;
        final Set<String> deleted=new HashSet<>(),createdUsers=new HashSet<>();
        String resourcePolicy;
        String instanceRole="";
        String issuedPolicy;
        boolean failDelete,failKeyList,loginCreated,changeLinkedMembers;
        final Map<String,JsonNode> linkedDocuments=new HashMap<>();
        Cloud(Path path) throws Exception{
            super(DeliveryGroupsTest.this.json,true,path.toString(),18780,false);
            operator="ceshi";operatorArn="acs:ram::123:user/ceshi";
        }
        final List<String> protectedIds=new ArrayList<>();
        @Override void preflightDelivery(ObjectNode row){assertTrue(row.has("policy"));}
        @Override void protectDelivery(ObjectNode row,String principal){protectedIds.add(principal);}
        @Override void verifyOperator(){}
        @Override Map<String,Policy> catalog(boolean refresh){return Map.of();}
        @Override Set<String> names(Op op,String key,String value,String group,String element){
            if(op==Op.ListGroupsForUser)return new HashSet<>();
            return new HashSet<>((op==Op.ListUsersForGroup?people:bindings).getOrDefault(value,Set.of()));
        }
        @Override JsonNode call(Op op,String... args){
            if(readOnly)assertTrue(op.name().matches("(Get|List|Describe).*"),op.name());
            var result=json.createObjectNode();
            String name=args.length>1?args[1]:"";
            switch(op){
                case GetAccessKeyLastUsedInfo -> {
                    assertEquals("AccessKey",args[0]);
                    if(denyTrail)throw new Ledger.Problem(403,"private");
                    result.put("AccessKeyId",args[1]).put("AccountId","123").put("AccountType","ram-user")
                        .put("UsedTimestamp",1735200000000L)
                        .put("Detail","{\"sourceIpAddress\":\"192.0.2.1\",\"eventTime\":\"2024-12-26T08:00:00Z\"}");
                }
                case GetAccessKeyLastUsed -> {
                    assertEquals("UserName",args[0]);
                    assertEquals("UserAccessKeyId",args[2]);
                    assertFalse(name.isBlank()||args[3].isBlank());
                    if(denyRamTime)throw new Ledger.Problem(403,"private");
                    result.putObject("AccessKeyLastUsed").put("LastUsedDate","2024-12-26T08:00:00Z");
                }
                case DescribeMetricList -> {
                    long end=Long.parseLong(args[7]);
                    var points=result.putArray("Datapoints");
                    if(args[3].equals("UserInternetSend")){
                        points.addObject().put("timestamp",end).put("Sum",1200);
                        if(args.length==12)result.put("NextToken","page-two");
                        else points.addObject().put("timestamp",end-Long.parseLong(args[9])*1000).put("Value",300);
                    }
                    result.put("Datapoints",points.toString());
                }
                case ListUsers -> {
                    boolean first=args.length==2;
                    result.put("IsTruncated",first);
                    if(first)result.put("Marker","more");
                    var users=result.putObject("Users").putArray("User");
                    for(String n:first?List.of("ceshi","safe-lab-wang"):List.of("external","outside"))
                        users.addObject().put("UserName",n).put("UserId","uid-"+n);
                }
                case ListUsersForGroup -> {
                    var users=result.putObject("Users").putArray("User");
                    for(String user:people.get(name))users.addObject().put("UserName",user).put("UserId","uid-"+user);
                }
                case ListPoliciesForGroup,ListPoliciesForUser -> {
                    var ps=result.putObject("Policies").putArray("Policy");
                    for(String p:bindings.getOrDefault(name,Set.of()))
                        ps.addObject().put("PolicyType",p.split("/")[0]).put("PolicyName",p.split("/")[1]);
                }
                case GetPolicy -> result.putObject("Policy").put("DefaultVersion","v1");
                case GetPolicyVersion -> {
                    var version=result.putObject("PolicyVersion");
                    if(linkedDocuments.containsKey(args[3]))version.set("PolicyDocument",linkedDocuments.get(args[3]));
                    else version.putObject("PolicyDocument").put("Version","1")
                        .putArray("Statement").addObject().put("Action","oss:ListBuckets").put("Effect","Allow").put("Resource","*");
                }
                case ListGroupsForUser -> {
                    var groups=result.putObject("Groups").putArray("Group");
                    if(name.equals("old-user")&&people.containsKey("old-team"))
                        groups.addObject().put("GroupName","old-team").put("GroupId","fixture-legacy");
                }
                case GetAccountAlias -> result.put("AccountAlias","fixture");
                case ListGroups -> {
                    result.put("IsTruncated",false).putObject("Groups").putArray("Group")
                        .addObject().put("GroupId","fixture-legacy").put("GroupName","old-team");
                }
                case GetGroup -> {
                    if(!people.containsKey(name))throw blocked("GetGroup · EntityNotExist.Group");
                    String uid=name.startsWith("old-team")?"fixture-legacy":name.startsWith("safe-team-ak-")?"fixture-ak-group":"fixture-group";
                    result.putObject("Group").put("GroupId",groupIds.getOrDefault(name,uid)).put("GroupName",name);
                }
                case ListPolicyAttachments -> {
                    if(!args[3].contains("@group.")){result.put("TotalCount",0);break;}
                    result.put("TotalCount",resourcePolicy==null?0:1);
                    if(resourcePolicy!=null)result.putObject("PolicyAttachments").putArray("PolicyAttachment").addObject()
                        .put("PrincipalName",args[3]).put("PrincipalType","IMSGroup").put("ResourceGroupId","rg-test")
                        .put("PolicyType","Custom").put("PolicyName",resourcePolicy);
                }
                case DetachPolicy -> {
                    assertEquals("rg-test",name);
                    assertEquals(resourcePolicy,args[9]);
                    resourcePolicy=null;
                }
                case GetLoginProfile -> {
                    if(name.equals(noLogin)||!loginCreated&&name.equals("safe-member-ram-xiaoyang"))throw blocked("GetLoginProfile · EntityNotExist.LoginProfile");
                    result.putObject("LoginProfile").put("MFABindRequired",true);
                }
                case CreateLoginProfile -> {
                    if(name.equals("safe-member-ram-xiaoyang"))loginCreated=true;
                    result.putObject("LoginProfile").put("MFABindRequired",true);
                }
                case UpdateGroup -> {
                    if(name.equals(failRename))throw blocked("模拟第二组改名失败");
                    String uid=call(Op.GetGroup,"GroupName",name).at("/Group/GroupId").asText();
                    groupIds.remove(name);
                    groupIds.put(args[3],uid);
                    assertNull(people.put(args[3],people.remove(name)));
                    if(bindings.containsKey(name))bindings.put(args[3],bindings.remove(name));
                }
                case CreateRole -> assertEquals(name.startsWith("safe-lab-sts-"),args[3].contains("ceshi"));
                case AssumeRole -> {
                    issuedPolicy=args[7];
                    result.putObject("Credentials").put("AccessKeyId","fixture-id")
                        .put("AccessKeySecret","fixture-only").put("SecurityToken","fixture-token").put("Expiration","2030-01-01T00:00:00Z");
                }
                case DescribeInstances -> result.putObject("Instances").putArray("Instance").addObject().put("InstanceId","i-fixture").putObject("Tags").putArray("Tag").addObject().put("TagKey","SafeProject").put("TagValue","alpha");
                case DescribeInstanceRamRole -> result.put("TotalCount",1).putObject("InstanceRamRoleSets").putArray("InstanceRamRoleSet")
                    .addObject().put("InstanceId","i-fixture").put("RamRoleName",instanceRole);
                case AttachInstanceRamRole -> instanceRole=args[3];
                case DetachInstanceRamRole -> instanceRole="";
                case DeletePolicy -> assertTrue(name.startsWith("safe-lab-svc-"));
                case CreateUser -> {
                    assertTrue(createdUsers.add(name));
                    // Reusing a renamed user's old login creates a different cloud UID.
                    if(originalNames.containsValue(name))originalNames.put(name,name+"-new");
                }
                case CreateGroup -> assertNull(people.put(name,new HashSet<>()));
                case CreatePolicy,CreatePolicyVersion -> {
                    if(name.startsWith("safe-lab-json-")||name.startsWith("safe-lab-p-")||name.startsWith("safe-lab-ak-p-"))
                        linkedDocuments.put(name,l.parse(args[3]));
                }
                case LookupEvents -> {
                    int attr=List.of(args).indexOf("LookupAttribute.1.Key");
                    assertTrue(attr>=0&&Set.of("EventAccessKeyId","EventName").contains(args[attr+1]));
                    if("EventName".equals(args[attr+1]))assertEquals("ConsoleSignin",args[attr+3]);
                    result.putArray("Events");
                }
                case GetUser -> {
                    if(deleted.contains(name)||(name.startsWith("safe-member-")||name.startsWith("safe-project-"))&&!createdUsers.contains(name))throw blocked("GetUser · EntityNotExist.User");
                    result.putObject("User").put("UserName",name).put("UserId","uid-"+originalNames.getOrDefault(name,name))
                        .put("LastLoginDate","2026-12-22T12:00:00Z");
                }
                case AttachPolicyToGroup,AttachPolicyToRole,AttachPolicyToUser -> {
                    bindings.computeIfAbsent(name,x->new HashSet<>()).add("Custom/"+args[5]);
                    if(changeLinkedMembers&&name.equals("old-team"))people.get(name).add("concurrent");
                }
                case DetachPolicyFromGroup,DetachPolicyFromRole,DetachPolicyFromUser -> assertTrue(bindings.get(name).remove("Custom/"+args[5]));
                case AddUserToGroup -> people.computeIfAbsent(name,x->new HashSet<>()).add(args[3]);
                case RemoveUserFromGroup -> assertTrue(people.get(name).remove(args[3]));
                case CreateAccessKey -> {
                    if("Inactive".equals(keys.get(name))){
                        assertTrue(rotated.add(name));
                        result.putObject("AccessKey").put("AccessKeyId","fixture-new-"+name+"-new1").put("AccessKeySecret","fixture-rotated");
                        break;
                    }
                    assertNull(keys.put(name,"Active"));
                    result.putObject("AccessKey").put("AccessKeyId","fixture-"+originalNames.getOrDefault(name,name)).put("AccessKeySecret","fixture-sensitive");
                }
                case ListAccessKeys -> {
                    if(failKeyList)throw blocked("模拟密钥列表不可读");
                    var entries=result.putObject("AccessKeys").putArray("AccessKey");
                    if(rotated.contains(name))entries.addObject().put("AccessKeyId","fixture-new-"+name+"-new1")
                        .put("Status","Active").put("CreateDate","2026-12-28T00:00:00Z");
                    if(name.equals("external")||name.equals("two-project-keys"))entries.addObject().put("AccessKeyId","fixture-second-key").put("Status","Inactive");
                    if(keys.containsKey(name))entries.addObject().put("AccessKeyId","fixture-"+originalNames.getOrDefault(name,name))
                        .put("Status",keys.get(name)).put("CreateDate","2024-01-01T00:00:00Z");
                    if(name.equals("outside")&&keys.containsKey("outside-other"))entries.addObject().put("AccessKeyId","fixture-outside-other")
                        .put("Status",keys.get("outside-other")).put("CreateDate","2024-01-02T00:00:00Z");
                }
                case DeleteAccessKey -> assertNotNull(keys.remove(args[3].equals("fixture-outside-other")?"outside-other":name));
                case DeleteLoginProfile -> deleted.add("login/"+name);
                case DeleteGroup,DeleteRole,DeleteUser -> {
                    if(failDelete)throw blocked("模拟云端回收失败");
                    assertTrue(bindings.getOrDefault(name,Set.of()).isEmpty());
                    assertTrue(people.getOrDefault(name,Set.of()).isEmpty());
                    assertFalse(keys.containsKey(name));
                    assertTrue(deleted.add(name));
                }
                case UpdateUser -> {
                    String next=args[3];
                    assertTrue(createdUsers.remove(name));assertTrue(createdUsers.add(next));
                    originalNames.put(next,originalNames.getOrDefault(name,name));
                    if(keys.containsKey(name))keys.put(next,keys.remove(name));
                    if(bindings.containsKey(name))bindings.put(next,bindings.remove(name));
                }
                case UpdateAccessKey -> keys.put(name,args[5]);
                default -> fail(op.name());
            }
            return result;
        }
    }
    void send(String actor,String action,String payload){
        send(actor,action,payload,"test-ram");
    }
    void send(String actor,String action,String payload,String confirmation){
        var response=tx.execute(s->{
            try{return l.change(()->actor,UUID.randomUUID(),new Ledger.Command(l.version(),action,l.parse(payload),"proof"),confirmation,session);}
            catch(RuntimeException e){throw e;}
            catch(Exception e){throw new AssertionError(e);}
        });
        assertEquals(true,response.get("connected"),action);
        assertEquals("已连接控制账号 ceshi",response.get("cloudState"),action);
    }
    @Test @EnabledIfEnvironmentVariable(named="SAFE_PIPELINE_FIXTURE",matches=".+")
    void pipelineBinding() throws Exception{
        var fixture=Path.of(System.getenv("SAFE_PIPELINE_FIXTURE"));
        var source=new DriverManagerDataSource("jdbc:mysql://127.0.0.1:33987/safe_delivery_test?connectionTimeZone=UTC","fixture",System.getenv("SAFE_DELIVERY_TEST_PASSWORD"));
        var db=new JdbcTemplate(source);
        tx=new TransactionTemplate(new DataSourceTransactionManager(source));
        var path=Files.createDirectory(temp.resolve("ram-test"));
        Files.writeString(path.resolve("account.sha256"),"0".repeat(64));
        Files.createSymbolicLink(path.resolve("pipeline.json"),fixture.resolve("pipeline.json"));
        var ram=new Cloud(path);
        l=new Ledger(db,json,null,null,ram);
        l.mysql=true;
        db.update("insert into cloud_context values(1,?)",ram.pin);
        Ledger.NAMES.forEach((login,n)->db.update("insert into members(login,display_name,password_hash) values(?,?,'fixture')",login,n));
        send("wang","project","""
            {"name":"独立绑定验证","customer":"验收","deadline":"2030-01-01T10:00:00Z","targetBytes":50000000000,"targetSeconds":36000,"memberIds":["zhao"]}
            """);
        var pid=db.queryForObject("select public_id from projects",String.class);
        var input=(ObjectNode)json.readTree(fixture.resolve("sample.json").toFile());
        var expected=input.get("ids");
        input.remove(List.of("customer","projectId"));
        input.put("project",pid);
        assertThrows(Ledger.Problem.class,()->l.pipelineBatches(()->"zhou",input));
        var list=l.pipelineBatches(()->"wang",json.createObjectNode().put("project",pid));
        var available=new HashSet<Long>();
        for(var row:list.path("batches"))assertTrue(available.add(row.get("id").asLong()));
        for(var id:expected)assertTrue(available.contains(id.asLong()));
        assertTrue(available.size()>expected.size());
        var preview=l.pipelineBatches(()->"wang",input);
        System.out.println("Pipeline list size="+available.size());
        assertEquals(expected.size(),preview.get("batches").size());
        var body=l.parse("""
            {"op":"new-delivery","title":"绑定验证","sender":"赵佳俊","plannedAt":"2029-01-01T10:00","due":"2029-01-02T10:00",
             "target":"","readSource":"oss://source/data1/","viewers":["*"]}
            """).put("project",pid).put("manifest",preview.get("key").asText());
        body.set("pipeline",input);
        send("wang","flow",body.toString());
        var links=db.queryForList("select board_batch_id from delivery_batches",String.class);
        assertEquals(expected.size(),links.size());
        for(var id:expected)assertTrue(links.contains("pipeline:"+id.asText()));
        l.pipeline.sync();
        var order=json.valueToTree(l.workspace(()->"wang")).at("/projects/0/deliveries/0");
        assertEquals("待审批",order.path("status").asText());
        assertEquals(expected.size(),order.path("pipelineProgress").size());
        assertFalse(preview.has("bytes"));
        assertEquals(1,db.queryForObject("select count(*) from deliveries where hours_only and target_bytes=0",Integer.class));
        assertEquals(expected.size(),db.queryForObject("select count(*) from delivery_batches where total_bytes=0",Integer.class));
        assertFalse(order.has("pipelineBytes"));
        assertFalse(order.has("gb"));
        assertFalse(order.has("pipelineHours"));
        double seconds=0,packaged=0;
        for(var part:order.path("pipelineProgress")){
            assertFalse(part.has("stale"));
            assertFalse(part.has("bytes"));
            assertFalse(part.has("uploaded"));
            assertTrue(part.path("packagedSeconds").isNumber());
            assertTrue(part.path("totalSeconds").isNumber());
            seconds+=part.get("totalSeconds").asDouble();
            packaged+=part.get("packagedSeconds").asDouble();
            assertEquals(Math.round(part.get("totalSeconds").asDouble()),db.queryForObject(
                "select duration_seconds from delivery_batches where board_batch_id=?",Long.class,"pipeline:"+part.get("id")));
        }
        assertEquals(seconds/3600,preview.get("hours").asDouble(),1e-8);
        assertEquals(packaged/3600,preview.get("packagedHours").asDouble(),1e-8);
        assertEquals(packaged/3600,order.get("packagedHours").asDouble(),1e-8);
        assertEquals(seconds/3600,order.get("totalHours").asDouble(),1e-8);
        var legacy=(ObjectNode)order.deepCopy();
        for(var part:legacy.at("/sourceManifest/batches"))((ObjectNode)part).remove(List.of("packagedSeconds","totalSeconds"));
        legacy.remove(List.of("packagedHours","totalHours"));
        l.pipeline.attach(legacy,false);
        assertEquals(packaged/3600,legacy.get("packagedHours").asDouble(),1e-8);
        assertEquals(seconds/3600,legacy.get("totalHours").asDouble(),1e-8);
        assertTrue(ram.keys.isEmpty());
        System.out.println("Pipeline verified batch count="+links.size()+", hours only, no RAM issuance");
    }
    @Test void loginFailureIsolation(){
        var window=new SafeApplication.LoginWindow();
        for(int i=0;i<12;i++)window.blocked("joe",1000,true);
        assertTrue(window.blocked("Joe",1001,false));
        assertFalse(window.blocked("other",1001,false));
        assertFalse(window.blocked("joe",61000,false));
    }
    @Test void taggedImageAndKeyPair(){
        var scope=json.createObjectNode();scope.putArray("Project").add("A");
        var doc=json.createObjectNode();
        var rules=doc.putArray("Statement");
        rules.addObject().put("Effect","Allow").put("Resource","*").putArray("Action").add("ecs:DescribeSnapshots").add("ecs:DescribeDisks");
        for(String pair:List.of("DeleteKeyPairs:keypair","DeleteImage:image","CreateImage:instance","CreateImage:image","CreateSnapshot:disk","CreateSnapshot:snapshot")){
            var parts=pair.split(":");
            boolean create=parts[0].startsWith("Create")&&Set.of("image","snapshot").contains(parts[1]);
            var s=rules.addObject().put("Effect","Allow").put("Action","ecs:"+parts[0]).put("Resource","acs:ecs:*:123:"+parts[1]+"/*");
            var eq=s.putObject("Condition").putObject("StringEquals");
            String key=(create?InstanceTags.CREATE:InstanceTags.EXISTING)+"Project";
            eq.put(key,"A");
            InstanceTags.validateScope(doc,scope);
            eq.put(key,"B");
            assertThrows(Ledger.Problem.class,()->InstanceTags.validateScope(doc,scope));
            eq.put(key,"A");
        }
    }
    @Test void packagingScope(){
        var role=json.createObjectNode().put("cloudAccount","1234567890123456").put("ossAccess",ProjectRoles.PACKAGING)
            .put("readSource","oss://egoscale-tasks/raw/\noss://egoscale-tasks/undistort_raw/\noss://egoscale-v4/1/\noss://egoscale-deliver/").put("until",1900000000000L);
        role.set("permissions",json.valueToTree(ProjectRoles.TEMPLATE));
        var doc=ProjectRoles.policy(role);
        var rules=doc.path("Statement");
        assertEquals(2,rules.valueStream().filter(s->s.path("Action").asText().equals("ecs:*")).count());
        assertFalse(doc.toString().contains("SafeProject"));
        for(var s:rules){
            assertTrue(s.at("/Condition/DateLessThan").has("acs:CurrentTime"));
            if(s.path("Action").asText().equals("ecs:*"))assertTrue(s.path("Resource").asText().endsWith(":instance/*"));
        }
        assertTrue(rules.get(0).get("Action").toString().contains("ecs:DescribeInstances"));
        assertEquals("Deny",rules.get(1).get("Effect").asText());
        assertFalse(doc.toString().contains("AllocateEipAddress"));
        var upload=role.deepCopy().put("uploadNetwork",true).put("until",1900000000123L)
            .put("readSource","oss://egoscale-v3/\noss://egoscale-v4/\noss://egoscale-v5/\noss://egoscale-v6/\noss://egoscale-deliver/\noss://egoscale-tasks/raw/\noss://egoscale-tasks/undistort_raw/");
        var full=ProjectRoles.policy(upload);
        var parts=PolicyDraft.parts(full,false);
        assertEquals(2,parts.size());
        assertTrue(full.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8).length>6144);
        var combined=json.createArrayNode();
        for(var part:parts){
            PolicyDraft.validate(part,false);
            assertTrue(part.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8).length<=6144);
            part.get("Statement").forEach(combined::add);
        }
        assertEquals(full.get("Statement"),combined);
        var ops=new TreeSet<String>();
        for(var s:combined){
            assertEquals("2030-03-17T17:46:40.123Z",s.at("/Condition/DateLessThan/acs:CurrentTime").asText());
            for(var a:s.path("Action")){
                String op=a.asText(),res=s.get("Resource").toString();
                if(op.startsWith("cms:")||op.contains("EipAddress")||op.contains("CommonBandwidthPackage")){
                    ops.add(op);
                    if(op.startsWith("vpc:"))assertTrue(res.contains("acs:vpc:*:1234567890123456:"));
                }
                if(op.equals("oss:PutObject")){
                    assertFalse(res.contains("egoscale-tasks"));
                    assertTrue(res.contains("egoscale-deliver/*"));
                }
                if(op.equals("oss:GetBucketInfo"))assertEquals(6,s.path("Resource").size());
                if(op.equals("oss:ListObjects")&&res.contains("egoscale-tasks"))
                    assertEquals(2,s.at("/Condition/StringLike/oss:Prefix").size());
            }
        }
        assertEquals(13,ops.size());
        assertTrue(ops.containsAll(Set.of("cms:DescribeMetricMetaList","cms:QueryMetricList","vpc:DeleteCommonBandwidthPackage","vpc:ReleaseEipAddress")));
        role.put("deliveryTags","worker\nteam=blue");
        String custom=ProjectRoles.policy(role).toString();
        assertTrue(custom.contains("acs:RequestTag/worker")&&custom.contains("acs:ResourceTag/team")&&custom.contains("blue"));
        assertFalse(custom.contains("delivery_transfer_worker"));
        assertThrows(Ledger.Problem.class,()->ProjectRoles.deliveryTags("team=*"));
    }
    @Test void workbenchScope(){
        var scope=json.createObjectNode();scope.putArray("Project").add("A");
        var doc=json.createObjectNode();
        var rules=doc.putArray("Statement");
        var login=rules.addObject().put("Effect","Allow").put("Action","ecs-workbench:LoginECSInstance").put("Resource","acs:ecs:*:123:instance/*");
        var tags=login.putObject("Condition").putObject("StringEquals");
        tags.put("acs:ResourceTag/Project","A");
        InstanceTags.validateScope(doc,scope);
        rules.addObject().put("Effect","Allow").put("Action","ecs-workbench:ChatMessages").put("Resource","*");
        var classic=login.deepCopy().put("Action","ecs-workbench:LoginInstance").put("Resource","acs:ecs-workbench:cn-shenzhen:123:workbench/*");
        rules.add(classic);
        InstanceTags.validateScope(doc,scope);
        classic.remove("Condition");
        assertThrows(Ledger.Problem.class,()->InstanceTags.validateScope(doc,scope));
        classic.set("Condition",login.get("Condition").deepCopy());
        tags.put("acs:ResourceTag/Project","B");
        assertThrows(Ledger.Problem.class,()->InstanceTags.validateScope(doc,scope));
        rules.addObject().put("Effect","Allow").put("Action","ecs-workbench:LoginECSInstance").put("Resource","*");
        assertThrows(Ledger.Problem.class,()->InstanceTags.validateScope(doc,json.createObjectNode()));
    }
    @Test void securityGroupTags(){
        var scope=json.createObjectNode();scope.putArray("Project").add("A").add("B");
        var doc=json.createObjectNode();
        var rules=doc.putArray("Statement");
        var reads=rules.addObject().put("Effect","Allow").put("Resource","*").putArray("Action");
        reads.add("ecs:DescribeSnapshotBusinessStatus");
        InstanceTags.validateScope(doc,scope);
        reads.removeAll();
        reads.add("ecs:DescribeSecurityGroups").add("ecs:DescribeNetworkInterfaces");
        InstanceTags.validateScope(doc,scope);
        reads.add("ecs:ModifyNetworkInterfaceAttribute");
        assertThrows(Ledger.Problem.class,()->InstanceTags.validateScope(doc,scope));
        reads.remove(2);
        var target=rules.addObject().put("Effect","Allow").put("Resource","acs:ecs:*:123:securitygroup/*");
        var binding=target.putArray("Action").add("ecs:LeaveSecurityGroup");
        target.putObject("Condition").putObject("DateLessThan").put("acs:CurrentTime","2030-01-01T00:00:00Z");
        InstanceTags.validateScope(doc,scope);
        for(String type:List.of("*","acs:ecs:*:123:instance/*","acs:ecs:*:123:eni/*")){
            target.put("Resource",type);
            assertThrows(Ledger.Problem.class,()->InstanceTags.validateScope(doc,scope));
        }
        target.put("Resource","acs:ecs:cn-shenzhen:123:securitygroup/*");
        binding.insert(0,"ecs:JoinSecurityGroup");
        InstanceTags.validateScope(doc,scope);
        binding.add("ecs:ModifyInstanceAttribute");
        InstanceTags.validateScope(doc,scope);
        target.put("Resource","acs:ecs:cn-shenzhen:123:instance/*");
        assertThrows(Ledger.Problem.class,()->InstanceTags.validateScope(doc,scope));
        target.put("Resource","acs:ecs:cn-shenzhen:123:securitygroup/*");
        binding.remove(2);
        binding.remove(0);
        for(String op:List.of("ecs:AuthorizeSecurityGroup","ecs:DeleteSecurityGroup","ecs:ModifyInstanceAttribute")){
            binding.add(op);
            assertThrows(Ledger.Problem.class,()->InstanceTags.validateScope(doc,scope));
            binding.remove(1);
        }
        var change=target.deepCopy().put("Action","ecs:ModifyInstanceAttribute");
        change.withObject("/Condition/StringEquals").put("acs:ResourceTag/Project","A");
        rules.add(change);
        InstanceTags.validateScope(doc,scope);
        change.put("Resource","*");
        assertThrows(Ledger.Problem.class,()->InstanceTags.validateScope(doc,scope));
        rules.remove(rules.size()-1);
        for(String action:List.of("CreateSecurityGroup","DescribeSecurityGroupAttribute","JoinSecurityGroup","LeaveSecurityGroup",
                "AuthorizeSecurityGroup","AuthorizeSecurityGroupEgress","RevokeSecurityGroup","RevokeSecurityGroupEgress",
                "ModifySecurityGroupRule","ModifySecurityGroupEgressRule","DeleteSecurityGroup")){
            var rule=rules.addObject().put("Action","ecs:"+action).put("Effect","Allow").put("Resource","*");
            String prefix=action.equals("CreateSecurityGroup")?"acs:RequestTag/":"acs:ResourceTag/";
            var eq=rule.putObject("Condition").putObject("StringEquals");
            eq.put(prefix+"Project","C");
            assertThrows(Ledger.Problem.class,()->InstanceTags.validateScope(doc,scope));
            eq.put(prefix+"Project",action.equals("JoinSecurityGroup")?"B":"A");
            InstanceTags.validateScope(doc,scope);
        }
        rules.addObject().put("Action","ecs:TagResources").put("Effect","Allow").put("Resource","*");
        assertThrows(Ledger.Problem.class,()->InstanceTags.validateScope(doc,scope));
    }
    @Test void expiryCannotBeRemoved(){
        var key=json.createObjectNode().put("batch","A").put("until",12345);
        var change=json.createObjectNode();
        var doc=change.putObject("approvedDocument");
        var s=ProjectRoles.statement(doc,List.of("oss:GetObject"),"*",12345);
        DeliveryGroups.checkExpiry(key,change);
        s.remove("Condition");
        assertThrows(Ledger.Problem.class,()->DeliveryGroups.checkExpiry(key,change));
    }
    @Test void allInstanceListingDoesNotExemptWrites(){
        var input=json.createObjectNode();
        var doc=input.putObject("document").put("Version","1");
        doc.putObject("applicationTags").putArray("test").add("cash");
        var view=ProjectRoles.statement(doc,List.of("ecs:DescribeInstances","vpc:DescribeVpcs","tag:ListTagKeys","tag:ListTagValues","ecs:ListTagResources"),"*",0);
        for(String action:List.of("ecs:DeleteKeyPairs","ecs:AttachKeyPair","ecs:DetachKeyPair","tag:TagResources"))
            assertFalse(InstanceTags.auxiliary(action));
        for(String op:List.of("ecs:CreateKeyPair","ecs:ImportKeyPair")){
            assertFalse(InstanceTags.auxiliary(op));
            var key=ProjectRoles.statement(doc,List.of(op),"acs:ecs:*:123:keypair/*",0);
            assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,json.createObjectNode(),true,false));
            var eq=key.putObject("Condition").putObject("StringEquals").put("acs:RequestTag/test","wrong");
            assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,json.createObjectNode(),true,false));
            eq.put("acs:RequestTag/test","cash");
        }
        assertFalse(InstanceTags.auxiliary("tag:UntagResources"));
        var change=ProjectRoles.statement(doc,List.of("ecs:StopInstance"),"*",0);
        var row=json.createObjectNode();
        assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,row,false,false));
        change.putObject("Condition").putObject("StringEquals").put("acs:ResourceTag/test","cash");
        PolicyDraft.save(input,row,true,false);
        assertFalse(row.at("/approvedDocument/Statement/0").has("Condition"));
        view.withArray("Action").add("ecs:DeleteInstance");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,row,true,false));
    }
    @Test void fullManagementNeedsTagsAndDeny(){
        var input=json.createObjectNode();
        var doc=input.putObject("document").put("Version","1");
        var row=json.createObjectNode();
        var full=ProjectRoles.statement(doc,List.of("ecs:*"),"*",0).put("Action","ecs:*");
        var eq=full.putObject("Condition").putObject("StringEquals").put("acs:ResourceTag/test","cash");
        doc.putObject("applicationTags").putArray("test").add("cash");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,row,false,false));
        var deny=ProjectRoles.statement(doc,InstanceTags.TAG_WRITES,"*",0).put("Effect","Deny");
        ProjectRoles.statement(doc,List.of(InstanceTags.BEHAVIOR),"*",0);
        assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,row,false,false));
        var release=ProjectRoles.statement(doc,InstanceTags.RELEASE,"*",0).put("Effect","Deny");
        release.set("Condition",full.get("Condition").deepCopy());
        PolicyDraft.save(input,row,false,false);
        assertEquals("Deny",row.at("/requestedDocument/Statement/3/Effect").asText());
        release.put("Resource","acs:ecs:cn-shenzhen:*:instance/*");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,row,true,false));
        release.put("Resource","*").put("Effect","Allow");
        PolicyDraft.save(input,row,true,false);
        assertEquals("Allow",row.at("/approvedDocument/Statement/3/Effect").asText());
        release.putObject("Condition").putObject("StringEquals").put("acs:ResourceTag/test","other");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,row,true,false));
        release.set("Condition",full.get("Condition").deepCopy());
        PolicyDraft.save(input,row,false,false);
        PolicyDraft.save(input,row,true,false);
        deny.putObject("Condition").putObject("DateLessThan").put("acs:CurrentTime","2027-01-01T00:00:00Z");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,row,true,false));
        deny.remove("Condition");
        eq.removeAll().put("acs:RequestTag/test","cash");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,row,true,false));
        full.remove("Condition");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,row,true,false));
    }
    @Test void independentApplicationTags(){
        var input=json.createObjectNode();
        var doc=input.putObject("document").put("Version","1");
        var rule=ProjectRoles.statement(doc,List.of("ecs:*"),"*",0);
        var row=json.createObjectNode();
        PolicyDraft.save(input,row,false,false);
        var tags=doc.putObject("applicationTags");
        tags.putArray("Project").add("A").add("B");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,row,false,false));
        rule.put("Action","*");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,row,true,false));
        rule.put("Action","ecs:StopInstance");
        var eq=rule.putObject("Condition").putObject("StringEquals").put("acs:ResourceTag/Project","A");
        ProjectRoles.statement(doc,InstanceTags.VIEW_READS,"*",0);
        PolicyDraft.save(input,row,true,false);
        assertFalse(row.path("approvedDocument").has("applicationTags"));
        assertEquals(tags,row.path("approvedScope"));
        eq.put("acs:ResourceTag/Project","C");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,row,true,false));
        rule.put("Action","ecs:RunInstances");
        eq.removeAll().put("acs:RequestTag/Project","B");
        PolicyDraft.save(input,row,true,false);
        rule.put("Action","ecs:TagResources");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,row,true,false));
    }
    @Test void enforceProjectTags(){
        var role=json.createObjectNode().put("tag","project-42").put("consoleReads",true);
        role.putArray("permissions").add("create");
        var testGroup=json.createObjectNode().put("root",42);
        var policy=ProjectRoles.policy(role);
        testGroup.set("approvedDocument",policy);
        InstanceTags.validate(testGroup,testGroup,true);
        assertTrue(InstanceTags.CREATION_READS.containsAll(List.of("vpc:DescribeVpcs","vpc:DescribeVSwitches","ecs:DescribeSecurityGroups","ecs:DescribeZones","ecs:DescribeImages")));
        assertTrue(InstanceTags.CREATION_READS.stream().allMatch(a->a.contains(":Describe")&&!a.equals("ecs:DescribeInstances")));
        assertEquals(1,policy.at("/Statement/0/Condition/StringEquals").size());
        InstanceTags.session(testGroup,"SafeProject","project-42");
        assertEquals(2,testGroup.at("/sessionDocument/Statement").size());
        var team=json.createObjectNode().put("root",42).put("teamOp","create");
        var doc=team.putObject("requestedDocument").put("Version","1");
        var rule=ProjectRoles.statement(doc,List.of("ecs:RunInstances"),"*",0);
        assertThrows(Ledger.Problem.class,()->InstanceTags.validate(team,team,false));
        var eq=rule.putObject("Condition").putObject("StringEquals").put("acs:RequestTag/SafeProject","project-pending");
        InstanceTags.validate(team,team,false);
        assertEquals("project-42",eq.path("acs:RequestTag/SafeProject").asText());
        team.set("approvedDocument",doc);
        rule.put("Action","ecs:DeleteInstance");
        assertThrows(Ledger.Problem.class,()->InstanceTags.validate(team,team,true));
        eq.removeAll().put("acs:ResourceTag/SafeProject","project-43");
        assertThrows(Ledger.Problem.class,()->InstanceTags.validate(team,team,true));
        eq.put("acs:ResourceTag/SafeProject","project-42").put("acs:ResourceTag/Env","prod");
        InstanceTags.validate(team,team,true);
        assertThrows(Ledger.Problem.class,()->InstanceTags.session(team,"Env","dev"));
        assertThrows(Ledger.Problem.class,()->InstanceTags.session(team,"SafeProject","project-43"));
        InstanceTags.session(team,"Env","prod");
        assertEquals(doc,team.get("sessionDocument"));
        for(String op:List.of("ecs:*","*","ecs:TagResources","ecs:UntagResources","ecs:DeleteTags")){
            rule.put("Action",op);
            assertThrows(Ledger.Problem.class,()->InstanceTags.validate(team,team,true));
        }
    }
    @Test void sessionScopeAndPersonalIdentity(){
        var g=json.createObjectNode();
        var a=g.putObject("approvedDocument").put("Version","1").putArray("Statement");
        a.addObject().put("Effect","Allow").put("Action","ecs:*").put("Resource","*");
        a.addObject().put("Effect","Allow").put("Action","oss:*").put("Resource","acs:oss:*:*:*");
        a.addObject().put("Effect","Allow").put("Action","oss:GetObject").put("Resource","acs:oss:*:*:demo/a/*")
            .putObject("Condition").putObject("DateLessThan").put("acs:CurrentTime","2030-01-01T00:00:00Z");
        a.addObject().put("Effect","Deny").put("Action","*").put("Resource","*");
        var result=TestRam.sessionScope(g).path("Statement");
        assertEquals(2,result.size());
        assertEquals(a.get(2),result.get(0));
        assertEquals(a.get(3),result.get(1));
        var request=json.createObjectNode();
        request.putArray("requestedPolicies");
        var row=json.createObjectNode();
        PersonalIdentity.baseline(request,row,false);
        assertEquals("Deny",row.at("/requestedDocument/Statement/0/Effect").asText());
        request.putArray("policies").add("AdministratorAccess");
        assertThrows(Ledger.Problem.class,()->PersonalIdentity.baseline(request,row,true));
    }
    void checkPasswordReset(JdbcTemplate db,String before){
        String action="resetMemberPassword";
        var data=json.createObjectNode().put("member","fixture-new")
            .put("newPassword","fixture-replacement").put("confirmation","fixture-replacement");
        for(String actor:List.of("zhou","ceo","fixture-new"))
            assertThrows(Ledger.Problem.class,()->send(actor,action,data.toString(),null));
        for(String target:List.of("cto","ceo","missing"))
            assertThrows(Ledger.Problem.class,()->send("cto",action,data.deepCopy().put("member",target).toString(),null));
        assertThrows(Ledger.Problem.class,()->l.resetMemberPassword("cto",data,"incorrect"));
        assertThrows(Ledger.Problem.class,()->send("cto",action,data.deepCopy().put("confirmation","mismatch").toString(),null));
        db.update("update members set enabled=0 where login='fixture-new'");
        assertThrows(Ledger.Problem.class,()->send("cto",action,data.toString(),null));
        db.update("update members set enabled=1 where login='fixture-new'");
        db.update("insert into member_roles select id,'CTO' from members where login='fixture-new'");
        assertThrows(Ledger.Problem.class,()->send("cto",action,data.toString(),null));
        db.update("delete from member_roles where role_code='CTO' and member_id=(select id from members where login='fixture-new')");
        String sql="select password from users where id='fixture-new'";
        assertEquals(before,db.queryForObject(sql,String.class));
        send("cto",action,data.toString(),null);
        String hash=db.queryForObject(sql,String.class);
        assertTrue(hash.contains("$initial-"));
        assertTrue(new SafeApplication().passwords().matches("fixture-replacement",hash));
        assertEquals("{}",db.queryForObject("select snapshot from java_events where actor='cto' and action='重置员工工作台密码' and target='fixture-new'",String.class));
    }
    private FeishuNotifications verifyNotifications(JdbcTemplate db,Cloud ram) throws Exception{
        db.update("insert into member_roles select id,upper(login) from members where login in ('ceo','cto')");
        db.update("""
            insert into feishu_bindings(member_id,app_id,tenant_key,open_id)
            select id,'cli_test','tenant',concat('ou_',login) from members where login in ('ceo','cto','wang','zhou')
            """);
        class Bot extends FeishuClient {
            Bot(){super(DeliveryGroupsTest.this.json,ram,"https://isolated.invalid");}
            final List<String> messages=new ArrayList<>();
            boolean fail=true;
            String retry;
            String ref,message,patch;
            @Override String sendCard(Settings app,String openId,String uuid,String content) throws java.io.IOException{
                assertEquals("ou_cto",openId);
                assertTrue(content.contains("同意并下发")&&content.contains("个人 AK"));
                ref=json.readTree(content).findValue("ref").asText();
                message="om_"+uuid;
                return message;
            }
            @Override void updateCard(Settings app,String id,String content){
                assertEquals(message,id);
                assertFalse(content.contains("callback"));
                patch=content;
            }
            @Override Optional<Settings> settings(){return Optional.of(new Settings("cli_test","tenant","fixture"));}
            @Override synchronized void sendMessage(Settings app,String openId,String uuid,String text) throws java.io.IOException{
                assertTrue(text.startsWith("【测试工作台】")&&text.endsWith("https://isolated.invalid/apple/"));
                assertFalse(text.contains("private"));
                if(fail&&openId.equals("ou_cto")){retry=uuid;throw new java.io.IOException();}
                if(retry!=null&&openId.equals("ou_cto")){assertEquals(retry,uuid);retry=null;}
                messages.add(openId+text);
            }
        }
        var bot=new Bot();
        var cards=new FeishuActions(db,tx,l,json,bot,ram,"https://isolated.invalid",true,true);
        var job=new FeishuNotifications(db,bot,ram,"https://isolated.invalid",true,cards,
            new FeishuListener(bot,cards,false,true));
        tx.executeWithoutResult(s->{
            s.setRollbackOnly();
            db.update("""
                insert into java_requests values(8888,'program',
                json_object('applicant','wang','status','待审批','purpose','private','id',8888))""");
            job.dispatch();
            assertEquals(1,bot.messages.size());
            assertTrue(bot.messages.getFirst().startsWith("ou_wang【测试工作台】权限申请 #8888 已提交"));
            assertNotNull(bot.retry);
            bot.fail=false;
            db.update("update feishu_outbox set next_at=utc_timestamp(6)");
            job.dispatch();
            job.dispatch();
            assertEquals(2,bot.messages.size());
            assertTrue(bot.messages.getLast().startsWith("ou_cto【测试工作台】权限申请 #8888 待你审批"));
            db.update("update java_requests set data=json_set(data,'$.status','已驳回','$.note','private') where id=8888");
            job.dispatch();
            assertEquals(3,bot.messages.size());
            assertTrue(bot.messages.getLast().startsWith("ou_wang【测试工作台】权限申请 #8888 已驳回"));
            db.update("insert into java_requests values(8889,'program',json_object('applicant','zhou','status','待审批','id',8889))");
            db.update("delete from feishu_bindings where open_id='ou_zhou'");
            db.update("insert into feishu_bindings(member_id,app_id,tenant_key,open_id) select id,'cli_test','tenant','ou_new' from members where login='zhou'");
            db.update("update members set enabled=0 where login='cto'");
            job.dispatch();
            assertEquals(3,bot.messages.size());
        });
        assertEquals(0,db.queryForObject("select count(*) from feishu_outbox",Integer.class));
        class CardCloud extends Cloud {
            CardCloud() throws Exception{super(temp.resolve("ram-test"));}
            int calls;
            boolean unavailable;
            @Override void apply(Ledger ledger,String family,ObjectNode row){
                assertEquals("program",family);
                assertTrue(row.path("policies").isEmpty());
                calls++;
                if(unavailable)throw new Ledger.Problem(502,"private");
                db.update("insert into program_secrets values(8891,'wang',null,'fixture-card','fixture-uid','masked',null,null,'Active')");
                db.update("insert into principals(cloud_uid,external_id,kind,member_id) select ?,'fixture-uid','PERSON_API',id from members where login='wang'",ram.pin);
            }
        }
        var cloud=new CardCloud();
        var ledger=new Ledger(db,json,null,null,cloud);
        ledger.mysql=true;
        var actions=new FeishuActions(db,tx,ledger,json,bot,cloud,"https://isolated.invalid",true,true);
        var socket=org.mockito.Mockito.mock(FeishuListener.class);
        org.mockito.Mockito.when(socket.ready()).thenReturn(true);
        var interactive=new FeishuNotifications(db,bot,cloud,"https://isolated.invalid",true,actions,socket);
        for(String scenario:List.of("approve","reject","web","withdraw","changed","unbind","fail","rebind")){
            tx.executeWithoutResult(t->{
                t.setRollbackOnly();
                bot.ref=bot.patch=null;
                bot.messages.clear();
                cloud.calls=0;
                cloud.unavailable=scenario.equals("fail")||scenario.equals("rebind");
                db.update("""
                    insert into java_requests values(8891,'program',json_object('applicant','wang','id',8891,
                      'status','待审批','purpose','个人 AK','basic',true,'root',0,'requestedPolicies',json_array()))""");
                interactive.dispatch();
                assertNotNull(bot.ref,scenario);
                assertEquals(1,bot.messages.size());
                assertTrue(bot.messages.getFirst().contains("已提交"));
                assertFalse(actions.accept("cli_test","tenant","ou_wang",bot.message,"e",bot.ref,"approve",""));
                assertFalse(actions.accept("cli_test","other","ou_cto",bot.message,"e",bot.ref,"approve",""));
                assertFalse(actions.accept("cli_test","tenant","ou_cto","om_other","e",bot.ref,"approve",""));
                boolean reject=scenario.equals("reject");
                assertTrue(actions.accept("cli_test","tenant","ou_cto",bot.message,"e",bot.ref,
                    reject?"reject":"approve",reject?"请缩小范围":""));
                assertFalse(actions.accept("cli_test","tenant","ou_cto",bot.message,"e2",bot.ref,"approve",""));
                switch(scenario){
                    case "unbind" -> db.update("delete from feishu_bindings where open_id='ou_cto'");
                    case "rebind" -> {
                        db.update("delete from feishu_bindings where open_id='ou_wang'");
                        db.update("insert into feishu_bindings(member_id,app_id,tenant_key,open_id) select id,'cli_test','tenant','ou_rebound' from members where login='wang'");
                    }
                    case "changed" -> db.update("update java_requests set data=json_set(data,'$.purpose','变更') where id=8891");
                    case "web" -> db.update("update java_requests set data=json_set(data,'$.status','已驳回') where id=8891");
                    case "withdraw" -> db.update("update java_requests set data=json_set(data,'$.status','已撤回') where id=8891");
                }
                actions.process();
                actions.process();
                interactive.dispatch();
                assertEquals(switch(scenario){
                    case "approve","reject" -> "DONE";
                    case "fail","rebind" -> "FAILED";
                    default -> "STALE";
                },db.queryForObject("select state from feishu_reviews where ref=?",String.class,bot.ref),scenario);
                assertEquals(scenario.equals("approve")||cloud.unavailable?1:0,cloud.calls);
                if(reject)assertEquals("请缩小范围",db.queryForObject("select reason from approvals where request_id=8891",String.class));
                if(scenario.equals("unbind"))assertNull(bot.patch);
                else if(scenario.equals("changed"))assertTrue(bot.patch.contains("申请已变化"));
                else if(scenario.equals("withdraw"))assertTrue(bot.patch.contains("已撤回"));
                else if(scenario.equals("rebind"))assertEquals(1,bot.messages.size());
                else{
                    String outcome=switch(scenario){case "approve" -> "已通过";case "fail" -> "下发异常";default -> "已驳回";};
                    assertTrue(bot.patch.contains(outcome));
                    assertEquals(2,bot.messages.size(),scenario);
                    assertTrue(bot.messages.getLast().startsWith("ou_wang【测试工作台】权限申请 #8891 "+outcome));
                }
            });
        }
        return job;
    }

    @Test @EnabledIfEnvironmentVariable(named="SAFE_DELIVERY_TEST_PASSWORD",matches=".+")
    void twoDeliveries() throws Exception{
        var dbSource=new DriverManagerDataSource("jdbc:mysql://127.0.0.1:33987/safe_delivery_test?connectionTimeZone=UTC","fixture",System.getenv("SAFE_DELIVERY_TEST_PASSWORD"));
        var db=new JdbcTemplate(dbSource);
        tx=new TransactionTemplate(new DataSourceTransactionManager(dbSource));
        Path path=Files.createDirectory(temp.resolve("ram-test"));
        Files.writeString(path.resolve("account.sha256"),"0".repeat(64));
        var ram=new Cloud(path);
        l=new Ledger(db,json,null,login->org.springframework.security.core.userdetails.User
            .withUsername(login).password("fixture").roles("USER").build(),ram){
            @Override void recheck(String user,String proof){allow("proof".equals(proof));}
        };
        l.mysql=true;
        int beforeUsage=db.queryForObject("select count(*) from usage_events",Integer.class);
        var metrics=l.ossMetrics(()->"cto",1);
        assertEquals(1500,metrics.get("UserInternetSend").asLong());
        assertEquals(60,metrics.at("/samples/UserInternetSend").size());
        assertEquals(1200,metrics.at("/samples/UserInternetSend/59").asLong());
        assertEquals(300,metrics.at("/samples/UserInternetSend/58").asLong());
        assertTrue(metrics.at("/samples/UserInternetSend/57").isNull());
        assertEquals(1440,l.ossMetrics(()->"cto",24).at("/samples/UserInternetSend").size());
        assertEquals(360,l.ossMetrics(()->"cto",6).at("/samples/UserInternetSend").size());
        assertEquals("暂无可计量数据",metrics.get("UserIntranetSend").asText());
        assertEquals(beforeUsage,db.queryForObject("select count(*) from usage_events",Integer.class));
        assertThrows(Ledger.Problem.class,()->l.ossMetrics(()->"wang",1));
        assertThrows(Ledger.Problem.class,()->l.ossMetrics(()->"cto",5));
        var factory=new org.springframework.aop.framework.ProxyFactory(l);
        factory.setProxyTargetClass(true);
        var proxy=(Ledger)factory.getProxy();
        for(int hours:List.of(168,720)){
            var traffic=proxy.ossMetrics(()->"cto",hours);
            assertEquals(3600,traffic.path("periodSeconds").asInt());
            assertEquals(hours*3600000L,traffic.path("through").asLong()-traffic.path("since").asLong());
            assertEquals(0,traffic.path("through").asLong()%3600000);
            assertEquals(1500,traffic.path("UserInternetSend").asLong());
            var points=traffic.at("/samples/UserInternetSend");
            assertEquals(hours,points.size());
            assertEquals(1200,points.get(hours-1).asLong());
            assertEquals(300,points.get(hours-2).asLong());
            assertTrue(points.get(hours-3).isNull());
            assertTrue(traffic.at("/samples/UserIntranetSend/0").isNull());
        }
        assertThrows(Ledger.Problem.class,()->proxy.ossMetrics(()->"cto",744));
        assertThrows(Ledger.Problem.class,()->proxy.ossMetrics(()->"wang",720));
        assertEquals(beforeUsage,db.queryForObject("select count(*) from usage_events",Integer.class));
        db.update("insert into ecs_cost_day(bill_day,instance_id,root_id,labels,charges,observed_at) values(?,?,?,?,?,utc_timestamp())",
            java.time.LocalDate.now(InstanceBilling.ZONE),"i-demo",909,"[\"Project = X\",\"Env = prod\"]","{\"计算\":2.34,\"云盘\":0.56}");
        var summary=json.valueToTree(InstanceBilling.summary(l,909));
        assertEquals(2.90,summary.path("today").asDouble(),0.000001);
        assertEquals(2.90,summary.at("/tags/Env = prod").asDouble(),0.000001);
        db.update("insert into ecs_cost_day(bill_day,instance_id,root_id,labels,observed_at) values(?,?,?,?,utc_timestamp())",
            java.time.LocalDate.now(InstanceBilling.ZONE),"i-demo",910,"[]");
        assertFalse(json.valueToTree(InstanceBilling.summary(l,909)).has("total"));
        assertTrue(new SystemPolicies(l,ram,db).matching(Map.of()).isEmpty());
        db.update("insert into cloud_context values(1,?)",ram.pin);
        Ledger.NAMES.forEach((login,n)->db.update("insert into members(login,display_name,password_hash) values(?,?,'fixture')",login,n));
        var messages=verifyNotifications(db,ram);
        for(int i=0;i<3;i++){
            String login=Ledger.PEOPLE.get(i),id=TestRam.IDS.get(i),name="safe-lab-"+login,uid="uid-"+name;
            db.update("insert into test_targets values(?,?,?,1,'[]')",id,name,uid);
            db.update("insert into console_logins(uid,active) values(?,1)",uid);
            db.update("call sync_console(?,?,'[]')",id,uid);
            db.update("insert into java_requests values(?,'program',?)",i+1,"{\"applicant\":\""+login+"\",\"id\":"+(i+1)+",\"status\":\"已批准\"}");
            String api="safe-lab-api-"+(i+1);
            db.update("insert into program_secrets values(?,?,null,?,?,?,null,null,'Active')",i+1,login,api,"uid-"+api,"masked");
            db.update("insert into principals(cloud_uid,external_id,kind,member_id) select ?,?,'PERSON_API',id from members where login=?",ram.pin,"uid-"+api,login);
        }
        assertThrows(Ledger.Problem.class,()->send("wang","account","{\"operation\":\"change\",\"content\":\"直接授权\"}"));
        send("wang","project","""
            {"name":"交付验收","customer":"客户","deadline":"2030-01-01T10:00:00Z","targetBytes":50000000000,"targetSeconds":36000,"memberIds":["zhao"]}
            """);
        String pid=db.queryForObject("select public_id from projects",String.class);
        l.configureOssMeter("cn-beijing/fixture/oss-store");
        for(int i=0;i<2;i++){
            String viewers=i==0?"[\"*\"]":"[]";
            String create="""
                {"project":"%s","op":"new-delivery","title":"交付","sender":"赵佳俊","plannedAt":"2029-01-01T10:00","due":"2029-01-02T10:00",
                 "manifest":"SHARED-SAMPLE-02@v1","target":"","readSource":"%s","viewers":%s}
                """.formatted(pid,i==0?"oss://egoscale-v4/":"oss://source/data1/",viewers);
            if(i==0)assertThrows(Ledger.Problem.class,()->send("wang","flow",create.replace("[\"*\"]","[\"zhou\"]")));
            send("wang","flow",create);
            messages.dispatch();
            assertEquals(i+1,db.queryForObject("""
                select count(*) from feishu_outbox o join members m on m.id=o.member_id
                where o.phase='REVIEW' and m.login='ceo' and o.state='SENT'""",Integer.class));
            assertEquals(i,ram.keys.size());
            String approval="""
                {"project":"%s","batch":"REQ-%d","op":"delivery-approval","hours":"4","ossAccess":"delivery-shared-v4","viewers":%s}
                """.formatted(pid,l.version(),viewers);
            if(i==0){
                assertThrows(Ledger.Problem.class,()->send("ceo","flow",approval.replace("delivery-shared-v4","delivery-shared-v3")));
                assertThrows(Ledger.Problem.class,()->send("ceo","flow",approval));
                assertTrue(ram.keys.isEmpty());
                send("ceo","flow",approval.replace("}",",\"wholeBuckets\":[\"egoscale-v4\"]}"));
            }else{
                assertThrows(Ledger.Problem.class,()->send("ceo","flow",approval.replace("[]","[\"*\"]")));
                org.springframework.test.util.ReflectionTestUtils.setField(ram,"corporate",true);
                try {
                    assertThrows(Ledger.Problem.class,()->send("ceo","flow",approval,"test-ram"));
                    assertEquals(1,ram.keys.size());
                    assertThrows(Ledger.Problem.class,()->send("ceo","flow",approval,"company-ram"));
                    assertThrows(Ledger.Problem.class,()->send("wang","flow",create,"company-ram"));
                    assertThrows(Ledger.Problem.class,()->send("cto","flow","{\"op\":\"assign\",\"period\":\"today\"}","company-ram"));
                    assertEquals(1,ram.keys.size());
                    var bound=json.createObjectNode();
                    bound.putObject("sourceManifest").put("source","pipeline");
                    new Delivery(l,"ceo",json.createObjectNode().put("op","delivery-approval")).requireBinding(bound);
                } finally {
                    org.springframework.test.util.ReflectionTestUtils.setField(ram,"corporate",false);
                }
                send("ceo","flow",approval);
            }
        }
        assertEquals(2,ram.keys.size());
        messages.dispatch();
        assertEquals(2,db.queryForObject("""
            select count(*) from feishu_outbox o join members m on m.id=o.member_id
            where o.phase='APPROVED' and m.login='wang' and o.state='SENT'""",Integer.class));
        assertEquals(6,ram.protectedIds.size());
        assertEquals(0,ram.protectedIds.stream().filter(x->x.startsWith("arn:sts::123:assumed-role/safe-delivery-")&&x.endsWith("/*")).count());
        assertTrue(l.list(ProjectRoles.FAMILY).isEmpty());
        var roles=l.list("program").stream().filter(x->x.has("batch")).map(x->{
            var group=l.latest(x.get("root").asInt());
            assertEquals(2,ram.people.get(TestRam.group(group)).size());
            var info=group.deepCopy().put("programId",x.get("id").asInt()).put("batch",x.get("batch").asText()).put("tag",x.get("instanceTag").asText());
            info.set("policy",group.get("approvedDocument"));
            return info;
        }).toList();
        String firstBatch=roles.get(0).path("batch").asText();
        var deliveryRename=renameFor(roles.getFirst().get("root").asInt(),"禁止改交付组");
        assertThrows(Ledger.Problem.class,()->send("cto","renameTeam",deliveryRename.toString()));
        assertEquals(2,db.queryForObject("select count(*) from oss_ak_meter",Integer.class));
        assertEquals(1,db.update("update oss_ak_meter set recent_bytes=700,through_sec=since_sec+600 where request_id=?",
            roles.get(0).get("programId").asInt()));
        var mvc=org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup(l).build();
        String traffic="/api/deliveries/{batch}/oss-traffic";
        mvc.perform(get(traffic,firstBatch).principal(()->"wang")).andExpect(status().isOk())
            .andExpect(jsonPath("$.bytes").value(700)).andExpect(jsonPath("$.batch").value(firstBatch))
            .andExpect(jsonPath("$.key_hash").doesNotExist());
        mvc.perform(get(traffic,firstBatch).principal(()->"zhou")).andExpect(status().isNotFound());
        assertFalse(l.deliveryTraffic(()->"ceo",roles.get(1).get("batch").asText()).has("bytes"));
        assertNotEquals(roles.get(0).get("root"),roles.get(1).get("root"));
        assertNotEquals(roles.get(0).get("tag"),roles.get(1).get("tag"));
        for(var r:roles){
            int id=r.get("programId").asInt();
            var key=l.find("program",id);
            assertEquals(r.get("policy"),key.get("approvedDocument"));
            assertTrue(key.get("approvedDocument").toString().contains("vpc:ReleaseEipAddress"));
            assertEquals(TestRam.groupDocs(l.latest(r.get("root").asInt())).keySet(),ram.bindings.get(TestRam.group(r)));
            assertEquals(new HashSet<>(Ledger.strings(key.get("bindings"))),ram.bindings.get(key.get("name").asText()));
            assertEquals(r.get("tag"),key.get("instanceTag"));
            assertEquals(r.get("tag"),l.latest(r.get("root").asInt()).get("instanceTag"));
            assertFalse(key.toString().contains("fixture-sensitive"));
            if(r==roles.getLast())assertEquals("fixture-sensitive",ProgramKeys.reveal(l,"zhao",""+id).path("secret").asText());
            else assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"zhao",""+id));
            assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"zhou",""+id));
            assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"cto",""+id));
            assertThrows(Ledger.Problem.class,()->ProgramKeys.active(l,id,"zhao"));
            assertEquals("fixture-sensitive",ProgramKeys.reveal(l,"wang",""+id).path("secret").asText());
        }
        int root=roles.getFirst().get("root").asInt();
        assertThrows(Ledger.Problem.class,()->send("wang","deleteTeam","{\"root\":"+root+",\"base\":"+root+"}"));
        String selectedId=roles.getFirst().get("programId").asText();
        String change="{\"operation\":\"visibility\",\"id\":"+selectedId+",\"viewers\":[\"zhao\"]}";
        assertThrows(Ledger.Problem.class,()->send("zhao","program",change));
        assertThrows(Ledger.Problem.class,()->send("wang","program",change.replace("zhao","zhou")));
        send("wang","program",change);
        assertEquals("fixture-sensitive",ProgramKeys.reveal(l,"zhao",selectedId).path("secret").asText());
        var deliveryCard=programCard(l.find("program",Integer.parseInt(selectedId)));
        var usage=deliveryCard.deepCopy().put("op","usage");
        assertEquals("192.0.2.1",l.keyCard(()->"zhao",usage.deepCopy()).get("ip").asText());
        assertTrue(l.keyCard(()->"zhao",usage.deepCopy().put("op","ips")).get("ips").isEmpty());
        ram.denyTrail=true;
        var fallback=l.keyCard(()->"zhao",usage.deepCopy());
        assertEquals("2024-12-26T08:00:00Z",fallback.path("lastUsedAt").asText());
        assertFalse(fallback.has("ip"));
        ram.denyRamTime=true;
        var denied=assertThrows(Ledger.Problem.class,()->l.keyCard(()->"zhao",usage.deepCopy()));
        assertTrue(denied.getMessage().contains("ram:GetAccessKeyLastUsed"));
        assertFalse(denied.getMessage().contains("private"));
        ram.denyTrail=ram.denyRamTime=false;
        var grant=cardCommand(deliveryCard,"grant",cardStatus("wang",deliveryCard));
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"zhao",grant));
        send("wang","program",change.replace("\"zhao\"",""));
        assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"zhao",selectedId));
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"zhao",usage));
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"zhao",usage.deepCopy().put("op","ips")));
        String doc="{\"Version\":\"1\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"oss:GetObject\",\"Resource\":\"*\"}]}";
        send("wang","program","{\"operation\":\"request\",\"console\":true,\"root\":"+root+
            ",\"reason\":\"测试控制台\",\"requestedPolicies\":[],\"document\":"+doc+"}");
        String console=l.list("program").getFirst().get("id").asText();
        send("cto","program","{\"operation\":\"approve\",\"id\":"+console+",\"policies\":[],\"document\":"+doc+"}");
        assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"zhao",console));
        var loginQuery=json.createObjectNode().put("kind","program").put("ref",console).put("op","login");
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"zhao",loginQuery));
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"zhao",loginQuery.deepCopy().put("op","loginIps")));
        String share=change.replace("\"id\":"+selectedId,"\"id\":"+console);
        assertThrows(Ledger.Problem.class,()->ProgramKeys.command(l,"wang",l.parse(share),"wrong",null));
        send("wang","program",share);
        assertTrue(ProgramKeys.reveal(l,"zhao",console).path("id").asText().endsWith("@fixture.onaliyun.com"));
        assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"zhao",selectedId));
        assertThrows(Ledger.Problem.class,()->ProgramKeys.active(l,Integer.parseInt(console),"zhao"));
        assertEquals("2026-12-22T12:00:00Z",l.keyCard(()->"wang",loginQuery).path("lastLoginAt").asText());
        assertEquals("2026-12-22T12:00:00Z",l.keyCard(()->"zhao",loginQuery).path("lastLoginAt").asText());
        assertTrue(l.keyCard(()->"cto",loginQuery.put("op","loginIps")).get("ips").isEmpty());
        assertTrue(l.keyCard(()->"zhao",loginQuery).get("ips").isEmpty());
        assertFalse(l.find("program",Integer.parseInt(console)).has("viewers"));
        assertEquals("fixture-sensitive",ProgramKeys.reveal(l,"zhao",roles.getLast().get("programId").asText()).path("secret").asText());
        String edit="""
            {"op":"members","purpose":"人员调整","base":%d,"root":%d,"ids":["ram-zhao-yu","ram-lin-xiao","ram-zhou-ming"],"owners":["ram-zhao-yu","ram-zhou-ming"]}
            """.formatted(root,root);
        assertThrows(Ledger.Problem.class,()->send("wang","team",edit.replace("\"ram-lin-xiao\",","")));
        send("wang","team",edit);
        int request=l.list("oss").getFirst().get("id").asInt();
        send("cto","ossReview","{\"id\":"+request+",\"approve\":true,\"note\":\"通过\"}");
        assertEquals(2,db.queryForObject("select count(*) from project_members",Integer.class));
        for(var r:roles){
            assertEquals(3,l.latest(r.get("root").asInt()).path("ids").size());
            assertTrue(ProgramKeys.active(l,r.get("programId").asInt(),"zhou").has("batch"));
        }
        send("zhou","team",edit.replace("\"base\":"+root,"\"base\":"+request).replace("\"ram-zhao-yu\",",""));
        int remove=l.list("oss").getFirst().get("id").asInt();
        send("cto","ossReview","{\"id\":"+remove+",\"approve\":true,\"note\":\"通过\"}");
        var shared=l.latest(root);
        var original=shared.get("approvedDocument");
        var changed=original.deepCopy();
        ((com.fasterxml.jackson.databind.node.ArrayNode)changed.get("Statement")).remove(7);
        var editPolicy=json.createObjectNode().put("op","shared").put("purpose","只调整共享 RAM").put("root",root).put("base",shared.get("id").asInt());
        editPolicy.set("document",changed);
        editPolicy.putArray("policies");
        var notes=editPolicy.putArray("notes");
        changed.get("Statement").forEach(s->notes.add("交付"));
        send("zhou","team",editPolicy.toString());
        int editId=l.list("oss").getFirst().get("id").asInt();
        editPolicy.remove(List.of("op","purpose","root","base"));
        send("cto","ossReview",editPolicy.put("id",editId).put("approve",true).put("note","通过").toString());
        assertEquals(changed,l.latest(root).get("approvedDocument"));
        assertEquals(original,l.find("program",Integer.parseInt(selectedId)).get("approvedDocument"));
        String earlierBatch=roles.getLast().get("batch").asText();
        String flow="{\"project\":\""+pid+"\",\"batch\":\""+earlierBatch+"\",\"op\":\"";
        send("zhao","flow",flow+"progress\",\"gb\":2.5,\"sent\":1}");
        send("zhou","flow",flow+"ak-extension-request\",\"hours\":2,\"reason\":\"延期\"}");
        assertEquals(1,db.queryForObject("""
            select count(*) from feishu_outbox o join approvals a on a.id=o.approval_id join members m on m.id=o.member_id
            where a.kind='EXTENSION' and o.phase='REVIEW' and m.login='ceo'""",Integer.class));
        send("ceo","flow",flow+"ak-extension-review\",\"decision\":\"approve\"}");
        assertEquals(1,db.queryForObject("""
            select count(*) from feishu_outbox o join approvals a on a.id=o.approval_id join members m on m.id=o.member_id
            where a.kind='EXTENSION' and o.phase='APPROVED' and m.login='zhou'""",Integer.class));
        var r=roles.getLast();
        int key=r.get("programId").asInt();
        assertEquals(l.latest(r.get("root").asInt()).get("approvedDocument"),ProgramKeys.latest(l,l.find("program",key)).get("approvedDocument"));
        var saved=l.parse(db.queryForObject("select spec from projects where public_id=?",String.class,pid));
        assertEquals(2.5,saved.at("/deliveries/0/gb").asDouble());
        var expired=l.find("program",key).deepCopy().put("until",System.currentTimeMillis()-1000);
        String login=expired.get("name").asText();
        assertFalse(ProgramKeys.renewCredential(ram,l,expired));
        ram.keys.put(login,"Inactive");
        assertThrows(Ledger.Problem.class,()->ProgramKeys.renewCredential(ram,l,expired));
        ram.keys.remove(login);
        assertTrue(tx.execute(t->ProgramKeys.renewCredential(ram,l,expired)).booleanValue());
        assertTrue(expired.has("reissuedAt"));
        assertEquals("Active",ram.keys.get(login));
        assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"wang",""+key));
        send("zhou","flow",flow+"completion\",\"reason\":\"提前交付\"}");
        assertEquals("Inactive",ram.keys.get(login));
        assertTrue(ram.bindings.get(TestRam.group(r)).isEmpty());
        assertFalse(ram.bindings.get(TestRam.group(roles.getFirst())).isEmpty());
        assertEquals(1,Collections.frequency(ram.keys.values(),"Active"));
        assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"zhou",""+key));
        assertEquals(0,((List<?>)l.workspace(()->"wang").get("projects")).size());
        String second=flow.replace(earlierBatch,firstBatch);
        send("cto","flow",second+"stop-delivery\",\"reason\":\"停止测试\"}");
        assertEquals(0,Collections.frequency(ram.keys.values(),"Active"));
        send("zhao","flow",second+"confirm-stop\"}");
        send("cto","flow",second+"revise-delivery\",\"reason\":\"修订\",\"manifest\":\"SHARED-SAMPLE-02@v1\",\"target\":\"oss://target/data/\",\"readSource\":\"oss://source/new/\",\"viewers\":[\"zhao\"]}");
        send("ceo","flow",second+"delivery-approval\",\"hours\":\"completion\",\"ossAccess\":\"delivery-shared-v4\",\"viewers\":[\"zhao\"]}");
        assertEquals("fixture-sensitive",ProgramKeys.reveal(l,"zhao",l.list("program").getFirst().path("id").asText()).path("secret").asText());
        assertEquals(3,ram.keys.size());
        assertEquals(1,Collections.frequency(ram.keys.values(),"Active"));
        assertEquals(2,db.queryForObject("select count(*) from permission_projects",Integer.class));
        assertEquals(root,l.list("program").getFirst().path("root").asInt());
        assertEquals(0,db.queryForObject("select count(*) from permission_members pm join members m on m.id=pm.member_id where m.login='wang'",Integer.class));
        assertEquals(0,db.queryForObject("select count(*) from java_requests where data like '%fixture-sensitive%'",Integer.class));
        ordinaryProject(ram,db,doc);
        int ownerless=syncMembers(ram,db);
        send("cto","deleteIdentity","{\"kind\":\"memberOnly\",\"ref\":\"fixture-new\",\"confirm\":\"fixture-new\"}");
        assertFalse(ram.deleted.contains("safe-lab-late"));
        assertEquals(0,db.queryForObject("select count(*) from users where id='fixture-new'",Integer.class));
        var team=l.latest(ownerless);
        assertTrue(Teams.owners(l,team).isEmpty());
        var consoleGroup=TestRam.group(team);
        var keyGroup=SharedKeys.group(SharedKeys.active(l).get(ownerless));
        var consoles=Set.copyOf(ram.people.get(consoleGroup));
        var apis=Set.copyOf(ram.people.get(keyGroup));
        assertTrue(consoles.contains("safe-lab-late"));
        var replacement=json.createObjectNode().put("op","members").put("purpose","补任负责人").put("root",ownerless);
        replacement.set("base",team.get("id"));
        replacement.set("ids",team.get("ids"));
        replacement.putArray("owners").add("ram-zhou-ming");
        assertThrows(Ledger.Problem.class,()->send("zhou","team",replacement.toString()));
        send("cto","team",replacement.toString(),"local-members");
        assertEquals(List.of("ram-zhou-ming"),Teams.owners(l,l.latest(ownerless)));
        assertEquals(1,db.queryForObject("""
            select count(*) from permission_members pm join permission_projects p on p.id=pm.scope_id
            join members m on m.id=pm.member_id where pm.is_owner=1 and m.login='zhou' and p.root_request=?
            """,Integer.class,ownerless));
        assertEquals(consoles,ram.people.get(consoleGroup));
        assertEquals(apis,ram.people.get(keyGroup));
        assertEquals(team.get("approvedDocument"),l.latest(ownerless).get("approvedDocument"));
        verifyBoundRemoval(ram);
        verifyProjectIdentityRemoval(ram,doc);
        tx.executeWithoutResult(t->{
            t.setRollbackOnly();
            verifyProjectAkAdoption(ram);
        });
        verifyRotation(ram);
        send("wang","program","{\"operation\":\"request\",\"root\":0,\"requestedPolicies\":[]}");
        assertEquals("待审批",l.list("program").getFirst().path("status").asText());
    }
    void verifyRotation(Cloud ram){
        String name="rotate-bound",uid="uid-"+name;
        ram.keys.put(name,"Active");
        var archive=new RamArchive(l);
        var binding=json.createObjectNode().put("uid",uid).put("name",name).put("member","wang").put("usage","memberAk");
        archive.keys(binding);
        binding.remove("keys");
        send("cto","archiveRam",binding.toString());
        var target=boundCard(archive.account(uid,"cto",false),0);
        var status=cardStatus("cto",target);
        assertFalse(status.path("canDownload").asBoolean());
        assertTrue(status.path("canRotate").asBoolean());
        var cmd=target.deepCopy().put("stamp",status.get("stamp").asText()).put("seq",status.get("seq").asLong());
        assertThrows(Ledger.Problem.class,()->send("wang","rotateAk",cmd.toString()));
        assertThrows(Ledger.Problem.class,()->send("cto","rotateAk",cmd.toString(),"company-ram"));
        assertThrows(Ledger.Problem.class,()->KeyCard.rotate(l,"cto",cmd,"bad","test-ram"));
        assertThrows(Ledger.Problem.class,()->send("cto","rotateAk",cmd.deepCopy().put("stamp","stale").toString()));
        assertEquals("Active",ram.keys.get(name));
        send("cto","rotateAk",cmd.toString());
        assertEquals("Inactive",ram.keys.get(name));
        var next=archive.account(uid,"wang",false);
        assertEquals(1,next.get("keys").size());
        assertTrue(next.at("/keys/0/masked").asText().endsWith("new1"));
        var newCard=boundCard(next,0);
        var newStatus=cardStatus("cto",newCard);
        assertFalse(newStatus.path("canDownload").asBoolean());
        var full=newCard.deepCopy().put("stamp",newStatus.get("stamp").asText()).put("seq",newStatus.get("seq").asLong());
        var limit=assertThrows(Ledger.Problem.class,()->send("cto","rotateAk",full.toString()));
        assertTrue(limit.getMessage().contains("已有两把 AK"));
        assertThrows(Ledger.Problem.class,()->send("cto","rotateAk",cmd.toString()));
        assertEquals("fixture-rotated",BoundCredentials.handle(l,"wang",next.deepCopy().retain("uid","revision")
            .put("op","download").put("proof","proof")).path("secret").asText());
        send("cto","program","""
            {"operation":"request","member":"wang","root":0,"requestedPolicies":[],"reason":"模拟重签","document":{"Version":"1","Statement":[]}}
            """);
        var primary=l.list("program").getFirst();
        var key=programCard(primary);
        l.keyCard(()->"wang",cardCommand(key,"grant",cardStatus("wang",key)));
        var prior=cardStatus("cto",key);
        var rotate=key.deepCopy().put("stamp",prior.get("stamp").asText()).put("seq",prior.get("seq").asLong());
        String ref="program/"+primary.get("id").asText();
        assertEquals(1,l.db.update("update credentials set revoked_at=utc_timestamp(6) where vault_ref=?",ref));
        var mismatch=assertThrows(Ledger.Problem.class,()->send("cto","rotateAk",rotate.toString()));
        assertTrue(mismatch.getMessage().contains("未执行重签"));
        assertFalse(ram.rotated.contains(primary.get("name").asText()));
        assertNotEquals("Inactive",ram.keys.get(primary.get("name").asText()));
        assertEquals(1,l.db.update("update credentials set revoked_at=null where vault_ref=?",ref));
        send("cto","rotateAk",rotate.toString());
        var replacement=l.find("program",primary.get("id").asInt());
        assertEquals(primary.get("name"),replacement.get("name"));
        assertEquals(primary.get("approvedDocument"),replacement.get("approvedDocument"));
        assertEquals("Inactive",ram.keys.get(primary.get("name").asText()));
        assertFalse(cardStatus("cto",programCard(replacement)).path("canDownload").asBoolean());
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"cto",cardCommand(key,"download",prior)));
        assertEquals("fixture-rotated",ProgramKeys.reveal(l,"wang",primary.get("id").asText()).path("secret").asText());
        assertEquals(0,l.db.queryForObject("select count(*) from java_events where snapshot like '%fixture-rotated%'",Integer.class));
    }
    void verifyProjectAkAdoption(Cloud ram){
        send("wang","team","""
            {"op":"create","name":"adoption","purpose":"项目 AK 转换"}
            """);
        int root=l.list("oss").getFirst().get("root").asInt();
        send("cto","team","""
            {"root":%d,"base":%d,"op":"members","purpose":"指定可见成员",
             "ids":["ram-zhao-yu","ram-lin-xiao","ram-zhou-ming"],"owners":["ram-zhao-yu"]}
            """.formatted(root,root),"local-members");
        String old="legacy-project",uid="uid-"+old,name="safe-project-ak-adoption";
        ram.createdUsers.add(old);
        ram.noLogin=old;
        ram.keys.put(old,"Active");
        var policies=Set.of("Custom/legacy-list","Custom/legacy-read");
        ram.bindings.put(old,policies);
        ram.linkedDocuments.put("legacy-read",l.parse("""
            {"Version":"1","Statement":[{"Effect":"Allow","Action":"oss:GetObject","Resource":"acs:oss:*:*:demo/data/*"}]}
            """));
        var archive=new RamArchive(l);
        var binding=json.createObjectNode().put("uid",uid).put("name",old).put("root",root).put("usage","projectAk");
        archive.keys(binding);
        binding.remove("keys");
        send("cto","archiveRam",binding.toString());
        var account=archive.account(uid,"wang",false);
        var input=account.deepCopy().retain("uid","revision").put("proof","proof");
        BoundCredentials.handle(l,"cto",input.deepCopy().put("op","store").put("accessKeyId","fixture-"+old).put("secret","fixture-original"));
        var visibility=input.deepCopy().put("op","visibility");
        visibility.putArray("viewers").add("zhao");
        BoundCredentials.handle(l,"wang",visibility);
        var before=BoundCredentials.handle(l,"zhao",input.deepCopy().put("op","download"));
        var bound=boundCard(account,0);
        l.keyCard(()->"wang",cardCommand(bound,"grant",cardStatus("wang",bound)));
        var granted=cardStatus("cto",bound);
        assertTrue(granted.get("canDownload").asBoolean());

        // The rename happened outside the platform. Adoption must only read the cloud.
        ram.call(TestRam.Op.UpdateUser,"UserName",old,"NewUserName",name);
        ram.readOnly=true;
        var data=account.deepCopy().retain("uid","root","revision","keySet").put("name",name)
            .put("base",l.latest(root).get("id").asInt());
        data.putObject("versions").put("Custom/legacy-list","v1").put("Custom/legacy-read","v1");
        String action="adoptProjectAk";
        assertThrows(Ledger.Problem.class,()->send("cto",action,data.toString())); // Console login enabled.
        ram.noLogin=name;
        assertThrows(Ledger.Problem.class,()->send("wang",action,data.toString()));
        assertThrows(Ledger.Problem.class,()->send("cto",action,data.toString(),"company-ram"));
        assertThrows(Ledger.Problem.class,()->ProjectAkAdoption.command(l,"cto",data,"wrong","test-ram"));
        var stale=data.deepCopy();
        stale.withObject("/versions").put("Custom/legacy-read","v2");
        for(var invalid:List.of(stale,data.deepCopy().put("base",root),data.deepCopy().put("revision",0),
                data.deepCopy().put("keySet","stale")))
            assertThrows(Ledger.Problem.class,()->send("cto",action,invalid.toString()));
        assertTrue(archive.imported().containsKey(uid));
        var db=l.db;
        int prior=DeliveryGroups.next(l);
        long scope=ProgramKeys.owned(l,root,"wang");
        var former=json.createObjectNode().put("id",prior).put("root",root).put("name",name)
            .put("applicant","wang").put("status","已批准");
        db.update("insert into java_requests values(?,'program',?)",prior,former.toString());
        db.update("insert into program_secrets values(?,'wang',?,?,?,'masked',null,null,'Inactive')",prior,scope,name,"uid-removed");
        assertThrows(Ledger.Problem.class,()->send("cto",action,data.toString()));
        db.update("update program_secrets set state='Deleted',scope_id=null where request_id=?",prior);
        assertThrows(Ledger.Problem.class,()->send("cto",action,data.toString()));
        db.update("update program_secrets set scope_id=?,ciphertext='fixture' where request_id=?",scope,prior);
        assertThrows(Ledger.Problem.class,()->send("cto",action,data.toString()));
        db.update("update program_secrets set ciphertext=null where request_id=?",prior);
        assertEquals(name,db.queryForObject("select username from program_secrets where request_id=?",String.class,prior));
        send("cto",action,data.toString());
        var row=l.list("program").getFirst();
        assertEquals(prior,row.path("archivedRequest").asInt());
        assertEquals("deleted/"+prior,db.queryForObject("select username from program_secrets where request_id=? and state='Deleted'",String.class,prior));
        assertEquals(former,l.parse(db.queryForObject("select data from java_requests where id=?",String.class,prior)));
        String id=row.get("id").asText();
        assertEquals(root,row.get("root").asInt());
        assertEquals(name,RamNames.recorded(row));
        assertEquals(policies,Set.copyOf(Ledger.strings(row.get("bindings"))));
        assertEquals(2,row.at("/approvedDocument/Statement").size());
        assertFalse(row.toString().contains("fixture-original"));
        var audited=new RamAudit(l).read("cto","program-"+id).at("/sources/0/policies");
        assertEquals(2,audited.size());
        for(var policy:audited)assertEquals("normal",policy.path("status").asText());
        assertFalse(archive.imported().containsKey(uid));
        assertTrue(archive.managed().containsKey(uid));
        assertEquals(0,l.db.queryForObject("select count(*) from bound_credentials where uid=?",Integer.class,uid));
        for(String actor:List.of("wang","zhao")){
            var after=ProgramKeys.reveal(l,actor,id);
            assertEquals(before.get("id"),after.get("id"));
            assertEquals(before.get("secret"),after.get("secret"));
        }
        assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"zhou",id));
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"cto",cardCommand(bound,"download",granted)));
        checkProgramCard("wang",row);
        assertThrows(Ledger.Problem.class,()->send("cto",action,data.toString()));
        ram.readOnly=false;
    }
    void verifyProjectIdentityRemoval(Cloud ram,String doc){
        send("wang","team","{\"op\":\"create\",\"name\":\"删除验收组\",\"purpose\":\"测试\"}");
        int root=l.list("oss").getFirst().get("root").asInt();
        var archive=new RamArchive(l);
        String family=ProjectIdentityRemoval.FAMILY;
        for(boolean program:List.of(false,true))for(boolean console:List.of(false,true)){
            var d=json.createObjectNode().put("root",root).put("console",console).put("kind",program?"program":"bound");
            String name;
            if(program){
                send("cto","program","{\"operation\":\"request\",\"root\":"+root+",\"console\":"+console+
                    ",\"requestedPolicies\":[],\"document\":"+doc+",\"reason\":\"删除验收\"}");
                var record=l.list("program").getFirst();
                name=record.get("name").asText();
                d.put("ref",record.get("id").asText());
                if(!console)d.set("masked",record.get("masked"));
            }else{
                name=console?"bound-removal-ram":"two-project-keys";
                ram.keys.put(name,"Active");
                var binding=json.createObjectNode().put("name",name).put("uid","uid-"+name).put("root",root)
                    .put("usage",console?"projectRam":"projectAk");
                archive.keys(binding);
                binding.remove("keys");
                send("cto","archiveRam",binding.toString());
                d.put("ref","uid-"+name);
                if(!console)d.put("masked",RamArchive.mask("fixture-"+name)).put("keyCreated","2024-01-01T00:00:00Z");
            }
            assertThrows(Ledger.Problem.class,()->l.projectRemovalPreview(()->"zhou",d));
            var preview=l.projectRemovalPreview(()->"wang",d);
            if(console&&!program)assertEquals(1,preview.get("keys").size());
            assertFalse(preview.toString().contains("fixture-"+name));
            d.put("stamp",preview.get("stamp").asText()).put("reason","业务已结束");
            assertThrows(Ledger.Problem.class,()->send("zhou",family,d.toString()));
            if(!program&&!console){
                send("wang",family,d.toString());
                int pending=l.list(family).getFirst().get("id").asInt();
                String withdraw=json.createObjectNode().put("family",family).put("id",pending).toString();
                assertThrows(Ledger.Problem.class,()->send("zhou","withdraw",withdraw));
                send("wang","withdraw",withdraw);
                assertEquals("已撤回",l.find(family,pending).path("status").asText());
                send("wang",family,d.toString());
                int next=l.list(family).getFirst().get("id").asInt();
                send("cto","removeIdentityReview",json.createObjectNode().put("id",next).put("approve",false).put("note","仍在使用").toString());
                assertEquals("已驳回",l.find(family,next).path("status").asText());
                assertEquals("Active",ram.keys.get(name));
            }
            send("wang",family,d.toString());
            assertThrows(Ledger.Problem.class,()->send("wang",family,d.toString()));
            int id=l.list(family).getFirst().get("id").asInt();
            var review=json.createObjectNode().put("id",id).put("approve",true).put("confirm",console?name:d.get("masked").asText());
            assertThrows(Ledger.Problem.class,()->send("cto","removeIdentityReview",review.deepCopy().put("confirm","错误对象").toString()));
            assertThrows(Ledger.Problem.class,()->send("wang","removeIdentityReview",review.toString()));
            assertThrows(Ledger.Problem.class,()->send("cto","removeIdentityReview",review.toString(),"wrong"));
            if(!program){
                ram.keys.put(name,"Inactive");
                assertThrows(Ledger.Problem.class,()->send("cto","removeIdentityReview",review.toString()));
                ram.keys.put(name,"Active");
            }
            assertFalse(ram.deleted.contains(name));
            send("cto","removeIdentityReview",review.toString());
            assertEquals(console,ram.deleted.contains(name));
            assertFalse(ram.keys.containsKey(name));
            if(!program&&!console)assertEquals(RamArchive.mask("fixture-second-key"),archive.imported().get("uid-"+name).at("/keys/0/masked").asText());
            assertThrows(Ledger.Problem.class,()->send("cto","removeIdentityReview",review.toString()));
        }
    }
    void verifyBoundRemoval(Cloud ram){
        String name="removal-check",uid="uid-"+name;
        ram.keys.put(name,"Inactive");
        var archive=new RamArchive(l);
        var binding=json.createObjectNode().put("name",name).put("uid",uid).put("member","wang").put("usage","memberRam");
        archive.keys(binding);
        binding.remove("keys");
        send("cto","archiveRam",binding.toString());
        var input=json.createObjectNode().put("uid",uid);
        var command=json.createObjectNode().put("kind","bound").put("ref",uid).put("confirm",name);
        assertThrows(Ledger.Problem.class,()->l.removalPreview(()->"wang",input,session));
        assertFalse(l.removalPreview(()->"cto",input,session).get("changed").asBoolean());
        ram.keys.remove(name);
        assertThrows(Ledger.Problem.class,()->send("cto","deleteIdentity",command.toString()));
        var empty=l.removalPreview(()->"cto",input,session);
        assertTrue(empty.get("changed").asBoolean());
        assertEquals(1,empty.get("boundKeys").size());
        assertTrue(empty.get("keys").isEmpty());
        command.put("ticket",empty.get("ticket").asText());
        assertThrows(Ledger.Problem.class,()->send("cto","deleteIdentity",command.toString()));
        command.put("confirmChanged",true).put("ticket",l.removalPreview(()->"cto",input,session).get("ticket").asText());
        ram.keys.put(name,"Active");
        assertThrows(Ledger.Problem.class,()->send("cto","deleteIdentity",command.toString()));
        assertFalse(ram.deleted.contains("login/"+name));
        assertFalse(ram.deleted.contains(name));
        assertEquals("Active",ram.keys.get(name));
        assertTrue(archive.imported().containsKey(uid));
        var current=l.removalPreview(()->"cto",input,session);
        assertTrue(current.get("changed").asBoolean());
        assertEquals("Inactive",current.at("/boundKeys/0/status").asText());
        assertEquals("Active",current.at("/keys/0/status").asText());
        assertFalse(current.toString().contains("fixture-"+name));
        command.put("ticket",current.get("ticket").asText());
        send("cto","deleteIdentity",command.toString());
        assertTrue(ram.deleted.contains(name));
        assertFalse(ram.keys.containsKey(name));
        assertFalse(archive.imported().containsKey(uid));
    }
    int syncMembers(Cloud ram,JdbcTemplate db){
        send("fixture-new","team","{\"op\":\"create\",\"name\":\"同步验证\",\"purpose\":\"测试\"}");
        int root=l.list("oss").getFirst().get("root").asInt();
        String prefix="{\"root\":"+root+",\"base\":";
        String policy="""
            ,"purpose":"组权限同步","policies":[],"notes":["列举","桶内操作","清理工具","禁止删桶"],"document":{"Version":"1","Statement":[
              {"Effect":"Allow","Action":"oss:ListBuckets","Resource":"*"},
              {"Effect":"Allow","NotAction":["oss:DeleteObject","oss:DeleteObjectVersion","oss:DeleteBucket"],
               "Resource":["acs:oss:*:*:sample-bucket","acs:oss:*:*:sample-bucket/*"]},
              {"Effect":"Allow","Action":["oss:DeleteObject","oss:DeleteObjectVersion"],"Resource":"acs:oss:*:*:sample-bucket/tools/*"},
              {"Effect":"Deny","Action":"oss:DeleteBucket","Resource":"acs:oss:*:*:sample-bucket"}
            ]}}
            """;
        send("cto","team",prefix+root+",\"op\":\"shared\""+policy);
        var first=l.latest(root);
        send("cto","sharedAk",prefix+first.get("id")+",\"op\":\"sharedAk\",\"prior\":0"+policy);
        var expected=l.parse(prefix+root+policy).get("document");
        for(var record:List.of(first,SharedKeys.active(l).get(root))){
            assertEquals(expected,record.get("approvedDocument"));
            assertEquals(List.of(expected),List.copyOf(TestRam.groupDocs(record).values()));
        }
        String group=TestRam.group(first),api=SharedKeys.group(SharedKeys.active(l).get(root));
        assertTrue(ram.people.get(group).isEmpty());
        assertTrue(ram.people.get(api).isEmpty());
        send("fixture-link","team",prefix+first.get("id")+",\"op\":\"join\",\"purpose\":\"参与\"}");
        int pending=l.list("oss").getFirst().get("id").asInt();
        send("cto","ossReview","{\"id\":"+pending+",\"approve\":true}");
        String sync=prefix+pending+"}";
        assertThrows(Ledger.Problem.class,()->send("fixture-link","syncTeam",sync));
        assertThrows(Ledger.Problem.class,()->send("cto","syncTeam",prefix+root+"}"));
        assertThrows(Ledger.Problem.class,()->send("fixture-new","syncTeam",sync,"company-ram"));
        send("fixture-new","syncTeam",sync);
        assertTrue(ram.people.get(group).isEmpty());
        db.update("insert into test_targets values('ram-user-fixture-new','safe-lab-late','uid-safe-lab-late',1,'[]')");
        db.update("insert into console_logins(uid,active) values('uid-safe-lab-late',1)");
        db.update("call sync_console('ram-user-fixture-new','uid-safe-lab-late','[]')");
        send("cto","syncTeam",sync);
        assertEquals(Set.of("safe-lab-late"),ram.people.get(group));
        assertEquals(List.of("ram-user-fixture-new"),Teams.boundConsoles(l,l.latest(root)));
        assertTrue(ram.people.get(api).isEmpty());
        int key=DeliveryGroups.next(l);
        String late="safe-lab-api-"+key;
        db.update("insert into java_requests values(?,'program',?)",key,"{\"applicant\":\"fixture-link\",\"id\":"+key+",\"status\":\"已批准\"}");
        db.update("insert into program_secrets values(?,'fixture-link',null,?,?,?,null,null,'Active')",key,late,"uid-"+late,"masked");
        db.update("insert into principals(cloud_uid,external_id,kind,member_id) select ?,?,'PERSON_API',id from members where login='fixture-link'",ram.pin,"uid-"+late);
        send("fixture-new","syncTeam",sync);
        assertEquals(Set.of(late),ram.people.get(api));
        assertEquals(Set.of("safe-lab-late"),ram.people.get(group));
        send("cto","team",prefix+pending+",\"op\":\"members\",\"ids\":[\"ram-user-fixture-new\",\"ram-user-fixture-link\",\"ram-zhou-ming\"],\"owners\":[\"ram-user-fixture-new\"],\"purpose\":\"新增\"}");
        var current=l.latest(root);
        String latest=prefix+current.get("id")+"}";
        assertEquals(2,ram.people.get(api).size());
        ram.people.get(api).clear();
        ram.people.get(group).clear();
        send("fixture-new","syncTeam",latest);
        assertEquals(2,ram.people.get(group).size());
        assertEquals(2,ram.people.get(api).size());
        send("cto","syncTeam",latest);
        assertEquals(2,ram.people.get(group).size());
        assertEquals(2,ram.people.get(api).size());
        assertEquals("syncTeam",l.ctoEvents(()->"cto",Long.MAX_VALUE).getFirst().get("action").asText());
        assertThrows(Ledger.Problem.class,()->Teams.syncPermissions(l,"fixture-new",l.parse(latest),"wrong","test-ram"));
        ram.people.get(group).add("unknown");
        assertThrows(Ledger.Problem.class,()->send("cto","syncTeam",latest));
        assertTrue(ram.people.get(group).contains("unknown"));
        return root;
    }
    void linkedPolicies(Cloud ram,String doc){
        String ref="group:fixture-legacy",name="old-team";
        ram.bindings.put(name,new HashSet<>(Set.of("Custom/legacy","System/keep")));
        assertThrows(Ledger.Problem.class,()->CloudTeams.details(l,"zhou",ref,false));
        ram.people.get(name).add("ceshi");
        assertFalse(CloudTeams.details(l,"cto",ref,false).path("canApply").asBoolean());
        assertThrows(Ledger.Problem.class,()->CloudTeams.details(l,"cto",ref,true));
        ram.people.get(name).remove("ceshi");
        var report=CloudTeams.details(l,"wang",ref,false);
        assertEquals(1,report.path("memberCount").asInt());
        assertEquals(2,report.at("/sources/0/policies").size());
        var audit=new RamAudit(l);
        audit.inspectUser("old-user");
        audit.labelLinked("wang");
        assertEquals("视频水印",audit.result.at("/sources/1/label").asText());
        var data=json.createObjectNode().put("uid",ref).put("reason","替换旧策略").put("stamp",report.path("stamp").asText());
        data.putArray("policies");
        data.putArray("remove").add("Custom/legacy");
        data.set("document",l.parse(doc));
        assertThrows(Ledger.Problem.class,()->send("zhou","imported",data.toString()));
        ram.bindings.get(name).add("Custom/late");
        assertThrows(Ledger.Problem.class,()->send("cto","imported",data.toString()));
        ram.bindings.get(name).remove("Custom/late");
        send("wang","imported",data.toString());
        int id=l.list("imported").getFirst().get("id").asInt();
        var approve=data.deepCopy().put("approve",true).put("id",id);
        approve.remove(List.of("uid","reason","stamp"));
        ram.people.get(name).add("late");
        assertThrows(Ledger.Problem.class,()->send("cto","importedReview",approve.toString()));
        assertTrue(ram.bindings.get(name).contains("Custom/legacy"));
        ram.people.get(name).remove("late");
        ram.changeLinkedMembers=true;
        assertThrows(Ledger.Problem.class,()->send("cto","importedReview",approve.toString()));
        String added="Custom/safe-lab-json-"+id;
        assertEquals(Set.of("System/keep","Custom/legacy",added),ram.bindings.get(name));
        assertTrue(ram.people.get(name).contains("concurrent"));
        var failure=ExecutionLog.recent(l).getFirst();
        assertEquals("需核对",failure.path("state").asText());
        assertTrue(failure.path("steps").toString().contains(added));
        assertTrue(Files.exists(ram.home.resolve("pending.json")));
        ram.changeLinkedMembers=false;
        ram.people.get(name).remove("concurrent");
        ram.bindings.get(name).remove(added);
        ram.linkedDocuments.remove(added.substring(7));
        send("cto","resolveExecution",json.createObjectNode().put("task",failure.get("task").asText())
            .put("evidence","已恢复原云组授权及成员").put("restored",true).toString());
        send("cto","importedReview",approve.toString());
        assertEquals(Set.of("System/keep","Custom/safe-lab-json-"+id),ram.bindings.get(name));
        data.put("stamp",CloudTeams.details(l,"cto",ref,false).path("stamp").asText());
        data.putArray("remove").add("Custom/safe-lab-json-"+id);
        ((ObjectNode)data.get("document")).putArray("Statement");
        send("cto","imported",data.toString());
        assertEquals(Set.of("System/keep"),ram.bindings.get(name));
        assertEquals(Set.of("old-user"),ram.people.get(name));
    }
    void multipart(Cloud ram,JdbcTemplate db){
        send("wang","team","{\"op\":\"create\",\"name\":\"多段权限\",\"purpose\":\"测试\"}");
        int root=l.list("oss").getFirst().path("root").asInt();
        var data=json.createObjectNode().put("purpose","分段验证").put("root",root).put("base",root).put("op","shared");
        data.putArray("policies");
        var notes=data.putArray("notes");
        var doc=data.putObject("document").put("Version","1");
        var rules=doc.putArray("Statement");
        for(int i=0;i<36;i++){
            rules.addObject().put("Action","oss:GetObject").put("Effect","Allow").put("Resource","acs:oss:*:*:sample/"+"a".repeat(390)+i+"/*");
            notes.add("读取"+i);
        }
        send("cto","team",data.toString());
        var team=l.latest(root);
        send("cto","sharedAk",data.put("op","sharedAk").put("prior",0).put("base",team.path("id").asInt()).toString());
        for(var grant:List.of(team,SharedKeys.active(l).get(root))){
            var parts=TestRam.groupDocs(grant);
            assertTrue(parts.size()>=3);
            assertEquals(parts.keySet(),ram.bindings.get(grant.path("cloudTarget").asText()));
            assertEquals(parts.size(),db.queryForObject("""
                select count(*) from policy_grants g join approvals a on a.id=g.approval_id
                where a.request_id=? and json_length(g.document,'$.Statement') between 1 and 35
                """,Integer.class,grant.get("id").asInt()));
        }
        for(boolean console:List.of(true,false)){
            send("cto","program","""
                {"operation":"request","root":%d,"console":%s,"reason":"分段授权","requestedPolicies":[],"document":%s}
                """.formatted(root,console,doc));
            var key=l.list("program").getFirst();
            assertTrue(key.path("bindings").size()>=3);
            assertEquals(key.path("bindings").size(),db.queryForObject("""
                select count(*) from policy_grants g join approvals a on a.id=g.approval_id
                where a.request_id=? and json_length(g.document,'$.Statement') between 1 and 35
                """,Integer.class,key.path("id").asInt()));
        }
        send("cto","deleteTeam","{\"root\":"+root+",\"base\":"+team.get("id")+"}");
        assertTrue(ram.bindings.get(TestRam.group(team)).isEmpty());
    }
    ObjectNode renameFor(int root,String next){
        var team=l.latest(root);
        return json.createObjectNode().put("root",root).put("base",team.get("id").asInt())
            .put("name",team.get("name").asText()).put("newName",next);
    }
    void verifyOwnersOnly(Cloud ram,JdbcTemplate db,ObjectNode team){
        int root=team.get("root").asInt();
        var cloud=ram.people.get(TestRam.group(team));
        cloud.add("untracked-user");
        String query="""
            select b.account_id,b.approval_id,b.group_or_role_id from principal_bindings b
            join permission_projects p on p.id=b.scope_id where p.root_request=? order by b.account_id,b.group_or_role_id
            """;
        var before=db.queryForList(query,root);
        assertFalse(before.isEmpty());
        var change=json.createObjectNode().put("op","members").put("root",root).put("base",team.path("id").asInt()).put("purpose","调整负责人");
        change.putArray("ids").add("ram-zhou-ming").add("ram-zhao-yu");
        change.putArray("owners").add("ram-zhao-yu");
        send("cto","team",change.toString(),"local-members");
        var revised=l.latest(root);
        assertTrue(revised.path("ownersOnly").asBoolean());
        assertEquals(team.get("cloudPolicy"),revised.get("cloudPolicy"));
        assertEquals(TestRam.group(team),TestRam.group(revised));
        assertEquals(List.of("ram-zhao-yu"),Teams.owners(l,revised));
        assertEquals(before,db.queryForList(query,root));
        change.set("base",revised.get("id"));
        var removal=change.deepCopy();
        removal.putArray("ids").add("ram-zhao-yu");
        assertThrows(Ledger.Problem.class,()->send("cto","team",removal.toString(),"local-members"));
        assertThrows(Ledger.Problem.class,()->send("cto","team",removal.toString()));
        change.withArray("owners").add("ram-zhou-ming");
        send("wang","team",change.toString());
        var application=l.list("oss").getFirst();
        assertEquals("待审批",application.path("status").asText());
        send("cto","ossReview",json.createObjectNode().put("approve",true).put("id",application.get("id").asInt()).toString(),"local-members");
        assertEquals(2,Teams.owners(l,l.latest(root)).size());
        assertEquals(before,db.queryForList(query,root));
        assertTrue(cloud.remove("untracked-user"));
    }

    void ordinaryProject(Cloud ram,JdbcTemplate db,String doc){
        send("wang","team","{\"op\":\"create\",\"name\":\"空组\",\"purpose\":\"测试\"}");
        int empty=l.list("oss").getFirst().path("id").asInt();
        assertTrue(ProjectRemoval.empty(l,l.latest(empty)));
        assertEquals(0,db.queryForObject("select count(*) from approvals where request_id=?",Integer.class,empty));
        assertTrue(new RamAudit(l).read("wang","group-"+empty).path("unconfigured").asBoolean());
        var localRename=renameFor(empty,"新空组");
        assertThrows(Ledger.Problem.class,()->send("wang","renameTeam",localRename.toString()));
        assertThrows(Ledger.Problem.class,()->TeamRename.command(l,"cto",localRename,"wrong",null));
        for(var invalid:List.of(localRename.deepCopy().put("name","已改名"),localRename.deepCopy().put("base",0),
                localRename.deepCopy().put("cloudTarget","forged"),renameFor(empty," "),renameFor(empty,"空组")))
            assertThrows(Ledger.Problem.class,()->send("cto","renameTeam",invalid.toString()));
        send("cto","renameTeam",localRename.toString(),null);
        assertEquals("新空组",l.latest(empty).get("name").asText());
        assertEquals("空组",db.queryForObject("select data->>'$.name' from java_requests where id=?",String.class,empty));
        assertThrows(Ledger.Problem.class,()->send("cto","renameTeam",localRename.toString()));
        String drop="{\"root\":"+empty+",\"base\":"+empty+"}";
        assertThrows(Ledger.Problem.class,()->send("zhou","deleteTeam",drop));
        send("wang","deleteTeam",drop);
        assertThrows(Ledger.Problem.class,()->l.latest(empty));
        var member=json.createObjectNode();
        member.putObject("newMember").put("login","fixture-new").put("displayName","测试新成员").put("password","fixture-temporary");
        assertThrows(Ledger.Problem.class,()->send("zhou","createMember",member.toString()));
        assertThrows(Ledger.Problem.class,()->send("cto","archiveRam",member.toString()));
        assertEquals(0,db.queryForObject("select count(*) from members where login='fixture-new'",Integer.class));
        send("cto","createMember",member.toString());
        assertTrue(Ledger.PEOPLE.contains("fixture-new"));
        String encoded=db.queryForObject("select password from users where id='fixture-new'",String.class);
        assertTrue(new SafeApplication().passwords().matches("fixture-temporary",encoded));
        checkPasswordReset(db,encoded);
        var archive=json.createObjectNode().put("keySet",RamArchive.hash("")).put("usage","memberRam").put("name","fresh").put("uid","uid-fresh");
        archive.set("newMember",member.path("newMember").deepCopy());
        ((ObjectNode)archive.path("newMember")).put("login","fixture-link").put("displayName","归属成员");
        send("cto","archiveRam",archive.toString());
        assertEquals("fixture-link",new RamArchive(l).imported().get("uid-fresh").path("member").asText());
        assertEquals(0,db.queryForObject("select count(*) from java_events where snapshot like '%fixture-temporary%'",Integer.class));
        send("fixture-new","team","{\"op\":\"create\",\"name\":\"无云身份建组\",\"purpose\":\"测试\"}");
        String draft="\"notes\":[\"读取对象\"],\"policies\":[],\"document\":"+doc;
        send("wang","team","{\"op\":\"create\",\"purpose\":\"组管理\",\"name\":\"管理员验证\"}");
        int local=l.list("oss").getFirst().path("id").asInt();
        String fields="{\"root\":"+local+",\"base\":"+local+",\"purpose\":\"授权\",";
        send("cto","team",fields+"\"op\":\"shared\","+draft+"}");
        assertTrue(l.latest(local).path("direct").asBoolean());
        assertTrue(l.latest(local).has("cloudPolicy"));
        assertTrue(l.eligibility(()->"cto","ram-zhou-ming").eligible());
        assertTrue(l.eligibility(()->"cto","ram-user-fixture-new").eligible());
        assertTrue(l.eligibility(()->"wang","ram-zhou-ming").eligible());
        assertEquals(403,assertThrows(Ledger.Problem.class,()->l.eligibility(()->"ceo","ram-zhou-ming")).status);
        send("cto","team","{\"op\":\"members\",\"root\":"+local+",\"base\":"+l.latest(local).get("id")+
            ",\"ids\":[\"ram-zhao-yu\",\"ram-zhou-ming\"],\"owners\":[\"ram-zhao-yu\",\"ram-zhou-ming\"],\"purpose\":\"增加负责人\"}");
        assertEquals(2,Teams.owners(l,l.latest(local)).size());
        assertThrows(Ledger.Problem.class,()->l.ctoEvents(()->"wang",Long.MAX_VALUE));
        var events=l.ctoEvents(()->"cto",Long.MAX_VALUE);
        assertTrue(events.getFirst().path("membership").asBoolean());
        assertEquals(1,events.getFirst().path("priorIds").size());
        var snapshot=l.latest(local);
        assertEquals(List.of("ram-zhao-yu"),Ledger.strings(snapshot.get("priorIds")));
        assertEquals(snapshot.get("priorOwners"),events.getFirst().get("priorOwners"));
        assertTrue(events.getFirst().at("/rosterNames/ram-zhou-ming").asText().contains("zhou"));
        assertEquals(2,events.getFirst().path("ids").size());
        assertFalse(events.toString().contains("fixture-temporary"));
        assertTrue(events.stream().allMatch(e->"cto".equals(e.path("actor").asText())&&!e.has("snapshot")));
        assertEquals(events.get(1),l.ctoEvents(()->"cto",events.getFirst().get("seq").asLong()).getFirst());
        verifyOwnersOnly(ram,db,snapshot);
        send("wang","team","{\"op\":\"create\",\"purpose\":\"测试清理\",\"name\":\"独立项目\","+draft+"}");
        int root=l.list("oss").getFirst().get("id").asInt();
        send("cto","ossReview","{\"id\":"+root+",\"approve\":true,"+draft+"}");
        assertEquals("读取对象",l.latest(root).at("/approvedNotes/0").asText());
        String tagRequest="{\"root\":"+root+",\"tags\":[\"alpha\",\"beta\"],\"reason\":\"接管现有机器\"}";
        assertThrows(Ledger.Problem.class,()->send("zhou","tag",tagRequest));
        assertThrows(Ledger.Problem.class,()->send("wang","tag",tagRequest.replace("alpha","*")));
        send("wang","tag",tagRequest);
        var team=l.latest(root);
        assertEquals(List.of("project-"+root),InstanceTags.approved(l,team));
        int tagId=l.list(InstanceTags.FAMILY).getFirst().path("id").asInt();
        String approveTags="{\"id\":"+tagId+",\"approve\":true}";
        assertThrows(Ledger.Problem.class,()->send("wang","tagReview",approveTags));
        send("cto","tagReview",approveTags);
        assertEquals(List.of("project-"+root,"alpha","beta"),InstanceTags.approved(l,team));
        var tagged=json.createObjectNode();
        var eq=ProjectRoles.statement(tagged.putObject("approvedDocument").put("Version","1"),List.of("ecs:StartInstance"),"*",0)
            .putObject("Condition").putObject("StringEquals");
        eq.putArray("acs:ResourceTag/SafeProject").add("alpha").add("beta");
        InstanceTags.validate(l,team,tagged,true);
        InstanceTags.session(tagged,"SafeProject","beta",InstanceTags.approved(l,team));
        assertEquals("beta",tagged.at("/sessionDocument/Statement/0/Condition/StringEquals/acs:ResourceTag~1SafeProject").asText());
        eq.putArray("acs:ResourceTag/SafeProject").add("alpha").add("other");
        InstanceTags.validate(l,team,tagged,true); // Ordinary grants no longer inherit a project tag list.
        assertThrows(Ledger.Problem.class,()->send("wang","tag",tagRequest));
        String service="{\"root\":"+root+",\"name\":\"autoscaler\",\"region\":\"cn-beijing\",\"instances\":[\"i-fixture\"],\"reason\":\"测试实例\",\"document\":"+doc+"}";
        assertThrows(Ledger.Problem.class,()->send("zhou","workload",service));
        send("wang","workload",service);
        int svc=l.list(Workloads.FAMILY).getFirst().path("id").asInt();
        assertTrue(ram.instanceRole.isEmpty());
        ram.instanceRole="existing";
        assertThrows(Ledger.Problem.class,()->Workloads.verify(ram,l.find(Workloads.FAMILY,svc),false));
        ram.instanceRole="";
        send("cto","workloadReview","{\"id\":"+svc+",\"approve\":true}");
        assertEquals("safe-lab-svc-"+svc,ram.instanceRole);
        send("wang","workload","{\"root\":"+root+",\"revoke\":"+svc+",\"reason\":\"回收\"}");
        send("cto","workloadReview","{\"id\":"+l.list(Workloads.FAMILY).getFirst().path("id")+",\"approve\":true}");
        assertTrue(ram.instanceRole.isEmpty());
        assertFalse(Workloads.active(l.find(Workloads.FAMILY,svc)));
        assertTrue(ram.deleted.remove("safe-lab-svc-"+svc));
        archiveAccounts(ram,root,doc);
        String args="\"root\":"+root+",\"base\":"+root;
        String remove="{"+args+"}";
        assertThrows(Ledger.Problem.class,()->ProjectRemoval.delete(l,"cto",l.parse(remove),"wrong","test-ram"));
        assertThrows(Ledger.Problem.class,()->send("zhou","deleteTeam",remove));
        assertThrows(Ledger.Problem.class,()->ProjectRemoval.delete(l,"wang",l.parse(remove),"wrong","test-ram"));
        String swap="{"+args+",\"op\":\"members\",\"purpose\":\"替换唯一负责人\",\"ids\":[\"ram-zhou-ming\"],\"owners\":[\"ram-zhou-ming\"]}";
        assertThrows(Ledger.Problem.class,()->send("wang","team",swap));
        send("wang","sharedAk","{"+args+",\"purpose\":\"共享读取\",\"prior\":0,"+draft+"}");
        int shared=l.list(SharedKeys.FAMILY).getFirst().get("id").asInt();
        send("cto","sharedAkReview","{\"id\":"+shared+",\"approve\":true,"+draft+"}");
        var users=new HashSet<String>();
        for(boolean console:List.of(true,false,true,false)){
            send(console?"cto":"wang","program","{\"operation\":\"request\",\"console\":"+console+",\"root\":"+root+
                ",\"reason\":\"项目凭证\",\"requestedPolicies\":[],\"document\":"+doc+"}");
            String id=l.list("program").getFirst().get("id").asText();
            if(!console)send("cto","program","{\"operation\":\"approve\",\"id\":"+id+","+draft+"}");
            String actual=l.find("program",Integer.parseInt(id)).get("name").asText();
            String baseName=RamNames.base(true,console,l.latest(root).get("name").asText());
            assertEquals(users.contains(baseName)?baseName+"-2":baseName,actual);
            if(!console&&actual.equals(baseName))checkProgramCard("wang",l.find("program",Integer.parseInt(id)));
            assertTrue(users.add(actual));
            if(actual.endsWith("-2")){
                String next=actual+"-new";
                var before=ProgramKeys.reveal(l,"wang",id);
                var rename=json.createObjectNode().put("name",actual).put("uid","uid-"+actual).put("newName",next);
                new RamArchive(l).keys(rename);
                rename.remove("keys");
                send("cto","renameRam",rename.toString());
                var after=ProgramKeys.reveal(l,"wang",id);
                assertTrue(before.get("secret").equals(after.get("secret")));
                if(console)assertTrue(after.path("id").asText().startsWith(next+"@"));
                else assertTrue(before.get("id").equals(after.get("id")));
                assertTrue(users.remove(actual)&&users.add(next));
            }
        }
        send("cto","projectRole","{\"operation\":\"request\",\"root\":"+root+",\"target\":\"ram-zhao-yu\",\"purpose\":\"测试角色\",\"permissions\":[\"view\"]}");
        String role=l.list(ProjectRoles.FAMILY).getFirst().path("role").asText();
        send("zhou","team","{"+args+",\"op\":\"join\",\"purpose\":\"申请加入\"}");
        int pending=l.list("oss").getFirst().get("id").asInt();
        String group=TestRam.group(l.latest(root)),akGroup=SharedKeys.group(SharedKeys.active(l).get(root));
        assertTrue(group.startsWith("safe-team-ram-")&&akGroup.startsWith("safe-team-ak-"));
        for(String old:List.of(group,akGroup)){
            var members=Set.copyOf(ram.people.get(old));
            var rename=json.createObjectNode().put("name",old).put("newName",old+"-new")
                .put("uid",old.startsWith("safe-team-ak-")?"fixture-ak-group":"fixture-group");
            assertThrows(Ledger.Problem.class,()->send("cto","renameCloudTeam",rename.deepCopy().put("uid","changed").toString()));
            send("cto","renameCloudTeam",rename.toString());
            assertEquals(members,ram.people.get(old+"-new"));
        }
        group+="-new";akGroup+="-new";
        assertEquals(group,TestRam.group(l.latest(root)));
        assertEquals(akGroup,SharedKeys.group(SharedKeys.active(l).get(root)));
        int rg=DeliveryGroups.next(l);
        ram.resourcePolicy="safe-lab-rg-"+rg;
        var resource=json.createObjectNode().put("id",rg).put("target","group-"+root).put("resourceGroup","rg-test")
            .put("principal",group+"@group.fixture.onaliyun.com").put("uid","fixture-group").put("cloudPolicy",ram.resourcePolicy)
            .put("status","已批准").put("applicant","wang").put("by",Ledger.CTO);
        db.update("insert into java_requests values(?,'ecsGroup',?)",rg,resource.toString());
        var change=renameFor(root,"视频测试A");
        var ramMembers=Set.copyOf(ram.people.get(group));
        var akMembers=Set.copyOf(ram.people.get(akGroup));
        var ramPolicies=Set.copyOf(ram.bindings.get(group));
        var akPolicies=Set.copyOf(ram.bindings.get(akGroup));
        String conflict=RamNames.base("team",true,"视频测试A");
        ram.people.put(conflict,Set.of("other"));
        assertThrows(Ledger.Problem.class,()->send("cto","renameTeam",change.toString(),"company-ram"));
        send("cto","renameTeam",change.toString());
        group=conflict+"-2";
        akGroup=RamNames.base("team",false,"视频测试A");
        assertEquals("视频测试A",l.latest(root).get("name").asText());
        assertEquals(group,TestRam.group(l.latest(root)));
        assertEquals(akGroup,SharedKeys.group(SharedKeys.active(l).get(root)));
        assertEquals(Set.of("other"),ram.people.get(conflict));
        assertEquals(ramMembers,ram.people.get(group));
        assertEquals(akMembers,ram.people.get(akGroup));
        assertEquals(ramPolicies,ram.bindings.get(group));
        assertEquals(akPolicies,ram.bindings.get(akGroup));
        assertEquals(group+"@group.fixture.onaliyun.com",l.find("ecsGroup",rg).path("principal").asText());
        String sts="safe-lab-sts-fixture",policy=l.latest(root).get("cloudPolicy").asText();
        db.update("insert into session_roles values(?,?)",policy,sts);
        db.update("insert into session_tickets values('fixture-ticket','wang',?,'uid-safe-lab-wang',2147483647,0)",root);
        ram.bindings.put(sts,new HashSet<>(Set.of("Custom/"+policy)));
        ram.people.get(group).add("unexpected");
        send("wang","deleteTeam",remove);
        assertThrows(Ledger.Problem.class,()->send("wang","deleteTeam",remove));
        String accept="{\"id\":"+l.list("removeTeam").getFirst().path("id").asInt()+",\"approve\":true}";
        assertThrows(Ledger.Problem.class,()->send("wang","removeTeamReview",accept));
        assertThrows(Ledger.Problem.class,()->send("cto","removeTeamReview",accept));
        assertTrue(ram.deleted.isEmpty());
        ram.people.get(group).remove("unexpected");
        send("cto","removeTeamReview",accept);
        assertTrue(ram.deleted.containsAll(users));
        assertTrue(ram.deleted.contains("outside"));
        assertEquals(0,db.queryForObject("select count(*) from bound_credentials where uid='uid-outside'",Integer.class));
        assertFalse(ram.deleted.contains("external"));
        assertEquals(Set.of("uid-external","uid-fresh"),new RamArchive(l).imported().keySet());
        assertNull(ram.resourcePolicy);
        assertTrue(EcsGroups.latest(l,"group-"+root).isEmpty());
        assertTrue(ram.deleted.contains(sts));
        assertEquals(1,db.queryForObject("select used from session_tickets where id='fixture-ticket'",Integer.class));
        assertTrue(l.applications("zhou").stream().anyMatch(x->x.path("id").asInt()==pending&&"项目已删除".equals(x.path("status").asText())));
        assertTrue(ram.deleted.containsAll(List.of(group,akGroup,role)));
        assertTrue(ram.deleted.stream().anyMatch(s->s.startsWith("login/")));
        assertFalse(ram.deleted.contains("safe-lab-wang"));
        assertFalse(ram.deleted.contains("safe-lab-api-2"));
        assertFalse(ram.keys.containsKey("outside"));
        assertFalse(ram.keys.containsKey("outside-other"));
        assertEquals(2,Collections.frequency(ram.keys.values(),"Active"));
        assertThrows(Ledger.Problem.class,()->l.latest(root));
        assertThrows(Ledger.Problem.class,()->send("wang","deleteTeam",remove));
        assertThrows(Ledger.Problem.class,()->send("cto","ossReview","{\"id\":"+pending+",\"approve\":true}"));
        assertEquals("WITHDRAWN",db.queryForObject("select decision from approvals where request_id=?",String.class,pending));
        assertEquals(0,db.queryForObject("select count(*) from program_secrets k join permission_projects p on k.scope_id=p.id where p.root_request=? and (k.ciphertext is not null or k.state<>'Deleted')",Integer.class,root));
        assertEquals(1,db.queryForObject("select count(*) from java_events where actor='cto' and action='删除权限项目'",Integer.class));
        assertFalse(SharedKeys.active(l).containsKey(root));
        draft=draft.replace("\"Resource\":\"*\"","\"Resource\":\"acs:oss:*:*:demo/a/*\"");
        send("wang","team","{\"op\":\"create\",\"purpose\":\"部分失败验收\",\"name\":\"回滚测试\","+draft+"}");
        int other=l.list("oss").getFirst().get("id").asInt();
        send("cto","ossReview","{\"id\":"+other+",\"approve\":true,"+draft+"}");
        var issue=new Ledger.Issue(other,"ram-zhao-yu","proof");
        assertThrows(Ledger.Problem.class,()->l.issue(()->"wang",issue,"test-ram"));
        var issued=tx.execute(t->{
            var response=l.issue(()->"cto",issue,"test-ram");
            assertTrue(Files.exists(ram.home.resolve("pending.json")));
            assertTrue(ram.status().contains("正在执行"));
            return response;
        });
        assertEquals(true,issued.get("connected"));
        assertFalse(Files.exists(ram.home.resolve("pending.json")));
        String ticket=db.queryForObject("select id from session_tickets where grant_id=?",String.class,other);
        var collect=new Ledger.Collect(ticket,"proof");
        assertThrows(Ledger.Problem.class,()->l.collect(()->"zhou",collect));
        var roster=ram.people.get(TestRam.group(l.latest(other)));
        assertTrue(roster.remove("safe-lab-wang"));
        assertThrows(Ledger.Problem.class,()->l.collect(()->"wang",collect));
        roster.add("safe-lab-wang");
        assertEquals("fixture-token",tx.execute(t->l.collect(()->"wang",collect)).path("SecurityToken").asText());
        assertThrows(Ledger.Problem.class,()->l.collect(()->"wang",collect));
        String scoped="""
            {"root":%d,"base":%d,"op":"shared","purpose":"管理本组","notes":["启动实例"],"policies":[],
             "document":{"Version":"1","Statement":[{"Effect":"Allow","Action":"ecs:StartInstance","Resource":"*",
             "Condition":{"StringEquals":{"acs:ResourceTag/SafeProject":"project-%d"}}}]}}
            """.formatted(other,other,other);
        send("wang","team",scoped);
        int grant=l.list("oss").getFirst().path("id").asInt();
        var approval=l.parse(scoped);
        approval.remove(List.of("root","base","op","purpose"));
        approval.put("id",grant).put("approve",true);
        send("cto","ossReview",approval.toString());
        var pick=new Ledger.Issue(grant,"ram-zhao-yu","proof","Env","prod");
        tx.executeWithoutResult(t->l.issue(()->"cto",pick,"test-ram"));
        String token=db.queryForObject("select id from session_tickets where grant_id=?",String.class,grant);
        tx.executeWithoutResult(t->l.collect(()->"wang",new Ledger.Collect(token,"proof")));
        assertTrue(ram.issuedPolicy.contains("acs:ResourceTag/Env")&&ram.issuedPolicy.contains("prod"));
        assertFalse(ram.issuedPolicy.contains("oss:"));
        String direct="{\"member\":\"xiaoyang\",\"reason\":\"个人授权\",\"newName\":\"safe-lab-xiaoyang\",\"policies\":[],\"document\":"+doc+"}";
        assertThrows(Ledger.Problem.class,()->send("wang","directRam",direct));
        send("cto","directRam",direct);
        assertTrue(ram.createdUsers.contains("safe-member-ram-xiaoyang"));
        assertTrue(l.list("grants").getFirst().path("approvedDocument").toString().contains("ram:CreateAccessKey"));
        send("cto","directRam",direct);
        assertTrue(ram.createdUsers.contains("safe-member-ram-xiaoyang-2"));
        assertEquals(2,Collections.frequency(Teams.consoles(l).values(),DeliveryGroups.account("xiaoyang")));
        assertEquals(1,db.queryForObject("select count(*) from policy_grants g join approvals a on a.id=g.approval_id where a.request_id=? and a.decision='APPROVED' and g.document->>'$.Statement[0].Action'='oss:GetObject'",Integer.class,l.list("grants").getFirst().path("id").asInt()));
        String apiGrant="{\"operation\":\"request\",\"root\":0,\"requestedPolicies\":[],\"member\":\"xiaoyang\",\"reason\":\"独立程序\",\"document\":"+doc+"}";
        assertThrows(Ledger.Problem.class,()->send("wang","program",apiGrant));
        send("cto","program",apiGrant);
        assertTrue(ram.createdUsers.contains("safe-member-ak-xiaoyang"));
        assertEquals("xiaoyang",l.list("program").getFirst().path("applicant").asText());
        checkProgramCard("xiaoyang",l.list("program").getFirst());
        send("cto","program",apiGrant);
        assertTrue(ram.createdUsers.contains("safe-member-ak-xiaoyang-2"));
        assertEquals(Set.of("safe-member-ak-xiaoyang","safe-member-ak-xiaoyang-2"),
            SharedKeys.desired(l,List.of(DeliveryGroups.account("xiaoyang")),ram));
        assertDoesNotThrow(()->versionAndConcurrency(db));
        otherCheck(ram,db,other,grant);
        String createTeam="""
            {"newTeam":{"owner":"wang","name":"视频水印","purpose":"新建测试项目"}}
            """;
        assertThrows(Ledger.Problem.class,()->send("wang","createTeam",createTeam));
        send("cto","createTeam",createTeam);
        var createdTeam=l.list("oss").stream().filter(x->"视频水印".equals(x.path("name").asText())).findFirst().orElseThrow();
        assertEquals(List.of("ram-zhao-yu"),Teams.owners(l,createdTeam));
        assertTrue(createdTeam.path("localOnly").asBoolean());
        ram.people.put("old-team",new HashSet<>(Set.of("old-user")));
        assertThrows(Ledger.Problem.class,()->CloudTeams.inventory(l,"wang"));
        var bind=CloudTeams.inventory(l,"cto").getFirst().put("usage","sharedAk").put("root",createdTeam.path("root").asInt());
        assertThrows(Ledger.Problem.class,()->send("wang","bindCloudTeam",bind.toString()));
        send("cto","bindCloudTeam",bind.toString());
        assertThrows(Ledger.Problem.class,()->send("cto","bindCloudTeam",bind.toString()));
        assertEquals(Set.of("old-user"),ram.people.get("old-team"));
        assertEquals("old-team",CloudTeams.linked(l).get("fixture-legacy").path("name").asText());
        linkedPolicies(ram,doc);
        send("cto","renameCloudTeam",json.createObjectNode().put("uid","fixture-legacy")
            .put("name","old-team").put("newName","old-team-renamed").toString());
        assertEquals(Set.of("old-user"),ram.people.get("old-team-renamed"));
        assertEquals("old-team-renamed",CloudTeams.linked(l).get("fixture-legacy").path("name").asText());
        var nested=l.parse(createTeam);
        ((ObjectNode)nested.get("newTeam")).put("owner","");
        assertThrows(Ledger.Problem.class,()->send("cto","createTeam",nested.toString()));
        ((ObjectNode)nested.get("newTeam")).put("name","新建并绑定");
        nested.put("usage","shared").put("name","old-team-renamed").put("uid","fixture-legacy");
        assertThrows(Ledger.Problem.class,()->send("cto","bindCloudTeam",nested.toString()));
        assertEquals(0,db.queryForObject("select count(*) from permission_projects where name='新建并绑定'",Integer.class));
        // A different cloud identity is used after the earlier project has been reclaimed.
        ram.keys.put("newoutside","Active");
        nested.put("usage","projectAk").put("name","newoutside").put("uid","uid-newoutside");
        new RamArchive(l).keys(nested);
        nested.remove("keys");
        send("cto","archiveRam",nested.toString());
        var record=new RamArchive(l).imported().get("uid-newoutside");
        assertEquals("新建并绑定",record.path("owner").asText());
        int deferred=record.get("root").asInt();
        assertTrue(l.latest(deferred).path("localOnly").asBoolean());
        assertTrue(l.latest(deferred).get("ids").isEmpty());
        assertTrue(Teams.owners(l,l.latest(deferred)).isEmpty());
        assertThrows(Ledger.Problem.class,()->Teams.firstOwner(l,l.latest(deferred)));
        var appoint=json.createObjectNode().put("root",deferred).put("base",deferred).put("op","members").put("purpose","补负责人");
        appoint.putArray("owners").add("ram-zhao-yu");
        appoint.putArray("ids").add("ram-zhao-yu");
        assertThrows(Ledger.Problem.class,()->send("wang","team",appoint.toString()));
        assertThrows(Ledger.Problem.class,()->send("cto","team",appoint.deepCopy().put("op","shared").toString()));
        var missing=appoint.deepCopy();
        missing.putArray("owners");
        assertThrows(Ledger.Problem.class,()->send("cto","team",missing.toString(),"local-members"));
        send("cto","team",appoint.toString(),"local-members");
        assertEquals(List.of("ram-zhao-yu"),Teams.owners(l,l.latest(deferred)));
        assertEquals(1,db.queryForObject("select count(*) from permission_members pm join permission_projects p on p.id=pm.scope_id where p.root_request=? and pm.is_owner=1",Integer.class,deferred));
        assertTrue(l.latest(deferred).path("localOnly").asBoolean());
        assertFalse(l.latest(deferred).has("cloudTarget"));
        ram.people.put("pending-owner",new HashSet<>(Set.of("retained")));
        var groupBind=json.createObjectNode().put("uid","fixture-group").put("name","pending-owner").put("usage","shared");
        groupBind.putObject("newTeam").put("name","未指定负责人").put("purpose","存量组");
        send("cto","bindCloudTeam",groupBind.toString());
        assertTrue(Teams.owners(l,l.latest(CloudTeams.linked(l).get("fixture-group").get("root").asInt())).isEmpty());
        assertEquals(Set.of("retained"),ram.people.get("pending-owner"));
        assertEquals("Active",ram.keys.get("newoutside"));
        assertThrows(Ledger.Problem.class,()->send("cto","createTeam",createTeam));
        renameLinkedGroups(ram,db,createdTeam.path("root").asInt());
        for(String type:List.of("ram","ak")){
            String login="safe-member-"+type+"-xiaoyang";
            var input=json.createObjectNode().put("name",login).put("uid","uid-"+login).put("newName",login+"-renamed");
            new RamArchive(l).keys(input);
            input.remove("keys");
            assertThrows(Ledger.Problem.class,()->send("zhao","renameRam",input.toString()));
            assertThrows(Ledger.Problem.class,()->send("cto","renameRam",input.toString(),"company-ram"));
            assertThrows(Ledger.Problem.class,()->send("cto","renameRam",input.deepCopy().put("keySet","stale").toString()));
            send("cto","renameRam",input.toString());
            assertTrue(ram.createdUsers.contains(login+"-renamed"));
            if(type.equals("ak")){
                var renamed=l.list("program").stream().filter(x->(login+"-renamed").equals(x.path("name").asText())).findFirst().orElseThrow();
                assertEquals(login+"-renamed",RamNames.recorded(renamed));
                assertEquals(Set.of(login+"-renamed",login+"-2"),SharedKeys.desired(l,List.of("ram-xiaoyang"),ram));
            }else assertTrue(ConsoleLogin.reveal(l,"ram-xiaoyang").get("login").asText().startsWith(login+"-renamed@"));
        }
        ram.failDelete=false;
        multipart(ram,db);
        for(boolean console:List.of(true,false)){
            send("cto","program","""
                {"operation":"request","root":%d,"console":%s,"reason":"仅创建","requestedPolicies":[],"document":{"Version":"1","Statement":[]}}
                """.formatted(createdTeam.path("root").asInt(),console));
            var k=l.list("program").getFirst();
            assertTrue(k.path("bindings").isEmpty());
            String payload=json.createObjectNode().put("kind","program").put("ref",k.path("id").asText())
                .put("confirm",k.path("name").asText()).toString();
            assertThrows(Ledger.Problem.class,()->send("wang","deleteIdentity",payload));
            assertThrows(Ledger.Problem.class,()->send("cto","deleteIdentity",payload,"company-ram"));
            send("cto","deleteIdentity",payload);
            assertTrue(ram.deleted.contains(k.path("name").asText()));
            assertEquals("Deleted",l.find("program",k.path("id").asInt()).path("keyState").asText());
        }
        for(boolean console:List.of(true,false)){
            String action=console?"account":"program";
            String request=console?"{\"operation\":\"create\",\"content\":\"第二个用途\",\"requestedPolicies\":[]}":
                "{\"operation\":\"request\",\"root\":0,\"requestedPolicies\":[]}";
            send("xiaoyang",action,request);
            var personalRequest=l.list("program").getFirst();
            assertEquals(console,personalRequest.path("console").asBoolean());
            assertEquals("待审批",personalRequest.path("status").asText());
            assertThrows(Ledger.Problem.class,()->send("xiaoyang",action,request));
            int ref=personalRequest.path("id").asInt();
            send("cto","program","{\"operation\":\"approve\",\"id\":"+ref+",\"policies\":[]}");
            assertEquals("Active",l.find("program",ref).path("keyState").asText());
        }
        send("xiaoyang","team","{\"op\":\"create\",\"name\":\"交接验证\",\"purpose\":\"删除人员\"}");
        int held=l.list("oss").getFirst().path("root").asInt();
        send("cto","deleteIdentity","{\"kind\":\"memberAll\",\"ref\":\"xiaoyang\",\"confirm\":\"xiaoyang\"}");
        assertTrue(Teams.owners(l,l.latest(held)).isEmpty());
        assertTrue(ram.deleted.containsAll(List.of("safe-member-ram-xiaoyang-renamed","safe-member-ak-xiaoyang-renamed")));
        assertTrue(ram.deleted.containsAll(List.of("safe-member-ram-xiaoyang-2","safe-member-ak-xiaoyang-2")));
        assertEquals(0,db.queryForObject("select count(*) from users where id='xiaoyang'",Integer.class));
    }
    void versionAndConcurrency(JdbcTemplate db) throws Exception {
        tx.executeWithoutResult(t->{
            t.setRollbackOnly();
            int base=l.version();
            var mine=new Ledger.Command(base,"program",l.parse("{\"operation\":\"request\",\"root\":0}"),"proof");
            var team=new Ledger.Command(base,"team",l.parse("{\"root\":701}"),"proof");
            String insert="insert into java_events(actor,action,target,at,snapshot) values('cto',?,'fixture',?,?)";
            String now=java.time.Instant.now().toString();
            db.update(insert,"查看程序密钥",now,"{}");
            assertDoesNotThrow(()->CommandGuard.enter(l,"wang",UUID.randomUUID(),mine));
            db.update(insert,"program-request",now,"{\"applicant\":\"zhao\",\"root\":0}");
            assertDoesNotThrow(()->CommandGuard.enter(l,"wang",UUID.randomUUID(),mine));
            assertEquals(409,assertThrows(Ledger.Problem.class,()->CommandGuard.enter(l,"zhao",UUID.randomUUID(),mine)).status);
            var forged=new Ledger.Command(base,"program",mine.data().deepCopy().put("member","wang"),"proof");
            assertThrows(Ledger.Problem.class,()->CommandGuard.enter(l,"zhao",UUID.randomUUID(),forged));
            var future=new Ledger.Command(l.version()+1,"program",mine.data(),"proof");
            assertThrows(Ledger.Problem.class,()->CommandGuard.enter(l,"wang",UUID.randomUUID(),future));
            db.update(insert,"team",now,"{\"root\":702}");
            assertDoesNotThrow(()->WorkspaceChanges.verify(l,"wang",team));
            db.update(insert,"team",now,"{\"root\":701}");
            assertEquals(409,assertThrows(Ledger.Problem.class,()->WorkspaceChanges.verify(l,"wang",team)).status);
            db.update(insert,"unknown",now,"{}");
            assertThrows(Ledger.Problem.class,()->WorkspaceChanges.verify(l,"wang",mine));
        });
        var key=UUID.randomUUID();
        int before=l.version();
        String spec="""
            {"name":"版本回归","customer":"客户","deadline":"2030-01-01T10:00:00Z","targetBytes":50000000000,"targetSeconds":36000,"memberIds":["zhao"]}
            """;
        try(var pool=java.util.concurrent.Executors.newFixedThreadPool(2)){
            var barrier=new java.util.concurrent.CyclicBarrier(2);
            java.util.concurrent.Callable<Boolean> create=()->{
                barrier.await();
                return tx.execute(t->{
                    try{l.change(()->"wang",key,new Ledger.Command(before,"project",l.parse(spec),"proof"),null,null);return true;}
                    catch(Exception e){throw new AssertionError(e);}
                });
            };
            for(var call:pool.invokeAll(List.of(create,create)))assertTrue(call.get());
            assertEquals(1,db.queryForObject("select count(*) from projects where title='版本回归'",Integer.class));
            String pid=db.queryForObject("select public_id from projects where title='版本回归'",String.class);
            var data=l.parse("""
                {"op":"new-delivery","title":"初稿","sender":"赵佳俊","plannedAt":"2029-01-01T10:00","due":"2029-01-02T10:00",
                 "manifest":"SHARED-SAMPLE-02@v1","target":"","readSource":"oss://source/","viewers":["*"]}
                """).put("project",pid);
            send("wang","flow",data.toString());
            String batch="REQ-"+l.version();
            data.put("batch",batch).put("op","revise-delivery").put("reason","修改范围");
            send("wang","flow",data.toString());
            send("wang","flow",data.put("op","withdraw-application").toString());
            data.put("op","revise-delivery").put("title","改后").put("sender","王熠明")
                .put("plannedAt","2029-02-02T10:00").put("due","2029-02-03T11:00");
            send("wang","flow",data.toString());
            assertEquals(1,db.queryForObject("""
                select count(*) from deliveries d join members m on m.id=d.sender_id where batch_code=? and d.title='改后'
                and d.revision=3 and m.login='wang' and d.planned_at='2029-02-02 02:00' and d.deadline='2029-02-03 03:00'
                """,Integer.class,batch));
            String pending="select count(*) from approvals a join deliveries d on d.id=a.delivery_id where d.batch_code=? and a.decision='PENDING'";
            assertEquals(1,db.queryForObject(pending,Integer.class,batch));
            int v=l.version();
            var race=List.of("wang","ceo").stream().map(who->(java.util.concurrent.Callable<Integer>)()->{
                barrier.await();
                try{
                    var cmd=data.deepCopy().put("op",who.equals("wang")?"withdraw-application":"reject-delivery");
                    tx.executeWithoutResult(t->{
                        try{l.change(()->who,UUID.randomUUID(),new Ledger.Command(v,"flow",cmd,"proof"),null,null);}
                        catch(RuntimeException ex){throw ex;}catch(Exception ex){throw new AssertionError(ex);}
                    });
                    return 1;
                }catch(Ledger.Problem p){assertEquals(409,p.status);return 0;}
            }).toList();
            int won=0;
            for(var result:pool.invokeAll(race))won+=result.get();
            assertEquals(1,won);
            assertEquals(0,db.queryForObject(pending,Integer.class,batch));
        }
    }
    void renameLinkedGroups(Cloud ram,JdbcTemplate db,int root){
        ram.people.put("zzz-secondary",new HashSet<>(Set.of("external-user")));
        ram.groupIds.put("zzz-secondary","fixture-second");
        send("cto","bindCloudTeam",json.createObjectNode().put("uid","fixture-second").put("name","zzz-secondary")
            .put("usage","sharedAk").put("root",root).toString());
        assertThrows(Ledger.Problem.class,()->send("cto","renameTeam",renameFor(root,"新建并绑定").toString()));
        var request=renameFor(root,"Beta").toString();
        ram.failRename="zzz-secondary";
        assertThrows(Ledger.Problem.class,()->send("cto","renameTeam",request));
        assertEquals(Set.of("old-user"),ram.people.get("old-team-renamed"));
        assertFalse(ram.people.containsKey("safe-team-ak-beta"));
        assertEquals("视频水印",l.latest(root).path("name").asText());
        assertEquals("old-team-renamed",CloudTeams.linked(l).get("fixture-legacy").path("name").asText());
        assertTrue(Files.exists(ram.home.resolve("pending.json")));
        String task=db.queryForObject("select task from execution_log where state='需核对'",String.class);
        ram.failRename=null;
        send("cto","resolveExecution",json.createObjectNode().put("task",task).put("evidence","模拟云组恢复已核对").put("restored",true).toString());
        send("cto","renameTeam",request);
        var linked=CloudTeams.linked(l);
        assertEquals("Beta",linked.get("fixture-legacy").path("owner").asText());
        assertEquals("safe-team-ak-beta",linked.get("fixture-legacy").path("name").asText());
        assertEquals("safe-team-ak-beta-2",linked.get("fixture-second").path("name").asText());
        assertEquals(Set.of("old-user"),ram.people.get("safe-team-ak-beta"));
        assertEquals(Set.of("external-user"),ram.people.get("safe-team-ak-beta-2"));
    }
    void otherCheck(Cloud ram,JdbcTemplate db,int other,int grant){
        ram.failDelete=true;
        assertThrows(Ledger.Problem.class,()->send("cto","deleteTeam","{\"root\":"+other+",\"base\":"+grant+"}"));
        assertTrue(Files.exists(ram.home.resolve("pending.json")));
        assertEquals(1,db.queryForObject("select count(*) from execution_log where state='需核对'",Integer.class));
        var blocked=l.workspace(()->"cto");
        assertEquals(false,blocked.get("connected"));
        assertTrue(blocked.get("cloudState").toString().contains("人工核对"));
        assertEquals(grant,l.latest(other).get("id").asInt());
        assertEquals(2,db.queryForObject("select count(*) from java_events where action='删除权限项目'",Integer.class));
        String task=db.queryForObject("select task from execution_log where state='需核对'",String.class);
        String payload=json.createObjectNode().put("task",task).put("evidence","已核对回执并恢复").put("restored",true).toString();
        assertThrows(Ledger.Problem.class,()->send("zhou","resolveExecution",payload));
        assertThrows(Ledger.Problem.class,()->send("cto","resolveExecution",payload.replace("true","false")));
        assertThrows(Ledger.Problem.class,()->send("cto","resolveExecution",payload.replace("已核对回执并恢复"," ")));
        assertTrue(Files.exists(ram.home.resolve("pending.json")));
        send("cto","resolveExecution",payload);
        assertFalse(Files.exists(ram.home.resolve("pending.json")));
        assertEquals("cto",db.queryForObject("select resolution->>'$.actor' from execution_log where task=? and state='已核对'",String.class,task));
        assertEquals(grant,l.latest(other).get("id").asInt());
        assertThrows(Ledger.Problem.class,()->send("cto","resolveExecution",payload));
    }
    ObjectNode cardStatus(String actor,ObjectNode key){
        var status=l.keyCard(()->actor,key.deepCopy().put("op","status"));
        assertTrue(status.path("seq").isIntegralNumber());
        assertFalse(status.path("stamp").asText().isBlank());
        assertFalse(status.has("secret")||status.has("id"));
        return status;
    }
    ObjectNode cardCommand(ObjectNode key,String op,ObjectNode status){
        return key.deepCopy().put("op",op).put("seq",status.get("seq").asLong())
            .put("stamp",status.get("stamp").asText()).put("proof","proof");
    }
    ObjectNode programCard(ObjectNode row){
        return json.createObjectNode().put("kind","program").put("ref",row.get("id").asText()).put("masked",row.get("masked").asText());
    }
    void checkProgramCard(String owner,ObjectNode row){
        String ref=row.get("id").asText();
        checkKeyGrant(owner,programCard(row),null,ProgramKeys.reveal(l,owner,ref));
        assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"cto",ref));
    }
    void checkKeyGrant(String owner,ObjectNode key,ObjectNode other,ObjectNode expected){
        var ready=cardStatus(owner,key);
        assertTrue(ready.get("canGrant").asBoolean());
        var cto=cardStatus("cto",key);
        assertFalse(cto.get("canGrant").asBoolean());
        assertFalse(cto.get("canDownload").asBoolean());
        assertTrue(ready.get("canUsage").asBoolean()&&cto.get("canUsage").asBoolean());
        var usage=key.deepCopy().put("op","usage");
        for(String actor:List.of(owner,"cto")){
            var info=l.keyCard(()->actor,usage.deepCopy());
            assertEquals("192.0.2.1",info.get("ip").asText());
            assertFalse(info.toString().contains(expected.get("id").asText()));
        }
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"zhou",usage));
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"cto",cardCommand(key,"grant",cto)));
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"zhou",cardCommand(key,"grant",ready)));
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->owner,cardCommand(key,"grant",ready).put("proof","wrong")));
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"cto",cardCommand(key,"download",cto)));

        l.keyCard(()->owner,cardCommand(key,"grant",ready));
        var granted=cardStatus(owner,key);
        assertTrue(granted.get("canRevoke").asBoolean());
        var stale=cardCommand(key,"download",cardStatus("cto",key));
        l.keyCard(()->owner,cardCommand(key,"revoke",granted));
        var revoked=cardStatus("cto",key);
        assertEquals("revoked",revoked.get("state").asText());
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"cto",cardCommand(key,"download",revoked)));

        l.keyCard(()->owner,cardCommand(key,"grant",cardStatus(owner,key)));
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"cto",stale));
        var allowed=cardStatus("cto",key);
        assertTrue(allowed.get("canDownload").asBoolean());
        if(other!=null){
            var unvaulted=cardStatus("cto",other);
            assertFalse(unvaulted.get("canDownload").asBoolean());
            assertEquals("unavailable",unvaulted.get("state").asText());
            assertFalse(cardStatus(owner,other).get("canUsage").asBoolean());
            assertThrows(Ledger.Problem.class,()->l.keyCard(()->"cto",cardCommand(other,"download",allowed)));
        }
        for(int attempt=0;attempt<2;attempt++){
            assertThrows(Ledger.Problem.class,()->l.keyCard(()->"cto",cardCommand(key,"download",allowed).put("proof","wrong")));
            var result=l.keyCard(()->"cto",cardCommand(key,"download",allowed));
            assertEquals(expected.get("id"),result.get("id"));
            assertEquals(expected.get("secret"),result.get("secret"));
        }
        var after=cardStatus("cto",key);
        assertEquals(allowed.get("seq"),after.get("seq"));
        assertEquals("granted",after.get("state").asText());
        assertTrue(after.get("canDownload").asBoolean());
        var audit=l.ctoEvents(()->"cto",Long.MAX_VALUE).getFirst();
        assertEquals(KeyCard.DOWNLOAD,audit.path("action").asText());
        assertEquals(key.get("masked"),audit.get("masked"));
        assertFalse(audit.has("stamp")||audit.toString().contains(expected.get("id").asText()));
    }
    ObjectNode boundCard(JsonNode account,int index){
        var key=account.get("keys").get(index);
        return json.createObjectNode().put("kind","bound").put("ref",account.get("uid").asText())
            .put("revision",account.get("revision").asLong()).put("masked",key.get("masked").asText())
            .put("created",key.get("created").asText());
    }
    void archiveAccounts(Cloud ram,int root,String doc){
        ram.keys.put("external","Active");
        ram.keys.put("outside","Active");
        ram.keys.put("outside-other","Active");
        ram.bindings.put("external",new HashSet<>(List.of("Custom/legacy","Custom/keep")));
        var api=new RamArchive(l);
        assertThrows(Ledger.Problem.class,()->api.inventory("wang"));
        assertThrows(Ledger.Problem.class,()->api.inventory("ceo"));
        var all=api.inventory("cto").get("users");
        assertEquals(4,all.size());
        assertTrue(all.get(0).path("protected").asBoolean());
        assertFalse(all.get(0).has("accountHasStoredAk"));
        assertTrue(all.get(1).path("managed").asBoolean());
        assertEquals(2,all.get(2).get("keys").size());
        assertFalse(all.get(2).path("accountHasStoredAk").asBoolean(true));
        assertEquals("Inactive",all.at("/2/keys/0/status").asText());
        assertFalse(all.toString().contains("fixture-second-key"));
        assertThrows(Ledger.Problem.class,()->api.preview("wang","uid-external","external"));
        assertThrows(Ledger.Problem.class,()->api.preview("cto","uid-other","external"));
        var preview=api.preview("cto","uid-external","external");
        assertFalse(preview.has("stamp"));
        assertEquals(2,preview.at("/account/keys").size());
        assertEquals(2,preview.at("/sources/0/policies").size());
        assertFalse(preview.toString().contains("fixture-second-key"));
        ram.failKeyList=true;
        var partial=api.preview("cto","uid-external","external");
        assertTrue(partial.at("/account/keys").isMissingNode());
        assertTrue(partial.at("/account/keySet").isMissingNode());
        assertEquals(2,partial.at("/sources/0/policies").size());
        ram.failKeyList=false;
        for(var item:all){
            var b=((ObjectNode)item).deepCopy().retain("uid","name","keySet").put("member","wang");
            if(item.has("owner")){
                assertThrows(Ledger.Problem.class,()->send("cto","archiveRam",b.toString()));
                continue;
            }
            if("outside".equals(item.path("name").asText())){b.remove("member");b.put("root",root).put("usage","projectAk");}
            else b.put("usage","memberRam");
            assertThrows(Ledger.Problem.class,()->send("wang","archiveRam",b.toString()));
            assertThrows(Ledger.Problem.class,()->api.bind("cto",b,"wrong"));
            assertThrows(Ledger.Problem.class,()->send("cto","archiveRam",b.deepCopy().put("keySet","old").toString()));
            send("cto","archiveRam",b.toString());
            assertThrows(Ledger.Problem.class,()->send("cto","archiveRam",b.toString()));
        }
        assertTrue(api.imported().get("uid-outside").path("ownershipOnly").asBoolean());
        assertEquals("projectAk",api.imported().get("uid-outside").path("usage").asText());
        assertTrue(api.canApply(api.imported().get("uid-outside"),"wang"));
        assertFalse(api.canApply(api.imported().get("uid-outside"),"zhou"));
        var cred=json.createObjectNode().put("uid","uid-outside").put("proof","proof").put("op","store");
        cred.set("revision",api.imported().get("uid-outside").get("revision"));
        var save=cred.deepCopy().put("accessKeyId","fixture-outside").put("secret","dummy-private-value");
        assertThrows(Ledger.Problem.class,()->tx.execute(t->BoundCredentials.handle(l,"wang",save)));
        assertThrows(Ledger.Problem.class,()->tx.execute(t->BoundCredentials.handle(l,"cto",save.deepCopy().put("accessKeyId","other"))));
        tx.execute(t->BoundCredentials.handle(l,"cto",save));
        var inventory=api.inventory("cto");
        assertTrue(inventory.at("/users/3/accountHasStoredAk").asBoolean());
        assertFalse(inventory.toString().contains("dummy-private-value"));
        assertFalse(inventory.toString().contains("fixture-outside"));
        var read=cred.deepCopy().put("op","download");
        assertThrows(Ledger.Problem.class,()->tx.execute(t->BoundCredentials.handle(l,"zhou",read)));
        assertThrows(Ledger.Problem.class,()->tx.execute(t->BoundCredentials.handle(l,"cto",read)));
        var revealed=tx.execute(t->BoundCredentials.handle(l,"wang",read));
        assertEquals("dummy-private-value",revealed.get("secret").asText());
        var account=api.details("wang","uid-outside").get("account");
        assertEquals(2,account.get("keys").size());
        assertFalse(account.toString().contains("fixture-outside"));
        var first=boundCard(account,0);
        var second=boundCard(account,1);
        checkKeyGrant("wang",first,second,revealed);
        var previous=cardCommand(first,"download",cardStatus("cto",first));
        ram.keys.put("outside","Inactive");
        assertFalse(cardStatus("cto",first).get("canDownload").asBoolean());
        assertTrue(cardStatus("wang",first).get("canRevoke").asBoolean());
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"cto",previous));
        ram.keys.put("outside","Active");
        tx.executeWithoutResult(t->{
            l.db.update("update permission_members set is_owner=0 where scope_id=(select id from permission_projects where root_request=?)",root);
            assertFalse(cardStatus("cto",first).get("canDownload").asBoolean());
            assertThrows(Ledger.Problem.class,()->l.keyCard(()->"cto",previous));
            t.setRollbackOnly();
        });
        assertTrue(cardStatus("cto",first).get("canDownload").asBoolean());
        var replace=save.deepCopy().put("accessKeyId","fixture-outside-other").put("secret","dummy-private-value-2");
        tx.execute(t->BoundCredentials.handle(l,"cto",replace));
        assertFalse(cardStatus("cto",second).get("canDownload").asBoolean());
        assertThrows(Ledger.Problem.class,()->l.keyCard(()->"cto",previous));
        assertEquals("fixture-outside-other",tx.execute(t->BoundCredentials.handle(l,"wang",read)).get("id").asText());
        assertEquals(0,l.db.queryForObject("select count(*) from java_events where snapshot like '%dummy-private-value%'",Integer.class));
        assertTrue(api.details("wang","uid-outside").path("stored").asBoolean());
        assertThrows(Ledger.Problem.class,()->api.details("zhou","uid-external"));
        var snapshot=api.details("wang","uid-external");
        String draft="\"policies\":[],\"remove\":[\"Custom/legacy\"],\"document\":"+doc;
        String request="{\"uid\":\"uid-external\",\"reason\":\"读取对象\",\"stamp\":"+snapshot.get("stamp")+","+draft+"}";
        assertThrows(Ledger.Problem.class,()->send("zhou","imported",request));
        send("wang","imported",request);
        int id=l.list("imported").getFirst().get("id").asInt();
        String approve="{\"id\":"+id+",\"approve\":true,"+draft+"}";
        ram.bindings.get("external").add("Custom/drift");
        assertThrows(Ledger.Problem.class,()->send("cto","importedReview",approve));
        ram.bindings.get("external").remove("Custom/drift");
        send("cto","importedReview",approve);
        assertEquals(Set.of("Custom/keep","Custom/safe-lab-json-"+id),ram.direct("external"));
    }
}

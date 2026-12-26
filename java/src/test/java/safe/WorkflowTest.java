package safe;

import java.nio.file.*;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@org.springframework.test.context.jdbc.Sql(statements={"delete from java_events","delete from sqlite_sequence where name='java_events'","delete from java_keys","delete from projects","delete from java_requests where id>1"})
@SpringBootTest
@AutoConfigureMockMvc
class WorkflowTest {
    static Path home;
    @DynamicPropertySource static void settings(DynamicPropertyRegistry properties) throws Exception {
        home=Files.createTempDirectory("safe-java");
        properties.add("safe.home",home::toString);
    }
    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate db;
    @Autowired SystemPolicies systemPolicies;
    @Test void libraryReadsViaSpringBeans(){
        db.execute("create table if not exists ram_system_policy(policy_name text,version_id text,document text)");
        assertTrue(systemPolicies.matching(java.util.Map.of()).isEmpty());
    }
    static final String HOST="127.0.0.1:80", PATH="/api/workspace/commands";
    static String password(String login) throws Exception {
        return Files.readAllLines(home.resolve("本机登录.txt")).stream()
            .map(s->s.split("  ")).filter(a->login.equals(a[2])).findFirst().orElseThrow()[3];
    }
    void send(String actor,int version,String action,String data,String proof,String key,int expected) throws Exception {
        mvc.perform(post(PATH).header("Host",HOST).header("Origin","http://"+HOST)
            .with(csrf()).with(user(actor)).header("Idempotency-Key",key).contentType("application/json")
            .content("""
            {"version":%d,"action":"%s","data":%s,"proof":"%s"}
            """.formatted(version,action,data,proof))).andExpect(status().is(expected));
    }
    static String key(){return UUID.randomUUID().toString();}
    org.springframework.mock.web.MockHttpSession signin(String password,int expected) throws Exception {
        var result=mvc.perform(post("/api/login").header("Host",HOST).header("Origin","http://"+HOST)
            .with(csrf()).param("username","zhou").param("password",password)).andExpect(status().is(expected)).andReturn();
        return (org.springframework.mock.web.MockHttpSession)result.getRequest().getSession(false);
    }
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(ints={8,128})
    void passwordOnlyChangesSelfAndExpiresOtherSessions(int length) throws Exception {
        String old=password("zhou"),next=key().repeat(4).substring(0,length);
        String before=db.queryForObject("select password from users where id='zhou'",String.class);
        var first=signin(old,204);
        var second=signin(old,204);
        String endpoint="/api/me/password";
        var body=new com.fasterxml.jackson.databind.ObjectMapper().createObjectNode()
            .put("currentPassword","wrong").put("newPassword",next).put("confirmation",next);
        try{
            for(int expected:new int[]{403,422}){
                mvc.perform(post(endpoint).session(first).header("Host",HOST).header("Origin","http://"+HOST)
                    .with(csrf()).contentType("application/json").content(body.toString())).andExpect(status().is(expected));
                if(expected==403)body.put("currentPassword",old).put("confirmation","different");
                else if(expected==422)body.put("confirmation",next).put("actor","cto");
            }
            mvc.perform(post(endpoint).session(first).header("Host",HOST).header("Origin","http://"+HOST)
                .with(csrf()).contentType("application/json").content(body.toString())).andExpect(status().isUnprocessableEntity());
            body.remove("actor");
            for(int invalid:new int[]{7,129}){
                String value="a".repeat(invalid);
                var bad=body.deepCopy().put("newPassword",value).put("confirmation",value);
                mvc.perform(post(endpoint).session(first).header("Host",HOST).header("Origin","http://"+HOST)
                    .with(csrf()).contentType("application/json").content(bad.toString())).andExpect(status().isUnprocessableEntity());
            }
            mvc.perform(post(endpoint).session(first).header("Host",HOST).header("Origin","http://"+HOST)
                .with(csrf()).contentType("application/json").content(body.toString())).andExpect(status().isOk());
            assertTrue(first.isInvalid());
            mvc.perform(get("/api/workspace").session(second).header("Host",HOST)).andExpect(status().isUnauthorized());
            signin(old,401);
            signin(next,204);
            assertEquals("{}",db.queryForObject("select snapshot from java_events where actor='zhou' and action='修改工作台密码'",String.class));
        }finally{db.update("update users set password=? where id='zhou'",before);}
    }

    @Test void resetInvalidatesSessionsAndRequiresPasswordChange() throws Exception {
        String before=db.queryForObject("select password from users where id='zhou'",String.class);
        var existing=signin(password("zhou"),204);
        String reset=key(),next=key();
        try{
            db.update("update users set password=? where id='zhou'",SafeApplication.initialPassword(reset));
            mvc.perform(get("/api/workspace").session(existing).header("Host",HOST)).andExpect(status().isUnauthorized());
            var restricted=signin(reset,204);
            mvc.perform(get("/api/workspace").session(restricted).header("Host",HOST))
                .andExpect(status().isOk()).andExpect(jsonPath("$.initialPassword").value(true))
                .andExpect(jsonPath("$.projects").doesNotExist());
            mvc.perform(get("/api/workspace/version").session(restricted).header("Host",HOST))
                .andExpect(status().isForbidden());
            var body=new com.fasterxml.jackson.databind.ObjectMapper().createObjectNode()
                .put("currentPassword",reset).put("newPassword",next).put("confirmation",next);
            mvc.perform(post("/api/me/password").session(restricted).header("Host",HOST).header("Origin","http://"+HOST)
                .with(csrf()).contentType("application/json").content(body.toString())).andExpect(status().isOk());
            assertTrue(restricted.isInvalid());
            signin(reset,401);
            mvc.perform(get("/api/workspace").session(signin(next,204)).header("Host",HOST))
                .andExpect(status().isOk()).andExpect(jsonPath("$.initialPassword").doesNotExist());
        }finally{db.update("update users set password=? where id='zhou'",before);}
    }

    @Test void loginAndBoundaries() throws Exception {
        mvc.perform(get("/api/workspace").header("Host",HOST)).andExpect(status().isUnauthorized());
        mvc.perform(post(PATH).header("Host",HOST).header("Origin","http://"+HOST).with(user("cto")))
           .andExpect(status().isForbidden());
        mvc.perform(get("/api/my-ram").with(user("wang")).header("Host",HOST).header("X-Safe-Read","1"))
           .andExpect(status().isForbidden());
        mvc.perform(post("/api/login").header("Host",HOST).header("Origin","http://"+HOST).with(csrf())
           .param("username","wang").param("password",password("wang"))).andExpect(status().isNoContent());
    }
    @Test void repeatedAccountRequest() throws Exception {
        send("wang",0,"account","""
            {"operation":"create","content":"测试非法策略","requestedPolicies":["AdministratorAccess"]}
            ""","",key(),422);
        send("wang",0,"account","""
            {"operation":"create","content":"测试重复策略","requestedPolicies":["AliyunOSSReadOnlyAccess","AliyunOSSReadOnlyAccess"]}
            ""","",key(),422);
        String request="""
            {"operation":"change","content":"申请读取项目目录"}
            """;
        String id=key();
        send("wang",0,"account",request,"",id,200);
        send("wang",0,"account",request,"",id,200);
        send("wang",1,"account",request,"",key(),409);
        String reject="""
            {"id":2,"approve":false,"note":"请补充用途"}
            """;
        send("cto",1,"accountReview",reject,password("cto"),key(),200);
        send("cto",2,"accountReview",reject,password("cto"),key(),409);
        send("wang",2,"account",request,"",key(),200);
        assertEquals(2,db.queryForObject("select count(*) from java_requests where family='grants'",Integer.class));
    }
    @Test void approvals() throws Exception {
        String id=key(),pw=password("cto");
        String roster="""
          {"base":1,"ids":["ram-zhao-yu","ram-zhou-ming"],"name":"训练视频处理","purpose":"交接","personal":false}
          """;
        send("zhao",0,"roster",roster,"",key(),403);
        send("wang",0,"roster",roster,"",id,200);
        send("wang",0,"roster",roster,"",id,200);
        send("wang",0,"roster",roster,"",key(),409);
        String approve="{\"id\":2,\"approve\":true}";
        send("wang",1,"ossReview",approve,"",key(),403);
        send("cto",1,"ossReview",approve,"bad",key(),403);
        send("cto",1,"ossReview",approve,pw,key(),200);
        send("cto",2,"ossReview",approve,pw,key(),409);
        mvc.perform(get("/api/workspace").header("Host",HOST).with(user("zhao")))
           .andExpect(jsonPath("$.oss").isEmpty());
        mvc.perform(get("/api/workspace/version").header("Host",HOST)).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/workspace/version").header("Host",HOST).with(user("zhou")))
           .andExpect(jsonPath("$.version").value(2));
        mvc.perform(get("/api/workspace").header("Host",HOST).with(user("zhou")))
           .andExpect(jsonPath("$.oss[0].reviewer").value("cto.chenming"));
        String personal="""
            {"account":"ram-zhao-yu","policies":[],"reason":"不再需要"}
            """;
        send("zhou",2,"personal",personal,"",key(),403);
        send("wang",2,"personal",personal,"",key(),200);
        send("cto",3,"personalReview","{\"id\":3,\"approve\":false,\"note\":\"说明不全\"}",pw,key(),200);
        send("wang",4,"project","""
           {"name":"测试","customer":"甲方","deadline":"2027-01-01T00:00:00Z","targetSeconds":3600,"targetBytes":1000000000,"memberIds":["zhou"]}
           ""","",key(),200);
        mvc.perform(get("/api/workspace").header("Host",HOST).with(user("zhou")))
           .andExpect(jsonPath("$.projects[0].ownerId").value("wang"));
        mvc.perform(get("/api/workspace/version").header("Host",HOST).with(user("zhou")))
           .andExpect(jsonPath("$.version").value(5));
        assertEquals(5,db.queryForObject("select count(*) from java_events",Integer.class));
        assertEquals(0,db.queryForObject("select count(*) from java_events where instr(snapshot,?)>0",Integer.class,pw));
    }
    @Test void withdrawOwnPendingOnly()throws Exception{
        String request="{\"operation\":\"create\",\"content\":\"申请登录\"}";
        String cancel="{\"family\":\"grants\",\"id\":2}";
        send("wang",0,"account",request,"",key(),200);
        send("zhao",1,"withdraw",cancel,"",key(),403);
        send("wang",1,"withdraw",cancel,"",key(),200);
        send("wang",2,"withdraw",cancel,"",key(),409);
        send("cto",2,"accountReview","{\"id\":2,\"approve\":false,\"note\":\"已撤回\"}",password("cto"),key(),409);
        mvc.perform(get("/api/workspace").header("Host",HOST).with(user("wang")))
            .andExpect(jsonPath("$.myApplications[0].status").value("已撤回"));
        send("wang",2,"account",request,"",key(),200);
        send("cto",3,"accountReview","{\"id\":3,\"approve\":false,\"note\":\"驳回\"}",password("cto"),key(),200);
        send("wang",4,"withdraw",cancel.replace("2","3"),"",key(),409);
    }
    @Test void companyRejectsSimulatedApproval(@Autowired TestRam ram) throws Exception {
        withdrawAndResubmit();
        org.springframework.test.util.ReflectionTestUtils.setField(ram,"corporate",true);
        try {
            String id=db.queryForObject("select id from projects where title='重新申请'",String.class);
            String approval="""
                {"project":"%s","batch":"REQ-2","op":"delivery-approval","hours":"4","ossAccess":"delivery-shared-v4"}
                """.formatted(id);
            send("zhao",4,"flow",approval,"",key(),403);
            send("ceo",4,"flow",approval,"",key(),409);
            send("cto",4,"flow","{\"op\":\"assign\",\"period\":\"today\"}","",key(),409);
        } finally {
            org.springframework.test.util.ReflectionTestUtils.setField(ram,"corporate",false);
        }
    }
    @Test void withdrawAndResubmit() throws Exception {
        send("wang",0,"project","""
            {"name":"重新申请","customer":"客户","deadline":"2030-01-01T10:00:00Z","targetBytes":50000000000,"targetSeconds":36000,"memberIds":["zhao"]}
            ""","",key(),200);
        String id=db.queryForObject("select id from projects where title='重新申请'",String.class);
        String request="""
            {"op":"new-delivery","project":"%s","title":"首批","manifest":"SHARED-SAMPLE-02@v1","sender":"赵佳俊","plannedAt":"2029-01-01T10:00","due":"2029-01-02T10:00","readSource":"oss://source/test/","deliveryTags":"team=blue","requestedHours":"8"}
            """.formatted(id);
        send("zhao",1,"flow",request,"",key(),200);
        send("zhao",2,"flow","{\"project\":\""+id+"\",\"batch\":\"REQ-2\",\"op\":\"withdraw-application\",\"reason\":\"改时间\"}","",key(),200);
        String retry=request.replace("new-delivery","revise-delivery\",\"batch\":\"REQ-2\",\"reason\":\"重提").replace("首批","修订").replace("blue","red");
        send("zhao",3,"flow",retry,"",key(),200);
        mvc.perform(get("/api/workspace").header("Host",HOST).with(user("ceo")))
            .andExpect(jsonPath("$.projects[0].deliveries[0].deliveryTags").value("team=red"))
            .andExpect(jsonPath("$.projects[0].deliveries[0].requestedHours").value("8"))
            .andExpect(jsonPath("$.projects[0].deliveries[0].status").value("待审批"))
            .andExpect(jsonPath("$.projects[0].deliveries[0].revision").value(2));
    }
    @Test void deliveryWorkflow() throws Exception {
        String owner="wang",sender="zhao";
        send(owner,0,"project","""
            {"name":"交付验收","customer":"乙方","deadline":"2028-01-01T10:00:00Z","targetBytes":50000000000,"targetSeconds":36000,"memberIds":["zhao"]}
            ""","",key(),200);
        String id=db.queryForObject("select id from projects where title='交付验收'",String.class);
        String create="""
           {"op":"new-delivery","project":"%s","title":"第一批","manifest":"SHARED-SAMPLE-02@v1","sender":"赵佳俊","plannedAt":"2027-02-01T14:00","due":"2027-02-02T14:00","target":"oss://customer/output/","readSource":"oss://source/test/"}
           """.formatted(id);
        send("zhou",1,"flow",create,"",key(),403);
        send(sender,1,"flow",create.replace("oss://customer/output/","oss://customer/"),"",key(),422);
        for(String bad:java.util.List.of("oss://source","oss://source//","oss://source/*/","oss://source/a//b/","cos://source-12/a/","cos://source-12/"))
            send(sender,1,"flow",create.replace("oss://source/test/",bad),"",key(),422);
        send(sender,1,"flow",create.replace("oss://customer/output/",""),"",key(),200);
        String common="{\"project\":\""+id+"\",\"batch\":\"REQ-2\",\"op\":\"";
        String stale=common+"delivery-approval\",\"hours\":\"4\"}";
        send("ceo",2,"flow",stale,"",key(),409);
        String approve=common+"delivery-approval\",\"hours\":\"4\",\"ossAccess\":\"delivery-packaging-v2\"}";
        send(sender,2,"flow",approve,"",key(),403);
        send("ceo",2,"flow",approve,"",key(),409);
        approve=approve.replace("delivery-packaging-v2","delivery-shared-v4");
        send("ceo",2,"flow",approve,"",key(),200);
        mvc.perform(get("/api/workspace").header("Host",HOST).with(user(sender)))
             .andExpect(jsonPath("$.projectRoles").isEmpty())
             .andExpect(jsonPath("$.projects[0].deliveries[0].ossAccess").value("delivery-shared-v4"));
        send(owner,3,"flow",common+"delete-project\"}","",key(),409);
        send(sender,3,"flow",common+"ak-extension-request\",\"hours\":\"2\",\"reason\":\"客户延迟\"}","",key(),200);
        String withdraw=common+"ak-extension-withdraw\",\"reason\":\"取消延期\"}";
        send(owner,4,"flow",withdraw,"",key(),403);
        send(sender,4,"flow",withdraw,"",key(),200);
        send("ceo",5,"flow",common+"ak-extension-review\",\"decision\":\"approve\"}","",key(),409);
        send(sender,5,"flow",common+"ak-extension-request\",\"hours\":\"2\",\"reason\":\"重新申请\"}","",key(),200);
        send("ceo",6,"flow",common+"ak-extension-review\",\"decision\":\"approve\"}","",key(),200);
        send(sender,7,"flow",common+"progress\",\"gb\":\"5\",\"sent\":\"12\"}","",key(),200);
        send(owner,8,"flow",common+"complete-project\"}",password(owner),key(),409);
        send(sender,8,"flow",common+"completion\"}",password(sender),key(),422);
        send(sender,8,"flow",common+"completion\",\"reason\":\"客户已验收\"}",password(sender),key(),200);
        send(owner,9,"flow",common+"complete-project\"}",password(owner),key(),200);
        mvc.perform(get("/api/workspace").header("Host",HOST).with(user(sender)))
                .andExpect(jsonPath("$.projectRoles").isEmpty())
                .andExpect(jsonPath("$.projects[0].deliveries[0].completion.metrics.sentBytes").value(5000000000L))
                .andExpect(jsonPath("$.projects[0].deliveries[0].status").value("已完成"))
                .andExpect(jsonPath("$.projects[0].completion.label").value("确认订单完成"));
    }
    @Test void wholeBucketAndDirectoryCanCoexist(){
        var r=com.fasterxml.jackson.databind.node.JsonNodeFactory.instance.objectNode()
            .put("tag","delivery-example").put("readSource","oss://egoscale-v4/raw/\noss://egoscale-v4/\noss://another/videos/")
            .put("until",1800000000000L);
        r.putArray("permissions").add("view");
        assertThrows(Ledger.Problem.class,()->ProjectRoles.policy(r));
        r.put("ossAccess",ProjectRoles.TRANSFER);
        var rows=ProjectRoles.policy(r).withArray("Statement");
        assertEquals(7,rows.size());
        assertEquals("acs:oss:*:*:egoscale-v4/*",rows.get(1).path("Resource").asText());
        assertEquals("acs:oss:*:*:egoscale-v4",rows.get(2).path("Resource").asText());
        assertEquals("oss:ListObjects",rows.get(2).at("/Action/0").asText());
        assertFalse(rows.get(2).path("Condition").has("StringLike"));
        assertEquals("videos/*",rows.get(4).at("/Condition/StringLike/oss:Prefix").asText());
        for(var row:rows)assertTrue(row.at("/Condition/DateLessThan/acs:CurrentTime").isTextual());
        assertFalse(rows.toString().contains("DeleteObject"));
        assertFalse(ProjectRoles.policy(r.put("until",0)).at("/Statement/2").has("Condition"));
    }
    @Test void transferDirectoriesStayScopedAcrossRenewals(){
        var r=com.fasterxml.jackson.databind.node.JsonNodeFactory.instance.objectNode()
            .put("tag","delivery-example").put("readSource","oss://source/raw/\noss://source/result/\noss://another/videos/")
            .put("until",1800000000000L);
        r.putArray("permissions").add("view");
        for(long until:new long[]{1800000000000L,1810000000000L}){
            var legacy=ProjectRoles.policy(r.put("until",until)).toString();
            assertTrue(legacy.contains("oss:GetObject")&&legacy.contains("oss:ListObjects"));
            assertFalse(legacy.contains("PutObject")||legacy.contains("Multipart")||legacy.contains("ListParts"));
        }
        r.put("ossAccess",ProjectRoles.TRANSFER);
        var rows=ProjectRoles.policy(r).withArray("Statement");
        assertEquals(9,rows.size());
        for(int i=0;i<3;i++){
            var object=rows.get(1+i*2);var list=rows.get(2+i*2);
            String bucket=i==2?"another":"source",path=java.util.List.of("raw/*","result/*","videos/*").get(i);
            assertEquals("acs:oss:*:*:"+bucket+"/"+path,object.path("Resource").asText());
            assertEquals(java.util.List.of("oss:GetObject","oss:PutObject","oss:ListParts","oss:AbortMultipartUpload"),Ledger.strings(object.get("Action")));
            assertEquals("acs:oss:*:*:"+bucket,list.get("Resource").asText());
            assertEquals(java.util.List.of("oss:ListObjects"),Ledger.strings(list.get("Action")));
            assertEquals(path,list.at("/Condition/StringLike/oss:Prefix").asText());
        }
        for(int i=7;i<9;i++){
            assertEquals(java.util.List.of("oss:ListMultipartUploads"),Ledger.strings(rows.get(i).get("Action")));
            assertEquals("acs:oss:*:*:"+(i==7?"source":"another"),rows.get(i).path("Resource").asText());
            assertFalse(rows.get(i).path("Condition").has("StringLike"));
        }
        for(var row:rows)assertEquals(java.time.Instant.ofEpochMilli(1810000000000L).toString(),row.at("/Condition/DateLessThan/acs:CurrentTime").asText());
        assertFalse(ProjectRoles.policy(r.put("until",0)).toString().contains("DateLessThan"));
    }
    @Test void projectRoleReview() throws Exception {
        String request="""
         {"operation":"request","root":1,"target":"ram-lin-xiao","purpose":"监控项目","permissions":["view","operate"]}
         """;
        send("zhao",0,"projectRole",request,"",key(),403);
        send("wang",0,"projectRole",request.replace("ram-lin-xiao","ram-zhou-ming"),"",key(),422);
        send("wang",0,"projectRole",request.replace("operate","admin"),"",key(),422);
        String once=key();
        send("wang",0,"projectRole",request,"",once,200);
        send("wang",0,"projectRole",request,"",once,200);
        send("wang",1,"projectRole",request,"",key(),409);
        String approve="{\"operation\":\"approve\",\"id\":2,\"permissions\":[\"view\"]}";
        send("wang",1,"projectRole",approve,"",key(),403);
        send("cto",1,"projectRole",approve,password("cto"),key(),200);
        mvc.perform(get("/api/workspace").header("Host",HOST).with(user("zhao")))
           .andExpect(jsonPath("$.projectRoles[0].permissions.length()").value(1))
           .andExpect(jsonPath("$.projectRoles[0].requested.length()").value(2))
           .andExpect(jsonPath("$.projectRoles[0].policy.Statement[0].Condition.StringEquals['acs:ResourceTag/SafeProject']").value("project-1"));
        mvc.perform(get("/api/workspace").header("Host",HOST).with(user("zhou")))
           .andExpect(jsonPath("$.projectRoles").isEmpty());
        send("cto",2,"projectRole","{\"operation\":\"revoke\",\"id\":2}",password("cto"),key(),200);
        send("wang",3,"projectRole",request,"",key(),200);
        send("cto",4,"projectRole","{\"operation\":\"reject\",\"id\":3,\"note\":\"重复\"}",password("cto"),key(),200);
    }
    @Test void encryptedLogin() throws Exception {
        byte[] nonce=ConsoleLogin.random(12);
        String secret=UUID.randomUUID().toString();
        byte[] encrypted=ConsoleLogin.crypt(home,javax.crypto.Cipher.ENCRYPT_MODE,"test",nonce,secret.getBytes());
        assertFalse(java.util.Arrays.equals(encrypted,secret.getBytes()));
        assertEquals(secret,new String(ConsoleLogin.crypt(home,javax.crypto.Cipher.DECRYPT_MODE,"test",nonce,encrypted)));
        assertThrows(Ledger.Problem.class,()->ConsoleLogin.crypt(home,javax.crypto.Cipher.DECRYPT_MODE,"other",nonce,encrypted));
    }
}

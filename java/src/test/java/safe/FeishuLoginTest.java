package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.http.HttpRequest;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.*;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.*;
import org.springframework.web.util.UriComponentsBuilder;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties="safe.public-origin=https://isolated.invalid")
@AutoConfigureMockMvc
class FeishuLoginTest {
    static final String HOST="127.0.0.1:80",ORIGIN="https://isolated.invalid",API="/api/feishu/";
    static Path home;
    @DynamicPropertySource static void setup(DynamicPropertyRegistry properties) throws Exception {
        home=Files.createTempDirectory("safe-feishu");
        properties.add("safe.home",home::toString);
    }
    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate db;
    @Autowired ObjectMapper json;
    @MockitoSpyBean FeishuClient client;
    String tenant="company",identity="ou_fixture";
    final java.util.Set<String> challenges=new java.util.HashSet<>();

    @Test void providerFailuresDistinguishTokenAndProfileWithoutEchoingPayloads() throws Exception{
        var app=new FeishuClient.Settings("cli_test","tenant","fixture");
        doReturn(json.readTree("{\"error\":\"invalid_grant\",\"error_description\":\"private\"}"),
            json.readTree("{\"code\":0,\"access_token\":\"fixture\"}"),
            json.readTree("{\"code\":99991672,\"msg\":\"private\"}"),
            json.readTree("{\"error\":\"invalid_grant\",\"code\":20010,\"error_description\":\"private\"}"),
            json.readTree("{\"error\":\"invalid_grant\",\"error_code\":20049}"),
            json.readTree("{\"code\":20049,\"access_token\":\"private\"}"),
            json.readTree("{\"error\":\"invalid_grant\",\"error_description\":\"invalid redirect_uri private\"}"),
            json.readTree("{\"error\":\"private\"}")).when(client).request(any());
        for(String ref:new String[]{"F1","F2-99991672","F1-20010","F1-20049","F1-20049","回调地址校验失败","F1"}){
            var err=assertThrows(Ledger.Problem.class,()->client.identity(app,"private","private"));
            assertEquals(502,err.status);
            assertTrue(err.getMessage().contains(ref));
            assertFalse(err.getMessage().contains("private"));
        }
        verify(client,times(8)).request(any());
    }

    private JsonNode requestBody(HttpRequest req) throws Exception {
        var body=java.net.http.HttpResponse.BodySubscribers.ofByteArray();
        req.bodyPublisher().orElseThrow().subscribe(new java.util.concurrent.Flow.Subscriber<java.nio.ByteBuffer>(){
            public void onSubscribe(java.util.concurrent.Flow.Subscription s){body.onSubscribe(s);}
            public void onNext(java.nio.ByteBuffer data){body.onNext(java.util.List.of(data));}
            public void onError(Throwable e){body.onError(e);}
            public void onComplete(){body.onComplete();}
        });
        return json.readTree(body.getBody().toCompletableFuture().join());
    }

    @Test void robotUsesTenantTokenAndPerMessageDeduplication() throws Exception{
        var app=new FeishuClient.Settings("cli_test","tenant","fixture");
        var calls=new java.util.ArrayList<String>();
        doAnswer(invocation->{
            HttpRequest req=invocation.getArgument(0);
            assertEquals("POST",req.method());
            assertEquals("open.feishu.cn",req.uri().getHost());
            var document=requestBody(req);
            if(req.uri().getPath().equals("/open-apis/auth/v3/tenant_access_token/internal")){
                assertEquals("cli_test",document.path("app_id").asText());
                calls.add("token");
                return json.createObjectNode().put("code",0).put("tenant_access_token","fixture").put("expire",7200);
            }
            assertEquals("/open-apis/im/v1/messages",req.uri().getPath());
            assertEquals("receive_id_type=open_id",req.uri().getQuery());
            assertEquals("Bearer fixture",req.headers().firstValue("Authorization").orElseThrow());
            assertEquals("ou_fixture",document.path("receive_id").asText());
            assertEquals("text",document.path("msg_type").asText());
            assertEquals("审批\n已提交",json.readTree(document.path("content").textValue()).path("text").textValue());
            calls.add(document.path("uuid").asText());
            return json.createObjectNode().put("code",calls.size()==3?99991672:0);
        }).when(client).request(any());
        client.sendMessage(app,identity,"first","审批\n已提交");
        assertThrows(java.io.IOException.class,()->client.sendMessage(app,identity,"second","审批\n已提交"));
        client.sendMessage(app,identity,"second","审批\n已提交");
        assertEquals(java.util.List.of("token","first","second","token","second"),calls);
    }

    @Test void robotSendsInteractiveCardAndUpdatesOnlyTheReturnedMessage() throws Exception{
        var app=new FeishuClient.Settings("cli_card","tenant","fixture");
        String pending="{\"header\":{\"title\":{\"tag\":\"plain_text\",\"content\":\"待审批\"}}}";
        String resolved=pending.replace("待审批","已通过");
        doAnswer(invocation->{
            HttpRequest req=invocation.getArgument(0);
            assertEquals("open.feishu.cn",req.uri().getHost());
            if(req.uri().getPath().equals("/open-apis/auth/v3/tenant_access_token/internal"))
                return json.createObjectNode().put("code",0).put("tenant_access_token","fixture").put("expire",7200);
            assertEquals("Bearer fixture",req.headers().firstValue("Authorization").orElseThrow());
            if(req.method().equals("POST")){
                assertEquals("/open-apis/im/v1/messages",req.uri().getPath());
                assertEquals("receive_id_type=open_id",req.uri().getQuery());
                assertEquals(json.valueToTree(Map.of("receive_id",identity,"uuid","request-1",
                    "msg_type","interactive","content",pending)),requestBody(req));
                return json.readTree("{\"code\":0,\"data\":{\"message_id\":\"om_card_1\"}}");
            }
            assertEquals("PATCH",req.method());
            assertEquals("/open-apis/im/v1/messages/om_card_1",req.uri().getPath());
            assertEquals(json.valueToTree(Map.of("content",resolved)),requestBody(req));
            return json.createObjectNode().put("code",0);
        }).when(client).request(any());
        String id=client.sendCard(app,identity,"request-1",pending);
        assertEquals("om_card_1",id);
        client.updateCard(app,id,resolved);
        verify(client,times(3)).request(any());
    }

    @Test void robotRejectsFailedCardRequestsAndMissingOrInvalidMessageIds() throws Exception{
        var app=new FeishuClient.Settings("cli_card_errors","tenant","fixture");
        var token=json.createObjectNode().put("code",0).put("tenant_access_token","fixture").put("expire",7200);
        var failed=json.readTree("{\"code\":99991672,\"data\":{\"message_id\":\"om_card_1\"}}");
        doReturn(token,json.readTree("{\"code\":0,\"data\":{}}"),
            json.readTree("{\"code\":0,\"data\":{\"message_id\":\"invalid\"}}"),failed,token,failed)
            .when(client).request(any());
        for(String id:new String[]{"missing","invalid","denied"})
            assertThrows(java.io.IOException.class,()->client.sendCard(app,identity,id,"{}"));
        assertThrows(java.io.IOException.class,()->client.updateCard(app,"om_card_1","{}"));
        assertThrows(java.io.IOException.class,()->client.updateCard(app,"invalid","{}"));
        verify(client,times(6)).request(any());
    }

    ResultActions send(MockHttpSession session,String path,Map<String,String> data) throws Exception {
        return mvc.perform(post(API+path).session(session).header("Host",HOST).header("Origin",ORIGIN)
            .with(csrf()).contentType("application/json").content(json.writeValueAsBytes(data)));
    }
    String start(MockHttpSession session,String action) throws Exception {
        var res=send(session,"start",Map.of("action",action)).andExpect(status().isOk()).andReturn().getResponse();
        String url=json.readTree(res.getContentAsByteArray()).path("url").asText();
        var params=UriComponentsBuilder.fromUriString(url).build(true).getQueryParams();
        assertTrue(url.startsWith("https://accounts.feishu.cn/open-apis/authen/v1/authorize?"));
        assertEquals(ORIGIN+"/apple/login.html",java.net.URLDecoder.decode(params.getFirst("redirect_uri"),java.nio.charset.StandardCharsets.UTF_8));
        assertEquals("S256",params.getFirst("code_challenge_method"));
        assertEquals(43,params.getFirst("code_challenge").length());
        assertTrue(challenges.add(params.getFirst("code_challenge")));
        assertFalse(params.containsKey("code_verifier"));
        assertFalse(url.contains("client_secret"));
        return params.getFirst("state");
    }
    ResultActions finish(MockHttpSession session,String state) throws Exception {
        return send(session,"finish",Map.of("code","fixture","state",state));
    }
    String pass(String login) throws Exception {
        return Files.readAllLines(home.resolve("本机登录.txt")).stream().map(s->s.split("  "))
            .filter(a->login.equals(a[2])).findFirst().orElseThrow()[3];
    }
    MockHttpSession password(String login) throws Exception {
        var res=mvc.perform(post("/api/login").header("Host",HOST).header("Origin",ORIGIN)
            .with(csrf()).param("username",login).param("password",pass(login))).andExpect(status().isNoContent());
        return (MockHttpSession)res.andReturn().getRequest().getSession(false);
    }
    String ticket(MockHttpSession browser) throws Exception {
        var reply=finish(browser,start(browser,"login")).andExpect(status().isOk())
            .andExpect(jsonPath("$.result").value("needsBinding")).andReturn().getResponse();
        assertFalse(reply.getContentAsString().contains(identity));
        return json.readTree(reply.getContentAsByteArray()).get("ticket").asText();
    }
    ResultActions link(MockHttpSession browser,String login,String password,String ticket) throws Exception {
        return mvc.perform(post("/api/login").session(browser).header("Host",HOST).header("Origin",ORIGIN)
            .with(csrf()).param("username",login).param("password",password).param("feishuBinding",ticket));
    }
    void verifyInlineBinding() throws Exception {
        var first=new MockHttpSession();
        var second=new MockHttpSession();
        identity="ou_zhou";
        String proof=ticket(first),racing=ticket(second);
        link(new MockHttpSession(),"zhou",pass("zhou"),proof).andExpect(status().isConflict());
        link(first,"zhou","wrong",proof).andExpect(status().isUnauthorized());
        assertEquals(0,db.queryForObject("select count(*) from feishu_bindings",Integer.class));
        var result=link(first,"zhou",pass("zhou"),proof).andExpect(status().isNoContent()).andReturn();
        var signed=(MockHttpSession)result.getRequest().getSession(false);
        mvc.perform(get("/api/session").session(signed).header("Host",HOST)).andExpect(jsonPath("$.id").value("zhou"));
        mvc.perform(get(API+"status").session(signed).header("Host",HOST)).andExpect(jsonPath("$.bound").value(true));
        link(second,"cto",pass("cto"),racing).andExpect(status().isConflict())
            .andExpect(content().string("该飞书已绑定其他工作台账号，无法重复绑定。"));
        mvc.perform(get("/api/session").session(second).header("Host",HOST)).andExpect(status().isUnauthorized());
        link(second,"cto",pass("cto"),racing).andExpect(status().isConflict())
            .andExpect(content().string("本次绑定已失效，请重新使用飞书登录。"));
        identity="ou_different";
        String replacement=ticket(second);
        link(second,"zhou",pass("zhou"),replacement).andExpect(status().isConflict())
            .andExpect(content().string("该工作台账号已绑定飞书，无法重复绑定。"));
        mvc.perform(get("/api/session").session(second).header("Host",HOST)).andExpect(status().isUnauthorized());
        assertEquals("ou_zhou",db.queryForObject("select open_id from feishu_bindings",String.class));
        assertEquals(1,db.queryForObject("select count(*) from java_events where action='绑定飞书'",Integer.class));
    }
    @Test void companyIdentityBoundOnlyByPasswordAndCheckedAtEachLogin() throws Exception {
        db.execute("create table members(id integer primary key, login text unique, enabled int)");
        db.execute("insert into members values(1,'zhou',1),(2,'cto',1),(3,'ceo',1)");
        db.execute("create table feishu_bindings(member_id integer primary key,app_id text,tenant_key text,open_id text,created_at text default current_timestamp,unique(app_id,tenant_key,open_id))");
        doAnswer(invocation->{
            HttpRequest req=invocation.getArgument(0);
            if(req.method().equals("POST")){
                assertEquals("https://open.feishu.cn/open-apis/authen/v2/oauth/token",req.uri().toString());
                assertEquals("application/json; charset=utf-8",req.headers().firstValue("Content-Type").orElseThrow());
                var fields=requestBody(req);
                assertEquals("authorization_code",fields.path("grant_type").asText());
                assertEquals("cli_fixture",fields.path("client_id").asText());
                assertEquals("fixture",fields.path("client_secret").asText());
                assertEquals("fixture",fields.path("code").asText());
                assertEquals(ORIGIN+"/apple/login.html",fields.path("redirect_uri").asText());
                String verifier=fields.path("code_verifier").asText();
                assertTrue(verifier.matches("[a-zA-Z0-9_-]{43}"));
                byte[] digest=java.security.MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                assertTrue(challenges.remove(java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(digest)));
                return json.createObjectNode().put("code",0).put("access_token","fixture");
            }
            assertEquals("https://open.feishu.cn/open-apis/authen/v1/user_info",req.uri().toString());
            assertEquals("Bearer fixture",req.headers().firstValue("Authorization").orElseThrow());
            var profile=json.createObjectNode().put("code",0);
            profile.putObject("data").put("tenant_key",tenant).put("open_id",identity);
            return profile;
        }).when(client).request(any());
        var anonymous=new MockHttpSession();
        send(anonymous,"start",Map.of("action","login")).andExpect(status().isServiceUnavailable());
        Path file=Files.writeString(home.resolve("feishu.json"),
            json.writeValueAsString(new FeishuClient.Settings("cli_fixture","company","fixture")));
        Files.setPosixFilePermissions(file,PosixFilePermissions.fromString("rw-------"));
        send(anonymous,"start",Map.of("action","bind")).andExpect(status().isForbidden());
        String unbound=start(anonymous,"login");
        finish(new MockHttpSession(),unbound).andExpect(status().isForbidden());
        finish(anonymous,unbound).andExpect(status().isOk()).andExpect(jsonPath("$.result").value("needsBinding"));
        finish(anonymous,unbound).andExpect(status().isForbidden());
        verifyInlineBinding();
        for(String id:new String[]{"cto","ceo"}){
            var member=password(id);
            identity="ou_"+id;
            String state=start(member,"bind");
            finish(member,state).andExpect(status().isOk()).andExpect(jsonPath("$.result").value("bound"));
            finish(member,state).andExpect(status().isForbidden());
            mvc.perform(get(API+"status").session(member).header("Host",HOST))
                .andExpect(jsonPath("$.bound").value(true));
        }
        identity="ou_zhou";
        var other=password("cto");
        finish(other,start(other,"bind")).andExpect(status().isConflict());
        assertEquals(3,db.queryForObject("select count(*) from feishu_bindings",Integer.class));
        tenant="another";
        finish(anonymous,start(anonymous,"login")).andExpect(status().isForbidden()).andExpect(jsonPath("$.ticket").doesNotExist());
        tenant="company";
        db.update("update members set enabled=0 where id=1");
        finish(anonymous,start(anonymous,"login")).andExpect(status().isForbidden());
        db.update("update members set enabled=1 where id=1");
        var result=finish(anonymous,start(anonymous,"login")).andExpect(status().isOk())
            .andExpect(jsonPath("$.result").value("login")).andReturn();
        assertTrue(anonymous.isInvalid());
        var signed=(MockHttpSession)result.getRequest().getSession(false);
        mvc.perform(get("/api/session").session(signed).header("Host",HOST)).andExpect(jsonPath("$.id").value("zhou"));
        send(signed,"start",Map.of("action","bind")).andExpect(status().isForbidden());
        var response=mvc.perform(get(API+"status").session(signed).header("Host",HOST))
            .andExpect(jsonPath("$.bound").value(true)).andExpect(jsonPath("$.canBind").value(false))
            .andReturn().getResponse();
        String binding=json.readTree(response.getContentAsString()).get("binding").asText();
        send(signed,"unbind",Map.of("proof","wrong","binding",binding)).andExpect(status().isForbidden());
        send(signed,"unbind",Map.of("proof",pass("zhou"),"binding","stale")).andExpect(status().isConflict());
        assertEquals(3,db.queryForObject("select count(*) from feishu_bindings",Integer.class));
        send(signed,"unbind",Map.of("proof",pass("zhou"),"binding",binding)).andExpect(status().isOk());
        assertEquals(2,db.queryForObject("select count(*) from feishu_bindings",Integer.class));
        assertEquals(1,db.queryForObject("select count(*) from java_events where action='解绑飞书' and actor='zhou'",Integer.class));
        mvc.perform(get("/api/session").session(signed).header("Host",HOST)).andExpect(jsonPath("$.id").value("zhou"));
        var after=new MockHttpSession();
        finish(after,start(after,"login")).andExpect(jsonPath("$.result").value("needsBinding"));
        finish(signed,start(signed,"bind")).andExpect(jsonPath("$.result").value("bound"));
        db.update("update users set password=? where id='zhou'",SafeApplication.initialPassword("fixture-only"));
        mvc.perform(get("/api/session").session(signed).header("Host",HOST)).andExpect(status().isUnauthorized());
        var initial=new MockHttpSession();
        identity="ou_another";
        link(initial,"zhou","fixture-only",ticket(initial)).andExpect(status().isConflict())
            .andExpect(content().string("请先用账号密码登录并修改初始密码，再绑定飞书。"));
        identity="ou_zhou";
        var next=new MockHttpSession();
        var first=finish(next,start(next,"login")).andExpect(status().isOk()).andReturn();
        var limited=(MockHttpSession)first.getRequest().getSession(false);
        mvc.perform(get("/api/session").session(limited).header("Host",HOST)).andExpect(status().isForbidden());
        mvc.perform(get("/api/workspace").session(limited).header("Host",HOST)).andExpect(jsonPath("$.initialPassword").value(true));
    }
}

package safe;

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
        assertFalse(url.contains("client_secret"));
        return params.getFirst("state");
    }
    ResultActions finish(MockHttpSession session,String state) throws Exception {
        return send(session,"finish",Map.of("code","fixture","state",state));
    }
    MockHttpSession password(String login) throws Exception {
        String pass=Files.readAllLines(home.resolve("本机登录.txt")).stream().map(s->s.split("  "))
            .filter(a->login.equals(a[2])).findFirst().orElseThrow()[3];
        var res=mvc.perform(post("/api/login").header("Host",HOST).header("Origin",ORIGIN)
            .with(csrf()).param("username",login).param("password",pass)).andExpect(status().isNoContent());
        return (MockHttpSession)res.andReturn().getRequest().getSession(false);
    }
    @Test void companyIdentityBoundOnlyByPasswordAndCheckedAtEachLogin() throws Exception {
        db.execute("create table members(id integer primary key, login text unique, enabled int)");
        db.execute("insert into members values(1,'zhou',1),(2,'cto',1),(3,'ceo',1)");
        db.execute("create table feishu_bindings(member_id integer primary key,app_id text,tenant_key text,open_id text,unique(app_id,tenant_key,open_id))");
        doAnswer(invocation->{
            HttpRequest req=invocation.getArgument(0);
            if(req.method().equals("POST")){
                assertEquals("https://accounts.feishu.cn/oauth/v3/token",req.uri().toString());
                return json.createObjectNode().put("access_token","fixture");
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
        finish(anonymous,unbound).andExpect(status().isForbidden()).andExpect(jsonPath("$.message").exists());
        for(String id:new String[]{"zhou","cto","ceo"}){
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
        finish(anonymous,start(anonymous,"login")).andExpect(status().isForbidden());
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
        db.update("update users set password=? where id='zhou'",SafeApplication.initialPassword("fixture-only"));
        mvc.perform(get("/api/session").session(signed).header("Host",HOST)).andExpect(status().isUnauthorized());
        var next=new MockHttpSession();
        var first=finish(next,start(next,"login")).andExpect(status().isOk()).andReturn();
        var limited=(MockHttpSession)first.getRequest().getSession(false);
        mvc.perform(get("/api/session").session(limited).header("Host",HOST)).andExpect(status().isForbidden());
        mvc.perform(get("/api/workspace").session(limited).header("Host",HOST)).andExpect(jsonPath("$.initialPassword").value(true));
    }
}

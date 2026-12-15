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

    @Test void loginAndBoundaries() throws Exception {
        mvc.perform(get("/api/workspace").header("Host",HOST)).andExpect(status().isUnauthorized());
        mvc.perform(post(PATH).header("Host",HOST).header("Origin","http://"+HOST).with(user("cto")))
           .andExpect(status().isForbidden());
        mvc.perform(get("/api/my-ram").with(user("wang")).header("Host",HOST).header("X-Safe-Read","1"))
           .andExpect(status().isForbidden());
        mvc.perform(post("/api/login").header("Host",HOST).header("Origin","http://"+HOST).with(csrf())
           .param("username","wang").param("password",password("wang"))).andExpect(status().isNoContent());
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
        assertEquals(5,db.queryForObject("select count(*) from java_events",Integer.class));
        assertEquals(0,db.queryForObject("select count(*) from java_events where instr(snapshot,?)>0",Integer.class,pw));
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
        send(sender,1,"flow",create,"",key(),200);
        String common="{\"project\":\""+id+"\",\"batch\":\"REQ-2\",\"op\":\"";
        String approve=common+"delivery-approval\",\"hours\":\"4\"}";
        send(sender,2,"flow",approve,"",key(),403);
        send("ceo",2,"flow",approve,"",key(),200);
        send(owner,3,"flow",common+"delete-project\"}","",key(),409);
        send(sender,3,"flow",common+"ak-extension-request\",\"hours\":\"2\",\"reason\":\"客户延迟\"}","",key(),200);
        send("ceo",4,"flow",common+"ak-extension-review\",\"decision\":\"approve\"}","",key(),200);
        send(sender,5,"flow",common+"progress\",\"gb\":\"5\",\"sent\":\"12\"}","",key(),200);
        send(owner,6,"flow",common+"complete-project\"}",password(owner),key(),409);
        send(sender,6,"flow",common+"completion\"}",password(sender),key(),422);
        send(sender,6,"flow",common+"completion\",\"reason\":\"客户已验收\"}",password(sender),key(),200);
        send(owner,7,"flow",common+"complete-project\"}",password(owner),key(),200);
        mvc.perform(get("/api/workspace").header("Host",HOST).with(user(sender)))
                .andExpect(jsonPath("$.projects[0].deliveries[0].completion.metrics.sentBytes").value(5000000000L))
                .andExpect(jsonPath("$.projects[0].deliveries[0].status").value("已完成"))
                .andExpect(jsonPath("$.projects[0].completion.label").value("确认项目完成"));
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

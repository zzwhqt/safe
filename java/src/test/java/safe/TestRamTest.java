package safe;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class TestRamTest {
    @TempDir Path folder;
    final ObjectMapper json=new ObjectMapper();
    final Set<String> policies=new TreeSet<>();
    final List<TestRam.Op> writes=new ArrayList<>();
    TestRam fake(String identity) throws Exception {
        Path path=Files.createDirectories(folder.resolve("ram-test"));
        Files.writeString(path.resolve("account.sha256"),HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest("123".getBytes())));
        return new TestRam(json,true,path.toString(),18780,false){
            JsonNode call(Op op,String...args){
                ObjectNode result=json.createObjectNode();
                switch(op){
                    case GetCallerIdentity -> result.put("Arn","acs:ram::"+identity).put("IdentityType","RAMUser").put("AccountId",identity.split(":")[0]);
                    case ListPoliciesForUser -> {
                        var items=result.putObject("Policies").putArray("Policy");
                        policies.forEach(p->items.addObject().put("PolicyType","System").put("PolicyName",p));
                    }
                    case AttachPolicyToUser -> {writes.add(op);policies.add(args[5]);}
                    case DetachPolicyFromUser -> {writes.add(op);policies.remove(args[5]);}
                    case AssumeRole -> {
                        assertEquals("acs:ram::123:role/safe-lab-sts-a",args[1]);
                        assertEquals("900",args[5]);
                        assertTrue(args[7].contains("example-bucket/images/*"));
                        result.putObject("Credentials").put("AccessKeyId","sample").put("AccessKeySecret","fake")
                            .put("SecurityToken","test").put("Expiration","2030-01-01T00:00:00Z");
                    }
                    default -> fail("未预期调用 "+op);
                }
                return result;
            }
        };
    }
    @Test void identityAndLimits() throws Exception {
        assertThrows(Ledger.Problem.class,()->fake("999:user/admin").verifyOperator());
        assertThrows(Ledger.Problem.class,()->fake("123:user/other").verifyOperator());
        var t=fake("123:user/ceshi");
        t.verifyOperator();
        assertThrows(Ledger.Problem.class,()->t.changeSystem("safe-lab-wang",Set.of(),Set.of("AdministratorAccess")));
        assertThrows(Ledger.Problem.class,()->t.changeSystem("safe-lab-wang",Set.of("AliyunECSReadOnlyAccess"),Set.of()));
        assertThrows(Ledger.Problem.class,()->t.changeSystem("ceshi",Set.of(),Set.of("AliyunECSReadOnlyAccess")));
        assertTrue(writes.isEmpty());
        t.writing=true;
        var target=Set.of("AliyunOSSReadOnlyAccess");
        t.changeSystem("safe-lab-wang",Set.of(),target);
        t.changeSystem("safe-lab-wang",target,Set.of());
        assertEquals(List.of(TestRam.Op.AttachPolicyToUser,TestRam.Op.DetachPolicyFromUser),writes);
        assertTrue(policies.isEmpty());
    }
    @Test void boundedSession() throws Exception {
        var t=fake("123:user/ceshi");
        t.verifyOperator();
        assertEquals("acs:ram::123:user/ceshi",t.trust().at("/Statement/0/Principal/RAM/0").asText());
        var grant=(ObjectNode)json.readTree("""
            {"cloudPolicy":"safe-lab-p-2","final":[{"bucket":"example-bucket","effect":"Allow","path":"images/","all":false,"actions":["GetObject"]}]}
            """);
        var response=t.assume("safe-lab-sts-a","wang",grant,UUID.randomUUID().toString());
        assertEquals("sample",response.get("AccessKeyId").asText());
        grant.remove("cloudPolicy");
        assertThrows(Ledger.Problem.class,()->t.sessionPolicy(grant));
    }
    @Test void scopedPolicy() throws Exception {
        var t=fake("123:user/ceshi");
        var rules=json.readTree("""
             [{"bucket":"example-bucket","effect":"Allow","path":"images/","all":false,"actions":["GetObject","ListObjects"]}]
             """);
        var doc=t.document(rules);
        assertEquals("images/*",doc.at("/Statement/0/Condition/StringLike/oss:Prefix/0").asText());
        assertEquals("acs:oss:*:*:example-bucket/images/*",doc.at("/Statement/1/Resource/0").asText());
        assertEquals("oss:GetObject",doc.at("/Statement/1/Action/0").asText());
        ((ObjectNode)rules.get(0)).put("path","*/");
        assertThrows(Ledger.Problem.class,()->t.document(rules));
    }
}

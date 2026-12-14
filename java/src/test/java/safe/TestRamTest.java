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
                    default -> fail("未预期调用 "+op);
                }
                return result;
            }
        };
    }
    @Test void identityAndLimits() throws Exception {
        assertThrows(Ledger.Problem.class,()->fake("999:user/admin").verifyOperator());
        assertThrows(Ledger.Problem.class,()->fake("123:user/ceshi").verifyOperator());
        var t=fake("123:user/control");
        t.verifyOperator();
        assertThrows(Ledger.Problem.class,()->t.changeSystem("ceshi",Set.of(),Set.of("AdministratorAccess")));
        assertThrows(Ledger.Problem.class,()->t.changeSystem("ceshi",Set.of("AliyunECSReadOnlyAccess"),Set.of()));
        assertTrue(writes.isEmpty());
        t.writing=true;
        var target=Set.of("AliyunOSSReadOnlyAccess");
        t.changeSystem("ceshi",Set.of(),target);
        t.changeSystem("ceshi",target,Set.of());
        assertEquals(List.of(TestRam.Op.AttachPolicyToUser,TestRam.Op.DetachPolicyFromUser),writes);
        assertTrue(policies.isEmpty());
    }
    @Test void scopedPolicy() throws Exception {
        var t=fake("123:user/control");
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

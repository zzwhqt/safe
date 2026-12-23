package safe;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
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
                    case GetCallerIdentity -> result.put("UserId","fixture-id").put("Arn","acs:ram::"+identity).put("IdentityType","RAMUser").put("AccountId",identity.split(":")[0]);
                    case ListPolicies -> {
                        boolean first=args.length==2;
                        result.put("IsTruncated",first);
                        if(first)result.put("Marker","next");
                        else assertEquals("next",args[3]);
                        var rows=result.putObject("Policies").putArray("Policy");
                        rows.addObject().put("PolicyType",first?"System":"Custom").put("PolicyName","AliyunRAMFullAccess");
                        if(!first)rows.addObject().put("PolicyType","Custom").put("PolicyName","safe-lab-p-123");
                    }
                    case ListPoliciesForUser -> {
                        var items=result.putObject("Policies").putArray("Policy");
                        policies.forEach(p->items.addObject().put("PolicyType",p.startsWith("Custom/")?"Custom":"System").put("PolicyName",p.replaceFirst("^Custom/","")));
                    }
                    case AttachPolicyToUser -> {writes.add(op);policies.add((args[3].equals("Custom")?"Custom/":"")+args[5]);}
                    case CreatePolicy -> {writes.add(op);assertTrue(args[3].contains("ecs:DescribeInstances"));}
                    case DetachPolicyFromUser -> {writes.add(op);policies.remove((args[3].equals("Custom")?"Custom/":"")+args[5]);}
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
    @Test void consoleCatalogHandlesPagesAndSources() throws Exception {
        var ram=fake("123:user/ceshi");
        var catalog=ram.catalog(true);
        assertEquals(3,catalog.size());
        assertEquals("Custom",catalog.get("Custom/AliyunRAMFullAccess").type());
        assertThrows(Ledger.Problem.class,()->ram.validateConsole(List.of("FakePolicy")));
        assertThrows(Ledger.Problem.class,()->ram.validateConsole(List.of("Custom/safe-lab-p-123")));
        assertThrows(Ledger.Problem.class,()->ram.changeConsole("safe-lab-member",Set.of(),Set.of("AliyunRAMFullAccess")));
        ram.writing=true;
        ram.changeConsole("safe-lab-member",Set.of(),Set.of("AliyunRAMFullAccess"));
        assertTrue(policies.contains("AliyunRAMFullAccess"));
        ram.changeConsole("safe-lab-member",Set.of("AliyunRAMFullAccess"),Set.of());
        assertTrue(policies.isEmpty());
    }
    @Test void programGrantsUseTheCatalogAndCheckTheTarget() throws Exception {
        var ram=fake("123:user/ceshi");
        ram.writing=true;
        var both=Set.of("AliyunRAMFullAccess","Custom/AliyunRAMFullAccess");
        String name="safe-lab-api-42";
        assertThrows(Ledger.Problem.class,()->ram.attachProgramPolicies("safe-lab-member",both));
        assertThrows(Ledger.Problem.class,()->ram.attachProgramPolicies(name,Set.of("Custom/safe-lab-p-123")));
        assertThrows(Ledger.Problem.class,()->ram.attachProgramPolicies(name,Set.of("Fake")));
        assertTrue(writes.isEmpty());
        ram.attachProgramPolicies(name,both);
        assertEquals(both,policies);
        assertThrows(Ledger.Problem.class,()->ram.attachProgramPolicies(name,both));
    }
    @Test void mixedDocumentReplacesOnlyOwnedPolicies() throws Exception {
        var ram=fake("123:user/ceshi");
        ram.writing=true;
        var doc=json.readTree("""
            {"Version":"1","Statement":[
             {"Effect":"Allow","Action":"ecs:DescribeInstances","Resource":"*"},
             {"Effect":"Allow","Action":["oss:GetObject"],"Resource":["acs:oss:*:*:sample/input/*"]}]}
            """);
        PolicyDraft.validate(doc,false);
        var row=json.createObjectNode().put("id",91);
        row.set("approvedDocument",doc);
        policies.addAll(Set.of("Custom/project","AliyunOSSFullAccess"));
        ram.replaceDocument("safe-lab-member",Set.of("AliyunOSSFullAccess"),row,false);
        assertEquals(Set.of("Custom/project","Custom/safe-lab-json-91"),policies);
        assertThrows(Ledger.Problem.class,()->ram.replaceDocument("safe-lab-api-2",Set.of(),row,true));
        policies.clear();
        ram.replaceDocument("safe-lab-api-2",Set.of(),row,true);
        row.put("id",92);
        ram.replaceDocument("safe-lab-api-2",Set.of("Custom/safe-lab-json-91"),row,true);
        assertEquals(Set.of("Custom/safe-lab-json-92"),policies);
        assertFalse(writes.contains(TestRam.Op.CreateAccessKey));
        ((ObjectNode)doc.at("/Statement/0")).put("Effect","typo");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.validate(doc,false));
    }
    @Test void additionalTestOperatorIsPinnedAndProtected() throws Exception {
        var home=fake("123:user/ceshi").home;
        var file=home.resolve("test-operator");
        Files.writeString(file,"second "+RamArchive.hash("acs:ram::123:user/second|fixture-id"));
        var ram=fake("123:user/second");
        ram.verifyOperator();
        assertEquals("second",ram.operator);
        assertTrue(ram.protectedOperator("ceshi"));
        var original=fake("123:user/ceshi");
        original.verifyOperator();
        assertTrue(original.protectedOperator("SECOND"));
        assertThrows(Ledger.Problem.class,()->fake("123:user/other").verifyOperator());
        assertThrows(Ledger.Problem.class,()->fake("999:user/second").verifyOperator());
        Files.writeString(file,"second "+RamArchive.hash("acs:ram::123:user/second|recreated"));
        assertThrows(Ledger.Problem.class,()->fake("123:user/second").verifyOperator());
        Files.writeString(file,"invalid");
        assertThrows(Ledger.Problem.class,()->fake("123:user/second"));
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
    @Test void consoleRoleIsBoundToOneMember() throws Exception {
        var trace=new ArrayList<List<String>>();
        var t=new TestRam(json,true,fake("123:user/ceshi").home.toString(),18780,false){
            @Override Map<String,ObjectNode> targets(JdbcTemplate db){
                return Map.of("ram-lin-xiao",json.createObjectNode().put("uid","001"));
            }
            @Override String checkUser(Ledger l,String id){
                assertEquals("ram-lin-xiao",id);return "safe-lab-zhao";
            }
            @Override void write(Op op,String... args){
                writes.add(op);trace.add(List.of(args));
            }
            @Override Set<String> names(Op op,String key,String value,String collection,String element){
                return writes.contains(Op.DetachPolicyFromRole)?Set.of():Set.of("Custom/safe-project-9-test-access");
            }
            @Override Set<String> direct(String user){
                return writes.contains(Op.DetachPolicyFromUser)?Set.of():Set.of("Custom/safe-project-9-test-switch");
            }
        };
        t.operatorArn="acs:ram::123:user/ceshi";
        var l=new Ledger(null,json,null,null,t);
        var r=json.createObjectNode().put("role","safe-project-9-test").put("tag","project-9").put("target","ram-lin-xiao").put("until",1900000000000L);
        r.putArray("permissions").add("view").add("create");
        ProjectRoles.sync(t,l,r);
        assertEquals("acs:ram::123:user/safe-lab-zhao",json.readTree(trace.get(0).get(3)).at("/Statement/0/Principal/RAM/0").asText());
        var doc=json.readTree(trace.get(2).get(3)).at("/Statement/0");
        assertEquals("sts:AssumeRole",doc.at("/Action/0").asText());
        assertEquals("acs:ram::123:role/safe-project-9-test",doc.get("Resource").asText());
        assertTrue(doc.at("/Condition/DateLessThan/acs:CurrentTime").isTextual());
        assertEquals("safe-project-9-test-switch",trace.get(4).get(5));
        r.put("revoke",true);ProjectRoles.sync(t,l,r);
        assertEquals(TestRam.Op.DetachPolicyFromRole,writes.get(5));
        assertEquals(TestRam.Op.DetachPolicyFromUser,writes.get(6));
    }
}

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
    @Test void ossMinutesExcludeStartAndKeepGapsAndRealZero()throws Exception{
        var minutes=new Long[3];
        Ledger.collectTraffic(minutes,60000,json.readTree("""
            [{"timestamp":60000,"Sum":9},{"timestamp":120000,"Sum":0,"Value":7},
             {"timestamp":180000,"Value":-1},{"timestamp":240000,"Value":120},
             {"timestamp":240000,"Value":120},{"timestamp":300000,"Sum":10}]
            """));
        assertArrayEquals(new Long[]{0L,null,120L},minutes);
        assertThrows(Ledger.Problem.class,()->Ledger.collectTraffic(minutes,60000,
            json.readTree("[{\"timestamp\":240000,\"Value\":1}]")));
        assertThrows(Ledger.Problem.class,()->Ledger.collectTraffic(minutes,60000,json.createObjectNode()));
    }
    final Set<String> policies=new TreeSet<>();
    final List<TestRam.Op> writes=new ArrayList<>();
    int failCreation;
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
                    case CreatePolicy -> {
                        writes.add(op);
                        assertTrue(args[3].contains("ecs:DescribeInstances"));
                        assertTrue(args[3].getBytes(java.nio.charset.StandardCharsets.UTF_8).length<=6144);
                        if(writes.size()==failCreation)throw blocked("模拟分段创建失败");
                    }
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
    @Test void incompleteRoleSessionNeverFallsBackToStaticCredentials(){
        assertThrows(Ledger.Problem.class,()->TestRam.Session.temporary("id","sample",null));
        assertThrows(Ledger.Problem.class,()->TestRam.Session.temporary("id","sample"," "));
        assertThrows(Ledger.Problem.class,()->TestRam.Session.temporary("id","","token"));
        assertThrows(Ledger.Problem.class,()->TestRam.Session.temporary(null,"sample","token"));
        assertEquals("token",TestRam.Session.temporary("id","sample","token").token);
    }
    @Test void companyRoleChecksAccountTypeAndRoleAcrossSessions() throws Exception {
        var id=json.createObjectNode().put("AccountId","123").put("IdentityType","AssumedRoleUser");
        String pin=RamArchive.hash("123");
        for(String session:List.of("first","renewed")){
            id.put("Arn","acs:ram::123:assumed-role/workbench/"+session);
            assertEquals("acs:ram::123:role/workbench",TestRam.rolePrincipal(id,pin,"Workbench"));
            assertThrows(Ledger.Problem.class,()->TestRam.rolePrincipal(id,pin,"other"));
            assertThrows(Ledger.Problem.class,()->TestRam.rolePrincipal(id,RamArchive.hash("456"),"workbench"));
        }
        id.put("Arn","acs:ram::456:assumed-role/workbench/session");
        assertThrows(Ledger.Problem.class,()->TestRam.rolePrincipal(id,pin,"workbench"));
        id.put("IdentityType","RAMUser").put("Arn","acs:ram::123:user/workbench");
        assertThrows(Ledger.Problem.class,()->TestRam.rolePrincipal(id,pin,"workbench"));
        var test=fake("123:user/ceshi");
        assertThrows(Ledger.Problem.class,test::session);
        assertThrows(Ledger.Problem.class,test::accountArn);
        test.operatorArn="acs:ram::invalid:role/workbench";
        assertThrows(Ledger.Problem.class,test::accountArn);
        test.verifyOperator();
        assertEquals("acs:ram::123",test.accountArn());
        test.operatorArn="acs:ram::123:role/workbench";
        assertEquals("acs:ram::123",test.accountArn());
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
    @Test void optionalSharedNotesStayAlignedThroughApproval() throws Exception {
        var input=(ObjectNode)json.readTree("""
            {"document":{"Version":"1","Statement":[
              {"Effect":"Allow","Action":"ecs:StartInstance","Resource":"acs:ecs:cn-hangzhou:123:instance/i-demo"},
              {"Effect":"Allow","Action":"oss:ListObjects","Resource":"acs:oss:*:*:sample-bucket",
               "Condition":{"StringLike":{"oss:Prefix":"test/*"}}},
              {"Effect":"Allow","Action":"oss:GetObject","Resource":"acs:oss:*:*:sample-bucket/test/*"},
              {"Effect":"Deny","Action":"*","Resource":"*"}
            ]}}
            """);
        var row=json.createObjectNode();
        var empty=json.createArrayNode().add("").add("").add("").add("");
        PolicyDraft.shared(input,row,false);
        PolicyDraft.shared(input,row,true);
        assertEquals(empty,row.get("requestedNotes"));
        assertEquals(empty,row.get("approvedNotes"));
        var old=json.createArrayNode().add("").add("列举测试目录").add("核对交付").add("");
        input.set("notes",old.deepCopy());
        PolicyDraft.shared(input,row,false);
        PolicyDraft.shared(input,row,true);
        assertEquals(old,row.get("requestedNotes"));
        assertEquals(old,row.get("approvedNotes"));
        assertEquals(input.get("document"),row.get("approvedDocument"));
    }
    @Test void optionalSharedNotesStillValidateShapeAndLength() throws Exception {
        var input=(ObjectNode)json.readTree("""
            {"document":{"Version":"1","Statement":[
              {"Effect":"Allow","Action":"oss:GetObject","Resource":"acs:oss:*:*:sample-bucket/test/file"}
            ]}}
            """);
        for(boolean approved:List.of(false,true)){
            input.putArray("notes").add("字".repeat(300));
            PolicyDraft.shared(input,json.createObjectNode(),approved);
            input.put("notes","不是数组");
            assertThrows(Ledger.Problem.class,()->PolicyDraft.shared(input,json.createObjectNode(),approved));
            for(var bad:List.of(json.createArrayNode(),json.createArrayNode().add("").add(""),
                    json.createArrayNode().add("字".repeat(301)),json.createArrayNode().add(7),json.createArrayNode().addNull())){
                input.set("notes",bad);
                assertThrows(Ledger.Problem.class,()->PolicyDraft.shared(input,json.createObjectNode(),approved),bad.toString());
            }
        }
    }
    @Test void broadAndSensitiveSharedAllowsNeedTheirOwnNote() throws Exception {
        var rules=json.readTree("""
            [
              {"Action":"*","Resource":"acs:oss:*:*:sample-bucket/test/file"},
              {"Action":"oss:Get*","Resource":"acs:oss:*:*:sample-bucket/test/file"},
              {"Action":"oss:GetObjec?","Resource":"acs:oss:*:*:sample-bucket/test/file"},
              {"Action":"ecs:DescribeInstances","Resource":"*"},
              {"Action":"oss:GetObject","Resource":"acs:oss:*:*:sample-bucket/*"},
              {"Action":"oss:GetObject","Resource":"acs:oss:*:*:*/test/*"},
              {"Action":"oss:GetObject","Resource":["acs:oss:*:*:one-bucket/test/*","acs:oss:*:*:two-bucket/test/*"]},
              {"Action":"oss:ListObjects","Resource":"acs:oss:*:*:sample-bucket"},
              {"Action":"oss:ListObjects","Resource":"acs:oss:*:*:sample-bucket","Condition":{"StringLike":{"oss:Prefix":["test/*","*"]}}},
              {"NotAction":["oss:DeleteObject","oss:DeleteObjectVersion","oss:DeleteBucket"],"Resource":"acs:oss:*:*:sample-bucket"},
              {"Action":"ram:AttachPolicyToUser","Resource":"acs:ram::123:user/demo"},
              {"Action":"ram:CreateAccessKey","Resource":"acs:ram::123:user/demo"},
              {"Action":["oss:GetObject","oss:DeleteObject"],"Resource":"acs:oss:*:*:sample-bucket/test/file"},
              {"Action":"vpc:ReleaseEipAddress","Resource":"acs:vpc:cn-hangzhou:123:eip/eip-demo"},
              {"Action":"ecs:ModifyInstanceAutoReleaseTime","Resource":"acs:ecs:cn-hangzhou:123:instance/i-demo"},
              {"Action":"oss:PutBucketPolicy","Resource":"acs:oss:*:*:sample-bucket"}
            ]
            """);
        for(var rule:rules){
            var input=json.createObjectNode().put("purpose","整单用途");
            var statements=input.putObject("document").put("Version","1").putArray("Statement");
            statements.addObject().put("Effect","Deny").put("Action","*").put("Resource","*");
            statements.addObject().put("Effect","Allow").setAll((ObjectNode)rule);
            var row=json.createObjectNode();
            for(boolean approved:List.of(false,true)){
                input.remove("notes");
                assertThrows(Ledger.Problem.class,()->PolicyDraft.shared(input,row,approved),rule.toString());
                input.putArray("notes").add("其他规则").add("  ");
                assertThrows(Ledger.Problem.class,()->PolicyDraft.shared(input,row,approved),rule.toString());
                var notes=input.putArray("notes").add("").add("本条用途");
                PolicyDraft.shared(input,row,approved);
                assertEquals(notes,row.get(approved?"approvedNotes":"requestedNotes"),rule.toString());
            }
        }
    }
    @Test void globalOssReadsDoNotBroadenBucketSpecificDeletes() throws Exception {
        var input=(ObjectNode)json.readTree("""
            {"notes":["列举","下载","查看桶名","删除"],"document":{"Version":"1","Statement":[
              {"Effect":"Allow","Action":"oss:ListObjects","Resource":"acs:oss:*:*:*"},
              {"Effect":"Allow","Action":["oss:GetObject"],"Resource":"acs:oss:*:*:*/*"},
              {"Effect":"Allow","Action":"oss:ListBuckets","Resource":"*"},
              {"Effect":"Allow","Action":["oss:DeleteObject"],"Resource":"acs:oss:*:*:sample-bucket/*"}
            ]}}
            """);
        var row=json.createObjectNode();
        var expected=input.get("document").deepCopy();
        PolicyDraft.shared(input,row,false);
        PolicyDraft.shared(input,row,true);
        assertEquals(expected,row.get("approvedDocument"));
        assertEquals(expected,PolicyDraft.named("example",row.get("approvedDocument")).get("Custom/example"));
    }
    @Test void sharedOssExclusionsKeepDeleteExceptionsAndNeverSplitTheExclusionList() throws Exception {
        var input=(ObjectNode)json.readTree("""
            {"notes":["列举","日常操作","清理指定目录","禁止删桶"],"document":{"Version":"1","Statement":[
              {"Effect":"Allow","Action":"oss:ListBuckets","Resource":"acs:oss:*:*:*"},
              {"Effect":"Allow","NotAction":["oss:DeleteObject","oss:DeleteObjectVersion","oss:DeleteBucket"],
               "Resource":["acs:oss:*:*:sample-bucket","acs:oss:*:*:sample-bucket/*"]},
              {"Effect":"Allow","Action":["oss:DeleteObject","oss:DeleteObjectVersion"],"Resource":"acs:oss:*:*:sample-bucket/tools/*"},
              {"Effect":"Deny","Action":"oss:DeleteBucket","Resource":"acs:oss:*:*:sample-bucket"}
            ]}}
            """);
        var row=json.createObjectNode();
        var expected=input.get("document").deepCopy();
        PolicyDraft.shared(input,row,false);
        PolicyDraft.shared(input,row,true);
        assertEquals(expected,row.get("requestedDocument"));
        assertEquals(expected,row.get("approvedDocument"));
        assertEquals(expected,PolicyDraft.named("example",expected).get("Custom/example"));
        assertThrows(Ledger.Problem.class,()->PolicyDraft.save(input,row,false,false));
        for(var invalid:List.of("Action","Effect","Resource","NotAction","NotResource","ram","guards")){
            var bad=input.deepCopy();
            var rule=(ObjectNode)bad.at("/document/Statement/1");
            switch(invalid){
                case "Action" -> rule.put("Action","oss:*");
                case "Effect" -> rule.put("Effect","Deny");
                case "Resource" -> rule.withArray("Resource").add("acs:oss:*:*:*");
                case "NotAction" -> rule.withArray("NotAction").remove(0);
                case "NotResource" -> rule.put("NotResource","*");
                case "ram" -> rule.withArray("NotAction").add("ram:ListUsers");
                case "guards" -> bad.putArray("guards").addObject().put("bucket","sample-bucket").put("region","cn-hangzhou").put("prefix","");
            }
            assertThrows(Ledger.Problem.class,()->PolicyDraft.shared(bad,row,true),invalid);
        }
        var resources=(ArrayNode)expected.at("/Statement/1/Resource");
        for(int i=0;i<300;i++)resources.add("acs:oss:*:*:sample-bucket-"+i+"/*");
        var parts=PolicyDraft.named("example",expected);
        assertTrue(parts.size()>1);
        var combined=json.createArrayNode();
        for(var part:parts.values())for(var rule:part.get("Statement"))if(rule.has("NotAction")){
            assertEquals(expected.at("/Statement/1/NotAction"),rule.get("NotAction"));
            rule.get("Resource").forEach(combined::add);
        }
        assertEquals(resources,combined);
    }
    @Test void sharedOssListKeepsExplicitRootPrefixThroughApprovalAndSplitting(){
        var input=json.createObjectNode();
        input.putArray("notes").add("列举根目录和指定目录");
        var doc=input.putObject("document").put("Version","1");
        var rule=doc.putArray("Statement").addObject().put("Effect","Allow");
        rule.putArray("Action").add("oss:ListObjects").add("oss:ListMultipartUploads");
        rule.putArray("Resource").add("acs:oss:*:*:sample-bucket");
        var prefixes=rule.putObject("Condition").putObject("StringLike").putArray("oss:Prefix");
        prefixes.add("images/").add("images/*").add("");
        var expected=doc.deepCopy();
        var row=json.createObjectNode();
        PolicyDraft.shared(input,row,false);
        PolicyDraft.shared(input,row,true);
        assertEquals(expected,row.get("requestedDocument"));
        assertEquals(expected,row.get("approvedDocument"));

        for(int i=0;i<450;i++)prefixes.add("images/part-"+i+"/*");
        var parts=PolicyDraft.named("example",doc);
        assertTrue(parts.size()>1);
        var combined=json.createArrayNode();
        for(var part:parts.values()){
            PolicyDraft.validate(part,false);
            for(var s:part.get("Statement"))s.at("/Condition/StringLike/oss:Prefix").forEach(combined::add);
        }
        assertEquals(prefixes,combined);
    }
    @Test void emptyPrefixExceptionIsLimitedToOssBucketListing(){
        var doc=json.createObjectNode().put("Version","1");
        var rule=doc.putArray("Statement").addObject().put("Effect","Allow")
            .put("Action","oss:ListObjects").put("Resource","acs:oss:*:*:sample-bucket");
        var like=rule.putObject("Condition").putObject("StringLike").put("oss:Prefix","");
        PolicyDraft.validate(doc,false);
        for(String value:List.of(" ","\t")){
            like.put("oss:Prefix",value);
            assertThrows(Ledger.Problem.class,()->PolicyDraft.validate(doc,false));
        }
        like.putArray("oss:Prefix").add("").addNull();
        assertThrows(Ledger.Problem.class,()->PolicyDraft.validate(doc,false));
        like.putArray("oss:Prefix");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.validate(doc,false));
        like.put("oss:Prefix","").put("oss:Delimiter","");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.validate(doc,false));
        like.remove("oss:Delimiter");
        rule.withObject("/Condition").putObject("StringNotLike").put("oss:Prefix","");
        assertThrows(Ledger.Problem.class,()->PolicyDraft.validate(doc,false));
        rule.withObject("/Condition").remove("StringNotLike");
        for(String resource:List.of("","*","acs:oss:*:*:sample-bucket/*")){
            rule.put("Resource",resource);
            assertThrows(Ledger.Problem.class,()->PolicyDraft.validate(doc,false));
        }
        rule.put("Resource","acs:oss:*:*:sample-bucket");
        for(String action:List.of("","oss:*","oss:GetObject","oss:PutObject")){
            rule.putArray("Action").add("oss:ListObjects").add(action);
            assertThrows(Ledger.Problem.class,()->PolicyDraft.validate(doc,false));
        }
    }
    @Test void multipartPolicyPreservesConditionsAndReplacesAllBindings() throws Exception {
        var ram=fake("123:user/ceshi");
        ram.writing=true;
        var doc=json.createObjectNode().put("Version","1");
        var rule=doc.putArray("Statement").addObject().put("Effect","Deny").put("Action","ecs:DescribeInstances");
        rule.putObject("Condition").putObject("StringNotEquals").putArray("acs:ResourceTag/Env").add("dev").add("prod");
        var resources=rule.putArray("Resource");
        for(int i=0;i<330;i++)resources.add("acs:ecs:*:*:instance/测试实例目录".repeat(2)+i);
        var parts=PolicyDraft.named("safe-lab-json-101",doc);
        assertTrue(parts.containsKey("Custom/safe-lab-json-101-3"));
        var combined=json.createArrayNode();
        for(var part:parts.values()){
            assertTrue(part.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8).length<=6144);
            for(var item:part.get("Statement")){
                assertEquals(rule.get("Effect"),item.get("Effect"));
                assertEquals(rule.get("Condition"),item.get("Condition"));
                item.get("Resource").forEach(combined::add);
            }
        }
        assertEquals(resources,combined);
        var row=json.createObjectNode().put("id",101);
        row.set("approvedDocument",doc);
        failCreation=2;
        policies.add("Custom/prior");
        assertThrows(Ledger.Problem.class,()->ram.replaceDocument("safe-lab-api-2",Set.copyOf(policies),row,true));
        assertEquals(Set.of("Custom/prior"),policies);
        assertEquals(List.of(TestRam.Op.CreatePolicy,TestRam.Op.CreatePolicy),writes);
        assertFalse(row.has("bindings"));
        failCreation=0;
        policies.clear();
        writes.clear();
        var keys=ram.replaceDocument("safe-lab-api-2",Set.of(),row,true);
        assertEquals(parts.keySet(),keys);
        assertEquals(keys,policies);
        assertEquals(parts.size(),writes.indexOf(TestRam.Op.AttachPolicyToUser));
        rule.put("Resource","*");
        ram.replaceDocument("safe-lab-api-2",keys,row.put("id",102),true);
        assertEquals(Set.of("Custom/safe-lab-json-102"),policies);
        writes.clear();
        rule.withObject("/Condition/StringNotEquals").putArray("acs:ResourceTag/Env").add("a".repeat(4000)).add("b".repeat(4000));
        assertThrows(Ledger.Problem.class,()->ram.replaceDocument("safe-lab-api-2",policies,row.put("id",103),true));
        assertTrue(writes.isEmpty());
    }
    @Test void exactLimitAndMixedRulesKeepNamesAndAttachDenyFirst(){
        var doc=json.createObjectNode().put("Version","1");
        var statements=doc.putArray("Statement");
        var allow=statements.addObject().put("Effect","Allow").put("Action","oss:GetObject").put("Resource","");
        allow.put("Resource","x".repeat(6144-doc.toString().length()));
        assertEquals(1,PolicyDraft.parts(doc,false).size());
        statements.addObject().put("Effect","Deny").put("Action","oss:GetObject").put("Resource","*");
        var planned=PolicyDraft.named("example",doc);
        assertEquals(List.of("Custom/example","Custom/example-2"),List.copyOf(planned.keySet()));
        assertEquals(List.of("Custom/example-2","Custom/example"),PolicyDraft.attachmentOrder(planned));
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

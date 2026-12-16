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
import org.springframework.transaction.support.TransactionTemplate;
import static org.junit.jupiter.api.Assertions.*;

class DeliveryGroupsTest {
    @TempDir Path temp;
    final ObjectMapper json=new ObjectMapper();
    Ledger l;
    TransactionTemplate tx;
    // This fixture has no network path to RAM. An unexpected API call fails the test.
    class Cloud extends TestRam {
        final Map<String,Set<String>> bindings=new HashMap<>(),people=new HashMap<>();
        final Map<String,String> keys=new HashMap<>();
        Cloud(Path path) throws Exception{
            super(DeliveryGroupsTest.this.json,true,path.toString(),18780,false);
            operator="ceshi";operatorArn="acs:ram::123:user/ceshi";
        }
        @Override void verifyOperator(){}
        @Override Map<String,Policy> catalog(boolean refresh){return Map.of();}
        @Override Set<String> names(Op op,String key,String value,String group,String element){
            return new HashSet<>((op==Op.ListUsersForGroup?people:bindings).getOrDefault(value,Set.of()));
        }
        @Override JsonNode call(Op op,String... args){
            var result=json.createObjectNode();
            String name=args.length>1?args[1]:"";
            switch(op){
                case GetAccountAlias -> result.put("AccountAlias","fixture");
                case CreateLoginProfile,GetLoginProfile -> {}
                case CreateRole -> assertFalse(args[3].contains("ceshi"));
                case CreateUser,CreateGroup,CreatePolicy,CreatePolicyVersion -> {}
                case GetUser -> result.putObject("User").put("UserName",name).put("UserId","uid-"+name);
                case AttachPolicyToRole,AttachPolicyToUser -> bindings.computeIfAbsent(name,x->new HashSet<>()).add("Custom/"+args[5]);
                case DetachPolicyFromRole,DetachPolicyFromUser -> assertTrue(bindings.get(name).remove("Custom/"+args[5]));
                case AddUserToGroup -> people.computeIfAbsent(name,x->new HashSet<>()).add(args[3]);
                case RemoveUserFromGroup -> assertTrue(people.get(name).remove(args[3]));
                case CreateAccessKey -> {
                    assertNull(keys.put(name,"Active"));
                    result.putObject("AccessKey").put("AccessKeyId","fixture-"+name).put("AccessKeySecret","fixture-sensitive");
                }
                case ListAccessKeys -> result.putObject("AccessKeys").putArray("AccessKey").addObject()
                    .put("AccessKeyId","fixture-"+name).put("Status",keys.get(name));
                case UpdateAccessKey -> keys.put(name,args[5]);
                default -> fail(op.name());
            }
            return result;
        }
    }
    void send(String actor,String action,String payload){
        tx.executeWithoutResult(s->{
            try{l.change(()->actor,UUID.randomUUID(),new Ledger.Command(l.version(),action,l.parse(payload),"proof"),"test-ram");}
            catch(RuntimeException e){throw e;}
            catch(Exception e){throw new AssertionError(e);}
        });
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
    @Test @EnabledIfEnvironmentVariable(named="SAFE_DELIVERY_TEST_PASSWORD",matches=".+")
    void twoDeliveries() throws Exception{
        var dbSource=new DriverManagerDataSource("jdbc:mysql://127.0.0.1:33987/safe_delivery_test?connectionTimeZone=UTC","fixture",System.getenv("SAFE_DELIVERY_TEST_PASSWORD"));
        var db=new JdbcTemplate(dbSource);
        tx=new TransactionTemplate(new DataSourceTransactionManager(dbSource));
        Path path=Files.createDirectory(temp.resolve("ram-test"));
        Files.writeString(path.resolve("account.sha256"),"0".repeat(64));
        var ram=new Cloud(path);
        l=new Ledger(db,json,null,null,ram){
            @Override void recheck(String user,String proof){allow("proof".equals(proof));}
        };
        l.mysql=true;
        db.update("insert into cloud_context values(1,?)",ram.pin);
        Ledger.NAMES.forEach((login,n)->db.update("insert into members(login,display_name,password_hash) values(?,?,'fixture')",login,n));
        for(int i=0;i<3;i++){
            String login=Ledger.PEOPLE.get(i),id=TestRam.IDS.get(i),name="safe-lab-"+login,uid="uid-"+name;
            db.update("insert into test_targets values(?,?,?,1,'[]')",id,name,uid);
            db.update("insert into console_logins(uid,active) values(?,1)",uid);
            db.update("call sync_console(?,?,'[]')",id,uid);
            db.update("insert into java_requests values(?,'program',?)",i+1,"{\"applicant\":\""+login+"\",\"id\":"+(i+1)+",\"status\":\"已批准\"}");
            db.update("insert into program_secrets values(?,?,null,?,?,?,null,null,'Active')",i+1,login,"api-"+login,"k-"+login,"masked");
        }
        send("wang","project","""
            {"name":"交付验收","customer":"客户","deadline":"2030-01-01T10:00:00Z","targetBytes":50000000000,"targetSeconds":36000,"memberIds":["zhao"]}
            """);
        String pid=db.queryForObject("select public_id from projects",String.class);
        for(int i=0;i<2;i++){
            String viewers=i==0?"[\"*\"]":"[]";
            String create="""
                {"project":"%s","op":"new-delivery","title":"交付","sender":"赵佳俊","plannedAt":"2029-01-01T10:00","due":"2029-01-02T10:00",
                 "manifest":"SHARED-SAMPLE-02@v1","target":"oss://target/data/","readSource":"%s","viewers":%s}
                """.formatted(pid,i==0?"oss://egoscale-v4/":"oss://source/data1/",viewers);
            if(i==0)assertThrows(Ledger.Problem.class,()->send("wang","flow",create.replace("[\"*\"]","[\"zhou\"]")));
            send("wang","flow",create);
            assertEquals(i,ram.keys.size());
            String approval="""
                {"project":"%s","batch":"REQ-%d","op":"delivery-approval","hours":"4","ossAccess":"directory-transfer-v1","viewers":%s}
                """.formatted(pid,l.version(),viewers);
            if(i==0){
                assertThrows(Ledger.Problem.class,()->send("ceo","flow",approval));
                assertTrue(ram.keys.isEmpty());
                send("ceo","flow",approval.replace("}",",\"wholeBuckets\":[\"egoscale-v4\"]}"));
            }else{
                assertThrows(Ledger.Problem.class,()->send("ceo","flow",approval.replace("[]","[\"*\"]")));
                send("ceo","flow",approval);
            }
        }
        assertEquals(2,ram.keys.size());
        var roles=l.list(ProjectRoles.FAMILY);
        assertNotEquals(roles.get(0).get("root"),roles.get(1).get("root"));
        for(var r:roles){
            int id=r.get("programId").asInt();
            var key=l.find("program",id);
            assertEquals(r.get("policy"),key.get("approvedDocument"));
            assertFalse(key.toString().contains("fixture-sensitive"));
            if(r==roles.getLast())assertEquals("fixture-sensitive",ProgramKeys.reveal(l,"zhao",""+id).path("secret").asText());
            else assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"zhao",""+id));
            assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"zhou",""+id));
            assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"cto",""+id));
            assertThrows(Ledger.Problem.class,()->ProgramKeys.active(l,id,"zhao"));
            assertEquals("fixture-sensitive",ProgramKeys.reveal(l,"wang",""+id).path("secret").asText());
        }
        int root=roles.getFirst().get("root").asInt();
        String selectedId=roles.getFirst().get("programId").asText();
        String change="{\"operation\":\"visibility\",\"id\":"+selectedId+",\"viewers\":[\"zhao\"]}";
        assertThrows(Ledger.Problem.class,()->send("zhao","program",change));
        assertThrows(Ledger.Problem.class,()->send("wang","program",change.replace("zhao","zhou")));
        send("wang","program",change);
        assertEquals("fixture-sensitive",ProgramKeys.reveal(l,"zhao",selectedId).path("secret").asText());
        send("wang","program",change.replace("\"zhao\"",""));
        assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"zhao",selectedId));
        String doc="{\"Version\":\"1\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"oss:GetObject\",\"Resource\":\"*\"}]}";
        send("wang","program","{\"operation\":\"request\",\"console\":true,\"root\":"+root+
            ",\"reason\":\"测试控制台\",\"requestedPolicies\":[],\"document\":"+doc+"}");
        String console=l.list("program").getFirst().get("id").asText();
        send("cto","program","{\"operation\":\"approve\",\"id\":"+console+",\"policies\":[],\"document\":"+doc+"}");
        assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"zhao",console));
        String share=change.replace("\"id\":"+selectedId,"\"id\":"+console);
        assertThrows(Ledger.Problem.class,()->ProgramKeys.command(l,"wang",l.parse(share),"wrong",null));
        send("wang","program",share);
        assertTrue(ProgramKeys.reveal(l,"zhao",console).path("id").asText().endsWith("@fixture.onaliyun.com"));
        assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"zhao",selectedId));
        assertThrows(Ledger.Problem.class,()->ProgramKeys.active(l,Integer.parseInt(console),"zhao"));
        assertFalse(l.find("program",Integer.parseInt(console)).has("viewers"));
        assertEquals("fixture-sensitive",ProgramKeys.reveal(l,"zhao",roles.getLast().get("programId").asText()).path("secret").asText());
        String edit="""
            {"op":"members","purpose":"人员调整","base":%d,"root":%d,"ids":["ram-zhao-yu","ram-lin-xiao","ram-zhou-ming"],"owners":["ram-zhao-yu","ram-zhou-ming"]}
            """.formatted(root,root);
        assertThrows(Ledger.Problem.class,()->send("wang","team",edit.replace("\"owners\":[","\"owners\":[\"ram-lin-xiao\",")));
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
        String flow="{\"project\":\""+pid+"\",\"batch\":\"REQ-2\",\"op\":\"";
        send("zhou","flow",flow+"ak-extension-request\",\"hours\":2,\"reason\":\"延期\"}");
        send("ceo","flow",flow+"ak-extension-review\",\"decision\":\"approve\"}");
        var r=l.find(ProjectRoles.FAMILY,roles.getLast().get("id").asInt());
        int key=r.get("programId").asInt();
        assertEquals(r.path("policy"),ProgramKeys.latest(l,l.find("program",key)).get("approvedDocument"));
        assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"wang",""+key));
        send("zhou","flow",flow+"completion\",\"reason\":\"提前交付\"}");
        assertEquals("Inactive",ram.keys.get("safe-lab-api-"+key));
        assertEquals(1,Collections.frequency(ram.keys.values(),"Active"));
        assertThrows(Ledger.Problem.class,()->ProgramKeys.reveal(l,"zhou",""+key));
        assertEquals(0,((List<?>)l.workspace(()->"wang").get("projects")).size());
        String second=flow.replace("REQ-2",roles.getFirst().get("batch").asText());
        send("cto","flow",second+"stop-delivery\",\"reason\":\"停止测试\"}");
        assertEquals(0,Collections.frequency(ram.keys.values(),"Active"));
        send("zhao","flow",second+"confirm-stop\"}");
        send("cto","flow",second+"revise-delivery\",\"reason\":\"修订\",\"manifest\":\"SHARED-SAMPLE-02@v1\",\"target\":\"oss://target/data/\",\"readSource\":\"oss://source/new/\",\"viewers\":[\"zhao\"]}");
        send("ceo","flow",second+"delivery-approval\",\"hours\":\"completion\",\"ossAccess\":\"directory-transfer-v1\",\"viewers\":[\"zhao\"]}");
        assertEquals("fixture-sensitive",ProgramKeys.reveal(l,"zhao",l.list(ProjectRoles.FAMILY).getFirst().path("programId").asText()).path("secret").asText());
        assertEquals(3,ram.keys.size());
        assertEquals(1,Collections.frequency(ram.keys.values(),"Active"));
        assertEquals(2,db.queryForObject("select count(*) from permission_projects",Integer.class));
        assertEquals(root,l.list(ProjectRoles.FAMILY).getFirst().path("root").asInt());
        assertEquals(0,db.queryForObject("select count(*) from permission_members pm join members m on m.id=pm.member_id where m.login='wang'",Integer.class));
        assertEquals(0,db.queryForObject("select count(*) from java_requests where data like '%fixture-sensitive%'",Integer.class));
    }
}

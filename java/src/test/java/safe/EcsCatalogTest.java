package safe;

import com.fasterxml.jackson.databind.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class EcsCatalogTest {
    final ObjectMapper json=new ObjectMapper();
    @Test void onlyCtoReceivesPrivateIps()throws Exception{
        var ram=new TestRam(json,false,".",0,false){
            void verifyOperator(){operatorArn="acs:ram::123:user/test";}
            JsonNode call(Op op,String...args){
                assertEquals(Op.DescribeInstances,op);
                var r=json.createObjectNode();
                var row=r.putObject("Instances").putArray("Instance").addObject();
                row.put("InstanceId",args.length==4?"i-a":"i-b").put("InstanceName","测试机").put("Secret","private");
                row.putObject("VpcAttributes").putObject("PrivateIpAddress").putArray("IpAddress").add("10.0.0.1");
                if(args.length==4)r.put("NextToken","next");
                return r;
            }
        };
        var l=new Ledger(null,json,null,null,ram);
        var r=EcsCatalog.read(l,"wang","instance","cn-hangzhou");
        assertEquals(2,((Collection<?>)r.get("items")).size());
        assertFalse(r.toString().contains("private"));
        assertFalse(r.toString().contains("10.0.0.1"));
        assertTrue(EcsCatalog.read(l,"cto","instance","cn-hangzhou").toString().contains("10.0.0.1"));
        assertThrows(Ledger.Problem.class,()->EcsCatalog.read(l,"wang","DeleteInstance","cn-hangzhou"));
        assertThrows(Ledger.Problem.class,()->EcsCatalog.read(l,"wang","instance","*"));
    }
    @Test void scopedBindingsIgnoreAccountGrantsAndVerifyCloudDocument()throws Exception{
        var ram=new TestRam(json,false,".",0,false){
            JsonNode call(Op op,String...args){
                var r=json.createObjectNode();
                if(op==Op.GetPolicy)r.putObject("Policy").put("DefaultVersion","v1");
                else if(op==Op.GetPolicyVersion){
                    var doc=r.putObject("PolicyVersion").putObject("PolicyDocument").put("Version","1");
                    ProjectRoles.statement(doc,List.of("ecs:StartInstance"),"acs:ecs:*:123:instance/*",0);
                }else{
                    assertEquals(Op.ListPolicyAttachments,op);
                    var items=r.put("TotalCount",2).put("PageSize",1).putObject("PolicyAttachments").putArray("PolicyAttachment");
                    items.addObject().put("PrincipalName",args[3]).put("PrincipalType",args[1])
                        .put("ResourceGroupId",args[5].equals("1")?"123":"rg-test")
                        .put("PolicyType","Custom").put("PolicyName","p");
                }
                return r;
            }
        };
        ram.operatorArn="acs:ram::123:user/test";
        var who=new EcsGroups.Subject("user@test.onaliyun.com","IMSUser","123");
        assertEquals(Map.of("rg-test",Set.of("Custom/p")),EcsGroups.bindings(ram,who));
        var l=new Ledger(null,json,null,null,ram);
        var record=json.createObjectNode();
        record.set("approvedDocument",EcsGroups.policy(l,List.of("ecs:StartInstance")));
        EcsGroups.verifyDocument(l,"p",record);
        record.set("approvedDocument",EcsGroups.policy(l,List.of("ecs:DeleteInstance")));
        assertThrows(Ledger.Problem.class,()->EcsGroups.verifyDocument(l,"p",record));
    }
    @Test void groupScopeUsesResourceManagerOnly()throws Exception{
        var calls=new ArrayList<TestRam.Op>();
        var ram=new TestRam(json,false,".",0,false){
            void write(Op op,String...args){
                calls.add(op);
                assertEquals("ResourceGroupId",args[0]);assertEquals("rg-test",args[1]);
                assertEquals("IMSUser",args[5]);
            }
        };
        ram.operatorArn="acs:ram::123:user/test";
        var l=new Ledger(null,json,null,null,ram);
        var who=new EcsGroups.Subject("user@test.onaliyun.com","IMSUser","123");
        assertThrows(Ledger.Problem.class,()->EcsGroups.policy(l,List.of("ecs:*")));
        assertThrows(Ledger.Problem.class,()->EcsGroups.bind(ram,who,"*","safe-lab-rg-12",true));
        assertEquals("acs:ecs:*:123:instance/*",EcsGroups.policy(l,List.of("ecs:StartInstance")).at("/Statement/0/Resource").asText());
        EcsGroups.bind(ram,who,"rg-test","safe-lab-rg-12",true);
        EcsGroups.bind(ram,who,"rg-test","safe-lab-rg-12",false);
        assertEquals(List.of(TestRam.Op.AttachPolicy,TestRam.Op.DetachPolicy),calls);
    }
}

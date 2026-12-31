package safe;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class WatchTest {
    private final ObjectMapper json=new ObjectMapper();
    @Test void ingress()throws Exception{
        var rows=new ArrayList<SecurityGroupWatch.Alert>();
        var gaps=new TreeSet<String>();
        var first=json.createObjectNode().put("SecurityGroupId","sg").put("NextToken","next");
        var rules=first.putObject("Permissions").putArray("Permission");
        for(String port:List.of("22/22","3380/3399","1/65535","80/80","443/443"))
            rules.addObject().put("Policy","Accept").put("SourceCidrIp","0.0.0.0/0").put("IpProtocol","TCP").put("PortRange",port);
        rules.addObject().put("Policy","Drop").put("SourceCidrIp","0.0.0.0/0");
        rules.addObject().put("Policy","Accept").put("SourceCidrIp","0.0.0.0/0").put("Direction","egress");
        rules.addObject().put("Policy","Accept").put("SourceCidrIp","10.0.0.0/8");
        var last=json.createObjectNode().put("SecurityGroupId","sg");
        var end=last.putObject("Permissions").putArray("Permission");
        end.addObject().put("Policy","Accept").put("Ipv6SourceCidrIp","::/0").put("IpProtocol","ALL").put("PortRange","-1/-1");
        end.addObject().put("Policy","Accept").put("SourcePrefixListId","pl");
        SecurityGroupWatch.read("region","sg","test",t->t.isEmpty()?first:last,rows,gaps);
        assertEquals(List.of(true,true,true,false,false,true),rows.stream().map(SecurityGroupWatch.Alert::red).toList());
        assertEquals(Set.of("region / sg"),gaps);
        assertThrows(Ledger.Problem.class,()->SecurityGroupWatch.read("region","sg","test",t->first,rows,gaps));
        var ledger=new Ledger(null,json,null,null,new TestRam(json,false,".",0,false)){@Override boolean live(){return true;}};
        for(String actor:List.of("developer","ceo")){
            assertThrows(Ledger.Problem.class,()->ledger.securityGroupAlerts(()->actor));
            assertThrows(Ledger.Problem.class,()->ledger.refreshSecurityGroups(()->actor));
        }
        assertTrue(ledger.securityGroupAlerts(()->"cto").rows().isEmpty());
    }
    @Test void manualRefreshUsesOnlyInventoryAndIngress()throws Exception{
        var ram=new TestRam(json,false,".",0,false){
            void verifyOperator(){operatorArn="acs:ram::123:role/test";}
            com.fasterxml.jackson.databind.JsonNode call(Op op,String...args){
                var out=json.createObjectNode();
                switch(op){
                    case DescribeRegions -> out.putObject("Regions").putArray("Region").addObject().put("RegionId","cn-test");
                    case DescribeSecurityGroups -> out.putObject("SecurityGroups").putArray("SecurityGroup").addObject().put("SecurityGroupId","sg-1");
                    case DescribeSecurityGroupAttribute -> {
                        assertTrue(Arrays.asList(args).containsAll(List.of("sg-1","cn-test","ingress")));
                        out.put("SecurityGroupId","sg-1").putObject("Permissions").putArray("Permission").addObject()
                            .put("IpProtocol","TCP").put("PortRange","22/22").put("SourceCidrIp","0.0.0.0/0").put("Policy","Accept");
                    }
                    default -> fail("Unexpected cloud operation "+op);
                }
                return out;
            }
        };
        var ledger=new Ledger(null,json,null,null,ram){@Override boolean live(){return true;}};
        try{
            var status=ledger.refreshSecurityGroups(()->"cto");
            assertTrue(status.running());
            for(int n=0;n<200&&ledger.securityGroupAlerts(()->"cto").status().running();n++)Thread.sleep(10);
            var report=ledger.securityGroupAlerts(()->"cto");
            assertFalse(report.status().failed());
            assertTrue(report.gaps().isEmpty());
            assertEquals(1,report.groups());
            assertEquals(1,report.status().count());
            assertTrue(report.rows().getFirst().red());
        }finally{ledger.stopAccountScan();}
    }

    @Test void descriptions()throws Exception{
        var report=json.createObjectNode();
        var source=report.putArray("sources").addObject().put("group","private-name").put("complete",true);
        var policy=source.putArray("policies").addObject().put("key","private-policy");
        var rules=policy.putObject("document").putArray("Statement");
        var rule=rules.addObject().put("Effect","Allow").put("Action","oss:GetObject").put("Resource","private-bucket");
        rules.addObject().put("Effect","Deny").put("Action","oss:DeleteObject");
        var calls=new AtomicInteger();
        var d=new PermissionDescriptions(f->{calls.incrementAndGet();return "对象存储读取";});
        try{
            var facts=PermissionDescriptions.classify(report);
            assertFalse(facts.toString().contains("private"));
            assertEquals("对象存储读取",facts.operations());
            assertTrue(facts.risk().contains("拒绝"));
            var pass=d.new Pass();
            pass.observe("a",report);
            pass.publish();
            var row=json.createObjectNode();
            d.attach(row,"b");
            assertTrue(row.isEmpty());
            for(int i=0;i<100&&!d.describe(report).contains("AI");i++)Thread.sleep(10);
            pass.observe("a",report.put("at","later"));
            pass.publish();
            d.attach(row,"a");
            assertTrue(row.path("permissionDescription").asText().contains("AI"));
            assertEquals(1,calls.get());
            rule.put("Action","oss:DeleteObject");
            assertTrue(d.describe(report).contains("删除"));
            policy.put("status","missing");
            pass.observe("a",report);
            pass.publish();
            d.attach(row,"a");
            assertEquals("未发现允许规则",row.path("permissionDescription").asText());
            source.put("complete",false);
            assertEquals("权限未完整核实",d.describe(report));
            d.new Pass().publish();
            row.removeAll();
            d.attach(row,"a");
            assertTrue(row.isEmpty());
        }finally{d.stop();}
    }
}

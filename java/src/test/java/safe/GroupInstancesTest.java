package safe;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
class GroupInstancesTest {
    final ObjectMapper json=new ObjectMapper();
    @Test void scope(){
        var doc=json.createObjectNode();
        var statement=doc.putArray("Statement").addObject().put("Effect","Allow").put("Action","ecs:*");
        var eq=statement.putObject("Condition").putObject("StringEquals");
        eq.putArray("acs:ResourceTag/Project").add("one").add("two");
        eq.put("acs:ResourceTag/Env","prod");
        var set=new LinkedHashSet<GroupInstances.Scope>();
        GroupInstances.collect(set,doc);
        assertEquals(2,set.size());
        var labels=new LinkedHashMap<GroupInstances.Scope,Set<String>>();
        GroupInstances.source(labels,"共享 RAM 权限",doc);
        GroupInstances.source(labels,"项目专用 AK",doc);
        assertEquals(set,labels.keySet());
        assertTrue(labels.values().stream().allMatch(names->names.equals(Set.of("共享 RAM 权限","项目专用 AK"))));
        var instance=json.createObjectNode();
        var tags=instance.putObject("Tags").putArray("Tag");
        tags.addObject().put("TagKey","Project").put("TagValue","two");
        assertFalse(set.stream().anyMatch(s->s.matches(instance)));
        tags.addObject().put("TagKey","Env").put("TagValue","prod");
        assertEquals(1,set.stream().filter(s->s.matches(instance)).count());
        set.clear();
        statement.putArray("Action").add("ecs:CreateSecurityGroup").add("ecs:AuthorizeSecurityGroup").add("ecs:JoinSecurityGroup");
        GroupInstances.collect(set,doc);
        assertTrue(set.isEmpty());
        statement.put("Effect","Deny").put("Action","ecs:*");
        GroupInstances.collect(set,doc);
        assertTrue(set.isEmpty());
    }
    @Test void cloudFiltersEveryPage()throws Exception{
        var ram=new TestRam(json,false,".",0,false){
            int pages;
            void verifyOperator(){}
            com.fasterxml.jackson.databind.JsonNode call(Op op,String...args){
                assertEquals(Op.SearchResources,op);
                var params=Arrays.asList(args);
                assertTrue(params.containsAll(List.of("ACS::ECS::Instance","Filter.2.Value.1","Filter.3.Value.1")));
                var data=json.createObjectNode();
                data.putArray("Resources").addObject().put("RegionId","cn-test");
                if(pages++==0)data.put("NextToken","second");
                else assertTrue(params.contains("second"));
                return data;
            }
        };
        var scope=new GroupInstances.Scope(new TreeMap<>(Map.of("Env","prod","Project","test")));
        assertTrue(GroupInstances.regions(ram,Set.of()).isEmpty());
        assertEquals(List.of(Map.of("id","cn-test")),GroupInstances.regions(ram,Set.of(scope)));
        assertEquals(2,ram.pages);
        assertEquals(List.of("Tag.1.Key","Env","Tag.1.Value","prod","Tag.2.Key","Project","Tag.2.Value","test"),scope.query(ram,false));
        assertThrows(Ledger.Problem.class,()->new GroupInstances.Scope(Map.of()).query(ram,false));
    }
    @Test void dailyCharges()throws Exception{
        var ram=new TestRam(json,false,".",0,false){
            com.fasterxml.jackson.databind.JsonNode call(Op op,String...args){
                assertEquals(Op.DescribeInstanceBill,op);
                var list=Arrays.asList(args);
                assertTrue(list.containsAll(List.of("InstanceID","DAILY","BillingDate","2026-12-18")));
                var result=json.createObjectNode().put("Success",true);
                var data=result.putObject("Data").put("TotalCount",2);
                boolean more=!list.contains("NextToken");
                if(more)data.put("NextToken","page2");
                data.putArray("Items").addObject().put("InstanceID","i-demo").put("BillingDate","2026-12-18")
                    .put("Currency","CNY").put("PretaxAmount",more?"1.23":"-0.05").put("BillingItemCode","SystemDiskSize");
                return result;
            }
        };
        var day=java.time.LocalDate.parse("2026-12-18");
        assertEquals("1.18",InstanceBilling.charges(ram,"i-demo",day).get("云盘").toString());
        assertThrows(Ledger.Problem.class,()->InstanceBilling.charges(ram,"i-other",day));
    }
    @Test void audit(){
        assertEquals(0,GroupInstances.time("2026-12-18T08:00Z").getEpochSecond()%60);
        var instance=json.createObjectNode().put("RegionId","cn-test");
        var data=json.createObjectNode();
        var events=data.putArray("Events");
        var event=events.addObject().put("eventName","StartInstance").put("acsRegion","cn-test").put("serviceName","Ecs").put("eventSource","ecs-cn-hangzhou-share.aliyuncs.com");
        event.putObject("userIdentity").put("userName","example");
        assertEquals("example",GroupInstances.identity(data,instance));
        event.put("errorCode","Forbidden");
        assertNotEquals("example",GroupInstances.identity(data,instance));
        event.remove("errorCode");events.add(event.deepCopy());
        assertNotEquals("example",GroupInstances.identity(data,instance));
    }
}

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
        var instance=json.createObjectNode();
        var tags=instance.putObject("Tags").putArray("Tag");
        tags.addObject().put("TagKey","Project").put("TagValue","two");
        assertFalse(set.stream().anyMatch(s->s.matches(instance)));
        tags.addObject().put("TagKey","Env").put("TagValue","prod");
        assertEquals(1,set.stream().filter(s->s.matches(instance)).count());
        statement.put("Effect","Deny");set.clear();
        GroupInstances.collect(set,doc);
        assertTrue(set.isEmpty());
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

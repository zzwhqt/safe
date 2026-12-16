package safe;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class RamAuditTest {
    final ObjectMapper json=new ObjectMapper();
    final ObjectNode doc=json.createObjectNode().put("Version","1");
    boolean failList;
    RamAudit audit() throws Exception{
        doc.putArray("Statement").addObject().put("Effect","Allow").put("Action","oss:GetObject").put("Resource","*");
        var ram=new TestRam(json,false,".",0,false){
            JsonNode call(Op op,String... args){
                var r=json.createObjectNode();
                switch(op){
                    case ListPoliciesForUser -> {
                        var a=r.putObject("Policies").putArray("Policy");
                        a.addObject().put("PolicyType","System").put("PolicyName","Read");
                        a.addObject().put("PolicyType","Custom").put("PolicyName","Unreadable");
                    }
                    case ListGroupsForUser -> {
                        boolean first=args.length==2;
                        if(!first&&failList)throw blocked("timeout");
                        r.putObject("Groups").putArray("Group").addObject().put("GroupName",first?"team":"other");
                        if(first)r.put("IsTruncated",true).put("Marker","next");
                        else assertEquals("next",args[3]);
                    }
                    case ListPoliciesForGroup -> r.putObject("Policies").putArray("Policy").addObject().put("PolicyType","Custom").put("PolicyName","same");
                    case GetPolicy -> r.putObject("Policy").put("DefaultVersion","v2");
                    case GetPolicyVersion -> {
                        assertEquals("v2",args[5]);
                        r.putObject("PolicyVersion").put("PolicyDocument",args[3].equals("Unreadable")?"invalid":doc.toString());
                    }
                    default -> fail("非预期操作 "+op);
                }
                return r;
            }
        };
        var a=new RamAudit(new Ledger(null,json,null,null,ram));
        var bindings=new TreeMap<String,JsonNode>();bindings.put("System/Read",null);
        a.expected.put("",new RamAudit.Source("direct",bindings));
        a.expected.put("team",new RamAudit.Source("project",Map.of("Custom/same",doc.deepCopy())));
        a.expected.put("absent",new RamAudit.Source("absent",Map.of("Custom/same",doc.deepCopy())));
        return a;
    }
    @Test void checksMembershipVersionScopeAndRawFallback()throws Exception{
        var a=audit();
        var s=a.inspectUser("user").path("sources");
        assertEquals("binding",s.at("/0/policies/0/status").asText());
        assertEquals("invalid",s.at("/0/policies/1/raw").asText());
        assertEquals("normal",s.at("/1/policies/0/status").asText());
        assertEquals("missing",s.at("/2/policies/0/status").asText());
        assertFalse(s.at("/2/policies/0").has("document"));
        assertEquals("extra",s.at("/3/policies/0/status").asText());
        assertEquals("extra",s.at("/3/membership").asText());
    }
    @Test void partialReadIsNotRemovalAndSameNameDoesNotHideDrift()throws Exception{
        var a=audit();failList=true;
        ((ObjectNode)doc.at("/Statement/0")).put("Effect","Deny");
        var r=a.inspectUser("user");
        assertEquals("changed",r.at("/sources/1/policies/0/status").asText());
        assertEquals("unknown",r.at("/sources/2/policies/0/status").asText());
        assertFalse(r.path("warnings").isEmpty());
    }
    @Test void ignoresOrderButPreservesRestrictions()throws Exception{
        audit();
        var other=doc.deepCopy();
        var row=(ObjectNode)other.at("/Statement/0");
        row.putArray("Action").add("oss:GetObject");
        assertTrue(RamAudit.equivalent(doc,other));
        row.putObject("Condition").putObject("StringEquals").put("acs:SecureTransport","true");
        assertFalse(RamAudit.equivalent(doc,other));
    }
    @Test void rejectsOtherUsersBeforeCloudCalls()throws Exception{
        assertEquals(403,assertThrows(Ledger.Problem.class,()->audit().read("wang","ram-lin-xiao")).status);
    }
}

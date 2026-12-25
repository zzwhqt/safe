package safe;
import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
class TeamsTest {
 @Test void differentTracksCanBeApprovedInEitherOrder()throws Exception{
   var mapper=new com.fasterxml.jackson.databind.ObjectMapper();
   var base=(com.fasterxml.jackson.databind.node.ObjectNode)mapper.readTree("""
      {"root":2,"id":2,"creator":0,"ids":["ram-lin-xiao"],"owners":["ram-lin-xiao"],"final":[]}
      """);
   var l=new Ledger(null,mapper,null,null,null){
     @Override com.fasterxml.jackson.databind.node.ObjectNode find(String family,int id){
       assertEquals(2,id);return base;
     }
   };
   var roster=base.deepCopy().put("id",11).put("membership",true).put("previous",2).put("status","待审批");
   roster.withArray("ids").add("ram-zhao-yu");
   var policy=base.deepCopy().put("id",12).put("previous",2).put("status","待审批");
   policy.putObject("approvedDocument").put("Version","1");
   policy.putArray("approvedGuards");
   assertFalse(Teams.conflicts(roster,2,false));
   assertFalse(Teams.conflicts(policy,2,true));
   assertTrue(Teams.conflicts(policy,2,false));
   assertTrue(Teams.conflicts(roster,2,true));
   var laterPolicy=policy.deepCopy();
   Teams.align(l,laterPolicy,roster);
   assertEquals(roster.get("ids"),laterPolicy.get("ids"));
   assertEquals(11,laterPolicy.get("previous").asInt());
   var laterRoster=roster.deepCopy();
   Teams.align(l,laterRoster,policy);
   assertEquals(policy.get("approvedDocument"),laterRoster.get("approvedDocument"));
   assertEquals(policy.get("approvedGuards"),laterRoster.get("approvedGuards"));
   assertEquals(12,laterRoster.get("previous").asInt());
   assertThrows(Ledger.Problem.class,()->Teams.align(l,policy.deepCopy(),policy));
   assertThrows(Ledger.Problem.class,()->Teams.align(l,policy.deepCopy().put("creator",2),roster));
 }
 @Test void validateEnabledMembersWithoutCredentials(){
   assertTrue(new Teams.Candidate("id","name","user",false,false,true).eligible());
   assertFalse(new Teams.Candidate("id","name","user",true,true,false).eligible());
   String a=TestRam.IDS.get(0),b=TestRam.IDS.get(1);
   var both=List.of(a,b);
   assertThrows(Ledger.Problem.class,()->Teams.validate(both,List.of(a),List.of(a),List.of(a)));
   Teams.validate(both,both,List.of(a),List.of(b));
   Teams.validate(List.of(a),List.of(a),both,List.of());
   assertThrows(Ledger.Problem.class,()->Teams.validate(List.of(a),List.of(b),both,both));
   assertThrows(Ledger.Problem.class,()->Teams.validate(both,List.of(),both,both));
 }
}

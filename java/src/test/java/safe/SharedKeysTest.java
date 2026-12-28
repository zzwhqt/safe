package safe;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import java.nio.file.Path;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import static org.junit.jupiter.api.Assertions.*;

class SharedKeysTest {
 @TempDir Path home;
 @Test void personalOnlyAndRevoke()throws Exception{
    ObjectMapper json=new ObjectMapper();
    var users=new TreeSet<String>();
    var expected=new ArrayList<String>();
    var policies=new HashSet<String>();
    var ram=new TestRam(json,false,home.toString(),0,false){
        JsonNode call(Op op,String... args){
            var out=json.createObjectNode();
            switch(op){
                case GetUser -> out.putObject("User").put("UserId",args[1]);
                case GetGroup -> throw blocked("GetGroup · EntityNotExist.Group");
                case CreateGroup,CreatePolicy -> {}
                case AttachPolicyToGroup -> policies.add(args[5]);
                case DetachPolicyFromGroup -> policies.remove(args[5]);
                case AddUserToGroup -> users.add(args[3]);
                case RemoveUserFromGroup -> users.remove(args[3]);
                case ListUsersForGroup -> {
                    var a=out.putObject("Users").putArray("User");
                    users.forEach(n->a.addObject().put("UserName",n));
                }
                case ListPoliciesForGroup -> {
                    var a=out.putObject("Policies").putArray("Policy");
                    policies.forEach(n->a.addObject().put("PolicyName",n).put("PolicyType","Custom"));
                }
                default -> fail("意外操作 "+op);
            }
            return out;
        }
    };
    ram.writing=true;
    var db=new JdbcTemplate(){
        @Override public List<Map<String,Object>> queryForList(String sql,Object... args){
            assertTrue(sql.contains("scope_id is null")&&sql.contains("state='Active'")&&sql.contains("PERSON_API"));
            return List.of(Map.of("username","safe-lab-api-3","uid","safe-lab-api-3","owner_login","wang","request_id",3),
                Map.of("username","safe-lab-api-4","uid","safe-lab-api-4","owner_login","zhao","request_id",4));
        }
        public <T> List<T> queryForList(String sql,Class<T> type,Object... args){
            return expected.stream().map(type::cast).toList();
        }
        public int update(String sql,Object...args){return 1;}
    };
    var history=new ArrayList<ObjectNode>();
    var l=new Ledger(db,json,null,null,ram){
        List<ObjectNode> list(String f){return history;}
    };
    var r=json.createObjectNode().put("name","视频水印").put("root",2).put("id",9).put("status","已批准");
    var rules=r.putObject("approvedDocument").put("Version","1").putArray("Statement");
    for(int i=0;i<40;i++)rules.addObject().put("Effect","Allow").put("Action","oss:GetObject")
        .put("Resource","acs:oss:*:*:sample/"+"a".repeat(360)+i+"/*");
    SharedKeys.reconcile(l,ram,r,List.of("ram-zhao-yu"),true);
    assertEquals(Set.of("safe-lab-api-3"),users);
    assertTrue(policies.contains("safe-lab-ak-p-9-3"));
    assertEquals("safe-team-ak-shipinshuiyin",r.get("cloudTarget").asText());
    expected.addAll(users);history.add(r);
    SharedKeys.reconcile(l,ram,r,List.of("ram-lin-xiao"),false);
    assertEquals(Set.of("safe-lab-api-4"),users);
    expected.clear();expected.addAll(users);
    var clear=r.deepCopy().put("id",10);
    clear.putObject("approvedDocument").put("Version","1").putArray("Statement");
    SharedKeys.reconcile(l,ram,clear,List.of("ram-lin-xiao"),true);
    assertTrue(users.isEmpty()&&policies.isEmpty());
 }
}

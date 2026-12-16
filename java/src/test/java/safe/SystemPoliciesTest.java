package safe;

import com.fasterxml.jackson.databind.*;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class SystemPoliciesTest {
    @Test void servesOnlyCurrentSystemVersions()throws Exception{
        var json=new ObjectMapper();
        try(var ds=new SingleConnectionDataSource("jdbc:sqlite::memory:",true)){
            var db=new JdbcTemplate(ds);
            db.execute("create table ram_system_policy(policy_name text,version_id text,document text)");
            String doc="{\"Version\":\"1\",\"Statement\":[{\"Action\":\"demo:Read\"}]}";
            for(String name:List.of("Official","Removed","Private"))
                db.update("insert into ram_system_policy values(?,?,?)",name,"v1",doc);
            var policies=new HashMap<String,TestRam.Policy>();
            policies.put("Private",new TestRam.Policy("Private","Private","Custom","private","v1",false));
            var ram=new TestRam(json,false,".",0,false){
                synchronized Map<String,Policy> catalog(boolean force){return policies;}
            };
            var l=new Ledger(db,json,null,null,ram){boolean live(){return true;}};
            var library=new SystemPolicies(l,ram,db);
            assertThrows(Ledger.Problem.class,()->library.templates(()->"ceo"));
            policies.put("Official",new TestRam.Policy("Official","Official","System","demo","v1",false));
            var r=json.valueToTree(library.templates(()->"wang"));
            assertEquals(1,r.get("total").asInt());
            assertEquals(1,r.get("entries").size());
            assertEquals("Official",r.at("/entries/0/key").asText());
            policies.put("Official",new TestRam.Policy("Official","Official","System","demo","v2",false));
            assertTrue(library.matching(policies).isEmpty());
        }
    }
    @Test void invalidDocumentsDoNotBecomeTemplates()throws Exception{
        var j=new ObjectMapper();
        assertFalse(SystemPolicies.valid(j.readTree("{\"Version\":\"1\",\"Statement\":[]}")));
        assertFalse(SystemPolicies.valid(j.readTree("{\"Statement\":[{}]}")));
    }
}

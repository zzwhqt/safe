package safe;

import com.fasterxml.jackson.databind.JsonNode;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.security.Principal;
import java.util.*;

@RestController
@EnableScheduling
class SystemPolicies {
    private final Ledger ledger;
    private final TestRam ram;
    private final JdbcTemplate db;
    SystemPolicies(Ledger ledger,TestRam ram,JdbcTemplate db){
        this.ledger=ledger;
        this.ram=ram;
        this.db=db;
    }

    static boolean valid(JsonNode doc){
        return "1".equals(doc.path("Version").asText()) && doc.path("Statement").isArray()
            && !doc.path("Statement").isEmpty();
    }

    // A retired version can stay in storage, but must never describe a current grant.
    Map<String,JsonNode> matching(Map<String,TestRam.Policy> catalog){
        var docs=new TreeMap<String,JsonNode>();
        db.query("select policy_name,version_id,document from ram_system_policy",rs->{
            var policy=catalog.get(rs.getString(1));
            if(policy==null||!"System".equals(policy.type())||!policy.version().equals(rs.getString(2)))return;
            var doc=ledger.parse(rs.getString(3));
            if(valid(doc))docs.put(policy.key(),doc);
        });
        return docs;
    }

    @Scheduled(initialDelay=15000,fixedDelay=300000)
    public void refresh() throws InterruptedException{
        if(!ledger.live()||ram.operator==null)return;
        var catalog=ram.catalog(false);
        var stored=matching(catalog);
        for(var p:catalog.values()){
            if(!"System".equals(p.type())||stored.containsKey(p.key())||p.version().isBlank())continue;
            Thread.sleep(220);
            try{
                var doc=ledger.readVersion(p);
                if(!valid(doc))throw new IllegalArgumentException("Invalid system policy");
                db.update("""
                    insert into ram_system_policy(policy_name,version_id,description,document) values(?,?,?,?)
                    on duplicate key update description=?,document=?,fetched_at=current_timestamp(6)
                    """,p.name(),p.version(),p.description(),doc.toString(),p.description(),doc.toString());
            }catch(java.io.IOException|RuntimeException e){
                LoggerFactory.getLogger(SystemPolicies.class).warn("系统策略同步失败 {} {} ({})",p.name(),p.version(),e.getClass().getSimpleName());
            }
        }
    }

    @GetMapping("/api/ram/system-policy-map")
    public Map<String,Object> templates(Principal principal){
        Ledger.allow(ledger.live()&&("cto".equals(principal.getName())||Ledger.PEOPLE.contains(principal.getName())));
        var catalog=ram.catalog(false);
        var docs=matching(catalog);
        var entries=new ArrayList<Map<String,Object>>();
        int total=0;
        for(var policy:catalog.values()){
            if(!"System".equals(policy.type()))continue;
            total++;
            var doc=docs.get(policy.key());
            if(doc!=null)entries.add(Map.of("key",policy.key(),"version",policy.version(),
                "description",policy.description(),"document",doc));
        }
        return Map.of("total",total,"entries",entries);
    }
}

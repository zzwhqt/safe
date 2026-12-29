package safe;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import static org.junit.jupiter.api.Assertions.*;

class FeishuReviewTest {
    final ObjectMapper json=new ObjectMapper();
    ObjectNode pending(){
        return json.createObjectNode().put("id",17).put("status","待审批").put("root",4);
    }
    @Test void onlyPendingPermissionRequests(){
        var row=pending().put("root",0).put("basic",true);
        assertTrue(FeishuReview.supported("program",row));
        for(String family:List.of("removeTeam","deleteIdentity","flow","delivery","extension","personal","rotateAk","unknown"))
            assertFalse(FeishuReview.supported(family,row));
        for(String op:List.of("disable","delete","close","reject","approve")){
            var changed=row.deepCopy().put("operation",op);
            assertFalse(FeishuReview.supported("program",changed));
            assertFalse(FeishuReview.supported("grants",changed));
        }
        for(String field:List.of("direct","sourceRequest","batch","deliveryBatch","deliveryProject","targetKey"))
            assertFalse(FeishuReview.supported("program",row.deepCopy().put(field,true)));
        assertFalse(FeishuReview.supported("program",row.deepCopy().put("status","已撤回")));
        assertFalse(FeishuReview.supported("program",row.deepCopy().put("status","已批准")));
        assertFalse(FeishuReview.supported("oss",pending().put("teamOp","delete")));
        assertThrows(Ledger.Problem.class,()->FeishuReview.command("removeTeam",row,3,true,null));
    }
    @Test void personalApprovalRegeneratesOnlyBaseline(){
        var row=pending().put("root",0).put("basic",true).put("operation","create");
        PersonalIdentity.baseline(json.createObjectNode(),row,false);
        var cmd=FeishuReview.command("grants",row,4,true,null);
        assertEquals("accountReview",cmd.action());
        assertNull(cmd.proof());
        assertFalse(cmd.data().has("document"));
        PersonalIdentity.baseline(cmd.data(),row,true);
        assertEquals(row.get("requestedDocument"),row.get("approvedDocument"));
        assertEquals("飞书驳回",FeishuReview.command("grants",row,4,false,"  ").data().path("note").asText());
    }
    @Test void usesSubmittedScopeGuardsAndNotesOnly(){
        var row=pending().put("teamOp","shared");
        row.putObject("requestedDocument").put("Version","1").putArray("Statement").addObject().put("Effect","Deny");
        row.putObject("requestedScope").put("SafeProject","p4");
        row.putArray("requestedGuards").addObject().put("bucket","sample");
        row.putArray("requestedNotes").add("测试");
        row.putArray("requestedPolicies").add("read");
        row.putObject("document").put("unrelated",true);
        var snapshot=row.deepCopy();
        for(String family:List.of("oss","sharedAk","program")){
            var cmd=FeishuReview.command(family,row,8,true,"ignored");
            var d=cmd.data();
            assertEquals(8,cmd.version());
            assertEquals(row.get("requestedScope"),d.at("/document/applicationTags"));
            assertEquals(row.get("requestedDocument").get("Statement"),d.at("/document/Statement"));
            assertEquals(row.get("requestedPolicies"),d.get("policies"));
            assertEquals(row.get("requestedGuards"),d.get("guards"));
            if(!family.equals("program"))assertEquals(row.get("requestedNotes"),d.get("notes"));
            assertFalse(d.has("reason")||d.has("proof")||d.get("document").has("unrelated"));
            d.withArray("guards").removeAll();
            assertEquals(snapshot,row);
        }
        row.putArray("requestedRemove").add("old");
        assertEquals(row.get("requestedRemove"),FeishuReview.command("imported",row,8,true,null).data().get("remove"));
        var rejected=FeishuReview.command("program",row,8,false," 缺少用途 ").data();
        assertEquals("缺少用途",rejected.path("reason").asText());
        assertFalse(rejected.has("document")||rejected.has("policies"));
    }
    @Test void specializedReviewCommands(){
        var row=pending();
        row.putArray("requested").add("view");
        row.putArray("permissions").add("operate");
        assertEquals(row.get("requested"),FeishuReview.command("projectRole",row,0,true,null).data().get("permissions"));
        assertEquals(row.get("permissions"),FeishuReview.command("ecsGroup",row,0,true,null).data().get("permissions"));
        row.putArray("tags");
        assertEquals("tagReview",FeishuReview.command("instanceTags",row,0,true,null).action());
        row.putObject("requestedDocument");
        assertEquals("workloadReview",FeishuReview.command("workload",row,0,true,null).action());
        row.put("teamOp","join").put("membership",true);
        assertEquals(json.createObjectNode().put("id",17).put("approve",true),
            FeishuReview.command("oss",row,0,true,null).data());
    }
    @Test void cardRejectionIsTransactionalAndDoesNotChangeWebAuthentication(){
        try(var ds=new SingleConnectionDataSource("jdbc:sqlite::memory:",true)){
            var db=new JdbcTemplate(ds);
            db.execute("create table java_requests(id integer primary key,family text,data text)");
            db.execute("create table java_events(seq integer primary key,actor text,action text,target text,at text,snapshot text)");
            db.execute("create table java_keys(actor text,k text,fp text,primary key(actor,k))");
            var ledger=new Ledger(db,json,null,null,null){
                @Override boolean live(){return true;}
                @Override void lockCloud(){}
                @Override ObjectNode find(String family,int id){
                    return parse(db.queryForObject("select data from java_requests where family=? and id=?",String.class,family,id));
                }
            };
            var tx=new TransactionTemplate(new DataSourceTransactionManager(ds));
            var row=pending().put("root",0).put("basic",true);
            db.update("insert into java_requests values(17,'program',?)",row.toString());
            var key=UUID.randomUUID();
            assertThrows(Ledger.Problem.class,()->ledger.reviewFromCard("program",row,0,key,false,null));
            var web=FeishuReview.command("program",row,0,false,null);
            assertEquals(403,assertThrows(Ledger.Problem.class,
                ()->ledger.change(()->"cto",UUID.randomUUID(),web,null,null)).status);
            voidDecision(tx,ledger,row,0,key);
            voidDecision(tx,ledger,row,0,key);
            assertEquals("已驳回",ledger.find("program",17).path("status").asText());
            assertEquals("飞书驳回",ledger.find("program",17).path("note").asText());
            assertEquals(1,ledger.version());
            assertEquals("cto",db.queryForObject("select actor from java_events where action='program-reject'",String.class));
            assertEquals(409,assertThrows(Ledger.Problem.class,()->voidDecision(tx,ledger,row,1,UUID.randomUUID())).status);
            assertEquals(1,ledger.version());
        }
    }
    private static void voidDecision(TransactionTemplate tx,Ledger l,ObjectNode row,int version,UUID key){
        tx.executeWithoutResult(status->{
            try{l.reviewFromCard("program",row,version,key,false,null);}
            catch(RuntimeException e){throw e;}
            catch(Exception e){throw new AssertionError(e);}
        });
    }
}

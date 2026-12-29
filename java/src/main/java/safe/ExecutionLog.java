package safe;

import com.fasterxml.jackson.databind.node.*;
import java.time.Instant;
import java.util.*;
import static safe.Ledger.*;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;
import static org.springframework.transaction.TransactionDefinition.PROPAGATION_REQUIRES_NEW;
import static safe.TestRam.require;

// Independent commits retain the last acknowledged operation when the business transaction rolls back.
final class ExecutionLog {
    // Audit attribution only. Card decisions do not create a login or change the web security context.
    private static final Object CARD_ACTOR=new Object();
    static void feishuReview(Runnable decision){
        TransactionSynchronizationManager.bindResource(CARD_ACTOR,"cto");
        try{decision.run();}
        finally{TransactionSynchronizationManager.unbindResource(CARD_ACTOR);}
    }
    final Ledger ledger;
    final String id=UUID.randomUUID().toString();
    final ArrayNode steps;
    final TransactionTemplate independent;
    ExecutionLog(Ledger l,String family,ObjectNode row){
        ledger=l;
        steps=l.mapper.createArrayNode();
        independent=new TransactionTemplate(new DataSourceTransactionManager(Objects.requireNonNull(l.db.getDataSource())));
        independent.setPropagationBehavior(PROPAGATION_REQUIRES_NEW);
        var auth=org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication();
        var reviewer=(String)TransactionSynchronizationManager.getResource(CARD_ACTOR);
        String actor=reviewer!=null?reviewer:auth==null?"system":auth.getName();
        String ref=row.path("batch").asText(row.path("id").asText(row.path("root").asText("")));
        String target=row.path("target").asText(row.path("account").asText(row.path("name").asText(ref)));
        independent.executeWithoutResult(t->{
            require(l.db.queryForObject("select count(*) from execution_log where state in ('进行中','需核对')",Integer.class)==0,
                "有云端任务未完成核对，请由 CTO 查看云端执行记录");
            l.db.update("insert into execution_log(task,family,request_ref,actor,subject,started,state,steps) values(?,?,?,?,?,utc_timestamp(6),'进行中','[]')",
                id,family,ref,actor,target);
        });
    }
    void step(String op,String target,String receipt){
        steps.addObject().put("op",op).put("target",target).put("at",Instant.now().toString()).put("request",receipt);
        independent.executeWithoutResult(t->ledger.db.update("update execution_log set steps=? where task=?",steps.toString(),id));
    }
    void finish(boolean success,boolean changed,String failure){
        String message=failure.isBlank()&&!success?"事务未提交，请核实云端回执":failure;
        independent.executeWithoutResult(t->ledger.db.update("update execution_log set state=?,reason=? where task=?",
            success?"已提交":changed?"需核对":"未写入",message.substring(0,Math.min(240,message.length())),id));
    }
    static void resolve(Ledger l,String actor,ObjectNode data,String proof){
        allow(l.live()&&"cto".equals(actor));
        fields(data,"task evidence restored");
        String task=text(data,"task",36),evidence=text(data,"evidence",1000);
        check(task.matches("[a-f0-9-]{36}")&&data.path("restored").isBoolean()&&data.get("restored").booleanValue());
        l.recheck(actor,proof);
        l.test.verifyOperator();
        var states=l.db.queryForList("select state from execution_log where task=? for update",String.class,task);
        current(states.size()==1&&Set.of("进行中","需核对").contains(states.getFirst()));
        String at=Instant.now().toString();
        var result=l.mapper.createObjectNode().put("previous",states.getFirst()).put("actor",actor)
            .put("at",at).put("evidence",evidence).put("restored",true).put("retry",false);
        current(l.db.update("update execution_log set state='已核对',resolution=? where task=?",result.toString(),task)==1);
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,"核对云端并解除暂停",task,at,l.mapper.createObjectNode().put("task",task).toString());
        l.test.clearVerifiedJournal(task);
    }
    static List<ObjectNode> recent(Ledger l){
        return l.db.query("""
            select * from execution_log order by state in ('需核对','进行中') desc,started desc limit 50
            """,(r,i)->{
                var row=l.mapper.createObjectNode();
                for(String f:List.of("task","family","request_ref","actor","subject","state","reason","started"))row.put(f,r.getString(f));
                if(r.getString("resolution")!=null)row.set("resolution",l.parse(r.getString("resolution")));
                return row.set("steps",l.parse("{\"steps\":"+r.getString("steps")+"}").get("steps"));
            });
    }
}

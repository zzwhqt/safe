package safe;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.util.*;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/** Private SDK callbacks only. The original database request is the sole source of the grant. */
@Component
final class FeishuActions {
    private final JdbcTemplate db;
    private final TransactionTemplate tx;
    private final Ledger ledger;
    private final ObjectMapper json;
    private final FeishuClient client;
    private final String site,origin;
    private final boolean enabled;
    private final FeishuBrief brief;

    FeishuActions(JdbcTemplate db,TransactionTemplate tx,Ledger ledger,ObjectMapper json,FeishuClient client,TestRam env,
                  @Value("${safe.public-origin:}") String origin,@Value("${safe.feishu.cards:false}") boolean cards,
                  @Value("${safe.feishu.notifications:false}") boolean notifications){
        this.db=db;this.tx=tx;this.ledger=ledger;this.json=json;this.client=client;
        this.site=env.corporate?"生产":"测试";this.origin=origin;this.enabled=cards&&notifications;
        this.brief=new FeishuBrief(json,env.home);
    }

    private static final String BINDING="sha2(concat_ws(char(0),f.app_id,f.tenant_key,f.open_id,f.created_at),256)";
    private static final String SNAPSHOT="sha2(concat_ws(char(0),j.family,j.data,a.applicant_id,person.display_name),256)";
    private static final String SOURCE="""
        from feishu_outbox o join approvals a on a.id=o.approval_id
        join java_requests j on j.id=a.request_id
        join members person on a.applicant_id=person.id and person.enabled=1
        join feishu_bindings f on f.member_id=o.member_id
        join members m on m.id=f.member_id and m.enabled=1 and m.login='cto'
        join member_roles mr on mr.member_id=m.id and mr.role_code='CTO'
        """;
    private static final String VALID="""
        o.phase='REVIEW' and a.applicant_id<>m.id and a.decision='PENDING'
        and a.kind not in ('DELIVERY','EXTENSION') and a.delivery_id is null
        and a.requested=j.data and j.data->>'$.status' in ('待审批','待 CTO 审批')
        and f.app_id=? and f.tenant_key=? and convert(m.password_hash using utf8mb4) not like 'pbkdf2:sha256:600000$initial-%'
        """;
    private static final String BOUND=SOURCE+"""
        join feishu_reviews c on c.outbox_id=o.id and c.approval_id=a.id and c.request_id=j.id and c.reviewer_id=m.id
        where c.ref=? and c.site=? and o.state='SENT' and c.message_id is not null
        and c.created_at>utc_timestamp(6)-interval 14 day and
        """+VALID+" and c.binding_hash="+BINDING+" and c.request_hash="+SNAPSHOT;

    private record Draft(int request,String name,String family,String data,String hash,String binding,int version,long approval,long reviewer){}
    boolean send(long outbox,FeishuClient.Settings app,String user,String uuid) throws IOException,InterruptedException{
        if(!enabled)return false;
        var rows=db.query("select j.id,person.display_name,j.family,j.data,"+SNAPSHOT+","+BINDING+
            ",(select coalesce(max(seq),0) from java_events),a.id,m.id "+SOURCE+
            " where o.id=? and o.state='PENDING' and f.open_id=? and "+VALID,
            (r,n)->new Draft(r.getInt(1),r.getString(2),r.getString(3),r.getString(4),r.getString(5),r.getString(6),
                r.getInt(7),r.getLong(8),r.getLong(9)),outbox,user,app.appId(),app.tenantKey());
        if(rows.size()!=1)return false;
        var d=rows.getFirst();
        var row=ledger.parse(d.data());
        if(row.path("id").asInt()!=d.request())return false;
        int previous=FeishuBrief.prior(d.family(),row);
        var prior=previous>0?db.query("select data from java_requests where family=? and id=?",
            (r,n)->ledger.parse(r.getString(1)),d.family(),previous).stream().findFirst().orElse(null):null;
        var facts=FeishuBrief.facts(d.family(),row,prior);
        String ai=brief.summarize(facts);
        if(!FeishuCard.actionable(d.name(),d.family(),row)){
            client.sendCard(app,user,uuid,FeishuCard.review(json,site,d.request(),d.name(),d.family(),row,null,origin,facts,ai));
            return true;
        }
        db.update("""
            insert into feishu_reviews(ref,outbox_id,approval_id,reviewer_id,request_id,site,binding_hash,
                request_hash,sent_version,created_at,patch_after)
            values(?,?,?,?,?,?,?,?,?,utc_timestamp(6),utc_timestamp(6))
            on duplicate key update ref=ref
            """,UUID.randomUUID().toString(),outbox,d.approval(),d.reviewer(),d.request(),site,d.binding(),d.hash(),d.version());
        var refs=db.queryForList("""
            select ref from feishu_reviews where outbox_id=? and state='OPEN' and binding_hash=? and request_hash=? and site=?
            """,String.class,outbox,d.binding(),d.hash(),site);
        if(refs.size()!=1)return false;
        String ref=refs.getFirst();
        String content=FeishuCard.review(json,site,d.request(),d.name(),d.family(),row,ref,origin,facts,ai);
        String message=client.sendCard(app,user,uuid,content);
        if(db.update("update feishu_reviews set message_id=? where ref=? and state='OPEN' and (message_id is null or message_id=?)",
            message,ref,message)!=1)throw new IOException();
        return true;
    }

    // A callback gets three seconds. Do not wait behind a running approval, or do any cloud work here.
    boolean accept(String appId,String tenant,String actor,String message,String event,String ref,String decision,String reason){
        if(!enabled||!("approve".equals(decision)||"reject".equals(decision))||ref==null||event==null||event.isBlank()
            ||event.length()>128||actor==null||actor.isBlank()||message==null||message.isBlank())return false;
        var app=client.settings().orElse(null);
        if(app==null||!app.appId().equals(appId)||!app.tenantKey().equals(tenant))return false;
        String note="reject".equals(decision)?Objects.toString(reason,"").strip():"";
        if(note.length()>400||note.indexOf(0)>=0)return false;
        try{
            return Boolean.TRUE.equals(tx.execute(t->{
                var valid=db.queryForList("select c.ref "+BOUND+
                    " and c.state='OPEN' and f.open_id=? and c.message_id=? for update nowait",
                    String.class,ref,site,appId,tenant,actor,message);
                return valid.size()==1&&db.update("""
                    update feishu_reviews set event_id=?,action_name=?,reason=?,state='QUEUED',clicked_at=utc_timestamp(6)
                    where ref=? and state='OPEN'
                    """,event,decision,note,ref)==1;
            }));
        }catch(DuplicateKeyException duplicate){return false;}
    }

    @Scheduled(initialDelay=6000,fixedDelay=2000)
    void process(){
        if(!enabled)return;
        var app=client.settings().orElse(null);
        if(app==null)return;
        // Running rows are never re-issued after a crash. A partial cloud write needs human reconciliation.
        var pending=db.queryForList("""
            select ref from feishu_reviews where state='QUEUED'
              or (state='RUNNING' and clicked_at<utc_timestamp(6)-interval 15 minute)
            order by clicked_at limit 4
            """,String.class);
        for(String ref:pending){
            if(db.update("update feishu_reviews set state='RUNNING' where ref=? and state='QUEUED'",ref)!=1){
                finishFailure(ref,false);
                continue;
            }
            try{
                tx.executeWithoutResult(t->execute(ref,app));
            }catch(RuntimeException ex){
                boolean changed=ex instanceof Ledger.Problem p&&(p.status==403||p.status==409);
                LoggerFactory.getLogger(FeishuActions.class).warn("飞书权限审批未提交，类别 {}",ex.getClass().getSimpleName());
                finishFailure(ref,changed);
            }
        }
        updateCards(app);
    }

    private record Decision(int version,String action,String reason,String family,String data,long approval,String applicant){}
    private void execute(String ref,FeishuClient.Settings app){
        ledger.lockCloud();
        var rows=db.query("select c.sent_version,c.action_name,c.reason,j.family,j.data,c.approval_id,person.display_name "+BOUND+
            " and c.state='RUNNING' for update",(r,n)->new Decision(r.getInt(1),r.getString(2),r.getString(3),
                r.getString(4),r.getString(5),r.getLong(6),r.getString(7)),ref,site,app.appId(),app.tenantKey());
        Ledger.current(rows.size()==1);
        var p=rows.getFirst();
        boolean approve="approve".equals(p.action());
        var row=ledger.parse(p.data());
        Ledger.current(FeishuCard.actionable(p.applicant(),p.family(),row));
        try{ledger.reviewFromCard(p.family(),row,p.version(),UUID.fromString(ref),approve,p.reason());}
        catch(RuntimeException e){throw e;}
        catch(Exception e){throw new IllegalStateException(e);}
        Ledger.current(db.update("""
            update feishu_reviews c join approvals a on c.approval_id=a.id
            set c.state='DONE',c.finished_at=utc_timestamp(6),c.reason=null
            where c.ref=? and c.state='RUNNING' and a.id=? and a.reviewer_id=c.reviewer_id and a.decision=?
            """,ref,p.approval(),approve?"APPROVED":"REJECTED")==1);
    }

    private void finishFailure(String ref,boolean changed){
        tx.executeWithoutResult(t->{
            boolean stale=changed&&db.queryForObject("""
                select count(*) from execution_log e join feishu_reviews c on e.request_ref=cast(c.request_id as char)
                where c.ref=? and e.state in ('进行中','需核对') and e.started>=c.clicked_at
                """,Integer.class,ref)==0;
            if(db.update("""
                update feishu_reviews set state=?,finished_at=utc_timestamp(6),reason=null where ref=? and state='RUNNING'
                """,stale?"STALE":"FAILED",ref)!=1)return;
            if(!stale)db.query("""
                select a.applicant_id,c.request_id
                from feishu_reviews c join approvals a on a.id=c.approval_id
                join feishu_outbox sent on sent.approval_id=a.id and sent.member_id=a.applicant_id and sent.phase='SUBMITTED'
                where c.ref=? and c.action_name='approve' and a.decision='PENDING'
                """,(org.springframework.jdbc.core.RowCallbackHandler)r->
                    FeishuNotifications.enqueue(db,FeishuNotifications.Topic.PROVISION_FAILED,r.getLong(1),r.getInt(2)),ref);
        });
    }

    private record Result(String ref,String message,int request,String status){}
    private void updateCards(FeishuClient.Settings app){
        var results=db.query("""
            select c.ref,c.message_id,c.request_id,case a.decision
                when 'APPROVED' then '已通过' when 'REJECTED' then '已驳回' when 'WITHDRAWN' then '已撤回'
                else case c.state when 'FAILED' then '下发异常，请在工作台核对'
                    when 'STALE' then '申请已变化，请在工作台核对' else '卡片已过期，请在工作台核对' end end
            from feishu_reviews c join approvals a on a.id=c.approval_id
            join feishu_outbox o on o.id=c.outbox_id join feishu_bindings f on f.member_id=o.member_id
            where c.site=? and f.app_id=? and f.tenant_key=? and c.updated_card=0 and c.message_id is not null
              and c.patch_after<=utc_timestamp(6) and c.patch_attempts<5
              and (c.state in ('DONE','FAILED','STALE') or a.decision<>'PENDING' or c.created_at<=utc_timestamp(6)-interval 14 day)
            order by c.patch_after limit 10
            """,(r,n)->new Result(r.getString(1),r.getString(2),r.getInt(3),r.getString(4)),site,app.appId(),app.tenantKey());
        for(var r:results){
            if(db.update("""
                update feishu_reviews set patch_attempts=patch_attempts+1,patch_after=utc_timestamp(6)+interval 60 second
                where ref=? and updated_card=0 and patch_after<=utc_timestamp(6)
                """,r.ref())!=1)continue;
            try{
                client.updateCard(app,r.message(),FeishuCard.result(json,site,r.request(),r.status(),origin));
                db.update("update feishu_reviews set updated_card=1 where ref=?",r.ref());
            }catch(InterruptedException e){Thread.currentThread().interrupt();return;}
            catch(IOException e){LoggerFactory.getLogger(FeishuActions.class).warn("飞书审批卡片更新失败，稍后重试");}
        }
    }
}

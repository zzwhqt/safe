package safe;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
final class FeishuNotifications {
    private final JdbcTemplate db;
    private final FeishuClient client;
    private final String origin;
    private final boolean enabled,corporate;
    private final FeishuActions cards;
    private final FeishuListener listener;

    FeishuNotifications(JdbcTemplate db,FeishuClient client,TestRam env,
                       @Value("${safe.public-origin:}") String origin,
                       @Value("${safe.feishu.notifications:false}") boolean enabled,
                       FeishuActions cards,FeishuListener listener){
        this.db=db;
        this.client=client;
        this.origin=origin;
        this.corporate=env.corporate;
        this.enabled=enabled;
        this.cards=cards;
        this.listener=listener;
    }
    boolean enabled(){return enabled;}

    @Scheduled(initialDelay=5000,fixedDelay=5000)
    void dispatch(){
        if(!enabled)return;
        var ids=db.queryForList("""
            select id from feishu_outbox where state='PENDING' and next_at<=utc_timestamp(6)
            order by next_at,id limit 12""",Long.class);
        var notices=db.queryForList("""
            select id from feishu_notices where state='PENDING' and next_at<=utc_timestamp(6)
            order by next_at,id limit 12""",Long.class);
        if(ids.isEmpty()&&notices.isEmpty())return;
        var app=client.settings();
        if(app.isEmpty())return;
        for(long id:ids){
            if(Thread.currentThread().isInterrupted())return;
            // Serialize the final binding check and send with local unbind. No SQL lock during HTTP.
            synchronized(client){send(id,app.get());}
        }
        for(long id:notices){
            if(Thread.currentThread().isInterrupted())return;
            synchronized(client){sendNotice(id,app.get());}
        }
    }

    private record Message(String recipient,String kind,String ref,String phase,int attempts){}
    private void send(long id,FeishuClient.Settings app){
        // Reserve before sending. A crash releases the reservation after a minute.
        if(db.update("""
            update feishu_outbox set next_at=utc_timestamp(6)+interval 60 second, attempts=attempts+1
            where id=? and state='PENDING' and next_at<=utc_timestamp(6)""",id)!=1)return;
        var rows=db.query("""
            select f.open_id,a.kind,if(a.kind in ('DELIVERY','EXTENSION'),d.batch_code,concat('#',a.request_id)),
                   o.phase,o.attempts
            from feishu_outbox o join approvals a on a.id=o.approval_id
            join feishu_bindings f on f.member_id=o.member_id join members m on m.id=o.member_id
            left join deliveries d on d.id=a.delivery_id
            where o.id=? and m.enabled=1 and f.app_id=? and f.tenant_key=?
              and o.created_at>utc_timestamp(6)-interval 50 minute and o.attempts<=5
              and ((o.phase='REVIEW' and a.decision='PENDING'
                   and m.login=if(a.kind in ('DELIVERY','EXTENSION'),'ceo','cto')
                   and exists(select 1 from member_roles r where r.member_id=m.id and r.role_code=upper(m.login)))
                or (m.id=a.applicant_id and ((o.phase='SUBMITTED' and
                    (a.decision='PENDING' or (o.attempts=1 and a.decision in ('APPROVED','REJECTED'))))
                    or cast(o.phase as char)=cast(a.decision as char))))
            """,(r,n)->new Message(r.getString(1),r.getString(2),r.getString(3),r.getString(4),r.getInt(5)),
            id,app.appId(),app.tenantKey());
        if(rows.isEmpty()){finish(id,"SKIPPED");return;}
        Message m=rows.getFirst();
        if(m.ref()==null||!m.ref().matches("(?:REQ-|#)[0-9]+")){finish(id,"SKIPPED");return;}
        String type=switch(m.kind()){
            case "DELIVERY" -> "交付申请";
            case "EXTENSION" -> "交付 AK 延期";
            default -> "权限申请";
        };
        String state=switch(m.phase()){
            case "REVIEW" -> "待你审批";
            case "SUBMITTED" -> "已提交";
            case "APPROVED" -> "已通过";
            case "REJECTED" -> "已驳回";
            default -> throw new IllegalStateException();
        };
        String site=corporate?"生产":"测试";
        String text="【"+site+"工作台】"+type+" "+m.ref()+" "+state+"\n"+origin+"/apple/";
        String uuid=UUID.nameUUIDFromBytes((origin+"/feishu/"+id).getBytes(StandardCharsets.UTF_8)).toString();
        try{
            boolean card=m.phase().equals("REVIEW")&&!m.kind().equals("DELIVERY")&&!m.kind().equals("EXTENSION")
                &&listener.ready()&&cards.send(id,app,m.recipient(),uuid);
            if(!card)client.sendMessage(app,m.recipient(),uuid,text);
            finish(id,"SENT");
        }catch(InterruptedException e){
            Thread.currentThread().interrupt();
        }catch(IOException|IllegalArgumentException e){
            if(m.attempts()>=5)finish(id,"FAILED");
            LoggerFactory.getLogger(FeishuNotifications.class).warn("飞书消息 {} 第 {} 次投递失败",id,m.attempts());
        }
    }
    private void finish(long id,String state){
        db.update("update feishu_outbox set state=? where id=?",state,id);
    }

    // New business events provide a topic, an internal member ID and a business reference, never arbitrary message content.
    enum Topic {
        PROVISION_FAILED("权限申请 #%d 下发异常，请联系 CTO 核对");
        final String template;
        Topic(String template){this.template=template;}
    }
    static void enqueue(JdbcTemplate db,Topic topic,long member,long source){
        if(member<=0||source<=0)throw new IllegalArgumentException();
        db.update("""
            insert into feishu_notices(member_id,topic,source_id,created_at,next_at)
            select member_id,?,?,utc_timestamp(6),utc_timestamp(6) from feishu_bindings where member_id=?
            on duplicate key update source_id=source_id
            """,topic.name(),source,member);
    }

    private void sendNotice(long id,FeishuClient.Settings app){
        if(db.update("""
            update feishu_notices set attempts=attempts+1,next_at=utc_timestamp(6)+interval 60 second
            where id=? and state='PENDING' and next_at<=utc_timestamp(6)
            """,id)!=1)return;
        record Notice(String recipient,String topic,long ref,int attempts){}
        var rows=db.query("""
            select f.open_id,n.topic,n.source_id,n.attempts from feishu_notices n
            join feishu_bindings f on f.member_id=n.member_id join members m on m.id=f.member_id
            where n.id=? and f.app_id=? and f.tenant_key=? and m.enabled=1 and n.attempts<=5
              and n.created_at>utc_timestamp(6)-interval 50 minute
              and (n.topic<>'PROVISION_FAILED' or exists(select 1 from approvals a
                 where a.request_id=n.source_id and a.applicant_id=m.id and a.decision='PENDING'))
            """,(r,k)->new Notice(r.getString(1),r.getString(2),r.getLong(3),r.getInt(4)),id,app.appId(),app.tenantKey());
        String state="SKIPPED";
        if(rows.size()==1){
            Notice n=rows.getFirst();
            try{
                String text="【"+(corporate?"生产":"测试")+"工作台】"+Topic.valueOf(n.topic()).template.formatted(n.ref())+"\n"+origin+"/apple/";
                String uuid=UUID.nameUUIDFromBytes((origin+"/notice/"+id).getBytes(StandardCharsets.UTF_8)).toString();
                client.sendMessage(app,n.recipient(),uuid,text);
                state="SENT";
            }catch(InterruptedException e){Thread.currentThread().interrupt();return;}
            catch(IllegalArgumentException e){state="FAILED";}
            catch(IOException e){if(n.attempts()<5)return;state="FAILED";}
        }
        db.update("update feishu_notices set state=? where id=?",state,id);
    }
}

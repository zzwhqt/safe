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

    FeishuNotifications(JdbcTemplate db,FeishuClient client,TestRam env,
                       @Value("${safe.public-origin:}") String origin,
                       @Value("${safe.feishu.notifications:false}") boolean enabled){
        this.db=db;
        this.client=client;
        this.origin=origin;
        this.corporate=env.corporate;
        this.enabled=enabled;
    }
    boolean enabled(){return enabled;}

    @Scheduled(initialDelay=5000,fixedDelay=5000)
    void dispatch(){
        if(!enabled)return;
        var ids=db.queryForList("""
            select id from feishu_outbox where state='PENDING' and next_at<=utc_timestamp(6)
            order by next_at,id limit 12""",Long.class);
        if(ids.isEmpty())return;
        var app=client.settings();
        if(app.isEmpty())return;
        for(long id:ids){
            if(Thread.currentThread().isInterrupted())return;
            // Serialize the final binding check and send with local unbind. No SQL lock during HTTP.
            synchronized(client){send(id,app.get());}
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
            client.sendMessage(app,m.recipient(),uuid,text);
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
}

package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.*;
import java.util.*;
import static safe.Ledger.*;

final class LiveProjects {
    static long member(Ledger l,String login){
        Long id=l.db.queryForObject("SELECT MAX(id) FROM members WHERE login=?",Long.class,login);
        if(id==null)throw new Problem(409,"成员档案缺失，请联系 CTO 核对后再提交");
        return id;
    }
    static String lookup(Map<String,String> data,String value){
        var matches=data.entrySet().stream().filter(e->value.startsWith(e.getValue()+" · ")||value.equals(e.getValue()))
            .map(Map.Entry::getKey).toList();
        if(matches.size()!=1)throw new Problem(409,"历史成员身份无法唯一核实，请联系 CTO 核对");
        return matches.getFirst();
    }
    static String identity(JsonNode row,String key,Map<String,String> legacy,String field){
        return row.hasNonNull(key)?row.path(key).asText():lookup(legacy,row.path(field).asText());
    }
    static LocalDateTime utc(long ms){
        return LocalDateTime.ofInstant(Instant.ofEpochMilli(ms),ZoneOffset.UTC);
    }
    static void create(Ledger l,String id,String owner,ObjectNode project){
        JsonNode s=project.get("spec");
        l.db.update("insert into projects(public_id,title,description,owner_id,target_bytes,deadline,spec) values(?,?,?,?,?,?,?)",
            id,s.get("name").asText(),s.get("customer").asText(),member(l,owner),s.get("targetBytes").asLong(),
            utc(Instant.parse(s.get("deadline").asText()).toEpochMilli()),project.toString());
        for(var login:strings(s.get("memberIds")))
            l.db.update("insert into project_members select id,? from projects where public_id=?",member(l,login),id);
    }
    static void save(Ledger l,String id,ObjectNode p,String actor,String owner){
        long project=l.db.queryForObject("select id from projects where public_id=?",Long.class,id);
        boolean active=false,approved=false;
        var previous=l.parse(l.db.queryForObject("select spec from projects where id=?",String.class,project));
        var unchanged=new HashMap<String,JsonNode>();
        for(var old:previous.path("deliveries"))unchanged.put(old.path("batch").asText(),old);
        for(JsonNode b:p.path("deliveries")){
            String state=switch(b.path("status").asText()){
                case "待审批" -> "PENDING"; case "传输中" -> "ACTIVE"; case "已停止" -> "STOPPED";
                case "已完成" -> "COMPLETED"; case "已拒绝" -> "REJECTED"; case "已撤回" -> "WITHDRAWN";
                default -> throw new Problem(422,"未知交付状态");
            };
            active|=state.equals("ACTIVE");
            approved|=b.path("everApproved").asBoolean();
            String code=b.get("batch").asText();
            if(b.equals(unchanged.get(code)))continue;
            long applicant=member(l,identity(b,"requesterId",LOGIN,"requesterAccount"));
            long sender=member(l,identity(b,"senderId",NAMES,"sender"));
            JsonNode manifest=b.get("sourceManifest"),finish=b.path("completion");
            boolean hoursOnly=Pipeline.bound(b)&&manifest.path("hoursOnly").asBoolean();
            long bytes=hoursOnly?0:manifest.get("bytes").asLong();
            int rev=b.path("revision").asInt();
            boolean completed=state.equals("COMPLETED");
            l.db.update("""
                INSERT INTO deliveries(batch_code,project_id,title,applicant_id,sender_id,planned_at,deadline,target_bytes,hours_only,revision,state,
                  completed_by,completed_at,final_sent_bytes,final_target_bytes,early_reason)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) AS incoming ON DUPLICATE KEY UPDATE
                  title=incoming.title,sender_id=incoming.sender_id,planned_at=incoming.planned_at,deadline=incoming.deadline,
                  state=incoming.state,revision=incoming.revision,target_bytes=incoming.target_bytes,hours_only=incoming.hours_only,
                  completed_by=incoming.completed_by,completed_at=incoming.completed_at,final_sent_bytes=incoming.final_sent_bytes,
                  final_target_bytes=incoming.final_target_bytes,early_reason=incoming.early_reason,last_event_at=UTC_TIMESTAMP(6)
                """,code,project,b.get("title").asText(),applicant,sender,utc(Delivery.stamp(b.get("plannedAt").asText())),
                utc(Delivery.stamp(b.get("due").asText())),bytes,hoursOnly,rev,state,
                completed?member(l,identity(finish,"actorId",NAMES,"actor")):null,completed?utc(finish.get("at").asLong()):null,
                completed?finish.at("/metrics/sentBytes").asLong():null,completed?bytes:null,finish.path("reason").asText(null));
            long did=l.db.queryForObject("select id from deliveries where batch_code=? and project_id=?",Long.class,code,project);
            if(l.db.queryForObject("select count(*) from delivery_versions where delivery_id=? and revision=?",Integer.class,did,rev)==0){
                l.db.update("""
                    update approvals set decision='WITHDRAWN',reason='新版本替代，原审批已失效',decided_at=utc_timestamp(6)
                    where delivery_id=? and kind='DELIVERY' and revision<? and decision='PENDING'
                    """,did,rev);
                l.db.update("insert into delivery_versions(delivery_id,revision,editor_id,form_snapshot,oss_prefixes,destinations) values(?,?,?,?,?,?)",
                    did,rev,member(l,actor),b.toString(),l.mapper.valueToTree(b.get("readSource").asText().split("\\R")).toString(),
                    l.mapper.valueToTree(b.get("target").asText().lines().toList()).toString());
                if(Pipeline.bound(b)){
                    for(var part:manifest.get("batches")){
                        String ref="pipeline:"+part.get("id").asLong();
                        l.db.update("insert into delivery_batches values(?,?,?,?,?,?)",did,rev,ref,
                            hoursOnly?0:part.get("bytes").asLong(),Math.round(part.path("packagedSeconds").asDouble()),ref);
                    }
                }else l.db.update("insert into delivery_batches values(?,?,?,?,?,?)",did,rev,manifest.get("id").asText(),bytes,
                    manifest.get("hours").asLong()*3600,manifest.get("key").asText());
                l.db.update("insert into approvals(kind,applicant_id,delivery_id,revision,requested,request_key) values('DELIVERY',?,?,?,?,?)",
                    applicant,did,rev,b.toString(),code+"-"+rev);
            }
            if(!state.equals("PENDING")){
                String decision=state.equals("WITHDRAWN")?"WITHDRAWN":state.equals("REJECTED")?"REJECTED":"APPROVED";
                l.db.update("""
                    update approvals set decision=?,reviewer_id=?,approved_snapshot=?,reason=?,decided_at=utc_timestamp(6)
                    where kind='DELIVERY' and delivery_id=? and revision=? and decision='PENDING'
                    """,decision,decision.equals("WITHDRAWN")?null:member(l,actor),decision.equals("APPROVED")?b.toString():null,
                    b.path("rejectionReason").asText(null),did,rev);
            }
            if(b.path("everApproved").asBoolean()){
                if(!b.has("groupRoot"))l.db.update("insert into permission_projects(name,delivery_id) values(?,?) on duplicate key update archived_at=?",
                    b.get("title").asText(),did,completed||state.equals("STOPPED")?utc(System.currentTimeMillis()):null);
                long scope=l.db.queryForObject("select id from permission_projects where delivery_id=?",Long.class,did);
                l.db.update("update approvals set scope_id=? where delivery_id=? and decision='APPROVED'",scope,did);
                if(!b.has("groupRoot"))for(long person:new long[]{member(l,owner),sender})
                    l.db.update("insert into permission_members values(?,?,?) on duplicate key update is_owner=is_owner",scope,person,person==member(l,owner));
                if(b.has("roleId")){
                    l.db.update("update approvals set scope_id=?,delivery_id=?,revision=? where request_id=? and kind='ROLE'",
                        scope,did,rev,b.get("roleId").asInt());
                }
                int sequence=0;
                for(var extension:b.path("akExtensions")){
                    String request=code+"-ext-"+(++sequence);
                    if(l.db.queryForObject("select count(*) from approvals where kind='EXTENSION' and request_key=?",Integer.class,request)==0)
                        l.db.update("insert into approvals(kind,scope_id,delivery_id,revision,applicant_id,requested,request_key) values('EXTENSION',?,?,?,?,?,?)",
                            scope,did,rev,member(l,identity(extension,"actorId",NAMES,"actor")),extension.toString(),request);
                    String decision=switch(extension.path("status").asText()){
                        case "已批准" -> "APPROVED"; case "已拒绝" -> "REJECTED"; case "已失效","已撤回" -> "WITHDRAWN"; default -> "PENDING";
                    };
                    if(!decision.equals("PENDING"))
                        l.db.update("""
                            update approvals set decision=?,reviewer_id=?,approved_snapshot=?,reason=?,decided_at=utc_timestamp(6)
                            where kind='EXTENSION' and request_key=? and decision='PENDING'
                            """,decision,decision.equals("WITHDRAWN")?null:member(l,"ceo"),
                            decision.equals("APPROVED")?extension.toString():null,extension.path("decisionNote").asText(null),request);
                }
            }
        }
        boolean done=p.has("completion");
        String state=done?"COMPLETED":active?"ACTIVE":approved?"STOPPED":"WAITING";
        l.db.update("""
            update projects set spec=?,version=version+1,state=?,completed_by=?,completed_at=?,deleted_at=?,last_event_at=utc_timestamp(6)
            where id=?
            """,p.toString(),state,done?member(l,identity(p.path("completion"),"actorId",NAMES,"actor")):null,done?utc(p.at("/completion/at").asLong()):null,
            p.has("deletedAt")?utc(p.get("deletedAt").asLong()):null,project);
    }
}

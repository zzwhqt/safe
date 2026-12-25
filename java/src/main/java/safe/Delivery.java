package safe;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import java.time.*;
import java.util.*;
import static safe.Ledger.*;

final class Delivery {
    final Ledger l;
    final String user,actor,op;
    final ObjectNode d;
    final long now=System.currentTimeMillis();
    final boolean cto,ceo;
    Delivery(Ledger l,String user,ObjectNode data){
        this.l=l;this.user=user;d=data;op=text(d,"op",48);
        actor=NAMES.get(user)+" · "+LOGIN.get(user);
        cto=user.equals("cto");ceo=user.equals("ceo");
    }
    static void init(org.springframework.jdbc.core.JdbcTemplate db){
        db.execute("create table if not exists preferences(actor text primary key,data text)");
    }
    static ObjectNode prefs(Ledger l,String id){
        return l.db.query("select data from preferences where actor=?", (r,i)->l.parse(r.getString(1)),id)
            .stream().findFirst().orElseGet(l.mapper::createObjectNode);
    }
    ObjectNode preferences(){
        ObjectNode p=prefs(l,user);
        if(op.equals("notices")){
            for(String k:List.of("read","deleted")){
                var list=d.path(k);check(list.isArray()&&list.size()<=5000);
                for(var id:list)check(id.isTextual()&&id.asText().length()<=400);
                var merged=new LinkedHashSet<String>();
                p.path(k).forEach(i->merged.add(i.asText()));
                list.forEach(i->merged.add(i.asText()));
                if(merged.size()>5000)throw new Problem(422,"通知标记已达到上限，请联系管理员");
                p.set(k,l.mapper.valueToTree(merged));
            }
        }else{
            allow(cto);
            if(l.test.corporate)throw new Problem(409,"公司环境不支持演示告警操作");
            if(op.equals("rule")){
                double limit=d.path("limit").asDouble();
                check(limit>0&&Double.isFinite(limit));
                p.withArray("rules").addObject().put("name",text(d,"name",100)).put("limit",limit)
                    .put("owner",text(d,"owner",100)).put("channel",text(d,"channel",20));
            }else{
                String period=text(d,"period",12);
                check(Set.of("today","yesterday").contains(period));
                ObjectNode i=p.withObject("/investigations").withObject("/"+period);
                String label,note;
                if(op.equals("assign")){
                    current(!i.has("status"));label="CTO 分派调查";note="负责人 周明";i.put("status","核查中");
                }else{
                    current(i.has("status"));label="CTO 记录核查结论";
                    String conclusion=text(d,"conclusion",80);
                    check(Set.of("归属未知，继续调查","采集延迟或统计口径差异","疑似非预期外传，升级调查","已找到归属，待修正记录").contains(conclusion));
                    note=text(d,"note",300);
                    i.putObject("finding").put("note",note).put("conclusion",conclusion).put("reference",d.path("reference").asText()).put("when",time());
                    i.put("status",conclusion.startsWith("疑似")?"已升级":conclusion.startsWith("归属未知")?"核查中":"已记录结论");
                }
                i.withArray("entries").addObject().put("label",label).put("note",note).put("when",time());
            }
        }
        l.db.update("replace into preferences values(?,?)",user,p.toString());
        return p.put("id",user);
    }
    private static String hoursLabel(JsonNode hours){
        return hours.isNumber()?String.format(Locale.ROOT,"%.2f 小时",hours.asDouble()):"暂未回传";
    }
    static long stamp(String date){
        try{return LocalDateTime.parse(date).atZone(ZONE).toInstant().toEpochMilli();}
        catch(Exception ex){throw new Problem(422,"日期格式错误");}
    }
    ObjectNode event(ObjectNode b,String label,String note){
        return l.mapper.createObjectNode().put("actorId",user).put("actor",actor).put("at",now).put("source","服务器时间")
            .put("sequence",l.version()+1).put("title",b.path("title").asText()).put("label",label)
            .put("binding",Pipeline.bound(b)?b.at("/sourceManifest/name").asText():b.at("/sourceManifest/key").asText())
            .put("subject",b.path("batch").asText()).put("note",note);
    }
    String scope(String key,boolean read){
        if(!read&&(!d.has(key)||d.path(key).isTextual()&&d.path(key).asText().isBlank()))return "";
        Set<String> addresses=new LinkedHashSet<>();
        for(String address:text(d,key,4096).split("\\R")){
            address=address.strip();
            if(address.isEmpty())continue;
            if(read)check(!address.contains("${")&&address.indexOf("//",6)<0);
            check(address.matches("(oss|cos)://[a-z0-9][a-z0-9-]{1,61}[a-z0-9]/[^\\s*?%#\\\\<>]*"));
            String[] parts=address.substring(6).split("/");
            check(read?address.startsWith("oss:"):parts.length>1&&(!address.startsWith("cos:")||parts[0].matches(".+-[0-9]+")));
            for(String part:parts)check(!Set.of("",".","..").contains(part));
            addresses.add(address.replaceAll("/+$","")+"/");
        }
        check(!addresses.isEmpty());return String.join("\n",addresses);
    }
    String senderId(List<String> participants,String name){
        var ids=participants.stream().distinct().filter(x->name.equals(NAMES.get(x))).toList();
        String id=d.path("senderId").asText("");
        if(!id.isBlank()){allow(ids.contains(id));return id;}
        if(ids.size()!=1)throw new Problem(409,"无法唯一确认传输负责人，请重新选择");
        return ids.getFirst();
    }
    void requireBinding(JsonNode batch){
        if(l.test.corporate&&!Pipeline.bound(batch))throw new Problem(409,"请重新绑定真实 Pipeline 批次后再授权");
    }
    boolean manifest(ObjectNode b,ArrayNode rows,String pid,JsonNode spec,String proof){
        String base="OPS-"+pid.toUpperCase(Locale.ROOT),key=text(d,"manifest",160);
        boolean sample=key.equals("SHARED-SAMPLE-02@v1"),old=key.equals(base+"-PKG-01@v1");
        boolean real=d.has("pipeline");
        if(l.test.corporate&&!real)throw new Problem(409,"请绑定真实 Pipeline 批次");
        check(real||sample||old||key.equals(base+"-PKG-01@v2"));
        var source=real?l.pipeline.manifest(d.path("pipeline")):l.mapper.createObjectNode()
            .put("source","simulation").put("id",key.split("@")[0]).put("key",key).put("projectKey",base).put("version",key.split("@")[1])
            .put("name",sample?"验收样本包":"正式交付包").put("bytes",sample?12900000000L:old?238400000000L:245600000000L)
            .put("hours",sample?60:old?960:1000).put("total",sample?60:old?1200:1240);
        if(!key.equals(source.get("key").asText()))throw new Problem(409,"批次已变化，请重新加载并核对");
        boolean exception=stamp(b.get("due").asText())>Instant.parse(spec.get("deadline").asText()).toEpochMilli();
        for(var item:rows)if(item!=b&&Pipeline.overlaps(item.path("sourceManifest"),source))exception=true;
        if(exception)l.recheck(user,proof);
        long bytes=source.path("bytes").asLong();
        int total=source.get("total").asInt();
        check(real||bytes>0);

        String hours=d.path("requestedHours").asText(b.path("requestedHours").asText("cycle"));
        check(Set.of("cycle","completion","1","2","4","8","12").contains(hours));
        String tags=ProjectRoles.deliveryTags(d.path("deliveryTags").asText(b.path("deliveryTags").asText(ProjectRoles.DEFAULT_TAGS)));
        b.put("requestedHours",hours).put("deliveryTags",tags);
        b.set("sourceManifest",source);
        b.put("revision",b.path("revision").asInt()+1).put("target",scope("target",false)).put("readSource",scope("readSource",true))
            .put("ossAccess",DeliveryGroups.SHARED)
            .put("total",total).put("sent",0).put("gb",0).put("failed",0).put("max",bytes/1e9).put("declared",bytes/1e9).put("status","待审批");
        if(real)b.remove(List.of("max","declared","gb"));
        b.remove(List.of("authorization","receipt","stage","rejectionReason","pipelineBytes","pipelineProgress","pipelineHours","totalHours","packagedHours","pipelinePartial"));
        return exception;
    }
    ObjectNode run(String proof,String confirmation){
        if(Set.of("notices","rule","assign","investigation").contains(op))return preferences();
        String pid=text(d,"project",64);
        var p=l.db.query(l.live()?"select m.login,p.spec from projects p join members m on m.id=p.owner_id where p.public_id=? for update":
            "select owner,spec from projects where id=?",(r,i)->l.parse(r.getString(2)).put("ownerId",r.getString(1)),pid)
             .stream().findFirst().orElseThrow(()->new Problem(404,"订单不存在"));
        var spec=p.get("spec");
        var participants=new ArrayList<>(strings(spec.get("memberIds")));
        String owner=p.remove("ownerId").asText();participants.add(owner);
        boolean mine=owner.equals(user)||p.has("ownerIds")&&strings(p.get("ownerIds")).contains(user),member=participants.contains(user);
        allow(member||cto||ceo);current(!p.has("deletedAt")&&!p.has("completion"));
        var rows=p.withArray("deliveries");
        if(op.equals("delete-project")||op.equals("complete-project")){
            allow(mine);
            for(var r:rows)if(op.equals("delete-project"))current(!r.has("everApproved")&&!r.has("authorization")
                    &&r.path("gb").asDouble()==0&&r.path("sent").asLong()==0&&r.path("failed").asLong()==0);
                else current(Set.of("已拒绝","已撤回","已完成").contains(r.get("status").asText()));
            if(op.equals("delete-project")){
                if(l.live())current(l.db.queryForObject("""
                    select count(*) from projects p join deliveries d on d.project_id=p.id
                    where p.public_id=? and (exists(select 1 from approvals a where a.delivery_id=d.id and a.decision='APPROVED')
                      or exists(select 1 from permission_projects s join usage_events u on u.scope_id=s.id
                                where s.delivery_id=d.id and u.byte_count>0))
                    """,Integer.class,pid)==0);
                p.put("deletedAt",now).put("deletedBy",LOGIN.get(user));
            }
            else{
                l.recheck(user,proof);
                p.set("completion",event(l.mapper.createObjectNode().put("title",spec.get("name").asText()),"确认订单完成",
                    Instant.parse(spec.get("deadline").asText()).toEpochMilli()<now?"逾期完成":"验密确认"));
            }
        }else{
            ObjectNode b;
            String label,note="";
            if(op.equals("new-delivery")){
                allow(member);
                String sender=text(d,"sender",50),planned=text(d,"plannedAt",16),due=text(d,"due",16);
                check(participants.stream().anyMatch(x->NAMES.get(x).equals(sender))&&stamp(planned)<=stamp(due));
                b=rows.addObject().put("batch","REQ-"+(l.version()+1)).put("projectId",pid).put("title",text(d,"title",80))
                    .put("requesterId",user).put("senderId",senderId(participants,sender)).put("requester",NAMES.get(user)).put("requesterAccount",LOGIN.get(user)).put("sender",sender)
                    .put("plannedAt",planned).put("due",due).put("createdOn",LocalDate.now(ZONE).toString());
                b.put("instanceTag",InstanceTags.delivery(b.get("batch").asText()));
                label="创建交付申请";note="所属订单 "+spec.get("name").asText();
                if(l.live())b.set("viewers",l.mapper.valueToTree(ProgramKeys.viewers(d,participants)));
                if(manifest(b,rows,pid,spec,proof))note+=" · 重复批次或超期安排已验密确认";
                if(d.hasNonNull("previousBatch")&&!d.path("previousBatch").asText().isBlank()){
                    String prev=text(d,"previousBatch",60);
                    check(rows.valueStream().anyMatch(r->prev.equals(r.path("batch").asText())&&"已拒绝".equals(r.path("status").asText())));
                    note+=" · 重新发起，原申请 "+prev;
                }
            }else{
                String key=text(d,"batch",60);
                b=(ObjectNode)rows.valueStream().filter(r->key.equals(r.path("batch").asText())).findFirst().orElseThrow(()->new Problem(404,"交付不存在"));
                String status=b.get("status").asText(),stage=b.path("stage").asText();
                boolean pending=status.equals("待审批"),active=status.equals("传输中"),sender=user.equals(LiveProjects.identity(b,"senderId",NAMES,"sender"));
                boolean requester=user.equals(LiveProjects.identity(b,"requesterId",LOGIN,"requesterAccount"));
                ObjectNode auth=(ObjectNode)b.get("authorization");
                ObjectNode ext=(ObjectNode)b.withArray("akExtensions").valueStream().filter(r->"待审批".equals(r.path("status").asText())).findFirst().orElse(null);
                switch(op){
                case "reject-delivery","withdraw-application" -> {
                    boolean reject=op.startsWith("reject");allow(reject?ceo:requester||mine);current(pending);
                    note=text(d,"reason",400);label=reject?"拒绝交付申请":"撤回交付申请";
                    b.put("status",reject?"已拒绝":"已撤回");if(reject)b.put("rejectionReason",note);
                }
                case "delivery-approval" -> {
                    allow(ceo);current(pending);
                    requireBinding(b);
                    if(l.live()&&b.has("viewers")){
                        ProgramKeys.viewers(b,participants);
                        if(!b.get("viewers").equals(d.path("viewers")))
                            throw new Problem(409,"请刷新并核对项目 AK 明文可见成员后再批准");
                    }
                    if(!b.path("ossAccess").equals(d.path("ossAccess")))
                        throw new Problem(409,"OSS 授权范围已更新，请刷新后重新核对目录和整桶分片任务列表。");
                    var whole=ProjectRoles.wholeBuckets(b.get("readSource").asText());
                    if(!whole.isEmpty()&&!l.mapper.valueToTree(whole).equals(d.path("wholeBuckets")))
                        throw new Problem(409,"请刷新并核对本次交付的整桶读写范围后再批准。");
                    String mode=text(d,"hours",12);check(Set.of("completion","cycle","1","2","4","8","12").contains(mode));
                    long until=switch(mode){case "completion"->0;case "cycle"->stamp(b.get("due").asText());default->now+Long.parseLong(mode)*3600000;};
                    check(until==0||until>now);
                    b.put("status","传输中").put("everApproved",true);
                    auth=b.putObject("authorization").put("id",(l.live()?"AK-":"DEMO-STS-")+key+"-V"+b.get("revision").asInt()).put("simulated",!l.live()).put("expiryMode",mode);
                    if(l.live()){
                        allow(l.test.confirmation().equals(confirmation));
                        l.recheck(user,proof);
                        DeliveryGroups.prepare(l,p,owner,b);
                    }
                    if(until>0)auth.put("expiresAt",until);else auth.putNull("expiresAt");
                    label="批准交付申请";note=until==0?"确认完成时回收授权":"计划授权至 "+Instant.ofEpochMilli(until).atZone(ZONE).toLocalDateTime();
                }
                case "revise-delivery" -> {
                    boolean retry=status.equals("已撤回");
                    allow(cto||requester);current(pending||retry||status.equals("已停止")&&stage.isEmpty());
                    if(retry){
                        allow(member||cto);
                        String newSender=text(d,"sender",50),planned=text(d,"plannedAt",16),due=text(d,"due",16);
                        check(participants.stream().anyMatch(x->NAMES.get(x).equals(newSender))&&stamp(planned)<=stamp(due));
                        b.put("title",text(d,"title",80)).put("senderId",senderId(participants,newSender)).put("sender",newSender).put("plannedAt",planned).put("due",due);
                    }
                    note=text(d,"reason",120);label="修改并重新提交交付";
                    if(l.live())b.set("viewers",l.mapper.valueToTree(ProgramKeys.viewers(d,participants)));
                    if(manifest(b,rows,pid,spec,proof))note+=" · 重复批次或超期安排已验密确认";
                }
                case "stop-delivery" -> {
                    allow(cto||ceo);current(active);note=text(d,"reason",120);label="撤销授权并请求停传";
                    auth.put("revoked",true);b.put("status","已停止").put("stage","停止确认中");
                }
                case "confirm-stop" -> {
                    allow(sender||cto);current(stage.equals("停止确认中"));b.remove("stage");label="确认停传";
                }
                case "ak-extension-request" -> {
                    requireBinding(b);
                    allow(mine||sender);current(active&&ext==null&&auth.hasNonNull("expiresAt"));
                    int hours=d.path("hours").asInt();check(hours>0&&hours<=8760);
                    String reason=text(d,"reason",500);label="申请 AK 延期";note=hours+" 小时 · "+reason;
                    b.withArray("akExtensions").addObject().put("status","待审批").put("reason",reason).put("actorId",user).put("actor",actor).put("hours",hours).put("createdAt",now)
                        .put("authorizationId",auth.get("id").asText()).put("originalExpiry",auth.get("expiresAt").asLong());
                }
                case "ak-extension-withdraw" -> {
                    current(active&&ext!=null);
                    allow(user.equals(LiveProjects.identity(ext,"actorId",NAMES,"actor")));
                    label="撤回 AK 延期申请";note=text(d,"reason",400);
                    ext.put("status","已撤回").put("decisionNote",note).put("withdrawnAt",now);
                }
                case "ak-extension-review" -> {
                    allow(ceo);current(active&&ext!=null);
                    boolean yes="approve".equals(d.path("decision").asText());check(yes||"reject".equals(d.path("decision").asText()));
                    note=yes?d.path("note").asText():text(d,"note",500);label=yes?"批准 AK 延期":"拒绝 AK 延期";
                    ext.put("status",yes?"已批准":"已拒绝").put("decisionNote",note).put("reviewer",user);
                    if(yes){
                        requireBinding(b);
                        if(l.live()&&DeliveryGroups.shared(b.path("ossAccess").asText())){
                            allow(l.test.confirmation().equals(confirmation));
                            l.recheck(user,proof);
                        }
                        long until=Math.max(now,auth.get("expiresAt").asLong())+ext.get("hours").asLong()*3600000;
                        auth.put("expiresAt",until).put("expiryMode","extended");ext.put("expiresAt",until);note+=" 延期 "+ext.get("hours").asInt()+" 小时";
                    }
                }
                case "progress","finish-batch","reconcile-batch" -> {
                    if(Pipeline.bound(b))throw new Problem(409,"Pipeline 批次由系统同步进度");
                    if(l.test.corporate)throw new Problem(409,"正式环境禁止使用模拟计量");
                    allow(sender||cto);current(active);
                    current(!auth.path("revoked").asBoolean()&&(!auth.hasNonNull("expiresAt")||auth.path("expiresAt").asLong()>now));
                    if(op.equals("reconcile-batch")){
                        current(stage.equals("待对账"));
                        boolean ok=b.path("sent").asInt()==b.get("total").asInt()&&b.get("gb").asDouble()>=b.get("max").asDouble();
                        label=ok?"完成对账":"对账发现差异";
                        b.putObject("receipt").put("files",b.get("sent").asInt()).put("bytes",Math.round(b.get("gb").asDouble()*1e9)).put("by",actor).put("result",label);
                        if(ok)b.put("stage","待确认完成");else b.remove("stage");
                    }else{
                        current(stage.isEmpty()&&(!auth.hasNonNull("expiresAt")||auth.get("expiresAt").asLong()>now));
                        if(op.equals("progress")){
                            double gb=d.path("gb").asDouble(-1);int sent=d.path("sent").asInt(-1);
                            check(gb>=b.get("gb").asDouble()&&gb<=1e6&&sent>=b.get("sent").asInt()&&sent<=b.get("total").asInt());
                            b.put("gb",gb).put("sent",sent);label="登记模拟流量";note=gb+" GB · "+sent+" 个文件";
                        }else{b.put("stage","待对账");label="传输结束";}
                    }
                }
                case "completion" -> {
                    allow(mine||sender);current(auth!=null&&(active||status.equals("已停止")));
                    l.recheck(user,proof);
                    if(Pipeline.bound(b))l.pipeline.attach(b,true);
                    long bytes=b.path("pipelineBytes").asLong(Math.round(b.path("gb").asDouble()*1e9)),target=b.at("/sourceManifest/bytes").asLong();
                    String reason=bytes<target||b.path("pipelinePartial").asBoolean()?text(d,"reason",400):"";
                    String amount=Pipeline.bound(b)?"打包成功 / 批次总时长 "+hoursLabel(b.get("packagedHours"))+" / "+hoursLabel(b.get("totalHours")):
                        b.get("gb")+" / "+b.get("max")+" GB";
                    label="确认交付完成";note=(stamp(b.get("due").asText())<now?"逾期完成 · ":"")+amount+" · "+reason;
                    auth.put("revoked",true);b.put("status","已完成");b.remove("stage");
                    b.set("completion",event(b,label,note).put("reason",reason));
                    var metrics=b.withObject("/completion").putObject("metrics")
                        .put("sentFiles",b.get("sent").asInt()).put("targetFiles",b.get("total").asInt()).put("manifestId",key+" / v"+b.get("revision"));
                    if(target>0)metrics.put("sentBytes",bytes).put("targetBytes",target);
                    if(Pipeline.bound(b)){
                        metrics.set("packagedHours",b.get("packagedHours"));
                        metrics.set("targetHours",b.get("totalHours"));
                    }else{
                        double hours=b.at("/sourceManifest/hours").asDouble();
                        metrics.put("sentHours",hours*(double)bytes/target).put("targetHours",hours);
                    }
                }
                default -> throw new Problem(422,"不支持的操作");
                }
                if(DeliveryGroups.shared(b.path("ossAccess").asText()))
                    DeliveryGroups.delivery(l,b,op,user);
                else new ProjectRoles(l).delivery(b,op,user,proof,confirmation);
                if(ext!=null&&!"传输中".equals(b.path("status").asText()))ext.put("status","已失效");
            }
            if(op.equals("new-delivery")||op.equals("revise-delivery"))
                note+=" · 标签 "+b.get("deliveryTags").asText().replace("\n"," 或 ")+" · 申请有效期 "+switch(b.get("requestedHours").asText()){case "cycle"->"至交付截止";case "completion"->"完成回收";default->b.get("requestedHours").asText()+" 小时";};
            if(op.equals("ak-extension-review")&&b.has("reissuedAt"))note+=" · 已补发 AK，保留原进度";
            b.remove("reissuedAt");
            b.withArray("timeline").add(event(b,label,note));
        }
        if(l.live())LiveProjects.save(l,pid,p,user,owner);
        else l.db.update("update projects set spec=?,version=version+1 where id=?",p.toString(),pid);
        return p.put("id",pid);
    }
}

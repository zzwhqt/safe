package safe;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.security.*;
import java.nio.charset.StandardCharsets;

@RestController
public class Ledger {
    static final Map<String,String> NAMES=new java.util.concurrent.ConcurrentHashMap<>(Map.of("xiaoyang","xiaoyang","lihong","lihong","wang","王熠明","zhao","赵佳俊","zhou","周明","cto","技术负责人","ceo","袁日正"));
    static final Map<String,String> LOGIN=new java.util.concurrent.ConcurrentHashMap<>(Map.of("xiaoyang","xiaoyang","lihong","lihong","wang","zhao.yu","zhao","lin.xiao","zhou","zhou.ming","cto","cto.chenming","ceo","yuan.rizheng"));
    static final List<String> PEOPLE=new java.util.concurrent.CopyOnWriteArrayList<>(List.of("zhao","wang","zhou","xiaoyang","lihong"));
    static final Map<String,Integer> RAM=new java.util.concurrent.ConcurrentHashMap<>(Map.of("ram-lin-xiao",0,"ram-zhao-yu",1,"ram-zhao-yu-delivery",1,"ram-zhou-ming",2,"ram-xiaoyang",3,"ram-lihong",4));
    static final Set<String> POLICIES=Set.of("AdministratorAccess","AliyunOSSFullAccess","AliyunOSSReadOnlyAccess",
            "AliyunECSFullAccess","AliyunECSReadOnlyAccess","TrainingVideoProjectBReadOnly","CustomerDeliveryProjectBWrite");
    static final ZoneId ZONE=ZoneId.of("Asia/Shanghai");
    static final String CTO="cto.chenming";
    final JdbcTemplate db;
    final ObjectMapper mapper;
    final PasswordEncoder encoder;
    final UserDetailsService users;
    final TestRam test;
    volatile CompanyRam company;
    final AccountAlerts accountAlerts=new AccountAlerts(this);
    final SecurityGroupWatch securityGroups=new SecurityGroupWatch();
    final PermissionDescriptions descriptions;
    OssMeter ossMeter=new OssMeter(this,"");
    @org.springframework.beans.factory.annotation.Value("${safe.oss-logstores:}")
    void configureOssMeter(String stores){ossMeter=new OssMeter(this,stores);}
    @org.springframework.beans.factory.annotation.Value("${safe.mysql:false}") boolean mysql;
    boolean usesMySql(){return mysql;}
    boolean live(){return mysql && test.enabled;}
    Ledger(JdbcTemplate db,ObjectMapper mapper,PasswordEncoder encoder,UserDetailsService users,TestRam test){
        this.test=test;
        var model=new FeishuBrief(mapper,test==null?null:test.home);
        descriptions=new PermissionDescriptions(facts->model.summarize(facts,true));
        this.db=db;this.mapper=mapper;this.encoder=encoder;this.users=users;
    }

    synchronized void loadMembers(){
        db.query("select m.login,m.display_name from members m join member_roles r on m.id=r.member_id where role_code='DEVELOPER' order by m.id",
            (org.springframework.jdbc.core.RowCallbackHandler)rs->{
                String login=rs.getString(1);
                NAMES.put(login,rs.getString(2));
                if(PEOPLE.contains(login))return;
                String id="ram-user-"+login;
                LOGIN.put(login,login);
                RAM.put(id,PEOPLE.size());
                TestRam.IDS.add(id);
                PEOPLE.add(login);
            });
    }
    void createMember(ObjectNode input,String proof){
        allow(live());
        recheck("cto",proof);
        fields(input,"login displayName password");
        String login=text(input,"login",32),name=text(input,"displayName",48),pass=input.path("password").asText("");
        TestRam.require(login.matches("[a-z][a-z0-9-]{1,31}")&&!Set.of("constructor","prototype","developer","admin").contains(login),
            "登录名使用 2–32 位小写字母、数字或短横线，以字母开头");
        TestRam.require(name.matches("[\\p{L}0-9 ._-]+"),"显示名称只能包含文字、数字、空格、点、短横线或下划线");
        TestRam.require(input.path("password").isTextual()&&pass.equals(pass.strip())&&pass.indexOf(0)<0&&pass.codePointCount(0,pass.length())>=8&&pass.length()<=128,"初始密码需为 8–128 位，首尾不能有空格");
        TestRam.require(!Set.of("交付服务","张浩","陈琪").contains(name)&&
            db.queryForObject("select count(*) from members where login=? or display_name=?",Integer.class,login,name)==0,"登录名或显示名称已使用");
        db.update("insert into members(login,display_name,password_hash) values(?,?,?)",login,name,SafeApplication.initialPassword(pass));
        db.update("insert into member_roles select id,'DEVELOPER' from members where login=?",login);
        db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            "cto","创建工作台成员",login,Instant.now().toString(),mapper.createObjectNode().put("login",login).put("name",name).toString());
        org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(
            new org.springframework.transaction.support.TransactionSynchronization(){
                public void afterCommit(){loadMembers();}
            });
    }
    static class Problem extends RuntimeException {
        final int status;
        Problem(int status,String msg){super(msg);this.status=status;}
    }
    @ExceptionHandler(org.springframework.dao.DataAccessException.class)
    org.springframework.http.ResponseEntity<?> databaseError(org.springframework.dao.DataAccessException ex){
        String reason="数据保存失败，请刷新核对状态后再试";
        if(ex.getMostSpecificCause() instanceof java.sql.SQLException sql&&"45000".equals(sql.getSQLState())&&sql.getMessage().startsWith("SAFE:"))
            reason=sql.getMessage().substring(5);
        return org.springframework.http.ResponseEntity.status(409).body(Map.of("message",reason));
    }
    @ExceptionHandler(Problem.class)
    org.springframework.http.ResponseEntity<?> error(Problem ex){
        return org.springframework.http.ResponseEntity.status(ex.status).body(Map.of("message",ex.getMessage()));
    }
    static void check(boolean ok){if(!ok)throw new Problem(422,"请核对申请内容、成员与资源范围");}
    static void allow(boolean ok){if(!ok)throw new Problem(403,"当前账号无权进行此操作");}
    static void current(boolean ok){if(!ok)throw new Problem(409,"原记录已变化或有待审变更，请刷新后重试");}
    static String time(){return LocalDateTime.now(ZONE).format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));}
    ObjectNode parse(String s){
        try{return (ObjectNode)mapper.readTree(s);}catch(Exception e){throw new IllegalStateException("invalid record");}
    }
    static String text(JsonNode data,String key,int max){
        String s=data.path(key).asText("").strip();
        check(data.path(key).isTextual()&&!s.isBlank()&&s.length()<=max&&s.indexOf(0)<0);
        return s;
    }
    static void fields(JsonNode n,String keys){
        check(n.isObject());
        var allowed=Set.of(keys.split(" "));
        n.fieldNames().forEachRemaining(k->check(allowed.contains(k)));
    }
    static List<String> strings(JsonNode n){
        check(n.isArray()&&n.size()<=100);
        List<String> ids=new ArrayList<>();
        for(var v:n){check(v.isTextual()&&!ids.contains(v.textValue()));ids.add(v.textValue());}
        return ids;
    }
    static JsonNode rules(JsonNode input,boolean empty){
        check(input.isArray()&&(empty||!input.isEmpty())&&input.size()<=30);
        for(var r:input){
            fields(r,"bucket path effect actions all");
            check(text(r,"bucket",63).matches("[a-z0-9][a-z0-9-]{1,61}[a-z0-9]"));
            check(Set.of("Allow","Deny").contains(text(r,"effect",5)));
            check(r.path("path").isTextual()&&r.path("all").isBoolean());
            check(r.get("bucket").asText().equals(r.get("bucket").asText().strip())&&
                  r.get("effect").asText().equals(r.get("effect").asText().strip()));
            String path=r.get("path").asText();
            check(path.length()<=256&&path.matches("([a-zA-Z0-9_.一-龥-]+/)*")&&
                !("/"+path).contains("/../")&&!("/"+path).contains("/./"));
            check(path.isEmpty()==r.path("all").asBoolean(false));
            List<String> ops=strings(r.path("actions"));
            check(!ops.isEmpty()&&Set.of("GetObject","PutObject","ListObjects","DeleteObject").containsAll(ops));
        }
        return input;
    }
    void bootstrap(){
        if(live())loadMembers();
        if(test.enabled){test.initialize(db);ConsoleLogin.start(this);return;}
        if(db.queryForObject("select count(*) from java_requests",Integer.class)==0){
            String seed="""
             {"id":1,"root":1,"personal":false,"name":"训练视频处理","purpose":"示例项目 · 共享训练视频读取",
              "ids":["ram-zhao-yu","ram-lin-xiao"],"owner":"王熠明","creator":1,"created":"2026-12-01 10:00",
              "at":"2026-12-01 10:30","status":"已批准","by":"cto.chenming","reviewer":"cto.chenming",
              "rules":[{"bucket":"training-video","path":"project-b/","actions":["GetObject","ListObjects"],"effect":"Allow","all":false}]}
             """;
            ObjectNode sample=parse(seed);
            sample.set("final",sample.get("rules"));
            db.update("insert into java_requests values(1,'oss',?)",sample.toString());
        }
    }
    List<ObjectNode> list(String family){
        String sql=live()?"""
            select j.data from java_requests j left join approvals a on a.request_id=j.id
            left join permission_projects p on p.delivery_id is null and (p.id=a.scope_id or (a.id is null and j.family='oss' and p.root_request=j.data->>'$.root'))
            where j.family=? and p.archived_at is null order by j.id desc
            """:"select data from java_requests where family=? order by id desc";
        var rows=db.query(sql,(rs,i)->parse(rs.getString(1)),family);
        if(live()&&(family.equals("oss")||family.equals(SharedKeys.FAMILY)))CloudTeams.overlay(this,rows,family.equals(SharedKeys.FAMILY));
        if(live()&&family.equals("oss"))IdentityRemoval.filterRoster(this,rows);
        if(live()&&family.equals("program")){
            var masks=new HashMap<Integer,String>();
            db.query("""
                select s.request_id,s.state,s.masked from program_secrets s
                where s.state='Deleted' or exists(
                    select 1 from java_events e where e.action='重签 AK'
                    and e.target=concat('key-card/program/',s.request_id)
                    and e.snapshot->>'$.uid'=s.uid and e.snapshot->>'$.newMasked'=replace(s.masked,'*','•'))
                """,rs->{
                masks.put(rs.getInt(1),"Deleted".equals(rs.getString(2))?null:rs.getString(3));
            });
            for(var r:rows){
                int id=r.path("id").asInt();
                if(!masks.containsKey(id))continue;
                if(masks.get(id)==null)r.put("keyState","Deleted");
                else if(!r.path("console").asBoolean())r.put("masked",masks.get(id));
            }
            // Preserve signed-off snapshots. Show the current name only on the original managed identity.
            var names=new HashMap<Integer,String>();
            db.query("""
                select s.request_id,s.username from program_secrets s join java_events e on e.target=s.uid
                where e.action='renameRam' and e.snapshot->>'$.programId'=s.request_id
                  and e.snapshot->>'$.newName'=s.username
                """,rs->{names.put(rs.getInt(1),rs.getString(2));});
            for(var r:rows){
                String name=names.get(r.path("id").asInt());
                if(name==null||r.has("targetKey"))continue;
                r.put("name",name);
                if(r.path("console").asBoolean())r.put("masked",name);
            }
        }
        if(live()&&family.equals(EcsGroups.FAMILY)&&!rows.isEmpty())RamRename.resources(this,rows);
        if(family.equals("oss"))rows.sort(Comparator.comparingLong((ObjectNode r)->
            r.path("decisionOrder").asLong(r.path("submitOrder").asLong())).reversed());
        return rows;
    }
    ObjectNode find(String family,int id){
        return list(family).stream().filter(x->x.path("id").asInt()==id).findFirst()
                .orElseThrow(()->new Problem(404,"申请不存在"));
    }
    int version(){return db.queryForObject("select coalesce(max(seq),0) from java_events",Integer.class);}
    static boolean submittedBy(String family,ObjectNode r,String actor){
        int person=PEOPLE.indexOf(actor);
        if(person<0||r.path("direct").asBoolean()||r.has("sourceRequest")||r.has("deliveryBatch")&&!r.has("previous"))return false;
        if(r.hasNonNull("applicant")&&!r.has("batch"))return actor.equals(r.path("applicant").asText());
        return switch(family){
            case "grants","personal" -> r.path("person").asInt(-1)==person;
            case "oss",SharedKeys.FAMILY -> r.path("creator").asInt(-1)==person;
            case "removeTeam",InstanceTags.FAMILY,Workloads.FAMILY,"program",ProjectRoles.FAMILY,EcsGroups.FAMILY,RamArchive.FAMILY -> !r.has("batch")&&actor.equals(r.path("applicant").asText());
            default -> false;
        };
    }
    List<ObjectNode> applications(String actor){
        List<ObjectNode> out=new ArrayList<>();
        String sql=live()?"""
            select j.family,j.data,p.archived_at from java_requests j left join approvals a on a.request_id=j.id
            left join permission_projects p on p.id=a.scope_id and p.delivery_id is null order by j.id desc
            """:"select family,data,null from java_requests order by id desc";
        db.query(sql,(org.springframework.jdbc.core.RowCallbackHandler)rs->{
            String family=rs.getString(1);
            ObjectNode r=parse(rs.getString(2));
            if(!submittedBy(family,r,actor)||r.path("localOnly").asBoolean()&&"create".equals(r.path("teamOp").asText()))return;
            if(rs.getObject(3)!=null&&!family.equals("removeTeam"))r.put("status","项目已删除");
            r.retain("id","root","name","status","created","at","updated","requestedAt","purpose","content","reason",
                "note","by","withdrawnAt","operation","teamOp","membership","personal","project","target","targetKey",
                "console","masked","account","ramName","title","requestedPolicies","requestedDocument","approvedDocument",
                "tags","revoke","region","instances","requestedNotes","approvedNotes","rules","requested","requestedGuards","ids","owners","priorIds","priorOwners","rosterNames","previous","direct","policy","permissions","before","resourceGroup","principal","requestedRemove","remove");
            out.add(r.put("family",family));
        });
        return out;
    }
    void withdraw(String actor,ObjectNode d){
        fields(d,"family id");
        String family=text(d,"family",32);
        int id=d.path("id").asInt();
        var row=find(family,id);
        allow(submittedBy(family,row,actor));
        current(Set.of("待审批","待 CTO 审批").contains(row.path("status").asText()));
        row.put("status","已撤回").put("withdrawnAt",time()).put("withdrawnBy",LOGIN.get(actor));
        if(ProjectRoles.FAMILY.equals(family))
            row.withArray("history").addObject().put("at",time()).put("actor",LOGIN.get(actor)).put("action","撤回申请").put("status","已撤回");
        db.update("update java_requests set data=? where id=?",row.toString(),id);
        db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,"撤回申请",String.valueOf(id),Instant.now().toString(),row.toString());
    }
    boolean owns(JsonNode row,int person){
        return strings(row.path("ids")).stream().anyMatch(id->Objects.equals(RAM.get(id),person));
    }
    ObjectNode latest(int root){
        return list("oss").stream().filter(x->x.path("root").asInt()==root&&"已批准".equals(x.path("status").asText()))
                .findFirst().orElseThrow(()->new Problem(409,"项目尚未批准"));
    }
    @GetMapping("/api/cto/events")
    List<ObjectNode> ctoEvents(Principal p,@RequestParam(defaultValue="9223372036854775807") long before){
        allow(live()&&"cto".equals(p.getName()));
        return db.query("""
            select e.seq,e.actor,e.action,e.target,e.at,e.snapshot,r.data as prior_data
            from java_events e left join java_requests r on r.family='oss' and r.id=e.snapshot->>'$.previous'
            where e.actor='cto' and e.seq<? order by e.seq desc limit 51
            """,
            (rs,i)->{
                var event=mapper.createObjectNode().put("seq",rs.getLong("seq")).put("actor",rs.getString("actor"))
                    .put("action",rs.getString("action")).put("target",rs.getString("target")).put("at",rs.getString("at"));
                var row=parse(rs.getString("snapshot"));
                if(Set.of(GrantRegistry.ACTION,GrantRegistry.INHERIT).contains(event.path("action").asText()))
                    event.put("target",row.path("account").asText());
                if(KeyCard.DOWNLOAD.equals(event.path("action").asText()))event.put("masked",row.path("masked").asText());
                for(String field:List.of("name","displayName","project","teamOp","ramName","account","applicant","member",
                    "status","purpose","reason","note","operation","direct","console","root","targetKey","membership"))
                    if(row.path(field).isValueNode())event.set(field,row.get(field));
                if(row.path("membership").asBoolean()){
                    for(String field:List.of("ids","owners","priorIds","priorOwners"))if(row.path(field).isArray())event.set(field,row.get(field));
                    String previous=rs.getString("prior_data");
                    if(row.path("rosterNames").isObject())event.set("rosterNames",row.get("rosterNames"));
                    if(previous!=null&&!event.has("priorIds")){
                        var base=parse(previous);
                        if(base.path("root").equals(row.path("root"))){
                            event.set("priorIds",base.path("ids"));
                            if(!event.has("priorOwners")&&base.has("owners"))event.set("priorOwners",base.get("owners"));
                        }
                    }
                }
                return event;
            },before);
    }
    @GetMapping("/api/session")
    Map<String,Object> session(Principal p){
        String id=p.getName();
        return Map.of("id",id,"name",NAMES.get(id),"account",LOGIN.get(id),"role",PEOPLE.contains(id)?"developer":id);
    }
    final Pipeline pipeline=new Pipeline(this);
    @PostMapping("/api/pipeline/batches")
    ObjectNode pipelineBatches(Principal p,@RequestBody ObjectNode input){
        String actor=p.getName(),pid=text(input,"project",64);
        allow(pipeline.enabled()&&(PEOPLE.contains(actor)||"cto".equals(actor)));
        allow(db.queryForObject("""
            select count(*) from projects p join members m on m.id=p.owner_id
            where p.public_id=? and p.deleted_at is null and (m.login=? or ?='cto' or exists
            (select 1 from project_members pm join members x on x.id=pm.member_id where pm.project_id=p.id and x.login=?))
            """,Integer.class,pid,actor,actor,actor)==1);
        return input.has("ids")?pipeline.manifest(input):pipeline.catalog(input.path("refresh").asBoolean());
    }
    @org.springframework.scheduling.annotation.Scheduled(initialDelay=5000,fixedDelay=540000)
    public void warmPipeline(){
        if(!pipeline.enabled())return;
        try{
            pipeline.catalog(true);
            org.slf4j.LoggerFactory.getLogger(Pipeline.class).info("Pipeline 批次预加载完成");
        }catch(Problem e){
            org.slf4j.LoggerFactory.getLogger(Pipeline.class).warn("Pipeline 批次预加载未完成");
        }
    }
    @org.springframework.scheduling.annotation.Scheduled(initialDelay=15000,fixedDelay=60000)
    public void refreshPipeline(){pipeline.sync();}

    @GetMapping("/api/workspace/version")
    Map<String,Object> workspaceVersion(Principal p){
        var result=new HashMap<String,Object>();
        if(live())result.put("descriptionVersion",descriptions.revision);
        result.put("version",version());
        if(live()&&"cto".equals(p.getName())){
            result.put("executionVersion",executionVersion());
            result.put("accountAlerts",accountAlerts.snapshot().status());
            result.put("securityGroups",securityGroups.report().status());
        }
        if(live()&&ossMeter.enabled())result.put("meterVersion",ossMeter.snapshot.version());
        if(pipeline.enabled())result.put("pipelineVersion",pipeline.version);
        return result;
    }
    String executionVersion(){
        return db.queryForObject("select coalesce((select concat(task,':',state,':',json_length(steps)) from execution_log order by started desc,task desc limit 1),'')",String.class);
    }

    private List<ObjectNode> visibleOrders(String id,int person){
        var projects=db.query(live()?"select p.public_id as id,m.login as owner,p.spec,p.version from projects p join members m on m.id=p.owner_id where p.deleted_at is null and (? in ('ceo','cto') or m.login=? or exists(select 1 from project_members pm join members x on x.id=pm.member_id where pm.project_id=p.id and x.login=?)) order by p.id":
            "select id,owner,spec from projects order by "+(mysql?"spec->>'$.createdAt',id":"rowid"),(rs,i)->{
            ObjectNode record=parse(rs.getString("spec"));
            if(live())record.put("orderVersion",rs.getInt("version"));
            return record.put("id",rs.getString("id")).put("ownerId",rs.getString("owner"));
        },live()?new Object[]{id,id,id}:new Object[]{});
        return projects.stream().filter(x->person<0||x.path("ownerId").asText().equals(id)||
                strings(x.path("spec").path("memberIds")).contains(id)).toList();
    }
    @Transactional(readOnly=true)
    @GetMapping("/api/deliveries/{batch}/oss-traffic")
    ObjectNode deliveryTraffic(Principal p,@PathVariable("batch") String batch){
        String actor=p.getName();
        allow(live()&&(PEOPLE.contains(actor)||"cto".equals(actor)||"ceo".equals(actor)));
        for(var order:visibleOrders(actor,PEOPLE.indexOf(actor)))for(var b:order.path("deliveries")){
            if(!batch.equals(b.path("batch").asText()))continue;
            ossMeter.attach(List.of(order),ossMeter.snapshot);
            var reading=b.has("ossMeter")?(ObjectNode)b.get("ossMeter"):mapper.createObjectNode().put("status","未签发项目 AK");
            return reading.put("batch",batch);
        }
        throw new Problem(404,"未找到交付");
    }

    @Transactional(readOnly=true)
    @GetMapping("/api/workspace")
    Map<String,Object> workspace(Principal p){
        String id=p.getName();
        int person=PEOPLE.indexOf(id);
        boolean cto=id.equals("cto");
        var result=new HashMap<String,Object>(session(p));
        if(person>=0)result.put("ramAccountId",TestRam.IDS.get(person));
        if(test.corporate){
            result.put("corporate",true);
            result.put("approver",NAMES.get("ceo"));
        }
        if(p instanceof org.springframework.security.core.Authentication auth &&
                auth.getPrincipal() instanceof SafeApplication.WorkspaceUser signed && signed.marker.startsWith("initial-")){
            result.put("initialPassword",true);
            return result;
        }
        if(person>=0)result.put("myApplications",applications(id));
        if(live())result.put("descriptionVersion",descriptions.revision);
        result.put("version",version());
        if(live()&&cto){
            result.put("executions",ExecutionLog.recent(this));
            result.put("accountAlerts",accountAlerts.snapshot().status());
            result.put("securityGroups",securityGroups.report().status());
            result.put("executionVersion",executionVersion());
        }
        result.put("projectRoles",new ProjectRoles(this).visible(id));
        result.put("prefs",Delivery.prefs(this,id));
        if(test.enabled){
            result.put("sandbox",true);
            result.put("creationReads",InstanceTags.CREATION_READS);
            result.put("viewReads",InstanceTags.VIEW_READS);
            if(cto)result.put("companyAvailable",company!=null);
            result.put("tickets",db.queryForList(live()?"""
                select t.id,t.actor,t.grant_id,t.deadline,e.snapshot->>'$.tagKey' as tagKey,e.snapshot->>'$.tagValue' as tagValue
                from session_tickets t left join java_events e on e.action='sessionIssued' and e.snapshot->>'$.id'=t.id
                where t.used=0 and t.deadline>? and (t.actor=? or ?=1)
                """:"select id,actor,grant_id,deadline from session_tickets where used=0 and deadline>? and (actor=? or ?=1)",
                    Instant.now().getEpochSecond(),id,cto?1:0));
            test.workspaceStatus(result);
            if(person>=0||cto)result.put("targets",test.targets(db).values().stream().map(a->{
                if(!cto&&RAM.get(a.get("id").asText())!=person)a.putArray("policies");
                else if(live())descriptions.attach(a,"uid-"+a.path("uid").asText());
                a.remove("uid");
                return a;
            }).toList());
        }
        if(person>=0||cto){
            var timeline=list("oss");
            // Include only roots whose current approved roster includes the caller.
            var visible=new HashSet<Integer>();
            var seen=new HashSet<Integer>();
            for(var r:timeline){
                int root=r.path("root").asInt();
                if("已批准".equals(r.path("status").asText())&&seen.add(root)&&owns(r,person))visible.add(root);
            }
            var locks=new HashMap<Integer,Set<String>>();
            for(var role:list(ProjectRoles.FAMILY))if(role.has("root")&&ProjectRoles.live(role)&&(!ProjectRoles.expired(role)||role.has("batch")))
                locks.computeIfAbsent(role.get("root").asInt(),k->new HashSet<>()).add(role.get("target").asText());
            var linked=new HashMap<String,Set<String>>();
            for(var r:timeline)if(r.has("deliveryProject"))
                linked.computeIfAbsent(r.get("deliveryProject").asText(),k->new HashSet<>()).addAll(locks.getOrDefault(r.get("root").asInt(),Set.of()));
            for(var r:timeline)if(!r.path("personal").asBoolean()&&"已批准".equals(r.path("status").asText())){
                var ids=r.has("deliveryProject")?linked.get(r.get("deliveryProject").asText()):locks.get(r.get("root").asInt());
                if(ids!=null&&!ids.isEmpty())r.set("lockedIds",mapper.valueToTree(ids));
            }
            if(live()){
                result.put("identityRemovals",list(ProjectIdentityRemoval.FAMILY).stream()
                    .filter(x->cto||id.equals(x.path("applicant").asText()))
                    .map(x->x.retain("id","project","root","name","console","masked","keyCreated","keyState","keys",
                        "kind","ref","created","applicant","status","reason","note","at","by")).toList());
                result.put("removals",db.query("select data from java_requests where family='removeTeam' order by id desc",
                    (rs,i)->parse(rs.getString(1))).stream().filter(x->cto||visible.contains(x.path("root").asInt())).toList());
                var marked=new HashSet<Integer>();
                for(var team:timeline)if(!team.path("personal").asBoolean()&&"已批准".equals(team.path("status").asText())
                    &&marked.add(team.path("root").asInt())&&(cto||visible.contains(team.path("root").asInt())))
                    team.put("emptyTeam",ProjectRemoval.empty(this,team));
            }
            result.put("oss",timeline.stream().filter(r->cto||visible.contains(r.path("root").asInt())||
                   (person==r.path("creator").asInt()&&!seen.contains(r.path("root").asInt()))).toList());
            if(live())result.put("tagRequests",list(InstanceTags.FAMILY).stream()
                .filter(r->cto||visible.contains(r.path("root").asInt())).toList());
            if(live())result.put("workloads",list(Workloads.FAMILY).stream()
                .filter(r->cto||visible.contains(r.path("root").asInt())).toList());
            if(live())result.put("sharedAk",list(SharedKeys.FAMILY).stream()
                .filter(r->cto||visible.contains(r.path("root").asInt())).toList());
            if(live()){
                new RamArchive(this).workspace(result,id,visible);
                result.put("linkedGroups",CloudTeams.linked(this).values().stream()
                    .filter(x->cto||visible.contains(x.path("root").asInt())).toList());
            }
            for(String family:List.of("personal","grants"))
                result.put(family,list(family).stream().filter(r->cto||person==r.path("person").asInt()).map(r->{
                    r.remove("targetUid");return r;
                }).toList());
        }
        var visibleProjects=visibleOrders(id,person);
        if(live()){
            var snapshot=ossMeter.snapshot;
            if(ossMeter.enabled())result.put("meterVersion",snapshot.version());
            ossMeter.attach(visibleProjects,snapshot);
        }
        if(pipeline.enabled()){
            result.put("pipelineVersion",pipeline.version);
            for(var order:visibleProjects)for(var b:order.path("deliveries"))pipeline.attach((ObjectNode)b,false);
        }
        result.put("projects",visibleProjects);
        if(live()&&(cto||person>=0)){
            var directory=Teams.directory(this);
            result.put("teamDirectory",directory);
            result.put("eligible",directory.stream().filter(Teams.Candidate::eligible).map(Teams.Candidate::id).toList());
            var groups=new LinkedHashMap<Integer,ObjectNode>();
            var directoryRows=list("oss");
            for(var g:directoryRows)if(!g.path("personal").asBoolean()&&"已批准".equals(g.path("status").asText())){
                int root=g.get("root").asInt();
                if(!cto&&g.path("owners").isArray()&&g.path("owners").isEmpty())continue;
                groups.putIfAbsent(root,mapper.createObjectNode().put("root",root).put("base",g.get("id").asInt()).put("name",g.get("name").asText()));
            }
            for(var x:directoryRows)if("待审批".equals(x.path("status").asText())){
                var entry=groups.get(x.path("root").asInt());
                if(entry!=null&&x.path("membership").asBoolean())entry.put("pending",true);
            }
            result.put("groupDirectory",groups.values());
            var programs=ProgramKeys.visible(this,id);
            for(var key:programs)
                if(!key.has("targetKey")&&Set.of("Active","Inactive").contains(key.path("keyState").asText()))
                    descriptions.attach(key,"program-"+key.path("id").asText());
            for(var key:programs)if(key.has("project")&&!key.has("batch")){
                var team=groups.get(key.path("root").asInt());
                if(team!=null)key.set("project",team.get("name"));
            }
            result.put("programKeys",programs);
            result.put("ecsGroups",list(EcsGroups.FAMILY).stream().filter(r->cto||id.equals(r.path("applicant").asText()))
                .map(r->{r.remove(List.of("uid","receipts"));return r;}).toList());
            result.put("programMode",true);
        }
        return result;
    }
    Map<String,Object> memberResponse(Principal p){
        var result=workspace(p);
        org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(
            new org.springframework.transaction.support.TransactionSynchronization(){
                @Override public void afterCommit(){result.put("teamDirectory",Teams.directory(Ledger.this));}
            });
        return result;
    }
    static String confirmedPassword(ObjectNode input){
        String next=input.path("newPassword").textValue();
        if(next==null||next.length()>128||next.codePointCount(0,next.length())<8||
            !next.equals(next.strip())||next.indexOf(0)>=0)
            throw new Problem(422,"新密码需要 8–128 个字符，首尾不能有空白。");
        if(!next.equals(input.path("confirmation").textValue()))throw new Problem(422,"两次输入的新密码不一致。");
        return next;
    }
    void resetMemberPassword(String actor,ObjectNode data,String proof){
        allow(live()&&"cto".equals(actor));
        fields(data,"member newPassword confirmation");
        String member=text(data,"member",128);
        allow(!Set.of("cto","ceo").contains(member)&&PEOPLE.contains(member));
        recheck(actor,proof);
        String next=confirmedPassword(data);
        if(next.equals(proof))throw new Problem(422,"员工密码不能与 CTO 密码相同。");
        current(db.update("""
            update members m set password_hash=? where m.login=? and m.enabled=1
            and exists(select 1 from member_roles r where r.member_id=m.id and r.role_code='DEVELOPER')
            and not exists(select 1 from member_roles r where r.member_id=m.id and r.role_code<>'DEVELOPER')
            """,SafeApplication.initialPassword(next),member)==1);
        db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,"重置员工工作台密码",member,Instant.now().toString(),"{}");
    }
    record Reveal(String account,String proof){}
    @PostMapping("/api/me/password")
    @Transactional
    Map<String,Boolean> changePassword(Principal principal,@RequestBody ObjectNode input,
            jakarta.servlet.http.HttpServletRequest request,jakarta.servlet.http.HttpServletResponse response){
        fields(input,"currentPassword newPassword confirmation");
        String actor=principal.getName();
        String next=confirmedPassword(input);
        String old=users.loadUserByUsername(actor).getPassword();
        String proof=input.path("currentPassword").asText("");
        recheck(actor,proof);
        if(next.equals(proof))throw new Problem(422,"新密码不能与当前密码相同。");
        String sql=live()?"update members set password_hash=? where login=? and password_hash=? and enabled=1":
            "update users set password=? where id=? and password=?";
        current(db.update(sql,encoder.encode(next),actor,old)==1);
        db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,"修改工作台密码",actor,Instant.now().toString(),"{}");
        new org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler()
            .logout(request,response,org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication());
        return Map.of("changed",true);
    }
    @GetMapping("/api/ram/policy-document")
    @Transactional(readOnly=true)
    JsonNode policyDocument(Principal p,@RequestParam String key) throws java.io.IOException{
        allow(test.enabled&&(p.getName().equals("cto")||PEOPLE.contains(p.getName())));
        if(key.startsWith("Custom/safe-lab-json-")&&!p.getName().equals("cto")){
            String account=TestRam.IDS.get(PEOPLE.indexOf(p.getName()));
            var target=test.targets(db).get(account);
            boolean own=target!=null&&strings(target.path("policies")).contains(key);
            if(!own)for(var base:ProgramKeys.visible(this,p.getName())){
                if(!"Active".equals(base.path("keyState").asText()))continue;
                var last=ProgramKeys.latest(this,base);
                if(last.has("bindings")&&strings(last.get("bindings")).contains(key)){
                    ProgramKeys.active(this,base.path("id").asInt(),p.getName());
                    own=true;break;
                }
            }
            allow(own);
        }
        var policy=test.catalog(false).get(key);
        check(policy!=null&&!policy.version().isBlank());
        return readVersion(policy);
    }
    JsonNode readVersion(TestRam.Policy policy) throws java.io.IOException{
        var doc=test.call(TestRam.Op.GetPolicyVersion,"PolicyType",policy.type(),"PolicyName",policy.name(),
            "VersionId",policy.version()).at("/PolicyVersion/PolicyDocument");
        if(doc.isTextual()){
            String body=doc.asText().strip();
            if(body.startsWith("%"))body=java.net.URLDecoder.decode(body,StandardCharsets.UTF_8);
            doc=mapper.readTree(body);
        }
        current(doc!=null&&doc.isObject());
        return doc;
    }
    @GetMapping("/api/team/eligibility")
    @Transactional(readOnly=true)
    Teams.Candidate eligibility(Principal p,@RequestParam String id){
        allow(live()&&("cto".equals(p.getName())||PEOPLE.contains(p.getName())));
        return Teams.directory(this).stream().filter(c->c.id().equals(id)).findFirst()
            .orElseThrow(()->new Problem(404,"该人员已停用或不在系统中"));
    }
    @GetMapping("/api/ram/oss-region")
    Map<String,String> ossRegion(Principal p,@RequestParam String bucket){
        allow(live()&&(PEOPLE.contains(p.getName())||"cto".equals(p.getName())));
        return Map.of("region",OssGuard.lookup(test,bucket));
    }
    @org.springframework.scheduling.annotation.Scheduled(initialDelay=30000,fixedDelay=3600000)
    public void syncInstanceBills(){
        if(live()&&test.operator!=null)InstanceBilling.sync(this);
    }
    @org.springframework.scheduling.annotation.Scheduled(initialDelay=45000,fixedDelay=300000)
    public void syncOssMeter(){ossMeter.sync();}
    @GetMapping("/api/ram/group-instances")
    Object groupInstances(Principal p,@RequestParam int root,@RequestParam(defaultValue="") String region,
                          @RequestParam(defaultValue="") String instance){
        allow(live()&&root>0);
        return GroupInstances.read(this,p.getName(),root,region,instance);
    }
    @GetMapping("/api/ram/ecs-resources")
    Map<String,Object> ecsResources(Principal p,@RequestParam String kind,@RequestParam(defaultValue="") String region){
        allow(live()&&NAMES.containsKey(p.getName()));
        return EcsCatalog.read(this,p.getName(),kind,region);
    }
    @GetMapping("/api/ram/resource-groups")
    ObjectNode resourceGroups(Principal p,@RequestParam String account){
        allow(live()&&(PEOPLE.contains(p.getName())||"cto".equals(p.getName())));
        var report=new RamAudit(this).resourceReport(p.getName(),account);
        var versions=EcsGroups.latest(this,account).values().stream().map(r->Map.of(
            "id",r.path("id"),"resourceGroup",r.path("resourceGroup"),"permissions",r.path("permissions"))).toList();
        return report.set("versions",mapper.valueToTree(versions));
    }
    RamArchive archive(String source){
        if("test".equals(source))return new RamArchive(this);
        check("company".equals(source));
        var reader=company;
        TestRam.require(reader!=null,"公司读取凭证未连接");
        return new RamArchive(this,reader);
    }
    @GetMapping("/api/ram/groups")
    List<ObjectNode> cloudTeams(Principal p){return CloudTeams.inventory(this,p.getName());}
    @org.springframework.scheduling.annotation.Scheduled(initialDelay=15000,fixedRate=3600000)
    public void scanAccounts(){
        if(live()){
            accountAlerts.start();
            securityGroups.start(this);
        }
    }
    @jakarta.annotation.PreDestroy
    void stopAccountScan(){accountAlerts.stop();securityGroups.stop();descriptions.stop();}
    @GetMapping("/api/ram/security-group-alerts")
    SecurityGroupWatch.Report securityGroupAlerts(Principal p){
        allow(live()&&"cto".equals(p.getName()));
        return securityGroups.report();
    }
    @PostMapping("/api/ram/security-group-alerts")
    SecurityGroupWatch.Status refreshSecurityGroups(Principal p){
        allow(live()&&"cto".equals(p.getName()));
        return securityGroups.start(this);
    }
    @GetMapping("/api/ram/account-alerts")
    AccountAlerts.Snapshot accountAlerts(Principal p){
        allow(live()&&"cto".equals(p.getName()));
        return accountAlerts.snapshot();
    }
    @PostMapping("/api/ram/account-alerts")
    AccountAlerts.Status refreshAccountAlerts(Principal p){
        allow(live()&&"cto".equals(p.getName()));
        return accountAlerts.start();
    }
    @GetMapping("/api/ram/inventory")
    ObjectNode inventory(Principal p,@RequestParam(defaultValue="test") String source){
        allow(live()&&p.getName().equals("cto"));
        return archive(source).inventory(p.getName());
    }
    @PostMapping("/api/ram/project-removal-preview")
    ObjectNode projectRemovalPreview(Principal p,@RequestBody ObjectNode input){
        return ProjectIdentityRemoval.preview(this,p.getName(),input);
    }
    @PostMapping("/api/ram/removal-preview")
    ObjectNode removalPreview(Principal p,@RequestBody ObjectNode input,jakarta.servlet.http.HttpSession session){
        return IdentityRemoval.preview(this,p.getName(),input,session);
    }
    @PostMapping("/api/ram/bound-credential")
    @Transactional
    ObjectNode boundCredential(Principal p,@RequestBody ObjectNode input){
        return BoundCredentials.handle(this,p.getName(),input);
    }
    @PostMapping("/api/ram/key-card")
    @Transactional
    ObjectNode keyCard(Principal p,@RequestBody ObjectNode input){
        return KeyCard.handle(this,p.getName(),input);
    }
    @GetMapping("/api/ram/archived")
    ObjectNode archived(Principal p,@RequestParam String uid,@RequestParam(defaultValue="") String name,
                        @RequestParam(defaultValue="test") String source){
        var archive=archive(source);
        if(uid.startsWith("group:")){
            allow(name.isBlank()&&archive.company==null);
            var report=CloudTeams.details(this,p.getName(),uid,false);
            GrantRegistry.external(this,p.getName(),uid,report);
            report.put("permissionDescription",descriptions.describe(report));
            return report;
        }
        if(name.isBlank()){
            var report=archive.details(p.getName(),uid);
            if(archive.company==null){
                GrantRegistry.external(this,p.getName(),uid,report);
                report.put("permissionDescription",descriptions.describe(report));
            }
            return report;
        }
        return archive.preview(p.getName(),uid,name);
    }
    @GetMapping("/api/ram/reconciliation")
    @Transactional(readOnly=true)
    ObjectNode reconcile(Principal p,@RequestParam String account){
        allow(live()&&("cto".equals(p.getName())||PEOPLE.contains(p.getName())));
        var report=new RamAudit(this).read(p.getName(),account);
        if(!report.path("unconfigured").asBoolean())
            report.put("permissionDescription",descriptions.describe(report));
        return report;
    }
    @GetMapping("/api/ram/policies")
    @Transactional(readOnly=true)
    Map<String,Object> ramPolicies(Principal p,@RequestParam(defaultValue="") String account,@RequestParam(defaultValue="false") boolean refresh){
        String actor=p.getName();
        allow(test.enabled&&(actor.equals("cto")||PEOPLE.contains(actor)));
        var result=new HashMap<String,Object>();
        var catalog=test.catalog(refresh);
        result.put("catalog",catalog.values().stream().filter(v->!v.key().startsWith("Custom/safe-lab-json-")).toList());
        var available=catalog.values().stream().filter(x->!x.managed()).map(TestRam.Policy::key).toList();
        result.put("available",available);
        if(account.isEmpty())return result;
        if(account.matches("program-[1-9][0-9]{0,8}")){
            int id=Integer.parseInt(account.substring(8));
            var base="cto".equals(actor)?find("program",id):ProgramKeys.active(this,id,actor);
            current(!base.has("targetKey")&&"Active".equals(base.path("keyState").asText()));
            var last=ProgramKeys.latest(this,base);
            var local=strings(last.has("bindings")?last.get("bindings"):last.get("policies"));
            String name=RamNames.recorded(base);
            String uid=db.queryForObject("select uid from program_secrets where request_id=? and username=? and state='Active'",String.class,id,name);
            test.verifyOperator();
            current(uid!=null&&uid.equals(test.call(TestRam.Op.GetUser,"UserName",name).at("/User/UserId").asText()));
            var actual=test.direct(name);
            var attached=local.stream().filter(k->actual.contains(TestRam.binding(k))).toList();
            result.put("attached",attached);
            result.put("other",actual.stream().filter(k->attached.stream().noneMatch(x->TestRam.binding(x).equals(k))).toList());
            result.put("matched",attached.size()==local.size()&&actual.size()==local.size());
            result.put("name",name);
            return result;
        }
        allow(TestRam.IDS.contains(account)&&(actor.equals("cto")||PEOPLE.indexOf(actor)==TestRam.IDS.indexOf(account)));
        var target=test.targets(db).get(account);
        current(target!=null&&target.path("created").asBoolean()&&!target.path("uid").asText().isBlank());
        test.verifyOperator();
        String name=target.path("name").asText();
        current(RamNames.personal(name)&&target.path("uid").asText().equals(
            test.call(TestRam.Op.GetUser,"UserName",name).at("/User/UserId").asText()));
        var actual=test.direct(name);
        var local=strings(target.get("policies"));
        var attached=local.stream().filter(key->actual.contains(TestRam.binding(key))).sorted().toList();
        result.put("attached",attached);
        result.put("other",actual.stream().filter(item->attached.stream().noneMatch(key->item.equals(TestRam.binding(key)))).sorted().toList());
        result.put("available",available.stream().filter(key->attached.contains(key)||!actual.contains(TestRam.binding(key))).toList());
        result.put("matched",new HashSet<>(attached).equals(new HashSet<>(local)));
        result.put("name",name);
        return result;
    }
    @PostMapping("/api/program/reveal")
    @Transactional
    ObjectNode programReveal(Principal p,@RequestBody Reveal input){
        allow(live()&&PEOPLE.contains(p.getName()));
        lockCloud();
        recheck(p.getName(),input.proof());
        return ProgramKeys.reveal(this,p.getName(),input.account());
    }
    @PostMapping("/api/cloud/metrics")
    @Transactional
    ObjectNode metrics(Principal p,@RequestBody ObjectNode data){
        allow(live()&&p.getName().equals("cto"));
        String region=text(data,"region",40);
        check(region.matches("[a-z]{2}-[a-z0-9-]{2,28}"));
        test.verifyOperator();
        ObjectNode out=mapper.createObjectNode().put("region",region);
        try{
            var response=test.call(TestRam.Op.DescribeInstances,"RegionId",region,"PageSize","100");
            out.put("instances",response.path("TotalCount").asInt());
            int total=response.path("TotalCount").asInt();
            for(int page=1;page<=Math.min(100,(total+99)/100);page++){
                if(page>1)response=test.call(TestRam.Op.DescribeInstances,"RegionId",region,"PageSize","100","PageNumber",String.valueOf(page));
                for(var instance:response.at("/Instances/Instance")){
                    for(var tag:instance.at("/Tags/Tag")){
                        if(!"SafeProject".equals(tag.path("TagKey").asText()))continue;
                        db.update("""
                            insert into cloud_resources(scope_id,cloud_uid,region_code,resource_type,external_id,created_at)
                            select a.scope_id,?,?,'ECS',?,? from approvals a
                            join permission_projects pp on pp.id=a.scope_id and pp.archived_at is null
                            where a.decision='APPROVED' and
                            (a.approved_snapshot->>'$.tag'=? or a.approved_snapshot->>'$.instanceTag'=? or
                             json_contains(a.approved_snapshot->'$.tags',json_quote(?))) order by a.id desc limit 1
                            on duplicate key update external_id=cloud_resources.external_id
                            """,test.pin,region,instance.path("InstanceId").asText(),
                            LiveProjects.utc(Instant.parse(instance.path("CreationTime").asText().replaceFirst("T(\\d\\d:\\d\\d)Z$","T$1:00Z")).toEpochMilli()),
                            tag.path("TagValue").asText(),tag.path("TagValue").asText(),tag.path("TagValue").asText());
                    }
                }
            }
            out.put("truncated",total>10000);
        }catch(Problem e){out.put("ecsError",e.getMessage());}
        return ossMetrics(out,true,1);
    }
    @GetMapping("/api/ram/weekly-traffic")
    ObjectNode weeklyTraffic(Principal actor,@RequestParam(required=false,name="member") String member,
                             @RequestParam(required=false,name="root") Integer root){
        allow(live()&&"cto".equals(actor.getName()));
        check((member!=null) != (root!=null));
        if(member!=null)check(!member.isBlank()&&member.length()<=64);
        else check(root>0);
        return ossMeter.weekly(member,root);
    }
    @GetMapping("/api/cloud/oss-metrics")
    ObjectNode ossMetrics(Principal p,@RequestParam(name="hours",defaultValue="1") int hours){
        allow(live()&&p.getName().equals("cto"));
        if(hours!=1&&hours!=6&&hours!=24&&hours!=168&&hours!=720)
            throw new Problem(422,"请选择最近 1、6、24 小时或 7、30 天");
        test.verifyOperator();
        return ossMetrics(mapper.createObjectNode(),false,hours);
    }
    // CMS timestamps mark the end of each interval in (start, end]. Missing samples are not zero.
    static void collectTraffic(Long[] minutes,long start,JsonNode points){
        collectTraffic(minutes,start,points,60000L);
    }
    private static void collectTraffic(Long[] samples,long start,JsonNode points,long interval){
        if(!points.isArray())throw new Problem(502,"监控响应无法解析");
        for(var point:points){
            long at=point.path("timestamp").asLong();
            if(at<=start||at>start+samples.length*interval)continue;
            if(interval==3600000L && at%interval!=0)throw new Problem(502,"监控读数未按整点对齐");
            var value=point.hasNonNull("Sum")?point.path("Sum"):point.path("Value");
            if(!value.isNumber()||!value.canConvertToLong()||value.asDouble()<0)continue;
            int slot=(int)((at-start-1)/interval);
            if(samples[slot]!=null&&samples[slot]!=value.asLong())
                throw new Problem(502,"同一时段的监控读数不一致");
            samples[slot]=value.asLong();
        }
    }
    private Long[] trafficSamples(String metric,long start,long end,int seconds) throws java.io.IOException{
        long interval=seconds*1000L;
        var samples=new Long[(int)((end-start)/interval)];
        var args=new ArrayList<>(List.of("Namespace","acs_oss_dashboard","MetricName",metric,
            "StartTime",Long.toString(start),"EndTime",Long.toString(end),"Period",Integer.toString(seconds),"Length","1440"));
        for(int page=0;;page++){
            var response=test.call(TestRam.Op.DescribeMetricList,args.toArray(String[]::new));
            var points=response.path("Datapoints");
            if(points.isTextual())points=mapper.readTree(points.textValue());
            collectTraffic(samples,start,points,interval);
            String next=response.path("NextToken").asText("");
            if(next.isBlank())return samples;
            if(page>=2)throw new Problem(502,"监控数据分页不完整");
            if(page==0)args.addAll(List.of("NextToken",next));
            else args.set(args.size()-1,next);
        }
    }
    private ObjectNode ossMetrics(ObjectNode out,boolean persist,int hours){
        int seconds=hours>24?3600:60;
        long interval=seconds*1000L;
        long end=System.currentTimeMillis()/interval*interval;
        long start=end-hours*3600000L;
        out.put("since",start).put("through",end);
        if(!persist)out.put("periodSeconds",seconds);
        for(String metric:List.of("UserInternetSend","UserIntranetSend")){
            try{
                var samples=trafficSamples(metric,start,end,seconds);
                long bytes=0;int count=0;
                for(int i=0;i<samples.length;i++){
                    if(samples[i]==null)continue;
                    bytes=Math.addExact(bytes,samples[i]);count++;
                    if(!persist)continue;
                    long at=start+(i+1)*interval;
                    db.update("""
                      insert into usage_events(source,event_key,operation,network_type,byte_count,occurred_at)
                      values('NETWORK',?,?,?,?,?) on duplicate key update byte_count=values(byte_count)
                      """,metric+"-"+at,metric,metric.equals("UserInternetSend")?"PUBLIC":"INTERNAL",
                      samples[i],LiveProjects.utc(at));
                }
                if(!persist)out.withObject("/samples").set(metric,mapper.valueToTree(samples));
                if(count>0)out.put(metric,bytes);else out.put(metric,"暂无可计量数据");
            }catch(Problem e){out.put(metric,e.getMessage());}
             catch(java.io.IOException|ArithmeticException e){out.put(metric,"监控响应无法解析");}
        }
        return out;
    }
    @Transactional
    @PostMapping("/api/console-login")
    ObjectNode reveal(Principal p,@RequestBody Reveal input){
        int person=PEOPLE.indexOf(p.getName());
        allow(test.enabled&&person>=0&&TestRam.IDS.get(person).equals(input.account()));
        recheck(p.getName(),input.proof());
        var credentials=ConsoleLogin.reveal(this,input.account());
        db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",p.getName(),"查看账号密码",input.account(),Instant.now().toString(),"{}");
        return credentials.put("version",version());
    }
    record Issue(int grant,String target,String proof,String tagKey,String tagValue){
        Issue(int grant,String target,String proof){this(grant,target,proof,null,null);}
    }
    record Collect(String ticket,String proof){}
    @Transactional
    @PostMapping("/api/test-sessions")
    Map<String,Object> issue(Principal p,@RequestBody Issue input,@RequestHeader("X-Confirm-Cloud") String confirm){
        allow(test.enabled&&p.getName().equals("cto")&&test.confirmation().equals(confirm));
        lockCloud();
        recheck("cto",input.proof());
        ObjectNode g=find("oss",input.grant());
        current(latest(g.get("root").asInt()).equals(g));
        check(input.target()!=null&&TestRam.IDS.contains(input.target())&&strings(g.get("ids")).contains(input.target()));
        String actor=PEOPLE.get(RAM.get(input.target()));
        current(db.queryForObject("select count(*) from session_tickets where actor=? and grant_id=? and used=0 and deadline>?",
                Integer.class,actor,input.grant(),Instant.now().getEpochSecond())==0);
        var ticket=mapper.createObjectNode().put("id",UUID.randomUUID().toString()).put("status","已批准")
                .put("target",input.target()).put("grant",input.grant());
        if(input.tagKey()!=null||input.tagValue()!=null){
            allow(live());
            InstanceTags.session(g,input.tagKey(),input.tagValue(),InstanceTags.approved(this,g));
            ticket.put("tagKey",input.tagKey()).put("tagValue",input.tagValue());
        }
        test.apply(this,"session",ticket);
        db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
                "cto","sessionIssued",actor,Instant.now().toString(),ticket.toString());
        return workspace(p);
    }
    @Transactional(noRollbackFor=Problem.class)
    @PostMapping("/api/test-sessions/collect")
    ObjectNode collect(Principal p,@RequestBody Collect input){
        String actor=p.getName();
        allow(test.enabled&&PEOPLE.contains(actor));
        lockCloud();
        recheck(actor,input.proof());
        long now=Instant.now().getEpochSecond();
        var rows=db.queryForList("select * from session_tickets where id=? and actor=? and deadline>? and used=0",
                input.ticket(),actor,now);
        current(rows.size()==1);
        var t=rows.getFirst();
        var g=find("oss",((Number)t.get("grant_id")).intValue());
        current(latest(g.get("root").asInt()).equals(g));
        String id=TestRam.IDS.get(PEOPLE.indexOf(actor));
        if(live()){
            var event=parse(db.queryForObject("select snapshot from java_events where action='sessionIssued' and target=? and snapshot->>'$.id'=?",String.class,actor,input.ticket()));
            current(event.path("grant").asInt()==g.path("id").asInt()&&id.equals(event.path("target").asText()));
            if(event.has("tagKey"))InstanceTags.session(g,event.path("tagKey").asText(),event.path("tagValue").asText(),InstanceTags.approved(this,g));
        }
        var target=test.targets(db).get(id);
        allow(target!=null&&target.get("uid").asText().equals(t.get("uid")));
        current(!java.nio.file.Files.exists(test.home.resolve("pending.json")));
        test.verifyOperator();
        test.checkBinding(this,g,id);
        String role=db.queryForObject("select role from session_roles where policy=?",String.class,g.get("cloudPolicy").asText());
        current(test.names(TestRam.Op.ListPoliciesForRole,"RoleName",role,"Policies","Policy")
                .equals(TestRam.groupDocs(g).keySet()));
        current(db.update("update session_tickets set used=1 where id=? and used=0 and deadline>?",
                input.ticket(),Instant.now().getEpochSecond())==1);
        try{
            var credentials=test.assume(role,actor,g,input.ticket());
            db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",actor,
                "sessionCollected",input.ticket(),Instant.now().toString(),mapper.createObjectNode()
                    .put("expires",credentials.get("Expiration").asText()).put("grant",g.get("id").asInt()).toString());
            return credentials;
        }catch(Problem error){
            db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",actor,
                    "sessionFailed",input.ticket(),Instant.now().toString(),"{}");
            throw error;
        }
    }

    public record Command(int version,String action,ObjectNode data,String proof){}
    private final Map<String,ArrayDeque<Long>> attempts=new HashMap<>();
    synchronized void recheck(String actor,String proof){
        var q=attempts.computeIfAbsent(actor,k->new ArrayDeque<>());
        long now=System.currentTimeMillis();
        q.removeIf(t->t<now-60000);
        if(q.size()>=6)throw new Problem(429,"复验次数过多，一分钟后重试");
        if(proof==null||!encoder.matches(proof,users.loadUserByUsername(actor).getPassword())){
            q.add(now);throw new Problem(403,"工作台登录密码错误");
        }
        q.clear();
    }
    // Serialize changes and credential reads with project removal before taking a MySQL snapshot.
    void lockCloud(){
        if(live())db.queryForObject("select id from cloud_context where id=1 for update",Integer.class);
    }
    @Transactional
    @PostMapping("/api/workspace/commands")
    Map<String,Object> change(Principal p,@RequestHeader("Idempotency-Key") UUID key,@RequestBody Command cmd,
                              @RequestHeader(value="X-Confirm-Cloud",required=false) String confirmation,
                              jakarta.servlet.http.HttpSession session) throws Exception{
        String actor=p.getName(),action=cmd.action();
        ObjectNode data=cmd.data();
        check(action!=null&&data!=null&&data.toString().length()<=32000);
        if(!CommandGuard.enter(this,actor,key,cmd))return workspace(p);
        if("resetMemberPassword".equals(action)){
            resetMemberPassword(actor,data,cmd.proof());
            return workspace(p);
        }
        if(TeamRename.ACTION.equals(action)){
            TeamRename.command(this,actor,data,cmd.proof(),confirmation);
            return workspace(p);
        }
        if(RamRename.ACTION.equals(action)||"renameCloudTeam".equals(action)){
            RamRename.command(this,actor,data,cmd.proof(),confirmation,action);
            return workspace(p);
        }
        if(GrantRegistry.INHERIT.equals(action)){
            GrantRegistry.inherit(this,actor,data,cmd.proof(),confirmation);
            return workspace(p);
        }
        if(GrantRegistry.ACTION.equals(action)){
            GrantRegistry.register(this,actor,data,cmd.proof());
            var response=workspace(p);
            response.put("syncResult","已同步到平台，云端授权保持不变");
            return response;
        }
        if("syncTeam".equals(action)){
            var result=Teams.syncPermissions(this,actor,data,cmd.proof(),confirmation);
            var response=workspace(p);
            response.put("syncResult",result);
            return response;
        }
        if("resolveExecution".equals(action)){
            ExecutionLog.resolve(this,actor,data,cmd.proof());
            return workspace(p);
        }
        if("withdraw".equals(action)){
            withdraw(actor,data);
            return workspace(p);
        }
        boolean reviewer="cto".equals(actor);
        int person=PEOPLE.indexOf(actor);
        if("createTeam".equals(action)||data.has("newTeam")){
            allow(reviewer&&Set.of("createTeam","archiveRam","archiveCompanyRam","bindCloudTeam").contains(action));
            check(data.path("newTeam").isObject()&&!data.has("member")&&!data.has("root")&&!data.has("newMember"));
            int root=Teams.createByCto(this,actor,(ObjectNode)data.remove("newTeam"),cmd.proof(),!action.equals("createTeam"));
            if(action.equals("createTeam"))return workspace(p);
            data.put("root",root);
        }
        if("bindCloudTeam".equals(action)){
            CloudTeams.bind(this,actor,data,cmd.proof());
            return workspace(p);
        }
        if("createMember".equals(action)||data.has("newMember")){
            allow(reviewer);
            check(Set.of("createMember","archiveRam","archiveCompanyRam").contains(action)&&data.path("newMember").isObject());
            var member=(ObjectNode)data.remove("newMember");
            createMember(member,cmd.proof());
            if(action.equals("createMember"))return memberResponse(p);
            check(!data.has("member")&&!data.has("root"));
            data.put("member",text(member,"login",32));
        }
        if("archiveRam".equals(action)||"archiveCompanyRam".equals(action)){
            allow(reviewer);
            archive(action.equals("archiveRam")?"test":"company").bind(actor,data,cmd.proof());
            return memberResponse(p);
        }
        if(ProjectIdentityRemoval.FAMILY.equals(action)){
            ProjectIdentityRemoval.request(this,actor,data,cmd.proof());
            return workspace(p);
        }
        if("removeIdentityReview".equals(action)){
            ProjectIdentityRemoval.decide(this,actor,data,cmd.proof(),confirmation);
            return workspace(p);
        }
        if("deleteIdentity".equals(action)){
            IdentityRemoval.command(this,actor,data,cmd.proof(),confirmation,session);
            return workspace(p);
        }
        if("removeTeamReview".equals(action)){
            ProjectRemoval.decide(this,actor,data,cmd.proof(),confirmation);
            return workspace(p);
        }
        if("deleteTeam".equals(action)){
            // The server decides whether this requires approval.
            ProjectRemoval.delete(this,actor,data,cmd.proof(),confirmation);
            return workspace(p);
        }
        if("adoptProjectAk".equals(action)){
            ProjectAkAdoption.command(this,actor,data,cmd.proof(),confirmation);
            return workspace(p);
        }
        if("rotateAk".equals(action)){
            KeyCard.rotate(this,actor,data,cmd.proof(),confirmation);
            return workspace(p);
        }
        // Keep the roster reference stable. Additional logins use independent request IDs.
        if(live()&&("directRam".equals(action)||"account".equals(action)&&"create".equals(data.path("operation").asText()))){
            boolean direct="directRam".equals(action);
            allow(direct?reviewer:person>=0);
            String member=direct?PersonalIdentity.member(this,data):actor;
            if(test.targets(db).containsKey(DeliveryGroups.account(member))){
                var request=mapper.createObjectNode().put("operation","request").put("console",true).put("root",0)
                    .put("reason",text(data,direct?"reason":"content",500));
                request.set("requestedPolicies",data.path(direct?"policies":"requestedPolicies"));
                if(direct){
                    request.put("member",member).set("document",data.get("document"));
                    if(data.has("guards"))request.set("guards",data.get("guards"));
                }else PersonalIdentity.baseline(data,mapper.createObjectNode(),false);
                ProgramKeys.command(this,actor,request,cmd.proof(),confirmation);
                return workspace(p);
            }
        }
        if("program".equals(action)){
            allow(live()&&(reviewer||person>=0));
            ProgramKeys.command(this,actor,data,cmd.proof(),confirmation);
            return workspace(p);
        }
        if("projectRole".equals(action)){
            allow(reviewer||person>=0);
            new ProjectRoles(this).command(actor,data,cmd.proof(),confirmation);
            return workspace(p);
        }
        if("flow".equals(action)){
            ObjectNode snapshot=new Delivery(this,actor,data).run(cmd.proof(),confirmation);
            db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
                    actor,data.get("op").asText(),snapshot.get("id").asText(),Instant.now().toString(),snapshot.toString());
            return workspace(p);
        }
        allow(reviewer||person>=0);
        if(reviewer&&!"project".equals(action)){
            recheck(actor,cmd.proof());
            boolean localRoster="local-members".equals(confirmation)&&("ossReview".equals(action)||
                "team".equals(action)&&"members".equals(data.path("op").asText()));
            if(localRoster){
                var target=action.equals("ossReview")?find("oss",data.path("id").asInt()):null;
                int root=target!=null?target.path("root").asInt():data.path("root").asInt();
                var group=latest(root);
                boolean ownersOnly=(target==null||"members".equals(target.path("teamOp").asText()))
                    &&Teams.sameRoster(group,target==null?data:target);
                current((target==null||target.path("membership").asBoolean())&&(ownersOnly||
                    group.path("localOnly").asBoolean()&&!group.has("deliveryProject")&&!SharedKeys.active(this).containsKey(root)));
            }
            if(test.enabled&&!localRoster&&!action.equals("tagReview")&&(!action.endsWith("Review")||data.path("approve").asBoolean()))
                allow(test.confirmation().equals(confirmation));
        }
        int next=db.queryForObject("select coalesce(max(id),0)+1 from java_requests",Integer.class);
        String family=switch(action){
            case "tag","tagReview"->InstanceTags.FAMILY;
            case "workload","workloadReview"->Workloads.FAMILY;
            case "imported","importedReview"->RamArchive.FAMILY;
            case "ecsGroup","ecsGroupReview"->EcsGroups.FAMILY;
            case "sharedAk","sharedAkReview"->SharedKeys.FAMILY;
            case "oss","roster","ossReview","team"->"oss";
            case "personal","personalReview"->"personal";
            case "directRam","account","accountReview"->"grants";
            case "project"->"project";
            default->throw new Problem(400,"不支持的请求");
        };
        if(live()&&!reviewer&&family.equals("personal")&&(!action.endsWith("Review")||data.path("approve").asBoolean()))
            throw new Problem(422,"个人 RAM 权限由所属组管理");
        ObjectNode row;
        if(action.endsWith("Review")){
            allow(reviewer);
            review(action,family,find(family,data.path("id").asInt()),data);
            return workspace(p);
        }else if("project".equals(action)){

            row=addProject(actor,data);
        }else{
            row=mapper.createObjectNode().put("id",next).put("created",time()).put("status","待审批");
            boolean manage=live()&&reviewer&&Set.of("team","sharedAk","imported","workload").contains(action);
            if(manage&&Set.of("team","sharedAk").contains(action)){
                check(Set.of("shared","sharedAk","members").contains(data.path("op").asText()));
                var team=latest(data.path("root").asInt());
                if("team".equals(action)&&"members".equals(data.path("op").asText())&&Teams.owners(this,team).isEmpty()){
                    var proposed=strings(data.path("owners"));
                    check(!proposed.isEmpty()&&RAM.containsKey(proposed.getFirst()));
                    person=RAM.get(proposed.getFirst());
                    row.put("direct",true);
                }else person=RAM.get(Teams.firstOwner(this,team));
            }
            switch(family){
                case RamArchive.FAMILY->new RamArchive(this).request(actor,data,row);
                case InstanceTags.FAMILY->InstanceTags.request(this,actor,data,row);
                case Workloads.FAMILY->Workloads.request(this,actor,data,row);
                case EcsGroups.FAMILY->EcsGroups.request(this,actor,data,row);
                case SharedKeys.FAMILY->SharedKeys.request(this,person,data,row);
                case "oss"->{
                    if(action.equals("team"))Teams.submit(this,person,data,row);
                    else{
                        allow(!live());
                        submitOss(actor,data,row,action.equals("roster"));
                    }
                    if(live()&&!row.path("personal").asBoolean())Teams.checkEntry(this,row);
                }
                case "personal"->submitPersonal(actor,data,row);
                case "grants"->{
                    if(action.equals("directRam")){
                        allow(live()&&reviewer);
                        String member=PersonalIdentity.member(this,data);
                        int index=PEOPLE.indexOf(member);
                        current(!test.targets(db).containsKey(TestRam.IDS.get(index)));
                        for(var item:list("grants"))
                            current(item.path("person").asInt()!=index||!item.path("status").asText().startsWith("待"));
                        String note=text(data,"reason",500);
                        row.put("person",index).put("applicant",member).put("operation","create").put("direct",true)
                            .put("content",note).put("requestedAt",System.currentTimeMillis()).set("requestedPolicies",data.path("policies"));
                        PersonalIdentity.protect(data);
                        PolicyDraft.save(data,row,false,false);
                        var decision=data.deepCopy().retain("document","guards","policies","newName");
                        decide(family,row,decision.put("approve",true).put("note",note));
                        break;
                    }
                    allow(person>=0);fields(data,"operation content requestedPolicies document guards");
                    check(Set.of("create","change","close").contains(data.path("operation").asText()));
                    if(live()&&"change".equals(data.path("operation").asText()))throw new Problem(422,"请申请组授权");
                    if(live()&&"create".equals(data.path("operation").asText()))PersonalIdentity.baseline(data,row,false);
                    else if(test.enabled&&"create".equals(data.path("operation").asText()))
                        PolicyDraft.save(data,row,false,false);
                    if(data.has("requestedPolicies")){
                        check("create".equals(data.path("operation").asText()));
                        var requested=strings(data.path("requestedPolicies"));
                        if(test.enabled)test.validateConsole(requested);
                        else check(TestRam.SYSTEM.containsAll(requested));
                        row.set("requestedPolicies",data.get("requestedPolicies"));
                    }
                    String content=text(data,"content",1000);
                    for(var item:list("grants")){
                        if(item.path("person").asInt()!=person||!item.path("status").asText().startsWith("待"))continue;
                        if(test.enabled || (item.path("operation").equals(data.get("operation")) &&
                                content.equals(item.path("content").asText())))
                            throw new Problem(409,"申请 #"+item.path("id").asInt()+" 正在等待 CTO 审批，请勿重复提交。");
                    }
                    if(test.enabled){
                        boolean exists=test.targets(db).containsKey(TestRam.IDS.get(person));
                        current(exists!=data.get("operation").asText().equals("create"));
                    }
                    row.put("person",person).put("operation",data.get("operation").asText())
                       .put("content",content).put("requestedAt",System.currentTimeMillis()).put("status","待 CTO 审批");
                }
            }
            if(manage){
                row.put("direct",true).put("owner",NAMES.get(actor));
                var decision=data.deepCopy().retain("document","guards","notes","policies","remove");
                if(action.equals("workload"))decision.removeAll();
                decide(family,row,decision.put("approve",true).put("note",row.path("purpose").asText(row.path("reason").asText())));
            }
            if(live()&&row.has("creator"))row.put("creatorLogin",PEOPLE.get(row.get("creator").asInt()));
            if(live()&&family.equals("grants")&&row.has("person"))row.put("targetAccount",TestRam.IDS.get(row.path("person").asInt()));
            if(live()&&!reviewer&&person>=0&&!row.has("applicant"))row.put("applicant",actor);
            if(test.enabled&&family.equals("oss")&&(!live()||row.path("personal").asBoolean()))check(test.targets(db).keySet().containsAll(strings(row.get("ids"))));
            persistRequest(family,row,true);
            if(live()&&(family.equals("personal")||action.equals("directRam"))&&row.has("approvedDocument")){
                String account=action.equals("directRam")?TestRam.IDS.get(row.path("person").asInt()):row.path("account").asText();
                var t=test.targets(db).get(account);
                TestRam.require(t!=null,"个人 RAM 尚未关联，请先核对账号");
                db.update("call sync_console(?,?,?)",account,t.path("uid").asText(),t.get("policies").toString());
                db.update("update policy_grants g join approvals a on g.approval_id=a.id set g.document=? where a.request_id=? and g.policy_version='DirectCustom'",
                    row.get("approvedDocument").toString(),next);
            }
        }
        recordRequest(actor,action,family,row);
        return workspace(p);
    }

    void reviewFromCard(String family,ObjectNode row,int version,UUID key,boolean approve,String reason) throws Exception{
        FeishuReview.decide(this,family,row,version,key,approve,reason);
    }

    void review(String action,String family,ObjectNode row,ObjectNode data){
        if(!row.path("status").asText().startsWith("待"))throw new Problem(409,"该申请已处理或撤回，请查看最新审批记录。");
        decide(family,row,data);
        persistRequest(family,row,false);
        recordRequest("cto",action,family,row);
    }

    private void persistRequest(String family,ObjectNode row,boolean insert){
        int id=row.get("id").asInt();
        Runnable save=()->{
            if(insert)db.update("insert into java_requests values(?,?,?)",id,family,row.toString());
            else db.update("update java_requests set data=? where id=?",row.toString(),id);
        };
        if(live()&&family.equals("oss")&&row.path("ownersOnly").asBoolean()){
            Teams.saveOwners(this,row,save);
            return;
        }
        if(!family.equals(InstanceTags.FAMILY))test.apply(this,family,row);
        save.run();
    }

    private void recordRequest(String actor,String action,String family,ObjectNode row){
        if(live()&&family.equals("grants")&&!action.equals("directRam")&&TestRam.IDS.get(row.path("person").asInt()).startsWith("ram-user-")&&"已批准".equals(row.path("status").asText())&&"create".equals(row.path("operation").asText())){
            String account=TestRam.IDS.get(row.path("person").asInt());
            var target=test.targets(db).get(account);
            TestRam.require(target!=null,"未查到新成员的 RAM 绑定");
            db.update("call sync_console(?,?,?)",account,target.path("uid").asText(),target.get("policies").toString());
        }
        if(live()&&"已批准".equals(row.path("status").asText())&&row.has("approvedDocument")&&
            (family.equals("personal")||family.equals("grants")))ProgramKeys.recordParts(this,row);
        if(live()&&family.equals("oss"))Teams.sync(this,row);
        if(live()&&"已批准".equals(row.path("status").asText())){
            if(family.equals(SharedKeys.FAMILY))SharedKeys.record(this,row,true);
            if(family.equals("oss")&&row.path("membership").asBoolean()&&!row.path("ownersOnly").asBoolean()){
                var grant=SharedKeys.active(this).get(row.get("root").asInt());
                if(grant!=null)SharedKeys.record(this,grant,false);
            }
        }
        db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
                actor,action,row.get("id").asText(),Instant.now().toString(),row.toString());
    }


    void submitOss(String actor,ObjectNode d,ObjectNode r,boolean roster){
        fields(d,"base ids name purpose personal rules");
        int person=PEOPLE.indexOf(actor),baseId=d.path("base").asInt();
        boolean direct=person<0;
        var ids=strings(d.path("ids"));
        check(!ids.isEmpty()&&ids.stream().allMatch(RAM::containsKey)
                &&ids.stream().map(RAM::get).distinct().count()==ids.size());
        boolean personal=d.path("personal").asBoolean();
        if(personal)check(ids.size()==1);
        String purpose=text(d,"purpose",500),name=text(d,"name",64);
        int root=r.get("id").asInt();
        if(baseId>0){
            ObjectNode base=find("oss",baseId);
            root=base.get("root").asInt();
            current(latest(root).equals(base));
            check(base.get("name").asText().equals(name)&&base.get("personal").asBoolean()==personal);
            for(var item:list("oss"))if(item.path("root").asInt()==root)current(!"待审批".equals(item.path("status").asText()));
            if(roster){
                allow(!direct&&!personal&&find("oss",root).get("creator").asInt()==person);
                String leader=strings(base.get("ids")).stream().filter(x->RAM.get(x)==person).findFirst().orElseThrow();
                check(ids.contains(leader)&&!new HashSet<>(ids).equals(new HashSet<>(strings(base.get("ids")))));
                r.put("membership",true).set("rules",base.get("final"));
            }else{
                allow(direct||owns(base,person));
                check(ids.equals(strings(base.get("ids"))));
            }
            r.put("previous",baseId);
        }else{
            allow(!roster&&!direct&&ids.stream().anyMatch(x->RAM.get(x)==person));
            if(!personal)for(var x:list("oss"))
                current(x.path("personal").asBoolean()||"已驳回".equals(x.path("status").asText())||
                        !name.equalsIgnoreCase(x.path("name").asText()));
        }
        if(!roster)r.set("rules",rules(d.path("rules"),baseId>0));
        r.put("root",root).put("creator",direct?find("oss",root).get("creator").asInt():person)
         .put("owner",direct?CTO:NAMES.get(actor)).put("personal",personal).put("name",name)
         .put("purpose",purpose).put("submitOrder",version()+1).set("ids",d.get("ids"));
        if(direct)r.put("direct",true).put("by",CTO).put("status","已批准").put("at",time())
                .put("decisionOrder",version()+1).put("note",purpose).set("final",r.get("rules"));
    }

    void checkPolicies(String id,JsonNode policies){
        List<String> names=strings(policies);
        if(test.enabled){test.validateConsole(names);return;}
        check(("autodl-zhao-yu".equals(id)?Set.of("AutoDL研发容器"):POLICIES).containsAll(names));
    }
    List<String> personalPolicies(String account){
        if(test.enabled){
            var target=test.targets(db).get(account);
            allow(target!=null);
            return strings(target.get("policies"));
        }
        for(var r:list("personal"))
            if(account.equals(r.path("account").asText())&&r.has("final"))return strings(r.get("final"));
        return switch(account){
            case "ram-zhao-yu" -> List.of("AliyunECSReadOnlyAccess","TrainingVideoProjectBReadOnly");
            case "ram-lin-xiao" -> List.of("AliyunOSSReadOnlyAccess");
            case "ram-zhao-yu-delivery" -> List.of("CustomerDeliveryProjectBWrite");
            case "autodl-zhao-yu" -> List.of("AutoDL研发容器");
            default -> List.of();
        };
    }
    void submitPersonal(String actor,ObjectNode d,ObjectNode r){
        fields(d,"account policies reason document guards");
        String id=text(d,"account",80);
        int person="autodl-zhao-yu".equals(id)?1:RAM.getOrDefault(id,-1);
        allow(person>=0&&(actor.equals("cto")||person==PEOPLE.indexOf(actor)));
        if(!test.enabled)checkPolicies(id,d.path("policies"));
        if(test.enabled)allow(TestRam.IDS.contains(id));
        var before=personalPolicies(id);
        if(test.enabled){
            test.validateSelection(strings(d.path("policies")),before);
            r.put("fullSelection",true);
            var t=test.targets(db).get(id);
            test.verifyOperator();
            String name=test.checkUser(this,id);
            var actual=test.direct(name);
            for(String policy:before)current(actual.contains(TestRam.binding(policy)));
            for(String policy:strings(d.path("policies")))
                current(before.contains(policy)||!actual.contains(TestRam.binding(policy)));
            r.put("ramName",name).put("targetUid",t.path("uid").asText());
        }
        if(test.enabled){
            if(actor.equals("cto"))PersonalIdentity.protect(d);
            PolicyDraft.save(d,r,false,!before.isEmpty());
            if(actor.equals("cto"))PolicyDraft.save(d,r,true,!before.isEmpty());
        }else check(!new HashSet<>(before).equals(new HashSet<>(strings(d.get("policies")))));
        for(var x:list("personal"))current(!id.equals(x.path("account").asText())||!"待审批".equals(x.path("status").asText()));
        r.put("account",id).put("title",id).put("actor",NAMES.get(actor)).put("person",person)
                .put("reason",text(d,"reason",500)).set("requested",d.get("policies"));
        r.set("before",mapper.valueToTree(before));
        if(actor.equals("cto"))r.put("direct",true).put("by",CTO).put("at",time()).put("note",r.path("reason").asText())
                .put("status","已批准").set("final",r.get("requested"));
    }
    void decide(String family,ObjectNode r,ObjectNode d){
        fields(d,family.equals(RamArchive.FAMILY)?"id approve note document guards policies remove":
            family.equals(EcsGroups.FAMILY)?"id approve note permissions":"id approve note notes rules policies account direction newName document guards");
        check(d.path("approve").isBoolean());
        boolean approve=d.get("approve").asBoolean();
        String note=d.path("note").asText("").strip();
        check(note.length()<=500&&(approve||!note.isEmpty()));
        r.put("status",approve?"已批准":"已驳回").put("at",time()).put("by",CTO).put("reviewer",CTO)
                .put("note",note).put("decisionOrder",version()+1);
        switch(family){
            case RamArchive.FAMILY->{allow(live());if(approve)new RamArchive(this).draft(d,r,true);}
            case InstanceTags.FAMILY->{fields(d,"id approve note");if(approve)InstanceTags.checkRequest(this,r);}
            case Workloads.FAMILY->{fields(d,"id approve note");if(approve)Workloads.approve(this,r);}
            case EcsGroups.FAMILY->{if(approve)EcsGroups.approve(this,r,d);}
            case SharedKeys.FAMILY->{if(approve)SharedKeys.approve(this,r,d);}
            case "oss"->{
                if(!approve)return;
                if(live())allow(!r.path("personal").asBoolean());
                if(r.has("previous")){
                    var last=latest(r.get("root").asInt());
                    if(live()&&!r.path("personal").asBoolean())Teams.align(this,r,last);
                    else current(last.get("id").equals(r.get("previous")));
                }
                if(live()&&!r.path("personal").asBoolean())Teams.checkEntry(this,r);
                if(r.path("membership").asBoolean()){
                    new ProjectRoles(this).guard(r.get("root").asInt(),strings(r.get("ids")),null);
                    check(!d.has("rules"));
                    r.set("final",r.get("rules"));
                }else if(r.has("teamOp")){
                    PolicyDraft.shared(d,r,true,DeliveryGroups.previousPolicy(this,r));
                    InstanceTags.validate(this,r,r,true);
                    test.validateConsole(strings(d.path("policies")));
                    r.set("policies",d.get("policies"));r.putArray("final");
                }else r.set("final",rules(d.path("rules"),r.has("previous")));
            }
            case "personal"->{
                if(!approve)return;
                String account=r.get("account").asText();
                if(test.enabled&&r.has("targetUid"))current(r.path("targetUid").equals(test.targets(db).getOrDefault(account,mapper.createObjectNode()).path("uid")));
                if(test.enabled)test.validateSelection(strings(d.path("policies")),strings(r.get("before")));
                else checkPolicies(account,d.path("policies"));
                current(personalPolicies(account).equals(strings(r.get("before"))));
                if(test.enabled)PolicyDraft.save(d,r,true,true);
                r.set("final",d.get("policies"));
            }
            case "grants"->{
                var decision=r.putObject("review").put("note",note).put("reviewer",CTO);
                decision.putArray("policies");
                if(approve){
                    String operation=r.get("operation").asText();
                    if(live()&&operation.equals("change"))throw new Problem(422,"请申请组授权");
                    if(live()&&operation.equals("create")&&!r.path("direct").asBoolean())PersonalIdentity.baseline(d,r,true);
                    else if(test.enabled&&operation.equals("create"))PolicyDraft.save(d,r,true,false);
                    String account=operation.equals("create")&&test.enabled?
                        RamNames.base(false,true,NAMES.get(PEOPLE.get(r.get("person").asInt()))):
                        text(d,operation.equals("create")?"newName":"account",64);
                    if(operation.equals("create"))check(account.matches("[A-Za-z0-9_.@-]+"));
                    else allow(RAM.getOrDefault(account,-1)==r.get("person").asInt());
                    String direction=d.path("direction").asText("attach");
                    check(Set.of("attach","detach").contains(direction));
                    checkPolicies(account,d.path("policies"));
                    var changes=strings(d.get("policies"));
                    if(operation.equals("change")){
                        check(!changes.isEmpty());
                        var before=personalPolicies(account);
                        for(String policy:changes)check(before.contains(policy)==direction.equals("detach"));
                    }else if(operation.equals("close")){
                        new ProjectRoles(this).guard(0,List.of(),account);
                        check(changes.isEmpty());
                        for(var item:list("oss"))
                            if(!item.path("personal").asBoolean()&&"已批准".equals(item.path("status").asText())
                                    &&strings(item.path("ids")).contains(account))
                                current(!item.equals(latest(item.get("root").asInt())));
                    }else{
                        check(direction.equals("attach"));
                        check(!RAM.containsKey("ram-"+account));
                    }
                    decision.put("account",account).put("direction",direction).set("policies",d.get("policies"));
                }
                r.put("reviewedAt",System.currentTimeMillis());
            }
        }
    }
    ObjectNode addProject(String actor,ObjectNode d){
        fields(d,"name customer deadline targetSeconds targetBytes memberIds");
        String name=text(d,"name",80);
        text(d,"customer",100);
        var ids=strings(d.path("memberIds"));
        check(NAMES.keySet().containsAll(ids)&&!ids.contains(actor)&&!ids.contains("ceo"));
        if(live())for(String login:ids)current(db.queryForObject("select count(*) from members where login=? and enabled=1",Integer.class,login)==1);
        check(d.path("targetSeconds").asLong()>=3600&&d.path("targetSeconds").asLong()%3600==0&&d.path("targetBytes").asLong()>=10000000);
        for(String key:List.of("targetBytes","targetSeconds")){
            var amount=d.path(key);
            check(amount.isIntegralNumber()&&amount.canConvertToLong()&&amount.asLong()>0&&
                    amount.asLong()<=(key.equals("targetBytes")?100000000000000L:360000000));
        }
        try{Instant.parse(text(d,"deadline",40));}catch(java.time.DateTimeException e){throw new Problem(422,"日期格式错误");}
        d.put("name",name).put("customer",text(d,"customer",60)).put("deadline",text(d,"deadline",40));
        String id=UUID.randomUUID().toString();
        ObjectNode project=mapper.createObjectNode().put("createdAt",Instant.now().toString());
        project.set("spec",d);
        try {
            if(live())LiveProjects.create(this,id,actor,project);
            else db.update("insert into projects values(?,?,?,1,?)",id,name.toLowerCase(Locale.ROOT),actor,project.toString());
        } catch(org.springframework.dao.DuplicateKeyException duplicate){
            throw new Problem(409,"订单名称已经存在");
        }
        return project.put("id",id);
    }
}

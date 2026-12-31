package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.*;
import static safe.Ledger.*;

/** One process per environment. Only publish a finished pass, never a partially built list. */
class AccountAlerts {
    private static final org.slf4j.Logger LOG=org.slf4j.LoggerFactory.getLogger(AccountAlerts.class);
    record Status(UUID revision,String at,boolean running,boolean failed,int total,int count){}
    record Snapshot(Status status,List<Finding> rows){}
    record Finding(String uid,String name,String owner,String usage,String ref,boolean imported,
                   String level,List<String> reasons,boolean incomplete,JsonNode report,List<ObjectNode> resources){}
    private record Target(String ref,boolean active){}
    private final Ledger ledger;
    private volatile Snapshot snapshot=new Snapshot(new Status(UUID.randomUUID(),"",false,false,0,0),List.of());
    private Thread worker;
    private boolean stopped,refreshPending;
    synchronized void afterRegistration(){
        if(worker==null)start();
        else refreshPending=true;
    }

    AccountAlerts(Ledger ledger){this.ledger=ledger;}
    Snapshot snapshot(){return snapshot;}
    private Snapshot previous(boolean running,boolean failed){
        var last=snapshot.status();
        return new Snapshot(new Status(UUID.randomUUID(),last.at(),running,failed,last.total(),last.count()),snapshot.rows());
    }
    synchronized Status start(){
        if(!stopped&&worker==null){
            snapshot=previous(true,false);
            worker=Thread.ofVirtual().name("account-alerts").start(this::run);
        }
        return snapshot.status();
    }
    synchronized void stop(){
        stopped=true;
        if(worker!=null)worker.interrupt();
    }
    private void run(){
        Snapshot next=null;
        try{
            next=scan();
            LOG.info("账号核对完成，核对 {} 个，需关注 {} 个",next.status().total(),next.status().count());
        }catch(RuntimeException ex){
            LOG.warn("账号核对未完成，保留上次结果 ({})",ex.getClass().getSimpleName());
        }finally{
            synchronized(this){
                snapshot=next==null?previous(false,true):next;
                worker=null;
                if(refreshPending){refreshPending=false;start();}
            }
        }
    }
    private void checkReady(){
        current(!Thread.currentThread().isInterrupted()&&ledger.test.operator!=null);
        var status=new HashMap<String,Object>();
        ledger.test.workspaceStatus(status);
        current(Boolean.TRUE.equals(status.get("connected")));
    }
    Snapshot scan(){
        checkReady();
        var archive=new RamArchive(ledger);
        var users=archive.inventory("cto").path("users");
        check(users.isArray());
        // Resolve by cloud UID, not a reusable login name or a masked AK suffix.
        var targets=new HashMap<String,Target>();
        ledger.test.targets(ledger.db).forEach((id,t)->{
            if(t.path("created").asBoolean())targets.put(t.path("uid").asText(),new Target(id,true));
        });
        ledger.db.query("select request_id,uid,state from program_secrets where state in ('Active','Inactive')",
            (org.springframework.jdbc.core.RowCallbackHandler)rs->{
                targets.put(rs.getString("uid"),new Target("program-"+rs.getInt("request_id"),"Active".equals(rs.getString("state"))));
            });
        int total=0;
        var descriptions=ledger.descriptions.new Pass();
        var rows=new ArrayList<Finding>();
        for(var user:users){
            if(user.path("protected").asBoolean())continue;
            checkReady();
            total++;
            String uid=user.path("uid").asText();
            Target target=user.path("managed").asBoolean()?targets.get(uid):null;
            boolean imported=user.path("imported").asBoolean();
            ObjectNode report=null;
            List<ObjectNode> resources=List.of();
            String warning="";
            try{
                if(imported||target!=null){
                    ObjectNode data;
                    if(imported){
                        var binding=archive.account(uid,"cto",false);
                        archive.loginState(binding);
                        data=archive.readPermissions(binding,"cto");
                        GrantRegistry.external(ledger,"cto",uid,data);
                    }else data=new RamAudit(ledger).read("cto",target.ref());
                    current(!data.path("sources").isEmpty()&&data.path("name").equals(user.path("name")));
                    report=data.retain("at","sources","warnings","issues");
                    if(target!=null&&target.active()&&personal(user))
                        resources=new RamAudit(ledger).resourceReport("cto",target.ref()).path("policies").valueStream().map(p->(ObjectNode)p).toList();
                }else if(user.path("managed").asBoolean())warning="找不到对应的平台身份";
            }catch(Problem ex){
                warning=report==null?"账号权限未核实":"资源组授权未核实";
            }
            if(!ledger.test.corporate&&(imported||target!=null)){
                String ref=target!=null&&target.ref().startsWith("program-")?target.ref():"uid-"+uid;
                descriptions.observe(ref,report);
            }
            var item=finding(user,target==null?"":target.ref(),report,resources,warning);
            if(item!=null)rows.add(item);
        }
        checkReady();
        descriptions.publish();
        return new Snapshot(new Status(UUID.randomUUID(),time(),false,false,total,rows.size()),List.copyOf(rows));
    }
    private static boolean personal(JsonNode user){
        return Set.of("memberRam","memberAk").contains(user.path("usage").asText());
    }
    private static void policy(JsonNode p,String direct,Set<String> issues,Set<String> unknown){
        String status=p.path("status").asText();
        if(status.equals("missing")){issues.add(p.has("registeredDocument")?"云端缺少已登记策略":"云端缺少已批准策略");return;}
        if(status.equals("changed"))issues.add(p.has("registeredDocument")?"云端策略与登记内容不符":"云端策略与批准内容不符");
        if(status.equals("extra"))issues.add("云端存在额外策略");
        if(status.equals("unknown")||!p.hasNonNull("document"))unknown.add("策略正文未核实");
        if(direct!=null)for(var rule:PolicyDraft.entries(p.at("/document/Statement")))
            if("Allow".equals(rule.path("Effect").asText()))issues.add(direct);
    }
    static Finding finding(JsonNode user,String ref,ObjectNode report,List<ObjectNode> resources,String warning){
        var issues=new LinkedHashSet<String>();
        var pending=new LinkedHashSet<String>();
        var unknown=new LinkedHashSet<String>();
        String owner=user.path("owner").asText(""),usage=user.path("usage").asText("");
        if(owner.isBlank())pending.add("未绑定归属");
        if(user.has("warning"))unknown.add(user.get("warning").asText());
        if(!warning.isBlank())unknown.add(warning);
        if(usage.endsWith("Ak")&&user.path("keys").isArray()&&user.path("keys").valueStream()
            .noneMatch(k->"Active".equals(k.path("status").asText())))pending.add("没有启用的 AK");
        if(report!=null){
            for(var issue:report.path("issues"))switch(issue.asText()){
                case "未发现通过用户组继承的业务权限" -> {} // A group without this identity type configured is valid.
                case "个人身份存在未通过组继承的直接授权" -> issues.add("个人账号直授");
                case "个人身份同时具有控制台登录和 AK","个人控制台 RAM 名下存在 AK" -> issues.add("控制台与 AK 混用");
                default -> issues.add(issue.asText());
            }
            for(var source:report.path("sources")){
                String group=source.path("group").asText(),membership=source.path("membership").asText();
                if(membership.equals("missing"))issues.add("未继承组权限　"+source.path("label").asText(group));
                if(membership.equals("extra"))issues.add("额外加入云用户组　"+group);
                if(!source.path("complete").asBoolean()||membership.equals("unknown"))unknown.add("账号或组清单未完整读取");
                for(var p:source.path("policies"))policy(p,personal(user)&&group.isEmpty()?"个人账号直授":null,issues,unknown);
            }
            for(var w:report.path("warnings"))unknown.add(w.asText());
        }
        for(var p:resources)policy(p,personal(user)?"资源组直授":null,issues,unknown);
        if(issues.isEmpty()&&pending.isEmpty()&&unknown.isEmpty())return null;
        String level=!issues.isEmpty()?"异常":unknown.isEmpty()?"待确认":"未核实";
        issues.addAll(pending);
        issues.addAll(unknown);
        return new Finding(user.path("uid").asText(),user.path("name").asText(),owner,usage,ref,
            user.path("imported").asBoolean(),level,List.copyOf(issues),!unknown.isEmpty(),report,resources);
    }
}

package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.*;
import java.time.Instant;
import java.util.*;
import org.springframework.transaction.support.*;
import static safe.Ledger.*;
import static safe.TestRam.require;

/** Evidence for one cloud identity, never an input to cloud provisioning or approval. */
final class GrantRegistry {
    static final String ACTION="registerGrants";
    private final Ledger ledger;
    private final String account,scope,target,name;
    private final ObjectNode saved, additions;

    GrantRegistry(Ledger ledger,String account,String uid,String name,String scope){
        this.ledger=ledger;
        this.account=account;
        this.name=name;
        this.scope=scope;
        current(!uid.isBlank()&&!name.isBlank()&&ledger.test.pin!=null);
        target=scope+"/"+RamArchive.hash(ledger.test.pin+"/"+uid+"/"+account);
        saved=ledger.db.query("select snapshot from java_events where action=? and actor='cto' and target=? order by seq desc limit 1",
            (rs,i)->(ObjectNode)ledger.parse(rs.getString(1)).get("entries"),ACTION,target)
            .stream().findFirst().orElseGet(ledger.mapper::createObjectNode);
        additions=ledger.mapper.createObjectNode();
    }

    // Keys keep same-named policies apart across direct, inherited and resource-group scopes.
    static void compare(ObjectNode saved,ObjectNode additions,ObjectNode source,String id,String label,boolean complete){
        if(id.isBlank())return;
        var previous=saved.path(id);
        boolean extra="extra".equals(source.path("membership").asText());
        if(extra&&previous.path("member").asBoolean())source.put("membership","registered");
        boolean membership=extra&&!previous.path("member").asBoolean();
        var next=JsonNodeFactory.instance.objectNode().put("label",label).put("member",membership);
        var added=next.putObject("policies");
        var seen=new HashSet<String>();
        for(var node:source.path("policies")){
            var p=(ObjectNode)node;
            String key=p.path("key").asText();
            seen.add(key);
            if(!Set.of("extra","cloud").contains(p.path("status").asText()))continue;
            var prior=previous.path("policies").path(key);
            if(!p.hasNonNull("document")||p.path("version").asText().isBlank()){
                p.put("status","unknown");
            }else if(prior.has("document")){
                if(RamAudit.equivalent(prior.get("document"),p.get("document")))p.put("status","registered");
                else{
                    p.put("status","changed");
                    p.set("registeredDocument",prior.get("document"));
                }
            }else if(complete){
                if(!saved.isEmpty())p.put("status","extra");
                added.putObject(key).put("version",p.get("version").asText()).set("document",p.get("document"));
            }
        }
        if(complete&&(membership||!added.isEmpty()))additions.set(id,next);
        if(complete)previous.path("policies").fields().forEachRemaining(e->{
            if(!seen.contains(e.getKey()))source.withArray("policies").addObject().put("key",e.getKey())
                .put("status","missing").set("registeredDocument",e.getValue().get("document"));
        });
    }

    void reconcile(ObjectNode report,Map<String,String> groups,boolean cto){
        boolean complete=report.path("warnings").isEmpty();
        var seen=new HashSet<String>();
        for(var node:report.path("sources")){
            var source=(ObjectNode)node;
            String group=node.path("group").asText(),uid=groups.getOrDefault(group,"");
            if(!group.isEmpty()&&uid.isBlank()&&!"missing".equals(node.path("membership").asText())){
                try{uid=CloudTeams.identity(ledger.test,group);}
                catch(Problem ex){report.withArray("warnings").add("未核实用户组身份　"+group);complete=false;}
            }
            String id=group.isEmpty()?"direct":uid.isBlank()?"":"group/"+uid;
            if(id.isBlank()){
                if(!"missing".equals(source.path("membership").asText()))complete=false;
                continue;
            }
            seen.add(id);
            if(!source.path("complete").asBoolean()||"unknown".equals(source.path("membership").asText()))complete=false;
            compare(saved,additions,source,id,group.isEmpty()?"直接授权":group,complete&&source.path("complete").asBoolean());
        }
        if(complete)saved.fields().forEachRemaining(e->{
            if(!seen.contains(e.getKey())&&e.getKey().startsWith("group/")){
                String label=e.getValue().path("label").asText();
                var missing=report.withArray("sources").addObject().put("group",label).put("label",label)
                    .put("membership","missing").put("complete",true);
                missing.putArray("policies");
            }
        });
        if(cto&&complete)preview(report);
    }

    void resources(List<ObjectNode> policies,ObjectNode report,boolean cto){
        var groups=new TreeMap<String,ObjectNode>();
        for(var p:policies)groups.computeIfAbsent(p.path("resourceGroup").asText(),k->ledger.mapper.createObjectNode())
            .withArray("policies").add(p);
        saved.fieldNames().forEachRemaining(id->groups.computeIfAbsent(id,k->ledger.mapper.createObjectNode()));
        policies.clear();
        groups.forEach((id,source)->{
            compare(saved,additions,source,id,id,true);
            for(var p:source.path("policies"))policies.add(((ObjectNode)p).put("resourceGroup",id));
        });
        if(cto&&policies.stream().allMatch(p->!"unknown".equals(p.path("status").asText())))preview(report);
    }

    private void preview(ObjectNode report){
        if(additions.isEmpty())return;
        var preview=report.putObject("registration").put("account",account).put("name",name).put("scope",scope);
        preview.set("sources",additions);
        var item=report.path("account");
        String revision=item.path("revision").asText()+"/"+item.path("at").asText()+"/"+item.path("usage").asText()
            +"/"+item.path("root").asText()+"/"+item.path("member").asText();
        preview.put("stamp",RamArchive.hash(target+"/"+name+"/"+revision+"/"+additions));
    }

    static void register(Ledger l,String actor,ObjectNode data,String proof){
        allow(l.live()&&"cto".equals(actor));
        fields(data,"account scope stamp");
        String account=text(data,"account",128),scope=text(data,"scope",16),stamp=text(data,"stamp",64);
        boolean bound="bound".equals(scope);
        if(bound)check(account.matches("(group:)?[a-zA-Z0-9_-]{1,80}"));
        else{
            check(TestRam.IDS.contains(account)||account.matches("(program|group|sharedAk)-[1-9][0-9]{0,8}"));
            check(Set.of("ram","resource").contains(scope));
        }
        l.recheck(actor,proof);
        // Rebuild all evidence server-side under CommandGuard's transaction lock.
        var audit=new RamAudit(l);
        ObjectNode report;
        if(bound){
            if(account.startsWith("group:"))report=CloudTeams.details(l,actor,account,false);
            else{
                var archive=new RamArchive(l);
                var item=archive.account(account,actor,false);
                archive.loginState(item);
                report=archive.readPermissions(item,actor);
            }
            audit.registry=external(l,actor,account,report);
        }else report=scope.equals("ram")?audit.read(actor,account):audit.resourceReport(actor,account);
        require(audit.registry!=null&&stamp.equals(report.at("/registration/stamp").asText()),
            "账号或授权已变化，或未完整核实。请返回重新核对。");
        audit.registry.save();
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization(){
            @Override public void afterCommit(){l.accountAlerts.afterRegistration();}
        });
    }

    static GrantRegistry external(Ledger l,String actor,String ref,ObjectNode report){
        var item=report.path("account");
        var registry=new GrantRegistry(l,ref,item.path("uid").asText(),item.path("name").asText(),"bound");
        registry.reconcile(report,Map.of(),"cto".equals(actor));
        return registry;
    }

    void save(){
        var notes=new ArrayList<String>();
        additions.fields().forEachRemaining(e->{
            var row=e.getValue();
            var entry=saved.withObjectProperty(e.getKey());
            entry.put("label",row.path("label").asText());
            if(row.path("member").asBoolean())entry.put("member",true);
            entry.withObjectProperty("policies").setAll((ObjectNode)row.get("policies"));
            var keys=new ArrayList<String>();
            row.path("policies").fieldNames().forEachRemaining(keys::add);
            notes.add(row.path("label").asText()+"　"+(row.path("member").asBoolean()?"用户组关系 ":"")+String.join("、",keys));
        });
        var record=ledger.mapper.createObjectNode().put("name",name).put("account",account).put("scope",scope)
            .put("note",String.join("；",notes));
        record.set("entries",saved);
        record.set("added",additions);
        ledger.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            "cto",ACTION,target,Instant.now().toString(),record.toString());
    }
}

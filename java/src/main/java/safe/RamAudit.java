package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.*;
import java.util.*;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import static safe.Ledger.*;
import static safe.TestRam.Op.*;
import static safe.TestRam.require;

/** One read-only snapshot. Never merge grants from different sources. */
final class RamAudit {
    final Ledger ledger;
    GrantRegistry registry;
    final TestRam ram;
    final CompanyRam company;
    final ObjectNode result;
    final ArrayNode sources,warnings;
    final Map<String,ObjectNode> versions=new HashMap<>();
    final Map<String,String> groupIds=new HashMap<>();
    final Map<String,Source> expected=new LinkedHashMap<>();
    record Source(String label,Map<String,JsonNode> policies){}
    RamAudit(Ledger l){this(l,null);}
    RamAudit(Ledger l,CompanyRam company){
        this.company=company;
        ledger=l;ram=l.test;
        result=l.mapper.createObjectNode();
        sources=result.putArray("sources");warnings=result.putArray("warnings");
    }
    JsonNode readCloud(TestRam.Op op,String... args){
        return company==null?ram.call(op,args):company.call(op,args);
    }
    ObjectNode read(String actor,String account){
        boolean cto=actor.equals("cto");
        if(account.matches("(group|sharedAk)-[1-9][0-9]{0,8}")){
            var group=ledger.latest(Integer.parseInt(account.split("-")[1]));
            allow(!group.path("personal").asBoolean()&&(cto||ledger.owns(group,PEOPLE.indexOf(actor))));
            boolean ak=account.startsWith("sharedAk");
            var grant=ak?SharedKeys.active(ledger).get(group.get("root").asInt()):group;
            if(grant==null||grant.path("localOnly").asBoolean())return result.put("at",time()).put("unconfigured",true);
            addGroup(group,grant,ak);
            ram.verifyOperator();
            String name=expected.keySet().iterator().next();
            String groupId=CloudTeams.identity(ram,name);
            inspect(name,name,true,true);
            CloudTeams.verify(ram,name,groupId);
            registry=new GrantRegistry(ledger,account,groupId,name,"ram");
            registry.reconcile(result,Map.of(name,groupId),cto);
            return result.put("at",time());
        }
        String name,uid,member;
        List<String> local;
        JsonNode adopted=null;
        boolean program=account.matches("program-[1-9][0-9]{0,8}"),api=program;
        if(program){
            int id=Integer.parseInt(account.substring(8));
            var base=ProgramKeys.visible(ledger,actor).stream().filter(x->x.path("id").asInt()==id)
                .findFirst().orElseThrow(()->new Problem(403,"无权查看此凭证"));
            current(!base.has("targetKey")&&Set.of("Active","Inactive").contains(base.path("keyState").asText()));
            api=!base.path("console").asBoolean();
            var last=ProgramKeys.latest(ledger,base);
            adopted=last.get("adoptedDocuments");
            local=strings(last.has("bindings")?last.get("bindings"):last.get("policies"));
            name=RamNames.recorded(base);
            uid=ledger.db.queryForObject("select uid from program_secrets where request_id=? and username=? and state=?",String.class,id,name,base.get("keyState").asText());
            member="";
            if(base.path("root").asInt()==0&&"Active".equals(base.path("keyState").asText())){
                int index=PEOPLE.indexOf(base.path("applicant").asText());
                current(index>=0&&index<TestRam.IDS.size());
                member=TestRam.IDS.get(index);
            }
        }else{
            allow(TestRam.IDS.contains(account)&&(cto||PEOPLE.indexOf(actor)==TestRam.IDS.indexOf(account)));
            var t=ram.targets(ledger.db).get(account);
            current(t!=null&&t.path("created").asBoolean());
            name=t.path("name").asText();uid=t.path("uid").asText();member=account;
            local=strings(t.get("policies"));
        }
        current((program||RamNames.personal(name))&&uid!=null&&!uid.isBlank());
        ram.verifyOperator();
        current(uid.equals(ram.call(GetUser,"UserName",name).at("/User/UserId").asText()));
        var direct=new TreeMap<String,JsonNode>();
        for(String key:local){
            JsonNode doc=adopted==null?null:adopted.get(key);
            if(doc==null&&key.matches("Custom/safe-lab-json-[0-9]+(-[0-9]+)?")){
                int id=Integer.parseInt(key.substring("Custom/safe-lab-json-".length()).split("-")[0]);
                for(String f:program?List.of("program"):List.of("personal","grants"))
                    for(var r:ledger.list(f))if(r.path("id").asInt()==id&&r.has("approvedDocument")
                        &&(program?("program-"+r.path("targetKey").asInt(id)).equals(account):
                        r.path("person").asInt(-1)==RAM.get(account)))doc=PolicyDraft.named("safe-lab-json-"+id,r.get("approvedDocument")).get(key);
            }
            direct.put(TestRam.binding(key),doc);
        }
        expected.put("",new Source("直接授权",direct));
        var seen=new HashSet<Integer>();
        var ak=api?SharedKeys.active(ledger):Map.<Integer,ObjectNode>of();
        for(var team:ledger.list("oss")){
            int root=team.path("root").asInt();
            if(!"已批准".equals(team.path("status").asText())||!seen.add(root))continue;
            current(team.path("ids").isArray());
            if(!strings(team.path("ids")).contains(member))continue;
            if(team.path("personal").asBoolean()){
                if(!program)addPolicy(direct,team);
            }else if(!api&&!team.path("localOnly").asBoolean())addGroup(team,team,false);
            else if(api&&ak.containsKey(root)&&!ak.get(root).path("cloudPolicy").asText().isBlank())addGroup(team,ak.get(root),true);
        }
        var report=inspectUser(name);
        labelLinked(actor);
        if(!member.isEmpty()){
            if(!api)try{
                if(!new RamArchive(ledger).keyIds(name,null).isEmpty())
                    report.withArray("issues").add("个人控制台 RAM 名下存在 AK");
            }catch(Problem e){warnings.add("未核实个人 RAM 的 AK 清单");}
            personalFindings(report);
        }
        registry=new GrantRegistry(ledger,account,uid,name,"ram");
        registry.reconcile(report,groupIds,cto);
        return report;
    }
    ObjectNode resourceReport(String actor,String account){
        var who=EcsGroups.subject(ledger,actor,account);
        var policies=EcsGroups.audit(ledger,account,who);
        registry=new GrantRegistry(ledger,account,who.uid(),who.name(),"resource");
        registry.resources(policies,result,"cto".equals(actor));
        result.set("policies",ledger.mapper.valueToTree(policies));
        return result;
    }
    static void personalFindings(ObjectNode report){
        var issues=report.withArray("issues");
        boolean direct=false,inherited=false,complete=report.path("warnings").isEmpty();
        for(var src:report.path("sources")){
            boolean group=!src.path("group").asText().isEmpty();
            if(group&&"missing".equals(src.path("membership").asText()))
                issues.add("未继承组权限　"+src.path("label").asText());
            for(var policy:src.path("policies")){
                if("missing".equals(policy.path("status").asText()))continue;
                var rules=policy.at("/document/Statement");
                boolean grants=rules.isArray()?rules.valueStream().anyMatch(r->"Allow".equals(r.path("Effect").asText())):
                    "Allow".equals(rules.path("Effect").asText());
                if(grants){if(group)inherited=true;else direct=true;}
            }
        }
        if(direct)issues.add("个人身份存在未通过组继承的直接授权");
        if(!inherited&&complete)issues.add("未发现通过用户组继承的业务权限");
    }
    void addPolicy(Map<String,JsonNode> target,ObjectNode grant){
        target.putAll(TestRam.groupDocs(grant));
    }
    void addGroup(ObjectNode team,ObjectNode grant,boolean ak){
        var docs=new TreeMap<String,JsonNode>();
        addPolicy(docs,grant);
        expected.put(ak?SharedKeys.group(grant):TestRam.group(team),new Source(team.get("name").asText(),docs));
    }
    ObjectNode inspectUser(String user){
        inspect("",user,true,true);
        var actual=new TreeSet<String>();
        boolean complete=collect(ListGroupsForUser,"UserName",user,"Group",actual);
        var groups=new LinkedHashSet<>(expected.keySet());groups.remove("");groups.addAll(actual);
        for(String group:groups)inspect(group,group,actual.contains(group),complete);
        return result.put("at",time()).put("name",user);
    }
    void labelLinked(String actor){
        if(company!=null||!ledger.live()||groupIds.isEmpty())return;
        var linked=CloudTeams.linked(ledger);
        for(var node:sources){
            String name=node.path("group").asText();
            if(name.isBlank()||expected.containsKey(name))continue;
            var uid=groupIds.get(name);
            if(uid!=null&&uid.isBlank()&&linked.values().stream().anyMatch(g->name.equals(g.path("name").asText()))){
                try{uid=ram.call(GetGroup,"GroupName",name).at("/Group/GroupId").asText();}
                catch(Problem e){warnings.add("未核实云组归属　"+name);continue;}
            }
            var group=linked.get(uid);
            if(group==null||!name.equals(group.path("name").asText()))continue;
            var team=ledger.latest(group.get("root").asInt());
            if(!"cto".equals(actor)&&!ledger.owns(team,PEOPLE.indexOf(actor)))continue;
            ((ObjectNode)node).put("label",team.get("name").asText()).put("membership","normal");
            for(var p:node.path("policies"))((ObjectNode)p).put("status",p.has("document")?"cloud":"unknown");
        }
    }
    boolean collect(TestRam.Op op,String key,String name,String item,Set<String> out){
        String marker="";
        var seen=new HashSet<String>();
        try{
            while(true){
                require(seen.add(marker),"重复分页");
                var page=marker.isEmpty()?readCloud(op,key,name):readCloud(op,key,name,"Marker",marker);
                var rows=page.path(item.equals("Policy")?"Policies":"Groups").path(item);
                // RAM membership and attachment responses normally omit pagination fields.
                require(rows.isArray(),"缺少清单");
                for(var row:rows){
                    String n=row.path(item+"Name").asText();
                    require(!n.isBlank(),"名称缺失");
                    if(item.equals("Policy")){
                        String type=row.path("PolicyType").asText();
                        require(Set.of("System","Custom").contains(type),"类型缺失");
                        n=type+"/"+n;
                    }
                    if(item.equals("Group"))groupIds.put(n,row.path("GroupId").asText());
                    out.add(n);
                }
                if(!page.path("IsTruncated").asBoolean()){
                    require(page.hasNonNull("IsTruncated")||page.path("Marker").asText().isEmpty(),"分页状态缺失");
                    return true;
                }
                marker=page.path("Marker").asText();require(!marker.isBlank(),"缺少分页标记");
            }
        }catch(Problem e){warnings.add(name+" · "+(item.equals("Group")?"所属用户组":"策略清单")+"未完整读取");return false;}
    }
    void inspect(String group,String name,boolean present,boolean known){
        var source=expected.getOrDefault(group,new Source(group,Map.of()));
        var block=sources.addObject().put("group",group).put("label",source.label());
        block.put("membership",!present?(known?"missing":"unknown"):expected.containsKey(group)?"normal":"extra");
        var bindings=new TreeSet<String>();
        boolean complete=present?(group.isEmpty()?collect(ListPoliciesForUser,"UserName",name,"Policy",bindings):
            collect(ListPoliciesForGroup,"GroupName",name,"Policy",bindings)):known;
        block.put("complete",complete);
        var policies=block.putArray("policies");
        var keys=new LinkedHashSet<>(source.policies().keySet());keys.addAll(bindings);
        for(String key:keys){
            var row=policies.addObject().put("key",key);
            JsonNode approved=source.policies().get(key);
            if(approved!=null)row.set("approved",approved);
            if(!bindings.contains(key)){row.put("status",complete?"missing":"unknown");continue;}
            row.setAll(versions.computeIfAbsent(key,this::version));
            String status;
            if(!source.policies().containsKey(key))status="extra";
            else if(!row.has("document"))status="unknown";
            else if(approved==null)status=key.startsWith("Custom/safe-lab-")?"unknown":"binding";
            else status=equivalent(approved,row.get("document"))?"normal":"changed";
            row.put("status",status);
        }
    }
    ObjectNode version(String key){
        var row=ledger.mapper.createObjectNode();
        String[] pair=key.split("/",2);
        try{
            String v=readCloud(GetPolicy,"PolicyType",pair[0],"PolicyName",pair[1]).at("/Policy/DefaultVersion").asText();
            require(!v.isBlank(),"策略版本缺失");row.put("version",v);
            var doc=readCloud(GetPolicyVersion,"PolicyType",pair[0],"PolicyName",pair[1],"VersionId",v).at("/PolicyVersion/PolicyDocument");
            if(doc.isTextual()){
                String body=doc.asText().strip();
                if(body.startsWith("%"))body=URLDecoder.decode(body,StandardCharsets.UTF_8);
                row.put("raw",body);doc=ledger.mapper.readTree(body);
            }
            require(doc!=null&&doc.isObject()&&doc.hasNonNull("Statement"),"策略正文未核实");
            row.set("document",doc);row.remove("raw");
        }catch(Exception e){warnings.add(key+" · 策略正文未核实");}
        return row;
    }
    // Compare structure, ignoring only order in statement/action/resource sets.
    static boolean equivalent(JsonNode a,JsonNode b){
        if(a.equals(b))return true;
        if(!a.isObject()||!b.isObject()||!a.path("Statement").isArray()||!b.path("Statement").isArray())return false;
        if(!((ObjectNode)a.deepCopy()).without("Statement").equals(((ObjectNode)b.deepCopy()).without("Statement")))return false;
        return normalized(a).equals(normalized(b));
    }
    static Map<JsonNode,Integer> normalized(JsonNode doc){
        var counts=new HashMap<JsonNode,Integer>();
        for(var s:doc.get("Statement")){
            JsonNode item=s.deepCopy();
            if(item instanceof ObjectNode statement)for(String k:List.of("Action","Resource","NotAction","NotResource")){
                if(!statement.has(k))continue;
                var values=statement.get(k);
                var strings=new ArrayList<String>();
                if(values.isTextual())strings.add(values.asText());
                else if(values.isArray())for(var x:values)if(x.isTextual())strings.add(x.asText());
                if(values.isTextual()||values.isArray()&&strings.size()==values.size()){
                    var list=statement.putArray(k);strings.stream().sorted().forEach(list::add);
                }
            }
            counts.merge(item,1,Integer::sum);
        }
        return counts;
    }
}

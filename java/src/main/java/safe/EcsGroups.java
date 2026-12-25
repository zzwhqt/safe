package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.*;
import static safe.Ledger.*;
import static safe.TestRam.Op.*;
import static safe.TestRam.require;

/** Resource Manager scope is part of the binding, never an account-level grant. */
final class EcsGroups {
    static final String FAMILY="ecsGroup";
    static final Set<String> ACTIONS=Set.of("ecs:DescribeInstances","ecs:StartInstance","ecs:StopInstance",
        "ecs:RebootInstance","ecs:DeleteInstance");
    record Subject(String name,String type,String uid){}
    static Subject subject(Ledger l,String actor,String target){
        var ram=l.test;
        ram.verifyOperator();
        String name,uid;
        boolean group=target.matches("(group|sharedAk)-[1-9][0-9]{0,8}");
        if(group){
            int root=Integer.parseInt(target.split("-")[1]);
            var team=l.latest(root);
            allow(!team.path("personal").asBoolean()&&(actor.equals("cto")||l.owns(team,PEOPLE.indexOf(actor))));
            boolean ak=target.startsWith("sharedAk");
            if(ak){
                var grant=SharedKeys.active(l).get(root);
                require(grant!=null&&!grant.path("cloudPolicy").asText().isBlank(),"请先开通项目共享 AK 权限");
            }
            name=ak?SharedKeys.group(SharedKeys.active(l).get(root)):TestRam.group(team);
            uid=ram.call(GetGroup,"GroupName",name).at("/Group/GroupId").asText();
        }else if(target.matches("program-[1-9][0-9]{0,8}")){
            int id=Integer.parseInt(target.substring(8));
            var base=actor.equals("cto")?l.find("program",id):ProgramKeys.active(l,id,actor);
            name=RamNames.recorded(base);
            uid=l.db.queryForObject("select uid from program_secrets where request_id=? and username=? and state='Active'",String.class,id,name);
            current(uid!=null&&uid.equals(ram.call(GetUser,"UserName",name).at("/User/UserId").asText()));
        }else{
            allow(TestRam.IDS.contains(target)&&(actor.equals("cto")||TestRam.IDS.indexOf(target)==PEOPLE.indexOf(actor)));
            var user=ram.targets(l.db).get(target);
            current(user!=null&&user.path("created").asBoolean());
            name=user.path("name").asText();uid=user.path("uid").asText();
            current(RamNames.personal(name)&&uid.equals(ram.call(GetUser,"UserName",name).at("/User/UserId").asText()));
        }
        current(!uid.isBlank());
        String alias=ram.call(GetAccountAlias).path("AccountAlias").asText();
        require(!alias.isBlank(),"无法确认云账号别名");
        return new Subject(name+(group?"@group.":"@")+alias+".onaliyun.com",group?"IMSGroup":"IMSUser",uid);
    }
    static ObjectNode policy(Ledger l,List<String> actions){
        return policy(l,actions,"");
    }
    static ObjectNode policy(Ledger l,List<String> actions,String target){
        check(ACTIONS.containsAll(actions));
        long until=target.startsWith("program-")?l.find("program",Integer.parseInt(target.substring(8))).path("until").asLong():0;
        require(until==0||until>System.currentTimeMillis(),"交付授权已到期");
        var d=l.mapper.createObjectNode().put("Version","1");
        d.putArray("Statement");
        if(!actions.isEmpty()){
            var rule=ProjectRoles.statement(d,actions,"acs:ecs:*:"+l.test.operatorArn.split(":")[3]+":instance/*",until);
            if(!target.isEmpty()){
                int id=Integer.parseInt(target.split("-")[1]);
                int root=target.startsWith("program-")?l.find("program",id).get("root").asInt():id;
                var team=l.latest(root);
                if(team.hasNonNull("deliveryBatch"))
                    rule.withObject("/Condition").putObject("StringEquals").putArray("acs:ResourceTag/SafeProject").add(InstanceTags.value(team));
            }
        }
        return d;
    }
    static Map<String,ObjectNode> latest(Ledger l,String target){
        var map=new LinkedHashMap<String,ObjectNode>();
        for(var r:l.list(FAMILY))if(r.path("target").asText().equals(target)&&r.path("status").asText().equals("已批准"))
            map.putIfAbsent(r.path("resourceGroup").asText(),r);
        return map;
    }
    static void request(Ledger l,String actor,ObjectNode d,ObjectNode r){
        allow(l.live()&&PEOPLE.contains(actor));
        fields(d,"target resourceGroup permissions reason prior");
        String target=text(d,"target",64),rg=text(d,"resourceGroup",64);
        projectOnly(l,target);
        check(rg.matches("rg-[a-zA-Z0-9]+"));
        var who=subject(l,actor,target);
        var old=latest(l,target).get(rg);
        int prior=old==null?0:old.get("id").asInt();
        current(prior==d.path("prior").asInt());
        for(var x:l.list(FAMILY))if(target.equals(x.path("target").asText())&&rg.equals(x.path("resourceGroup").asText()))
            require(!"待审批".equals(x.path("status").asText()),"该资源组已有待审批申请");
        check(rg.equals(l.test.call(ListResourceGroups,"ResourceGroupId",rg).at("/ResourceGroups/ResourceGroup/0/Id").asText()));
        var actions=strings(d.path("permissions"));
        check(!actions.isEmpty()||old!=null&&old.path("permissions").size()>0);
        if(old!=null)current(who.uid.equals(old.path("uid").asText()));
        require(old==null||!new HashSet<>(actions).equals(new HashSet<>(strings(old.path("permissions")))),"资源组权限没有变化");
        r.put("applicant",actor).put("target",target).put("uid",who.uid).put("principal",who.name)
            .put("resourceGroup",rg).put("prior",prior).put("reason",text(d,"reason",500)).put("name",who.name+" / "+rg)
            .put("content",target+" / "+rg);
        r.set("requestedDocument",policy(l,actions,target));r.set("permissions",d.get("permissions"));
    }
    static void projectOnly(Ledger l,String target){
        require(!TestRam.IDS.contains(target),"个人 RAM 请通过组申请资源组授权");
        if(target.matches("program-[1-9][0-9]{0,8}"))
            require(l.find("program",Integer.parseInt(target.substring(8))).path("root").asInt()>0,"个人 AK 请通过组申请资源组授权");
    }
    static void approve(Ledger l,ObjectNode r,ObjectNode d){
        allow(l.live());
        projectOnly(l,r.path("target").asText());
        String target=r.get("target").asText(),rg=r.get("resourceGroup").asText();
        var old=latest(l,target).get(rg);
        current(r.path("prior").asInt()==(old==null?0:old.path("id").asInt()));
        var who=subject(l,r.get("applicant").asText(),target);
        current(who.uid.equals(r.path("uid").asText())&&who.name.equals(r.path("principal").asText()));
        require(rg.equals(l.test.call(ListResourceGroups,"ResourceGroupId",rg).at("/ResourceGroups/ResourceGroup/0/Id").asText()),"资源组不存在或不可访问");
        var actions=strings(d.path("permissions"));
        check(!actions.isEmpty()||old!=null&&old.path("permissions").size()>0);
        var doc=policy(l,actions,target);
        if(!actions.isEmpty())current(doc.at("/Statement/0/Condition/StringEquals").equals(r.at("/requestedDocument/Statement/0/Condition/StringEquals")));
        r.set("approvedDocument",doc);r.set("permissions",d.get("permissions"));
    }
    static Map<String,Set<String>> bindings(TestRam ram,Subject who){
        var out=new TreeMap<String,Set<String>>();
        for(int page=1;;page++){
            require(page<=100,"资源组授权分页异常");
            var reply=ram.call(ListPolicyAttachments,"PrincipalType",who.type,"PrincipalName",who.name,
                "PageNumber",""+page,"PageSize","100");
            int total=reply.path("TotalCount").asInt(-1);
            var rows=reply.at("/PolicyAttachments/PolicyAttachment");
            require(total>=0&&(total==0||rows.isArray()),"资源组授权清单不完整");
            for(var x:rows){
                String g=x.path("ResourceGroupId").asText();
                if(!g.startsWith("rg-"))continue;
                require(who.name.equalsIgnoreCase(x.path("PrincipalName").asText())&&who.type.equals(x.path("PrincipalType").asText()),"资源组主体不匹配");
                out.computeIfAbsent(g,k->new TreeSet<>()).add(x.path("PolicyType").asText()+"/"+x.path("PolicyName").asText());
            }
            if(page*reply.path("PageSize").asInt(100)>=total)return out;
            require(!rows.isEmpty(),"资源组授权缺页");
        }
    }
    static void verifyDocument(Ledger l,String name,ObjectNode record){
        var actual=new RamAudit(l).version("Custom/"+name).get("document");
        require(actual!=null&&RamAudit.equivalent(record.get("approvedDocument"),actual),"资源组策略与审批不一致，已停止执行");
    }
    static void sync(TestRam ram,Ledger l,ObjectNode r){
        String target=r.path("target").asText(),rg=r.get("resourceGroup").asText();
        var who=subject(l,r.get("applicant").asText(),target);
        current(who.uid.equals(r.path("uid").asText())&&who.name.equals(r.path("principal").asText()));
        var prior=latest(l,target).get(rg);
        String old=prior==null?"":prior.path("cloudPolicy").asText();
        String next=r.path("permissions").isEmpty()?"":"safe-lab-rg-"+r.get("id").asInt();
        var expected=new TreeSet<>(bindings(ram,who).getOrDefault(rg,Set.of()));
        if(!old.isEmpty()){
            require(expected.remove("Custom/"+old),"原资源组绑定已变化");
            verifyDocument(l,old,prior);
        }
        if(!next.isEmpty()){
            ram.write(CreatePolicy,"PolicyName",next,"PolicyDocument",r.get("approvedDocument").toString());
            expected.add("Custom/"+next);
        }
        if(!old.isEmpty())bind(ram,who,rg,old,false);
        if(!next.isEmpty())bind(ram,who,rg,next,true);
        require(expected.equals(bindings(ram,who).getOrDefault(rg,Set.of())),"资源组授权回读不一致");
        if(!next.isEmpty())verifyDocument(l,next,r);
        r.put("cloudPolicy",next);
    }
    static void bind(TestRam ram,Subject who,String rg,String policy,boolean attach){
        require(rg.matches("rg-[a-zA-Z0-9]+")&&policy.matches("safe-lab-rg-[0-9]+"),"非法资源组或策略");
        ram.write(attach?AttachPolicy:DetachPolicy,"ResourceGroupId",rg,"PrincipalName",who.name,
            "PrincipalType",who.type,"PolicyType","Custom","PolicyName",policy);
    }
    static List<ObjectNode> audit(Ledger l,String actor,String target){
        var who=subject(l,actor,target);
        var actual=bindings(l.test,who);
        var current=latest(l,target);
        var groups=new TreeSet<>(actual.keySet());groups.addAll(current.keySet());
        var out=new ArrayList<ObjectNode>();
        var reader=new RamAudit(l);
        for(String rg:groups){
            var prev=current.get(rg);
            String policy=prev==null?"":prev.path("cloudPolicy").asText();
            var names=new TreeSet<>(actual.getOrDefault(rg,Set.of()));
            if(!policy.isEmpty())names.add("Custom/"+policy);
            for(String key:names){
                var p=l.mapper.createObjectNode().put("key",key).put("resourceGroup",rg);
                boolean own=key.equals("Custom/"+policy);
                if(own)p.set("approved",prev.get("approvedDocument"));
                if(!actual.getOrDefault(rg,Set.of()).contains(key))p.put("status","missing");
                else{
                    p.setAll(reader.version(key));
                    p.put("status",!own?"extra":!p.has("document")?"unknown":
                        RamAudit.equivalent(p.get("approved"),p.get("document"))?"normal":"changed");
                }
                out.add(p);
            }
        }
        return out;
    }
}

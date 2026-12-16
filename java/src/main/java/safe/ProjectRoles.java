package safe;

import com.fasterxml.jackson.databind.node.*;
import java.util.*;
import java.time.Instant;
import static safe.Ledger.*;
import static safe.TestRam.Op.*;
import static safe.TestRam.require;

/** Project console identities are separate from the program user and STS download tickets. */
final class ProjectRoles {
    static final String FAMILY="projectRole";
    static final List<String> TEMPLATE=List.of("view","create","operate","release","image","scale");
    static final Map<String,List<String>> RIGHTS=Map.of(
        "view",List.of("ecs:DescribeInstances","ecs:DescribeInstanceStatus","ecs:DescribeInstanceMonitorData"),
        "operate",List.of("ecs:StartInstance","ecs:StartInstances","ecs:StopInstance","ecs:StopInstances","ecs:RebootInstance","ecs:RebootInstances"),
        "release",List.of("ecs:DeleteInstance","ecs:DeleteInstances"),
        "create",List.of("ecs:RunInstances","ecs:CreateInstance"),
        "image",List.of("ecs:CreateImage"),
        "scale",List.of("ess:DescribeScalingGroups","ess:EnableScalingGroup","ess:DisableScalingGroup","ess:ModifyScalingGroup"));
    final Ledger l;
    ProjectRoles(Ledger l){this.l=l;}
    static ObjectNode statement(ObjectNode doc,List<String> actions,String resource,long until){
        ObjectNode s=doc.withArray("Statement").addObject().put("Effect","Allow").put("Resource",resource);
        var a=s.putArray("Action");actions.forEach(a::add);
        if(until>0)s.withObject("/Condition").putObject("DateLessThan").put("acs:CurrentTime",Instant.ofEpochMilli(until).toString());
        return s;
    }
    static ObjectNode policy(ObjectNode r){
        var doc=JsonNodeFactory.instance.objectNode().put("Version","1");
        String tag=r.get("tag").asText();
        var options=strings(r.path("permissions"));
        check(!options.isEmpty()&&RIGHTS.keySet().containsAll(options));
        long until=r.path("until").asLong();
        for(String option:options){
            var s=statement(doc,RIGHTS.get(option),"*",until);
            var eq=s.withObject("/Condition").putObject("StringEquals");
            if(option.equals("create")||option.equals("image"))eq.put("acs:RequestTag/SafeProject",tag);
            if(!option.equals("create"))eq.put("acs:ResourceTag/SafeProject",tag);
        }
        if(options.contains("create"))statement(doc,List.of("ecs:DescribeRegions","ecs:DescribeZones",
            "ecs:DescribeInstanceTypes","ecs:DescribeAvailableResource"),"*",until);
        if(r.hasNonNull("readSource")){
            for(String prefix:r.get("readSource").asText().split("\\R")){
                if(!prefix.startsWith("oss://"))continue;
                String[] parts=prefix.substring(6).split("/",2);
                String arn="acs:oss:*:*:"+parts[0];
                statement(doc,List.of("oss:GetObject"),arn+"/"+parts[1]+"*",until);
                statement(doc,List.of("oss:ListObjects"),arn,until).withObject("/Condition")
                    .putObject("StringLike").put("oss:Prefix",parts[1]+"*");
            }
        }
        return doc;
    }
    static ObjectNode trust(String arn){
        var doc=JsonNodeFactory.instance.objectNode().put("Version","1");
        doc.putArray("Statement").addObject().put("Effect","Allow").put("Action","sts:AssumeRole")
            .putObject("Principal").putArray("RAM").add(arn);
        return doc;
    }
    static void sync(TestRam ram,Ledger l,ObjectNode r){
        String target=r.get("target").asText();
        String name=ram.checkUser(l,target);
        String uid=ram.targets(l.db).get(target).get("uid").asText();
        require(!r.has("uid")||uid.equals(r.get("uid").asText()),"云账号绑定已变化，请重新申请");
        r.put("uid",uid).put("username",name);
        String role=r.get("role").asText(),access=role+"-access",switcher=role+"-switch";
        String base=ram.operatorArn.substring(0,ram.operatorArn.indexOf(":user/"));
        String arn=base+":role/"+role;
        if(r.path("revoke").asBoolean()){
            ram.write(DetachPolicyFromRole,"RoleName",role,"PolicyType","Custom","PolicyName",access);
            ram.write(DetachPolicyFromUser,"UserName",name,"PolicyType","Custom","PolicyName",switcher);
            require(!ram.direct(name).contains("Custom/"+switcher)&&
                ram.names(ListPoliciesForRole,"RoleName",role,"Policies","Policy").isEmpty(),"撤销结果待核对");
            return;
        }
        var assume=l.mapper.createObjectNode().put("Version","1");
        statement(assume,List.of("sts:AssumeRole"),arn,r.path("until").asLong());
        if(r.path("renew").asBoolean()){
            ram.write(CreatePolicyVersion,"PolicyName",switcher,"PolicyDocument",assume.toString(),"SetAsDefault","true");
            ram.write(CreatePolicyVersion,"PolicyName",access,"PolicyDocument",policy(r).toString(),"SetAsDefault","true");
            require(ram.names(ListPoliciesForRole,"RoleName",role,"Policies","Policy").equals(Set.of("Custom/"+access)),"角色权限回读失败");
            return;
        }
        var principals=trust(base+":user/"+name);
        if(r.has("batch"))((com.fasterxml.jackson.databind.node.ArrayNode)principals.at("/Statement/0/Principal/RAM")).add(ram.operatorArn);
        ram.write(CreateRole,"RoleName",role,"AssumeRolePolicyDocument",principals.toString());
        ram.write(CreatePolicy,"PolicyName",access,"PolicyDocument",policy(r).toString());
        ram.write(CreatePolicy,"PolicyName",switcher,"PolicyDocument",assume.toString());
        ram.write(AttachPolicyToRole,"RoleName",role,"PolicyType","Custom","PolicyName",access);
        ram.write(AttachPolicyToUser,"UserName",name,"PolicyType","Custom","PolicyName",switcher);
        require(ram.names(ListPoliciesForRole,"RoleName",role,"Policies","Policy").equals(Set.of("Custom/"+access))
            &&ram.direct(name).contains("Custom/"+switcher),"角色或切换权限回读失败");
        r.put("arn",arn);
    }
    List<ObjectNode> visible(String actor){
        int person=PEOPLE.indexOf(actor);
        return l.list(FAMILY).stream().filter(r->actor.equals("cto")||
            actor.equals("ceo")&&r.has("batch")||person>=0&&(RAM.getOrDefault(r.path("target").asText(),-1)==person||
            r.path("owner").asText().equals(actor))).map(r->{
                r.remove(List.of("uid","receipts"));
                if("已生效".equals(r.path("status").asText())&&expired(r))r.put("status","已到期");
                return r;
            }).toList();
    }
    static boolean expired(ObjectNode r){return r.path("until").asLong()>0&&r.get("until").asLong()<=System.currentTimeMillis();}
    static boolean live(ObjectNode r){return !Set.of("已驳回","已撤销","已撤回").contains(r.path("status").asText());}
    ObjectNode fresh(String title,String target,String tag,String applicant){
        int id=l.db.queryForObject("select coalesce(max(id),0)+1 from java_requests",Integer.class);
        var r=l.mapper.createObjectNode().put("id",id).put("project",title).put("target",target).put("tag",tag)
            .put("role","safe-"+tag+"-"+UUID.randomUUID().toString().substring(0,8))
            .put("applicant",applicant).put("created",time()).put("status","待审批");
        if(l.test.enabled){
            var t=l.test.targets(l.db).get(target);
            if(t!=null)r.put("uid",t.get("uid").asText()).put("username",t.get("name").asText());
        }
        return r;
    }
    void save(ObjectNode r,String actor,String action){
        r.put("updated",time());
        r.withArray("history").addObject().put("at",time()).put("actor",LOGIN.get(actor)).put("action",action).put("status",r.path("status").asText());
        l.db.update(l.mysql?"insert into java_requests values(?,?,?) as incoming on duplicate key update data=incoming.data":
            "insert into java_requests values(?,?,?) on conflict(id) do update set data=excluded.data",
            r.get("id").asInt(),FAMILY,r.toString());
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",actor,action,r.get("role").asText(),Instant.now().toString(),r.toString());
    }
    void activate(ObjectNode r){
        require(!expired(r),"角色期限已过");
        r.set("policy",policy(r));
        if(!l.test.enabled){r.put("status","本地预览");return;}
        if(!l.test.targets(l.db).containsKey(r.get("target").asText())){
            r.put("status","待绑定账号");return;
        }
        if(l.test.operator==null){r.put("status","待连接");return;}
        r.put("status","已批准");
        l.test.apply(l,FAMILY,r);
        r.put("status","已生效");
    }
    void revoke(ObjectNode r){
        if(r.has("arn")){
            r.put("status","已批准").put("revoke",true);
            l.test.apply(l,FAMILY,r);
        }
        r.put("status","已撤销");
    }
    void command(String actor,ObjectNode d,String proof,String confirmation){
        boolean cto="cto".equals(actor);
        String op=text(d,"operation",16);
        ObjectNode r;
        if(cto){
            l.recheck(actor,proof);
            if(l.test.enabled&&!op.equals("reject"))allow("test-ram".equals(confirmation));
        }
        if(op.equals("request")){
            int root=d.path("root").asInt();
            var project=l.latest(root);
            int owner=l.find("oss",root).get("creator").asInt();
            allow(!project.path("personal").asBoolean()&&(cto||Teams.owners(l,project).contains(TestRam.IDS.get(PEOPLE.indexOf(actor)))));
            String target=text(d,"target",64);
            check(strings(project.get("ids")).contains(target));
            for(var a:l.list(FAMILY))if(a.path("root").asInt()==root&&target.equals(a.get("target").asText())&&live(a))
                throw new Problem(409,"该成员已有角色或待审申请，请先撤销原角色");
            r=fresh(project.get("name").asText(),target,"project-"+root,actor);
            r.put("root",root).put("owner",PEOPLE.get(owner)).put("purpose",text(d,"purpose",400));
            if(d.hasNonNull("until")&&!d.path("until").asText().isBlank()){
                long end=Delivery.stamp(text(d,"until",16));
                require(end>System.currentTimeMillis(),"角色截止时间须晚于当前时间");
                r.put("until",end);
            }
            r.set("permissions",d.path("permissions"));r.set("policy",policy(r));r.set("requested",r.get("permissions").deepCopy());
            if(cto){r.put("by",CTO);activate(r);}
        }else{
            allow(cto);
            r=l.find(FAMILY,d.path("id").asInt());
            current(live(r));
            if(op.equals("revoke"))revoke(r);
            else if(op.equals("reject")){
                current("待审批".equals(r.get("status").asText()));
                r.put("status","已驳回").put("note",text(d,"note",400)).put("by",CTO);
            }else{
                if(op.equals("approve")){
                    current("待审批".equals(r.get("status").asText())&&!r.has("batch"));
                    r.set("permissions",d.path("permissions"));r.put("by",CTO);
                }else check(op.equals("retry")&&Set.of("待绑定账号","待连接").contains(r.get("status").asText()));
                if(r.has("root"))current(strings(l.latest(r.get("root").asInt()).get("ids")).contains(r.get("target").asText()));
                activate(r);
            }
        }
        save(r,actor,switch(op){
            case "request" -> cto?"直接创建":"申请创建";
            case "approve" -> "批准创建";
            case "reject" -> "驳回";
            case "retry" -> "重新下发";
            default -> "撤销角色";
        });
    }
    void guard(int root,List<String> kept,String closing){
        for(var r:l.list(FAMILY)){
            String id=r.get("target").asText();
            if(live(r)&&(id.equals(closing)||root>0&&root==r.path("root").asInt()&&!kept.contains(id)))
                throw new Problem(409,"请先处理该成员的项目角色，再移除成员或注销账号");
        }
    }
    void delivery(ObjectNode b,String op,String actor,String proof,String confirm){
        String key=b.get("batch").asText();
        if(op.equals("delivery-approval")){
            if(l.test.enabled){allow("test-ram".equals(confirm));l.recheck(actor,proof);}
            int index=PEOPLE.stream().map(NAMES::get).toList().indexOf(b.get("sender").asText());
            require(index>=0,"请选择拥有个人工作台身份的交付人员");
            String target=TestRam.IDS.get(index);
            var r=fresh(b.get("title").asText(),target,"delivery-"+key.toLowerCase(Locale.ROOT),actor);
            r.put("batch",key).put("by",LOGIN.get(actor)).put("until",b.at("/authorization/expiresAt").asLong());
            r.put("readSource",b.path("readSource").asText());
            r.set("permissions",l.mapper.valueToTree(TEMPLATE));
            activate(r);save(r,actor,"交付审批自动创建");
            b.put("roleId",r.get("id").asInt());
        }else if(b.has("roleId")){
            var r=l.find(FAMILY,b.get("roleId").asInt());
            if(!live(r))return;
            if(op.equals("stop-delivery")||op.equals("completion")){
                revoke(r);save(r,actor,"交付结束撤销");
            }else if(op.equals("ak-extension-review")&&b.at("/authorization/expiresAt").asLong()!=r.get("until").asLong()){
                r.put("until",b.at("/authorization/expiresAt").asLong());
                if(r.has("arn")){
                    if(l.test.enabled){allow("test-ram".equals(confirm));l.recheck(actor,proof);}
                    r.put("renew",true).put("status","已批准");
                    r.set("policy",policy(r));l.test.apply(l,FAMILY,r);r.remove("renew");r.put("status","已生效");
                }
                save(r,actor,"交付授权延期");
            }
        }
    }
}

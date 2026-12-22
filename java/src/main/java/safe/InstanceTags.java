package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.*;
import static safe.TestRam.require;

final class InstanceTags {
    static final String FAMILY="instanceTags";
    static List<String> approved(Ledger l,ObjectNode team){
        int root=team.path("root").asInt();
        var result=new ArrayList<String>();
        result.add(value(team));
        for(var r:l.list(FAMILY))if(r.path("root").asInt()==root&&"已批准".equals(r.path("status").asText()))
            result.addAll(Ledger.strings(r.path("tags")));
        return result;
    }
    static void request(Ledger l,String actor,ObjectNode data,ObjectNode row){
        Ledger.allow(l.live()&&Ledger.PEOPLE.contains(actor));
        Ledger.fields(data,"root tags reason");
        int root=data.path("root").asInt();
        var team=l.latest(root);
        row.put("root",root).put("applicant",actor).put("project",team.get("name").asText())
            .put("reason",Ledger.text(data,"reason",500)).set("tags",data.path("tags").deepCopy());
        checkRequest(l,row);
    }
    static void checkRequest(Ledger l,ObjectNode row){
        int root=row.get("root").asInt();
        ProgramKeys.owned(l,root,row.get("applicant").asText());
        var team=l.latest(root);
        var tags=Ledger.strings(row.path("tags"));
        require(!tags.isEmpty(),"请至少填写一个标签值");
        var existing=approved(l,team);
        for(String tag:tags){
            require(tag.matches("[\\p{L}0-9_.-]{1,128}")&&!tag.matches("(?i)(project-|delivery-).*"),"请使用精确标签值，不能使用系统保留前缀");
            require(!existing.contains(tag),"该组已有此标签");
        }
        for(var other:l.list(FAMILY)){
            if(other.path("id").equals(row.path("id")))continue;
            if("待审批".equals(other.path("status").asText())&&other.path("root").asInt()==root)
                throw new Ledger.Problem(409,"本组已有待审批的标签申请");
            if("已批准".equals(other.path("status").asText()))
                require(Collections.disjoint(tags,Ledger.strings(other.path("tags"))),"该标签已归属其他组");
        }
    }
    static boolean within(JsonNode val,List<String> allowed){
        if(val.isTextual())return allowed.contains(val.asText());
        if(!val.isArray()||val.isEmpty())return false;
        for(var v:val)if(!v.isTextual()||!allowed.contains(v.asText()))return false;
        return true;
    }
    static void validate(Ledger l,ObjectNode team,ObjectNode row,boolean approved){
        if(team.hasNonNull("deliveryBatch")){
            var prior=DeliveryGroups.previousPolicy(l,row);
            if(prior==null){validate(team,row,approved,List.of(value(team)));return;}
            if(row.path("sharedDelivery").asBoolean())DeliveryGroups.checkExpiry(row,row);
            String field=approved?"approvedDocument":"requestedDocument";
            var delta=row.deepCopy();
            var changes=delta.putObject(field).putArray("Statement");
            var all=row.path(field).path("Statement");
            for(var s:all)if(prior.path("Statement").valueStream().noneMatch(s::equals))changes.add(s);
            if(all.valueStream().anyMatch(s->"ecs:*".equals(s.path("Action").asText())))
                for(var deny:prior.path("Statement"))if("Deny".equals(deny.path("Effect").asText()))
                    require(all.valueStream().anyMatch(deny::equals),"完整管理须保留禁止改标签和密钥绑定的规则");
            validate(team,delta,approved,List.of(value(team)));
        }
        else validateScope(row.path(approved?"approvedDocument":"requestedDocument"),row.path(approved?"approvedScope":"requestedScope"));
    }
    static final String CREATE="acs:RequestTag/", EXISTING="acs:ResourceTag/";
    static final List<String> CREATION_READS=List.of(
        "ecs:DescribeRegions","ecs:DescribeZones","ecs:DescribeInstanceTypes","ecs:DescribeAvailableResource",
        "ecs:DescribeInstanceTypeFamilies","ecs:DescribePrice","ecs:DescribeImages","ecs:DescribeSecurityGroups",
        "ecs:DescribeKeyPairs","ecs:DescribeLaunchTemplates","vpc:DescribeVpcs","vpc:DescribeVSwitches",
        "vpc:DescribeVpcAttribute","vpc:DescribeVSwitchAttributes","vpc:DescribeZones");
    static final List<String> VIEW_READS=List.of("ecs:DescribeRegions","ecs:DescribeZones","ecs:DescribeInstanceTypes",
        "ecs:DescribeImages","ecs:DescribeSecurityGroups","ecs:DescribeTags","vpc:DescribeVpcs","vpc:DescribeVSwitches");
    static final String BEHAVIOR="ecs:ModifyUserBusinessBehavior";
    static final List<String> TAG_WRITES=List.of("ecs:TagResources","ecs:UntagResources","ecs:CreateTags","ecs:DeleteTags");
    static final List<String> RELEASE=List.of("ecs:DeleteInstance","ecs:DeleteInstances","ecs:ModifyInstanceAutoReleaseTime");
    static void checkRelease(JsonNode doc,JsonNode rule){
        var decisions=doc.path("Statement").valueStream().filter(d->
            d.path("Action").isArray()&&d.path("Action").size()==RELEASE.size()
            &&d.path("Resource").equals(rule.path("Resource"))&&d.path("Condition").equals(rule.path("Condition"))
            &&Ledger.strings(d.path("Action")).containsAll(RELEASE)).toList();
        require(decisions.size()==1,"请在完整管理卡片中单独确认释放权限，标签、地域和期限必须一致");
    }
    static boolean protectedFull(JsonNode doc,JsonNode rule){
        if(!rule.path("Action").asText().equals("ecs:*"))return false;
        var eq=rule.at("/Condition/StringEquals");
        require(!eq.isEmpty()&&eq.properties().stream().allMatch(e->e.getKey().startsWith(EXISTING)
            &&e.getKey().length()>EXISTING.length()&&!e.getKey().matches(".*[?*].*")&&!e.getValue().toString().matches(".*[?*].*")),
            "完整管理必须指定精确的已有资源标签");
        checkRelease(doc,rule);
        var limit=rule.at("/Condition/DateLessThan");
        require(doc.path("Statement").valueStream().anyMatch(d->"Deny".equals(d.path("Effect").asText())
            &&"*".equals(d.path("Resource").asText())&&d.path("Action").isArray()
            &&d.path("Condition").size()==(limit.isMissingNode()?0:1)&&limit.equals(d.at("/Condition/DateLessThan"))
            &&Ledger.strings(d.path("Action")).containsAll(TAG_WRITES)),"完整管理必须同时禁止修改 ECS 标签，且期限一致");
        return true;
    }
    static boolean instanceList(String action,JsonNode rule){
        return action.equalsIgnoreCase("ecs:DescribeInstances")&&"*".equals(rule.path("Resource").asText())
            &&rule.path("Condition").properties().stream().allMatch(e->e.getKey().equals("DateLessThan"));
    }
    // Only the security group side of binding may omit tags. Never exempt instance ARNs.
    static boolean bindingTarget(JsonNode rule){
        var ops=rule.path("Action");
        if(!ops.isArray()||ops.size()>3)return false;
        var actions=ops.valueStream().map(JsonNode::asText).toList();
        return (actions.equals(List.of("ecs:LeaveSecurityGroup"))
            ||actions.equals(List.of("ecs:JoinSecurityGroup","ecs:LeaveSecurityGroup"))
                ||actions.equals(List.of("ecs:JoinSecurityGroup","ecs:LeaveSecurityGroup","ecs:ModifyInstanceAttribute")))
            &&rule.path("Resource").asText().matches("acs:ecs:(?:[a-z0-9-]+|[*]):[0-9]+:securitygroup/[*]")
            &&rule.path("Condition").properties().stream().allMatch(e->e.getKey().equals("DateLessThan"));
    }
    static boolean auxiliary(String action){
        return "ecs-workbench:ChatMessages".equalsIgnoreCase(action)||"ecs:DescribeSnapshotBusinessStatus".equalsIgnoreCase(action)
            ||"ecs:DescribeDisks".equalsIgnoreCase(action)||"ecs:DescribeSnapshots".equalsIgnoreCase(action)
            ||"ecs:DescribeNetworkInterfaces".equalsIgnoreCase(action)
            ||"ecs:ListTagResources".equalsIgnoreCase(action)||"tag:ListTagKeys".equalsIgnoreCase(action)||"tag:ListTagValues".equalsIgnoreCase(action)
            ||BEHAVIOR.equalsIgnoreCase(action)||CREATION_READS.stream().anyMatch(action::equalsIgnoreCase)||VIEW_READS.stream().anyMatch(action::equalsIgnoreCase);
    }
    static void validateScope(JsonNode doc,JsonNode scope){
        boolean global=!scope.isMissingNode()&&!scope.isEmpty();
        if(global){
            require(scope.isObject()&&scope.size()<=20,"请核对申请标签");
            scope.properties().forEach(e->{
                require(e.getKey().matches("[\\p{L}0-9_.-]{1,128}")&&!e.getKey().toLowerCase(Locale.ROOT).startsWith("aliyun"),"无效的标签键");
                var vs=e.getValue();
                require(vs.isArray()&&!vs.isEmpty()&&vs.valueStream().allMatch(v->v.isTextual()&&v.asText().matches("[\\p{L}0-9_.-]{1,128}")),"请填写精确标签值");
            });
        }
        boolean scoped=global;
        var broad=new HashSet<String>();
        var narrow=new HashSet<String>();
        for(var rule:doc.path("Statement")){
            if(!"Allow".equals(rule.path("Effect").asText()))continue;
            var eq=rule.at("/Condition/StringEquals");
            var actions=rule.path("Action");
            for(var a:actions.isArray()?actions:List.of(actions)){
                String op=a.asText().toLowerCase(Locale.ROOT);
                if(auxiliary(op)||instanceList(op,rule)||bindingTarget(rule))continue;
                String prefix=prefix(op,eq);
                if(op.equals("ecs:modifyinstanceattribute")&&(global||eq.properties().stream().anyMatch(e->e.getKey().startsWith(EXISTING))))
                    require(rule.path("Resource").asText().matches("acs:ecs:(?:[a-z0-9-]+|[*]):[0-9]+:securitygroup/[*]"),"换绑授权只适用于安全组资源");
                if((global||eq.properties().stream().anyMatch(e->e.getKey().startsWith(CREATE)||e.getKey().startsWith(EXISTING)))&&(op.equals("ecs:createimage")||op.equals("ecs:createsnapshot"))){
                    boolean image=op.equals("ecs:createimage");
                    String type=prefix.equals(CREATE)?(image?"image":"snapshot"):(image?"instance":"disk");
                    String resource=rule.path("Resource").asText();
                    require(resource.matches("acs:ecs:[^:]+:[^:]+:"+type+"/[^/]+"),"创建镜像和快照时，请分别限制源资源与新资源标签");
                }
                boolean tagged=eq.properties().stream().anyMatch(e->e.getKey().startsWith(CREATE)||e.getKey().startsWith(EXISTING));
                if(!global&&!tagged){broad.add(op);continue;}
                if(!global&&!op.startsWith("ecs:")&&!((op.equals("ecs-workbench:loginecsinstance")||op.equals("ecs-workbench:logininstance"))&&eq.properties().stream().anyMatch(e->e.getKey().startsWith(EXISTING)))){broad.add(op);continue;}
                if(op.equals("ecs:*"))require(protectedFull(doc,rule),"请单独配置标签管理");
                require(!prefix.isEmpty(),"此操作不能套用实例标签，请分开申请："+op);
                var tags=eq.properties().stream().filter(e->e.getKey().startsWith(prefix)).toList();
                require(!tags.isEmpty()&&tags.size()<=20,"请核对创建或已有实例的标签条件");
                for(var e:tags){
                    var val=e.getValue();
                    require(e.getKey().length()>prefix.length()&&!e.getKey().matches(".*[?*].*")&&!val.toString().matches(".*[?*].*"),"请使用精确标签");
                }
                if(global)scope.properties().forEach(e->require(within(eq.path(prefix+e.getKey()),Ledger.strings(e.getValue())),"授权超出申请标签范围"));
                scoped=true;narrow.add(op);
            }
        }
        if(scoped)for(String op:broad)
            require(!op.equals("*")&&!op.matches(".*[?*].*:.*|(?:ecs|tag|ecs-workbench):.*[?*].*")&&!op.matches("(ecs|tag):(tagresources|untagresources|createtags|deletetags|addtags|removetags)")&&!narrow.contains(op)&&!(narrow.contains("ecs:*")&&(op.startsWith("ecs:")||op.equals("ecs-workbench:logininstance")||op.equals("ecs-workbench:loginecsinstance"))),
                "标签授权不能混用全权、改标签或同操作的无限制授权："+op);
    }
    static String delivery(String batch){return "delivery-"+batch.toLowerCase(Locale.ROOT);}
    static String resourceValue(JsonNode instance){
        for(var pair:instance.at("/Tags/Tag"))
            if("SafeProject".equals(pair.path("TagKey").asText()))return pair.path("TagValue").asText();
        return "";
    }
    static String value(ObjectNode team){
        return team.hasNonNull("deliveryBatch")?delivery(team.get("deliveryBatch").asText()):"project-"+team.path("root").asInt();
    }
    static String prefix(String action,JsonNode eq){
        if(action.equalsIgnoreCase("ecs:CreateImage")||action.equalsIgnoreCase("ecs:CreateSnapshot"))
            return eq.properties().stream().anyMatch(e->e.getKey().startsWith(CREATE))?CREATE:EXISTING;
        if(action.equalsIgnoreCase("ecs:DescribeInstances")&&eq.properties().stream().anyMatch(e->e.getKey().startsWith(CREATE)))return CREATE;
        return prefix(action);
    }
    static String prefix(String action){
        return switch(action.toLowerCase(Locale.ROOT)){
            case "ecs-workbench:logininstance","ecs-workbench:loginecsinstance","ecs:*","ecs:deleteimage","ecs:deletekeypairs" -> EXISTING;
            case "ecs:runinstances","ecs:createinstance","ecs:createsecuritygroup","ecs:createkeypair","ecs:importkeypair" -> CREATE;
            case "ecs:modifyinstanceattribute","ecs:describesecuritygroupattribute","ecs:authorizesecuritygroup","ecs:authorizesecuritygroupegress",
                 "ecs:revokesecuritygroup","ecs:revokesecuritygroupegress","ecs:modifysecuritygrouprule",
                 "ecs:modifysecuritygroupegressrule","ecs:deletesecuritygroup","ecs:joinsecuritygroup","ecs:leavesecuritygroup" -> EXISTING;
            case "ecs:describeinstances","ecs:describeinstancestatus","ecs:describeinstancemonitordata",
                 "ecs:startinstance","ecs:startinstances","ecs:stopinstance","ecs:stopinstances",
                 "ecs:rebootinstance","ecs:rebootinstances","ecs:deleteinstance","ecs:deleteinstances","ecs:modifyinstanceautoreleasetime" -> EXISTING;
            default -> "";
        };
    }
    static void validate(ObjectNode team,ObjectNode row,boolean approved){
        validate(team,row,approved,List.of(value(team)));
    }
    static void validate(ObjectNode team,ObjectNode row,boolean approved,List<String> allowed){
        String expected=value(team);
        row.put("instanceTag",expected);
        var doc=row.path(approved?"approvedDocument":"requestedDocument");
        for(var rule:doc.path("Statement")){
            if(!"Allow".equals(rule.path("Effect").asText()))continue;
            var actions=rule.path("Action");
            for(var a:actions.isArray()?actions:List.of(actions)){
                String action=a.asText().toLowerCase(Locale.ROOT);
                require(action.equals("ecs:*")&&protectedFull(doc,rule)||!action.equals("*")&&!action.matches(".*[?*].*:.*")&&
                    !action.matches("ecs:.*[?*].*|(?:ecs|tag):(tagresources|untagresources|createtags|deletetags|addtags|removetags)"),
                    "请使用具体 ECS 操作，不能通过通配符或改标签权限绕过项目范围");
                if(instanceList(action,rule)||bindingTarget(rule))continue;
                String p=prefix(action,rule.at("/Condition/StringEquals"));
                if(p.isEmpty()){
                    require(!action.startsWith("ecs:")||auxiliary(action)
                        ||action.equals("ecs:createimage")&&within(rule.at("/Condition/StringEquals").path(CREATE+"SafeProject"),allowed)
                        &&within(rule.at("/Condition/StringEquals").path(EXISTING+"SafeProject"),allowed),
                        "此 ECS 操作尚未核实实例标签范围，不能下发："+action);
                    continue;
                }
                var eq=rule.at("/Condition/StringEquals");
                String key=p+"SafeProject";
                if(!approved&&"create".equals(team.path("teamOp").asText())&&team==row&&"project-pending".equals(eq.path(key).asText()))
                    ((ObjectNode)eq).put(key,expected);
                require(within(eq.path(key),allowed),"实例操作只能使用本组已批准的 "+key+"，请检查标签选择");
            }
        }
    }
    static void session(ObjectNode grant,String key,String value){
        session(grant,key,value,List.of(value(grant)));
    }
    static void session(ObjectNode grant,String key,String value,List<String> allowed){
        require(!grant.path("personal").asBoolean()&&grant.has("approvedDocument"),"只能从项目共享 RAM 授权创建实例会话");
        require(key!=null&&key.matches("[A-Za-z0-9_.-]{1,64}")&&value!=null&&value.matches("[\\p{L}0-9_.-]{1,128}"),"请填写精确的标签键和值");
        require(!key.equalsIgnoreCase("SafeProject")||key.equals("SafeProject")&&allowed.contains(value),"未批准的组标签");
        ObjectNode doc=((ObjectNode)grant.get("approvedDocument")).deepCopy();
        var list=doc.putArray("Statement");
        for(var r:grant.at("/approvedDocument/Statement")){
            if("Deny".equals(r.path("Effect").asText())){list.add(r);continue;}
            var actions=r.path("Action");
            String p=prefix((actions.isArray()?actions.path(0):actions).asText());
            if(p.isEmpty()||!TestRam.matchesAll(actions,p.equals(CREATE)?"ecs:(RunInstances|CreateInstance)":
                "ecs:(DescribeInstances|StartInstances?|StopInstances?|RebootInstances?|DeleteInstances?)"))continue;
            ObjectNode copy=((ObjectNode)r).deepCopy();
            var eq=copy.at("/Condition/StringEquals");
            if(!within(eq.path(p+"SafeProject"),allowed))continue;
            if(eq.has(p+key)&&!within(eq.path(p+key),List.of(value))&&
                !(eq.path(p+key).isArray()&&eq.path(p+key).valueStream().anyMatch(v->value.equals(v.textValue()))))continue;
            ((ObjectNode)eq).put(p+key,value);
            list.add(copy);
        }
        require(list.valueStream().anyMatch(r->"Allow".equals(r.path("Effect").asText())),"没有匹配该标签的实例授权");
        if(list.valueStream().anyMatch(r->r.path("Effect").asText().equals("Allow")&&
            TestRam.matchesAll(r.path("Action"),"ecs:(RunInstances|CreateInstance)"))){
            // Console preferences are never needed by the program session.
            for(var r:grant.at("/approvedDocument/Statement")){
                if(!"Allow".equals(r.path("Effect").asText())||!r.path("Action").isArray())continue;
                var ops=r.path("Action").valueStream().map(JsonNode::asText).toList();
                if(!ops.containsAll(CREATION_READS)||!ops.stream().allMatch(op->auxiliary(op)||instanceList(op,r)))continue;
                var query=((ObjectNode)r).deepCopy();
                var reads=query.putArray("Action");
                CREATION_READS.forEach(reads::add);
                list.add(query);
            }
        }
        grant.set("sessionDocument",doc);
    }
}

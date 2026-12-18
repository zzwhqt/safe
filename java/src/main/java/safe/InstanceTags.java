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
        validate(team,row,approved,approved(l,team));
    }
    static final String CREATE="acs:RequestTag/", EXISTING="acs:ResourceTag/";
    static final List<String> CREATION_READS=List.of(
        "ecs:DescribeRegions","ecs:DescribeZones","ecs:DescribeInstanceTypes","ecs:DescribeAvailableResource",
        "ecs:DescribeInstanceTypeFamilies","ecs:DescribePrice","ecs:DescribeImages","ecs:DescribeSecurityGroups",
        "ecs:DescribeKeyPairs","ecs:DescribeLaunchTemplates","vpc:DescribeVpcs","vpc:DescribeVSwitches",
        "vpc:DescribeVpcAttribute","vpc:DescribeVSwitchAttributes","vpc:DescribeZones");
    static String delivery(String batch){return "delivery-"+batch.toLowerCase(Locale.ROOT);}
    static String resourceValue(JsonNode instance){
        for(var pair:instance.at("/Tags/Tag"))
            if("SafeProject".equals(pair.path("TagKey").asText()))return pair.path("TagValue").asText();
        return "";
    }
    static String value(ObjectNode team){
        return team.hasNonNull("deliveryBatch")?delivery(team.get("deliveryBatch").asText()):"project-"+team.path("root").asInt();
    }
    static String prefix(String action){
        return switch(action.toLowerCase(Locale.ROOT)){
            case "ecs:runinstances","ecs:createinstance" -> CREATE;
            case "ecs:describeinstances","ecs:describeinstancestatus","ecs:describeinstancemonitordata",
                 "ecs:startinstance","ecs:startinstances","ecs:stopinstance","ecs:stopinstances",
                 "ecs:rebootinstance","ecs:rebootinstances","ecs:deleteinstance","ecs:deleteinstances" -> EXISTING;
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
                require(!action.equals("*")&&!action.matches(".*[?*].*:.*")&&
                    !action.matches("ecs:.*[?*].*|(?:ecs|tag):(tagresources|untagresources|createtags|deletetags|addtags|removetags)"),
                    "请使用具体 ECS 操作，不能通过通配符或改标签权限绕过项目范围");
                String p=prefix(action);
                if(p.isEmpty()){
                    require(!action.startsWith("ecs:")||CREATION_READS.stream().anyMatch(action::equalsIgnoreCase)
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
            for(var r:grant.at("/approvedDocument/Statement"))
                if("Allow".equals(r.path("Effect").asText())&&r.path("Action").isArray()&&
                    r.path("Action").size()==CREATION_READS.size()&&r.path("Action").valueStream().allMatch(a->CREATION_READS.contains(a.asText())))
                    list.add(r);
        }
        grant.set("sessionDocument",doc);
    }
}

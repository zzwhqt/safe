package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.*;
import static safe.TestRam.require;

final class InstanceTags {
    static final String CREATE="acs:RequestTag/", EXISTING="acs:ResourceTag/";
    static String delivery(String batch){return "delivery-"+batch.toLowerCase(Locale.ROOT);}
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
                if(p.isEmpty())continue;
                var eq=rule.at("/Condition/StringEquals");
                String key=p+"SafeProject";
                if(!approved&&"create".equals(team.path("teamOp").asText())&&team==row&&"project-pending".equals(eq.path(key).asText()))
                    ((ObjectNode)eq).put(key,expected);
                require(expected.equals(eq.path(key).textValue()),"实例操作须包含 "+key+" = "+expected+"，请使用添加 ECS 权限表单");
            }
        }
    }
    static void session(ObjectNode grant,String key,String value){
        require(!grant.path("personal").asBoolean()&&grant.has("approvedDocument"),"只能从项目共享 RAM 授权创建实例会话");
        require(key!=null&&key.matches("[A-Za-z0-9_.-]{1,64}")&&value!=null&&value.matches("[A-Za-z0-9_.-]{1,128}"),"请填写精确的标签键和值");
        String project=value(grant);
        require(!key.equalsIgnoreCase("SafeProject")||key.equals("SafeProject")&&value.equals(project),"不能更换所属组标签");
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
            if(!project.equals(eq.path(p+"SafeProject").textValue()))continue;
            if(eq.has(p+key)&&!value.equals(eq.path(p+key).textValue()))continue;
            ((ObjectNode)eq).put(p+key,value);
            list.add(copy);
        }
        require(list.valueStream().anyMatch(r->"Allow".equals(r.path("Effect").asText())),"没有匹配该标签的实例授权");
        grant.set("sessionDocument",doc);
    }
}

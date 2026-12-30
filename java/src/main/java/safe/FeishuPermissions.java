package safe;

import com.fasterxml.jackson.databind.JsonNode;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.*;
import static safe.PolicyDraft.entries;

/** Card display only. Neither authorization decisions nor the model consume these rows. */
final class FeishuPermissions {
    private enum Level { 高风险, 待核实, 中风险, 低风险 }
    private record Item(Level level,String name,String operation){}
    private final Map<Item,Integer> counts=new LinkedHashMap<>();

    static List<String> numbered(JsonNode row,JsonNode prior){
        var list=new FeishuPermissions();
        boolean timed=row.path("until").asLong()>0;
        var policies=row.path("requestedPolicies");
        var rules=row.at("/requestedDocument/Statement");
        for(var policy:policies)list.policy(policy.asText(),false);
        for(var policy:row.path("requestedRemove"))list.policy(policy.asText(),true);
        for(var rule:rules)list.rule(rule,timed,false);
        if(prior!=null&&prior.at("/approvedDocument/Statement").isArray()){
            var current=new HashSet<>(rules.valueStream().toList());
            for(var rule:prior.at("/approvedDocument/Statement"))
                if(!current.contains(rule))list.rule(rule,prior.path("until").asLong()>0,true);
            var selected=new HashSet<>(policies.valueStream().toList());
            if(policies.isArray())for(var policy:prior.path("policies"))
                if(!selected.contains(policy))list.policy(policy.asText(),true);
        }
        var result=new ArrayList<String>();
        int bytes=0;
        var sorted=list.counts.keySet().stream().sorted(Comparator.comparing(Item::level)).toList();
        for(var item:sorted){
            int n=list.counts.get(item);
            String line=(result.size()+1)+". 【"+item.level()+"】"+item.name()+(n>1?" × "+n:"");
            bytes+=line.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
            if(bytes>8000){
                result.add("另有 "+(sorted.size()-result.size())+" 项，请在工作台核对完整申请。");
                break;
            }
            result.add(line);
        }
        return result;
    }

    private void policy(String id,boolean remove){
        String name=id.startsWith("System/")?id.substring(7):id;
        Level level=Level.待核实;
        if(!remove&&!name.startsWith("Custom/")){
            if(name.endsWith("FullAccess")||name.endsWith("AdministratorAccess"))level=Level.高风险;
            else if(name.endsWith("ReadOnlyAccess"))level=Level.中风险;
        }
        String label=switch(name){
            case "AliyunEIPFullAccess" -> "弹性公网 IP 全权管理";
            case "AliyunOSSFullAccess" -> "OSS 全权管理";
            case "AliyunOSSReadOnlyAccess" -> "OSS 只读";
            case "AliyunECSReadOnlyAccess" -> "ECS 只读";
            default -> FeishuCard.safe(name)&&name.length()<=80?name:"策略名称请在工作台核对";
        };
        counts.merge(new Item(level,(remove?"移除策略 ":"策略 ")+label,id),1,Integer::sum);
    }

    private void rule(JsonNode rule,boolean timed,boolean remove){
        boolean deny="Deny".equals(rule.path("Effect").asText());
        String prefix=(remove?"移除":"")+(deny?"拒绝 ":"");
        if(rule.has("NotAction")){
            counts.merge(new Item(Level.高风险,prefix+"排除式授权","NotAction"),1,Integer::sum);
            return;
        }
        var deadline=rule.at("/Condition/DateLessThan/acs:CurrentTime");
        if(deadline.isTextual())try{
            Instant.parse(deadline.textValue());
            timed=true;
        }catch(DateTimeException ignored){/* Do not count an invalid time as a limit. */}
        for(var action:entries(rule.path("Action"))){
            String name=action.asText("");
            Level level=deny?(remove?Level.高风险:Level.待核实):level(rule,action,timed);
            counts.merge(new Item(level,prefix+label(name),name.toLowerCase(Locale.ROOT)),1,Integer::sum);
        }
    }

    private static Level level(JsonNode rule,JsonNode action,boolean timed){
        if(!"Allow".equals(rule.path("Effect").asText())||!rule.has("Resource"))return Level.待核实;
        if(PolicyDraft.needsNote(rule,List.of(action)))return Level.高风险;
        for(var resource:entries(rule.path("Resource"))){
            String arn=resource.asText("");
            if(arn.isBlank())return Level.待核实;
            if(!PolicyDraft.OSS_RESOURCE.matcher(arn).matches()&&(arn.contains("*")||arn.contains("?"))){
                String id=arn.substring(arn.lastIndexOf(':')+1);
                if(id.contains("*")||id.contains("?"))return Level.高风险;
            }
        }
        String op=action.asText("").toLowerCase(Locale.ROOT);
        if(op.matches("ram:(create|update|set|modify|add|remove|attach|detach|change).*")||
            op.matches(".*:(put|set|update|modify)(.*policy|.*acl|.*permissions?)"))return Level.高风险;
        if(!op.matches("(oss|ecs|vpc|ram|cms|bss|bssopenapi|ess|rds|slb|log|actiontrail):[a-z0-9]+"))
            return Level.待核实;
        if(op.matches(".*:(get|list|describe|query).*")){
            if(op.matches(".*(secret|password|token|credential|accesskey).*"))return Level.待核实;
            return timed?Level.低风险:Level.中风险;
        }
        if(op.matches(".*:(put|create|modify|update|start|stop|reboot|run|upload|abort|complete|attach|detach|bind|unbind|allocate|associate|unassociate).*"))
            return Level.中风险;
        return Level.待核实;
    }

    private static String label(String name){
        return switch(name.toLowerCase(Locale.ROOT)){
            case "*" -> "全部操作";
            case "oss:getobject" -> "下载 OSS 文件";
            case "oss:listobjects" -> "列举 OSS 文件";
            case "oss:listbuckets" -> "列举 OSS 桶";
            case "oss:getbucketlocation" -> "查询 OSS 桶地域";
            case "oss:putobject" -> "上传 OSS 文件";
            case "oss:deleteobject" -> "删除 OSS 文件";
            case "oss:deletebucket" -> "删除 OSS 桶";
            case "ecs:describeinstances" -> "查询 ECS 实例";
            case "ecs:deleteinstance" -> "释放 ECS 实例";
            case "ecs:runinstances" -> "创建 ECS 实例";
            case "ecs:startinstance" -> "启动 ECS 实例";
            case "ecs:stopinstance" -> "停止 ECS 实例";
            case "vpc:releaseeipaddress" -> "释放弹性公网 IP";
            default -> FeishuCard.safe(name)&&name.length()<=80&&name.matches("[A-Za-z0-9_-]+:[A-Za-z0-9_*?-]+")
                ?name:"操作名称请在工作台核对";
        };
    }
}

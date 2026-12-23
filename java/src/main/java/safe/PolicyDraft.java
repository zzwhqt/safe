package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import static java.nio.charset.StandardCharsets.UTF_8;
import static safe.Ledger.*;
import java.util.*;

final class PolicyDraft {
    static void shared(ObjectNode input,ObjectNode row,boolean approved){
        shared(input,row,approved,null);
    }
    static void shared(ObjectNode input,ObjectNode row,boolean approved,JsonNode prior){
        save(input,row,approved,true,prior);
        var notes=input.path("notes");
        var statements=input.at("/document/Statement");
        if(!notes.isArray()||notes.size()!=statements.size())
            throw new Problem(422,"请为每张共享权限卡片填写用途");
        for(var note:notes)if(!note.isTextual()||note.asText().isBlank()||note.asText().length()>300)
            throw new Problem(422,"每张共享权限卡片需要 1 到 300 字的用途");
        row.set(approved?"approvedNotes":"requestedNotes",notes.deepCopy());
    }
    static void save(ObjectNode input,ObjectNode row,boolean approved,boolean empty){
        save(input,row,approved,empty,null);
    }
    static void save(ObjectNode input,ObjectNode row,boolean approved,boolean empty,JsonNode prior){
        var doc=input.path("document").deepCopy();
        String key=approved?"approvedScope":"requestedScope";
        if(doc instanceof ObjectNode obj&&obj.has("applicationTags")){
            var tags=obj.remove("applicationTags");
            check(tags.isObject());
            row.set(key,tags);
        }
        if(row.has(key))InstanceTags.validateScope(doc,row.get(key));
        parts(doc,empty,prior!=null);
        for(var rule:doc.path("Statement")){
            if(prior!=null&&prior.path("Statement").valueStream().anyMatch(rule::equals))continue;
            var actions=rule.path("Action");
            if("Allow".equals(rule.path("Effect").asText())&&(actions.isArray()?actions.valueStream():java.util.stream.Stream.of(actions))
                .anyMatch(a->a.asText().matches("(?i)ecs:(Create|Import)KeyPair"))){
                var eq=rule.at("/Condition/StringEquals");
                var tags=eq.properties().stream().filter(e->e.getKey().startsWith(InstanceTags.CREATE)).toList();
                TestRam.require(!tags.isEmpty()&&tags.stream().allMatch(e->{
                    var v=e.getValue();
                    return e.getKey().substring(InstanceTags.CREATE.length()).matches("[\\p{L}0-9_.-]{1,128}")&&
                        (!v.isArray()||!v.isEmpty())&&(v.isArray()?v.valueStream():java.util.stream.Stream.of(v))
                            .allMatch(x->x.isTextual()&&!x.asText().isBlank()&&!x.asText().matches(".*[?*].*"));
                }),"创建或导入密钥对必须指定请求标签，请移除旧授权并重新添加带标签的实例权限");
            }
            if("Allow".equals(rule.path("Effect").asText())&&"ecs:*".equals(rule.path("Action").asText())
                    &&rule.at("/Condition/StringEquals").properties().stream().anyMatch(e->e.getKey().startsWith(InstanceTags.EXISTING)))
                InstanceTags.protectedFull(doc,rule);
        }
        var guards=input.path("guards");
        OssGuard.scopes(guards,doc);
        if(approved&&row.has("requestedGuards"))check(guards.isArray());
        if(guards.isArray())row.set(approved?"approvedGuards":"requestedGuards",guards.deepCopy());
        row.set(approved?"approvedDocument":"requestedDocument",doc.deepCopy());
    }
    // Keep each statement and its conditions intact. A single approved document may span two delivery policies.
    static List<JsonNode> parts(JsonNode doc,boolean empty,boolean delivery){
        if(!delivery||doc.toString().getBytes(UTF_8).length<=6144){
            validate(doc,empty);
            return doc.path("Statement").isEmpty()?List.of():List.of(doc);
        }
        fields(doc,"Version Statement");
        check("1".equals(doc.path("Version").textValue())&&doc.path("Statement").isArray());
        var result=new ArrayList<JsonNode>();
        var part=com.fasterxml.jackson.databind.node.JsonNodeFactory.instance.objectNode().put("Version","1");
        var rows=part.putArray("Statement");
        for(var rule:doc.path("Statement")){
            rows.add(rule);
            if(part.toString().getBytes(UTF_8).length>6144){
                rows.remove(rows.size()-1);
                if(rows.isEmpty()||!result.isEmpty())throw new Problem(422,"单条规则超过 6144 字节或交付授权超过两份策略，请缩小范围");
                validate(part,false);
                result.add(part);
                part=part.objectNode().put("Version","1");
                rows=part.putArray("Statement").add(rule);
            }
        }
        validate(part,false);
        result.add(part);
        return result;
    }
    static Map<String,JsonNode> named(String name,JsonNode doc,boolean delivery){
        var named=new LinkedHashMap<String,JsonNode>();
        for(var part:parts(doc,true,delivery))
            named.put("Custom/"+name+(named.isEmpty()?"":"-2"),part);
        return named;
    }
    static void validate(JsonNode doc,boolean empty){
        fields(doc,"Version Statement");
        if(!"1".equals(doc.path("Version").textValue())||!doc.path("Statement").isArray()
                ||(!empty&&doc.path("Statement").isEmpty()))
            throw new Problem(422,"请提供 Version 为字符串 1 的策略及有效 Statement 列表");
        if(doc.toString().getBytes(UTF_8).length>6144)throw new Problem(422,"策略为 "+doc.toString().getBytes(UTF_8).length+" 字节，超出 6144 字节，请缩小范围");
        for(var s:doc.path("Statement")){
            fields(s,"Effect Action Resource Condition");
            check(java.util.Set.of("Allow","Deny").contains(s.path("Effect").asText()));
            values(s.path("Action"));values(s.path("Resource"));
            if(s.has("Condition")){
                var conditions=s.get("Condition");
                check(conditions.isObject()&&!conditions.isEmpty());
                for(var group:conditions){
                    check(group.isObject()&&!group.isEmpty());
                    group.forEach(PolicyDraft::values);
                }
            }
        }
    }
    static void values(JsonNode n){
        if(n.isArray()){
            check(!n.isEmpty());
            for(var v:n)check(v.isTextual()&&!v.textValue().isBlank());
        }else check(n.isTextual()&&!n.textValue().isBlank());
    }
}

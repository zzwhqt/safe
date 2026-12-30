package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import static java.nio.charset.StandardCharsets.UTF_8;
import static safe.Ledger.*;
import java.util.*;
import java.util.regex.Pattern;

final class PolicyDraft {
    static void shared(ObjectNode input,ObjectNode row,boolean approved){
        shared(input,row,approved,null);
    }
    static void shared(ObjectNode input,ObjectNode row,boolean approved,JsonNode prior){
        save(input,row,approved,true,prior,true);
        var statements=input.at("/document/Statement");
        var notes=input.path("notes");
        if(input.has("notes")&&(!notes.isArray()||notes.size()!=statements.size()))
            throw new Problem(422,"共享权限用途与规则数量不一致，请重新核对");
        var saved=row.arrayNode();
        for(int i=0;i<statements.size();i++){
            String text=input.has("notes")?notes.get(i).textValue():"";
            if(text==null||text.length()>300)
                throw new Problem(422,"第 "+(i+1)+" 条共享权限规则的用途须为 300 字以内的文本");
            if(text.isBlank()&&needsNote(statements.get(i)))
                throw new Problem(422,"第 "+(i+1)+" 条规则涉及高危或通配权限，请填写对应卡片的授权用途");
            saved.add(text.isBlank()?"":text);
        }
        row.set(approved?"approvedNotes":"requestedNotes",saved);
    }
    // Keep the editor's needsNote in review.js in sync. Check the submitted rules, never the card title.
    private static final Pattern RISK_ACTION=Pattern.compile(
        "[*?]|:(?:Batch)?(?:Delete|Release|Grant|Revoke|Authorize)|^ecs:ModifyInstanceAutoReleaseTime|^sts:AssumeRole"+
        "|^ram:(?:Attach|Detach|PassRole|AddUserToGroup|RemoveUserFromGroup|SetDefaultPolicyVersion|SetSecurityPreference|UpdateAssumeRolePolicy|CreateVirtualMFADevice|(?:Create|Update)(?:User|Group|Role|Policy))"+
        "|:(?:Create|Update|Modify|Change|Set|Reset|Import|Rotate|Attach|Detach|Bind|Unbind|Enable|Disable|Put)(?:AccessKey|LoginProfile|Password|KeyPair|MFADevice|Secret|Credential)"+
        "|^oss:Put(?:BucketPolicy|BucketAcl|ObjectAcl|BucketPublicAccessBlock|BucketOverwriteConfig)",Pattern.CASE_INSENSITIVE);
    static final Pattern OSS_RESOURCE=Pattern.compile("^acs:oss:[^:]*:[^:]*:([^/]+)(?:/(.*))?$",Pattern.CASE_INSENSITIVE);
    static Iterable<JsonNode> entries(JsonNode value){
        return value.isArray()?value:List.of(value);
    }
    private static boolean scopedListing(JsonNode rule){
        for(String op:List.of("StringLike","StringEquals")){
            var prefixes=rule.path("Condition").path(op).path("oss:Prefix");
            if(prefixes.isMissingNode())continue;
            boolean scoped=true;
            for(var prefix:entries(prefixes)){
                var value=prefix.asText();
                if(value.isBlank()||value.startsWith("*")||value.startsWith("?"))scoped=false;
            }
            if(scoped)return true;
        }
        return false;
    }
    private static boolean needsNote(JsonNode rule){
        return needsNote(rule,entries(rule.path("Action")));
    }
    static boolean needsNote(JsonNode rule,Iterable<JsonNode> actions){
        if(!"Allow".equals(rule.path("Effect").asText()))return false;
        if(rule.has("NotAction"))return true;
        boolean listing=false;
        for(var action:actions){
            String name=action.asText().strip();
            if(RISK_ACTION.matcher(name).find())return true;
            if(name.matches("(?i)oss:List(Objects|ObjectVersions|MultipartUploads)"))listing=true;
        }
        String bucket=null;
        for(var resource:entries(rule.get("Resource"))){
            String arn=resource.asText().strip();
            if("*".equals(arn))return true;
            var oss=OSS_RESOURCE.matcher(arn);
            if(!oss.matches())continue;
            String name=oss.group(1),path=oss.group(2);
            if(name.contains("*")||name.contains("?")||bucket!=null&&!name.equals(bucket))return true;
            bucket=name;
            if(path==null?listing&&!scopedListing(rule):path.matches("[*?]*"))return true;
        }
        return false;
    }
    static void save(ObjectNode input,ObjectNode row,boolean approved,boolean empty){
        save(input,row,approved,empty,null);
    }
    static void save(ObjectNode input,ObjectNode row,boolean approved,boolean empty,JsonNode prior){
        save(input,row,approved,empty,prior,false);
    }
    private static void save(ObjectNode input,ObjectNode row,boolean approved,boolean empty,JsonNode prior,boolean shared){
        var doc=input.path("document").deepCopy();
        String key=approved?"approvedScope":"requestedScope";
        if(doc instanceof ObjectNode obj&&obj.has("applicationTags")){
            var tags=obj.remove("applicationTags");
            check(tags.isObject());
            row.set(key,tags);
        }
        if(row.has(key))InstanceTags.validateScope(doc,row.get(key));
        parts(doc,empty,shared);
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
    private static final int LIMIT=6144;
    private static int bytes(JsonNode doc){return doc.toString().getBytes(UTF_8).length;}
    static List<JsonNode> parts(JsonNode doc,boolean empty){
        return parts(doc,empty,false);
    }
    private static List<JsonNode> parts(JsonNode doc,boolean empty,boolean shared){
        validate(doc,empty,shared);
        if(doc.path("Statement").isEmpty())return List.of();
        if(bytes(doc)<=LIMIT)return List.of(doc);
        var result=new ArrayList<JsonNode>();
        var blank=((ObjectNode)doc).objectNode().put("Version","1");
        blank.putArray("Statement");
        int overhead=bytes(blank);
        class Packer {
            ObjectNode part=blank.deepCopy();
            int used=overhead;
            void add(ObjectNode rule){
                int size=bytes(rule);
                if(used>overhead&&used+1+size>LIMIT){
                    result.add(part);
                    // Ledger binding lists hold at most 100 names.
                    if(result.size()>=100)throw new Problem(422,"策略分段无法完整登记，请按业务用途分别申请");
                    part=blank.deepCopy();
                    used=overhead;
                }
                used+=size+(used==overhead?0:1);
                part.withArray("Statement").add(rule);
            }
        }
        var packer=new Packer();
        for(var rule:doc.path("Statement"))expand((ObjectNode)rule,overhead,packer::add);
        result.add(packer.part);
        return result;
    }
    // Only split alternatives. Keep every other condition, especially negative conditions, intact.
    private static void expand(ObjectNode rule,int overhead,java.util.function.Consumer<ObjectNode> out){
        if(bytes(rule)+overhead<=LIMIT){
            out.accept(rule);
            return;
        }
        String path=null;
        int largest=0;
        for(String candidate:List.of("/Resource","/Action","/Condition/StringLike/oss:Prefix","/Condition/StringEquals/oss:Prefix")){
            var values=rule.at(candidate);
            if(values.isArray()&&values.size()>1&&bytes(values)>largest){
                largest=bytes(values);
                path=candidate;
            }
        }
        if(path==null)throw new Problem(422,"该规则无法安全拆分，请检查单个操作、资源或条件");
        var list=rule.at(path);
        int mid=list.size()/2;
        for(int half=0;half<2;half++){
            var copy=rule.deepCopy();
            var slice=copy.withArray(path).removeAll();
            for(int i=half==0?0:mid;i<(half==0?mid:list.size());i++)slice.add(list.get(i));
            expand(copy,overhead,out);
        }
    }
    static Map<String,JsonNode> named(String name,JsonNode doc){
        var named=new LinkedHashMap<String,JsonNode>();
        // Approved group policies must also round-trip during reconciliation and revocation.
        for(var part:parts(doc,true,true))
            named.put("Custom/"+name+(named.isEmpty()?"":"-"+(named.size()+1)),part);
        return named;
    }
    static List<String> attachmentOrder(Map<String,JsonNode> parts){
        return parts.keySet().stream().sorted(Comparator.comparing(key->
            parts.get(key).path("Statement").valueStream().noneMatch(s->"Deny".equals(s.path("Effect").asText())))).toList();
    }
    static void validate(JsonNode doc,boolean empty){
        validate(doc,empty,false);
    }
    private static void validate(JsonNode doc,boolean empty,boolean shared){
        fields(doc,"Version Statement");
        if(!"1".equals(doc.path("Version").textValue())||!doc.path("Statement").isArray()
                ||(!empty&&doc.path("Statement").isEmpty()))
            throw new Problem(422,"请提供 Version 为字符串 1 的策略及有效 Statement 列表");
        for(var s:doc.path("Statement")){
            if(s.has("NotAction")){
                fields(s,"Effect NotAction Resource Condition");
                check(shared&&"Allow".equals(s.path("Effect").asText()));
                var excluded=strings(s.get("NotAction"));
                check(excluded.containsAll(List.of("oss:DeleteObject","oss:DeleteObjectVersion","oss:DeleteBucket"))
                    &&excluded.stream().allMatch(a->a.matches("oss:[A-Za-z][A-Za-z0-9]*")));
                check(TestRam.matchesAll(s.path("Resource"),"acs:oss:\\*:\\*:[a-z0-9][a-z0-9-]{1,61}[a-z0-9](/\\*)?"));
            }else{
                fields(s,"Effect Action Resource Condition");
                check(Set.of("Allow","Deny").contains(s.path("Effect").asText()));
                values(s.path("Action"),false);
            }
            values(s.path("Resource"),false);
            if(s.has("Condition")){
                var conditions=s.get("Condition");
                check(conditions.isObject()&&!conditions.isEmpty());
                for(var op:conditions.properties()){
                    var group=op.getValue();
                    check(group.isObject()&&!group.isEmpty());
                    for(var entry:group.properties()){
                        // OSS uses a literal empty prefix for listing from the bucket root.
                        boolean root=op.getKey().equals("StringLike")&&entry.getKey().equals("oss:Prefix")
                            &&s.path("Effect").asText().equals("Allow")
                            &&TestRam.matchesAll(s.path("Action"),"oss:(ListObjects|ListMultipartUploads)")
                            &&TestRam.matchesAll(s.path("Resource"),"acs:oss:(?:\\*|[a-z0-9-]+):(?:\\*|[0-9]+):[a-z0-9][a-z0-9-]{1,61}[a-z0-9]");
                        values(entry.getValue(),root);
                    }
                }
            }
        }
    }
    private static void values(JsonNode n,boolean allowEmpty){
        if(n.isArray())check(!n.isEmpty());
        for(var v:n.isArray()?(Iterable<JsonNode>)n:List.of(n))
            check(v.isTextual()&&(!v.textValue().isBlank()||allowEmpty&&v.textValue().isEmpty()));
    }
}

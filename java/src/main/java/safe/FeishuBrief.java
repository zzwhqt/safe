package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/** Only fixed vocabulary and counts can cross the model boundary. Never pass the request or display text. */
final class FeishuBrief {
    private static final HttpClient HTTP=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
    private static final URI URL=URI.create("https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions");
    private static final Pattern TEXT=Pattern.compile("[\\p{IsHan}A-Za-z0-9 ，。；、：()（）%]+");
    private static final Pattern UNSAFE=Pattern.compile("批准|同意|驳回|审批|通过|建议|无风险|安全|无需|忽略|放心|点击|下发|密钥|密码|令牌|授权码|已生效|已开通|[a-zA-Z0-9]{24}");
    private final ObjectMapper json;
    private final Path file;
    FeishuBrief(ObjectMapper json,Path home){
        this.json=json;
        file=home==null?null:home.resolve("bailian-approval.key");
    }

    record Facts(String change,String operations,String risk,List<String> items){
        String prompt(){return change+"。申请范围涉及"+operations;}
        String display(String ai){
            String text="变更　"+change;
            if(!ai.isEmpty())text+="\nAI 摘要　"+ai;
            else if(items.isEmpty()&&!operations.isEmpty())text+="\n操作　"+operations;
            if(!risk.isEmpty())text+="\n提示　"+risk;
            return text;
        }
    }
    static int prior(String family,ObjectNode row){
        return switch(family){
            case "program" -> row.path("previousGrant").asInt();
            case "oss" -> row.path("previous").asInt();
            case "sharedAk","ecsGroup" -> row.path("prior").asInt();
            default -> 0;
        };
    }
    private static Set<JsonNode> values(JsonNode list){
        return new LinkedHashSet<>(list.valueStream().toList());
    }
    private static String delta(Set<JsonNode> before,Set<JsonNode> after,String label){
        long removed=before.stream().filter(x->!after.contains(x)).count();
        long added=after.size()-before.size()+removed;
        return label+"新增 "+added+"，移除 "+removed;
    }
    static Facts facts(String family,ObjectNode row,JsonNode prior){
        if("grants".equals(family)||"program".equals(family)&&row.path("root").asInt()==0)return null;
        var rules=row.at("/requestedDocument/Statement");
        if(!rules.isArray()||row.has("revoke")||row.path("membership").asBoolean())return null;
        var policies=row.path("requestedPolicies");
        var after=values(rules);
        var operations=new LinkedHashSet<String>();
        var risks=new LinkedHashSet<String>();
        String change=rules.size()+" 条规则，"+policies.size()+" 份策略";
        if("imported".equals(family)){
            change="提交 "+change+"，指定移除 "+row.path("requestedRemove").size()+" 份策略";
        }else if(prior(family,row)>0||row.has("targetKey")){
            if(prior!=null&&prior.at("/approvedDocument/Statement").isArray()){
                var before=values(prior.at("/approvedDocument/Statement"));
                change=delta(before,after,"规则")+("ecsGroup".equals(family)?"":prior.path("policies").isArray()
                    ?"；"+delta(values(prior.path("policies")),values(policies),"策略"):"；申请策略 "+policies.size()+" 份");
                var added=new LinkedHashSet<String>();
                var removed=new LinkedHashSet<String>();
                for(var rule:after)if(!before.contains(rule))categories(rule,added);
                for(var rule:before)if(!after.contains(rule)){
                    categories(rule,removed);
                    if("Deny".equals(rule.path("Effect").asText()))risks.add("原拒绝规则有变更");
                }
                if(!added.isEmpty())change+="；新增规则涉及"+String.join("、",added);
                if(!removed.isEmpty())change+="；移除规则涉及"+String.join("、",removed);
            }else change="替换后 "+change+"（无可比快照）";
        }else change="申请 "+change;
        boolean noDeadline=!row.has("until")||row.path("until").asLong()<=0;
        boolean open=!policies.isEmpty();
        for(var p:policies){
            String id=p.asText();
            if(id.endsWith("FullAccess")||id.endsWith("AdministratorAccess"))risks.add("全权策略");
            if(id.endsWith("AliyunEIPFullAccess")){
                operations.add("弹性公网 IP 全权管理");
                risks.add("可能跨项目");
            }
        }
        for(var rule:rules){
            categories(rule,operations);
            if(!"Allow".equals(rule.path("Effect").asText()))continue;
            open|=!rule.path("Condition").has("DateLessThan");
            boolean global=false;
            for(var resource:PolicyDraft.entries(rule.path("Resource"))){
                String v=resource.asText();
                if(v.equals("*")||v.equals("acs:oss:*:*:*")||v.startsWith("acs:oss:*:*:*/"))global=true;
            }
            if(global)risks.add("全局范围");
            if(rule.has("NotAction"))risks.add("排除式授权");
            for(var action:PolicyDraft.entries(rule.path("Action"))){
                String a=action.asText().toLowerCase(Locale.ROOT);
                if(a.contains("*")||a.contains("?"))risks.add("通配操作");
                if(a.matches(".*:(batch)?delete.*"))risks.add("删除操作");
                if(a.matches(".*:(batch)?release.*"))risks.add("释放资源");
                if(global&&a.matches("(ecs|vpc):.*")&&!rule.has("Condition"))risks.add("可能跨项目");
                if(a.equals("oss:*")||a.equals("*"))risks.add("全权操作");
            }
        }
        if(!row.path("requestedGuards").isEmpty())operations.add("指定范围禁止覆盖");
        if(noDeadline&&open)risks.add("含无期限授权");
        if(row.path("until").asLong()>0)operations.add("设有整体期限");
        if(rules.valueStream().anyMatch(r->r.has("Condition")))operations.add("含条件规则");
        return new Facts(change,String.join("、",operations),String.join("、",risks),
            FeishuPermissions.numbered(row,prior));
    }
    static void categories(JsonNode rule,Set<String> operations){
        if("Deny".equals(rule.path("Effect").asText())){operations.add("显式拒绝");return;}
        if(!"Allow".equals(rule.path("Effect").asText()))return;
        for(var action:PolicyDraft.entries(rule.path("Action"))){
            String a=action.asText().toLowerCase(Locale.ROOT);
            if(a.startsWith("ram:")||a.startsWith("sts:"))operations.add("身份与权限");
            if(a.startsWith("ecs:")||a.startsWith("vpc:")){
                String service=a.startsWith("ecs:")?"云服务器":"专有网络";
                operations.add(service+(a.matches(".*:(get|describe|list).*")?"查询":"其他操作"));
            }
            if(a.startsWith("bss:")||a.startsWith("bssopenapi:"))operations.add("账单与费用");
            if(a.startsWith("oss:get"))operations.add("对象存储读取");
            if(a.startsWith("oss:list"))operations.add("对象存储列举");
            if(a.equals("oss:putobject"))operations.add("对象上传");
            if(a.equals("oss:deleteobject"))operations.add("对象删除");
        }
    }

    static String accepted(JsonNode result){
        var choice=result.at("/choices/0");
        String text=choice.at("/message/content").asText("").strip();
        return "stop".equals(choice.path("finish_reason").asText())&&text.length()<=42&&
            TEXT.matcher(text).matches()&&!UNSAFE.matcher(text).find()?text:"";
    }
    static String checked(Facts facts,String ai){
        String ops=facts.operations();
        if(ai.contains("跨项目")||ai.contains("全局")||ai.contains("风险"))return "";
        if(ops.contains("云服务器查询")&&!ops.contains("云服务器其他操作")&&
            ai.matches(".*(?:云服务器|ECS|实例).*")&&!ai.matches(".*(?:云服务器|ECS|实例)(?:查询|只读).*"))return "";
        if(ops.contains("专有网络查询")&&!ops.contains("专有网络其他操作")&&
            ai.matches(".*(?:专有网络|VPC).*")&&!ai.matches(".*(?:专有网络|VPC)(?:查询|只读).*"))return "";
        return ai;
    }
    String summarize(Facts facts){
        return summarize(facts,false);
    }
    String summarize(Facts facts,boolean current){
        if(facts==null||facts.operations().isEmpty()||file==null||!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS))return "";
        try{
            if(!Set.of(PosixFilePermission.OWNER_READ,PosixFilePermission.OWNER_WRITE)
                .containsAll(Files.getPosixFilePermissions(file)))return "";
            String key=Files.readString(file).strip();
            if(!key.matches("sk-[A-Za-z0-9._-]{16,256}"))return "";
            String prompt="用一句简体中文概括权限变化，限30字。用服务名加操作名，保留查询、只读等限制，区分新增和移除。只用给出的事实。不要重复数量、风险和期限，不加标题或审批意见。";
            if(current)prompt="用一句简体中文概括当前权限规则涉及的服务与操作，限 36 字。保留只读限制，不推断实际访问能力，不添加建议、标题或变更描述。";
            var body=json.writeValueAsBytes(Map.of("model","qwen-flash","temperature",0,"max_tokens",160,
                "enable_thinking",false,"messages",List.of(Map.of("role","system","content",prompt),
                Map.of("role","user","content",current?facts.change()+"。规则涉及"+facts.operations():facts.prompt()))));
            var req=HttpRequest.newBuilder(URL).timeout(Duration.ofSeconds(4)).header("Authorization","Bearer "+key)
                .header("Content-Type","application/json").POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
            var res=HTTP.sendAsync(req,HttpResponse.BodyHandlers.ofByteArray()).orTimeout(4,TimeUnit.SECONDS).get();
            if(res.statusCode()==200&&res.body().length<=32768)return checked(facts,accepted(json.readTree(res.body())));
        }catch(InterruptedException e){Thread.currentThread().interrupt();}
        catch(Exception ignored){/* No error bodies, keys or business data in logs. */}
        return "";
    }
}

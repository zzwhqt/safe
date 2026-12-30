package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.regex.Pattern;

/** Feishu JSON 2.0. Only selected display fields leave the workspace. */
final class FeishuCard {
    private static final Set<String> RESULTS=Set.of("已通过","已驳回","已撤回","下发异常，请在工作台核对",
        "申请已变化，请在工作台核对","卡片已过期，请在工作台核对","已受理，正在处理");
    private static final Map<String,String> ROLES=Map.of("view","查看实例","create","创建实例及全局配套资源查询",
        "operate","启停及重启","image","创建镜像","release","释放实例","scale","管理伸缩组");
    private static final DateTimeFormatter TIME=DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss")
        .withZone(ZoneId.of("Asia/Shanghai"));
    private static final Pattern PRIVATE=Pattern.compile(
        "(?i)[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}{}<>]|://|[a-z0-9+/=_]{30}|LTAI|AKLT|\\bsk-|"
        +"access[ _-]?key|password|passwd|secret|private|token|bearer|口令|密码|密钥|验证码|凭据");

    static boolean safe(String text){
        return text!=null&&!text.isBlank()&&text.length()<=128&&!PRIVATE.matcher(text).find();
    }
    private static Map<String,String> plain(String value){
        return Map.of("tag","plain_text","content",value);
    }
    private static Map<String,Object> line(String value){
        return Map.of("tag","div","text",plain(value));
    }
    private static String card(ObjectMapper json,String site,int request,List<Object> elements) throws IOException{
        return json.writeValueAsString(Map.of("schema","2.0",
            "config",Map.of("update_multi",true,"enable_forward",false),
            "header",Map.of("template","blue","title",plain("【"+site+"】权限申请 #"+request)),
            "body",Map.of("elements",elements)));
    }
    static String result(ObjectMapper json,String site,int request,String status,String origin) throws IOException{
        String message=status!=null&&RESULTS.contains(status)?status:"请在工作台查看处理结果";
        return card(json,site,request,List.of(line(message)));
    }
    private static List<?> callback(String ref,String decision){
        return List.of(Map.of("type","callback","value",Map.of("ref",ref,"decision",decision)));
    }
    static String review(ObjectMapper json,String site,int request,String applicant,String family,ObjectNode row,
                         String ref,String origin) throws IOException{
        return review(json,site,request,applicant,family,row,ref,origin,FeishuBrief.facts(family,row,null),"");
    }
    static String review(ObjectMapper json,String site,int request,String applicant,String family,ObjectNode row,
                         String ref,String origin,FeishuBrief.Facts facts,String ai) throws IOException{
        var summary=new Summary(family,row);
        var elements=new ArrayList<>();
        elements.add(line("申请人　"+(safe(applicant)?applicant:"请在工作台核对")+"\n"+summary.subject));

        String purpose=row.path("purpose").asText(row.path("reason").asText(
            "grants".equals(family)?row.path("content").asText(""):""));
        if(safe(purpose))elements.add(line("用途　"+purpose));
        if(facts!=null){
            elements.add(Map.of("tag","hr"));
            elements.add(line(facts.display(ai)));
            var items=facts.items();
            int visible=Math.min(6,items.size());
            if(visible>0)elements.add(line("权限摘要\n"+String.join("\n",items.subList(0,visible))));
            if(visible<items.size()){
                var rest=new ArrayList<Object>();
                for(int i=visible;i<items.size();i+=12)
                    rest.add(line(String.join("\n",items.subList(i,Math.min(i+12,items.size())))));
                elements.add(Map.of("tag","collapsible_panel","expanded",false,
                    "header",Map.of("title",plain("其余 "+(items.size()-visible)+" 项权限及风险")),"elements",rest));
            }
        }
        elements.add(Map.of("tag","hr"));
        if(safe(applicant)&&summary.exact&&request==row.path("id").asInt()
                &&ref!=null&&!ref.isBlank()){
            if(facts==null){
                elements.add(line(summary.details.toString()));
            }else{
                var contents=new ArrayList<Object>();
                for(String part:summary.blocks())contents.add(line(part));
                elements.add(Map.of("tag","collapsible_panel","expanded",summary.details.length()<=680,
                    "header",Map.of("title",plain("查看完整权限")),"elements",contents));
            }
            elements.add(Map.of("tag","button","type","primary_filled","width","fill",
                "text",plain("同意并下发"),"behaviors",callback(ref,"approve")));
            elements.add(Map.of("tag","form","name","rejection","direction","horizontal","elements",List.of(
                Map.of("tag","input","name","reason","placeholder",plain("驳回原因（选填）"),"max_length",200,
                    "required",false,"width","fill"),
                Map.of("tag","button","name","reject","type","danger","text",plain("驳回"),
                    "form_action_type","submit","behaviors",callback(ref,"reject")))));
        }else{
            elements.add(line("完整权限无法在卡片内安全展示，请到工作台核对并处理。"));
            elements.add(Map.of("tag","button","type","primary","text",plain("打开工作台"),
                "behaviors",List.of(Map.of("type","open_url","default_url",origin+"/apple/"))));
        }
        return card(json,site,request,elements);
    }
    static boolean actionable(String family,ObjectNode row){
        return new Summary(family,row).exact;
    }
    static boolean actionable(String applicant,String family,ObjectNode row){
        return safe(applicant)&&actionable(family,row);
    }

    // If a material detail cannot be shown in full, omit the action rather than truncate a grant.
    private static final class Summary {
        final StringBuilder details=new StringBuilder();
        String subject;
        boolean exact=true,perRuleDeadline;
        String unknown(){exact=false;return "待核对";}
        String word(String text){return safe(text)?text:unknown();}
        String item(JsonNode node){return word(node.textValue());}
        String list(JsonNode values){
            return list(values,false);
        }
        String list(JsonNode values,boolean prefix){
            if(!values.isArray())return prefix&&"".equals(values.textValue())?"空前缀":item(values);
            if(values.isEmpty())return unknown();
            var parts=new StringJoiner("、");
            for(var v:values)parts.add(prefix&&"".equals(v.textValue())?"空前缀":item(v));
            return parts.toString();
        }
        void add(String text){
            if(text.length()>1700||details.length()+text.length()+1>6000){exact=false;return;}
            if(!details.isEmpty())details.append('\n');
            details.append(text);
        }
        List<String> blocks(){
            var result=new ArrayList<String>();
            var part=new StringBuilder();
            for(String line:details.toString().split("\\n")){
                if(part.length()+line.length()+1>1700){result.add(part.toString());part.setLength(0);}
                if(!part.isEmpty())part.append('\n');
                part.append(line);
            }
            if(!part.isEmpty())result.add(part.toString());
            return result;
        }
        // A long cloud operation name is not a token. Restrict it to the service:verb grammar.
        String actions(JsonNode value){
            var parts=new StringJoiner("、");
            for(var v:PolicyDraft.entries(value)){
                String name=v.asText("");
                if(!v.isTextual()||!name.matches("[*]|[A-Za-z0-9_-]{1,40}:[A-Za-z0-9_*?-]{1,128}")||
                        name.matches("(?i).*(LTAI|AKLT|sk-).*"))return unknown();
                parts.add(name);
            }
            return parts.length()==0?unknown():parts.toString();
        }
        Summary(String family,ObjectNode r){
            if(!FeishuReview.supported(family,r)){subject="操作　请在工作台查看";exact=false;return;}
            String project=r.path("project").asText(""),name=r.path("name").asText("");
            boolean basic=r.path("basic").asBoolean();
            switch(family){
                case "grants","program" -> {
                    boolean ram="grants".equals(family)||r.path("console").asBoolean();
                    boolean personal=r.path("root").asInt()==0;
                    subject="操作　"+(r.has("targetKey")?"替换授权 · ":"新建")+(personal?"个人":"项目专用")+(ram?" RAM":" AK");
                    if(personal){
                        exact=basic&&!r.has("targetKey")&&r.path("requestedPolicies").isEmpty();
                        add("仅开通身份，继承已批准的组权限，不增加直接业务权限。");
                    }else{
                        add("项目　"+word(project)+"\n账号　"+word(name)+(r.has("targetKey")?" #"+r.path("targetKey").asInt():""));
                        policy(r);
                    }
                }
                case "oss","sharedAk" -> {
                    boolean ak="sharedAk".equals(family);
                    String op=r.path("teamOp").asText();
                    subject="项目　"+word(name);
                    if(!ak&&(op.equals("join")||op.equals("members"))){
                        add(op.equals("join")?"申请加入组，继承已批准的共享权限":"变更成员及权限继承范围");
                        changes(r,"成员","priorIds","ids");
                        changes(r,"负责人","priorOwners","owners");
                    }else{
                        boolean create=op.equals("create");
                        String mode=create?"建组并设置":ak&&r.path("prior").asInt()==0?"新增":"替换";
                        if(!r.path("ids").isArray())exact=false;
                        add(mode+(ak?"共享 AK 权限":"共享 RAM 权限")+"，影响全组 "+r.path("ids").size()+" 人");
                        policy(r);
                    }
                }
                case "imported" -> {
                    boolean group=r.path("linkedGroup").asBoolean();
                    subject=(group?"云用户组　":"云账号　")+word(name);
                    if(r.has("assignedTo"))add("归属　"+item(r.path("assignedTo")));
                    add(group?"变更策略，影响全部云组成员":"变更该账号的直接授权，影响该账号下的所有密钥");
                    if(!r.path("requestedRemove").isEmpty())add("移除　"+list(r.path("requestedRemove")));
                    policy(r);
                }
                case "projectRole" -> {
                    subject="新增项目角色　"+word(project);
                    add("授权给　"+item(r.path("target")));
                    var actions=new StringJoiner("、");
                    for(var value:r.path("permissions")){
                        String action=ROLES.get(value.asText());
                        actions.add(action==null?unknown():action);
                    }
                    if(actions.length()==0||!r.path("permissions").equals(r.path("requested"))||r.has("readSource")||r.has("ossAccess"))exact=false;
                    add("允许　"+actions);
                    add("SafeProject 标签　"+list(r.has("instanceTags")?r.path("instanceTags"):r.path("tag")));
                }
                case "instanceTags" -> {
                    subject="新增项目标签　"+word(project);
                    add("扩大项目可用标签范围　"+list(r.path("tags")));
                }
                case "workload" -> {
                    subject=(r.has("revoke")?"撤销":"新增")+"实例角色　"+word(name);
                    add("项目　"+word(project)+"\n实例　"+item(r.path("region"))+" / "+list(r.path("instances")));
                    if(!r.has("revoke"))policy(r);
                }
                case "ecsGroup" -> {
                    subject=(r.path("prior").asInt()>0?"替换":"新增")+"资源组授权　"+item(r.path("resourceGroup"));
                    add("对象　"+item(r.path("target")));
                    var actions=r.path("permissions");
                    if(actions.isEmpty())add("移除该资源组的全部授权");
                    else if(!actions.equals(r.at("/requestedDocument/Statement/0/Action")))exact=false;
                    policy(r);
                }
                default -> {subject="操作　请在工作台查看";exact=false;}
            }
            if(r.path("until").asLong()>0)add("截止　"+TIME.format(Instant.ofEpochMilli(r.path("until").asLong()))+" 北京时间");
            else if(!r.has("revoke")&&!r.path("membership").asBoolean()&&!perRuleDeadline)add("期限　未设置到期时间");
            if(details.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8).length>12000)exact=false;
            if(!exact)details.setLength(0);
        }
        void changes(ObjectNode row,String label,String prior,String next){
            var old=row.path(prior);
            var current=row.path(next);
            if(!old.isArray()||!current.isArray()){exact=false;return;}
            var after=new HashSet<>(current.valueStream().toList());
            var before=new HashSet<>(old.valueStream().toList());
            for(var member:old)if(!after.contains(member))
                add("移除"+label+"　"+item(row.path("rosterNames").path(member.asText())));
            for(var member:current)if(!before.contains(member))
                add("新增"+label+"　"+item(row.path("rosterNames").path(member.asText())));
        }
        void policy(ObjectNode row){
            var rules=row.at("/requestedDocument/Statement");
            var policies=row.path("requestedPolicies");
            if(!rules.isArray()){exact=false;return;}
            perRuleDeadline=rules.valueStream().anyMatch(rule->rule.has("Condition")&&rule.get("Condition").has("DateLessThan"));
            if(!policies.isEmpty())add("系统策略　"+list(policies)+(perRuleDeadline?"（未设置到期时间）":""));
            for(var tag:row.path("requestedScope").properties())
                add("申请标签　"+word(tag.getKey())+" = "+list(tag.getValue()));
            if(rules.isEmpty()&&policies.isEmpty())add("不授予新权限");
            for(var rule:rules){
                String effect=switch(rule.path("Effect").asText()){
                    case "Allow" -> "允许";case "Deny" -> "拒绝";default -> unknown();
                };
                if(rule.has("NotAction")||rule.has("NotResource")){exact=false;return;}
                add(effect+"　"+actions(rule.path("Action"))+"  →  "+list(rule.path("Resource")));
                var conditions=rule.path("Condition");
                if(perRuleDeadline&&!conditions.has("DateLessThan"))add("本条未设置到期时间");
                if(rule.has("Condition")&&(!conditions.isObject()||conditions.isEmpty()))exact=false;
                for(var op:conditions.properties()){
                    if(!op.getValue().isObject()||op.getValue().isEmpty())exact=false;
                    for(var term:op.getValue().properties()){
                        String key=term.getKey();
                        if("DateLessThan".equals(op.getKey())&&"acs:CurrentTime".equals(key)){
                            try{add("本条截止　"+TIME.format(Instant.parse(term.getValue().asText()))+" 北京时间");}
                            catch(DateTimeException ignored){exact=false;}
                        }else if(Set.of("StringEquals","StringLike").contains(op.getKey())
                                &&key.matches("(?:oss:Prefix|ram:ServiceName|acs:(?:ResourceTag|RequestTag)/[\\p{L}0-9_.-]+)")){
                            add("条件　"+word(key)+("StringEquals".equals(op.getKey())?" 等于 ":" 匹配 ")+list(term.getValue(),"oss:Prefix".equals(key)));
                        }else exact=false;
                    }
                }
            }
            for(var guard:row.path("requestedGuards")){
                String prefix=guard.path("prefix").textValue();
                add("禁止覆盖　"+item(guard.path("bucket"))+"/"+("".equals(prefix)?"":word(prefix)));
            }
        }
    }
}

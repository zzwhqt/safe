package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Function;

/** No model call on the request or transaction thread. Only locally classified facts reach the model. */
final class PermissionDescriptions {
    private record Description(String key,String text){}
    private volatile Map<String,Description> identities=Map.of();
    private final Map<String,String> generated=Collections.synchronizedMap(new LinkedHashMap<>(){
        protected boolean removeEldestEntry(Map.Entry<String,String> entry){return size()>2048;}
    });
    private final Set<String> pending=ConcurrentHashMap.newKeySet();
    private final ThreadPoolExecutor worker=new ThreadPoolExecutor(1,1,30,TimeUnit.SECONDS,
        new ArrayBlockingQueue<>(512),Thread.ofVirtual().name("permission-description-",0).factory());
    private final Function<FeishuBrief.Facts,String> model;
    volatile UUID revision=UUID.randomUUID();
    PermissionDescriptions(Function<FeishuBrief.Facts,String> model){this.model=model;}
    void stop(){worker.shutdownNow();}

    static FeishuBrief.Facts classify(JsonNode report){
        if(report==null||report.path("sources").isEmpty()||!report.path("warnings").isEmpty())return null;
        var categories=new TreeSet<String>();
        var limits=new TreeSet<String>();
        int direct=0,groups=0;
        for(var source:report.path("sources")){
            if("missing".equals(source.path("membership").asText()))continue;
            if(!source.path("complete").asBoolean()||"unknown".equals(source.path("membership").asText())
                ||!source.path("policies").isArray())return null;
            for(var policy:source.path("policies")){
                if("missing".equals(policy.path("status").asText()))continue;
                var rules=policy.at("/document/Statement");
                if(!rules.isObject()&&!rules.isArray())return null;
                for(var rule:PolicyDraft.entries(rules)){
                    if("Deny".equals(rule.path("Effect").asText())){limits.add("含拒绝规则");continue;}
                    if(!"Allow".equals(rule.path("Effect").asText()))return null;
                    if(source.path("group").asText("").isEmpty())direct++;else groups++;
                    if(rule.has("Condition"))limits.add("含条件限制");
                    if(rule.has("NotAction"))limits.add("含排除式授权");
                    if(rule.has("NotResource"))limits.add("含资源排除");
                    for(var resource:PolicyDraft.entries(rule.path("Resource")))
                        if(resource.asText().equals("*"))limits.add("含全部资源");
                    FeishuBrief.categories(rule,categories);
                    for(var action:PolicyDraft.entries(rule.path("Action"))){
                        String a=action.asText().toLowerCase(Locale.ROOT);
                        if(a.contains("*")||a.contains("?"))limits.add("含通配操作");
                        if(a.equals("*"))categories.add("全部操作");
                        else if(a.startsWith("oss:")&&!a.matches("oss:((get|list).*|putobject|deleteobject)"))categories.add("对象存储其他操作");
                        else if(a.startsWith("cms:"))categories.add("云监控");
                        else if(!a.matches("(ram|sts|ecs|vpc|oss|bss|bssopenapi):.*"))categories.add("其他云服务");
                        if(a.matches(".*:(batch)?(delete|release).*"))limits.add("含删除或释放");
                    }
                }
            }
        }
        String counts=direct+groups==0?"未发现允许规则":"直授 "+direct+" 条，组授权 "+groups+" 条";
        return new FeishuBrief.Facts(counts,String.join("、",categories),String.join("、",limits),List.of());
    }
    private static String format(FeishuBrief.Facts facts,String ai){
        String text=ai.isBlank()?facts.operations():"AI 摘要 · "+ai;
        return (text.isBlank()?"":text+"　")+facts.change()+(facts.risk().isBlank()?"":" · "+facts.risk());
    }
    private Description prepare(JsonNode report){
        var facts=classify(report);
        if(facts==null)return new Description("","权限未完整核实");
        String key=RamArchive.hash(report.path("sources").toString());
        if(!facts.operations().isBlank()&&!generated.containsKey(key)&&pending.add(key)){
            try{
                worker.execute(()->{
                    try{
                        String ai=model.apply(facts);
                        if(!ai.isBlank()){
                            generated.put(key,format(facts,ai));
                            revision=UUID.randomUUID();
                        }
                    }finally{pending.remove(key);}
                });
            }catch(RejectedExecutionException ignored){pending.remove(key);}
        }
        return new Description(key,format(facts,""));
    }
    private String text(Description item){return generated.getOrDefault(item.key,item.text);}
    String describe(JsonNode report){return text(prepare(report));}

    // Replace the whole inventory so revoked identities cannot retain their former description.
    final class Pass {
        private final Map<String,Description> next=new HashMap<>();
        void observe(String ref,JsonNode report){next.put(ref,prepare(report));}
        void publish(){
            if(!identities.equals(next)){
                identities=Map.copyOf(next);
                revision=UUID.randomUUID();
            }
        }
    }
    void attach(ObjectNode row,String ref){
        var item=identities.get(ref);
        if(item!=null)row.put("permissionDescription",text(item));
    }
}

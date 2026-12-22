package safe;

import java.time.*;
import java.util.*;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import static safe.Ledger.*;
import static safe.TestRam.Op.*;

final class GroupInstances {
    record Scope(Map<String,String> tags) {
        List<String> query(TestRam ram,boolean search){
            TestRam.require(!tags.isEmpty(),"缺少组标签，已停止查询");
            var args=new ArrayList<String>();
            if(search)Collections.addAll(args,"MaxResults","500","Filter.1.Key","ResourceType","Filter.1.MatchType","Equals","Filter.1.Value.1","ACS::ECS::Instance");
            int n=search?2:1;
            for(var tag:tags.entrySet()){
                String key=tag.getKey(),value=tag.getValue();
                TestRam.require(!key.isBlank()&&!value.isBlank(),"组标签不完整");
                if(search){
                    String filter="Filter."+n+".";
                    Collections.addAll(args,filter+"Key","Tag",filter+"MatchType","Contains",filter+"Value.1",
                        ram.json.createObjectNode().put("key",key).put("value",value).toString());
                }else Collections.addAll(args,"Tag."+n+".Key",key,"Tag."+n+".Value",value);
                n++;
            }
            return args;
        }
        boolean matches(JsonNode instance){
            var actual=new HashMap<String,String>();
            for(var pair:instance.at("/Tags/Tag"))
                actual.put(pair.path("TagKey").asText(),pair.path("TagValue").asText());
            return !tags.isEmpty()&&actual.entrySet().containsAll(tags.entrySet());
        }
    }
    static List<JsonNode> values(JsonNode n){return n.isArray()?n.valueStream().toList():List.of(n);}
    static void collect(Set<Scope> out,JsonNode doc){
        for(var s:doc.path("Statement")){
            if(!"Allow".equals(s.path("Effect").asText())||values(s.path("Action")).stream().noneMatch(a->a.asText().startsWith("ecs:")&&!a.asText().contains("SecurityGroup")))continue;
            var combinations=new ArrayList<Map<String,String>>();
            combinations.add(Map.of());
            for(var entry:s.at("/Condition/StringEquals").properties()){
                String key=entry.getKey();
                if(!key.startsWith("acs:RequestTag/")&&!key.startsWith("acs:ResourceTag/"))continue;
                var next=new ArrayList<Map<String,String>>();
                for(var prior:combinations)for(var v:values(entry.getValue())){
                    if(!v.isTextual()||v.asText().isBlank())continue;
                    var tags=new TreeMap<>(prior);
                    String old=tags.put(key.substring(key.indexOf('/')+1),v.asText());
                    if(old==null||old.equals(v.asText()))next.add(tags);
                    TestRam.require(next.size()<=500,"标签组合过多，请拆分策略");
                }
                combinations=next;
            }
            for(var tags:combinations)if(!tags.isEmpty())out.add(new Scope(tags));
        }
    }
    static Set<Scope> scopes(Ledger l,String actor,int root){
        return sources(l,actor,root).keySet();
    }
    static void source(Map<Scope,Set<String>> out,String name,JsonNode doc){
        var found=new LinkedHashSet<Scope>();
        collect(found,doc);
        for(var scope:found)out.computeIfAbsent(scope,k->new LinkedHashSet<>()).add(name);
    }
    static Map<Scope,Set<String>> sources(Ledger l,String actor,int root){
        var team=l.latest(root);
        allow(!team.path("personal").asBoolean()&&(actor.equals("cto")||PEOPLE.contains(actor)&&l.owns(team,PEOPLE.indexOf(actor))));
        var out=new LinkedHashMap<Scope,Set<String>>();
        if(team.hasNonNull("deliveryBatch"))out.put(new Scope(Map.of("SafeProject",InstanceTags.value(team))),new LinkedHashSet<>(List.of("交付组标签")));
        for(var row:l.list(InstanceTags.FAMILY))if(row.path("root").asInt()==root&&"已批准".equals(row.path("status").asText()))
            for(String tag:strings(row.path("tags")))out.computeIfAbsent(new Scope(Map.of("SafeProject",tag)),k->new LinkedHashSet<>()).add("组标签申请");
        source(out,"共享 RAM 权限",team.path("approvedDocument"));
        var ak=SharedKeys.active(l).get(root);
        if(ak!=null)source(out,"共享 AK 权限",ak.path("approvedDocument"));
        for(var r:l.list(Workloads.FAMILY))if(r.path("root").asInt()==root&&Workloads.active(r))source(out,"项目服务角色",r.path("approvedDocument"));
        for(var r:l.list(ProjectRoles.FAMILY))if(r.path("root").asInt()==root&&"已生效".equals(r.path("status").asText())&&!ProjectRoles.expired(r))source(out,"项目角色",r.path("policy"));
        for(var r:l.list("program"))if(r.path("root").asInt()==root&&!r.has("targetKey")&&"Active".equals(r.path("keyState").asText())&&!ProjectRoles.expired(r))
            source(out,r.path("console").asBoolean()?"项目专用 RAM 账号":"项目专用 AK",ProgramKeys.latest(l,r).path("approvedDocument"));
        return out;
    }
    static List<Map<String,String>> regions(TestRam ram,Set<Scope> scopes){
        return search(ram,scopes,(scope,id)->{});
    }
    static List<Map<String,String>> search(TestRam ram,Set<Scope> scopes,java.util.function.BiConsumer<Scope,String> hit){
        if(scopes.isEmpty())return List.of();
        ram.verifyOperator();
        var hits=new TreeSet<String>();
        for(var scope:scopes){
            String token="";
            var seen=new HashSet<String>();
            do{
                TestRam.require(seen.add(token)&&seen.size()<=500,"标签检索分页异常");
                var args=scope.query(ram,true);
                if(!token.isEmpty())Collections.addAll(args,"NextToken",token);
                var page=ram.call(SearchResources,args.toArray(String[]::new));
                TestRam.require(page.path("Resources").isArray(),"资源中心未返回检索结果");
                for(var resource:page.path("Resources")){
                    String region=resource.path("RegionId").asText();
                    TestRam.require(region.matches("[a-z]{2}-[a-z0-9-]{2,28}"),"资源中心未返回有效地域");
                    hits.add(region);
                    hit.accept(scope,resource.path("ResourceId").asText());
                }
                token=page.path("NextToken").asText("");
            }while(!token.isBlank());
        }
        return hits.stream().map(region->Map.of("id",region)).toList();
    }
    static Object read(Ledger l,String actor,int root,String region,String id){
        var sources=sources(l,actor,root);
        var scopes=sources.keySet();
        if(region.isEmpty()){
            check(id.isEmpty());
            return Map.of("scopes",scopes.stream().map(s->Map.of("tags",s.tags(),"sources",sources.get(s))).toList(),"regions",regions(l.test,scopes),"billing",InstanceBilling.summary(l,root));
        }
        check(!scopes.isEmpty()&&region.matches("[a-z]{2}-[a-z0-9-]{2,28}")&&(id.isEmpty()||id.matches("i-[a-zA-Z0-9-]{1,60}")));
        var ram=l.test;
        ram.verifyOperator();
        var result=new LinkedHashMap<String,ObjectNode>();
        for(var scope:scopes){
            var match=load(l,actor,region,id,scopes,scope,result);
            if(match!=null)return match;
        }
        if(!id.isEmpty())throw new Problem(404,"实例已释放或不再匹配组标签");
        return result.values();
    }
    static ObjectNode load(Ledger l,String actor,String region,String id,Set<Scope> scopes,Scope scope,Map<String,ObjectNode> result){
        var ram=l.test;
        String token="";
        var seen=new HashSet<String>();
        do{
            TestRam.require(seen.add(token)&&seen.size()<=500,"实例清单分页异常");
            var args=scope.query(ram,false);
            Collections.addAll(args,"RegionId",region,"MaxResults","100");
            if(!token.isEmpty())Collections.addAll(args,"NextToken",token);
            if(!id.isEmpty())Collections.addAll(args,"InstanceIds","[\""+id+"\"]");
            var response=ram.call(DescribeInstances,args.toArray(String[]::new));
            var items=response.at("/Instances/Instance");
            TestRam.require(items.isArray()||response.path("TotalCount").asInt(-1)==0,"实例列表未返回");
            for(var item:items){
                String key=item.path("InstanceId").asText();
                if(key.isBlank()||result.containsKey(key)||!scope.matches(item)||!region.equals(item.path("RegionId").asText()))continue;
                var matched=scopes.stream().filter(s->s.matches(item)).toList();
                if(matched.isEmpty())continue;
                var view=l.mapper.createObjectNode();
                for(String k:List.of("InstanceName","InstanceId","RegionId","ZoneId","InstanceType","Status","Cpu","Memory","GPUAmount","GPUSpec","OSName","CreationTime","StartTime","InstanceChargeType","SpotStrategy","InternetMaxBandwidthOut","ExpiredTime"))
                    if(item.hasNonNull(k))view.set(k,item.get(k));
                view.set("scopes",l.mapper.valueToTree(matched));
                if(!id.isEmpty()){
                    if(!key.equals(id))continue;
                    if(actor.equals("cto"))view.set("privateIp",item.at("/VpcAttributes/PrivateIpAddress/IpAddress"));
                    view.put("now",Instant.now().toString());
                    view.put("operator",operator(ram,item));
                    return view;
                }
                result.put(key,view);
            }
            token=response.path("NextToken").asText("");
        }while(!token.isBlank());
        return null;
    }
    static Instant time(String raw){return OffsetDateTime.parse(raw).toInstant();}
    static String operator(TestRam ram,JsonNode item){
        String id=item.path("InstanceId").asText();
        if(item.path("StartTime").asText().isBlank())return "缺少启动时间";
        try{
            var start=time(item.get("StartTime").asText());
            if(start.isBefore(Instant.now().minus(Duration.ofDays(90))))return "超出近 90 天查询范围";
            var events=ram.call(LookupEvents,"AuditRegion",item.get("RegionId").asText(),"LookupAttribute.1.Key","ResourceName","LookupAttribute.1.Value",id,
                "StartTime",start.minusSeconds(300).toString(),"EndTime",Instant.ofEpochSecond(Math.min(start.getEpochSecond()+300,Instant.now().getEpochSecond())).toString(),"MaxResults","50");
            return identity(events,item);
        }catch(RuntimeException e){return "审计查询失败，暂无法确认";}
    }
    static String identity(JsonNode data,JsonNode item){
        if(!data.path("NextToken").asText("").isEmpty())return "审计记录过多，无法确认";
        String who=null;
        for(var event:data.path("Events")){
            if(!Set.of("StartInstance","StartInstances","RunInstances","RebootInstance","RebootInstances").contains(event.path("eventName").asText())
                ||event.hasNonNull("errorCode")||!item.path("RegionId").equals(event.path("acsRegion"))
                ||event.at("/requestParameters/DryRun").asBoolean()||!"Ecs".equalsIgnoreCase(event.path("serviceName").asText()))continue;
            if(who!=null)return "多条启动记录，无法确认";
            var user=event.path("userIdentity");
            who=user.path("userName").asText(user.path("principalId").asText());
        }
        return who==null||who.isBlank()?"未匹配到启动审计记录":who;
    }
}

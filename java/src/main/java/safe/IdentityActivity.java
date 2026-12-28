package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.time.format.DateTimeParseException;
import java.util.*;
import static safe.Ledger.*;

final class IdentityActivity {
    static final int DAYS=7;
    static ObjectNode console(Ledger l,String actor,ObjectNode d,String kind,String ref,boolean ips){
        fields(d,kind.equals("bound")?"kind ref op revision":"kind ref op");
        boolean admin="cto".equals(actor);
        var archive=new RamArchive(l);
        String name,uid;
        switch(kind){
            case "bound" -> {
                var item=archive.verifiedAccount(ref,actor,false);
                current(!BoundCredentials.ak(item)&&d.path("revision").isIntegralNumber()
                    &&d.path("revision").asLong()==item.path("revision").asLong(-1));
                var rights=l.mapper.createObjectNode();
                BoundCredentials.describe(l,actor,item,rights);
                allow(admin||rights.path("reader").asBoolean()&&rights.path("stored").asBoolean());
                name=item.path("name").asText();
                uid=ref;
            }
            case "program" -> {
                check(ref.matches("[1-9][0-9]{0,8}"));
                var item=ProgramKeys.visible(l,actor).stream().filter(r->ref.equals(r.path("id").asText()))
                    .findFirst().orElseThrow(()->new Problem(403,"无权查看该账号"));
                allow(item.path("console").asBoolean()&&!item.has("targetKey")
                    &&(admin||"Active".equals(item.path("keyState").asText())&&!ProjectRoles.expired(item)));
                name=RamNames.recorded(item);
                var ids=l.db.queryForList("select uid from program_secrets where request_id=? and username=? and state='Active'",
                    String.class,Integer.parseInt(ref),name);
                current(ids.size()==1);
                uid=ids.getFirst();
                archive.identify();
            }
            case "console" -> {
                allow(TestRam.IDS.contains(ref)&&(admin||PEOPLE.indexOf(actor)==TestRam.IDS.indexOf(ref)));
                var row=l.test.targets(l.db).get(ref);
                current(row!=null&&row.path("created").asBoolean());
                name=row.path("name").asText();
                uid=row.path("uid").asText();
                archive.identify();
            }
            default -> throw new Problem(422,"账号类型不支持");
        }
        current(!uid.isBlank()&&!name.isBlank()&&!l.test.protectedOperator(name));
        var user=l.test.call(TestRam.Op.GetUser,"UserName",name).path("User");
        current(uid.equals(user.path("UserId").asText())&&name.equals(user.path("UserName").asText()));
        if(ips)return history(l,uid,null);
        var out=l.mapper.createObjectNode();
        String date=user.path("LastLoginDate").asText("");
        if(date.isBlank())return out.put("notice","RAM 暂未提供密码登录时间。");
        try{return out.put("lastLoginAt",Instant.parse(date).toString());}
        catch(DateTimeParseException e){throw new Problem(503,"无法核实登录时间");}
    }

    static ObjectNode history(Ledger l,String uid,String key){
        var end=Instant.now().truncatedTo(ChronoUnit.SECONDS);
        var start=end.minus(DAYS,ChronoUnit.DAYS);
        String account=l.test.accountId();
        var params=new ArrayList<>(List.of("AuditRegion","cn-hangzhou","MaxResults","50",
            "StartTime",start.toString(),"EndTime",end.toString(),"Direction","BACKWARD",
            "LookupAttribute.1.Key",key==null?"EventName":"EventAccessKeyId",
            "LookupAttribute.1.Value",key==null?"ConsoleSignin":key));
        var latest=new HashMap<String,Instant>();
        String token="";
        for(int page=0;page<4;page++){
            var args=new ArrayList<>(params);
            if(!token.isBlank()){args.add("NextToken");args.add(token);}
            JsonNode response;
            try{response=l.test.call(TestRam.Op.LookupEvents,args.toArray(String[]::new));}
            catch(Problem e){
                if(page>0)break;
                throw new Problem(503,"操作审计查询失败，请核对 actiontrail:LookupEvents 权限或稍后重试。");
            }
            current(response.path("Events").isArray());
            collect(response.path("Events"),account,uid,key,start,end,latest);
            token=response.path("NextToken").asText("");
            if(token.isBlank())break;
        }
        var out=l.mapper.createObjectNode().put("days",DAYS).put("start",start.toString()).put("partial",!token.isBlank());
        var rows=out.putArray("ips");
        latest.entrySet().stream().sorted(Map.Entry.<String,Instant>comparingByValue().reversed())
            .forEach(e->rows.addObject().put("ip",e.getKey()).put("at",e.getValue().toString()));
        return out;
    }

    static void collect(JsonNode events,String account,String uid,String key,Instant start,Instant end,Map<String,Instant> latest){
        for(var event:events){
            var who=event.path("userIdentity");
            if(!account.equals(who.path("accountId").asText())||!uid.equals(who.path("principalId").asText())
                ||!"ram-user".equals(who.path("type").asText())||!event.path("errorCode").asText("").isBlank())continue;
            if(key==null?!"ConsoleSignin".equals(event.path("eventName").asText())
                :!key.equals(who.path("accessKeyId").asText()))continue;
            String ip=event.path("sourceIpAddress").asText("");
            if(!KeyUsage.numericIp(ip))continue;
            try{
                var time=Instant.parse(event.path("eventTime").asText());
                if(!time.isBefore(start)&&!time.isAfter(end))
                    latest.merge(ip,time,(a,b)->a.isAfter(b)?a:b);
            }catch(DateTimeParseException ignored){}
        }
    }
}

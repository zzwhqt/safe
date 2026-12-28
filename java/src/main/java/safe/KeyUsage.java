package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import static safe.Ledger.*;

final class KeyUsage {
    static ObjectNode read(Ledger l,String uid,String name,String key){
        String account=l.test.accountId();
        JsonNode info;
        try{
            info=l.test.call(TestRam.Op.GetAccessKeyLastUsedInfo,"AccessKey",key);
        }catch(Problem e){
            return ramTime(l,name,key,e.status==403?"云端拒绝操作审计查询，请核对 actiontrail:GetAccessKeyLastUsedInfo 权限。":"操作审计查询失败。");
        }
        if(!info.hasNonNull("AccessKeyId")&&!info.hasNonNull("UsedTimestamp"))
            return ramTime(l,name,key,"操作审计未返回使用记录。");
        return summary(l.mapper,info,account,uid,key);
    }
    // KeyCard has already matched the full ID against this user's live key list.
    private static ObjectNode ramTime(Ledger l,String name,String key,String reason){
        var out=l.mapper.createObjectNode().put("retry",true);
        try{
            var data=l.test.call(TestRam.Op.GetAccessKeyLastUsed,"UserName",name,"UserAccessKeyId",key);
            var date=data.at("/AccessKeyLastUsed/LastUsedDate");
            if(date.isTextual()&&!date.asText().isBlank())
                return out.put("lastUsedAt",Instant.parse(date.asText()).toString())
                    .put("notice",reason+"时间来自 RAM，无法核实来源 IP。");
            return out.put("notice",reason+"RAM 暂未提供最后使用时间。");
        }catch(Problem e){
            throw new Problem(503,reason+(e.status==403?"云端拒绝 RAM 查询，请核对 ram:GetAccessKeyLastUsed 权限。":"RAM 使用时间查询失败。"));
        }catch(DateTimeParseException e){
            throw new Problem(503,reason+"RAM 返回的使用时间格式异常。");
        }
    }
    static ObjectNode summary(ObjectMapper mapper,JsonNode info,String account,String uid,String key){
        // Never return the event document. It can contain request parameters and other identities.
        var out=mapper.createObjectNode();
        TestRam.require(key.equals(info.path("AccessKeyId").asText())&&account.equals(info.path("AccountId").asText())
            &&"ram-user".equals(info.path("AccountType").asText())&&uid.equals(info.path("OwnerId").asText(uid)),
            "操作审计返回的 AK 归属未核实，请刷新账号后重试。");
        long ms=info.path("UsedTimestamp").asLong();
        if(ms<=0)return out.put("notice","云端暂无可核实的使用记录，记录可能延迟数小时。");
        var last=Instant.ofEpochMilli(ms);
        out.put("lastUsedAt",last.toString());
        var detail=info.path("Detail");
        if(detail.isTextual()){
            try{detail=mapper.readTree(detail.textValue());}
            catch(com.fasterxml.jackson.core.JsonProcessingException ignored){detail=null;}
        }
        if(detail!=null&&detail.isObject()&&key.equals(detail.at("/userIdentity/accessKeyId").asText(key))
            &&uid.equals(detail.at("/userIdentity/principalId").asText(uid))
            &&account.equals(detail.at("/userIdentity/accountId").asText(account))){
            String ip=detail.path("sourceIpAddress").asText("");
            try{
                var at=detail.hasNonNull("eventTime")?Instant.parse(detail.get("eventTime").asText()):last;
                if(numericIp(ip)){
                    return out.put("ip",ip).put("ipAt",at.toString());
                }
            }catch(DateTimeParseException ignored){}
        }
        return out.put("notice","云端未提供可核实的来源 IP，记录可能延迟数小时。");
    }
    static boolean numericIp(String ip){
        // Never resolve hostnames supplied by audit events.
        if(!ip.matches("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}|(?=[0-9a-fA-F.]*:)[0-9a-fA-F:.]{2,45}"))return false;
        try{InetAddress.getByName(ip);return true;}
        catch(UnknownHostException e){return false;}
    }
}

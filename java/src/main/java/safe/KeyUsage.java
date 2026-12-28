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
    static ObjectNode read(Ledger l,String uid,String key){
        var info=l.test.call(TestRam.Op.GetAccessKeyLastUsedInfo,"AccessKey",key);
        return summary(l.mapper,info,l.test.accountId(),uid,key);
    }
    static ObjectNode summary(ObjectMapper mapper,JsonNode info,String account,String uid,String key){
        // Never return the event document. It can contain request parameters and other identities.
        var out=mapper.createObjectNode();
        current(key.equals(info.path("AccessKeyId").asText())&&account.equals(info.path("AccountId").asText())
            &&"ram-user".equals(info.path("AccountType").asText())&&uid.equals(info.path("OwnerId").asText(uid)));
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
                // Only parse numeric literals, never resolve a hostname from an audit record.
                if(ip.matches("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}|(?=[0-9a-fA-F.]*:)[0-9a-fA-F:.]{2,45}")){
                    InetAddress.getByName(ip);
                    return out.put("ip",ip).put("ipAt",at.toString());
                }
            }catch(UnknownHostException|DateTimeParseException ignored){}
        }
        return out.put("notice","云端未提供可核实的来源 IP，记录可能延迟数小时。");
    }
}

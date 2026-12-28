package safe;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class KeyCardTest {
    final ObjectMapper mapper=new ObjectMapper();
    final String id="demo-first-1234";
    final ObjectNode info=mapper.createObjectNode().put("AccountType","ram-user").put("AccountId","account")
        .put("OwnerId","uid").put("AccessKeyId",id).put("UsedTimestamp",1735200000000L);

    ObjectNode usage(){return KeyUsage.summary(mapper,info,"account","uid",id);}

    @Test void usageKeepsOnlyVerifiedTimeAndIp(){
        String time="2024-12-25T07:50:01Z";
        var event=mapper.createObjectNode().put("sourceIpAddress","2001:db8::42").put("eventTime",time)
            .put("requestParameters","private");
        info.put("Detail",event.toString());
        var result=usage();
        assertEquals("2001:db8::42",result.path("ip").asText());
        assertEquals(time,result.path("ipAt").asText());
        assertNotEquals(time,result.path("lastUsedAt").asText());
        assertFalse(result.toString().contains("private")||result.toString().contains(id));
        event.putObject("userIdentity").put("accessKeyId","demo-other-1234");
        info.set("Detail",event);
        assertFalse(usage().has("ip"));
        event.remove("userIdentity");
        for(String value:new String[]{"Internal","192.0.*.*","999.999.1.1","sample.invalid",""}){
            event.put("sourceIpAddress",value);
            assertFalse(usage().has("ip"));
        }
        info.put("Detail","bad record");
        assertTrue(usage().has("lastUsedAt"));
        info.remove("UsedTimestamp");
        assertFalse(usage().has("lastUsedAt"));
        info.put("AccountId","different");
        assertThrows(Ledger.Problem.class,this::usage);
    }

    @Test void historySeparatesIdentitiesKeysAndSuccessfulLogins(){
        var end=java.time.Instant.parse("2026-12-27T10:00:00Z");
        var start=end.minusSeconds(3600);
        var events=mapper.createArrayNode();
        var a=events.addObject().put("eventTime",end.toString()).put("sourceIpAddress","192.0.2.4");
        a.putObject("userIdentity").put("type","ram-user").put("accountId","account").put("principalId","uid").put("accessKeyId",id);
        events.add(a.deepCopy().put("eventTime",start.toString()));
        events.add(a.deepCopy().put("sourceIpAddress","192.0.2.5")).get(2).withObject("/userIdentity").put("accessKeyId","another");
        var login=events.addObject().put("eventName","ConsoleSignin").put("sourceIpAddress","2001:db8::1").put("eventTime",start.toString());
        login.putObject("userIdentity").put("type","ram-user").put("accountId","account").put("principalId","uid");
        events.add(login.deepCopy().put("sourceIpAddress","192.0.2.6").put("errorCode","Authentication.Failed"));
        events.add(login.deepCopy().put("sourceIpAddress","192.0.2.7")).get(5).withObject("/userIdentity").put("principalId","other");
        events.add(login.deepCopy().put("sourceIpAddress","192.0.2.8").put("eventTime",start.minusSeconds(1).toString()));
        var ips=new java.util.HashMap<String,java.time.Instant>();
        IdentityActivity.collect(events,"account","uid",id,start,end,ips);
        assertEquals(java.util.Map.of("192.0.2.4",end),ips);
        ips.clear();
        IdentityActivity.collect(events,"account","uid",null,start,end,ips);
        assertEquals(java.util.Map.of("2001:db8::1",start),ips);
    }
    @Test void matchingSuffixAloneCannotSelectACredential(){
        var rows=mapper.createArrayNode();
        rows.addObject().put("AccessKeyId",id).put("CreateDate","a");
        rows.addObject().put("AccessKeyId","demo-second-1234").put("CreateDate","b");
        assertThrows(Ledger.Problem.class,()->KeyCard.selected(rows,"demo****1234",null));
        assertEquals(id,KeyCard.selected(rows,"demo••••1234","a").path("AccessKeyId").asText());
        assertThrows(Ledger.Problem.class,()->KeyCard.selected(rows,"demo••••1234","c"));
        rows.addObject().put("AccessKeyId","demo-third-1234").put("CreateDate","a");
        assertThrows(Ledger.Problem.class,()->KeyCard.selected(rows,"demo••••1234","a"));
    }
}

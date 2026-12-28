package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import javax.crypto.Cipher;
import java.time.Instant;
import java.util.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static safe.Ledger.*;
import static safe.TestRam.require;

final class BoundCredentials {
    static boolean ak(ObjectNode item){
        return Set.of("projectAk","memberAk").contains(item.path("usage").asText());
    }
    static String context(Ledger l,ObjectNode item){
        return "bound:"+l.test.pin+":"+item.path("uid").asText()+":"+item.path("usage").asText()+
            ":"+item.path("member").asText()+":"+item.path("root").asText();
    }
    static boolean owner(Ledger l,String actor,ObjectNode item){
        return item.has("root")&&PEOPLE.contains(actor)&&Teams.owners(l,l.latest(item.get("root").asInt())).contains(DeliveryGroups.account(actor));
    }
    static void describe(Ledger l,String actor,ObjectNode item,ObjectNode result){
        var rows=l.db.queryForList("select json_object('ids',viewers) from bound_credentials where uid=?",String.class,item.get("uid").asText());
        var viewers=rows.isEmpty()?List.<String>of():strings(l.parse(rows.getFirst()).get("ids"));
        boolean manager=owner(l,actor,item);
        boolean reader=actor.equals(item.path("member").asText())||manager||item.has("root")&&PEOPLE.contains(actor)
            &&l.owns(l.latest(item.get("root").asInt()),PEOPLE.indexOf(actor))&&(viewers.contains("*")||viewers.contains(actor));
        result.put("stored",!rows.isEmpty()).put("reader",reader).put("manager",manager);
        if(manager)result.set("viewers",l.mapper.valueToTree(viewers));
    }
    static ObjectNode decrypt(Ledger l,ObjectNode item,Map<String,Object> rec){
        return l.parse(new String(ConsoleLogin.crypt(l.test.home,Cipher.DECRYPT_MODE,context(l,item),
            (byte[])rec.get("nonce"),(byte[])rec.get("ciphertext")),UTF_8));
    }
    static ObjectNode handle(Ledger l,String actor,ObjectNode d){
        allow(l.live()&&("cto".equals(actor)||PEOPLE.contains(actor)));
        String op=text(d,"op",20),uid=text(d,"uid",128);
        check(Set.of("store","download","visibility").contains(op));
        boolean store=op.equals("store");
        if(store)allow("cto".equals(actor));else allow(PEOPLE.contains(actor));
        l.lockCloud();
        l.recheck(actor,text(d,"proof",128));
        var item=new RamArchive(l).account(uid,actor,false);
        current(d.path("revision").isIntegralNumber()&&item.path("revision").asLong()==d.path("revision").asLong());
        String name=item.get("name").asText(),aad=context(l,item);
        var out=l.mapper.createObjectNode();
        if(store){
            String secret=d.path("secret").asText("");
            check(d.path("secret").isTextual()&&!secret.isBlank()&&secret.length()<=256&&!secret.matches("(?s).*[\\r\\n].*"));
            var pair=l.mapper.createObjectNode().put("secret",secret);
            if(ak(item)){
                String id=text(d,"accessKeyId",128);
                require("Active".equals(ProgramKeys.status(l.test,name,id)),"AK 不属于此身份或未启用");
                pair.put("id",id);
            }else l.test.call(TestRam.Op.GetLoginProfile,"UserName",name);
            byte[] iv=ConsoleLogin.random(12);
            byte[] encrypted=ConsoleLogin.crypt(l.test.home,Cipher.ENCRYPT_MODE,aad,iv,pair.toString().getBytes(UTF_8));
            l.db.update("""
                insert into bound_credentials values(?,?,?,json_array(),utc_timestamp(6))
                on duplicate key update nonce=?,ciphertext=?,viewers=json_array(),updated_at=utc_timestamp(6)
                """,uid,iv,encrypted,iv,encrypted);
        }else if(op.equals("visibility")){
            allow(owner(l,actor,item));
            var team=l.latest(item.get("root").asInt());
            var viewers=ProgramKeys.viewers(d,strings(team.get("ids")).stream().map(DeliveryGroups::login).toList());
            current(l.db.update("update bound_credentials set viewers=? where uid=?",l.mapper.valueToTree(viewers).toString(),uid)==1);
        }else{
            var permission=l.mapper.createObjectNode();
            describe(l,actor,item,permission);
            allow(permission.path("reader").asBoolean());
            require(permission.path("stored").asBoolean(),"此账号尚未托管凭据");
            var rec=l.db.queryForMap("select nonce,ciphertext from bound_credentials where uid=? for update",uid);
            var pair=decrypt(l,item,rec);
            if(ak(item)){
                String id=pair.path("id").asText();
                require("Active".equals(ProgramKeys.status(l.test,name,id)),"密钥已停用或被移除");
                out.put("id",id);
            }else{
                l.test.call(TestRam.Op.GetLoginProfile,"UserName",name);
                String alias=l.test.call(TestRam.Op.GetAccountAlias).path("AccountAlias").asText();
                require(!alias.isBlank(),"无法核实账号别名");
                out.put("id",name+"@"+alias+".onaliyun.com");
            }
            out.put("secret",pair.get("secret").asText());
        }
        var log=l.mapper.createObjectNode().put("uid",uid).put("name",name).put("usage",item.path("usage").asText());
        if(op.equals("visibility"))log.set("viewers",d.get("viewers"));
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,"credential-"+op,name,Instant.now().toString(),log.toString());
        return out.put("version",l.version());
    }
}

package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import javax.crypto.Cipher;
import static java.nio.charset.StandardCharsets.UTF_8;
import static safe.Ledger.*;
import static safe.TestRam.Op.*;
import static safe.TestRam.require;

/** The command guard holds the cloud lock. Only masked references go to the execution log. */
final class AkRotation {
    static void apply(Ledger l,ObjectNode row){
        var ram=l.test;
        var archive=new RamArchive(l);
        String name=row.get("name").asText(),uid=row.get("uid").asText();
        boolean program="program".equals(row.get("kind").asText());
        var item=program?l.find("program",row.get("ref").asInt()):archive.imported().get(uid);
        current(item!=null&&name.equals(item.path("name").asText())&&!ProjectRoles.expired(item));
        archive.checkUser(name,uid);
        var keys=archive.cloudKeys(name);
        require(keys.size()<2,"此 RAM 已有两把 AK，停用仍占用阿里云名额。请先处理该账号的旧 AK。");
        current(keys.size()==1&&"Active".equals(keys.get(0).path("Status").asText()));
        String old=keys.get(0).get("AccessKeyId").asText();
        current(RamArchive.hash(old).equals(row.path("previousHash").asText()));
        ram.write(UpdateAccessKey,"UserName",name,"UserAccessKeyId",old,"Status","Inactive");
        require("Inactive".equals(ProgramKeys.status(ram,name,old)),"无法确认旧 AK 已停用");
        archive.checkUser(name,uid);
        var fresh=ram.call(CreateAccessKey,"UserName",name).path("AccessKey");
        String id=fresh.path("AccessKeyId").asText(),secret=fresh.path("AccessKeySecret").asText("");
        require(id.length()>8&&!id.equals(old)&&!secret.isBlank(),"未取得完整的新 AK");
        archive.checkUser(name,uid);
        var verified=archive.cloudKeys(name);
        require(verified.size()==2&&verified.valueStream().anyMatch(k->old.equals(k.path("AccessKeyId").asText())&&"Inactive".equals(k.path("Status").asText()))
            &&verified.valueStream().anyMatch(k->id.equals(k.path("AccessKeyId").asText())&&"Active".equals(k.path("Status").asText())),
            "新旧 AK 状态回读不一致");
        row.put("newMasked",RamArchive.mask(id));
        if(program){
            ProgramKeys.replaceCredential(ram,l,item,uid,fresh);
            return;
        }
        var pair=l.mapper.createObjectNode().put("id",id).put("secret",secret);
        byte[] nonce=ConsoleLogin.random(12);
        byte[] encrypted=ConsoleLogin.crypt(ram.home,Cipher.ENCRYPT_MODE,BoundCredentials.context(l,item),nonce,pair.toString().getBytes(UTF_8));
        l.db.update("""
            insert into bound_credentials values(?,?,?,json_array(),utc_timestamp(6))
            on duplicate key update nonce=?,ciphertext=?,updated_at=utc_timestamp(6)
            """,uid,nonce,encrypted,nonce,encrypted);
        item.put("retiredFingerprint",RamArchive.hash(old+":Inactive"));
        var ids=archive.keys(item);
        current(ids.size()==2&&ids.contains(old)&&ids.contains(id)&&item.path("keys").size()==1
            &&"Active".equals(item.at("/keys/0/status").asText()));
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values('cto','archiveRam',?,?,?)",
            archive.namespace()+"/"+uid,Instant.now().toString(),item.toString());
    }
}

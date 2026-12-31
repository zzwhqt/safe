package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.util.*;
import static safe.Ledger.*;
import static safe.TestRam.require;

final class ProjectIdentityRemoval {
    static final String FAMILY="removeIdentity";
    private static final String SELECTOR="root kind ref console masked keyCreated";
    private record Target(ObjectNode view,ObjectNode item,String key,String fingerprint){}

    static ObjectNode preview(Ledger l,String actor,ObjectNode data){
        fields(data,SELECTOR);
        return resolve(l,actor,data).view();
    }

    private static Target resolve(Ledger l,String actor,ObjectNode data){
        allow(l.live()&&PEOPLE.contains(actor));
        check(data.path("root").isInt()&&data.path("console").isBoolean());
        int root=data.get("root").asInt();
        long scope=ProgramKeys.owned(l,root,actor);
        var team=l.latest(root);
        var original=l.find("oss",root);
        for(var group:List.of(original,team))
            allow(!group.has("deliveryBatch")&&!group.has("deliveryProject")&&!group.path("sharedDelivery").asBoolean()
                &&!group.path("personal").asBoolean());
        String kind=text(data,"kind",12),ref=text(data,"ref",128);
        boolean program=kind.equals("program"),console=data.get("console").asBoolean();
        var archive=new RamArchive(l);
        String uid,name;
        ObjectNode item;
        if(program){
            check(ref.matches("[1-9][0-9]{0,8}"));
            int id=Integer.parseInt(ref);
            item=l.find("program",id);
            allow(item.path("root").asInt()==root&&!item.has("targetKey")&&!item.has("batch")
                &&!item.path("sharedDelivery").asBoolean()&&item.path("console").asBoolean()==console);
            var rows=l.db.queryForList("""
                select s.uid,s.username,s.masked from program_secrets s join principals p
                on p.external_id=s.uid and p.scope_id=s.scope_id and p.cloud_uid=?
                where s.request_id=? and s.scope_id=? and s.state<>'Deleted'
                and p.kind=? and p.disabled_at is null
                """,l.test.pin,id,scope,console?"PROJECT_CONSOLE":"PROJECT_API");
            current(rows.size()==1);
            var row=rows.getFirst();
            uid=(String)row.get("uid");
            name=(String)row.get("username");
            current(name.equals(RamNames.recorded(item))&&(console||row.get("masked").equals(data.path("masked").asText())));
            archive.identify();
            archive.checkUser(name,uid);
        }else{
            check(kind.equals("bound"));
            uid=ref;
            item=archive.verifiedAccount(uid,actor,true);
            allow(item.path("root").asInt()==root&&(console?"projectRam":"projectAk").equals(item.path("usage").asText()));
            name=item.get("name").asText();
        }
        var view=l.mapper.createObjectNode().put("root",root).put("base",team.get("id").asInt())
            .put("project",team.path("name").asText()).put("kind",kind).put("ref",ref).put("console",console).put("name",name);
        String key="",fingerprint;
        if(console){
            archive.keys(view);
            fingerprint=view.remove("keySet").asText();
        }else{
            String masked=text(data,"masked",64);
            String created=program?null:data.path("keyCreated").textValue();
            check(program||created!=null);
            var selected=KeyCard.selected(archive.cloudKeys(name),masked,created);
            key=selected.get("AccessKeyId").asText();
            String status=selected.get("Status").asText();
            fingerprint=RamArchive.hash(key+":"+status);
            require(!fingerprint.equals(item.path("retiredFingerprint").asText()),"该 AK 已退出平台管理");
            view.put("masked",masked).put("keyCreated",selected.path("CreateDate").asText()).put("keyState",status);
        }
        String signature=RamArchive.hash(String.join("|",l.test.pin,uid,kind,ref,name,""+root,view.get("base").asText(),
            item.path("revision").asText(),""+console,fingerprint));
        return new Target(view.put("stamp",signature),item,key,fingerprint);
    }

    static void request(Ledger l,String actor,ObjectNode data,String proof){
        fields(data,SELECTOR+" stamp reason");
        allow(l.live()&&PEOPLE.contains(actor));
        l.recheck(actor,proof);
        var row=resolve(l,actor,data).view();
        current(row.get("stamp").equals(data.path("stamp")));
        String target=row.get("name").asText()+(row.has("masked")?" / "+row.get("masked").asText()+" "+row.get("keyCreated").asText():"");
        for(var other:l.list(FAMILY))if("待审批".equals(other.path("status").asText()))
            require(!target.equals(other.path("target").asText()),"已有相同删除申请待审批");
        int id=l.db.queryForObject("select coalesce(max(id),0)+1 from java_requests",Integer.class);
        row.put("id",id).put("applicant",actor).put("created",time()).put("status","待审批")
            .put("reason",text(data,"reason",500)).put("target",target);
        l.db.update("insert into java_requests values(?,?,?)",id,FAMILY,row.toString());
        log(l,actor,"申请删除项目专用身份",row);
    }
    static void decide(Ledger l,String actor,ObjectNode data,String proof,String confirmation){
        allow(l.live()&&"cto".equals(actor));
        fields(data,"id approve note confirm");
        l.recheck(actor,proof);
        check(data.path("id").isInt());
        var row=l.find(FAMILY,data.get("id").asInt());
        current("待审批".equals(row.path("status").asText()));
        l.decide(FAMILY,row,data.deepCopy().without("confirm"));
        if(data.get("approve").asBoolean()){
            allow(l.test.confirmation().equals(confirmation));
            current(row.get(row.path("console").asBoolean()?"name":"masked").equals(data.path("confirm")));
            l.test.apply(l,FAMILY,row);
        }
        l.db.update("update java_requests set data=? where id=?",row.toString(),row.get("id").asInt());
        log(l,actor,"项目专用身份删除审批",row);
    }
    private static void log(Ledger l,String actor,String action,ObjectNode row){
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,action,row.get("id").asText(),Instant.now().toString(),row.toString());
    }
    static void apply(Ledger l,ObjectNode row){
        var target=resolve(l,row.get("applicant").asText(),row);
        require(row.get("stamp").equals(target.view().get("stamp")),"账号、组或密钥已变化，请驳回后重新申请");
        var archive=new RamArchive(l);
        String name=row.get("name").asText(),ref=row.get("ref").asText();
        boolean program="program".equals(row.get("kind").asText());
        if(row.get("console").asBoolean()){
            var event=row.deepCopy().put("confirm",name);
            event.put("confirmedKeySet",target.fingerprint());
            IdentityRemoval.apply(l,event);
            return;
        }
        String key=target.key();
        if(program){
            var rec=l.db.queryForMap("select * from program_secrets where request_id=? for update",Integer.parseInt(ref));
            current(key.equals(ProgramKeys.decrypt(l,rec).path("AccessKeyId").asText()));
            current(l.db.update("update program_secrets set state='Deleted',nonce=null,ciphertext=null where request_id=? and state<>'Deleted'",Integer.parseInt(ref))==1);
            l.db.update("update credentials set revoked_at=utc_timestamp(6) where vault_ref=? and revoked_at is null","program/"+ref);
        }else{
            var stored=l.db.queryForList("select nonce,ciphertext from bound_credentials where uid=? for update",ref);
            if(!stored.isEmpty()&&key.equals(BoundCredentials.decrypt(l,target.item(),stored.getFirst()).path("id").asText()))
                l.db.update("delete from bound_credentials where uid=?",ref);
        }
        l.test.write(TestRam.Op.DeleteAccessKey,"UserName",name,"UserAccessKeyId",key);
        var item=target.item();
        if(program)require("Deleted".equals(ProgramKeys.status(l.test,name,key)),"AK 删除回读失败");
        else{
            archive.checkUser(name,ref);
            require(!archive.keys(item).contains(key),"AK 删除回读失败");
            l.db.update("insert into java_events(actor,action,target,at,snapshot) values('cto','archiveRam',?,?,?)",
                archive.namespace()+"/"+ref,Instant.now().toString(),item.toString());
        }
    }
}

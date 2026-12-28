package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import static safe.Ledger.*;
import static safe.TestRam.require;

/** Convert an existing binding inside the workspace transaction. No cloud mutations. */
final class ProjectAkAdoption {
    static void command(Ledger l,String actor,ObjectNode d,String proof,String confirmation){
        allow(l.live()&&"cto".equals(actor)&&l.test.confirmation().equals(confirmation));
        l.recheck(actor,proof);
        fields(d,"uid root revision base name keySet versions");
        String uid=text(d,"uid",80),name=text(d,"name",64);
        check(name.startsWith("safe-project-ak-")&&RamNames.program(name));
        var archive=new RamArchive(l);
        var item=archive.imported().get(uid);
        current(item!=null&&"projectAk".equals(item.path("usage").asText())&&!item.has("member")
            &&item.path("revision").asLong()==d.path("revision").asLong(-1)
            &&item.path("root").isInt()&&item.get("root").equals(d.path("root"))
            &&!archive.managed().containsKey(uid));
        int root=item.get("root").asInt();
        var team=l.latest(root);
        current(root>0&&team.path("id").equals(d.path("base"))&&!team.path("personal").asBoolean()
            &&!team.has("deliveryBatch")&&!team.has("deliveryProject"));
        String owner=DeliveryGroups.login(Teams.firstOwner(l,team));
        long scope=ProgramKeys.owned(l,root,owner);
        current(l.list(RamArchive.FAMILY).stream().noneMatch(r->uid.equals(r.path("uid").asText())
            &&"待审批".equals(r.path("status").asText())));
        current(l.list(EcsGroups.FAMILY).stream().noneMatch(r->uid.equals(r.path("uid").asText())
            &&"待审批".equals(r.path("status").asText())));
        var records=l.db.queryForList("select nonce,ciphertext,json_object('viewers',viewers) as audience from bound_credentials where uid=? for update",uid);
        require(records.size()==1,"请先托管项目 AK");
        var vault=records.getFirst();
        var audience=l.parse(vault.get("audience").toString());
        ProgramKeys.viewers(audience,strings(team.get("ids")).stream().map(DeliveryGroups::login).toList());

        archive.identify();
        archive.checkUser(name,uid);
        var live=l.mapper.createObjectNode().put("name",name);
        archive.loginState(live);
        require(live.path("consoleEnabled").isBoolean()&&!live.get("consoleEnabled").asBoolean(),"需核实该 RAM 未启用控制台登录");
        var keys=archive.keys(live);
        require(keys.size()==1&&"Active".equals(live.at("/keys/0/status").asText())
            &&live.get("keySet").equals(item.get("keySet"))&&live.get("keySet").equals(d.get("keySet")),"原 AK 清单或状态已变化");
        var pair=BoundCredentials.decrypt(l,item,vault);
        require(keys.getFirst().equals(pair.path("id").textValue())&&!pair.path("secret").asText().isBlank(),"托管凭据与当前 AK 不一致");
        var audit=archive.readPermissions(live);
        var direct=audit.at("/sources/0");
        require(audit.path("warnings").isEmpty()&&audit.path("sources").size()==1
            &&direct.path("complete").asBoolean()&&"".equals(direct.path("group").textValue()),"需要完整核对直接策略及所属组");
        var documents=l.mapper.createObjectNode();
        var versions=l.mapper.createObjectNode();
        var doc=l.mapper.createObjectNode().put("Version","1");
        var statements=doc.putArray("Statement");
        for(var p:direct.path("policies")){
            String key=p.path("key").asText();
            require(key.startsWith("Custom/")&&p.hasNonNull("document")&&!p.has("resourceGroup"),"仅支持现有直接自定义策略");
            PolicyDraft.validate(p.get("document"),false);
            versions.put(key,text(p,"version",64));
            documents.set(key,p.get("document"));
            p.at("/document/Statement").forEach(statements::add);
        }
        current(versions.equals(d.path("versions"))&&versions.size()<=100);
        archive.checkUser(name,uid);
        current(archive.keys(live).equals(keys)&&live.get("keySet").equals(item.get("keySet")));

        int id=l.db.queryForObject("select coalesce(max(id),0)+1 from java_requests",Integer.class);
        var row=l.mapper.createObjectNode().put("id",id).put("root",root).put("project",team.get("name").asText())
            .put("applicant",owner).put("name",name).put("console",false).put("direct",true).put("actor",CTO)
            .put("purpose","原项目 AK 转为平台管理，保留原云身份、密钥及授权").put("created",time())
            .put("status","待审批").put("fullSelection",true).put("bindingRevision",item.get("revision").asLong());
        row.set("viewers",audience.get("viewers"));
        row.set("adoptedDocuments",documents);
        row.set("adoptedVersions",versions);
        row.set("requestedDocument",doc);
        row.putArray("requestedPolicies");
        // Keep the historical request and its original name. Only the vault's unique slot is reused.
        var previous=l.db.queryForList("select request_id from program_secrets where username=? for update",Integer.class,name);
        if(!previous.isEmpty()){
            int prior=previous.getFirst();
            require(l.db.update("""
                update program_secrets s join java_requests r on r.id=s.request_id
                set s.username=concat('deleted/',s.request_id)
                where s.request_id=? and s.scope_id=? and s.uid<>? and s.state='Deleted'
                  and s.nonce is null and s.ciphertext is null and r.family='program'
                  and r.data->>'$.root'=? and r.data->>'$.name'=? and s.username=?
                  and not exists (select 1 from principals p join credentials c on c.principal_id=p.id
                                  where p.external_id=s.uid and c.revoked_at is null)
                """,prior,scope,uid,Integer.toString(root),name,name)==1,"同名记录未满足本项目已删除且凭据已清空的条件");
            row.put("archivedRequest",prior);
        }
        l.db.update("insert into java_requests values(?,'program',?)",id,row.toString());
        var key=l.mapper.createObjectNode().put("AccessKeyId",keys.getFirst()).put("AccessKeySecret",pair.get("secret").textValue());
        ProgramKeys.storeAk(l,row,uid,scope,key);
        row.put("status","已批准").put("operation","approve").put("by",CTO).put("at",time());
        row.set("approvedDocument",doc);
        row.putArray("policies");
        row.set("bindings",l.mapper.valueToTree(documents.propertyStream().map(java.util.Map.Entry::getKey).toList()));
        current(l.db.update("update java_requests set data=? where id=?",row.toString(),id)==1);
        // The normalization trigger initially assigns the merged document to each grant.
        documents.properties().forEach(p->current(l.db.update("""
            update policy_grants g join approvals a on a.id=g.approval_id set g.document=?
            where a.request_id=? and g.policy_name=? and g.revoked_at is null
            """,p.getValue().toString(),id,p.getKey())==1));
        current(l.db.update("delete from bound_credentials where uid=?",uid)==1);
        String now=Instant.now().toString();
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values('cto','unbindRam',?,?,?)",
            archive.namespace()+"/"+uid,now,item.toString());
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values('cto','项目 AK 转为平台管理',?,?,?)",
            String.valueOf(id),now,row.toString());
    }
}

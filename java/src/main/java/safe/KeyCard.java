package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.util.*;
import static safe.Ledger.*;
import static safe.TestRam.require;

/** Per-key consent is separate from a program's existing readers and from the CTO inventory. */
final class KeyCard {
    private static final String GRANT="授权 CTO 下载 AK",REVOKE="撤回 CTO 下载授权";
    static final String DOWNLOAD="CTO 验密下载 AK";

    static ObjectNode handle(Ledger l,String actor,ObjectNode d){
        return handle(l,actor,d,false);
    }
    static void rotate(Ledger l,String actor,ObjectNode data,String proof,String confirmation){
        allow(l.live()&&"cto".equals(actor)&&l.test.confirmation().equals(confirmation));
        fields(data,"kind ref masked revision created stamp seq");
        handle(l,actor,data.deepCopy().put("op","rotate").put("proof",proof),true);
    }
    private static ObjectNode handle(Ledger l,String actor,ObjectNode d,boolean rotate){
        boolean admin="cto".equals(actor);
        allow(l.live()&&(admin||PEOPLE.contains(actor)));
        String op=text(d,"op",12),kind=text(d,"kind",10),ref=text(d,"ref",128);
        if(!rotate&&Set.of("login","loginIps").contains(op))
            return IdentityActivity.console(l,actor,d,kind,ref,op.equals("loginIps"));
        boolean program=kind.equals("program"),write=!Set.of("status","usage","ips").contains(op);
        check(program||kind.equals("bound"));
        fields(d,"kind ref masked op"+(program?"":" revision created")+(write?" stamp seq proof":""));
        if(write){
            check(rotate||Set.of("grant","revoke","download").contains(op));
            allow(admin==(rotate||op.equals("download")));
            // Take the same lock as key rotation, reimport, ownership changes and removal before reading.
            l.lockCloud();
            l.recheck(actor,text(d,"proof",128));
        }
        String masked=text(d,"masked",64);
        var archive=new RamArchive(l);
        ObjectNode item;
        Map<String,Object> vault;
        boolean reader,active;
        String uid;
        if(program){
            check(ref.matches("[1-9][0-9]{0,8}"));
            item=ProgramKeys.visible(l,actor).stream().filter(r->ref.equals(r.path("id").asText()))
                .findFirst().orElseThrow(()->new Problem(403,"无权查看此密钥"));
            allow(!item.has("targetKey")&&!item.path("console").asBoolean());
            current(masked.equals(item.path("masked").asText())&&Set.of("Active","Inactive").contains(item.path("keyState").asText()));
            var rows=l.db.queryForList("""
                select s.*,sha2(s.ciphertext,256) as fingerprint from program_secrets s
                join principals p on p.external_id=s.uid and p.cloud_uid=? and p.disabled_at is null
                left join members m on p.member_id=m.id and m.enabled=1
                left join permission_projects g on p.scope_id=g.id and g.archived_at is null
                where s.request_id=? and p.scope_id <=> s.scope_id and s.state<>'Deleted' and
                ((p.kind='PERSON_API' and s.scope_id is null and m.login=s.owner_login and m.login=? and ?=0)
                 or (p.kind='PROJECT_API' and g.root_request=?))
                """,l.test.pin,Integer.parseInt(ref),item.path("applicant").asText(),item.path("root").asInt(),item.path("root").asInt());
            current(rows.size()==1);
            vault=rows.getFirst();
            uid=(String)vault.get("uid");
            current(masked.equals(vault.get("masked"))&&item.path("name").asText().equals(vault.get("username")));
            archive.identify();
            archive.checkUser(item.get("name").asText(),uid);
            active="Active".equals(vault.get("state"))&&"Active".equals(item.path("keyState").asText())&&!ProjectRoles.expired(item);
            reader=!admin;
        }else{
            uid=ref;
            item=archive.verifiedAccount(uid,actor,false);
            allow(BoundCredentials.ak(item)&&!item.path("company").asBoolean());
            current(d.path("revision").isIntegralNumber()&&d.get("revision").asLong()==item.get("revision").asLong());
            check(d.path("created").isTextual());
            var access=l.mapper.createObjectNode();
            BoundCredentials.describe(l,actor,item,access);
            reader=!admin&&access.path("reader").asBoolean();
            vault=access.path("stored").asBoolean()?l.db.queryForMap("""
                select nonce,ciphertext,sha2(ciphertext,256) as fingerprint from bound_credentials where uid=?
                """,uid):Map.of();
            active=true;
        }
        String name=item.get("name").asText();
        var keys=archive.cloudKeys(name);
        var cloud=selected(keys,masked,program?null:d.get("created").asText());
        String key=cloud.get("AccessKeyId").asText();
        active&="Active".equals(cloud.get("Status").asText());
        boolean stored=vault.get("fingerprint")!=null;
        // A bound account can have multiple AKs but a single sealed pair. Readers only inherit that pair.
        if((admin||reader)&&stored&&!program&&!op.equals("download"))
            stored=key.equals(BoundCredentials.decrypt(l,item,vault).path("id").asText());
        boolean canUsage=admin||reader&&active&&stored;
        if(op.equals("usage")||op.equals("ips")){
            allow(canUsage);
            if(program)current(key.equals(ProgramKeys.decrypt(l,vault).path("AccessKeyId").asText()));
            if(op.equals("ips"))return IdentityActivity.history(l,uid,key);
            return KeyUsage.read(l,uid,name,key);
        }

        int root=item.path("root").asInt();
        String member=item.path(program?"applicant":"member").asText();
        var owners=root==0?l.db.queryForList("select login from members where enabled=1 and login=?",String.class,member):
            l.db.queryForList("""
                select m.login from permission_projects g join permission_members pm on g.id=pm.scope_id
                join members m on m.id=pm.member_id where g.root_request=? and g.archived_at is null
                and m.enabled=1 and pm.is_owner=1 order by m.id
                """,String.class,root);
        boolean manager=!admin&&reader&&owners.contains(actor);
        boolean ready=active&&stored&&!owners.isEmpty();
        boolean canRotate=admin&&active&&(root>0||!owners.isEmpty());
        // A change back to the prior leadership must not revive an earlier authorization.
        int ownerVersion=root==0?0:l.db.queryForObject("""
            select coalesce(max(id),0) from java_requests where family='oss' and data->>'$.root'=?
            and data->>'$.membership'='true' and data->>'$.status'='已批准'
            and data->'$.priorOwners' is not null and data->'$.owners'<>data->'$.priorOwners'
            """,Integer.class,String.valueOf(root));
        String target="key-card/"+kind+"/"+ref;
        // Renaming a bound RAM changes the displayed revision but preserves its binding and encrypted pair.
        long binding=program?0:l.db.queryForObject("""
            select coalesce(max(seq),0) from java_events where action='unbindRam' and target=?
            """,Long.class,archive.namespace()+"/"+uid);
        String stamp=RamArchive.hash(String.join("|",l.test.pin,target,uid,key,
            String.valueOf(binding),String.valueOf(root),owners.toString(),String.valueOf(ownerVersion),
            String.valueOf(vault.get("fingerprint"))));
        var events=l.db.query("""
            select seq,actor,action,snapshot->>'$.stamp' from java_events where target=? and action in (?,?)
            order by seq desc limit 1
            """,(rs,i)->l.mapper.createObjectNode().put("seq",rs.getLong(1)).put("actor",rs.getString(2))
                .put("action",rs.getString(3)).put("stamp",rs.getString(4)),target,GRANT,REVOKE);
        var last=events.isEmpty()?l.mapper.createObjectNode():events.getFirst();
        long seq=last.path("seq").asLong();
        boolean same=stamp.equals(last.path("stamp").asText());
        boolean granted=same&&GRANT.equals(last.path("action").asText())&&owners.contains(last.path("actor").asText());
        boolean canGrant=manager&&ready&&!granted,canRevoke=manager&&granted,canDownload=admin&&granted&&ready;
        var out=l.mapper.createObjectNode();
        if(!write){
            String state=granted?"granted":!ready?"unavailable":same?"revoked":"available";
            if(!active)out.put("reason","AK 已停用或过期。");
            else if(!stored)out.put("reason","未核实这把 AK 的托管凭据。");
            else if(owners.isEmpty())out.put("reason","请先指定负责人。");
            return out.put("seq",seq).put("stamp",stamp).put("state",state).put("canGrant",canGrant).put("canRotate",canRotate)
                .put("canRevoke",canRevoke).put("canDownload",canDownload).put("canUsage",canUsage);
        }
        current(d.path("seq").isIntegralNumber()&&seq==d.get("seq").asLong()&&stamp.equals(text(d,"stamp",64)));
        if(rotate){
            allow(canRotate);
            if(program){
                current(key.equals(ProgramKeys.decrypt(l,vault).path("AccessKeyId").asText()));
                // Verify the second local record before the irreversible cloud step.
                var credentials=l.db.queryForList("""
                    select c.masked_id,p.external_id,p.cloud_uid,c.kind from credentials c
                    join principals p on p.id=c.principal_id
                    where c.vault_ref=? and c.revoked_at is null for update
                    ""","program/"+ref);
                require(credentials.size()==1&&masked.equals(credentials.getFirst().get("masked_id"))
                    &&uid.equals(credentials.getFirst().get("external_id"))&&l.test.pin.equals(credentials.getFirst().get("cloud_uid"))
                    &&"AK".equals(credentials.getFirst().get("kind")),"平台凭据与当前 AK 不一致，未执行重签。");
            }else current(vault.isEmpty()||stored);
            var row=l.mapper.createObjectNode().put("status","已批准").put("name",name).put("uid",uid)
                .put("kind",kind).put("ref",ref).put("masked",masked).put("previousHash",RamArchive.hash(key));
            l.test.apply(l,"rotateAk",row);
            l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
                actor,"重签 AK",target,Instant.now().toString(),row.toString());
            return out;
        }
        String action=switch(op){
            case "grant" -> {allow(canGrant);yield GRANT;}
            case "revoke" -> {allow(canRevoke);yield REVOKE;}
            case "download" -> {allow(canDownload);yield DOWNLOAD;}
            default -> throw new Problem(422,"不支持的密钥操作");
        };
        if(!op.equals("revoke")){
            var pair=program?ProgramKeys.decrypt(l,vault):BoundCredentials.decrypt(l,item,vault);
            String secret=pair.path(program?"AccessKeySecret":"secret").asText("");
            require(key.equals(pair.path(program?"AccessKeyId":"id").asText())&&!secret.isBlank(),
                "托管凭据与所选 AK 不一致，请重新核对");
            if(op.equals("download"))out.put("id",key).put("secret",secret);
        }
        var log=l.mapper.createObjectNode().put("name",name).put("masked",masked).put("stamp",stamp)
            .put("grantor",op.equals("grant")?actor:last.path("actor").asText()).put("previousSeq",seq);
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,action,target,Instant.now().toString(),log.toString());
        return out.put("version",l.version());
    }

    static JsonNode selected(JsonNode rows,String masked,String created){
        JsonNode match=null;
        for(var row:rows){
            String mask=RamArchive.mask(row.get("AccessKeyId").asText());
            if(created==null? !masked.equals(mask.replace('•','*')):
                !masked.equals(mask)||!created.equals(row.path("CreateDate").asText()))continue;
            require(match==null,"无法唯一核对所选 AK，请重新核对账号。");
            match=row;
        }
        require(match!=null,"所选 AK 已变化，请重新核对账号。");
        return match;
    }
}

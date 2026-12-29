package safe;

import java.nio.charset.StandardCharsets;
import javax.crypto.Cipher;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.util.*;
import static safe.Ledger.*;
import static safe.TestRam.Op.*;
import static safe.TestRam.require;

final class ProgramKeys {
    static List<String> viewers(ObjectNode data,Collection<String> members){
        var ids=strings(data.path("viewers"));
        if(!ids.equals(List.of("*"))&&!members.containsAll(ids))
            throw new Problem(409,"查看名单中有非项目成员，请刷新后重新选择");
        return ids;
    }
    static List<ObjectNode> visible(Ledger l,String actor){
        boolean admin=actor.equals("cto");
        Map<Integer,Boolean> membership=new HashMap<>();
        l.db.query("""
            select p.root_request,pm.is_owner from permission_projects p join permission_members pm on pm.scope_id=p.id
            join members m on pm.member_id=m.id where m.login=? and p.archived_at is null
            """,rs->{membership.put(rs.getInt(1),rs.getBoolean(2));},actor);
        // Keep the original approval intact. Visibility changes only affect local access.
        Map<String,ObjectNode> changes=new HashMap<>();
        l.db.query("""
            select target,snapshot from java_events where seq in
            (select max(seq) from java_events where action='program-visibility' group by target)
            """,rs->{changes.put(rs.getString(1),l.parse(rs.getString(2)));});
        return l.list("program").stream().filter(r->{
            int root=r.path("root").asInt();
            if(root==0)return admin||actor.equals(r.path("applicant").asText());
            Boolean owner=membership.get(root);
            if(!admin&&owner==null)return false;
            if(r.has("targetKey")||!"Active".equals(r.path("keyState").asText()))return admin||Boolean.TRUE.equals(owner);
            var change=changes.get(r.get("id").asText());
            if(change!=null)r.set("viewers",change.get("viewers"));
            if(admin||Boolean.TRUE.equals(owner))return true;
            if(!r.has("viewers")||ProjectRoles.expired(r))return false;
            var ids=strings(r.get("viewers"));
            return ids.equals(List.of("*"))||ids.contains(actor);
        }).toList();
    }
    static ObjectNode active(Ledger l,int id,String actor){
        var base=l.find("program",id);
        allow(!base.has("targetKey")&&(base.path("root").asInt()>0||actor.equals(base.path("applicant").asText())));
        current("Active".equals(base.path("keyState").asText()));
        if(base.path("root").asInt()>0)owned(l,base.get("root").asInt(),actor);
        return base;
    }
    static ObjectNode latest(Ledger l,ObjectNode base){
        return l.list("program").stream().filter(x->x.path("targetKey").asInt()==base.get("id").asInt()
                &&x.has("bindings")).findFirst().orElse(base);
    }
    static void command(Ledger l,String actor,ObjectNode d,String proof,String confirm){
        String action=text(d,"operation",20);
        ObjectNode row;
        if(action.equals("visibility")){
            allow(PEOPLE.contains(actor));
            var base=active(l,d.path("id").asInt(),actor);
            int root=base.path("root").asInt();
            allow(root>0);
            current(!ProjectRoles.expired(base));
            var members=strings(l.latest(root).get("ids")).stream().map(DeliveryGroups::login).toList();
            var ids=viewers(d,members);
            l.recheck(actor,proof);
            row=l.mapper.createObjectNode().put("id",base.get("id").asInt()).put("root",root);
            row.set("viewers",l.mapper.valueToTree(ids));
        }else if(action.equals("request")){
            allow(PEOPLE.contains(actor)||actor.equals("cto"));
            boolean direct=actor.equals("cto");
            if(direct){
                l.recheck(actor,proof);
                allow(l.test.confirmation().equals(confirm));
            }
            int selected=d.path("targetKey").asInt();
            var target=d.has("targetKey")?l.find("program",selected):null;
            int group=target==null?d.path("root").asInt():target.path("root").asInt();
            if(d.has("member"))allow(direct&&group==0&&target==null);
            String owner=!direct?actor:group>0?DeliveryGroups.login(Teams.firstOwner(l,l.latest(group))):target==null?PersonalIdentity.member(l,d):target.path("applicant").asText();
            var base=target==null?null:active(l,selected,owner);
            int root=base==null?d.path("root").asInt():base.path("root").asInt();
            if(root==0){
                require(direct||base==null,"个人 AK 权限由所属组管理");
                if(direct)PersonalIdentity.protect(d);
            }
            boolean console=(base==null?d:base).path("console").asBoolean();
            String purpose=root==0&&!direct&&!console?"个人 AK":text(d,"reason",500);
            if(console&&root==0&&base==null)current(l.test.targets(l.db).containsKey(DeliveryGroups.account(owner)));
            check(root>=0);
            if(root>0)owned(l,root,owner);
            for(var r:visible(l,actor))if((root>0||owner.equals(r.path("applicant").asText()))&&r.path("root").asInt()==root&&"待审批".equals(r.path("status").asText())
                &&r.path("console").asBoolean()==console&&r.path("targetKey").asInt()==d.path("targetKey").asInt())
                throw new Problem(409,"已有同类申请待审批，请先查看审批进度。");
            var requested=strings(d.path("requestedPolicies"));
            int id=l.db.queryForObject("select coalesce(max(id),0)+1 from java_requests",Integer.class);
            row=l.mapper.createObjectNode().put("id",id).put("applicant",owner).put("purpose",purpose)
                .put("status","待审批").put("created",time()).put("root",root);
            row.put("console",console);
            if(base!=null){
                var last=latest(l,base);
                row.put("targetKey",base.get("id").asInt()).put("name",base.get("name").asText())
                    .put("masked",base.get("masked").asText()).put("previousGrant",last.get("id").asInt());
                row.set("before",last.has("bindings")?last.get("bindings"):last.get("policies"));
            }
            l.test.validateSelection(requested,base==null?List.of():strings(row.get("before")));
            row.put("fullSelection",true);
            if(root==0&&!direct)PersonalIdentity.baseline(d,row,false);
            else{
                PolicyDraft.save(d,row,false,base==null||!row.path("before").isEmpty(),DeliveryGroups.previousPolicy(l,row));
                if(root>0)InstanceTags.validate(l,l.latest(root),row,false);
            }
            if(base!=null)DeliveryGroups.checkExpiry(base,row);
            row.set("requestedPolicies",d.get("requestedPolicies"));
            if(root>0)row.put("project",l.latest(root).path("name").asText());
            if(base==null)row.put("name",RamNames.base(root>0,console,root>0?row.get("project").asText():NAMES.get(owner)));
            if(direct)row.put("direct",true).put("actor",CTO);
            l.db.update("insert into java_requests values(?,?,?)",id,"program",row.toString());
            if(direct){
                var decision=d.deepCopy().put("operation","approve").put("id",id);
                decision.set("policies",d.get("requestedPolicies"));
                command(l,actor,decision,proof,confirm);
                return;
            }
        }else{
            allow(actor.equals("cto"));
            l.recheck(actor,proof);
            row=l.find("program",d.path("id").asInt());
            if(!action.equals("reject"))allow(l.test.confirmation().equals(confirm));
            if(action.equals("approve")||action.equals("reject")){
                review(l,row,d);
                return;
            }
            current(!"Deleted".equals(row.path("keyState").asText()));
            allow(!row.path("console").asBoolean());
            switch(action){
                case "disable" -> current(row.path("keyState").asText().equals("Active"));
                case "delete" -> current(row.path("keyState").asText().equals("Inactive"));
                default -> throw new Problem(422,"不支持的密钥操作");
            }
            applyDecision(l,row,action);
            return;
        }
        event(l,row,actor,action);
    }
    static void review(Ledger l,ObjectNode row,ObjectNode d){
        String action=text(d,"operation",20);
        current(!"Deleted".equals(row.path("keyState").asText())&&row.path("status").asText().equals("待审批"));
        if(action.equals("reject"))row.put("status","已驳回").put("note",text(d,"reason",400));
        else{
            check(action.equals("approve"));
            int root=row.path("root").asInt();
            if(root>0)owned(l,root,row.get("applicant").asText());
            var policies=strings(d.path("policies"));
            if(root==0&&!row.path("direct").asBoolean()){
                require(!row.has("targetKey"),"个人 AK 权限由所属组管理");
                PersonalIdentity.baseline(d,row,true);
            }else{
                PolicyDraft.save(d,row,true,!row.has("targetKey")||!row.path("before").isEmpty(),DeliveryGroups.previousPolicy(l,row));
                if(root>0)InstanceTags.validate(l,l.latest(root),row,true);
            }
            if(row.has("targetKey"))DeliveryGroups.checkExpiry(l.find("program",row.get("targetKey").asInt()),row);
            l.test.validateSelection(policies,row.has("targetKey")?strings(row.get("before")):List.of());
            row.set("policies",d.get("policies"));
        }
        applyDecision(l,row,action);
    }
    private static void applyDecision(Ledger l,ObjectNode row,String action){
        if(!action.equals("reject")){
            row.put("status","已批准").put("operation",action);
            l.test.apply(l,"program",row);
        }
        row.put("by",CTO).put("at",time());
        l.db.update("update java_requests set data=? where id=?",row.toString(),row.get("id").asInt());
        if("approve".equals(action))recordParts(l,row);
        event(l,row,"cto",action);
    }
    private static void event(Ledger l,ObjectNode row,String actor,String action){
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,"program-"+action,row.get("id").asText(),Instant.now().toString(),row.toString());
    }
    static void recordParts(Ledger l,ObjectNode row){
        if(row.path("bindings").size()<2)return;
        int id=row.get("id").asInt();
        PolicyDraft.named("safe-lab-json-"+id,row.get("approvedDocument")).forEach((key,doc)->
            current(l.db.update("""
                update policy_grants g join approvals a on a.id=g.approval_id set g.document=?
                where a.request_id=? and g.policy_name=? and g.revoked_at is null
                """,doc.toString(),id,key)==1));
    }
    static long owned(Ledger l,int root,String actor){
        Long scope=l.db.queryForObject("""
            select max(p.id) from permission_projects p join permission_members pm on pm.scope_id=p.id
            join members m on pm.member_id=m.id where p.root_request=? and pm.is_owner=1 and m.login=? and p.archived_at is null
            """,Long.class,root,actor);
        allow(scope!=null);return scope;
    }
    static String status(TestRam ram,String name,String key){
        var result=ram.call(ListAccessKeys,"UserName",name);
        var keys=result.at("/AccessKeys/AccessKey");
        require(keys.isArray()&&!result.path("IsTruncated").asBoolean(),"无法验证密钥状态");
        for(var k:keys)if(key.equals(k.path("AccessKeyId").asText()))return k.path("Status").asText();
        return "Deleted";
    }
    // Replace a missing key only for the verified delivery identity. A disabled key is an intentional stop.
    static boolean renewCredential(TestRam ram,Ledger l,ObjectNode key){
        int id=key.get("id").asInt();
        var rec=l.db.queryForMap("select * from program_secrets where request_id=? for update",id);
        String name=key.get("name").asText(),uid=rec.get("uid").toString();
        require(name.equals(rec.get("username"))&&"Active".equals(rec.get("state"))&&
            uid.equals(ram.call(GetUser,"UserName",name).at("/User/UserId").asText()),"交付身份已变化，不能续期");
        String old=decrypt(l,rec).path("AccessKeyId").asText();
        require(!old.isBlank(),"无法核对交付 AK");
        String state=status(ram,name,old);
        if("Active".equals(state))return false;
        require("Deleted".equals(state)&&ProjectRoles.expired(key),"已停用的密钥不能自动恢复");
        var check=ram.call(ListAccessKeys,"UserName",name);
        var list=check.at("/AccessKeys/AccessKey");
        require(!check.path("IsTruncated").asBoolean()&&list.isArray()&&list.isEmpty(),"原密钥状态不确定，暂停补发");
        var next=ram.call(CreateAccessKey,"UserName",name).path("AccessKey");
        replaceCredential(ram,l,key,uid,next);
        return true;
    }
    static void replaceCredential(TestRam ram,Ledger l,ObjectNode key,String uid,com.fasterxml.jackson.databind.JsonNode next){
        int id=key.get("id").asInt();
        String name=key.get("name").asText();
        String kid=next.path("AccessKeyId").asText();
        require(kid.length()>8&&!next.path("AccessKeySecret").asText().isBlank()&&"Active".equals(status(ram,name,kid)),"新 AK 回读失败");
        String mask=kid.substring(0,4)+"****"+kid.substring(kid.length()-4);
        byte[] nonce=ConsoleLogin.random(12);
        byte[] cipher=ConsoleLogin.crypt(ram.home,Cipher.ENCRYPT_MODE,"api:"+uid,nonce,next.toString().getBytes(StandardCharsets.UTF_8));
        current(l.db.update("update program_secrets set masked=?,nonce=?,ciphertext=? where request_id=? and uid=? and state='Active'",mask,nonce,cipher,id,uid)==1);
        current(l.db.update("update credentials set masked_id=?,issued_at=utc_timestamp(6) where vault_ref=? and revoked_at is null",mask,"program/"+id)==1);
        key.put("masked",mask).put("reissuedAt",time());
        if(key.has("batch"))l.ossMeter.issued(id,kid);
    }
    static void execute(TestRam ram,Ledger l,ObjectNode row){
        String name=row.get("name").asText(),owner=row.get("applicant").asText();
        int id=row.get("id").asInt(),root=row.path("root").asInt();
        if(row.has("targetKey")){
            int target=row.get("targetKey").asInt();
            var base=active(l,target,owner);
            current(latest(l,base).path("id").asInt()==row.path("previousGrant").asInt());
            current(name.equals(RamNames.recorded(base)));
            var rec=l.db.queryForMap("select * from program_secrets where request_id=? for update",target);
            current(name.equals(rec.get("username"))&&"Active".equals(rec.get("state"))&&rec.get("uid").equals(ram.call(GetUser,"UserName",name).at("/User/UserId").asText()));
            if(base.path("console").asBoolean())ram.call(GetLoginProfile,"UserName",name);
            else current("Active".equals(status(ram,name,decrypt(l,rec).path("AccessKeyId").asText())));
            if(base.path("sharedDelivery").asBoolean()){
                row.put("sharedDelivery",true);
                ram.protectUploads(row,rec.get("uid").toString());
            }
            ram.replaceDocument(name,new TreeSet<>(strings(row.path("before"))),row,true);
            return;
        }
        current(name.equals(RamNames.recorded(row)));
        if(row.get("operation").asText().equals("approve")){
            Long scope=root==0?null:owned(l,root,owner);
            var policies=new TreeSet<>(strings(row.path("policies")));
            if(!policies.isEmpty())ram.validateConsole(policies);
            ram.write(CreateUser,"UserName",name);
            String uid=ram.call(GetUser,"UserName",name).at("/User/UserId").asText();
            require(!uid.isBlank(),"未取得云用户编号");
            if(ProjectRoles.PACKAGING.equals(row.path("ossAccess").asText()))
                ram.protectUploads(row,uid);
            if(root>0&&!row.has("batch")&&row.at("/approvedDocument/Statement").isArray()&&row.at("/approvedDocument/Statement").isEmpty()){
                require(policies.isEmpty()&&row.path("approvedGuards").isEmpty()&&ram.direct(name).isEmpty(),"仅创建账号时不能附加授权");
                row.putArray("bindings");
            }else ram.replaceDocument(name,Set.of(),row,true);
            if(row.path("console").asBoolean()){
                String alias=ram.call(GetAccountAlias).path("AccountAlias").asText();
                require(alias.matches("[a-zA-Z0-9-]+"),"账号别名不可用");
                String password=Base64.getUrlEncoder().withoutPadding().encodeToString(ConsoleLogin.random(18)).replace('_','c').replace('-','Z')+"a7!R";
                String login=name+"@"+alias+".onaliyun.com";
                ram.write(CreateLoginProfile,"UserName",name,"Password",password,"PasswordResetRequired","false","MFABindRequired","true");
                require(ram.call(GetLoginProfile,"UserName",name).at("/LoginProfile/MFABindRequired").asBoolean(),"MFA 强制绑定未生效");
                byte[] iv=ConsoleLogin.random(12);
                var pair=l.mapper.createObjectNode().put("login",login).put("password",password);
                byte[] cipher=ConsoleLogin.crypt(ram.home,Cipher.ENCRYPT_MODE,"api:"+uid,iv,pair.toString().getBytes(StandardCharsets.UTF_8));
                l.db.update("insert into program_secrets values(?,?,?,?,?,?,?,?,'Active')",id,owner,scope,name,uid,name,iv,cipher);
                if(scope==null)l.db.update("insert into principals(cloud_uid,external_id,kind,member_id) values(?,?,'PERSON_CONSOLE',?)",ram.pin,uid,LiveProjects.member(l,owner));
                else l.db.update("insert into principals(cloud_uid,external_id,kind,scope_id) values(?,?,'PROJECT_CONSOLE',?)",ram.pin,uid,scope);
                l.db.update("insert into credentials(principal_id,principal_kind,kind,masked_id,vault_ref,issued_at) select id,kind,'PASSWORD',?,?,utc_timestamp(6) from principals where external_id=? and cloud_uid=?",name,"program/"+id,uid,ram.pin);
                row.put("keyState","Active").put("masked",name);
                return;
            }
            var key=ram.call(CreateAccessKey,"UserName",name).path("AccessKey");
            String kid=key.path("AccessKeyId").asText();
            require(kid.length()>8&&!key.path("AccessKeySecret").asText().isBlank()&&status(ram,name,kid).equals("Active"),"密钥回读不一致");
            storeAk(l,row,uid,scope,key);
            if(row.has("batch"))l.ossMeter.issued(id,kid);
        }else{
            var rec=l.db.queryForMap("select * from program_secrets where request_id=? for update",id);
            String uid=rec.get("uid").toString();
            require(name.equals(rec.get("username"))&&uid.equals(ram.call(GetUser,"UserName",name).at("/User/UserId").asText()),"云身份发生变化");
            String kid=decrypt(l,rec).path("AccessKeyId").asText();
            boolean delete=row.path("operation").asText().equals("delete");
            require(status(ram,name,kid).equals(delete?"Inactive":"Active"),"云端状态发生变化");
            if(delete)ram.write(DeleteAccessKey,"UserName",name,"UserAccessKeyId",kid);
            else ram.write(UpdateAccessKey,"UserName",name,"UserAccessKeyId",kid,"Status","Inactive");
            String next=delete?"Deleted":"Inactive";
            require(status(ram,name,kid).equals(next),"密钥状态回读失败");
            l.db.update("update program_secrets set state=?,ciphertext=if(?='Deleted',NULL,ciphertext) where request_id=?",next,next,id);
            l.db.update("update credentials set revoked_at=coalesce(revoked_at,utc_timestamp(6)) where vault_ref=?","program/"+id);
            row.put("keyState",next);
        }
    }
    static void storeAk(Ledger l,ObjectNode row,String uid,Long scope,com.fasterxml.jackson.databind.JsonNode key){
        int id=row.get("id").asInt();
        String owner=row.get("applicant").asText(),name=row.get("name").asText(),kid=key.get("AccessKeyId").asText();
        byte[] nonce=ConsoleLogin.random(12);
        byte[] ciphertext=ConsoleLogin.crypt(l.test.home,Cipher.ENCRYPT_MODE,"api:"+uid,nonce,key.toString().getBytes(StandardCharsets.UTF_8));
        String mask=kid.substring(0,4)+"****"+kid.substring(kid.length()-4);
        l.db.update("insert into program_secrets values(?,?,?,?,?,?,?,?,'Active')",id,owner,scope,name,uid,mask,nonce,ciphertext);
        l.db.update("insert into principals(cloud_uid,external_id,kind,member_id,scope_id) values(?,?,?,?,?)",
            l.test.pin,uid,scope==null?"PERSON_API":"PROJECT_API",scope==null?LiveProjects.member(l,owner):null,scope);
        current(l.db.update("""
            insert into credentials(principal_id,principal_kind,kind,masked_id,vault_ref,issued_at)
            select id,kind,'AK',?,?,utc_timestamp(6) from principals where external_id=? and cloud_uid=?
            """,mask,"program/"+id,uid,l.test.pin)==1);
        row.put("keyState","Active").put("masked",mask);
    }
    static ObjectNode decrypt(Ledger l,Map<String,Object> rec){
        return l.parse(new String(ConsoleLogin.crypt(l.test.home,Cipher.DECRYPT_MODE,"api:"+rec.get("uid"),
            (byte[])rec.get("nonce"),(byte[])rec.get("ciphertext")),StandardCharsets.UTF_8));
    }
    static ObjectNode reveal(Ledger l,String actor,String target){
        check(target!=null&&target.matches("[0-9]{1,9}"));
        int id=Integer.parseInt(target);
        allow(PEOPLE.contains(actor));
        var row=visible(l,actor).stream().filter(r->r.path("id").asInt()==id).findFirst()
            .orElseThrow(()->new Problem(403,"无权查看此凭证"));
        current(!row.has("targetKey")&&"Active".equals(row.path("keyState").asText()));
        require(!ProjectRoles.expired(row),"交付 AK 已到期，请先申请延期");
        var rec=l.db.queryForMap("select * from program_secrets where request_id=? and state='Active'",id);
        var key=decrypt(l,rec);
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,"查看程序密钥",target,Instant.now().toString(),"{}");
        if(row.path("console").asBoolean()){
            String login=key.get("login").asText();
            current(login.indexOf('@')>0);
            return l.mapper.createObjectNode().put("id",rec.get("username")+login.substring(login.indexOf('@')))
                .put("secret",key.get("password").asText()).put("version",l.version());
        }
        return l.mapper.createObjectNode().put("id",key.get("AccessKeyId").asText()).put("secret",key.get("AccessKeySecret").asText()).put("version",l.version());
    }
}

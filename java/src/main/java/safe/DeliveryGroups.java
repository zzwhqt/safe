package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.util.*;
import static safe.Ledger.*;
import static safe.TestRam.require;

/** One ordinary permission group per approved delivery. Only the roster spans deliveries. */
final class DeliveryGroups {
    static String account(String login){
        if(!PEOPLE.contains(login))throw new Problem(422,"订单人员须绑定可加入组的个人 RAM 与 AK，请核对 "+NAMES.get(login));
        return TestRam.IDS.get(PEOPLE.indexOf(login));
    }
    static String login(String account){return PEOPLE.get(RAM.get(account));}
    static int next(Ledger l){
        return l.db.queryForObject("select coalesce(max(id),0)+1 from java_requests",Integer.class);
    }
    static void prepare(Ledger l,ObjectNode project,String owner,ObjectNode b){
        require(l.test.operator!=null,"请先连接控制用户，再批准并下发项目 AK");
        if(b.has("groupRoot"))return;
        int root=next(l);
        String batch=b.get("batch").asText();
        var ids=new ArrayList<String>();
        ids.add(account(owner));
        for(String m:strings(project.at("/spec/memberIds")))ids.add(account(m));
        var leaders=project.has("ownerIds")?strings(project.get("ownerIds")).stream().map(DeliveryGroups::account).toList():List.of(account(owner));
        var available=Teams.eligible(l);
        for(String id:ids)require(available.contains(id),NAMES.get(login(id))+" 需先开通个人 RAM 控制台账号并启用个人 AK，才可加入交付组");
        var group=l.mapper.createObjectNode().put("id",root).put("root",root).put("teamOp","create")
            .put("deliveryProject",b.get("projectId").asText()).put("deliveryBatch",batch)
            .put("name",b.get("title").asText()+" · "+batch).put("purpose",project.at("/spec/name").asText()+" · "+b.get("title").asText())
            .put("personal",false).put("creator",PEOPLE.indexOf(owner)).put("owner",NAMES.get(owner))
            .put("created",time()).put("at",time()).put("status","已批准").put("by",LOGIN.get("ceo")).put("decisionOrder",l.version()+1);
        group.put("instanceTag",InstanceTags.delivery(batch));
        group.set("ids",l.mapper.valueToTree(ids));group.set("owners",l.mapper.valueToTree(leaders));
        group.putArray("rules");group.putArray("final");group.putArray("policies");
        group.putObject("approvedDocument").put("Version","1").putArray("Statement");
        long did=l.db.queryForObject("select id from deliveries where batch_code=?",Long.class,batch);
        // A stopped legacy delivery may already have a scope, without a permission group.
        l.db.update("update permission_projects set root_request=?,archived_at=null where delivery_id=? and root_request is null",root,did);
        l.db.update("insert into java_requests values(?,'oss',?)",root,group.toString());
        l.db.update("update permission_projects set delivery_id=? where root_request=?",did,root);
        Teams.sync(l,group);
        b.put("groupRoot",root);
    }
    static void guardRoles(Ledger l,ObjectNode change){
        var base=l.latest(change.get("root").asInt());
        var ids=strings(change.get("ids"));
        var leaders=Teams.owners(l,change);
        var original=Teams.owners(l,base);
        var roots=new HashSet<Integer>();
        roots.add(base.get("root").asInt());
        Set<String> batches=new HashSet<>();
        if(base.has("deliveryProject")){
            String pid=base.get("deliveryProject").asText();
            var p=l.parse(l.db.queryForObject("select spec from projects where public_id=? for update",String.class,pid));
            var logins=ids.stream().map(DeliveryGroups::login).toList();
            for(var b:p.path("deliveries")){
                if(b.has("groupRoot"))roots.add(b.get("groupRoot").asInt());
                batches.add(b.get("batch").asText());
                if(("待审批".equals(b.path("status").asText())||"传输中".equals(b.path("status").asText())||
                    "停止确认中".equals(b.path("stage").asText()))&&!logins.contains(LiveProjects.identity(b,"senderId",NAMES,"sender")))
                    throw new Problem(409,"不能移除仍在负责交付的传输人 · "+b.get("title").asText());
            }
            for(var other:l.list("oss"))if(roots.contains(other.path("root").asInt())&&other.path("membership").asBoolean()
                &&other.path("status").asText().equals("待审批")&&!other.get("id").equals(change.get("id")))
                throw new Problem(409,"同一订单已有人员变更待审批");
        }
        for(var role:l.list(ProjectRoles.FAMILY)){
            if(!ProjectRoles.live(role)||!(roots.contains(role.path("root").asInt())||batches.contains(role.path("batch").asText())))continue;
            String target=role.path("target").asText();
            if((!ids.contains(target)||original.contains(target)!=leaders.contains(target))&&new ProjectRoles(l).blocksChange(role))
                throw new Problem(409,NAMES.get(login(target))+" 已有项目角色或待审角色，不能移除或变更身份");
        }
    }
    static void syncRoster(Ledger l,TestRam ram,ObjectNode r){
        String pid=r.get("deliveryProject").asText();
        var p=l.parse(l.db.queryForObject("select spec from projects where public_id=? for update",String.class,pid));
        var owners=Teams.owners(l,r).stream().map(DeliveryGroups::login).toList();
        var accounts=strings(r.get("ids")).stream().map(DeliveryGroups::login).toList();
        for(var batch:p.path("deliveries")){
            int root=batch.path("groupRoot").asInt();
            if(root==0||root==r.get("root").asInt())continue;
            var base=l.latest(root);
            var copy=l.mapper.createObjectNode().put("id",next(l)).put("previous",base.get("id").asInt())
                .put("sourceRequest",r.get("id").asInt()).put("created",time()).put("purpose","项目人员同步 · 申请 #"+r.get("id").asInt());
            for(String k:List.of("personal","membership","teamOp","ids","owners","creator","owner","status","at","by","decisionOrder","deliveryProject"))
                copy.set(k,r.get(k));
            for(String k:List.of("root","name","deliveryBatch","sharedDelivery","deliveryTags","until","deliveryActive","final","approvedDocument","approvedNotes","approvedGuards","policies"))
                if(base.has(k))copy.set(k,base.get(k));
            copy.put("instanceTag",InstanceTags.value(base));
            copy.set("rules",base.get("final"));copy.set("priorOwners",base.get("owners"));
            copy.set("priorIds",base.get("ids"));
            for(String key:List.of("direct","rosterNames"))if(r.has(key))copy.set(key,r.get(key));
            ram.syncOss(l,copy);
            var grant=SharedKeys.active(l).get(root);
            if(grant!=null)SharedKeys.reconcile(l,ram,grant,strings(copy.get("ids")),false);
            l.db.update("insert into java_requests values(?,'oss',?)",copy.get("id").asInt(),copy.toString());
            Teams.sync(l,copy);
            if(grant!=null)SharedKeys.record(l,grant,false);
        }
        String primary=owners.getFirst();
        var members=accounts.stream().filter(a->!a.equals(primary)).toList();
        var spec=(ObjectNode)p.get("spec");
        if(!p.has("createdBy")){
            p.put("createdBy",l.db.queryForObject("select m.login from projects p join members m on m.id=p.owner_id where p.public_id=?",String.class,pid));
            p.set("initialMembers",spec.get("memberIds"));
        }
        spec.set("memberIds",l.mapper.valueToTree(members));
        p.set("ownerIds",l.mapper.valueToTree(owners));
        String title=spec.get("name").asText();
        var event=p.withArray("rosterEvents").addObject().put("at",System.currentTimeMillis()).put("label",r.path("direct").asBoolean()?"调整订单人员":"批准订单人员变更")
            .put("actor",CTO).put("source","服务器时间").put("title",title).put("subject",title)
            .put("note","申请 #"+r.get("id").asInt()+" · 负责人 "+String.join("、",owners.stream().map(NAMES::get).toList())
                +" · 全体人员 "+String.join("、",accounts.stream().map(NAMES::get).toList()));
        event.set("roster",r.deepCopy().retain("ids","owners","priorIds","priorOwners","rosterNames","membership","status"));
        l.db.update("update projects set owner_id=?,spec=?,version=version+1,last_event_at=utc_timestamp(6) where public_id=?",
            LiveProjects.member(l,primary),p.toString(),pid);
        l.db.update("delete pm from project_members pm join projects p on p.id=pm.project_id where p.public_id=?",pid);
        for(String m:members)l.db.update("insert into project_members select id,? from projects where public_id=?",LiveProjects.member(l,m),pid);
    }
    static final String SHARED="delivery-shared-v4";
    static boolean shared(String mode){return SHARED.equals(mode)||"delivery-shared-v3".equals(mode);}
    static void delivery(Ledger l,ObjectNode b,String op,String actor){
        boolean start=op.equals("delivery-approval"),stop=op.equals("stop-delivery")||op.equals("completion");
        long until=b.at("/authorization/expiresAt").asLong();
        if(!start&&!stop&&!(op.equals("ak-extension-review")&&until!=b.path("sharedUntil").asLong()))return;
        if(!l.live())return;
        int root=b.get("groupRoot").asInt();
        var group=l.latest(root);
        String batch=b.get("batch").asText();
        current(batch.equals(group.path("deliveryBatch").asText()));
        var grant=l.mapper.createObjectNode().put("root",root).put("batch",batch).put("by",LOGIN.get(actor))
            .put("status","已批准").put("until",until).put("tag",InstanceTags.delivery(batch));
        if(start){
            require(group.path("approvedDocument").path("Statement").isEmpty(),"交付组已有其他共享权限，请核对后再批准");
            grant.put("deliveryTags",b.path("deliveryTags").asText(ProjectRoles.DEFAULT_TAGS)).put("ossAccess",ProjectRoles.PACKAGING).put("readSource",b.get("readSource").asText())
                .put("cloudAccount",l.test.operatorArn.split(":")[3]);
            if(SHARED.equals(b.path("ossAccess").asText()))grant.put("uploadNetwork",true);
            grant.set("permissions",l.mapper.valueToTree(ProjectRoles.TEMPLATE));
            grant.set("policy",ProjectRoles.policy(grant));
            grant.set("viewers",b.get("viewers"));
            b.remove("roleId");
        }else{
            grant.put("programId",b.get("programId").asInt());
            if(stop)grant.put("revoke",true);
            else grant.put("renew",true);
        }
        l.test.apply(l,SHARED,grant);
        if(grant.has("reissuedAt"))b.set("reissuedAt",grant.get("reissuedAt"));
        b.put("programId",grant.get("programId").asInt()).put("sharedUntil",until);
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,start?"交付共享 RAM 与项目 AK 下发":stop?"回收交付授权":"延长交付授权",batch,Instant.now().toString(),grant.toString());
    }
    static void syncShared(TestRam ram,Ledger l,ObjectNode grant){
        int root=grant.get("root").asInt();
        var base=l.latest(root);
        boolean first=!base.has("cloudTarget"),stop=grant.path("revoke").asBoolean(),renew=grant.path("renew").asBoolean();
        if(stop||renew)updateKey(ram,l,grant);
        var row=base.deepCopy();
        if(!first){
            row.put("previous",base.get("id").asInt()).put("id",next(l)).put("teamOp","shared");
            row.remove(List.of("membership","sourceRequest","approvedGuards","priorIds","rosterNames","priorOwners","requestedDocument","requestedNotes","requestedGuards","receipts"));
        }
        long until=grant.get("until").asLong();
        row.put("sharedDelivery",true).put("until",until).put("at",time()).put("by",grant.get("by").asText())
            .put("decisionOrder",l.version()+1).put("deliveryActive",!stop);
        if(stop){
            row.putObject("approvedDocument").put("Version","1").putArray("Statement");
            row.putArray("approvedNotes");row.putArray("policies");
        }else if(renew){
            var old=Instant.ofEpochMilli(base.get("until").asLong()).toString();
            for(var s:row.get("approvedDocument").get("Statement")){
                var limit=s.at("/Condition/DateLessThan");
                if(old.equals(limit.path("acs:CurrentTime").asText()))((ObjectNode)limit).put("acs:CurrentTime",Instant.ofEpochMilli(until).toString());
            }
        }else{
            if(grant.at("/policy/Statement").valueStream().anyMatch(s->s.path("Action").toString().contains("\"oss:PutObject\"")))
                ram.preflightDelivery(grant);
            row.set("deliveryTags",grant.get("deliveryTags"));
            row.set("approvedDocument",grant.get("policy"));
            var notes=row.putArray("approvedNotes");
            row.get("approvedDocument").get("Statement").forEach(s->notes.add("交付自动授权 · "+grant.get("batch").asText()));
        }

        ram.syncOss(l,row);
        int id=row.get("id").asInt();
        if(first)l.db.update("update java_requests set data=? where id=?",row.toString(),id);
        else l.db.update("insert into java_requests values(?,'oss',?)",id,row.toString());
        Teams.sync(l,row);
        if(!stop&&!renew){
            grant.put("programId",next(l));
            provision(ram,l,grant);
        }
    }
    static void provision(TestRam ram,Ledger l,ObjectNode role){
        int root=role.get("root").asInt();
        var group=l.latest(root);
        if(!group.has("cloudTarget")){
            ram.syncOss(l,group);
            l.db.update("update java_requests set data=? where id=?",group.toString(),root);
        }
        int id=role.get("programId").asInt();
        String owner=login(Teams.owners(l,group).getFirst());
        var key=l.mapper.createObjectNode().put("id",id).put("applicant",owner).put("root",root)
            .put("project",group.get("name").asText()).put("name",role.get("programName").asText())
            .put("purpose","交付自动下发 · "+role.get("batch").asText()).put("batch",role.get("batch").asText())
            .put("until",role.get("until").asLong()).put("created",time()).put("at",time())
            .put("status","已批准").put("operation","approve").put("by",role.get("by").asText()).put("console",false);
        key.putArray("policies");
        if(group.path("sharedDelivery").asBoolean())key.put("sharedDelivery",true);
        key.set("approvedDocument",role.get("policy"));
        if(ProjectRoles.PACKAGING.equals(role.path("ossAccess").asText())){
            require(ProjectRoles.policy(role).equals(key.get("approvedDocument")),"交付模板不一致");
            if(role.has("deliveryTags"))key.set("deliveryTags",role.get("deliveryTags"));
            key.put("instanceTag",role.get("tag").asText()).put("ossAccess",ProjectRoles.PACKAGING);
        }else InstanceTags.validate(group,key,true);
        if(role.has("viewers"))key.set("viewers",role.get("viewers"));
        l.db.update("insert into java_requests values(?,'program',?)",id,key.toString());
        ProgramKeys.execute(ram,l,key);
        l.db.update("update java_requests set data=? where id=?",key.toString(),id);
        ProgramKeys.recordParts(l,key);
    }
    static void updateKey(TestRam ram,Ledger l,ObjectNode role){
        int id=role.get("programId").asInt();
        var key=l.find("program",id);
        current(key.path("batch").equals(role.get("batch"))&&key.path("root").equals(role.get("root")));
        if(!"Active".equals(key.path("keyState").asText())){
            require(role.path("revoke").asBoolean(),"交付 AK 已停用，不能延期");
            return;
        }
        if(role.path("revoke").asBoolean()){
            key.put("operation","disable");
            ProgramKeys.execute(ram,l,key);
            l.db.update("update policy_grants g join principals p on p.id=g.principal_id join program_secrets s on s.uid=p.external_id set g.revoked_at=utc_timestamp(6) where s.request_id=? and g.revoked_at is null",id);
        }else{
            var last=ProgramKeys.latest(l,key);
            require(last.hasNonNull("approvedDocument")&&!last.path("bindings").isEmpty(),"原权限为空，不能自动重新授权");
            boolean reissued=ProgramKeys.renewCredential(ram,l,key);
            long until=role.get("until").asLong();
            var doc=last.get("approvedDocument").deepCopy();
            String before=Instant.ofEpochMilli(key.get("until").asLong()).toString();
            for(var statement:doc.path("Statement")){
                var limit=statement.at("/Condition/DateLessThan");
                if(before.equals(limit.path("acs:CurrentTime").asText()))
                    ((ObjectNode)limit).put("acs:CurrentTime",Instant.ofEpochMilli(until).toString());
            }
            int change=next(l);
            var renewal=l.mapper.createObjectNode().put("id",change).put("targetKey",id).put("previousGrant",last.get("id").asInt())
                .put("applicant",login(Teams.owners(l,l.latest(key.get("root").asInt())).getFirst()))
                .put("status","已批准").put("operation","approve").put("purpose","交付 AK 延期").put("by",LOGIN.get("ceo")).put("created",time()).put("at",time());
            for(String k:List.of("batch","root","name","project","masked"))renewal.set(k,key.get(k));
            renewal.set("before",last.get("bindings"));renewal.putArray("policies");
            renewal.set("approvedDocument",doc);
            l.db.update("insert into java_requests values(?,'program',?)",change,renewal.toString());
            if(!last.path("bindings").isEmpty())ProgramKeys.execute(ram,l,renewal);
            else renewal.putArray("bindings");
            l.db.update("update java_requests set data=? where id=?",renewal.toString(),change);
            ProgramKeys.recordParts(l,renewal);
            key.put("until",until).put("operation","extend");
            if(reissued)role.set("reissuedAt",key.get("reissuedAt"));
        }
        l.db.update("update java_requests set data=? where id=?",key.toString(),id);
    }
    static ObjectNode previousPolicy(Ledger l,ObjectNode row){
        if(row.has("targetKey")){
            var base=l.find("program",row.get("targetKey").asInt());
            if(!base.path("sharedDelivery").asBoolean())return null;
            return (ObjectNode)ProgramKeys.latest(l,base).get("approvedDocument");
        }
        if(!row.path("sharedDelivery").asBoolean()||!row.has("previous"))return null;
        require(row.path("deliveryActive").asBoolean()&&!ProjectRoles.expired(row),"本单授权已结束");
        return (ObjectNode)l.find("oss",row.get("previous").asInt()).get("approvedDocument");
    }
    static void checkExpiry(ObjectNode key,ObjectNode change){
        if(!(key.has("batch")||key.path("sharedDelivery").asBoolean())||key.path("until").asLong()==0)return;
        String end=Instant.ofEpochMilli(key.get("until").asLong()).toString();
        var document=change.has("approvedDocument")?change.get("approvedDocument"):change.get("requestedDocument");
        for(var s:document.path("Statement"))
            require(end.equals(s.at("/Condition/DateLessThan/acs:CurrentTime").asText()),"交付 AK 每条策略须保留交付到期条件 "+end+"，延期请走 CEO 审批");
    }
}

package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.util.*;
import static safe.Ledger.*;
import static safe.TestRam.require;
import static safe.TestRam.Op.*;

// Usernames are mutable. Never select an identity by the proposed username.
final class RamRename {
    static final String ACTION="renameRam";
    static void command(Ledger l,String actor,ObjectNode d,String proof,String confirmation,String action){
        allow(l.live()&&"cto".equals(actor)&&l.test.confirmation().equals(confirmation));
        l.recheck(actor,proof);
        fields(d,"uid name newName keySet");
        String uid=text(d,"uid",80),old=text(d,"name",64),next=text(d,"newName",64);
        require(!old.equalsIgnoreCase(next)&&next.matches("[A-Za-z0-9._-]{1,64}")&&!l.test.protectedOperator(next),"请填写不同且有效的 RAM 用户名");
        var row=d.deepCopy().put("status","已批准").put("by",CTO).put("purpose",old+" → "+next);
        l.test.apply(l,action,row);
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            actor,action,uid,Instant.now().toString(),row.toString());
    }
    // Resource Manager names include the account alias. Keep the original approval and alias intact.
    static void resources(Ledger l,List<ObjectNode> rows){
        var names=new HashMap<String,String>();
        l.db.query("""
            select target,snapshot->>'$.newName' from java_events
            where action in ('renameRam','renameCloudTeam') order by seq
            """,rs->{names.put(rs.getString(1),rs.getString(2));});
        for(var row:rows){
            String current=names.get(row.path("uid").asText());
            String principal=row.path("principal").asText();
            int at=principal.indexOf('@');
            if(current!=null&&at>0&&"已批准".equals(row.path("status").asText()))
                row.put("principal",current+principal.substring(at));
        }
    }
    static void apply(Ledger l,ObjectNode r){
        String old=r.get("name").asText(),uid=r.get("uid").asText(),next=r.get("newName").asText();
        require(l.list(EcsGroups.FAMILY).stream().noneMatch(x->uid.equals(x.path("uid").asText())&&"待审批".equals(x.path("status").asText())),
            "请先处理该身份待审批的资源组变更");
        var a=new RamArchive(l);
        a.checkUser(old,uid);
        var before=r.objectNode().put("name",old);
        a.keys(before);
        require(before.get("keySet").equals(r.path("keySet")),"密钥清单有变化，请刷新");
        require(l.db.queryForObject("select (select count(*) from test_targets where name=?)+(select count(*) from program_secrets where username=?)",
            Integer.class,next,next)==0,"新用户名已被占用");
        try{
            l.test.call(GetUser,"UserName",next);
            throw TestRam.blocked("云端已有同名账号");
        }catch(Problem e){if(!"GetUser · EntityNotExist.User".equals(e.getMessage()))throw e;}
        var users=l.db.queryForList("select id from test_targets where uid=? and name=? and created=1 for update",String.class,uid,old);
        var programs=l.db.queryForList("select request_id from program_secrets where uid=? and username=? and state<>'Deleted' for update",Integer.class,uid,old);
        var item=a.imported().get(uid);
        require(users.size()+programs.size()+(item==null?0:1)==1,"请先确认账号归属，未绑定或已回收的账号不能改名");
        if(!users.isEmpty()){
            String id=users.getFirst();
            require(RamNames.personal(next)&&next.startsWith("safe-member-ram-"),"个人 RAM 请保留 safe-member-ram- 前缀");
            var roles=new ProjectRoles(l);
            require(l.list(ProjectRoles.FAMILY).stream().noneMatch(x->id.equals(x.path("target").asText())&&roles.blocksChange(x)),
                "该成员的项目角色仍引用原 RAM 登录名，请先处理角色再改名");
            current(l.db.update("update test_targets set name=? where id=? and uid=? and name=?",next,id,uid,old)==1);
            l.db.update("update console_logins set login=concat(?,substring(login,locate('@',login))) where uid=? and locate('@',login)>0",next,uid);
            r.put("account",id);
        }else if(!programs.isEmpty()){
            int id=programs.getFirst();
            var base=l.find("program",id);
            current(RamNames.recorded(base).equals(old));
            String prefix=base.path("root").asInt()==0?"safe-member-ak-":base.path("console").asBoolean()?"safe-project-ram-":"safe-project-ak-";
            require(next.startsWith(prefix)&&RamNames.program(next),"请保留 "+prefix+" 前缀");
            require(l.list("program").stream().noneMatch(x->x.path("targetKey").asInt()==id&&"待审批".equals(x.path("status").asText())),"请先处理待审批的账号变更");
            boolean console=base.path("console").asBoolean();
            current(l.db.update("update program_secrets set username=?,masked=if(?, ?,masked) where request_id=? and uid=? and username=?",next,console,next,id,uid,old)==1);
            if(console)l.db.update("update credentials set masked_id=? where vault_ref=? and kind='PASSWORD'",next,"program/"+id);
            r.put("account","program-"+id).put("programId",id);
        }else{
            current(old.equals(item.get("name").asText()));
            require(l.list(RamArchive.FAMILY).stream().noneMatch(x->uid.equals(x.path("uid").asText())&&"待审批".equals(x.path("status").asText())),
                "请先处理该账号待审批的授权申请");
            item.put("name",next).put("at",time()).put("by","cto");
            l.db.update("insert into java_events(actor,action,target,at,snapshot) values('cto','archiveRam',?,?,?)",
                a.namespace()+"/"+uid,Instant.now().toString(),item.toString());
        }
        l.test.write(UpdateUser,"UserName",old,"NewUserName",next);
        a.checkUser(next,uid);
        var after=r.objectNode().put("name",next);
        a.keys(after);
        require(after.get("keySet").equals(before.get("keySet")),"新登录名已提交，AK 回读不一致");
    }
}

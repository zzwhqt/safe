package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.*;
import static safe.Ledger.*;

/** Optimistic conflict checks, always after CommandGuard's locks and before business validation.
 * An unknown write is a barrier. Never accept a client-supplied list of dependencies. */
final class WorkspaceChanges {
    private static final String RELOAD="有相关变更，请重新打开并核对最新状态。";
    private record Scope(int root,String member,String uid) {
        boolean known(){return root>0||!member.isBlank()||!uid.isBlank();}
    }
    private static final Scope UNKNOWN=new Scope(0,"","");
    private static Scope group(int root){return new Scope(root,"","");}
    private static Scope user(String login){return new Scope(0,login,"");}
    private static Scope cloud(Ledger l,String uid){
        if(uid.isBlank())return UNKNOWN;
        boolean team=uid.startsWith("group:");
        var rows=l.db.query("""
            select action,snapshot from java_events where target=? and action in ('archiveRam','unbindRam','bindCloudTeam')
            order by seq desc limit 1
            """,(rs,i)->"unbindRam".equals(rs.getString(1))?UNKNOWN:bound(l.parse(rs.getString(2))),
            l.test.pin+"/"+(team?uid.substring(6):uid));
        if(!rows.isEmpty())return new Scope(rows.getFirst().root,rows.getFirst().member,uid);
        if(team)return UNKNOWN;
        var owners=l.db.query("""
            select g.root_request,m.login from principals p
            left join members m on m.id=p.member_id left join permission_projects g on g.id=p.scope_id
            where p.cloud_uid=? and p.external_id=? and p.disabled_at is null
            """,(rs,i)->new Scope(rs.getInt(1),Objects.toString(rs.getString(2),""),uid),l.test.pin,uid);
        return owners.size()==1?owners.getFirst():UNKNOWN;
    }
    private static Scope person(int index){
        return index>=0&&index<PEOPLE.size()?user(PEOPLE.get(index)):UNKNOWN;
    }
    private static Scope program(ObjectNode r){
        int root=r.path("root").asInt();
        return root>0?group(root):user(r.path("applicant").asText(""));
    }
    private static Scope ecs(Ledger l,String target){
        if(target.matches("(group|sharedAk)-[1-9][0-9]{0,8}"))return group(Integer.parseInt(target.split("-")[1]));
        if(target.matches("program-[1-9][0-9]{0,8}"))return request(l,Integer.parseInt(target.substring(8)));
        return person(TestRam.IDS.indexOf(target));
    }
    // Resolve approvals, lifecycle commands and permission edits through their persisted request.
    private static Scope request(Ledger l,int id){
        var found=l.db.query("select family,data from java_requests where id=?",(rs,i)->{
            var row=l.parse(rs.getString(2));
            return switch(rs.getString(1)){
                case "program" -> program(row);
                case "grants","personal" -> person(row.path("person").asInt(-1));
                case "imported" -> bound(row);
                case "ecsGroup" -> ecs(l,row.path("target").asText());
                case "oss","instanceTags","workload","sharedAk","removeTeam","removeIdentity","projectRole" -> group(row.path("root").asInt());
                default -> UNKNOWN;
            };
        },id);
        return found.size()==1?found.getFirst():UNKNOWN;
    }
    private static Scope bound(ObjectNode r){
        return new Scope(r.path("root").asInt(),r.path("member").asText(""),r.path("uid").asText(""));
    }
    private static Scope command(Ledger l,String actor,Command cmd){
        var d=cmd.data();
        int root=d.path("root").asInt();
        return switch(cmd.action()){
            case "directRam","resetMemberPassword" -> user(d.path("member").asText("").strip());
            case "account" -> user(actor);
            case "createMember" -> user(d.at("/newMember/login").asText("").strip());
            case "team" -> root>0?group(root):user(actor);
            case "createTeam" -> user(d.at("/newTeam/owner").asText("").strip());
            case "adoptProjectAk" -> bound(d);
            case "deleteIdentity" -> switch(d.path("kind").asText().strip()){
                case "program" -> request(l,d.path("ref").asInt());
                case "console" -> person(TestRam.IDS.indexOf(d.path("ref").asText().strip()));
                case "bound" -> cloud(l,d.path("ref").asText().strip());
                default -> UNKNOWN;
            };
            case "personal" -> person(TestRam.IDS.indexOf(d.path("account").asText()));
            case "syncTeam","sharedAk","renameTeam","tag","workload","bindCloudTeam","deleteTeam","removeIdentity" -> group(root);
            case "archiveRam","archiveCompanyRam" -> new Scope(root,d.path("member").asText("").strip(),d.path("uid").asText("").strip());
            case "ecsGroup" -> ecs(l,d.path("target").asText().strip());
            case "projectRole" -> "request".equals(d.path("operation").asText().strip())?group(root):request(l,d.path("id").asInt());
            case "imported","renameRam" -> cloud(l,d.path("uid").asText("").strip());
            case "renameCloudTeam" -> cloud(l,"group:"+d.path("uid").asText("").strip());
            case "withdraw","accountReview","personalReview","ossReview","sharedAkReview","tagReview","ecsGroupReview",
                 "workloadReview","importedReview","removeTeamReview","removeIdentityReview" -> request(l,d.path("id").asInt());
            case "program" -> {
                if(!"request".equals(d.path("operation").asText().strip()))yield request(l,d.path("id").asInt());
                if(d.has("targetKey"))yield request(l,d.path("targetKey").asInt());
                yield root>0?group(root):user("cto".equals(actor)?d.path("member").asText("").strip():actor);
            }
            case "rotateAk" -> "program".equals(d.path("kind").asText().strip())?
                request(l,d.path("ref").asInt()):cloud(l,d.path("ref").asText("").strip());
            default -> UNKNOWN;
        };
    }
    private static Scope changed(Ledger l,String action,String target,ObjectNode r){
        return switch(action){
            case "directRam","personal","personalReview","account","accountReview" -> person(r.path("person").asInt(-1));
            case "创建工作台成员","重置员工工作台密码","修改工作台密码" -> user(target);
            case "team","syncTeam","sharedAk","renameTeam","tag","workload","createTeam","ossReview",
                 "sharedAkReview","tagReview","workloadReview","申请删除组","删除组审批","申请删除项目专用身份","项目专用身份删除审批" -> group(r.path("root").asInt());
            case "program-request","program-approve","program-reject","program-delete","program-disable" -> program(r);
            case "program-visibility","撤回申请" -> request(l,r.path("id").asInt());
            case "授权 CTO 下载 AK","撤回 CTO 下载授权" -> {
                if(target.startsWith("key-card/bound/"))yield cloud(l,target.substring("key-card/bound/".length()));
                if(target.matches("key-card/program/[1-9][0-9]{0,8}"))yield request(l,Integer.parseInt(target.substring("key-card/program/".length())));
                yield UNKNOWN;
            }
            case "archiveRam","imported","importedReview" -> bound(r);
            case "credential-store","credential-visibility","renameRam" -> cloud(l,r.path("uid").asText("").strip());
            case "renameCloudTeam" -> cloud(l,"group:"+target);
            case "ecsGroup","ecsGroupReview" -> ecs(l,r.path("target").asText());
            case "直接创建","申请创建","批准创建","修改角色权限","驳回","重新下发","撤销角色","bindCloudTeam" -> group(r.path("root").asInt());
            case "重签 AK" -> "program".equals(r.path("kind").asText())?
                request(l,r.path("ref").asInt()):cloud(l,r.path("uid").asText(""));
            default -> UNKNOWN;
        };
    }
    static void verify(Ledger l,String actor,Command cmd){
        // These events never mutate the object being edited. Their audit rows remain visible.
        var events=l.db.query("""
            select action,target,snapshot from java_events where seq>? and action not in
            ('notices','project','飞书登录','绑定飞书','解绑飞书','查看账号密码','查看程序密钥','credential-download','CTO 验密下载 AK')
            order by seq limit 101
            """,(rs,i)->new String[]{rs.getString(1),rs.getString(2),rs.getString(3)},cmd.version());
        if(events.isEmpty())return;
        if(events.size()>100)throw new Problem(409,"页面停留期间变更较多，请重新打开核对。");
        var edit=command(l,actor,cmd);
        if(!edit.known())throw new Problem(409,RELOAD);
        for(var e:events){
            if(Set.of("new-delivery","revise-delivery","withdraw-application","reject-delivery","progress",
                "reconcile-batch","ak-extension-request","ak-extension-withdraw").contains(e[0]))continue;
            var other=changed(l,e[0],e[1],l.parse(e[2]));
            if(!other.known())throw new Problem(409,RELOAD);
            // A cloud binding can also belong to a team. Keep destructive operations conservative.
            if(edit.root>0&&!other.uid.isBlank()&&other.root==0&&other.member.isBlank()||
               other.root>0&&!edit.uid.isBlank()&&edit.root==0&&edit.member.isBlank())throw new Problem(409,RELOAD);
            if(edit.root>0&&edit.root==other.root)throw new Problem(409,"该组的成员、权限或项目账号已变化，请重新打开核对。");
            if(!edit.uid.isBlank()&&edit.uid.equals(other.uid))throw new Problem(409,"该云身份已变化，请重新打开核对。");
            if(edit.root>0&&inGroup(l,edit.root,other.member)||other.root>0&&inGroup(l,other.root,edit.member))
                throw new Problem(409,"关联的组或成员已变化，请重新打开核对。");
            if(!edit.member.isBlank()&&edit.member.equals(other.member))throw new Problem(409,"该人员的账号或权限已变化，请重新打开核对。");
        }
    }
    private static boolean inGroup(Ledger l,int root,String member){
        return !member.isBlank()&&l.db.queryForObject("""
            select count(*) from permission_projects p join permission_members pm on p.id=pm.scope_id
            join members m on m.id=pm.member_id where p.root_request=? and m.login=?
            """,Integer.class,root,member)>0;
    }
}

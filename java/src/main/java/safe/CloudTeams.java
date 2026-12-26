package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.util.*;
import static safe.Ledger.*;
import static safe.TestRam.require;
import static safe.TestRam.Op.*;

// Binding does not change membership. Explicit project removal reclaims the linked group.
final class CloudTeams {
    static Map<String,ObjectNode> linked(Ledger l){
        var result=new LinkedHashMap<String,ObjectNode>();
        l.db.query("""
            select e.snapshot,p.name from java_events e join permission_projects p on p.root_request=e.snapshot->>'$.root'
            where e.action='bindCloudTeam' and e.target like ? and p.archived_at is null order by e.seq
            """,rs->{
            var item=l.parse(rs.getString(1)).put("owner",rs.getString(2));
            result.put(item.get("uid").asText(),item);
        },l.test.pin+"/%");
        return result;
    }
    static Map<String,ObjectNode> managed(Ledger l){
        var result=new HashMap<String,ObjectNode>();
        l.db.query("""
            select q.external_id,q.kind,p.root_request,p.name from principals q join permission_projects p on q.scope_id=p.id
            where q.cloud_uid=? and q.kind in ('CONSOLE_GROUP','API_GROUP') and q.disabled_at is null and p.archived_at is null
            """,rs->{
            String name=rs.getString(1);
            result.put(name,l.mapper.createObjectNode().put("name",name).put("usage",rs.getString(2).equals("API_GROUP")?"sharedAk":"shared")
                .put("root",rs.getInt(3)).put("owner",rs.getString(4)).put("managed",true));
        },l.test.pin);
        return result;
    }
    static void overlay(Ledger l,List<ObjectNode> rows,boolean ak){
        var names=new HashMap<Integer,String>();
        var projects=new HashMap<Integer,String>();
        l.db.query("""
            select p.root_request,q.external_id,p.name from permission_projects p left join principals q
              on q.scope_id=p.id and q.cloud_uid=? and q.kind=? and q.disabled_at is null
            where p.root_request is not null and p.archived_at is null
            """,rs->{
                names.put(rs.getInt(1),rs.getString(2));
                projects.put(rs.getInt(1),rs.getString(3));
            },l.test.pin,ak?"API_GROUP":"CONSOLE_GROUP");
        // Keep approval snapshots immutable. A later roster approval must also use the current label.
        for(var row:rows)if(!row.path("personal").asBoolean()){
            int root=row.path("root").asInt();
            if(projects.containsKey(root)&&!row.has("deliveryBatch"))row.put("name",projects.get(root));
            boolean active="已批准".equals(row.path("status").asText())&&!row.path("localOnly").asBoolean();
            if((row.has("cloudTarget")||active)&&names.get(root)!=null)row.put("cloudTarget",names.get(root));
        }
    }
    static List<ObjectNode> inventory(Ledger l,String actor){
        allow(l.live()&&"cto".equals(actor));
        var ram=l.test;
        ram.verifyOperator();
        var managed=managed(l);
        var linked=linked(l);
        var result=new ArrayList<ObjectNode>();
        var markers=new HashSet<String>();
        var seen=new HashSet<String>();
        String marker="";
        do{
            require(markers.add(marker),"云用户组分页重复");
            var page=marker.isEmpty()?ram.call(ListGroups,"MaxItems","1000"):ram.call(ListGroups,"MaxItems","1000","Marker",marker);
            var list=page.at("/Groups/Group");
            require(list.isArray()&&page.hasNonNull("IsTruncated"),"云用户组清单不完整");
            for(var entry:list){
                String uid=entry.path("GroupId").asText(),name=entry.path("GroupName").asText();
                require(!uid.isBlank()&&!name.isBlank()&&seen.add(uid),"云用户组身份不完整");
                var known=managed.getOrDefault(name,linked.get(uid));
                var item=known==null?l.mapper.createObjectNode():known.deepCopy();
                if(known!=null&&!name.equals(known.path("name").asText()))item.put("warning","云组已更名，请核对");
                result.add(item.put("uid",uid).put("name",name));
            }
            if(!page.path("IsTruncated").asBoolean())break;
            marker=page.path("Marker").asText();require(!marker.isBlank(),"云用户组缺少分页标记");
        }while(true);
        return result;
    }
    static String identity(TestRam ram,String name){
        var group=ram.call(GetGroup,"GroupName",name).path("Group");
        String uid=group.path("GroupId").asText();
        require(!uid.isBlank()&&name.equals(group.path("GroupName").asText()),"云用户组身份变化，请刷新");
        return uid;
    }
    static void verify(TestRam ram,String name,String uid){
        require(uid.equals(identity(ram,name)),"云用户组身份变化，请刷新");
    }
    static ObjectNode details(Ledger l,String actor,String ref,boolean write){
        allow(l.live()&&("cto".equals(actor)||PEOPLE.contains(actor)));
        var group=linked(l).get(ref.substring("group:".length()));
        allow(group!=null);
        var team=l.latest(group.get("root").asInt());
        var archive=new RamArchive(l);
        boolean editor=archive.canApply(group,actor)&&!Teams.owners(l,team).isEmpty();
        allow(editor||!write&&("cto".equals(actor)||l.owns(team,PEOPLE.indexOf(actor))));
        String name=group.get("name").asText(),uid=group.get("uid").asText();
        var ram=l.test;
        ram.verifyOperator();
        verify(ram,name,uid);
        require(!managed(l).containsKey(name),"该组已由平台管理，请重新核对");
        var users=new TreeMap<String,String>();
        var pages=new HashSet<String>();
        String marker="";
        do{
            require(pages.add(marker),"云组成员分页重复");
            var page=marker.isEmpty()?ram.call(ListUsersForGroup,"GroupName",name):
                ram.call(ListUsersForGroup,"GroupName",name,"Marker",marker);
            var rows=page.at("/Users/User");
            require(rows.isArray(),"无法核对云组成员");
            for(var user:rows){
                String id=user.path("UserId").asText(),login=user.path("UserName").asText();
                require(!id.isBlank()&&!login.isBlank()&&users.put(id,login)==null,"云组成员信息不完整");
            }
            marker=page.path("Marker").asText();
            if(!page.path("IsTruncated").asBoolean()){
                require(page.hasNonNull("IsTruncated")||marker.isBlank(),"云组成员分页不完整");
                break;
            }
            require(!marker.isBlank(),"云组成员分页缺失");
        }while(true);
        boolean protectedGroup=users.values().stream().anyMatch(ram::protectedOperator);
        if(write)require(!protectedGroup,"包含控制身份的云组不能变更授权");
        var audit=new RamAudit(l);
        audit.inspect(name,name,true,true);
        var source=(ObjectNode)audit.sources.get(0);
        source.put("membership","normal").put("label",team.get("name").asText());
        for(var p:source.path("policies"))((ObjectNode)p).put("status",p.has("document")?"cloud":"unknown");
        verify(ram,name,uid);
        var context=l.mapper.createArrayNode().add(uid).add(name).add(group.get("root")).add(group.get("usage"));
        context.add(group.get("at"));
        context.add(l.mapper.valueToTree(users));
        if(write)group.put("memberStamp",RamArchive.hash(context.toString()));
        context.add(source.get("policies"));
        var result=audit.result.put("at",time()).put("canApply",editor&&!protectedGroup)
            .put("memberCount",users.size()).put("stamp",RamArchive.hash(context.toString()));
        if(protectedGroup)audit.warnings.add("包含控制身份，仅可查看");
        result.set("account",group);
        return result;
    }
    static void save(Ledger l,ObjectNode row){
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values('cto','bindCloudTeam',?,?,?)",
            l.test.pin+"/"+row.get("uid").asText(),Instant.now().toString(),row.toString());
    }
    static void bind(Ledger l,String actor,ObjectNode d,String proof){
        allow(l.live()&&"cto".equals(actor));
        l.recheck(actor,proof);
        fields(d,"uid name root usage");
        String name=text(d,"name",64),uid=text(d,"uid",80);
        check(d.path("root").isInt()&&Set.of("shared","sharedAk").contains(d.path("usage").asText()));
        var team=l.latest(d.get("root").asInt());
        allow(!team.path("personal").asBoolean());
        l.test.verifyOperator();
        verify(l.test,name,uid);
        require(!managed(l).containsKey(name)&&!linked(l).containsKey(uid),"云用户组已有归属");
        save(l,d.deepCopy().put("owner",team.get("name").asText()).put("at",time()));
    }
    static void rename(Ledger l,ObjectNode row){
        prepareRename(l,row);
        update(l.test,row);
    }
    static void prepareRename(Ledger l,ObjectNode row){
        String old=row.get("name").asText(),uid=row.get("uid").asText(),next=row.get("newName").asText();
        verify(l.test,old,uid);
        require(l.list(EcsGroups.FAMILY).stream().noneMatch(x->uid.equals(x.path("uid").asText())&&"待审批".equals(x.path("status").asText())),
            "请先处理该用户组待审批的资源组变更");
        var taken=managed(l);
        var item=taken.get(old);
        var imported=linked(l).get(uid);
        require((item==null)!=(imported==null),"请先核对云用户组归属");
        require(l.db.queryForObject("select count(*) from principals where cloud_uid=? and external_id=?",Integer.class,l.test.pin,next)==0,"新组名已占用");
        try{
            l.test.call(GetGroup,"GroupName",next);
            throw TestRam.blocked("云端已有同名用户组");
        }catch(Problem e){if(!"GetGroup · EntityNotExist.Group".equals(e.getMessage()))throw e;}
        if(item!=null){
            String prefix="shared".equals(item.get("usage").asText())?"safe-team-ram-":"safe-team-ak-";
            require(next.startsWith(prefix)&&next.substring(prefix.length()).matches("[a-z0-9]+(-[a-z0-9]+)*"),"请保留 "+prefix+" 前缀");
            current(l.db.update("update principals set external_id=? where cloud_uid=? and external_id=? and disabled_at is null and kind in ('CONSOLE_GROUP','API_GROUP')",next,l.test.pin,old)==1);
        }else{
            current(old.equals(imported.get("name").asText()));
            require(l.list(RamArchive.FAMILY).stream().noneMatch(x->("group:"+uid).equals(x.path("uid").asText())&&"待审批".equals(x.path("status").asText())),
                "请先处理该用户组待审批的授权申请");
            save(l,imported.put("name",next).put("at",time()));
        }
    }
    static void update(TestRam ram,ObjectNode row){
        String old=row.get("name").asText(),uid=row.get("uid").asText(),next=row.get("newName").asText();
        verify(ram,old,uid);
        ram.write(UpdateGroup,"GroupName",old,"NewGroupName",next);
        verify(ram,next,uid);
    }
}

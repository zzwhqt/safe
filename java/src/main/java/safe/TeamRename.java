package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.util.*;
import static safe.Ledger.*;
import static safe.TestRam.Op.*;
import static safe.TestRam.require;

final class TeamRename {
    static final String ACTION="renameTeam";

    static void command(Ledger l,String actor,ObjectNode data,String proof,String confirmation){
        allow(l.live()&&"cto".equals(actor));
        fields(data,"root base name newName");
        check(data.path("root").isInt()&&data.path("base").isInt());
        int root=data.get("root").asInt();
        String old=text(data,"name",64),next=text(data,"newName",64);
        var team=l.latest(root);
        require(!team.path("personal").asBoolean()&&!team.has("deliveryBatch")&&!team.has("deliveryProject")&&!team.path("sharedDelivery").asBoolean(),
            "只能修改普通项目组名称");
        current(team.get("id").equals(data.get("base"))&&old.equals(team.path("name").asText()));
        require(!old.equals(next),"请输入不同的组名");
        l.recheck(actor,proof);
        Teams.checkName(l,next,root);
        var event=data.deepCopy().put("name",old).put("newName",next).put("note",old+" → "+next)
            .put("status","已批准").put("by",CTO).put("purpose","修改项目组名称并同步关联云用户组");
        var plan=event.putArray("groups");
        var managed=CloudTeams.managed(l);
        var linked=CloudTeams.linked(l);
        var targets=new ArrayList<ObjectNode>();
        for(var g:managed.values())if(g.path("root").asInt()==root)targets.add(g);
        for(var g:linked.values())if(g.path("root").asInt()==root)targets.add(g);
        var ak=SharedKeys.active(l).get(root);
        var expected=new HashMap<String,ObjectNode>();
        if(!team.path("localOnly").asBoolean())expected.put(TestRam.group(team),team);
        if(ak!=null)expected.put(SharedKeys.group(ak),ak);
        current(expected.keySet().equals(targets.stream().filter(g->g.path("managed").asBoolean())
            .map(g->g.get("name").asText()).collect(java.util.stream.Collectors.toSet())));
        if(targets.isEmpty())event.put("purpose","修改项目组名称");
        else{
            allow(l.test.confirmation().equals(confirmation));
            l.test.verifyOperator();
            targets.sort(Comparator.comparing((ObjectNode g)->!g.path("managed").asBoolean())
                .thenComparing(g->g.get("name").asText()));
            var reserved=new HashSet<String>();
            for(var group:linked.values())reserved.add(group.get("name").asText());
            var ids=new HashSet<String>();
            for(var g:targets){
                String name=g.get("name").asText(),usage=g.get("usage").asText();
                String uid=CloudTeams.identity(l.test,name);
                require(ids.add(uid)&&Set.of("shared","sharedAk").contains(usage),"云组归属重复或用途异常");
                if(g.path("managed").asBoolean()){
                    require(!linked.containsKey(uid)&&l.test.names(ListPoliciesForGroup,"GroupName",name,"Policies","Policy")
                        .equals(TestRam.groupDocs(expected.get(name)).keySet()),"托管云组归属或授权变化，请先核对");
                }else current(uid.equals(g.path("uid").asText())&&!managed.containsKey(name));
                require(l.test.names(ListUsersForGroup,"GroupName",name,"Users","User").stream().noneMatch(l.test::protectedOperator),
                    "云用户组包含控制身份，请先核对");
                String target=RamNames.team(l,l.test,next,"shared".equals(usage),name,reserved);
                reserved.add(target);
                if(!name.equals(target))plan.addObject().put("root",root).put("uid",uid).put("usage",usage)
                    .put("name",name).put("newName",target).put("note",name+" → "+target);
            }
        }
        // Stage the current names in the same transaction. Never rewrite approved requests.
        current(l.db.update("""
            update permission_projects set name=? where root_request=? and name=? and archived_at is null and delivery_id is null
            """,next,root,old)==1);
        for(var change:plan){
            CloudTeams.prepareRename(l,(ObjectNode)change);
            record(l,"renameCloudTeam",change.get("uid").asText(),(ObjectNode)change);
        }
        if(!plan.isEmpty())l.test.apply(l,ACTION,event);
        record(l,ACTION,String.valueOf(root),event);
    }
    private static void record(Ledger l,String action,String target,ObjectNode row){
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values('cto',?,?,?,?)",
            action,target,Instant.now().toString(),row.toString());
    }
    static void apply(TestRam ram,ObjectNode event){
        var done=new ArrayDeque<ObjectNode>();
        try{
            for(var change:event.get("groups")){
                CloudTeams.update(ram,(ObjectNode)change);
                done.push((ObjectNode)change);
            }
        }catch(RuntimeException failure){
            // Undo only confirmed updates, in reverse order. An uncertain RPC still requires reconciliation.
            for(var change:done){
                var revert=change.deepCopy();
                revert.set("name",change.get("newName"));
                revert.set("newName",change.get("name"));
                try{CloudTeams.update(ram,revert);}
                catch(RuntimeException ex){failure.addSuppressed(ex);}
            }
            throw failure;
        }
    }
}

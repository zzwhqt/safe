package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.*;
import static safe.Ledger.*;
import static safe.TestRam.Op.*;
import static safe.TestRam.require;

final class Workloads {
    static final String FAMILY="workload";
    static boolean active(ObjectNode r){
        return r.path("status").asText().equals("已批准")&&!r.has("revoke")&&!r.has("revokedBy");
    }
    static void request(Ledger l,String actor,ObjectNode d,ObjectNode r){
        allow(l.live()&&(PEOPLE.contains(actor)||actor.equals("cto")));
        int root=d.path("root").asInt();
        if(actor.equals("cto"))Teams.firstOwner(l,l.latest(root));
        else ProgramKeys.owned(l,root,actor);
        r.put("root",root).put("project",l.latest(root).get("name").asText())
            .put("applicant",actor).put("reason",text(d,"reason",500));
        if(d.has("revoke")){
            int id=d.path("revoke").asInt();
            var old=l.find(FAMILY,id);
            current(old.path("root").asInt()==root&&active(old));
            for(var item:l.list(FAMILY))current(item.path("revoke").asInt()!=id||!"待审批".equals(item.path("status").asText()));
            r.put("revoke",id);
            for(String key:List.of("name","role","region","instances"))r.set(key,old.get(key));
            r.set("requestedDocument",old.get("approvedDocument"));
            return;
        }
        var ids=strings(d.path("instances"));
        check(!ids.isEmpty()&&ids.size()<=50&&ids.stream().allMatch(x->x.matches("i-[a-zA-Z0-9]{3,40}")));
        String region=text(d,"region",32);
        check(region.matches("[a-z]{2}-[a-z0-9-]{2,28}"));
        r.put("name",text(d,"name",64)).put("region",region).put("role","safe-lab-svc-"+r.path("id").asInt());
        r.set("instances",d.get("instances"));
        check(d.path("guards").isEmpty());
        PolicyDraft.save(d,r,false,false);
        InstanceTags.validate(l,l.latest(root),r,false);
    }
    static void approve(Ledger l,ObjectNode r){
        allow(l.live());
        if(!r.path("direct").asBoolean())ProgramKeys.owned(l,r.get("root").asInt(),r.get("applicant").asText());
        if(r.has("revoke"))current(active(l.find(FAMILY,r.get("revoke").asInt())));
        else{
            r.set("approvedDocument",r.get("requestedDocument"));
            InstanceTags.validate(l,l.latest(r.get("root").asInt()),r,true);
        }
    }
    static void verify(TestRam ram,ObjectNode r,boolean attached){
        String region=r.get("region").asText(),ids=r.get("instances").toString();
        var expected=new HashSet<>(strings(r.get("instances")));
        var state=ram.call(DescribeInstanceRamRole,"RegionId",region,"InstanceIds",ids,"PageSize","50");
        var rows=state.at("/InstanceRamRoleSets/InstanceRamRoleSet");
        require(state.path("TotalCount").asInt(-1)==rows.size()&&(rows.isArray()||rows.isMissingNode()),"无法核对实例角色");
        for(var row:rows){
            String role=row.path("RamRoleName").asText("");
            require(expected.remove(row.path("InstanceId").asText())&&
                (attached?role.equals(r.get("role").asText()):role.isBlank()),"实例绑定已变化，不替换已有角色");
        }
        require(!attached||expected.isEmpty(),"角色绑定不完整");
    }
    static void sync(TestRam ram,Ledger l,ObjectNode r){
        boolean remove=r.has("revoke");
        String role=r.get("role").asText(),policy=role+"-access",region=r.get("region").asText(),ids=r.get("instances").toString();
        require(role.equals("safe-lab-svc-"+r.get(remove?"revoke":"id").asInt()),"服务角色名称不匹配");
        var expected=new HashSet<>(strings(r.get("instances")));
        var list=ram.call(DescribeInstances,"RegionId",region,"InstanceIds",ids,"PageSize","50").at("/Instances/Instance");
        var allowed=InstanceTags.approved(l,l.latest(r.get("root").asInt()));
        for(var instance:list){
            check(expected.remove(instance.path("InstanceId").asText()));
            require(remove||allowed.contains(InstanceTags.resourceValue(instance)),"目标实例不属于本项目已批准的标签范围");
        }
        require(expected.isEmpty(),"实例已变化，请重新选择");
        var planned=PolicyDraft.named(policy,r.get(remove?"requestedDocument":"approvedDocument"));
        verify(ram,r,remove);
        if(!remove){
            var trust=l.mapper.createObjectNode().put("Version","1");
            trust.putArray("Statement").addObject().put("Effect","Allow").put("Action","sts:AssumeRole")
                .putObject("Principal").putArray("Service").add("ecs.aliyuncs.com");
            ram.write(CreateRole,"RoleName",role,"AssumeRolePolicyDocument",trust.toString());
            ram.createPolicies(planned);
            for(String key:PolicyDraft.attachmentOrder(planned))ram.write(AttachPolicyToRole,"RoleName",role,"PolicyType","Custom","PolicyName",key.substring(7));
        }
        require(ram.names(ListPoliciesForRole,"RoleName",role,"Policies","Policy").equals(planned.keySet()),"服务角色策略不一致");
        ram.write(remove?DetachInstanceRamRole:AttachInstanceRamRole,"RegionId",region,"RamRoleName",role,"InstanceIds",ids);
        verify(ram,r,!remove);
        if(remove){
            for(String key:planned.keySet())ram.write(DetachPolicyFromRole,"RoleName",role,"PolicyType","Custom","PolicyName",key.substring(7));
            ram.write(DeleteRole,"RoleName",role);
            for(String key:planned.keySet())ram.write(DeletePolicy,"PolicyName",key.substring(7));
            var old=l.find(FAMILY,r.get("revoke").asInt());
            old.put("revokedBy",r.get("id").asInt());
            l.db.update("update java_requests set data=? where id=?",old.toString(),old.get("id").asInt());
        }
    }
}

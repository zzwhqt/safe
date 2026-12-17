package safe;

import java.util.*;
import com.fasterxml.jackson.databind.node.ObjectNode;
import static safe.TestRam.Op.*;
import static safe.TestRam.require;

final class EcsCatalog {
    record Spec(TestRam.Op op,String item,String id,String label,boolean token){}
    static final Map<String,Spec> types=Map.of(
        "region",new Spec(DescribeRegions,"Region","RegionId","LocalName",false),
        "instance",new Spec(DescribeInstances,"Instance","InstanceId","InstanceName",true),
        "disk",new Spec(DescribeDisks,"Disk","DiskId","DiskName",true),
        "snapshot",new Spec(DescribeSnapshots,"Snapshot","SnapshotId","SnapshotName",true),
        "image",new Spec(DescribeImages,"Image","ImageId","ImageName",false),
        "securitygroup",new Spec(DescribeSecurityGroups,"SecurityGroup","SecurityGroupId","SecurityGroupName",true),
        "type",new Spec(DescribeInstanceTypes,"InstanceType","InstanceTypeId","InstanceTypeFamily",true),
        "vpc",new Spec(DescribeVpcs,"Vpc","VpcId","VpcName",false),
        "group",new Spec(ListResourceGroups,"ResourceGroup","Id","DisplayName",false));

    static Map<String,Object> read(Ledger l,String actor,String kind,String region){
        var spec=types.get(kind);
        Ledger.check(spec!=null);
        boolean regional=!Set.of("region","group","type").contains(kind);
        if(regional)Ledger.check(region.matches("[a-z]{2}-[a-z0-9-]{2,28}"));
        var ram=l.test;
        if(ram.corporate&&!actor.equals("cto"))Ledger.allow(Set.of("region","group","vpc","type","instance").contains(kind));
        ram.verifyOperator();
        String account=ram.operatorArn.split(":")[3];
        var result=new LinkedHashMap<String,ObjectNode>();
        var tokens=new HashSet<String>();
        String token="";
        for(int page=1;;page++){
            require(page<=500&&(!spec.token||tokens.add(token)),"清单分页异常，请重试");
            List<String> args=new ArrayList<>();
            if(regional)Collections.addAll(args,"RegionId",region);
            if(kind.equals("image"))Collections.addAll(args,"ImageOwnerAlias","self");
            if(spec.token){
                Collections.addAll(args,"MaxResults","100");
                if(!token.isEmpty())Collections.addAll(args,"NextToken",token);
            }else if(!kind.equals("region"))Collections.addAll(args,"PageNumber",""+page,"PageSize","50");
            var response=ram.call(spec.op,args.toArray(String[]::new));
            var list=response.at("/"+spec.item+"s/"+spec.item);
            if(list.isMissingNode()&&response.path("TotalCount").asInt(-1)==0)break;
            require(list.isArray(),"资源列表未完整返回");
            for(var row:list){
                String id=row.path(spec.id).asText();
                require(!id.isBlank(),"资源 ID 缺失");
                var item=l.mapper.createObjectNode().put("id",id).put("name",row.path(spec.label).asText());
                if(kind.equals("instance")&&ram.corporate)item.put("projectTag",InstanceTags.resourceValue(row));
                if(kind.equals("instance")&&actor.equals("cto")){
                    var ip=row.at("/VpcAttributes/PrivateIpAddress/IpAddress/0");
                    item.put("ip",ip.asText(row.at("/InnerIpAddress/IpAddress/0").asText("")));
                }
                result.put(id,item);
            }
            if(kind.equals("region"))break;
            if(spec.token){
                token=response.path("NextToken").asText("");
                if(token.isEmpty()){
                    require(result.size()>=response.path("TotalCount").asInt(0),"资源清单缺页");
                    break;
                }
            }else{
                int total=response.path("TotalCount").asInt(-1);
                require(total>=0,"资源清单缺少总数");
                if(result.size()>=total)break;
                require(!list.isEmpty(),"资源清单缺页");
            }
        }
        if(kind.equals("instance")&&ram.corporate&&!actor.equals("cto")){
            Set<String> tags=new HashSet<>();
            Set<Integer> seen=new HashSet<>();
            for(var g:l.list("oss"))if("已批准".equals(g.path("status").asText())&&seen.add(g.path("root").asInt())
                &&l.owns(g,Ledger.PEOPLE.indexOf(actor)))tags.addAll(InstanceTags.approved(l,g));
            result.values().removeIf(x->!tags.contains(x.path("projectTag").asText()));
        }
        return Map.of("items",result.values(),"account",account);
    }
}

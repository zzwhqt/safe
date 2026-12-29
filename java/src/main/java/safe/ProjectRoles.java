package safe;

import com.fasterxml.jackson.databind.node.*;
import java.util.*;
import java.time.Instant;
import static safe.Ledger.*;
import static safe.TestRam.Op.*;
import static safe.TestRam.require;

/** Project console identities are separate from the program user and STS download tickets. */
final class ProjectRoles {
    static final String FAMILY="projectRole";
    static final String PACKAGING="delivery-packaging-v2";
    static final String TRANSFER="directory-transfer-v1";
    static final List<String> TEMPLATE=List.of("view","create","operate","release","image","scale");
    static final Map<String,List<String>> RIGHTS=Map.of(
        "view",List.of("ecs:DescribeInstances","ecs:DescribeInstanceStatus","ecs:DescribeInstanceMonitorData"),
        "operate",List.of("ecs:StartInstance","ecs:StartInstances","ecs:StopInstance","ecs:StopInstances","ecs:RebootInstance","ecs:RebootInstances"),
        "release",List.of("ecs:DeleteInstance","ecs:DeleteInstances"),
        "create",List.of("ecs:RunInstances","ecs:CreateInstance"),
        "image",List.of("ecs:CreateImage"),
        "scale",List.of("ess:DescribeScalingGroups","ess:EnableScalingGroup","ess:DisableScalingGroup","ess:ModifyScalingGroup"));
    final Ledger l;
    ProjectRoles(Ledger l){this.l=l;}
    static ObjectNode statement(ObjectNode doc,List<String> actions,String resource,long until){
        ObjectNode s=doc.withArray("Statement").addObject().put("Effect","Allow").put("Resource",resource);
        var a=s.putArray("Action");actions.forEach(a::add);
        if(until>0)s.withObject("/Condition").putObject("DateLessThan").put("acs:CurrentTime",Instant.ofEpochMilli(until).toString());
        return s;
    }
    static Set<String> wholeBuckets(String sources){
        var buckets=new LinkedHashSet<String>();
        for(String path:sources.split("\\R"))
            if(path.matches("oss://[a-z0-9][a-z0-9-]{1,61}[a-z0-9]/"))buckets.add(path.substring(6,path.length()-1));
        return buckets;
    }
    static ObjectNode policy(ObjectNode r){
        var doc=JsonNodeFactory.instance.objectNode().put("Version","1");
        var options=strings(r.path("permissions"));
        check(!options.isEmpty()&&RIGHTS.keySet().containsAll(options));
        long until=r.path("until").asLong();
        boolean packaging=PACKAGING.equals(r.path("ossAccess").asText());
        boolean upload=packaging&&r.path("uploadNetwork").asBoolean();
        if(packaging)packagingPolicy(doc,r.path("cloudAccount").asText(),until,r.path("deliveryTags").asText(DEFAULT_TAGS));
        else for(String option:options){
            var s=statement(doc,RIGHTS.get(option),"*",until);
            var eq=s.withObject("/Condition").putObject("StringEquals");
            var scope=r.has("instanceTags")?r.get("instanceTags"):r.get("tag");
            if(option.equals("create")||option.equals("image"))eq.set("acs:RequestTag/SafeProject",scope);
            if(!option.equals("create"))eq.set("acs:ResourceTag/SafeProject",scope);
        }
        if(!packaging&&options.contains("create"))statement(doc,r.path("consoleReads").asBoolean()?InstanceTags.CREATION_READS:List.of("ecs:DescribeRegions","ecs:DescribeZones",
            "ecs:DescribeInstanceTypes","ecs:DescribeAvailableResource"),"*",until);
        if(upload)uploadNetwork(doc,r.path("cloudAccount").asText(),until);
        if(r.hasNonNull("readSource")){
            // Older approvals retain their read-only scope on retry and renewal.
            boolean transfer=packaging||TRANSFER.equals(r.path("ossAccess").asText());
            Set<String> buckets=new LinkedHashSet<>();
            String sources=r.get("readSource").asText();
            var whole=wholeBuckets(sources);
            var objects=doc.arrayNode();
            var taskObjects=doc.arrayNode();
            var prefixes=new LinkedHashMap<String,ArrayNode>();
            for(String prefix:sources.split("\\R")){
                check(prefix.startsWith("oss://"));
                String[] parts=prefix.substring(6).split("/",2);
                check(parts.length==2);
                boolean root=parts[1].isEmpty();
                if(root)check(transfer&&whole.contains(parts[0]));
                else{
                    check(parts[1].endsWith("/")&&!parts[1].startsWith("/"));
                    if(whole.contains(parts[0]))continue;
                }
                String arn="acs:oss:*:*:"+parts[0];
                if(packaging){
                    boolean task=upload&&"egoscale-tasks".equals(parts[0]);
                    (task?taskObjects:objects).add(arn+"/"+parts[1]+"*");
                    if(root)buckets.add(arn);
                    else prefixes.computeIfAbsent(arn,k->doc.arrayNode()).add(parts[1]+"*");
                    continue;
                }
                var actions=transfer?List.of("oss:GetObject","oss:PutObject","oss:ListParts","oss:AbortMultipartUpload"):List.of("oss:GetObject");
                statement(doc,actions,arn+"/"+parts[1]+"*",until);
                var list=statement(doc,List.of("oss:ListObjects"),arn,until);
                if(!root)list.withObject("/Condition").putObject("StringLike").put("oss:Prefix",parts[1]+"*");
                if(transfer)buckets.add(arn);
            }
            if(packaging){
                if(!objects.isEmpty())statement(doc,List.of("oss:GetObject","oss:PutObject","oss:ListParts","oss:AbortMultipartUpload"),"*",until).set("Resource",objects);
                if(!taskObjects.isEmpty())statement(doc,List.of("oss:GetObject"),"*",until).set("Resource",taskObjects);
                prefixes.forEach((arn,paths)->statement(doc,List.of("oss:ListObjects"),arn,until)
                    .withObject("/Condition").putObject("StringLike").set("oss:Prefix",paths));
                if(upload){
                    var names=new LinkedHashSet<>(buckets);
                    names.addAll(prefixes.keySet());
                    statement(doc,List.of("oss:GetBucketInfo"),"*",until)
                        .set("Resource",doc.arrayNode().addAll(names.stream().map(TextNode::valueOf).toList()));
                    String tasks="acs:oss:*:*:egoscale-tasks";
                    if(buckets.remove(tasks))statement(doc,List.of("oss:ListObjects"),tasks,until);
                    prefixes.remove(tasks);
                }
                if(!prefixes.isEmpty())statement(doc,List.of("oss:ListMultipartUploads"),"*",until)
                    .set("Resource",doc.arrayNode().addAll(prefixes.keySet().stream().map(TextNode::valueOf).toList()));
                if(!buckets.isEmpty())statement(doc,List.of("oss:ListObjects","oss:ListMultipartUploads"),"*",until)
                    .set("Resource",doc.arrayNode().addAll(buckets.stream().map(TextNode::valueOf).toList()));
            }else for(String bucket:buckets)statement(doc,List.of("oss:ListMultipartUploads"),bucket,until);
            PolicyDraft.parts(doc,false);
        }
        return doc;
    }
    static void uploadNetwork(ObjectNode doc,String owner,long until){
        String vpc="acs:vpc:*:"+owner+":";
        statement(doc,List.of("vpc:AllocateEipAddress","vpc:DescribeEipAddresses","vpc:ModifyEipAddressAttribute",
            "vpc:ReleaseEipAddress"),vpc+"eip/*",until);
        statement(doc,List.of("vpc:AssociateEipAddress","vpc:UnassociateEipAddress"),"*",until)
            .set("Resource",doc.arrayNode().add(vpc+"eip/*").add(vpc+"instance/*").add("acs:ecs:*:"+owner+":instance/*"));
        statement(doc,List.of("vpc:CreateCommonBandwidthPackage","vpc:DescribeCommonBandwidthPackages",
            "vpc:AddCommonBandwidthPackageIp","vpc:RemoveCommonBandwidthPackageIp","vpc:DeleteCommonBandwidthPackage"),
            vpc+"combandwidthpackage/*",until);
        // CMS 2019 DescribeMetricList checks QueryMetricList.
        statement(doc,List.of("cms:DescribeMetricMetaList","cms:QueryMetricList"),"*",until);
    }
    static final String DEFAULT_TAGS="delivery_transfer_worker\nservice=delivery-packaging";
    static String deliveryTags(String text){
        var tags=new LinkedHashSet<String>();
        for(String line:text.lines().toList()){
            String tag=line.strip();
            if(tag.isEmpty())continue;
            require(tag.matches("[\\p{L}0-9_.-]{1,128}(=[\\p{L}0-9_.-]{1,128})?")&&!tag.toLowerCase(Locale.ROOT).startsWith("aliyun"),"每行填写标签键或键=值，不支持通配符");
            tags.add(tag);
        }
        require(!tags.isEmpty()&&tags.size()<=20,"请填写 1 至 20 个标签");
        return String.join("\n",tags);
    }
    static void packagingPolicy(ObjectNode doc,String owner,long until,String tags){
        require(owner.matches("[0-9]+"),"缺少交付云账号");
        String arn="acs:ecs:*:"+owner+":";
        var reads=new LinkedHashSet<>(InstanceTags.CREATION_READS);
        reads.addAll(InstanceTags.VIEW_READS);
        reads.addAll(List.of(InstanceTags.BEHAVIOR,"ecs:DescribeInstances","ecs:DescribeDisks","ecs:DescribeSnapshots",
            "ecs:DescribeSnapshotBusinessStatus","ecs:DescribeNetworkInterfaces","ecs:ListTagResources","tag:ListTagKeys","tag:ListTagValues"));
        statement(doc,List.copyOf(reads),"*",until);
        var deny=new ArrayList<>(InstanceTags.TAG_WRITES);
        deny.addAll(List.of("ecs:AttachKeyPair","ecs:DetachKeyPair","tag:TagResources","tag:UntagResources"));
        statement(doc,deny,"*",until).put("Effect","Deny");
        statement(doc,List.of("ecs:JoinSecurityGroup","ecs:LeaveSecurityGroup","ecs:ModifyInstanceAttribute"),arn+"securitygroup/*",until);
        for(String tag:deliveryTags(tags).lines().toList()){
            int pos=tag.indexOf('=');
            boolean worker=pos<0;
            String key=worker?tag:tag.substring(0,pos);
            String value=worker?"*":tag.substring(pos+1);
            String match=worker?"StringLike":"StringEquals";
            var existing=JsonNodeFactory.instance.objectNode().put(InstanceTags.EXISTING+key,value);
            var request=JsonNodeFactory.instance.objectNode().put(InstanceTags.CREATE+key,value);
            statement(doc,RIGHTS.get("create"),"*",until).withObject("/Condition").set(match,request);
            statement(doc,List.of("ecs:*"),arn+"instance/*",until).put("Action","ecs:*").withObject("/Condition").set(match,existing);
            // ecs:* on the instance includes release, image creation from the instance, and instance-side binding.
            var assets=statement(doc,List.of("ecs:CreateImage","ecs:CreateSnapshot","ecs:CreateKeyPair","ecs:ImportKeyPair","ecs:CreateSecurityGroup"),"*",until);
            assets.set("Resource",doc.arrayNode().add(arn+"image/*").add(arn+"snapshot/*").add(arn+"keypair/*").add(arn+"securitygroup/*").add("acs:vpc:*:"+owner+":vpc/*"));

            assets.withObject("/Condition").set(match,request);
            var managed=statement(doc,List.of("ecs:CreateSnapshot","ecs:DeleteImage","ecs:DeleteKeyPairs",
                "ecs:DescribeSecurityGroupAttribute","ecs:AuthorizeSecurityGroup","ecs:AuthorizeSecurityGroupEgress",
                "ecs:RevokeSecurityGroup","ecs:RevokeSecurityGroupEgress","ecs:ModifySecurityGroupRule","ecs:ModifySecurityGroupEgressRule",
                "ecs:DeleteSecurityGroup"),"*",until);
            managed.set("Resource",doc.arrayNode().add(arn+"disk/*").add(arn+"image/*").add(arn+"keypair/*").add(arn+"securitygroup/*"));
            managed.withObject("/Condition").set(match,existing);
            statement(doc,RIGHTS.get("scale"),"*",until).withObject("/Condition").set(match,existing);
        }
    }
    static ObjectNode trust(String arn){
        var doc=JsonNodeFactory.instance.objectNode().put("Version","1");
        doc.putArray("Statement").addObject().put("Effect","Allow").put("Action","sts:AssumeRole")
            .putObject("Principal").putArray("RAM").add(arn);
        return doc;
    }
    static ObjectNode principals(String base,String name,String operatorArn,boolean delivery){
        var doc=trust(base+":user/"+name);
        if(delivery)((ArrayNode)doc.at("/Statement/0/Principal/RAM")).add(operatorArn);
        return doc;
    }
    // Read only the recorded role and the switch permission on its assigned RAM user.
    ObjectNode audit(ObjectNode r){
        var ram=l.test;
        String name=r.path("username").asText(),role=r.path("role").asText();
        String base=ram.accountArn();
        String arn=base+":role/"+role;
        require(role.startsWith("safe-")&&RamNames.personal(name)&&arn.equals(r.path("arn").asText()),"角色与测试账号不符");
        var report=l.mapper.createObjectNode().put("role",role).put("user",name).put("account",base.split(":")[3]);
        var bindings=ram.names(ListPoliciesForRole,"RoleName",role,"Policies","Policy");
        String switcher="Custom/"+role+"-switch";
        require(r.hasNonNull("policy"),"角色策略正文未取得");
        var parts=PolicyDraft.named(role+"-access",r.get("policy"));
        report.put("roleBinding",bindings.equals(parts.keySet())).put("bindingCount",bindings.size());
        var reader=new RamAudit(l);
        var versions=new StringJoiner(" / ");
        boolean matches=true;
        int count=0;
        for(var entry:parts.entrySet()){
            var live=reader.version(entry.getKey());
            require(live.has("document"),"角色策略正文未取得");
            matches&=RamAudit.equivalent(entry.getValue(),live.get("document"));
            count+=live.at("/document/Statement").size();
            versions.add(live.path("version").asText());
        }
        report.put("version",versions.toString()).put("rules",count).put("accessMatches",matches);
        var assume=l.mapper.createObjectNode().put("Version","1");
        statement(assume,List.of("sts:AssumeRole"),arn,r.path("until").asLong());
        var sw=reader.version(switcher);
        if(sw.has("document"))report.put("switchMatches",RamAudit.equivalent(assume,sw.get("document")));
        try{
            report.put("switchBound",ram.direct(name).contains(switcher));
            String uid=ram.call(GetUser,"UserName",name).at("/User/UserId").asText();
            require(!uid.isBlank()&&!r.path("uid").asText().isBlank(),"成员身份编号未取得");
            report.put("userMatches",uid.equals(r.path("uid").asText()));
        }catch(Problem e){report.put("userError",e.getMessage());}
        try{
            var info=ram.call(GetRole,"RoleName",role).path("Role");
            require(arn.equals(info.path("Arn").asText()),"角色 ARN 不一致");
            var trust=info.path("AssumeRolePolicyDocument");
            if(trust.isTextual()){
                String body=trust.asText().strip();
                if(body.startsWith("%"))body=java.net.URLDecoder.decode(body,java.nio.charset.StandardCharsets.UTF_8);
                trust=l.mapper.readTree(body);
            }
            require(trust!=null&&trust.has("Statement"),"信任策略未取得");
            report.put("trustMatches",RamAudit.equivalent(principals(base,name,ram.operatorArn,r.has("batch")&&!r.has("programId")),trust));
        }catch(Problem e){report.put("trustError",e.getMessage());}
        catch(java.io.IOException|IllegalArgumentException e){report.put("trustError","信任策略无法解析");}
        return report;
    }
    static void sync(TestRam ram,Ledger l,ObjectNode r){
        String target=r.get("target").asText();
        String name=ram.checkUser(l,target);
        String uid=ram.targets(l.db).get(target).get("uid").asText();
        require(!r.has("uid")||uid.equals(r.get("uid").asText()),"云账号绑定已变化，请重新申请");
        r.put("uid",uid).put("username",name);
        String role=r.get("role").asText(),access=role+"-access",switcher=role+"-switch";
        String base=ram.accountArn();
        String arn=base+":role/"+role;
        var parts=PolicyDraft.named(access,r.hasNonNull("policy")?r.get("policy"):policy(r));
        if(r.path("revoke").asBoolean()){
            if(r.has("programId"))DeliveryGroups.updateKey(ram,l,r);
            for(String key:parts.keySet())ram.write(DetachPolicyFromRole,"RoleName",role,"PolicyType","Custom","PolicyName",key.substring(7));
            ram.write(DetachPolicyFromUser,"UserName",name,"PolicyType","Custom","PolicyName",switcher);
            require(!ram.direct(name).contains("Custom/"+switcher)&&
                ram.names(ListPoliciesForRole,"RoleName",role,"Policies","Policy").isEmpty(),"撤销结果待核对");
            return;
        }
        var assume=l.mapper.createObjectNode().put("Version","1");
        statement(assume,List.of("sts:AssumeRole"),arn,r.path("until").asLong());
        if(r.path("renew").asBoolean()||r.path("editRole").asBoolean()){
            var previous=l.find(FAMILY,r.get("id").asInt());
            var prior=PolicyDraft.named(access,previous.get("policy"));
            require(ram.names(ListPoliciesForRole,"RoleName",role,"Policies","Policy").equals(prior.keySet()),"角色绑定已变化");
            if(r.path("renew").asBoolean()){
                if(r.has("programId"))DeliveryGroups.updateKey(ram,l,r);
                ram.write(CreatePolicyVersion,"PolicyName",switcher,"PolicyDocument",assume.toString(),"SetAsDefault","true");
            }
            int created=previous.path("accessParts").asInt(prior.size()),index=0;
            for(var entry:parts.entrySet()){
                String namePart=entry.getKey().substring(7),body=entry.getValue().toString();
                if(++index<=created)ram.write(CreatePolicyVersion,"PolicyName",namePart,"PolicyDocument",body,"SetAsDefault","true");
                else ram.write(CreatePolicy,"PolicyName",namePart,"PolicyDocument",body);
            }
            for(String key:prior.keySet())if(!parts.containsKey(key))
                ram.write(DetachPolicyFromRole,"RoleName",role,"PolicyType","Custom","PolicyName",key.substring(7));
            for(String key:PolicyDraft.attachmentOrder(parts))if(!prior.containsKey(key))
                ram.write(AttachPolicyToRole,"RoleName",role,"PolicyType","Custom","PolicyName",key.substring(7));
            r.put("accessParts",Math.max(created,parts.size()));
            require(ram.names(ListPoliciesForRole,"RoleName",role,"Policies","Policy").equals(parts.keySet()),"角色权限回读失败");
            if(r.path("editRole").asBoolean())require(new ProjectRoles(l).audit(r).path("accessMatches").asBoolean(),"角色权限回读不一致");
            return;
        }
        var principals=principals(base,name,ram.operatorArn,r.has("batch")&&!r.has("programId"));
        if(PACKAGING.equals(r.path("ossAccess").asText()))
            ram.protectDelivery(r,"arn:sts::"+r.get("cloudAccount").asText()+":assumed-role/"+role+"/*");
        ram.write(CreateRole,"RoleName",role,"AssumeRolePolicyDocument",principals.toString());
        ram.createPolicies(parts);
        ram.write(CreatePolicy,"PolicyName",switcher,"PolicyDocument",assume.toString());
        for(String key:PolicyDraft.attachmentOrder(parts))ram.write(AttachPolicyToRole,"RoleName",role,"PolicyType","Custom","PolicyName",key.substring(7));
        ram.write(AttachPolicyToUser,"UserName",name,"PolicyType","Custom","PolicyName",switcher);
        require(ram.names(ListPoliciesForRole,"RoleName",role,"Policies","Policy").equals(parts.keySet())
            &&ram.direct(name).contains("Custom/"+switcher),"角色或切换权限回读失败");
        r.put("arn",arn);
        if(r.has("programId"))DeliveryGroups.provision(ram,l,r);
    }
    List<ObjectNode> visible(String actor){
        int person=PEOPLE.indexOf(actor);
        var owned=new HashSet<Integer>();
        if(person>=0){
            var seen=new HashSet<Integer>();
            for(var group:l.list("oss")){
                int root=group.path("root").asInt();
                if(!group.path("personal").asBoolean()&&"已批准".equals(group.path("status").asText())&&seen.add(root)
                    &&Teams.owners(l,group).contains(TestRam.IDS.get(person)))owned.add(root);
            }
        }
        return l.list(FAMILY).stream().filter(r->actor.equals("cto")||
            actor.equals("ceo")&&r.has("batch")||person>=0&&(RAM.getOrDefault(r.path("target").asText(),-1)==person||
            owned.contains(r.path("root").asInt()))).map(r->{
                r.remove(List.of("uid","receipts"));
                if("已生效".equals(r.path("status").asText())&&expired(r))r.put("status","已到期");
                return r;
            }).toList();
    }
    static boolean expired(ObjectNode r){return r.path("until").asLong()>0&&r.get("until").asLong()<=System.currentTimeMillis();}
    static boolean live(ObjectNode r){return !Set.of("已驳回","已撤销","已撤回").contains(r.path("status").asText());}
    ObjectNode fresh(String title,String target,String tag,String applicant){
        int id=l.db.queryForObject("select coalesce(max(id),0)+1 from java_requests",Integer.class);
        var r=l.mapper.createObjectNode().put("id",id).put("project",title).put("target",target).put("tag",tag).put("consoleReads",true)
            .put("role","safe-"+tag+"-"+UUID.randomUUID().toString().substring(0,8))
            .put("applicant",applicant).put("created",time()).put("status","待审批");
        if(l.test.enabled){
            var t=l.test.targets(l.db).get(target);
            if(t!=null)r.put("uid",t.get("uid").asText()).put("username",t.get("name").asText());
        }
        return r;
    }
    void save(ObjectNode r,String actor,String action){
        r.put("updated",time());
        r.withArray("history").addObject().put("at",time()).put("actor",LOGIN.get(actor)).put("action",action).put("status",r.path("status").asText());
        l.db.update(l.mysql?"insert into java_requests values(?,?,?) as incoming on duplicate key update data=incoming.data":
            "insert into java_requests values(?,?,?) on conflict(id) do update set data=excluded.data",
            r.get("id").asInt(),FAMILY,r.toString());
        l.db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",actor,action,r.get("role").asText(),Instant.now().toString(),r.toString());
    }
    void activate(ObjectNode r){
        require(!expired(r),"角色期限已过");
        r.set("policy",policy(r));
        if(!l.test.enabled){r.put("status","本地预览");return;}
        if(!l.test.targets(l.db).containsKey(r.get("target").asText())){
            r.put("status","待绑定账号");return;
        }
        if(l.test.operator==null){r.put("status","待连接");return;}
        r.put("status","已批准");
        l.test.apply(l,FAMILY,r);
        r.put("status","已生效");
    }
    void revoke(ObjectNode r){
        if(r.has("arn")){
            r.put("status","已批准").put("revoke",true);
            l.test.apply(l,FAMILY,r);
        }
        r.put("status","已撤销");
    }
    void command(String actor,ObjectNode d,String proof,String confirmation){
        boolean cto="cto".equals(actor);
        String op=text(d,"operation",16);
        ObjectNode r;
        if(cto){
            l.recheck(actor,proof);
            if(l.test.enabled&&!op.equals("reject"))allow(l.test.confirmation().equals(confirmation));
        }
        if(op.equals("request")){
            // CTO requests are verified above and activated in this transaction.
            int root=d.path("root").asInt();
            var project=l.latest(root);
            var original=l.find("oss",root);
            int owner=original.has("creator")?original.get("creator").asInt():RAM.get(Teams.firstOwner(l,project));
            allow(!project.path("personal").asBoolean()&&(cto||Teams.owners(l,project).contains(TestRam.IDS.get(PEOPLE.indexOf(actor)))));
            String target=text(d,"target",64);
            check(strings(project.get("ids")).contains(target));
            for(var a:l.list(FAMILY))if(a.path("root").asInt()==root&&target.equals(a.get("target").asText())&&blocksChange(a))
                throw new Problem(409,"该成员已有角色或待审申请，请先撤销原角色");
            r=fresh(project.get("name").asText(),target,InstanceTags.value(project),actor);
            var tags=InstanceTags.approved(l,project);
            if(tags.size()>1)r.set("instanceTags",l.mapper.valueToTree(tags));
            r.put("root",root).put("owner",PEOPLE.get(owner)).put("purpose",text(d,"purpose",400));
            if(d.hasNonNull("until")&&!d.path("until").asText().isBlank()){
                long end=Delivery.stamp(text(d,"until",16));
                require(end>System.currentTimeMillis(),"角色截止时间须晚于当前时间");
                r.put("until",end);
            }
            r.set("permissions",d.path("permissions"));r.set("policy",policy(r));r.set("requested",r.get("permissions").deepCopy());
            if(cto){r.put("by",CTO);activate(r);}
        }else{
            allow(cto);
            r=l.find(FAMILY,d.path("id").asInt());
            current(live(r));
            if(op.equals("edit")){
                allow(l.live()&&!r.has("batch")&&r.has("root")&&"已生效".equals(r.path("status").asText()));
                current(strings(l.latest(r.get("root").asInt()).get("ids")).contains(r.get("target").asText()));
                l.test.verifyOperator();
                var check=audit(r);
                for(String key:List.of("accessMatches","roleBinding","userMatches","trustMatches","switchBound","switchMatches"))
                    require(check.path(key).asBoolean(),"角色绑定或策略已变化，请先核对");
                check(!strings(d.path("permissions")).isEmpty());
                r.set("permissions",d.get("permissions"));
                r.put("by",CTO).put("editRole",true);
                activate(r);
                r.remove("editRole");
            }else if(op.equals("revoke"))revoke(r);
            else if(op.equals("approve")||op.equals("reject")){
                review(r,d);
                return;
            }else{
                check(op.equals("retry")&&Set.of("待绑定账号","待连接").contains(r.get("status").asText()));
                if(r.has("root"))current(strings(l.latest(r.get("root").asInt()).get("ids")).contains(r.get("target").asText()));
                activate(r);
            }
        }
        save(r,actor,switch(op){
            case "request" -> cto?"直接创建":"申请创建";
            case "edit" -> "修改角色权限";
            case "retry" -> "重新下发";
            default -> "撤销角色";
        });
    }
    void review(ObjectNode r,ObjectNode d){
        String op=text(d,"operation",16);
        current("待审批".equals(r.path("status").asText()));
        if(op.equals("reject")){
            r.put("status","已驳回").put("note",text(d,"note",400)).put("by",CTO);
        }else{
            check(op.equals("approve"));
            current(!r.has("batch"));
            r.set("permissions",d.path("permissions"));r.put("by",CTO);
            if(r.has("root"))current(strings(l.latest(r.get("root").asInt()).get("ids")).contains(r.get("target").asText()));
            activate(r);
        }
        save(r,"cto",op.equals("approve")?"批准创建":"驳回");
    }
    boolean blocksChange(ObjectNode role){
        if(!live(role))return false;
        if(!expired(role)||role.has("batch"))return true;
        if(!role.has("arn"))return false;
        l.test.verifyOperator();
        var check=audit(role);
        for(String field:List.of("accessMatches","roleBinding","userMatches","trustMatches","switchBound","switchMatches"))
            require(check.path(field).asBoolean(),"已过期角色与云端记录不符，请先由 CTO 核对或撤销");
        String until=Instant.ofEpochMilli(role.get("until").asLong()).toString();
        for(var rule:role.at("/policy/Statement"))
            if("Allow".equals(rule.path("Effect").asText())&&!until.equals(rule.at("/Condition/DateLessThan/acs:CurrentTime").asText()))return true;
        return false;
    }
    void guard(int root,List<String> kept,String closing){
        for(var r:l.list(FAMILY)){
            String id=r.get("target").asText();
            if((id.equals(closing)||root>0&&root==r.path("root").asInt()&&!kept.contains(id))&&blocksChange(r))
                throw new Problem(409,"请先处理该成员的项目角色，再移除成员或注销账号");
        }
    }
    void delivery(ObjectNode b,String op,String actor,String proof,String confirm){
        String key=b.get("batch").asText();
        if(op.equals("delivery-approval")){
            if(l.test.enabled&&!l.live()){allow(l.test.confirmation().equals(confirm));l.recheck(actor,proof);}
            int index=PEOPLE.indexOf(LiveProjects.identity(b,"senderId",NAMES,"sender"));
            require(index>=0,"请选择拥有个人工作台身份的交付人员");
            String target=TestRam.IDS.get(index);
            var r=fresh(b.get("title").asText(),target,InstanceTags.delivery(key),actor);
            r.put("batch",key).put("by",LOGIN.get(actor)).put("until",b.at("/authorization/expiresAt").asLong());
            r.put("readSource",b.path("readSource").asText());
            if(b.has("ossAccess"))r.set("ossAccess",b.get("ossAccess"));
            if(PACKAGING.equals(r.path("ossAccess").asText()))
                r.put("cloudAccount",l.test.enabled&&l.test.operatorArn!=null?l.test.accountId():"0");
            r.set("permissions",l.mapper.valueToTree(TEMPLATE));
            if(l.live()){
                int root=b.get("groupRoot").asInt();
                current(strings(l.latest(root).get("ids")).contains(target));
                r.put("root",root).put("programId",r.get("id").asInt()+1);
                if(b.has("viewers"))r.set("viewers",b.get("viewers"));
                b.put("programId",r.get("programId").asInt());
            }
            activate(r);save(r,actor,"交付审批自动创建");
            if(l.live())require("已生效".equals(r.path("status").asText()),"交付项目未完成下发，请核对个人 RAM 和控制用户");
            b.put("roleId",r.get("id").asInt());
        }else if(b.has("roleId")){
            var r=l.find(FAMILY,b.get("roleId").asInt());
            if(!live(r)){
                if(op.equals("ak-extension-review")&&b.at("/authorization/expiresAt").asLong()!=r.path("until").asLong())
                    throw new Problem(409,"交付角色已撤销，不能延期");
                return;
            }
            if(op.equals("stop-delivery")||op.equals("completion")){
                revoke(r);save(r,actor,"交付结束撤销");
            }else if(op.equals("ak-extension-review")&&b.at("/authorization/expiresAt").asLong()!=r.get("until").asLong()){
                r.put("until",b.at("/authorization/expiresAt").asLong());
                if(r.has("arn")){
                    if(l.test.enabled){allow(l.test.confirmation().equals(confirm));l.recheck(actor,proof);}
                    r.put("renew",true).put("status","已批准");
                    r.set("policy",policy(r));l.test.apply(l,FAMILY,r);r.remove("renew");r.put("status","已生效");
                }
                save(r,actor,"交付授权延期");
            }
        }
    }
}

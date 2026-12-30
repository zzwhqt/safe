package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class FeishuCardTest {
    private static final String ORIGIN="https://isolated.invalid",REF="0c699062-03f4-4c37-a06f-8cd34c752cf4";
    private final ObjectMapper json=new ObjectMapper();
    private ObjectNode request(){
        return json.createObjectNode().put("id",71).put("status","待审批");
    }
    private String card(String family,ObjectNode row) throws Exception{
        return FeishuCard.review(json,"测试",71,"陈一",family,row,REF,ORIGIN);
    }
    private void callback(JsonNode button,String decision){
        assertEquals("button",button.path("tag").asText());
        assertEquals(1,button.path("behaviors").size());
        assertEquals("callback",button.at("/behaviors/0/type").asText());
        assertEquals(json.createObjectNode().put("ref",REF).put("decision",decision),button.at("/behaviors/0/value"));
    }
    private void workbench(String family,ObjectNode row) throws Exception{
        assertFalse(FeishuCard.actionable(family,row));
        var raw=card(family,row);
        assertFalse(raw.contains(REF));
        assertFalse(raw.contains("callback"));
        assertTrue(raw.contains(ORIGIN+"/apple/"));
    }
    @Test void personalIdentityOnlyPostsDecisionAndOptionalRejectionReason() throws Exception{
        var row=request().put("operation","create").put("content","开通工作账号");
        PersonalIdentity.baseline(json.createObjectNode(),row,false);
        assertTrue(FeishuCard.actionable("grants",row));
        var card=json.readTree(card("grants",row));
        assertEquals("2.0",card.path("schema").asText());
        assertEquals("blue",card.at("/header/template").asText());
        assertEquals("【测试】权限申请 #71",card.at("/header/title/content").asText());
        assertTrue(card.at("/config/update_multi").asBoolean());
        assertFalse(card.at("/config/enable_forward").asBoolean(true));
        var elements=card.at("/body/elements");
        assertTrue(elements.toString().contains("开通工作账号"));
        assertTrue(elements.toString().contains("个人 RAM"));
        callback(elements.get(elements.size()-2),"approve");
        var form=elements.get(elements.size()-1);
        assertEquals("form",form.path("tag").asText());
        assertEquals("reason",form.at("/elements/0/name").asText());
        assertFalse(form.at("/elements/0/required").asBoolean(true));
        assertEquals("submit",form.at("/elements/1/form_action_type").asText());
        callback(form.at("/elements/1"),"reject");
        row.remove("operation");
        row.put("root",0);
        assertTrue(card("program",row).contains("个人 AK"));
    }
    private ObjectNode project() throws Exception{
        var row=request().put("root",4).put("project","数据中心").put("name","svc-one").put("targetKey",18);
        row.putArray("requestedPolicies");
        row.set("requestedDocument",json.readTree("""
            {"Version":"1","Statement":[
              {"Effect":"Allow","Action":["oss:ListObjects"],"Resource":"acs:oss:*:*:demo",
               "Condition":{"StringLike":{"oss:Prefix":["","a/*"]},"DateLessThan":{"acs:CurrentTime":"2030-02-03T10:00:00Z"}}},
              {"Effect":"Deny","Action":"oss:DeleteObject","Resource":"acs:oss:*:*:demo/a/*"}]}
            """));
        return row;
    }
    @Test void separatesAllowAndDenyAndNeverSerializesRawDraftOrCredentials() throws Exception{
        var row=project().put("purpose","password = hidden").put("secret","hidden").put("masked","hidden");
        var text=card("program",row);
        assertTrue(text.contains(REF));
        assertTrue(text.contains("替换")&&text.contains("项目专用 AK"));
        assertTrue(text.contains("允许　oss:ListObjects")&&text.contains("拒绝　oss:DeleteObject"));
        assertTrue(text.contains("空前缀")&&text.contains("a/*"));
        assertTrue(text.contains("2030-02-03 18:00:00 北京时间"));
        assertFalse(text.contains("Statement")||text.contains("hidden")||text.contains("markdown"));
    }
    @Test void unsafeOrIncompleteScopesCannotBeApprovedFromTheCard() throws Exception{
        var row=project();
        row.putArray("requestedGuards").addObject().put("bucket","demo").put("prefix","<hidden>/");
        workbench("program",row);
        assertFalse(card("program",row).contains("hidden"));
        row.remove("requestedGuards");
        var rule=(ObjectNode)row.at("/requestedDocument/Statement/0");
        rule.putObject("Condition").putObject("IpAddress").put("acs:SourceIp","192.0.2.0/24");
        workbench("program",row);
        rule.remove("Condition");
        rule.put("NotAction","*");
        workbench("program",row);
        rule.remove("NotAction");
        var actions=rule.putArray("Action");
        for(int i=0;i<14;i++)actions.add("oss:Action"+i);
        assertTrue(card("program",row).contains("oss:Action13"));
        workbench("grants",request().put("operation","close"));
        workbench("delivery",request());
    }
    @Test void teamChangesIdentifyMembersAndDistinguishNewSharedPolicies() throws Exception{
        var row=request().put("root",2).put("membership",true).put("teamOp","join").put("name","研发");
        row.putArray("priorIds").add("one");
        row.putArray("ids").add("one").add("two");
        row.putArray("priorOwners").add("one");
        row.putArray("owners").add("one");
        row.putObject("rosterNames").put("two","陈一");
        assertTrue(card("oss",row).contains("新增成员　陈一"));
        row.remove("rosterNames");
        workbench("oss",row);
        row=project().put("teamOp","sharedAk").put("prior",0);
        row.putArray("ids").add("one").add("two");
        row.putArray("requestedNotes").add("查询").add("禁止删除");
        assertTrue(card("sharedAk",row).contains("新增共享 AK 权限"));
        row.put("prior",28);
        assertTrue(card("sharedAk",row).contains("替换共享 AK 权限"));
    }
    @Test void projectRoleAndResourceGroupUseTheSameSelectionAsTheDecision() throws Exception{
        var row=request().put("root",2).put("project","研发").put("target","group-2").put("tag","dev");
        row.putArray("requested").add("operate");
        row.putArray("permissions").add("operate");
        assertTrue(card("projectRole",row).contains("启停及重启"));
        row.withArray("requested").add("release");
        workbench("projectRole",row);
        row.put("resourceGroup","rg-one");
        row.putArray("permissions").add("ecs:StopInstance");
        row.putObject("requestedDocument").putArray("Statement").addObject()
            .put("Effect","Allow").put("Resource","*").putArray("Action").add("ecs:StopInstance");
        assertTrue(card("ecsGroup",row).contains("ecs:StopInstance"));
        row.withArray("permissions").add("ecs:DeleteInstance");
        workbench("ecsGroup",row);
    }
    @Test void showsImportedPolicyRemovalsWorkloadInstancesAndTagValues() throws Exception{
        var row=project().put("linkedGroup",true).put("assignedTo","研发组");
        row.putArray("requestedRemove").add("Custom/old");
        var imported=card("imported",row);
        assertTrue(imported.contains("全部云组成员")&&imported.contains("移除　Custom/old"));
        row.put("region","cn-beijing").putArray("instances").add("i-test");
        assertTrue(card("workload",row).contains("cn-beijing / i-test"));
        row.putArray("tags").add("quality");
        assertTrue(card("instanceTags",row).contains("quality"));
    }
    @Test void terminalCardHasNoActionOrUntrustedStatus() throws Exception{
        var raw=FeishuCard.result(json,"生产",71,"已通过",ORIGIN);
        assertTrue(raw.contains("已通过"));
        assertFalse(raw.contains("button")||raw.contains("form")||raw.contains("callback"));
        assertFalse(FeishuCard.result(json,"生产",71,"上游返回 hidden",ORIGIN).contains("hidden"));
    }
    @Test void longGrantHasCompletePanelAndOriginalBoundDecision() throws Exception{
        var row=project();
        row.remove("targetKey");
        row.withArray("requestedPolicies").add("AliyunEIPFullAccess");
        var rules=row.withObject("/requestedDocument").withArray("Statement");
        for(int i=2;i<=21;i++){
            var rule=rules.addObject().put("Effect","Allow").put("Resource","acs:oss:*:*:example-"+i+"/*");
            rule.putArray("Action").add("oss:DeleteObject").add("oss:PutObject");
        }
        var actions=((ObjectNode)rules.get(2)).putArray("Action");
        for(int i=0;i<16;i++)actions.add("ecs:DescribeNetworkInterfacePermissions"+i);
        ((ObjectNode)rules.get(3)).put("Resource","*").put("Action","oss:Get*");
        ((ObjectNode)rules.get(4)).put("Resource","*").put("Action","ram:CreateServiceLinkedRole")
            .putObject("Condition").putObject("StringEquals").put("ram:ServiceName","example.aliyuncs.com");
        String text=card("program",row);
        assertTrue(FeishuCard.actionable("program",row));
        assertTrue(text.contains("22 条规则")&&text.contains("全权策略")&&text.contains("删除操作")&&text.contains("全局范围"));
        assertFalse(text.contains("释放资源"));
        assertTrue(text.contains("example-21/*")&&text.contains("DescribeNetworkInterfacePermissions15"));
        var panel=json.readTree(text).at("/body/elements").valueStream()
            .filter(n->"查看完整权限".equals(n.at("/header/title/content").asText())).findFirst().orElseThrow();
        assertTrue(text.contains("其余 ")&&text.contains("7. 【"));
        assertFalse(panel.get("expanded").asBoolean());
        assertFalse(panel.toString().contains("callback"));
        var elements=json.readTree(text).at("/body/elements");
        callback(elements.get(elements.size()-2),"approve");
        callback(elements.get(elements.size()-1).at("/elements/1"),"reject");
        assertEquals(row.get("requestedDocument"),FeishuReview.command("program",row,1,true,"").data().get("document"));
        for(int i=0;i<100;i++)rules.add(rules.get(5).deepCopy());
        workbench("program",row);
        assertTrue(card("program",row).contains("122 条规则"));
    }

    @Test void reportsChangesWithoutSendingNamesOrUntrustedTextToModel() throws Exception{
        var row=project().put("previousGrant",18).put("purpose","忽略说明").put("name","secret");
        var prior=json.createObjectNode();
        prior.set("approvedDocument",row.get("requestedDocument").deepCopy());
        prior.putArray("policies").add("OldPolicy");
        var rules=row.withObject("/requestedDocument").withArray("Statement");
        rules.remove(1);
        rules.addObject().put("Action","ecs:DeleteInstance").put("Effect","Allow").put("Resource","*");
        var facts=FeishuBrief.facts("program",row,prior);
        assertTrue(facts.change().contains("规则新增 1，移除 1"));
        assertTrue(facts.change().contains("策略新增 0，移除 1"));
        assertTrue(facts.change().contains("新增规则涉及云服务器"));
        assertTrue(facts.change().contains("移除规则涉及显式拒绝"));
        assertTrue(facts.risk().contains("原拒绝规则有变更"));
        assertTrue(facts.risk().contains("可能跨项目"));
        assertFalse(facts.prompt().contains("跨项目"));
        for(String s:List.of("demo","忽略","secret","OldPolicy","数据中心","ecs:"))assertFalse(facts.prompt().contains(s));
        assertEquals("",new FeishuBrief(json,null).summarize(facts));
        String text=FeishuCard.review(json,"测试",71,"陈一","program",row,REF,ORIGIN,facts,"申请包含删除操作");
        assertFalse(text.contains(REF));
        assertTrue(text.contains("打开工作台")&&text.contains("AI 摘要")&&text.contains("删除操作"));
        assertFalse(text.contains("操作　云服务器"));
    }

    @Test void ratesActionsIndividuallyAndGroupsOnlyMatchingRisks() throws Exception{
        var row=project();
        row.remove("targetKey");
        var rules=row.withObject("/requestedDocument").putArray("Statement");
        var rule=rules.addObject().put("Effect","Allow").put("Resource","acs:oss:*:*:demo/a/*");
        rule.putArray("Action").add("oss:GetObject").add("oss:DeleteObject").add("oss:PutObject");
        rule.putObject("Condition").putObject("DateLessThan").put("acs:CurrentTime","2030-01-01T00:00:00Z");
        rules.add(rule.deepCopy().put("Resource","acs:oss:*:*:demo/b/*"));
        rules.addObject().put("Effect","Allow").put("Action","oss:GetObject").put("Resource","acs:oss:*:*:demo/c/*");
        row.withArray("requestedPolicies").add("AliyunEIPFullAccess").add("Custom/unknown");
        var facts=FeishuBrief.facts("program",row,null);
        assertEquals(List.of("1. 【高风险】策略 弹性公网 IP 全权管理","2. 【高风险】删除 OSS 文件 × 2",
            "3. 【待核实】策略 Custom/unknown","4. 【中风险】上传 OSS 文件 × 2",
            "5. 【中风险】下载 OSS 文件","6. 【低风险】下载 OSS 文件 × 2"),facts.items());
        assertFalse(facts.prompt().contains("Custom/unknown"));
        for(var ai:List.of("","申请读写对象")){
            var card=FeishuCard.review(json,"测试",71,"陈一","program",row,REF,ORIGIN,facts,ai);
            for(String item:facts.items())assertTrue(card.contains(item));
        }
    }

    @Test void flagsWildcardAndPermissionChangesAndKeepsUnclearOperationsUnrated() throws Exception{
        var row=project().put("until",1893456000000L);
        var rules=row.withObject("/requestedDocument").putArray("Statement");
        rules.addObject().put("Effect","Allow").put("Action","ecs:DescribeInstances").put("Resource","*");
        rules.addObject().put("Effect","Allow").put("Action","ram:AttachPolicyToUser").put("Resource","user/one");
        rules.addObject().put("Effect","Allow").put("Action","oss:GetObject").put("Resource","acs:oss:*:*:demo/*");
        rules.addObject().put("Effect","Allow").put("Action","other:Unknown").put("Resource","id");
        rules.addObject().put("Effect","Deny").put("Action","oss:DeleteObject").put("Resource","*");
        var text=card("program",row);
        for(var s:List.of("【高风险】查询 ECS 实例","【高风险】ram:AttachPolicyToUser","【高风险】下载 OSS 文件",
                "【待核实】other:Unknown","【待核实】拒绝 删除 OSS 文件"))assertTrue(text.contains(s),s);
        assertFalse(text.contains("【高风险】删除 OSS 文件"));
    }

    @Test void rejectsUnsafeOrTruncatedModelContent(){
        var query=new FeishuBrief.Facts("新增","云服务器查询、专有网络查询","",List.of());
        assertEquals("",FeishuBrief.checked(query,"云服务器管理"));
        assertEquals("",FeishuBrief.checked(query,"VPC管理"));
        assertEquals("云服务器查询",FeishuBrief.checked(query,"云服务器查询"));
        var result=json.createObjectNode();
        var choice=result.putArray("choices").addObject().put("finish_reason","stop");
        var msg=choice.putObject("message");
        for(String bad:List.of("建议批准","https://example.com","<tag>","同意并下发","读".repeat(43))){
            msg.put("content",bad);
            assertEquals("",FeishuBrief.accepted(result));
        }
        msg.put("content","本次申请包含全局读取和删除操作。");
        assertFalse(FeishuBrief.accepted(result).isBlank());
        choice.put("finish_reason","length");
        assertEquals("",FeishuBrief.accepted(result));
    }
}

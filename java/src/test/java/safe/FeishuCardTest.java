package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;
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
        workbench("program",row);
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
}

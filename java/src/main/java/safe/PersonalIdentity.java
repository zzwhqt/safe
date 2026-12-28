package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import static safe.Ledger.*;
import static safe.TestRam.require;

final class PersonalIdentity {
    static String member(Ledger l,ObjectNode data){
        String login=text(data,"member",100);
        require(Teams.directory(l).stream().anyMatch(m->m.supported()&&m.login().equals(login)),"请选择已启用的工作台成员");
        return login;
    }
    static void protect(ObjectNode data){
        var statements=data.at("/document/Statement");
        check(statements.isArray());
        var deny=data.objectNode().put("Effect","Deny").put("Resource","*");
        deny.putArray("Action").add("ram:CreateAccessKey").add("ram:CreateLoginProfile").add("ram:UpdateLoginProfile");
        for(var rule:statements)if(rule.path("Action").isArray()&&rule.size()==3&&"Deny".equals(rule.path("Effect").asText())
            &&"*".equals(rule.path("Resource").asText())&&new java.util.HashSet<>(strings(rule.get("Action"))).equals(
            java.util.Set.of("ram:CreateAccessKey","ram:CreateLoginProfile","ram:UpdateLoginProfile")))return;
        ((com.fasterxml.jackson.databind.node.ArrayNode)statements).add(deny);
    }
    static void baseline(ObjectNode data,ObjectNode row,boolean approval){
        require(!data.has("document")&&data.path("requestedPolicies").isEmpty()&&data.path("policies").isEmpty()
            &&data.path("guards").isEmpty(),"个人身份仅允许基础配置，业务授权请通过所属组申请");
        if(approval)require(row.path("basic").asBoolean(),"旧版个人授权申请请驳回后重新申请");
        row.put("basic",true);
        var doc=row.putObject(approval?"approvedDocument":"requestedDocument").put("Version","1");
        var deny=doc.putArray("Statement").addObject().put("Effect","Deny").put("Resource","*");
        deny.putArray("Action").add("ram:CreateAccessKey").add("ram:CreateLoginProfile").add("ram:UpdateLoginProfile");
    }
}

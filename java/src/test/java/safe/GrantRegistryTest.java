package safe;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class GrantRegistryTest {
    final ObjectMapper json=new ObjectMapper();
    ObjectNode policy(String status){
        var p=json.createObjectNode().put("status",status).put("key","Custom/one").put("version","v1");
        p.putObject("document").put("Version","1").putArray("Statement").addObject()
            .put("Effect","Allow").put("Action","oss:GetObject").put("Resource","*");
        return p;
    }
    ObjectNode report(){
        var data=json.createObjectNode();
        var sources=data.putArray("sources");
        data.putArray("warnings");
        sources.addObject().put("group","").put("membership","normal").put("complete",true)
            .putArray("policies").add(policy("extra"));
        sources.addObject().put("group","dev").put("membership","extra").put("complete",true)
            .putArray("policies").add(policy("extra"));
        return data;
    }
    @Test void identitySourceAndDocumentAreBoundToThePreview()throws Exception{
        try(var ds=new SingleConnectionDataSource("jdbc:sqlite::memory:",true)){
            var db=new JdbcTemplate(ds);
            db.execute("create table java_events(seq integer primary key, actor text,action text,target text,at text,snapshot text)");
            var ram=new TestRam(json,false,".",0,false);
            ram.pin="test";
            var l=new Ledger(db,json,null,null,ram);
            var groups=Map.of("dev","33");
            var registry=new GrantRegistry(l,"program-10","101","member","ram");
            var data=report();
            registry.reconcile(data,groups,true);
            var stamp=data.at("/registration/stamp");
            assertTrue(stamp.isTextual());
            assertEquals(2,data.at("/registration/sources").size());
            for(String uid:List.of("101","102")){
                var check=report();
                new GrantRegistry(l,"program-10",uid,"member","ram").reconcile(check,groups,true);
                assertEquals(uid.equals("101"),stamp.equals(check.at("/registration/stamp")));
            }
            var changed=report();
            ((ObjectNode)changed.at("/sources/0/policies/0")).put("version","v2");
            new GrantRegistry(l,"program-10","101","member","ram").reconcile(changed,groups,true);
            assertNotEquals(stamp,changed.at("/registration/stamp"));
            registry.save();
            assertEquals(1,db.queryForObject("select count(*) from java_events where actor='cto' and action='registerGrants'",Integer.class));
            var next=report();
            var saved=new GrantRegistry(l,"program-10","101","member","ram");
            saved.reconcile(next,groups,true);
            assertFalse(next.has("registration"));
            assertEquals("registered",next.at("/sources/0/policies/0/status").asText());
            assertEquals("registered",next.at("/sources/1/membership").asText());
            assertEquals("registered",next.at("/sources/1/policies/0/status").asText());
            var user=json.createObjectNode().put("owner","a").put("usage","memberRam");
            assertEquals(List.of("个人账号直授"),AccountAlerts.finding(user,"",next,List.of(),"").reasons());
            var drift=report();
            ((ObjectNode)drift.at("/sources/0/policies/0/document/Statement/0")).put("Action","oss:DeleteObject");
            ((ArrayNode)drift.at("/sources/1/policies")).removeAll();
            saved.reconcile(drift,groups,true);
            assertFalse(drift.has("registration"));
            assertEquals("changed",drift.at("/sources/0/policies/0/status").asText());
            assertEquals("missing",drift.at("/sources/1/policies/0/status").asText());
            var other=report();
            new GrantRegistry(l,"program-10","101","member","ram").reconcile(other,Map.of("dev","34"),true);
            assertEquals("extra",other.at("/sources/1/membership").asText());
            var partial=report();
            partial.withArray("warnings").add("分页中断");
            new GrantRegistry(l,"program-11","102","other","ram").reconcile(partial,groups,true);
            assertFalse(partial.has("registration"));
            var employee=report();
            new GrantRegistry(l,"program-11","102","other","ram").reconcile(employee,groups,false);
            assertFalse(employee.has("registration"));
            var resources=new ArrayList<>(List.of(policy("extra").put("resourceGroup","rg-1")));
            var rg=new GrantRegistry(l,"program-10","101","member","resource");
            var view=json.createObjectNode();
            rg.resources(resources,view,true);
            assertTrue(view.has("registration"));
            rg.save();
            new GrantRegistry(l,"program-10","101","member","resource").resources(resources,json.createObjectNode(),true);
            assertEquals("registered",resources.getFirst().path("status").asText());
        }
    }
    @Test void commandReadsOnlyTheSelectedIdentityAndRejectsStaleOrDuplicatePreviews()throws Exception{
        try(var ds=new SingleConnectionDataSource("jdbc:sqlite::memory:",true)){
            var db=new JdbcTemplate(ds);
            db.execute("create table java_events(seq integer primary key, actor text,action text,target text,at text,snapshot text)");
            var ram=new TestRam(json,false,".",0,false){
                String version="v1";
                @Override void verifyOperator(){}
                @Override Map<String,ObjectNode> targets(JdbcTemplate db){
                    var target=json.createObjectNode().put("created",true).put("uid","101").put("name","safe-member-ram-test");
                    target.putArray("policies");
                    return Map.of("ram-lin-xiao",target);
                }
                @Override JsonNode call(Op op,String... args){
                    var r=json.createObjectNode();
                    switch(op){
                        case GetUser -> r.putObject("User").put("UserId","101");
                        case ListPoliciesForUser -> r.putObject("Policies").putArray("Policy").addObject()
                            .put("PolicyType","Custom").put("PolicyName","one");
                        case ListGroupsForUser -> r.putObject("Groups").putArray("Group");
                        case ListAccessKeys -> r.putObject("AccessKeys").putArray("AccessKey");
                        case GetPolicy -> r.putObject("Policy").put("DefaultVersion",version);
                        case GetPolicyVersion -> r.putObject("PolicyVersion").set("PolicyDocument",GrantRegistryTest.this.policy("extra").get("document"));
                        default -> fail("unexpected cloud call: "+op);
                    }
                    return r;
                }
            };
            ram.pin="fixture";
            var l=new Ledger(db,json,null,null,ram){
                boolean live(){return true;}
                List<ObjectNode> list(String family){return List.of();}
                synchronized void recheck(String actor,String proof){assertEquals("fixture",proof);}
            };
            var input=json.createObjectNode().put("account","ram-lin-xiao").put("scope","ram");
            var first=new RamAudit(l).read("cto","ram-lin-xiao");
            input.put("stamp",first.at("/registration/stamp").asText());
            ram.version="v2";
            assertThrows(Ledger.Problem.class,()->GrantRegistry.register(l,"cto",input,"fixture"));
            assertEquals(0,l.version());
            ram.version="v1";
            var tx=new org.springframework.transaction.support.TransactionTemplate(
                new org.springframework.jdbc.datasource.DataSourceTransactionManager(ds));
            l.accountAlerts.stop();
            tx.executeWithoutResult(status->GrantRegistry.register(l,"cto",input,"fixture"));
            assertEquals(1,l.version());
            assertThrows(Ledger.Problem.class,()->GrantRegistry.register(l,"cto",input,"fixture"));
            assertEquals("registered",new RamAudit(l).read("cto","ram-lin-xiao").at("/sources/0/policies/0/status").asText());
        }
    }
    @Test void rejectUnverifiedOrInjectedGrant(){
        var ledger=new Ledger(null,json,null,null,null){
            boolean live(){return true;}
            synchronized void recheck(String actor,String proof){throw new Ledger.Problem(403,"验证失败");}
        };
        var data=json.createObjectNode().put("account","program-1").put("scope","ram").put("stamp","s");
        assertThrows(Ledger.Problem.class,()->GrantRegistry.register(ledger,"developer",data,null));
        assertThrows(Ledger.Problem.class,()->GrantRegistry.register(ledger,"cto",data,"invalid"));
        data.set("document",policy("extra"));
        assertThrows(Ledger.Problem.class,()->GrantRegistry.register(ledger,"cto",data,null));
    }
    @Test void neverReleaseDeniesOrPartiallyCoveredRules(){
        var doc=policy("extra").get("document");
        var different=doc.deepCopy();
        ((ObjectNode)different.at("/Statement/0")).putObject("Condition").put("Bool","true");
        assertThrows(Ledger.Problem.class,()->GrantRegistry.requireCovered(different,doc));
        ((ObjectNode)doc.at("/Statement/0")).put("Effect","Deny");
        assertThrows(Ledger.Problem.class,()->GrantRegistry.requireCovered(doc,doc));
    }
    @Test void releaseOnlyTheRegisteredSystemPolicyAfterGroupVerification()throws Exception{
        try(var ds=new SingleConnectionDataSource("jdbc:sqlite::memory:",true)){
            String id="ram-lin-xiao",name="safe-member-ram-test";
            var db=new JdbcTemplate(ds){
                @Override public <T> List<T> queryForList(String sql,Class<T> type,Object... args){
                    assertTrue(sql.contains("principal_bindings"));
                    return List.of(type.cast(id));
                }
            };
            db.execute("create table java_events(seq integer primary key, actor text,action text,target text,at text,snapshot text)");
            var doc=policy("extra").get("document");
            ((ObjectNode)doc.at("/Statement/0")).put("Action","ecs:DescribeInstances");
            var deny=doc.deepCopy();
            ((ObjectNode)deny.at("/Statement/0")).put("Effect","Deny").put("Action","ram:CreateAccessKey");
            var team=json.createObjectNode().put("id",3).put("root",2).put("cloudTarget","dev").put("name","dev")
                .put("status","已批准").put("cloudPolicy","team");
            team.putArray("ids").add(id);
            team.set("approvedDocument",doc);
            var ram=new TestRam(json,false,".",0,false){
                int writes;
                boolean member=true;
                @Override void verifyOperator(){}
                @Override Map<String,ObjectNode> targets(JdbcTemplate db){
                    var t=json.createObjectNode().put("created",true).put("uid","101").put("name",name);
                    t.putArray("policies");
                    return Map.of(id,t);
                }
                @Override void write(Op op,String... args){
                    assertEquals(Op.DetachPolicyFromUser,op);
                    assertArrayEquals(new String[]{"UserName",name,"PolicyType","System","PolicyName","Read"},args);
                    writes++;
                }
                @Override JsonNode call(Op op,String... args){
                    var r=json.createObjectNode();
                    switch(op){
                        case GetUser -> r.putObject("User").put("UserId","101").put("UserName",name);
                        case ListPoliciesForUser -> {
                            var policies=r.putObject("Policies").putArray("Policy");
                            policies.addObject().put("PolicyType","Custom").put("PolicyName","guard");
                            if(writes==0)policies.addObject().put("PolicyType","System").put("PolicyName","Read");
                        }
                        case ListGroupsForUser -> {
                            var groups=r.putObject("Groups").putArray("Group");
                            if(member)groups.addObject().put("GroupName","dev").put("GroupId","33");
                        }
                        case ListPoliciesForGroup -> r.putObject("Policies").putArray("Policy").addObject()
                            .put("PolicyType","Custom").put("PolicyName","team");
                        case ListAccessKeys -> r.putObject("AccessKeys").putArray("AccessKey");
                        case GetPolicy -> r.putObject("Policy").put("DefaultVersion","v1");
                        case GetPolicyVersion -> r.putObject("PolicyVersion").set("PolicyDocument",args[3].equals("guard")?deny:doc);
                        default -> fail("unexpected cloud call: "+op);
                    }
                    return r;
                }
            };
            ram.pin="fixture";
            var l=new Ledger(db,json,null,null,ram){
                List<ObjectNode> list(String family){return family.equals("oss")?List.of(team):List.of();}
            };
            var event=json.createObjectNode().put("account",id).put("name",name).put("key","System/Read")
                .put("version","v1").put("root",2).put("base",3);
            assertThrows(Ledger.Problem.class,()->GrantRegistry.applyInheritance(l,event));
            var audit=new RamAudit(l);
            audit.read("cto",id);
            audit.registry.save();
            ram.member=false;
            assertThrows(Ledger.Problem.class,()->GrantRegistry.applyInheritance(l,event));
            ram.member=true;
            assertThrows(Ledger.Problem.class,()->GrantRegistry.applyInheritance(l,event.deepCopy().put("version","v2")));
            assertEquals(0,ram.writes);
            GrantRegistry.applyInheritance(l,event);
            assertEquals(1,ram.writes);
            db.update("insert into java_events(actor,action,target,snapshot) values('cto',?,?,?)",
                GrantRegistry.INHERIT,event.path("registryTarget").asText(),event.toString());
            var result=new RamAudit(l).read("cto",id);
            assertEquals(1,result.at("/sources/0/policies").size());
            assertEquals("registered",result.at("/sources/0/policies/0/status").asText());
            assertEquals("normal",result.at("/sources/1/policies/0/status").asText());
        }
    }
}

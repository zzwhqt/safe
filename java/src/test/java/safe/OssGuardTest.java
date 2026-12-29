package safe;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import static safe.OssGuard.*;
import static org.junit.jupiter.api.Assertions.*;
class OssGuardTest {
    final ObjectMapper json=new ObjectMapper();
    final Scope s=new Scope("example-bucket","images/","cn-hangzhou");
    final String uid="123456789012345678";
    @Test void ossSessionTokenIsSentAndSignedForReadsAndWrites()throws Exception{
        var time=java.time.Instant.parse("2026-01-02T03:04:05Z");
        var first=TestRam.Session.temporary("fixture","sample","session-one");
        var next=TestRam.Session.temporary("fixture","sample","session-two");
        for(byte[] body:new byte[][]{null,"<OverwriteConfiguration/>".getBytes()}){
            var request=Cloud.signedRequest(s,"overwriteConfig",body,first,time);
            var refreshed=Cloud.signedRequest(s,"overwriteConfig",body,next,time);
            assertEquals(body==null?"GET":"PUT",request.method());
            assertEquals("session-one",request.headers().firstValue("x-oss-security-token").orElseThrow());
            assertFalse(request.uri().toString().contains("session-one"));
            var signature=request.headers().firstValue("Authorization").orElseThrow();
            assertFalse(signature.contains("session-one"));
            assertNotEquals(signature,refreshed.headers().firstValue("Authorization").orElseThrow());
        }
    }
    @Test void onlyMissingOverwriteRulesAreEmpty()throws Exception{
        for(String code:java.util.List.of("NoSuchBucketOverwriteConfig","NoSuchOverwriteConfiguration")){
            byte[] error=("<Error><Code>"+code+"</Code></Error>").getBytes();
            assertTrue(missingRules(404,"GET","overwriteConfig",error));
            assertFalse(missingRules(404,"PUT","overwriteConfig",error));
            assertFalse(missingRules(403,"GET","overwriteConfig",error));
            assertFalse(missingRules(404,"GET","versioning",error));
        }
        assertFalse(missingRules(404,"GET","overwriteConfig","<Error><Code>NoSuchBucket</Code></Error>".getBytes()));
    }
    @Test void lookupOnlyAcceptsExactBucketAndValidLocation()throws Exception{
        var d=parse("<ListAllMyBucketsResult><Buckets><Bucket><Name>example-video</Name><Location>oss-cn-beijing</Location></Bucket></Buckets></ListAllMyBucketsResult>".getBytes());
        assertEquals("cn-beijing",region(d,"example-video"));
        assertThrows(Ledger.Problem.class,()->region(d,"example"));
        d.getElementsByTagName("Location").item(0).setTextContent("");
        assertThrows(Ledger.Problem.class,()->region(d,"example-video"));
        assertThrows(Ledger.Problem.class,()->lookup(null,"a&bad"));
    }
    static class Mock implements Store{
        Document data;
        int writes;
        boolean versioned,ignore;
        Mock()throws Exception{data=parse("<OverwriteConfiguration><Rule><ID>old</ID><Action>forbid</Action><Prefix>old/</Prefix></Rule></OverwriteConfiguration>".getBytes());}
        public Document get(Scope s,String q)throws Exception{
            if(q.equals("versioning"))return parse((versioned?"<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>":"<VersioningConfiguration/>").getBytes());
            return (Document)data.cloneNode(true);
        }
        public void put(Scope s,Document d){writes++;if(!ignore)data=d;}
    }
    @Test void preservesRulesAndScopesByUser()throws Exception{
        Mock m=new Mock();ensure(m,s,uid);ensure(m,s,uid);
        assertEquals(1,m.writes);assertEquals(2,rules(m.data).size());
        assertTrue(rules(m.data).containsKey("old"));
        assertTrue(rules(m.data).containsValue(java.util.List.of("forbid","images/","",uid)));
    }
    @Test void protectsBothDeliveryIdentities()throws Exception{
        Mock m=new Mock();
        String role="arn:sts::1234567890123456:assumed-role/safe-delivery-req-99-abcdef12/*";
        ensure(m,s,role);ensure(m,s,uid);ensure(m,s,role);
        assertEquals(2,m.writes);
        assertTrue(rules(m.data).containsValue(java.util.List.of("forbid","images/","",role)));
        assertThrows(Ledger.Problem.class,()->ensure(m,s,"*"));
    }
    @Test void requiresMatchingUpload()throws Exception{
        var guards=json.readTree("""
            [{"bucket":"example-bucket","region":"cn-hangzhou","prefix":"images/"}]
            """);
        var doc=json.readTree("""
            {"Version":"1","Statement":[{"Effect":"Allow","Action":["oss:PutObject"],"Resource":"acs:oss:*:*:example-bucket/images/*"}]}
            """);
        assertEquals(java.util.List.of(s),scopes(guards,doc));
        assertThrows(Ledger.Problem.class,()->scopes(guards,json.createObjectNode()));
    }
    @Test void wholeBucketGuardAllowsDeletesAndManagementOnOtherBuckets()throws Exception{
        var protectedBucket=new Scope("example-v3","","cn-hangzhou");
        var guards=json.valueToTree(List.of(protectedBucket));
        var doc=json.readTree("""
            {"Version":"1","Statement":[
              {"Effect":"Allow","Action":["oss:Get*","oss:List*"],"Resource":"*"},
              {"Effect":"Allow","Action":["oss:PutObject","oss:DeleteObject"],"Resource":["acs:oss:*:*:example-tasks/*","acs:oss:*:*:example-deliver/*"]},
              {"Effect":"Allow","Action":"oss:PutBucketPolicy","Resource":"acs:oss:*:*:example-tasks"},
              {"Effect":"Allow","Action":"ecs:*","Resource":"*"},
              {"Effect":"Allow","Action":"oss:PutObject","Resource":["acs:oss:*:*:example-extra/*","acs:oss:*:*:example-v3/*"]}
            ]}
            """);
        assertEquals(List.of(protectedBucket),scopes(guards,doc));
        var other=json.valueToTree(List.of(new Scope("example-v4","","cn-hangzhou")));
        assertThrows(Ledger.Problem.class,()->scopes(other,doc));
    }
    @Test void checksEveryResourceAgainstProtectedDirectory(){
        var guards=json.valueToTree(List.of(s));
        var doc=json.createObjectNode().put("Version","1");
        var rules=doc.putArray("Statement");
        String bucket="acs:oss:*:*:example-bucket";
        rules.addObject().put("Effect","Allow").put("Action","oss:PutObject").put("Resource",bucket+"/images/*");
        var rule=rules.addObject().put("Effect","Allow").put("Action","oss:DeleteObject");
        var resources=rule.putArray("Resource").add(bucket+"/images-old/*").add("acs:oss:*:*:*/video/*");
        assertEquals(List.of(s),scopes(guards,doc));
        for(String conflict:List.of("*",bucket+"/*",bucket+"/images/*",bucket+"/images/raw/*",
                bucket+"/images/file.png","acs:oss:*:*:*/images/*","acs:oss:*:*:example-*/im?ges/*")){
            resources.remove(1);
            resources.add(conflict);
            var problem=assertThrows(Ledger.Problem.class,()->scopes(guards,doc),conflict);
            assertTrue(problem.getMessage().contains("oss://example-bucket/images/"));
            assertTrue(problem.getMessage().contains("oss:DeleteObject"));
        }
        for(String action:List.of("oss:DeleteObjectVersion","oss:Del*","oss:Put*","oss:*","ram:*","*")){
            rule.put("Action",action);
            assertThrows(Ledger.Problem.class,()->scopes(guards,doc),action);
        }
        rule.put("Action","oss:PutBucketOverwriteConfig").put("Resource",bucket);
        assertThrows(Ledger.Problem.class,()->scopes(guards,doc));
        rule.put("Effect","Deny");
        assertEquals(List.of(s),scopes(guards,doc));
    }
    @Test void refusesVersioningAndFailedReadback()throws Exception{
        Mock m=new Mock();m.versioned=true;
        assertThrows(Ledger.Problem.class,()->ensure(m,s,uid));assertEquals(0,m.writes);
        m.versioned=false;m.ignore=true;
        assertThrows(Ledger.Problem.class,()->ensure(m,s,uid));
    }
}

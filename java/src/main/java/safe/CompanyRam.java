package safe;

import com.fasterxml.jackson.databind.*;
import java.util.Set;
import static safe.TestRam.require;

/** Separate key, read operations only. No access to the test account's write executor. */
final class CompanyRam {
    private static final Set<TestRam.Op> READ=Set.of(TestRam.Op.GetCallerIdentity,TestRam.Op.ListUsers,
        TestRam.Op.GetUser,TestRam.Op.ListAccessKeys,TestRam.Op.ListGroupsForUser,TestRam.Op.ListPoliciesForUser,
        TestRam.Op.ListPoliciesForGroup,TestRam.Op.GetPolicy,TestRam.Op.GetPolicyVersion);
    private final RamReader reader;
    private final String[] credential;
    private final String testPin;
    private volatile String pin;
    private String operator;

    CompanyRam(ObjectMapper mapper,String testPin,String input){
        this.testPin=testPin;
        reader=new RamReader(mapper,false);
        credential=input==null?new String[0]:input.strip().split(":",2);
        require(credential.length==2&&credential[0].matches("[A-Za-z0-9]{12,64}")&&!credential[1].isBlank(),
            "公司凭证格式不完整");
    }
    JsonNode call(TestRam.Op op,String... args){
        require(READ.contains(op),"公司连接只支持读取");
        try{
            var response=reader.read(credential,RamReader.Read.valueOf(op.name()),args);
            require(response!=null&&response.hasNonNull("RequestId")&&!response.has("Code"),"云端回执不完整");
            return response;
        }catch(Exception error){
            throw TestRam.blocked("公司账号 "+op.name()+" 读取失败，请核对凭证、网络和查询权限");
        }
    }
    synchronized void identify(){
        if(pin!=null)return;
        var identity=call(TestRam.Op.GetCallerIdentity);
        String id=identity.path("AccountId").asText(),arn=identity.path("Arn").asText();
        String prefix="acs:ram::"+id+":user/";
        require(id.matches("[0-9]+")&&"RAMUser".equals(identity.path("IdentityType").asText())
            &&arn.startsWith(prefix)&&arn.length()>prefix.length(),"公司连接须使用 RAM 用户");
        String hash=RamArchive.hash(id);
        require(!hash.equals(testPin),"公司账号与测试账号相同，已阻止混用");
        operator=arn.substring(prefix.length());
        pin=hash;
    }
    String operator(){identify();return operator;}
    String pin(){return pin;}
}

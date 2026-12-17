package safe;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.concurrent.TimeUnit;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.ResponseEntity;

@RestController
class RamReader {
    // No generic proxy, provider write method, or operation name supplied by the caller.
    enum Read {
        GetCallerIdentity("sts","2015-04-01"),
        ListUsers, GetUser, ListAccessKeys, ListGroupsForUser, ListPoliciesForUser, ListPoliciesForGroup, GetPolicy, GetPolicyVersion,
        ListPolicyAttachments("resourcemanager","2020-03-31");
        final String service,version;
        Read(){this("ram","2015-05-01");}
        Read(String name,String version){this.service=name;this.version=version;}
    }
    private static final HttpClient HTTP=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8))
            .followRedirects(HttpClient.Redirect.NEVER).build();
    private final ObjectMapper json;
    private final boolean enabled;
    RamReader(ObjectMapper mapper,@Value("${safe.ram-read:false}") boolean enabled){
        this.json=mapper;this.enabled=enabled;
    }
    static String enc(String s){
        return URLEncoder.encode(s,StandardCharsets.UTF_8).replace("+","%20").replace("*","%2A").replace("%7E","~");
    }
    JsonNode read(String[] credentials,Read op,String... params) throws Exception {
        var values=new TreeMap<String,String>();
        for(int i=0;i<params.length;i+=2)if(!params[i+1].isEmpty())values.put(params[i],params[i+1]);
        values.putAll(Map.of("Format","JSON","Version",op.version,"Action",op.name(),
          "AccessKeyId",credentials[0],"SignatureMethod","HMAC-SHA1","SignatureVersion","1.0",
          "Timestamp",Instant.now().truncatedTo(ChronoUnit.SECONDS).toString(),"SignatureNonce",UUID.randomUUID().toString()));
        var q=new StringJoiner("&");
        values.forEach((k,v)->q.add(enc(k)+"="+enc(v)));
        Mac mac=Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec((credentials[1]+"&").getBytes(StandardCharsets.UTF_8),"HmacSHA1"));
        String sig=Base64.getEncoder().encodeToString(mac.doFinal(("GET&%2F&"+enc(q.toString())).getBytes(StandardCharsets.UTF_8)));
        URI u=URI.create("https://"+op.service+".aliyuncs.com/?"+q+"&Signature="+enc(sig));
        var resp=HTTP.send(HttpRequest.newBuilder(u).timeout(Duration.ofSeconds(10)).GET().build(),HttpResponse.BodyHandlers.ofByteArray());
        if(resp.statusCode()!=200)throw new IllegalStateException();
        return json.readTree(resp.body());
    }
    private List<JsonNode> pages(String[] creds,Read op,String field,String item,String key,String value)throws Exception{
        String marker="";
        var rows=new ArrayList<JsonNode>();
        do{
            var page=read(creds,op,key,value,"Marker",marker);
            page.path(field).path(item).forEach(rows::add);
            marker=page.path("IsTruncated").asBoolean()?page.path("Marker").asText(""):"";
        }while(!marker.isEmpty());
        return rows;
    }
    private void add(Map<String,ObjectNode> policies,JsonNode row,String source,String scope){
        String type=row.path("PolicyType").asText(), name=row.path("PolicyName").asText();
        var p=policies.computeIfAbsent(type+"/"+name,k->json.createObjectNode()
           .put("type",type).put("name",name).put("description",row.path("Description").asText("")));
        p.withArray("sources").addObject().put("source",source).put("scope",scope).put("date",row.path("AttachDate").asText(""));
    }
    private Map<String,Object> inventory() throws Exception{
        var proc=new ProcessBuilder("/usr/bin/security","find-generic-password","-s","safe.aliyun.ram.audit","-a","safe-reader","-w")
           .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        if(!proc.waitFor(12,TimeUnit.SECONDS)){proc.destroyForcibly();throw new IllegalStateException();}
        if(proc.exitValue()!=0)throw new IllegalStateException();
        String[] c=new String(proc.getInputStream().readAllBytes(),StandardCharsets.UTF_8).strip().split(":",2);
        String arn=read(c,Read.GetCallerIdentity).path("Arn").asText();
        if(!arn.contains(":user/"))throw new IllegalStateException();
        String user=arn.substring(arn.indexOf(":user/")+6);
        var groups=new ArrayList<String>();
        var warnings=new ArrayList<String>();
        var policies=new LinkedHashMap<String,ObjectNode>();
        try {
            for(var g:pages(c,Read.ListGroupsForUser,"Groups","Group","UserName",user))groups.add(g.get("GroupName").asText());
        } catch(Exception e){warnings.add("用户组未核实");}
        for(int i=-1;i<groups.size();i++){
            String kind=i<0?"User":"Group",name=i<0?user:groups.get(i),source=i<0?"直接授权":"用户组 · "+name;
            try{
                for(var row:pages(c,i<0?Read.ListPoliciesForUser:Read.ListPoliciesForGroup,"Policies","Policy",kind+"Name",name))
                    add(policies,row,source,"账号级");
            }catch(Exception e){warnings.add(source+" 未核实");}
            try{
                for(int page=1;;page++){
                    var data=read(c,Read.ListPolicyAttachments,"PrincipalType","IMS"+kind,"PrincipalName",name,
                                  "PageNumber",String.valueOf(page),"PageSize","100");
                    for(var row:data.path("PolicyAttachments").path("PolicyAttachment")){
                        String rg=row.path("ResourceGroupId").asText();
                        if(rg.startsWith("rg-")&&row.path("PrincipalType").asText().equals("IMS"+kind)
                           &&row.path("PrincipalName").asText().split("@")[0].equals(name))add(policies,row,source,rg);
                    }
                    if(page*data.path("PageSize").asInt(100)>=data.path("TotalCount").asInt())break;
                }
            }catch(Exception e){warnings.add(source+" 资源组未核实");}
        }
        for(var p:policies.values()){
            String name=p.get("name").asText(),type=p.get("type").asText();
            try{
                var meta=read(c,Read.GetPolicy,"PolicyName",name,"PolicyType",type).get("Policy");
                String version=meta.get("DefaultVersion").asText();
                var doc=read(c,Read.GetPolicyVersion,"PolicyName",name,"PolicyType",type,"VersionId",version)
                  .get("PolicyVersion").get("PolicyDocument");
                if(doc.isTextual()){
                    String s=doc.asText().strip();
                    doc=json.readTree(s.startsWith("{")?s:URLDecoder.decode(s,StandardCharsets.UTF_8));
                }
                p.put("version",version).put("description",meta.path("Description").asText("")).set("document",doc);
            }catch(Exception e){warnings.add(name+" 策略正文未核实");}
        }
        return Map.of("user",user,"groups",groups,"policies",policies.values(),"time",Instant.now().toString(),"warnings",warnings);
    }
    @GetMapping(value="/api/my-ram",headers="X-Safe-Read=1")
    synchronized ResponseEntity<?> myRam(){
        if(!enabled)return ResponseEntity.status(503).build();
        try{return ResponseEntity.ok(inventory());}
        catch(Exception ignored){return ResponseEntity.status(502).body(Map.of("message","本机只读查询失败"));}
    }
}

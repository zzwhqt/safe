package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.*;
import java.net.URI;
import java.net.http.*;
import java.security.MessageDigest;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.*;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.w3c.dom.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static safe.TestRam.*;

final class OssGuard {
    record Scope(String bucket,String prefix,String region){}
    // Match a complete bucket name, or any object/action starting with a fixed prefix.
    private static boolean matches(String pattern,String text,boolean prefix){
        int p=0,i=0,star=-1,retry=0;
        while(i<text.length()){
            if(p<pattern.length()&&pattern.charAt(p)=='*'){
                star=p++;
                retry=i;
            }else if(p<pattern.length()&&(pattern.charAt(p)=='?'||pattern.charAt(p)==text.charAt(i))){
                p++;
                i++;
            }else if(star>=0){
                p=star+1;
                i=++retry;
            }else return false;
        }
        if(prefix)return true;
        while(p<pattern.length()&&pattern.charAt(p)=='*')p++;
        return p==pattern.length();
    }
    private static boolean overlaps(Scope scope,String resource,boolean bucketWide){
        var oss=PolicyDraft.OSS_RESOURCE.matcher(resource);
        // Only exclude resources that can be proved disjoint.
        if(!oss.matches()||!oss.group(1).matches("[a-z0-9*?-]+"))return true;
        if(!matches(oss.group(1),scope.bucket(),false))return false;
        String key=oss.group(2);
        return bucketWide||key==null||key.contains("$")||matches(key,scope.prefix(),true);
    }
    static List<Scope> scopes(JsonNode input,JsonNode doc){
        if(input.isMissingNode())return List.of();
        Ledger.check(input.isArray()&&input.size()<=10);
        var scopes=new ArrayList<Scope>();
        for(var x:input){
            Ledger.fields(x,"bucket prefix region");
            String bucket=Ledger.text(x,"bucket",63),region=Ledger.text(x,"region",40),prefix=x.path("prefix").textValue();
            Ledger.check(bucket.matches("[a-z0-9][a-z0-9-]{1,61}[a-z0-9]")&&region.matches("[a-z]{2}-[a-z0-9-]+")
                &&prefix!=null&&prefix.length()<=1023&&(prefix.isEmpty()||prefix.endsWith("/"))
                &&prefix.chars().noneMatch(c->c<32||"*?$".indexOf(c)>=0));
            String arn="acs:oss:*:*:"+bucket+"/"+prefix+"*";
            var scope=new Scope(bucket,prefix,region);
            boolean upload=false;
            for(var s:doc.path("Statement")){
                if(!"Allow".equals(s.path("Effect").asText()))continue;
                require(!s.has("NotAction"),"禁止覆盖不能同时授予 OSS 排除式权限");
                var resources=PolicyDraft.entries(s.path("Resource"));
                for(var act:PolicyDraft.entries(s.path("Action"))){
                    String a=act.asText().strip().toLowerCase(Locale.ROOT);
                    require(!a.equals("*")&&!a.equals("ram:*"),"禁止覆盖不能同时授予全权或 RAM 管理全权");
                    if(a.equals("oss:putobject")){
                        for(var r:resources)if(arn.equals(r.asText()))upload=true;
                    }else if(matches(a,"oss:delete",true)||matches(a,"oss:putbucket",true)){
                        boolean bucketWide=!a.startsWith("oss:deleteobject");
                        for(var r:resources)if(overlaps(scope,r.asText(),bucketWide))
                            throw blocked("禁止覆盖范围 oss://"+bucket+"/"+prefix+" 与 "+act.asText()+" 冲突，请核对删除或桶管理权限");
                    }
                }
            }
            require(upload,"禁止覆盖须保留对应桶和目录的上传授权");
            Ledger.check(!scopes.contains(scope));scopes.add(scope);
        }
        return scopes;
    }
    static String region(Document doc,String bucket){
        var buckets=doc.getElementsByTagName("Bucket");
        for(int i=0;i<buckets.getLength();i++){
            var item=(Element)buckets.item(i);
            if(bucket.equals(field(item,"Name"))){
                String location=field(item,"Location");
                require(location.matches("oss-[a-z]{2}-[a-z0-9-]{2,36}"),"桶地域查询失败，OSS 未返回有效地域");
                return location.substring(4);
            }
        }
        throw blocked("桶地域查询失败，当前云账号下未找到该桶，请检查桶名和访问权限");
    }
    static String lookup(TestRam ram,String bucket){
        Ledger.check(bucket.matches("[a-z0-9][a-z0-9-]{1,61}[a-z0-9]"));
        ram.verifyOperator();
        try{
            // The service endpoint lists all regions. Never use its signing region as the bucket location.
            return region(new Cloud(ram).get(new Scope("","","cn-hangzhou"),"max-keys=1&prefix="+bucket),bucket);
        }catch(Ledger.Problem ex){throw ex;}
        catch(Exception ex){throw blocked("桶地域查询失败，请检查 OSS 服务连接后重试");}
    }
    interface Store {Document get(Scope s,String query)throws Exception;void put(Scope s,Document d)throws Exception;}
    static Document parse(byte[] bytes)throws Exception{
        var f=DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);
        f.setExpandEntityReferences(false);
        return f.newDocumentBuilder().parse(new ByteArrayInputStream(bytes));
    }
    static String field(Element e,String key){
        var node=e.getElementsByTagName(key).item(0);
        return node==null?"":node.getTextContent();
    }
    static Map<String,List<String>> rules(Document d){
        require("OverwriteConfiguration".equals(d.getDocumentElement().getTagName()),"无法识别 OSS 配置");
        var map=new TreeMap<String,List<String>>();
        var nodes=d.getElementsByTagName("Rule");
        for(int i=0;i<nodes.getLength();i++){
            var e=(Element)nodes.item(i);
            String id=field(e,"ID");
            var values=new ArrayList<>(List.of(field(e,"Action"),field(e,"Prefix"),field(e,"Suffix")));
            var ps=e.getElementsByTagName("Principal");
            for(int j=0;j<ps.getLength();j++)values.add(ps.item(j).getTextContent());
            require(!id.isBlank()&&map.put(id,values)==null,"OSS 已有规则编号异常");
        }
        return map;
    }
    static Element add(Element parent,String name,String value){
        Element child=parent.getOwnerDocument().createElement(name);
        child.setTextContent(value);parent.appendChild(child);return child;
    }
    static void version(Store store,Scope s)throws Exception{
        var e=store.get(s,"versioning").getDocumentElement();
        require("VersioningConfiguration".equals(e.getTagName())&&field(e,"Status").isEmpty(),"桶版本控制已开启或暂停，无法禁止覆盖");
    }
    static synchronized void ensure(Store store,Scope s,String uid)throws Exception{
        if(store instanceof Cloud cloud)cloud.ram.ossLock(s.bucket());
        require(uid.matches("[0-9]{10,24}|arn:sts::[0-9]{10,24}:assumed-role/safe-delivery-[a-z0-9-]+/[*]"),"无效的交付身份");
        version(store,s);
        Document d=store.get(s,"overwriteConfig");
        var original=rules(d);
        var wanted=List.of("forbid",s.prefix(),"",uid);
        if(original.containsValue(wanted))return;
        require(original.size()<100,"桶禁止覆盖规则已达上限");
        var rule=add(d.getDocumentElement(),"Rule","");
        String id="safe-"+UUID.randomUUID();
        add(rule,"ID",id);add(rule,"Action","forbid");
        if(!s.prefix().isEmpty())add(rule,"Prefix",s.prefix());
        add(add(rule,"Principals",""),"Principal",uid);
        require(original.equals(rules(store.get(s,"overwriteConfig"))),"桶配置已变化，请重新核对");
        store.put(s,d);
        require(rules(d).equals(rules(store.get(s,"overwriteConfig"))),"禁止覆盖配置回读不一致");
        version(store,s);
    }
    static byte[] mac(byte[] key,String data)throws Exception{
        Mac m=Mac.getInstance("HmacSHA256");m.init(new SecretKeySpec(key,"HmacSHA256"));return m.doFinal(data.getBytes(UTF_8));
    }
    static boolean missingRules(int status,String method,String query,byte[] response)throws Exception{
        if(status!=404||!"GET".equals(method)||!"overwriteConfig".equals(query))return false;
        var error=parse(response).getDocumentElement();
        return "Error".equals(error.getTagName())&&Set.of("NoSuchOverwriteConfiguration","NoSuchBucketOverwriteConfig")
            .contains(field(error,"Code").strip());
    }
    static final class Cloud implements Store{
        final TestRam ram;
        Cloud(TestRam r){ram=r;}
        public Document get(Scope s,String q)throws Exception{return request(s,q,null);}
        public void put(Scope s,Document d)throws Exception{
            var out=new ByteArrayOutputStream();
            TransformerFactory.newInstance().newTransformer().transform(new DOMSource(d),new StreamResult(out));
            request(s,"overwriteConfig",out.toByteArray());
        }
        static HttpRequest signedRequest(Scope s,String query,byte[] body,Session session,Instant time)throws Exception{
            String now=DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC).format(time);
            String day=now.substring(0,8),scope=day+"/"+s.region()+"/oss/aliyun_v4_request";
            String method=body==null?"GET":"PUT";
            String base=s.bucket().isEmpty()?"":s.bucket()+".";
            var req=HttpRequest.newBuilder(URI.create("https://"+base+"oss-"+s.region()+".aliyuncs.com/?"+query)).timeout(Duration.ofSeconds(10));
            String headers="";
            if(body!=null){
                String md5=Base64.getEncoder().encodeToString(MessageDigest.getInstance("MD5").digest(body));
                req.header("Content-MD5",md5).header("Content-Type","application/xml").PUT(HttpRequest.BodyPublishers.ofByteArray(body));
                headers="content-md5:"+md5+"\ncontent-type:application/xml\n";
            }
            headers+="x-oss-content-sha256:UNSIGNED-PAYLOAD\nx-oss-date:"+now+"\n";
            if(session.token!=null){
                req.header("x-oss-security-token",session.token);
                headers+="x-oss-security-token:"+session.token+"\n";
            }
            String canonical=method+"\n/"+(s.bucket().isEmpty()?"":s.bucket()+"/")+"\n"+query+"\n"+headers+"\n\nUNSIGNED-PAYLOAD";
            var hex=HexFormat.of();
            String sign="OSS4-HMAC-SHA256\n"+now+"\n"+scope+"\n"+hex.formatHex(MessageDigest.getInstance("SHA-256").digest(canonical.getBytes(UTF_8)));
            byte[] k=("aliyun_v4"+session.secret).getBytes(UTF_8);
            for(String part:scope.split("/"))k=mac(k,part);
            req.header("x-oss-date",now).header("x-oss-content-sha256","UNSIGNED-PAYLOAD")
               .header("Authorization","OSS4-HMAC-SHA256 Credential="+session.id+"/"+scope+",Signature="+hex.formatHex(mac(k,sign)));
            return req.build();
        }
        Document request(Scope s,String query,byte[] body)throws Exception{
            var req=signedRequest(s,query,body,ram.session(),Instant.now());
            String method=req.method();
            if(body!=null){require(ram.writing,"未进入审批");ram.writeStep("OSS "+method+" "+query,s.bucket(),"");ram.mutationAttempted=true;}
            var res=ram.http.send(req,HttpResponse.BodyHandlers.ofByteArray());
            String receipt=res.headers().firstValue("x-oss-request-id").orElse("");
            if(body!=null)ram.writeStep("OSS "+method+" "+query,s.bucket(),receipt+" "+res.statusCode());
            require(!receipt.isBlank(),"OSS 缺少回执");
            if(missingRules(res.statusCode(),method,query,res.body())){
                ram.receipts.add("GET overwriteConfig absent "+receipt);
                return parse("<OverwriteConfiguration/>".getBytes(UTF_8));
            }
            if(s.bucket().isEmpty())require(res.statusCode()==200,"桶地域查询失败，请检查控制账号的 oss:ListBuckets 权限或稍后重试");
            require(res.statusCode()==200,"OSS "+method+" "+query+" 失败 "+res.statusCode()+"，桶 "+s.bucket()+"，请求 ID "+receipt);
            ram.receipts.add(method+" "+query+" "+receipt);
            return body==null?parse(res.body()):null;
        }
    }
    static void preflight(TestRam ram,ObjectNode row){
        var store=new Cloud(ram);
        try{
            for(var s:scopes(row.path("approvedGuards"),row.path("approvedDocument"))){
                version(store,s);
                rules(store.get(s,"overwriteConfig"));
            }
        }catch(Ledger.Problem ex){throw ex;}
        catch(Exception ex){throw blocked("OSS 预检查失败，请核对桶和地域");}
    }
    static void apply(TestRam ram,String name,ObjectNode row){
        var list=scopes(row.path("approvedGuards"),row.path("approvedDocument"));
        if(list.isEmpty())return;
        String uid=ram.call(Op.GetUser,"UserName",name).at("/User/UserId").asText();
        try{for(var scope:list)ensure(new Cloud(ram),scope,uid);}
        catch(Ledger.Problem ex){throw ex;}
        catch(Exception ex){throw blocked("无法核实 OSS 禁止覆盖配置，已停止授权");}
    }
}

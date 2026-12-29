package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermission;
import java.security.*;
import java.time.Duration;
import java.util.*;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import static java.nio.charset.StandardCharsets.UTF_8;

@Component
class FeishuClient {
    private final ObjectMapper json;
    private final Path file;
    private final String redirect;
    private final HttpClient http=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private static final SecureRandom random=new SecureRandom();
    private static final Base64.Encoder base64=Base64.getUrlEncoder().withoutPadding();

    FeishuClient(ObjectMapper json,TestRam environment,@Value("${safe.public-origin:}") String origin){
        this.json=json;
        this.file=environment.home.resolve("feishu.json");
        this.redirect=origin+"/apple/login.html";
    }
    record Settings(String appId,String tenantKey,String appSecret){
        @Override public String toString(){return "Feishu settings";}
    }
    Optional<Settings> settings(){
        if(!redirect.startsWith("https://")||!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS))return Optional.empty();
        try{
            if(!Set.of(PosixFilePermission.OWNER_READ,PosixFilePermission.OWNER_WRITE)
                .containsAll(Files.getPosixFilePermissions(file)))return Optional.empty();
            Settings s=json.readValue(file.toFile(),Settings.class);
            if(s!=null&&s.appId()!=null&&s.appId().matches("cli_[a-zA-Z0-9_-]+")&&
                s.appSecret()!=null&&!s.appSecret().isBlank()&&s.tenantKey()!=null&&!s.tenantKey().isBlank())
                return Optional.of(s);
        }catch(IOException|UnsupportedOperationException ignored){/* Password login remains available. */}
        return Optional.empty();
    }
    static String nonce(){
        byte[] bytes=new byte[32];
        random.nextBytes(bytes);
        return base64.encodeToString(bytes);
    }
    static String form(Map<String,String> fields){
        return fields.entrySet().stream().map(e->e.getKey()+"="+URLEncoder.encode(e.getValue(),UTF_8))
            .collect(Collectors.joining("&"));
    }
    String authorize(Settings s,String state,String verifier){
        try{
            String challenge=base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(UTF_8)));
            return "https://accounts.feishu.cn/open-apis/authen/v1/authorize?"+form(Map.of(
                "client_id",s.appId(),"response_type","code","redirect_uri",redirect,"state",state,
                "code_challenge",challenge,"code_challenge_method","S256"));
        }catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
    JsonNode request(HttpRequest req) throws IOException,InterruptedException{
        var response=http.send(req,HttpResponse.BodyHandlers.ofByteArray());
        if(response.statusCode()!=200)throw new IOException();
        return json.readTree(response.body());
    }
    private Settings tokenApp;
    private String tenantToken;
    private long refreshAt;

    private JsonNode botPost(String path,Map<String,String> body,String bearer) throws IOException,InterruptedException{
        var req=HttpRequest.newBuilder(URI.create("https://open.feishu.cn/open-apis/"+path))
            .timeout(Duration.ofSeconds(5)).header("Content-Type","application/json; charset=utf-8");
        if(bearer!=null)req.header("Authorization","Bearer "+bearer);
        var result=request(req.POST(HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(body))).build());
        if(result==null||result.path("code").asInt(-1)!=0)throw new IOException();
        return result;
    }

    // Never reuse a user's login token for bot messages. A changed app also invalidates the cache.
    synchronized void sendMessage(Settings app,String openId,String uuid,String text) throws IOException,InterruptedException{
        long now=System.currentTimeMillis();
        if(!app.equals(tokenApp)||now>=refreshAt){
            var result=botPost("auth/v3/tenant_access_token/internal",
                Map.of("app_id",app.appId(),"app_secret",app.appSecret()),null);
            String token=result.path("tenant_access_token").textValue();
            if(token==null||token.isBlank())throw new IOException();
            tenantToken=token;
            tokenApp=app;
            refreshAt=now+1000L*Math.max(0,Math.min(7200,result.path("expire").asInt())-120);
        }
        try{
            botPost("im/v1/messages?receive_id_type=open_id",Map.of("receive_id",openId,"uuid",uuid,
                "msg_type","text","content",json.writeValueAsString(Map.of("text",text))),tenantToken);
        }catch(IOException e){
            refreshAt=0;
            throw e;
        }
    }
    String identity(Settings s,String code,String verifier){
        try{
            String body=form(Map.of("grant_type","authorization_code","client_id",s.appId(),
                "client_secret",s.appSecret(),"redirect_uri",redirect,"code",code,"code_verifier",verifier));
            var token=request(HttpRequest.newBuilder(URI.create("https://accounts.feishu.cn/oauth/v3/token"))
                .timeout(Duration.ofSeconds(10)).header("Content-Type","application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build());
            if(token==null)throw new IOException();
            String access=token.path("access_token").textValue();
            if(token.hasNonNull("error")||access==null||access.isBlank())throw new IOException();
            var profile=request(HttpRequest.newBuilder(URI.create("https://open.feishu.cn/open-apis/authen/v1/user_info"))
                .timeout(Duration.ofSeconds(10)).header("Authorization","Bearer "+access).GET().build());
            if(profile==null)throw new IOException();
            JsonNode user=profile.path("data");
            String id=user.path("open_id").textValue();
            if(profile.path("code").asInt(-1)!=0||id==null||!id.matches("ou_[a-zA-Z0-9_-]{1,125}"))throw new IOException();
            if(!s.tenantKey().equals(user.path("tenant_key").textValue()))
                throw new Ledger.Problem(403,"请使用本公司的飞书账号。");
            return id;
        }catch(InterruptedException e){Thread.currentThread().interrupt();}
        catch(IOException|IllegalArgumentException ignored){/* Never echo provider responses or codes. */}
        throw new Ledger.Problem(502,"飞书授权未完成，请重新发起。");
    }
}

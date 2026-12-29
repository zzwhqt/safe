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
        if(response.statusCode()!=200){
            JsonNode error=null;
            try{error=json.readTree(response.body());}catch(IOException ignored){/* Non-JSON gateway response. */}
            throw new ProviderError(response.statusCode(),error);
        }
        return json.readTree(response.body());
    }
    private static final class ProviderError extends IOException {
        final int status;
        final String reason;
        ProviderError(int status,JsonNode body){
            this.status=status;
            // Only use documented error names or a numeric provider code. Never log response text.
            String error=body==null?"":body.path("error").asText("");
            // OAuth errors can carry both a broad error name and a more useful provider subcode.
            String code=body==null?"":body.path("code").asText("");
            if(body!=null&&!code.matches("[1-9][0-9]{3,7}"))code=body.path("error_code").asText("");
            reason=code.matches("[1-9][0-9]{3,7}")?code:switch(error){
                case "invalid_grant" -> grantReason(body.path("error_description").asText(""));
                case "invalid_client","invalid_request","invalid_scope","access_denied",
                    "unauthorized_client","temporarily_unavailable","server_error" -> error;
                default -> "unexpected_response";
            };
        }
        private static String grantReason(String description){
            String text=description.toLowerCase(Locale.ROOT);
            if(text.contains("pkce")||text.contains("code_verifier"))return "pkce";
            if(text.contains("redirect_uri")||text.contains("redirect uri"))return "redirect";
            if(text.contains("permission to use")||text.contains("app usage")||text.contains("可用范围"))return "app_scope";
            if(text.contains("already used")||text.contains("already been used"))return "used";
            if(text.contains("expired")&&!text.contains("invalid or expired"))return "expired";
            return "invalid_grant";
        }
    }
    private Ledger.Problem loginFailure(String step,int status,String reason){
        org.slf4j.LoggerFactory.getLogger(FeishuClient.class).warn(
            "飞书登录失败 stage={} http={} reason={}",step,status,reason);
        String message=switch(reason){
            case "invalid_grant" -> "飞书未接受此次授权，请管理员核对应用可用范围和回调配置。";
            case "20003","20004","20007","used","expired" -> "飞书授权码已失效或无法验证，请重新扫码。";
            case "app_scope","20010" -> "当前飞书账号无权使用此应用，请管理员核对应用可用范围。";
            case "redirect","20071" -> "飞书回调地址校验失败，请管理员核对本环境的回调地址。";
            case "20024" -> "授权码与当前飞书应用不匹配，请管理员核对应用配置。";
            case "pkce","20049" -> "飞书登录校验未通过，请重新发起飞书授权。若仍失败，请联系管理员。";
            case "invalid_client","unauthorized_client","20002" -> "飞书未接受应用身份，请管理员核对应用配置。";
            case "invalid_scope","99991672" -> "飞书应用权限不足，请管理员核对已发布的权限。";
            case "access_denied" -> "飞书未允许此次登录，请确认应用可用范围。";
            case "timeout" -> "连接飞书超时，请稍后重试。";
            default -> "token".equals(step)?"无法向飞书兑换登录凭证。":"未能从飞书获取用户身份。";
        };
        String ref="token".equals(step)?"F1":"F2";
        if(reason.matches("[0-9]+"))ref+="-"+reason;
        return new Ledger.Problem(502,message+"可先使用工作台账号密码登录。（"+ref+"）");
    }
    private Settings tokenApp;
    private String tenantToken;
    private long refreshAt;

    private JsonNode botRequest(String method,String path,Map<String,String> body,String bearer) throws IOException,InterruptedException{
        var req=HttpRequest.newBuilder(URI.create("https://open.feishu.cn/open-apis/"+path))
            .timeout(Duration.ofSeconds(5)).header("Content-Type","application/json; charset=utf-8");
        if(bearer!=null)req.header("Authorization","Bearer "+bearer);
        var result=request(req.method(method,HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(body))).build());
        if(result==null||result.path("code").asInt(-1)!=0)throw new IOException();
        return result;
    }

    // Never reuse a user's login token for bot messages. A changed app also invalidates the cache.
    private synchronized JsonNode bot(Settings app,String method,String path,Map<String,String> body) throws IOException,InterruptedException{
        long now=System.currentTimeMillis();
        if(!app.equals(tokenApp)||now>=refreshAt){
            var result=botRequest("POST","auth/v3/tenant_access_token/internal",
                Map.of("app_id",app.appId(),"app_secret",app.appSecret()),null);
            String token=result.path("tenant_access_token").textValue();
            if(token==null||token.isBlank())throw new IOException();
            tenantToken=token;
            tokenApp=app;
            refreshAt=now+1000L*Math.max(0,Math.min(7200,result.path("expire").asInt())-120);
        }
        try{
            return botRequest(method,path,body,tenantToken);
        }catch(IOException e){
            refreshAt=0;
            throw e;
        }
    }
    void sendMessage(Settings app,String openId,String uuid,String text) throws IOException,InterruptedException{
        bot(app,"POST","im/v1/messages?receive_id_type=open_id",Map.of("receive_id",openId,"uuid",uuid,
            "msg_type","text","content",json.writeValueAsString(Map.of("text",text))));
    }
    String sendCard(Settings app,String openId,String uuid,String content) throws IOException,InterruptedException{
        var sent=bot(app,"POST","im/v1/messages?receive_id_type=open_id",Map.of("receive_id",openId,
            "uuid",uuid,"msg_type","interactive","content",content));
        String id=sent.at("/data/message_id").asText("");
        if(!id.matches("om_[a-zA-Z0-9_-]{1,125}"))throw new IOException();
        return id;
    }
    void updateCard(Settings app,String id,String content) throws IOException,InterruptedException{
        if(!id.matches("om_[a-zA-Z0-9_-]{1,125}"))throw new IOException();
        bot(app,"PATCH","im/v1/messages/"+id,Map.of("content",content));
    }
    String identity(Settings s,String code,String verifier){
        String step="token";
        try{
            // V3 returned 20049 with S256 (larksuite/oapi-sdk-go#230). Keep PKCE and exchange once via V2.
            byte[] body=json.writeValueAsBytes(Map.of("grant_type","authorization_code","client_id",s.appId(),
                "client_secret",s.appSecret(),"redirect_uri",redirect,"code",code,"code_verifier",verifier));
            var token=request(HttpRequest.newBuilder(URI.create("https://open.feishu.cn/open-apis/authen/v2/oauth/token"))
                .timeout(Duration.ofSeconds(10)).header("Content-Type","application/json; charset=utf-8")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build());
            if(token==null)throw new ProviderError(200,null);
            String access=token.path("access_token").textValue();
            if(token.path("code").asInt(-1)!=0||token.hasNonNull("error")||access==null||access.isBlank())
                throw new ProviderError(200,token);
            step="profile";
            var profile=request(HttpRequest.newBuilder(URI.create("https://open.feishu.cn/open-apis/authen/v1/user_info"))
                .timeout(Duration.ofSeconds(10)).header("Authorization","Bearer "+access).GET().build());
            if(profile==null)throw new ProviderError(200,null);
            JsonNode user=profile.path("data");
            String id=user.path("open_id").textValue();
            if(profile.path("code").asInt(-1)!=0||id==null||!id.matches("ou_[a-zA-Z0-9_-]{1,125}"))
                throw new ProviderError(200,profile);
            if(!s.tenantKey().equals(user.path("tenant_key").textValue()))
                throw new Ledger.Problem(403,"请使用本公司的飞书账号。");
            return id;
        }catch(ProviderError e){throw loginFailure(step,e.status,e.reason);}
        catch(HttpTimeoutException e){throw loginFailure(step,0,"timeout");}
        catch(InterruptedException e){Thread.currentThread().interrupt();throw loginFailure(step,0,"interrupted");}
        catch(IOException|IllegalArgumentException e){throw loginFailure(step,0,e.getClass().getSimpleName());}
    }
}

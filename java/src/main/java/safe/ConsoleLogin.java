package safe;

import org.springframework.jdbc.core.JdbcTemplate;
import com.fasterxml.jackson.databind.node.ObjectNode;
import javax.crypto.Cipher;
import javax.crypto.spec.*;
import java.io.*;
import java.net.*;
import java.nio.channels.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.util.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static safe.TestRam.*;

final class ConsoleLogin {
    static final SecureRandom RANDOM=new SecureRandom();
    static byte[] random(int length){byte[] out=new byte[length];RANDOM.nextBytes(out);return out;}
    static byte[] crypt(Path home,int mode,String uid,byte[] nonce,byte[] input){
        try{
            Path file=home.resolve("console.key");
            if(!Files.exists(file)&&mode==Cipher.ENCRYPT_MODE){
                Files.createFile(file,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
                Files.write(file,random(32));
            }
            var cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode,new SecretKeySpec(Files.readAllBytes(file),"AES"),new GCMParameterSpec(128,nonce));
            cipher.updateAAD(uid.getBytes(UTF_8));
            return cipher.doFinal(input);
        }catch(Exception e){throw blocked("无法读取凭据密钥");}
    }
    static ObjectNode reveal(Ledger ledger,String id){
        var t=ledger.test.targets(ledger.db).get(id);
        require(t!=null&&t.get("created").asBoolean(),"尚未创建测试账号");
        String uid=t.get("uid").asText();
        return ledger.db.query("select login,nonce,secret from console_logins where uid=? and active=1",(rs,i)->
            ledger.mapper.createObjectNode().put("login",rs.getString(1)).put("password",new String(crypt(ledger.test.home,
                Cipher.DECRYPT_MODE,uid,rs.getBytes(2),rs.getBytes(3)),UTF_8)),uid).stream().findFirst()
            .orElseThrow(()->blocked("平台没有可显示的登录密码，未修改已有云端密码"));
    }
    static String create(TestRam ram,JdbcTemplate db,String id){
        var target=ram.targets(db).get(id);
        require(target!=null&&target.get("created").asBoolean(),"未找到授权目标");
        String name=target.get("name").asText(),uid=target.get("uid").asText();
        require(RamNames.personal(name)&&!uid.isBlank()&&uid.equals(ram.call(Op.GetUser,"UserName",name).at("/User/UserId").asText()),"用户身份不匹配");
        try{
            ram.call(Op.GetLoginProfile,"UserName",name);
            return "登录已存在，未做修改";
        }catch(Ledger.Problem e){
            if(!e.getMessage().matches("GetLoginProfile · EntityNotExist\\.(User\\.)?LoginProfile"))throw e;
        }
        String alias=ram.call(Op.GetAccountAlias).path("AccountAlias").asText();
        require(alias.matches("[a-zA-Z0-9-]+"),"无法取得账号别名");
        String password=Base64.getUrlEncoder().withoutPadding().encodeToString(random(18)).replace('_','c').replace('-','Z')+"a7!R";
        byte[] nonce=random(12),sealed=crypt(ram.home,Cipher.ENCRYPT_MODE,uid,nonce,password.getBytes(UTF_8));
        db.update("replace into console_logins values(?,?,?,?,0)",uid,name+"@"+alias+".onaliyun.com",nonce,sealed);
        ram.call(Op.CreateLoginProfile,"UserName",name,"Password",password,"PasswordResetRequired","false","MFABindRequired","true");
        require(ram.call(Op.GetLoginProfile,"UserName",name).at("/LoginProfile/MFABindRequired").asBoolean(),"MFA 强制绑定未生效");
        db.update("update console_logins set active=1 where uid=?",uid);
        return "控制台登录已开通";
    }
    static void start(Ledger ledger){
        var ram=ledger.test;
        var db=ledger.db;
        if(!ram.corporate&&!ram.home.equals(Path.of("/var/lib/safe-live")))
            db.execute("create table if not exists console_logins(uid text primary key,login text,nonce blob,secret blob,active integer)");
        if(!Boolean.getBoolean("safe.operatorSocket"))return;
        Path path=ram.home.resolve("operator.sock");
        Thread.startVirtualThread(()->{
            try(var server=ServerSocketChannel.open(StandardProtocolFamily.UNIX)){
                Files.deleteIfExists(path);
                server.bind(UnixDomainSocketAddress.of(path));
                Files.setPosixFilePermissions(path,PosixFilePermissions.fromString("rw-------"));
                while(true){
                    try(var socket=server.accept()){
                        var in=new BufferedReader(Channels.newReader(socket,UTF_8));
                        var out=new PrintWriter(Channels.newWriter(socket,UTF_8),true);
                        try{
                            String command=in.readLine();
                            if("connect".equals(command)){
                                require(!ram.corporate,"公司环境仅允许 ECS 实例角色");
                                require(ram.operator==null,"控制账号已连接");
                                require(ram.pin!=null,"请先核验并固定云账号身份");
                                ram.key=in.readLine();ram.secret=in.readLine().toCharArray();
                                try{ram.verifyOperator();ram.direct(ram.operator);}
                                catch(Exception e){ram.key=null;ram.secret=null;ram.operator=null;ram.operatorArn=null;throw e;}
                                out.println(ram.status());
                            }else if("connect-company".equals(command)){
                                require(!ram.corporate&&ledger.live()&&ledger.company==null,"公司读取凭证已配置或当前环境不支持");
                                require(ram.pin!=null&&!ram.pin.isBlank(),"请先核验并固定云账号身份");
                                ledger.company=new CompanyRam(ledger.mapper,ram.pin,in.readLine());
                                out.println("公司读取凭证已载入内存");
                            }else if("verify".equals(command)){
                                ram.verifyOperator();
                                for(var t:ram.targets(db).values()){
                                    String name=t.path("name").asText();
                                    require(t.path("uid").asText().equals(ram.call(Op.GetUser,"UserName",name).at("/User/UserId").asText()),"绑定身份不一致");
                                    ram.direct(name);
                                }
                                out.println("测试云身份与已绑定 RAM 用户回读成功");
                            }else if("verify-inventory".equals(command)){
                                var users=new RamArchive(ledger).inventory("cto").get("users");
                                int keys=0,unknown=0,incomplete=0;
                                for(var u:users){
                                    keys+=u.path("keys").size();
                                    if(!u.has("owner"))unknown++;
                                    if(u.has("warning"))incomplete++;
                                }
                                out.println("RAM 用户 "+users.size()+"，AK "+keys+"，未归档用户 "+unknown+"，需核对 "+incomplete);
                            }else if("verify-roles".equals(command)){
                                ram.verifyOperator();
                                var roles=new ProjectRoles(ledger);
                                // Public role views omit the bound RAM user ID needed for this comparison.
                                var rows=ledger.list(ProjectRoles.FAMILY);
                                out.println("项目角色记录 "+rows.size());
                                for(var r:rows){
                                    String status=r.path("status").asText();
                                    if("已生效".equals(status)&&ProjectRoles.expired(r))status="已到期";
                                    String label="#"+r.path("id").asInt()+" "+status+" ";
                                    if(!Set.of("已生效","已到期").contains(status)){
                                        out.println(label+"跳过");
                                        continue;
                                    }
                                    try{out.println(label+roles.audit(r));}
                                    catch(Ledger.Problem e){out.println(label+"未核实 "+e.getMessage());}
                                }
                            }else if("enable-login".equals(command)){
                                require(!ram.corporate,"公司账号须经审批开通");
                                String id=in.readLine(),name=in.readLine();
                                ram.verifyOperator();
                                var t=ram.targets(db).get(id);
                                require(t!=null&&t.path("name").asText().equals(name),"不匹配");
                                String result=create(ram,db,id);
                                db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
                                    ram.operator,"console-login",id,java.time.Instant.now().toString(),ram.json.createObjectNode().put("result",result).toString());
                                out.println(result);
                            }else out.println("未知请求");
                        }catch(Ledger.Problem e){out.println(e.getMessage());}
                        catch(Exception e){out.println("初始化失败");}
                    }
                }
            }catch(Exception e){System.err.println("控制用户本地连接不可用");}
        });
    }
}

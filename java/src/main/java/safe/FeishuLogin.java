package safe;

import jakarta.servlet.http.*;
import java.security.Principal;
import java.time.Instant;
import java.util.*;
import org.springframework.dao.*;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.*;
import static safe.Ledger.Problem;

@RestController
@RequestMapping("/api/feishu")
class FeishuLogin {
    private static final String PASSWORD="safe.passwordLogin",PENDING="safe.feishuPending";
    private final JdbcTemplate db;
    private final UserDetailsService users;
    private final FeishuClient client;
    private final TransactionTemplate tx;
    FeishuLogin(JdbcTemplate db,UserDetailsService users,FeishuClient client,TransactionTemplate tx){
        this.db=db;
        this.users=users;
        this.client=client;
        this.tx=tx;
    }
    static void passwordLogin(HttpSession session,String login){
        session.removeAttribute(PENDING);
        session.setAttribute(PASSWORD,login);
    }
    record Pending(String state,String verifier,String member,String appId,String tenant,Instant deadline){}
    record Start(String action){}
    record Reply(String code,String state){}

    @ExceptionHandler(Problem.class)
    ResponseEntity<?> error(Problem e){return ResponseEntity.status(e.status).body(Map.of("message",e.getMessage()));}
    @ExceptionHandler(DataAccessException.class)
    ResponseEntity<?> unavailable(){
        return ResponseEntity.status(503).body(Map.of("message","飞书登录暂不可用，请使用账号密码登录。"));
    }
    private String owner(Principal p,HttpSession session){
        return p!=null&&p.getName().equals(session.getAttribute(PASSWORD))?p.getName():null;
    }
    @GetMapping("/status")
    Map<String,Boolean> status(Principal p,HttpSession session){
        String member=owner(p,session);
        boolean enabled=client.settings().isPresent();
        boolean bound=member!=null&&enabled&&db.queryForObject("""
            select count(*) from feishu_bindings f join members m on m.id=f.member_id
            where m.login=? and m.enabled=1""",Integer.class,member)>0;
        return Map.of("enabled",enabled,"canBind",member!=null,"bound",bound);
    }
    private FeishuClient.Settings settings(){
        return client.settings().orElseThrow(()->new Problem(503,"本环境尚未启用飞书登录，请使用账号密码登录。"));
    }
    @PostMapping("/start")
    Map<String,String> start(Principal p,HttpSession session,@RequestBody Start input){
        var app=settings();
        String member=null;
        if("bind".equals(input.action())){
            member=owner(p,session);
            if(member==null)throw new Problem(403,"请先用工作台账号密码登录，再绑定飞书。");
        }else if(!"login".equals(input.action())||p!=null){
            throw new Problem(409,"当前工作台会话已变化，请刷新页面。");
        }
        var flow=new Pending(FeishuClient.nonce(),FeishuClient.nonce(),member,app.appId(),app.tenantKey(),Instant.now().plusSeconds(300));
        session.setAttribute(PENDING,flow);
        return Map.of("url",client.authorize(app,flow.state(),flow.verifier()));
    }
    private Pending consume(HttpSession session,Reply reply,FeishuClient.Settings app){
        synchronized(org.springframework.web.util.WebUtils.getSessionMutex(session)){
            if(!(session.getAttribute(PENDING) instanceof Pending flow)||!flow.state().equals(reply.state()))
                throw new Problem(403,"请在发起授权的浏览器中重新操作。");
            session.removeAttribute(PENDING);
            if(!Instant.now().isBefore(flow.deadline())||!app.appId().equals(flow.appId())||!app.tenantKey().equals(flow.tenant()))
                throw new Problem(409,"授权已失效，请重新发起。");
            return flow;
        }
    }
    @PostMapping("/finish")
    Map<String,String> finish(Principal p,HttpServletRequest request,HttpServletResponse response,@RequestBody Reply input){
        var session=request.getSession(false);
        if(session==null)throw new Problem(403,"会话已失效，请重新登录。");
        var app=settings();
        var flow=consume(session,input,app);
        if(flow.member()==null?p!=null:!flow.member().equals(owner(p,session)))
            throw new Problem(403,"工作台账号已变化，请重新发起。");
        if(input.code()==null||input.code().isBlank()||input.code().length()>2048)
            throw new Problem(400,"未完成飞书授权。");
        String openId=client.identity(app,input.code(),flow.verifier());
        if(flow.member()!=null){
            try{
                tx.executeWithoutResult(transaction->{
                    int inserted=db.update("""
                        insert into feishu_bindings(member_id,app_id,tenant_key,open_id)
                        select id,?,?,? from members where login=? and enabled=1
                        """,app.appId(),app.tenantKey(),openId,flow.member());
                    if(inserted!=1)throw new Problem(403,"工作台账号不可用。");
                    event(flow.member(),"绑定飞书");
                });
            }catch(DataAccessException failure){
                // JDBC drivers classify unique-constraint errors differently. Confirm after rollback.
                if(db.queryForObject("""
                    select count(*) from feishu_bindings f join members m on m.id=f.member_id
                    where m.login=? or (f.app_id=? and f.tenant_key=? and f.open_id=?)
                    """,Integer.class,flow.member(),app.appId(),app.tenantKey(),openId)>0)
                    throw new Problem(409,"该工作台账号或飞书身份已绑定，无法重复绑定。");
                throw failure;
            }
            return Map.of("result","bound");
        }
        var matches=db.queryForList("""
            select m.login from members m join feishu_bindings f on f.member_id=m.id
            where m.enabled=1 and f.app_id=? and f.tenant_key=? and f.open_id=?
            """,String.class,app.appId(),app.tenantKey(),openId);
        if(matches.size()!=1)throw new Problem(403,"未找到已绑定的有效账号。请用账号密码登录，在个人菜单绑定飞书。");
        SafeApplication.WorkspaceUser user;
        try{user=(SafeApplication.WorkspaceUser)users.loadUserByUsername(matches.getFirst());}
        catch(UsernameNotFoundException e){throw new Problem(403,"工作台账号不可用。");}
        user.eraseCredentials();
        event(user.getUsername(),"飞书登录");
        // Replace the anonymous session. The normal workspace marker and initial-password checks still apply.
        session.invalidate();
        var context=SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(user,null,user.getAuthorities()));
        SecurityContextHolder.setContext(context);
        new HttpSessionSecurityContextRepository().saveContext(context,request,response);
        return Map.of("result","login");
    }
    private void event(String login,String action){
        db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            login,action,login,Instant.now().toString(),"{}");
    }
}

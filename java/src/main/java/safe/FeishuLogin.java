package safe;

import jakarta.servlet.http.*;
import java.security.Principal;
import java.time.Instant;
import java.util.*;
import org.springframework.dao.*;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.authentication.session.SessionAuthenticationException;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.*;
import static safe.Ledger.Problem;

@RestController
@RequestMapping("/api/feishu")
class FeishuLogin {
    private static final String PASSWORD="safe.passwordLogin",PENDING="safe.feishuPending";
    private static final String LINK="safe.feishuLink";
    private final JdbcTemplate db;
    private final UserDetailsService users;
    private final FeishuClient client;
    private final TransactionTemplate tx;
    private final Ledger ledger;
    private final FeishuNotifications notifications;
    FeishuLogin(JdbcTemplate db,UserDetailsService users,FeishuClient client,TransactionTemplate tx,Ledger ledger,
                FeishuNotifications notifications){
        this.db=db;
        this.users=users;
        this.client=client;
        this.tx=tx;
        this.ledger=ledger;
        this.notifications=notifications;
    }
    static void passwordLogin(HttpSession session,String login){
        session.removeAttribute(PENDING);
        session.removeAttribute(LINK);
        session.setAttribute(PASSWORD,login);
    }
    record Pending(String state,String verifier,String member,String appId,String tenant,Instant deadline){}
    record Link(String ticket,String appId,String tenant,String openId,Instant deadline){}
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
    Map<String,Object> status(Principal p,HttpSession session){
        boolean enabled=client.settings().isPresent();
        String binding=p==null||(!enabled&&!ledger.usesMySql())?"":db.query("""
            select f.created_at from feishu_bindings f join members m on m.id=f.member_id
            where m.login=? and m.enabled=1""",(r,n)->r.getString(1),p.getName()).stream().findFirst().orElse("");
        return Map.of("enabled",enabled,"canBind",owner(p,session)!=null,"bound",!binding.isEmpty(),"binding",binding,
                      "notificationsEnabled",enabled&&notifications.enabled());
    }
    record Unbind(String proof,String binding){
        @Override public String toString(){return "Feishu unbind";}
    }
    @PostMapping("/unbind")
    Map<String,Boolean> unbind(Principal p,HttpSession session,@RequestBody Unbind input){
        String login=p.getName();
        ledger.recheck(login,input.proof());
        if(input.binding()==null||input.binding().isBlank())throw new Problem(409,"请刷新后确认当前绑定。");
        synchronized(client){
            tx.executeWithoutResult(transaction->{
                int removed=db.update("""
                    delete from feishu_bindings where member_id=(select id from members where login=? and enabled=1)
                    and created_at=?""",login,input.binding());
                if(removed!=1)throw new Problem(409,"飞书绑定已变化，请刷新后重试。");
                event(login,"解绑飞书");
            });
        }
        passwordLogin(session,login);
        return Map.of("bound",false);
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
        session.removeAttribute(LINK);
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
            bind(flow.member(),app,openId);
            return Map.of("result","bound");
        }
        var matches=db.queryForList("""
            select case when m.enabled=1 then m.login end from members m join feishu_bindings f on f.member_id=m.id
            where f.app_id=? and f.tenant_key=? and f.open_id=?
            """,String.class,app.appId(),app.tenantKey(),openId);
        if(matches.isEmpty()){
            var link=new Link(FeishuClient.nonce(),app.appId(),app.tenantKey(),openId,Instant.now().plusSeconds(300));
            session.setAttribute(LINK,link);
            return Map.of("result","needsBinding","ticket",link.ticket());
        }
        if(matches.size()!=1||matches.getFirst()==null)
            throw new Problem(403,"此飞书已绑定的工作台账号不可用，请联系管理员。");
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
    static class BindingFailure extends SessionAuthenticationException {
        final int status;
        BindingFailure(int status,String reason){super(reason);this.status=status;}
    }
    // Runs only after Spring verifies the password and before it saves the authenticated session.
    void bindOnLogin(Authentication auth,HttpServletRequest request,HttpServletResponse response){
        String ticket=request.getParameter("feishuBinding");
        if(ticket==null)return;
        var session=request.getSession(false);
        var expired=new BindingFailure(409,"本次绑定已失效，请重新使用飞书登录。");
        if(session==null||request.getQueryString()!=null)throw expired;
        try{
            var app=settings();
            Link link;
            synchronized(org.springframework.web.util.WebUtils.getSessionMutex(session)){
                if(!(session.getAttribute(LINK) instanceof Link pending)||!pending.ticket().equals(ticket))throw expired;
                session.removeAttribute(LINK);
                link=pending;
            }
            if(!Instant.now().isBefore(link.deadline())||!app.appId().equals(link.appId())||
                !app.tenantKey().equals(link.tenant()))throw expired;
            if(!(auth.getPrincipal() instanceof SafeApplication.WorkspaceUser user)||user.marker.startsWith("initial-"))
                throw new BindingFailure(409,"请先用账号密码登录并修改初始密码，再绑定飞书。");
            bind(user.getUsername(),app,link.openId());
        }catch(Problem e){
            throw new BindingFailure(e.status,e.getMessage());
        }catch(DataAccessException e){
            throw new BindingFailure(503,"暂时无法绑定，请稍后重新使用飞书登录。");
        }
    }
    private void bind(String member,FeishuClient.Settings app,String openId){
        try{
            tx.executeWithoutResult(transaction->{
                int inserted=db.update("""
                    insert into feishu_bindings(member_id,app_id,tenant_key,open_id)
                    select id,?,?,? from members where login=? and enabled=1
                    """,app.appId(),app.tenantKey(),openId,member);
                if(inserted!=1)throw new Problem(409,"工作台账号不可用。");
                event(member,"绑定飞书");
            });
        }catch(DataAccessException failure){
            // The two unique keys also protect against concurrent binding in another browser.
            if(db.queryForObject("""
                select count(*) from feishu_bindings f join members m on m.id=f.member_id where m.login=?
                """,Integer.class,member)>0)
                throw new Problem(409,"该工作台账号已绑定飞书，无法重复绑定。");
            if(db.queryForObject("""
                select count(*) from feishu_bindings where app_id=? and tenant_key=? and open_id=?
                """,Integer.class,app.appId(),app.tenantKey(),openId)>0)
                throw new Problem(409,"该飞书已绑定其他工作台账号，无法重复绑定。");
            throw failure;
        }
    }
    private void event(String login,String action){
        db.update("insert into java_events(actor,action,target,at,snapshot) values(?,?,?,?,?)",
            login,action,login,Instant.now().toString(),"{}");
    }
}

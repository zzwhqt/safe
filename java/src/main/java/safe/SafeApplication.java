package safe;

import java.nio.file.*;
import java.util.*;
import java.security.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;

import org.springframework.boot.*;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.*;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.filter.OncePerRequestFilter;
import jakarta.servlet.*;
import jakarta.servlet.http.*;

@SpringBootApplication
@org.springframework.scheduling.annotation.EnableScheduling
@RestController
public class SafeApplication {
    public static void main(String[] args) throws Exception {
        Path path = Path.of(System.getProperty("user.home"),"Library/Application Support/SafeReview");
        Files.createDirectories(path,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        SpringApplication.run(SafeApplication.class,args);
    }

    // Compatible with the original local Werkzeug password digests.
    static String initialPassword(String pass){
        return new WorkspaceEncoder().encode(pass,"initial-"+UUID.randomUUID());
    }
    @Bean PasswordEncoder passwords() {return new WorkspaceEncoder();}
        static class WorkspaceEncoder implements PasswordEncoder {
            String hash(CharSequence value,String salt) {
                try {
                    var key = new PBEKeySpec(value.toString().toCharArray(),salt.getBytes(StandardCharsets.UTF_8),600000,256);
                    return HexFormat.of().formatHex(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(key).getEncoded());
                } catch (GeneralSecurityException e) { throw new IllegalStateException(e); }
            }
            public String encode(CharSequence raw) {
                return encode(raw,UUID.randomUUID().toString());
            }
            String encode(CharSequence raw,String salt){
                return "pbkdf2:sha256:600000$"+salt+"$"+hash(raw,salt);
            }
            public boolean matches(CharSequence raw,String encoded) {
                String[] parts=encoded.split("[$]");
                return raw!=null && raw.length()<=128 && parts.length==3 && parts[0].equals("pbkdf2:sha256:600000")
                        && MessageDigest.isEqual(hash(raw,parts[1]).getBytes(StandardCharsets.UTF_8),
                            parts[2].getBytes(StandardCharsets.UTF_8));
            }

    }

    // The random salt changes on each password update. Retain only that marker after login.
    static final class WorkspaceUser extends User {
        final String marker;
        WorkspaceUser(String login,String digest,String role){
            super(login,digest,List.of(new org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_"+role)));
            marker=digest.split("[$]",3)[1];
        }
    }
    @Bean UserDetailsService users(JdbcTemplate db) {
        return id -> db.query("select * from users where id=?", (rs,n) ->
                new WorkspaceUser(rs.getString("id"),rs.getString("password"),rs.getString("role")),id).stream().findFirst()
                .orElseThrow(()->new UsernameNotFoundException("unknown user"));
    }

    private final LoginWindow failures=new LoginWindow();
    static final class LoginWindow {
        private final Map<String,ArrayDeque<Long>> byLogin=new HashMap<>();
        private long sweep;
        synchronized boolean blocked(String name,long now,boolean failure){
            if(now>=sweep){
                byLogin.values().removeIf(q->q.isEmpty()||q.getLast()<=now-60000);
                sweep=now+60000;
            }
            String id=Objects.toString(name,"").strip().toLowerCase(Locale.ROOT);
            if(id.length()>128)return true;
            var q=byLogin.get(id);
            if(q==null){
                if(!failure)return false;
                if(byLogin.size()>=10000)return true;
                byLogin.put(id,q=new ArrayDeque<>());
            }
            while(!q.isEmpty()&&q.getFirst()<=now-60000)q.removeFirst();
            if(q.size()>=12)return true;
            if(failure)q.add(now);
            return false;
        }
        synchronized void clear(String name){byLogin.remove(name.strip().toLowerCase(Locale.ROOT));}
    }
    @Bean SecurityFilterChain security(HttpSecurity http,UserDetailsService directory,TestRam test,FeishuLogin feishu,@Value("${safe.public-origin:}") String origin) throws Exception {
        if(test.corporate)http.authorizeHttpRequests(auth->auth.requestMatchers("/demo","/demo/**").denyAll());
        http.addFilterBefore(new OncePerRequestFilter(){
            protected void doFilterInternal(HttpServletRequest req,HttpServletResponse res,FilterChain chain)
                    throws ServletException,java.io.IOException {
                String host="127.0.0.1:"+req.getLocalPort();
                if(!host.equals(req.getHeader("Host")) ||
                  (!Set.of("GET","HEAD").contains(req.getMethod()) && !(origin.isEmpty()?"http://"+host:origin).equals(req.getHeader("Origin")))){
                    res.sendError(403);return;
                }
                if(req.getContentLengthLong()>131072){res.sendError(413);return;}
                var authentication=org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication();
                if(authentication!=null&&authentication.getPrincipal() instanceof WorkspaceUser signed){
                    boolean valid;
                    try{
                        var current=(WorkspaceUser)directory.loadUserByUsername(signed.getUsername());
                        valid=signed.marker.equals(current.marker);
                        if(valid&&signed.marker.startsWith("initial-")&&req.getRequestURI().startsWith("/api/")
                            &&!Set.of("/api/csrf","/api/me/password","/api/workspace","/api/logout","/api/login").contains(req.getRequestURI())){
                            res.setStatus(403);return;
                        }
                    }catch(UsernameNotFoundException missing){valid=false;}
                    if(!valid){
                        new org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler().logout(req,res,authentication);
                        if(req.getRequestURI().startsWith("/api/"))res.setStatus(401);
                        else res.sendRedirect("/login.html");
                        return;
                    }
                }
                if(req.getRequestURI().equals("/api/login") && failures.blocked(req.getParameter("username"),System.currentTimeMillis(),false)){
                    res.setStatus(429);return;
                }
                chain.doFilter(req,res);
            }
        }, UsernamePasswordAuthenticationFilter.class);
        return http.authorizeHttpRequests(auth->auth
            .requestMatchers("/login.html","/login.js","/api/csrf","/error").permitAll()
            .requestMatchers("/api/feishu/status","/api/feishu/start","/api/feishu/finish").permitAll()
            .requestMatchers("/api/my-ram").hasRole("cto")
            .anyRequest().authenticated())
          .sessionManagement(s->s.addSessionAuthenticationStrategy(feishu::bindOnLogin))
          .formLogin(f->f.loginPage("/login.html").loginProcessingUrl("/api/login")
            .successHandler((r,s,a)->{
                failures.clear(a.getName());
                FeishuLogin.passwordLogin(r.getSession(),a.getName());
                s.setStatus(204);
            })
            .failureHandler((r,s,e)->{
                if(e instanceof FeishuLogin.BindingFailure failure){
                    s.setStatus(failure.status);
                    s.setContentType("text/plain;charset=UTF-8");
                    s.getWriter().write(failure.getMessage());
                    return;
                }
                failures.blocked(r.getParameter("username"),System.currentTimeMillis(),true);
                s.setStatus(401);
            }).permitAll())
          .logout(l->l.logoutUrl("/api/logout").logoutSuccessHandler((r,s,a)->s.setStatus(204)))
          .exceptionHandling(ex->ex.authenticationEntryPoint((r,s,e)->{
              if(r.getRequestURI().startsWith("/api/"))s.setStatus(401);
              else s.sendRedirect("/login.html");
          })).build();
    }

    @GetMapping("/demo/") void demo(HttpServletRequest request,HttpServletResponse response) throws Exception {
        request.getRequestDispatcher("/index.html").forward(request,response);
    }
    @GetMapping("/api/csrf") Map<String,String> csrf(CsrfToken token){
        return Map.of("token",token.getToken());
    }

    @Bean ApplicationRunner initialize(JdbcTemplate db, PasswordEncoder encoder, Ledger ledger, TestRam test,
                                        @Value("${safe.home}") String home){
        return args->{
            if(ledger.usesMySql()){
                if(test.corporate){
                    if(!"safe_company".equals(db.queryForObject("select database()",String.class))||
                       test.pin!=null&&!test.pin.equals(db.queryForObject("select account_hash from cloud_context where id=1",String.class)))
                        throw new IllegalStateException("公司环境必须使用独立公司库并核对云账号指纹");
                }else if(test.enabled && (!test.home.equals(Path.of("/var/lib/safe-live")) ||
                    !"safe_live".equals(db.queryForObject("select database()",String.class))||test.pin==null||
                    !test.pin.equals(db.queryForObject("select account_hash from cloud_context where id=1",String.class))))
                    throw new IllegalStateException("真实 RAM 仅允许专用测试库");
            }else{
            if(test.corporate)throw new IllegalStateException("公司环境只允许 MySQL");
            db.execute("CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,name TEXT,role TEXT,password TEXT)");
            db.execute("CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY,title TEXT UNIQUE,owner TEXT,version INTEGER,spec TEXT)");
            db.execute("CREATE TABLE IF NOT EXISTS java_requests(id INTEGER PRIMARY KEY AUTOINCREMENT, family TEXT, data TEXT)");
            db.execute("CREATE TABLE IF NOT EXISTS java_events(seq INTEGER PRIMARY KEY AUTOINCREMENT,actor TEXT,action TEXT,target TEXT,at TEXT, snapshot TEXT)");
            db.execute("CREATE TABLE IF NOT EXISTS java_keys(actor TEXT,k TEXT,fp TEXT,PRIMARY KEY(actor,k))");
            Delivery.init(db);
            }
            if(test.corporate){
                db.query("select id,name from users where id in ('cto','ceo')",
                    (org.springframework.jdbc.core.RowCallbackHandler)rs->Ledger.NAMES.put(rs.getString(1),rs.getString(2)));
                ledger.bootstrap();
                return;
            }
            if(db.queryForObject("SELECT count(*) FROM users",Integer.class)==0){
                Path file=Path.of(home,"本机登录.txt");
                Files.createFile(file,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
                for(var e:Ledger.NAMES.entrySet()){

                    String id=e.getKey(),pass=UUID.randomUUID().toString();
                    String role=Set.of("cto","ceo").contains(id)?id:"developer";
                    Files.writeString(file,e.getValue()+"  "+role+"  "+id+"  "+pass+"\n",StandardOpenOption.APPEND);
                    db.update("INSERT INTO users VALUES(?,?,?,?)",id,e.getValue(),role,encoder.encode(pass));
                }
            }
            if(db.queryForObject("select count(*) from users where id='ceo'",Integer.class)==0){
                String pass=UUID.randomUUID().toString();
                Files.writeString(Path.of(home,"本机登录.txt"),"袁日正  ceo  ceo  "+pass+"\n",StandardOpenOption.CREATE,StandardOpenOption.APPEND);
                db.update("insert into users values('ceo','袁日正','ceo',?)",encoder.encode(pass));
            }
            ledger.bootstrap();
        };
    }
}

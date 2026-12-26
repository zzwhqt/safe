package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import static safe.Ledger.*;

// Lock affected rows before any consistent read. Cloud identity allocation still shares a single sequence.
final class CommandGuard {
    static boolean enter(Ledger l,String actor,UUID key,Command cmd) throws Exception{
        var data=cmd.data();
        String action=cmd.action();
        boolean personalNotice=l.live()&&action.equals("flow")&&"notices".equals(data.path("op").asText());
        boolean newOrder=l.live()&&action.equals("project");
        boolean order=l.live()&&action.equals("flow")&&data.hasNonNull("project")&&!personalNotice&&
            !Set.of("assign","investigation","rule").contains(data.path("op").asText());
        boolean localFlow=order&&Set.of("withdraw-application","reject-delivery","revise-delivery","ak-extension-request",
            "ak-extension-withdraw","confirm-stop","complete-project","delete-project","progress","finish-batch","reconcile-batch").contains(data.path("op").asText());
        if(personalNotice)l.db.queryForObject("select id from members where login=? for update",Long.class,actor);
        else if(!newOrder&&!localFlow)l.lockCloud();
        var locked=order?l.db.queryForList("select version from projects where public_id=? for update",Integer.class,data.path("project").asText()):List.<Integer>of();
        var fingerprint=data.deepCopy();
        if("resetMemberPassword".equals(action))fingerprint.remove(List.of("newPassword","confirmation"));
        if(fingerprint.path("newMember").isObject())((ObjectNode)fingerprint.get("newMember")).remove("password");
        String fp=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
             .digest((cmd.version()+":"+action+":"+fingerprint).getBytes(StandardCharsets.UTF_8)));
        int inserted=l.db.update(l.mysql?"insert ignore into java_keys values(?,?,?)":"insert or ignore into java_keys values(?,?,?)",actor,key.toString(),fp);
        if(inserted==0){
            current(fp.equals(l.db.queryForObject("select fp from java_keys where actor=? and k=?",String.class,actor,key.toString())));
            return false;
        }
        if(l.mysql&&data.path("id").canConvertToInt()&&("withdraw".equals(action)||action.endsWith("Review")
            ||"program".equals(action)||"projectRole".equals(action)))
            l.db.queryForList("select id from java_requests where id=? for update",data.get("id").asInt());
        if(order&&data.has("orderVersion")){
            current(locked.size()==1&&data.get("orderVersion").isInt()&&locked.getFirst()==data.get("orderVersion").intValue());
        }else if(!personalNotice&&!newOrder){
            int currentVersion=l.version();
            if(l.live()&&cmd.version()>=0&&cmd.version()<currentVersion)
                current(l.db.queryForObject("select count(*) from java_events where seq>? and action not in ('notices','project','飞书登录','绑定飞书')",Integer.class,cmd.version())==0);
            else current(cmd.version()==currentVersion);
        }

        return true;
    }
}

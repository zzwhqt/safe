package safe;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.Test;
import org.springframework.scheduling.annotation.Scheduled;
import static org.junit.jupiter.api.Assertions.*;

class AccountAlertsTest {
    private final ObjectMapper mapper=new ObjectMapper();
    @Test void classifications(){
        var user=mapper.createObjectNode().put("uid","1").put("usage","memberRam").put("owner","成员");
        var report=mapper.createObjectNode();
        var issues=report.putArray("issues");
        issues.add("未发现通过用户组继承的业务权限");
        var direct=report.putArray("sources").addObject().put("complete",true);
        var policy=direct.putArray("policies").addObject().put("status","normal");
        var rule=policy.putObject("document").putArray("Statement").addObject().put("Effect","Deny");
        assertNull(AccountAlerts.finding(user,"",report,List.of(),""));
        rule.put("Effect","Allow");
        user.put("usage","projectAk");
        assertNull(AccountAlerts.finding(user,"",report,List.of(),""));
        user.putArray("keys").addObject().put("status","Inactive");
        assertEquals("待确认",AccountAlerts.finding(user,"",report,List.of(),"").level());
        user.remove("keys");
        assertEquals("未核实",AccountAlerts.finding(user,"",report,List.of(),"读取失败").level());
        user.put("usage","memberRam");
        issues.add("个人身份存在未通过组继承的直接授权").add("个人身份同时具有控制台登录和 AK");
        var row=AccountAlerts.finding(user,"",report,List.of(policy),"读取失败");
        assertEquals("异常",row.level());
        assertEquals(List.of("个人账号直授","控制台与 AK 混用","资源组直授","读取失败"),row.reasons());
        assertTrue(row.incomplete());
    }
    @Test void oneWorkerRetainsLastGoodResult()throws Exception{
        var gate=new CountDownLatch(1);
        var alerts=new AccountAlerts(null){
            int calls;
            @Override Snapshot scan(){
                if(++calls==1){
                    var row=finding(mapper.createObjectNode().put("uid","1"),"",null,List.of(),"");
                    return new Snapshot(new Status(UUID.randomUUID(),"12:00",false,false,1,1),List.of(row));
                }
                try{gate.await(5,TimeUnit.SECONDS);}catch(InterruptedException ex){Thread.currentThread().interrupt();}
                throw new IllegalStateException();
            }
        };
        alerts.start();
        waitForFinish(alerts);
        assertEquals(1,alerts.snapshot().status().count());
        var running=alerts.start();
        assertTrue(running.running());
        assertSame(running,alerts.start());
        assertEquals("12:00",alerts.snapshot().status().at());
        gate.countDown();
        waitForFinish(alerts);
        assertTrue(alerts.snapshot().status().failed());
        assertEquals(1,alerts.snapshot().rows().size());
        assertEquals(2,alerts.calls);
        alerts.stop();
    }
    private void waitForFinish(AccountAlerts alerts)throws Exception{
        for(int i=0;i<500&&alerts.snapshot().status().running();i++)Thread.sleep(10);
        assertFalse(alerts.snapshot().status().running());
    }
    @Test void hourlyAndCtoOnly()throws Exception{
        assertEquals(3600000,Ledger.class.getMethod("scanAccounts").getAnnotation(Scheduled.class).fixedRate());
        var ledger=new Ledger(null,mapper,null,null,null){@Override boolean live(){return true;}};
        for(String role:List.of("ceo","developer")){
            assertThrows(Ledger.Problem.class,()->ledger.accountAlerts(()->role));
            assertThrows(Ledger.Problem.class,()->ledger.refreshAccountAlerts(()->role));
        }
        assertFalse(ledger.accountAlerts(()->"cto").status().running());
    }
}

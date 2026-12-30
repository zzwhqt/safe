package safe;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.security.Principal;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
class OssTrafficHistory {
    private static final long HOUR=3600000L, DAY=24*HOUR;
    private static final List<String> METRICS=List.of("UserInternetSend","UserIntranetSend");
    private final Ledger ledger;
    private final TestRam ram;
    private final JdbcTemplate db;
    private final ObjectMapper mapper;
    private final AtomicBoolean collecting=new AtomicBoolean();
    private volatile long lastHour;

    OssTrafficHistory(Ledger ledger,TestRam ram,JdbcTemplate db,ObjectMapper mapper){
        this.ledger=ledger;
        this.ram=ram;
        this.db=db;
        this.mapper=mapper;
    }

    // Leave ten minutes for CMS ingestion. Re-read recent hours to absorb late samples.
    private static long through(){return (System.currentTimeMillis()-600000L)/HOUR*HOUR;}

    @Scheduled(initialDelay=10000,fixedDelay=300000)
    void schedule(){
        long end=through();
        if(!ledger.live()||ram.operator==null||lastHour==end||!collecting.compareAndSet(false,true))return;
        Thread.startVirtualThread(()->{
            try{
                collect(end);
            }catch(RuntimeException e){
                LoggerFactory.getLogger(getClass()).warn("OSS 流量采集未启动，稍后重试");
            }finally{collecting.set(false);}
        });
    }

    void collect(long end){
        ram.verifyOperator();
        boolean backfill=lastHour/DAY!=end/DAY;
        boolean success=true;
        for(String metric:METRICS){
            success&=archive(metric,end-(backfill?30:2)*DAY,end);
            if(backfill)success&=archive(metric,end-31*DAY,end-30*DAY);
        }
        if(success)lastHour=end;
    }

    private boolean archive(String metric,long start,long end){
        try{
            var samples=ledger.trafficSamples(metric,start,end,3600);
            var rows=new ArrayList<Object[]>();
            for(int i=0;i<samples.length;i++){
                if(samples[i]!=null)rows.add(new Object[]{ram.pin,metric,start+(i+1)*HOUR,samples[i]});
            }
            if(!rows.isEmpty())db.batchUpdate("""
                insert into oss_traffic_hourly(account_hash,metric,end_ms,byte_count) values(?,?,?,?)
                on duplicate key update byte_count=values(byte_count)
                """,rows);
            return true;
        }catch(java.io.IOException|RuntimeException e){
            LoggerFactory.getLogger(getClass()).warn("OSS 小时流量归档失败，稍后重试 {}",metric);
            return false;
        }
    }

    @GetMapping("/api/cloud/oss-history")
    ObjectNode history(Principal user){
        Ledger.allow(ledger.live()&&"cto".equals(user.getName())&&ram.operator!=null);
        return read(through());
    }

    ObjectNode read(long end){
        long start=end-93*DAY;
        var out=mapper.createObjectNode().put("since",start).put("through",end);
        var samples=out.putObject("samples");
        for(String metric:METRICS){
            var hours=new Long[93*24];
            db.query("""
                select end_ms,byte_count from oss_traffic_hourly
                where account_hash=? and metric=? and end_ms>? and end_ms<=?
                """,rs->{hours[(int)((rs.getLong(1)-start)/HOUR)-1]=rs.getLong(2);},
                ram.pin,metric,start,end);
            samples.set(metric,mapper.valueToTree(hours));
        }
        return out;
    }
}

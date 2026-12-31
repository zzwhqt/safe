package safe;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.sqlite.Function;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class OssMeterTest {
    @Test void requestScopeAndSourceValidation(){
        String hash=RamArchive.hash("fixture-id");
        var query=OssMeter.query(List.of(new OssMeter.Key(hash,0,0)),3600);
        assertTrue(query.contains(hash));
        assertFalse(query.contains("fixture-id"));
        assertThrows(Ledger.Problem.class,()->OssMeter.Source.parse("https://example.com/demo/store"));
        assertThrows(Ledger.Problem.class,()->new OssMeter.Counts(0,-1));
        assertEquals(new OssMeter.Counts(4,6),new OssMeter.Counts(1,2).plus(new OssMeter.Counts(3,4)));
    }
    @Test void countsInternalResponsesByBucketAndRequest()throws Exception{
        try(var ds=new SingleConnectionDataSource("jdbc:sqlite::memory:",true)){
            // Run the aggregation against fixture logs, adapting only SLS scalar functions.
            var connection=ds.getConnection().unwrap(org.sqlite.SQLiteConnection.class);
            for(String fn:List.of("to_hex","sha256","to_utf8")){
                Function.create(connection,fn,new Function(){
                    protected void xFunc()throws SQLException{
                        result(fn.equals("sha256")?RamArchive.hash(value_text(0)):value_text(0));
                    }
                });
            }
            Function.create(connection,"regexp_like",new Function(){
                protected void xFunc()throws SQLException{result(value_text(0).matches(value_text(1))?1:0);}
            });
            var db=new JdbcTemplate(ds);
            db.execute("create table log(access_id,bucket,request_id,__time__,response_body_length,operation,http_status,host)");
            String internal="demo.oss-cn-hangzhou-internal.aliyuncs.com";
            for(String bucket:List.of("a","a","b"))
                db.update("insert into log values('k',?,'r1',10,50,'GetObject',200,?)",bucket,internal);
            db.update("insert into log values('k','a','r2',20,5,'GetObject',206,?)",internal);
            db.update("insert into log values('k','a','r3',20,5,'GetObject',206,?)",internal);
            db.update("insert into log values('k','a','r4',20,100,'GetObject',403,?)",internal);
            db.update("insert into log values('k','a','r5',20,100,'PutObject',200,?)",internal);
            db.update("insert into log values('k','a','r6',20,100,'GetObject',200,?)",internal.replace("-internal",""));
            db.update("insert into log values('other','a','r7',20,100,'GetObject',200,?)",internal);
            String sql=OssMeter.query(List.of(new OssMeter.Key(RamArchive.hash("k"),0,0)),20);
            var row=db.queryForMap(sql.substring(sql.indexOf('|')+1));
            assertEquals(100,((Number)row.get("frozen_bytes")).longValue());
            assertEquals(10,((Number)row.get("recent_bytes")).longValue());
            db.update("insert into log values('k2','a','r8',86401,13,'GetObject',200,?)",internal);
            db.update("insert into log values('k2','a','r9',19,500,'GetObject',200,?)",internal);
            db.update("insert into log values('k','a','r10',21,500,'GetObject',200,'custom.invalid')");
            db.update("update log set access_id='fixture0'||access_id");
            db.update("insert into log values('fixture0k2','a','r11',86400,7,'GetObject',200,?)",internal);
            var keys=Map.of("fixture0k",0L,"fixture0k2",20L);
            for(boolean indexed:List.of(true,false)){
                for(int i=0;i<2;i++){
                    String weekly=OssMeter.weeklyQuery(keys,0,i*86400L,(i+1)*86400L,indexed);
                    assertEquals(indexed,weekly.contains("access_id:\"fixture0k\""));
                    if(!indexed)assertFalse(weekly.contains("fixture0"));
                    assertTrue(weekly.contains(RamArchive.hash("fixture0k")));
                    var day=db.queryForMap(weekly.substring(weekly.indexOf('|')+1));
                    assertEquals(i,((Number)day.get("day_index")).intValue());
                    assertEquals(i==0?110:20,((Number)day.get("internal_bytes")).longValue());
                    assertEquals(i==0?100:0,((Number)day.get("public_bytes")).longValue());
                }
            }
        }
    }
    @Test void weeklySeparatesPersonalAndProjectKeys(){
        var ledger=new Ledger(null,new ObjectMapper(),null,null,null);
        assertThrows(Ledger.Problem.class,()->ledger.weeklyTraffic(()->"wang","wang",null));
        assertEquals("未接入 OSS 访问日志",ledger.ossMeter.weekly("wang",null).path("status").asText());
        var item=new ObjectMapper().createObjectNode().put("usage","memberAk").put("member","a");
        assertTrue(OssMeter.belongs(item,"a",null));
        assertFalse(OssMeter.belongs(item,"b",null));
        assertFalse(OssMeter.belongs(item,null,1));
        item.remove("member");
        item.put("usage","projectAk").put("root",1);
        assertTrue(OssMeter.belongs(item,null,1));
        assertFalse(OssMeter.belongs(item,null,2));
        assertFalse(OssMeter.belongs(item,"a",null));
        item.put("company",true);
        assertFalse(OssMeter.belongs(item,null,1));
        assertThrows(Ledger.Problem.class,()->OssMeter.weeklyQuery(Map.of("raw\" OR *",0L),0,0,86400,true));
        assertEquals("",OssMeter.weeklyQuery(Map.of("fixture0k",86400L),0,0,86400,true));
    }
    @Test void incompleteDaysSplitWithoutDoubleCountingOrPublishingPartialResults()throws Exception{
        long[] internal=new long[7],internet=new long[7];
        var row=Map.of("day_index","0","internal_bytes","7","public_bytes","8");
        var ranges=new java.util.ArrayList<String>();
        assertTrue(OssMeter.sumWindow((lo,hi)->{
            ranges.add(lo+"-"+hi);
            if(hi-lo>3600)throw new OssMeter.Incomplete();
            return List.of(row);
        },0,7200,0,internal,internet));
        assertEquals(List.of("0-7200","0-3600","3600-7200"),ranges);
        assertEquals(14,internal[0]);
        assertEquals(16,internet[0]);
        assertThrows(OssMeter.Incomplete.class,()->OssMeter.sumWindow((a,b)->{
            throw new OssMeter.Incomplete();
        },0,7200,0,internal,internet));
        assertThrows(Ledger.Problem.class,()->OssMeter.sumWindow((a,b)->List.of(row),86400,90000,1,internal,internet));
        assertThrows(Ledger.Problem.class,()->OssMeter.sumWindow((a,b)->List.of(row,row),0,3600,0,internal,internet));
    }
    @Test void retriesLateLogsRotationAndBatchIsolation()throws Exception{
        try(var ds=new SingleConnectionDataSource("jdbc:sqlite::memory:",true)){
            var db=new JdbcTemplate(ds);
            db.execute("""
                create table oss_ak_meter(key_hash text primary key,request_id integer,since_sec integer,
                    sealed_before integer,sealed_bytes integer,recent_bytes integer,through_sec integer,ended_sec integer)
                """);
            db.execute("create table program_secrets(request_id integer,scope_id integer)");
            db.execute("create table permission_projects(id integer,delivery_id integer)");
            db.execute("create table deliveries(id integer,batch_code text)");
            db.execute("insert into program_secrets values(17,22)");
            db.execute("insert into permission_projects values(22,33)");
            db.execute("insert into deliveries values(33,'REQ-1')");
            db.execute("insert into oss_ak_meter values('first',17,0,0,0,0,0,null)");
            var json=new ObjectMapper();
            var l=new Ledger(db,json,null,null,null);
            var project=json.createObjectNode();
            var b=project.putArray("deliveries").addObject().put("programId",17).put("batch","REQ-1").put("gb",9);
            b.putObject("authorization");
            var projects=List.of(project);
            l.ossMeter.attach(projects,l.ossMeter.snapshot);
            assertEquals("未接入 OSS 日志",b.at("/ossMeter/status").asText());
            assertTrue(b.at("/ossMeter/bytes").isMissingNode());
            var meter=new OssMeter(l,"cn-hangzhou/example/oss-log-store");
            var start=new OssMeter.Key("first",0,0);
            assertTrue(meter.save(start,3000,new OssMeter.Counts(0,90)));
            assertFalse(meter.save(start,3000,new OssMeter.Counts(0,90)));
            var second=new OssMeter.Key("first",0,3000);
            assertFalse(meter.save(second,3200,new OssMeter.Counts(0,50)));
            assertTrue(meter.save(second,7500,new OssMeter.Counts(100,20)));
            assertFalse(meter.save(second,7500,new OssMeter.Counts(100,20)));
            assertTrue(meter.save(new OssMeter.Key("first",3600,7500),11100,new OssMeter.Counts(20,0)));
            db.execute("update oss_ak_meter set ended_sec=7100");
            db.execute("insert into oss_ak_meter values('second',17,3600,7200,0,30,11100,null)");
            var failed=new OssMeter.Snapshot("同步失败",1);
            meter.attach(projects,failed);
            assertEquals(150,b.at("/ossMeter/bytes").asLong());
            assertEquals("同步失败",b.at("/ossMeter/status").asText());
            assertEquals(9,b.get("gb").asInt());
            b.put("batch","REQ-2");
            meter.attach(projects,failed);
            assertTrue(b.at("/ossMeter/bytes").isMissingNode());
        }
    }
}

package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.*;
import java.net.URI;
import java.net.http.*;
import java.nio.file.Files;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import static safe.Ledger.*;

/** Read-only Pipeline connector for the isolated lab. No user-controlled URLs or forwarded credentials. */
final class Pipeline {
    private static final String BASE="https://www.egoscale.com.cn/pipeline/api/v1";
    private final Ledger l;
    private final HttpClient http=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private String token;
    private long loginAfter;
    private final Map<Long,ObjectNode> latest=new ConcurrentHashMap<>();
    volatile long version;
    Pipeline(Ledger ledger){l=ledger;}
    boolean enabled(){
        return l.live()&&!l.test.corporate&&Files.isRegularFile(l.test.home.resolve("pipeline.json"));
    }
    private synchronized String login(String expired)throws Exception{
        if(token!=null&&!token.equals(expired))return token;
        token=null;
        if(System.currentTimeMillis()<loginAfter)throw new Problem(503,"Pipeline 登录暂不可用，请稍后重试");
        loginAfter=System.currentTimeMillis()+60000;
        var cfg=l.mapper.readTree(Files.readAllBytes(l.test.home.resolve("pipeline.json")));
        var login=l.mapper.createObjectNode().put("username",cfg.path("username").asText()).put("password",cfg.path("password").asText());
        var response=http.send(HttpRequest.newBuilder(URI.create(BASE+"/auth/login")).timeout(Duration.ofSeconds(8))
            .header("Content-Type","application/json").POST(HttpRequest.BodyPublishers.ofByteArray(l.mapper.writeValueAsBytes(login))).build(),
            HttpResponse.BodyHandlers.ofByteArray());
        if(response.statusCode()!=200)throw new Problem(503,"Pipeline 登录失败，请检查测试服务配置");
        var value=l.mapper.readTree(response.body()).path("access_token").asText("");
        if(value.isBlank())throw new Problem(502,"Pipeline 登录响应异常");
        return token=value;
    }
    private JsonNode get(String path){
        allow(enabled());
        try{
            String auth=login(null);
            for(int i=0;i<2;i++){
                var result=http.send(HttpRequest.newBuilder(URI.create(BASE+"/delivery/"+path)).timeout(Duration.ofSeconds(10))
                    .header("Authorization","Bearer "+auth).GET().build(),HttpResponse.BodyHandlers.ofByteArray());
                if(result.statusCode()==200)return l.mapper.readTree(result.body());
                if(result.statusCode()==401&&i==0){auth=login(auth);continue;}
                throw new Problem(502,"Pipeline 查询失败（"+result.statusCode()+"）");
            }
        }catch(Problem e){throw e;}catch(InterruptedException e){Thread.currentThread().interrupt();}
        catch(Exception e){throw new Problem(502,"无法读取 Pipeline，请稍后重试");}
        throw new Problem(503,"Pipeline 查询中断");
    }
    private final Object catalogLock=new Object();
    private volatile ObjectNode cached;
    private volatile long cachedAt;
    // Pipeline exposes batch lists inside customer details. Flatten them on the server.
    ObjectNode catalog(boolean refresh){
        allow(enabled());
        long ttl=refresh?60000:600000;
        if(cached!=null&&System.currentTimeMillis()-cachedAt<ttl)return cached;
        synchronized(catalogLock){
            if(cached!=null&&System.currentTimeMillis()-cachedAt<ttl)return cached;
            var customers=get("customers").path("items");
            if(!customers.isArray())throw new Problem(502,"无法获取 Pipeline 批次列表");
            var unique=new TreeMap<Long,ObjectNode>(Comparator.reverseOrder());
            try(var pool=java.util.concurrent.Executors.newFixedThreadPool(4)){
                var calls=new ArrayList<java.util.concurrent.Future<JsonNode>>();
                for(var customer:customers){
                    long id=customer.path("id").asLong();
                    check(id>0);
                    calls.add(pool.submit(()->get("customers/"+id+"/detail").path("batches")));
                }
                for(var call:calls){
                    var batches=call.get();
                    if(!batches.isArray())throw new Problem(502,"Pipeline 批次列表不完整");
                    for(var b:batches){
                        long id=b.path("batch_id").asLong();
                        check(id>0);
                        unique.put(id,l.mapper.createObjectNode().put("id",id).put("name",b.path("batch_name").asText())
                            .put("tasks",b.path("task_count").asInt())
                            .put("status",b.path("status").asText()).put("transferStatus",b.path("transfer_status").asText(""))
                            .set("packagedSeconds",duration(b,"packaged_duration")));
                    }
                }
            }catch(InterruptedException e){
                Thread.currentThread().interrupt();
                throw new Problem(503,"Pipeline 查询中断");
            }catch(java.util.concurrent.ExecutionException e){
                throw new Problem(502,"Pipeline 批次列表未完整返回，请重新加载");
            }
            var result=l.mapper.createObjectNode();
            result.putArray("batches").addAll(unique.values());
            cached=result;
            cachedAt=System.currentTimeMillis();
            return result;
        }
    }
    private static JsonNode duration(JsonNode data,String field){
        var value=data.path(field);
        return value.isNumber()&&Double.isFinite(value.asDouble())&&value.asDouble()>=0?value:NullNode.instance;
    }
    private static JsonNode packagedHours(JsonNode parts){
        double seconds=0;
        for(var part:parts){
            if(!part.path("packagedSeconds").isNumber())return NullNode.instance;
            seconds+=part.get("packagedSeconds").asDouble();
        }
        return DoubleNode.valueOf(seconds/3600);
    }
    static ObjectNode normalize(JsonNode data,long id){
        check(id>0&&data.path("batch_id").asLong()==id&&data.path("customer_id").asLong()>0);
        var row=JsonNodeFactory.instance.objectNode().put("id",id).put("customerId",data.get("customer_id").asLong())
            .put("name",data.path("name").asText()).put("tasks",data.path("task_count").asInt())
            .put("status",data.path("status").asText())
            .put("transferStatus",data.path("transfer_status").asText("")).put("checked",System.currentTimeMillis());
        row.set("packagedSeconds",duration(data,"packaged_duration"));
        JsonNode formal=null;
        for(var p:data.path("packages"))if("formal".equals(p.path("package_type").asText())&&
                (formal==null||p.path("id").asLong()>formal.path("id").asLong()))formal=p;
        if(formal!=null){
            row.put("packageId",formal.path("id").asLong());
            if(formal.path("file_size").asLong()>0)row.put("bytes",formal.get("file_size").asLong());
        }
        var progress=data.path("transfer_progress");
        long run=data.at("/transfer_run/run_id").asLong(),reported=progress.path("run_id").asLong();
        if(run>0)row.put("runId",run);
        long uploaded=progress.path("uploaded_bytes").asLong(-1),total=progress.path("total_bytes").asLong();
        if(reported>0&&(run==0||run==reported)&&total>0&&uploaded>=0&&uploaded<=total){
            row.put("runId",reported).put("uploaded",uploaded).put("bytes",total)
                .put("done",progress.path("done_items").asInt()).put("failed",progress.path("failed_items").asInt())
                .put("reported",progress.path("reported_at").asText(""));
        }
        var uploadedDuration=duration(data,"uploaded_duration");
        if(uploadedDuration.isNumber())row.set("uploadedSeconds",uploadedDuration);
        return row;
    }
    ObjectNode read(long id){
        check(id>0);
        var row=normalize(get("batches/"+id),id);
        latest.put(id,row);
        return row.deepCopy();
    }
    ObjectNode manifest(JsonNode input,boolean submit){
        var ids=input.path("ids");
        check(ids.isArray()&&!ids.isEmpty());
        var selected=new TreeSet<Long>();
        for(var id:ids)check(id.isIntegralNumber()&&id.canConvertToLong()&&id.asLong()>0&&selected.add(id.asLong()));
        var known=new HashSet<Long>();
        var inventory=cached!=null?cached:catalog(false);
        for(var b:inventory.path("batches"))known.add(b.get("id").asLong());
        if(!known.containsAll(selected))throw new Problem(409,"批次列表已变化，请刷新后重新选择");
        var out=l.mapper.createObjectNode().put("source","pipeline");
        var parts=out.putArray("batches");
        long bytes=0;
        int tasks=0;
        for(long id:selected){
            var part=read(id);
            if(!part.has("bytes")){
                long estimate=input.path("estimates").path(String.valueOf(id)).asLong();
                if(submit&&estimate<=0)throw new Problem(422,"批次 #"+id+" 暂无大小，请填写预计数据量");
                check(estimate>=0&&estimate<=100000000000000L);
                part.put("estimated",true).put("bytes",estimate);
            }
            bytes=Math.addExact(bytes,part.get("bytes").asLong());
            tasks=Math.addExact(tasks,part.get("tasks").asInt());
            parts.add(part);
        }
        check(tasks>=0);
        out.set("hours",packagedHours(parts));
        String key="pipeline-"+RamArchive.hash(selected.toString());
        return out.put("key",key).put("id",key).put("version","1")
            .put("name","Pipeline · "+parts.size()+" 个批次")
            .put("bytes",bytes).put("total",tasks);
    }
    static boolean bound(JsonNode b){return "pipeline".equals(b.at("/sourceManifest/source").asText());}
    static boolean overlaps(JsonNode a,JsonNode b){
        if(a.path("id").equals(b.path("id")))return true;
        for(var x:a.path("batches"))for(var y:b.path("batches"))if(x.path("id").asLong()==y.path("id").asLong())return true;
        return false;
    }
    void attach(ObjectNode batch,boolean refresh){
        if(!bound(batch)||batch.has("completion"))return;
        var rows=batch.putArray("pipelineProgress");
        long uploaded=0,done=0,failed=0;
        double seconds=0;
        boolean complete=true,hasDuration=true;
        for(var part:batch.at("/sourceManifest/batches")){
            long id=part.get("id").asLong();
            var row=refresh?read(id):latest.getOrDefault(id,(ObjectNode)part);
            check(row.path("customerId").asLong()==part.path("customerId").asLong());
            rows.add(row);
            if(!row.has("uploaded"))complete=false;
            if(!row.has("uploadedSeconds"))hasDuration=false;
            uploaded+=row.path("uploaded").asLong();
            done+=row.path("done").asLong();
            failed+=row.path("failed").asLong();
            seconds+=row.path("uploadedSeconds").asDouble();
        }
        batch.put("pipelinePartial",!complete).put("pipelineBytes",uploaded).put("gb",uploaded/1e9)
            .put("sent",done).put("failed",failed);
        batch.set("packagedHours",packagedHours(rows));
        if(hasDuration)batch.put("pipelineHours",seconds/3600);else batch.remove("pipelineHours");
    }
    void sync(){
        if(!enabled())return;
        var ids=l.db.queryForList("""
            select distinct b.board_batch_id from delivery_batches b
            join deliveries d on d.id=b.delivery_id and d.revision=b.revision
            where b.board_batch_id like 'pipeline:%' and d.state in ('ACTIVE','PENDING','STOPPED')
            """,String.class);
        if(ids.isEmpty())return;
        for(var key:ids){
            long id=Long.parseLong(key.substring("pipeline:".length()));
            try{read(id);}catch(Problem e){
                latest.computeIfPresent(id,(k,v)->v.deepCopy().put("stale",true));
            }
        }
        version=System.currentTimeMillis();
    }
}

package safe;

import com.aliyun.openservices.log.Client;
import com.aliyun.openservices.log.request.GetLogsRequest;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.*;
import java.util.*;
import java.util.stream.Collectors;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import static org.springframework.transaction.TransactionDefinition.PROPAGATION_REQUIRES_NEW;
import static safe.TestRam.require;

/** OSS access logs only. Never add these bytes to the delivery receipt. */
final class OssMeter {
    private static final org.slf4j.Logger LOG=org.slf4j.LoggerFactory.getLogger(OssMeter.class);
    private static final int HOUR=3600;
    record Source(String region,String project,String store){
        boolean companyIndex(TestRam ram){
            return ram.corporate && project.equals("oss-log-"+ram.accountId()+"-"+region) && store.equals("oss-log-store");
        }
        static Source parse(String input){
            String[] parts=input.strip().split("/",-1);
            require(parts.length==3&&parts[0].matches("[a-z]{2}-[a-z0-9-]{2,28}")&&
                parts[1].matches("[a-z0-9][a-z0-9-]{1,62}")&&parts[2].matches("[a-z0-9][a-z0-9_-]{1,63}"),
                "OSS 日志库配置错误");
            return new Source(parts[0],parts[1],parts[2]);
        }
    }
    record Counts(long sealed,long recent){
        Counts {require(sealed>=0&&recent>=0,"日志流量异常");}
        Counts plus(Counts other){
            return new Counts(Math.addExact(sealed,other.sealed),Math.addExact(recent,other.recent));
        }
    }
    record Key(String hash,long from,long through){}
    record Snapshot(String status,long version){}
    private final Ledger l;
    private final List<Source> sources;
    volatile Snapshot snapshot=new Snapshot("等待同步",0);

    OssMeter(Ledger ledger,String config){
        l=ledger;
        sources=config.isBlank()?List.of():Arrays.stream(config.split(",",-1)).map(Source::parse).distinct().toList();
    }
    boolean enabled(){return !sources.isEmpty();}

    // The full ID is available at issue time. Store only its fingerprint, including on rotation.
    void issued(int id,String kid){
        if(!enabled())return;
        long now=Instant.now().getEpochSecond();
        String hash=RamArchive.hash(kid);
        // A missing meter migration must never fail an approval after a cloud write.
        if(!TransactionSynchronizationManager.isSynchronizationActive())return;
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization(){
            @Override public void afterCommit(){
                try{
                    var tx=new TransactionTemplate(new DataSourceTransactionManager(l.db.getDataSource()));
                    tx.setPropagationBehavior(PROPAGATION_REQUIRES_NEW);
                    tx.executeWithoutResult(s->{
                        l.db.update("update oss_ak_meter set ended_sec=? where request_id=? and ended_sec is null and key_hash<>?",now,id,hash);
                        register(id,hash,now);
                    });
                }catch(RuntimeException e){LOG.warn("交付 AK 计量待重新绑定，申请 {}",id);}
            }
        });
    }
    private void register(int id,String hash,long now){
        long start=now-now%HOUR;
        l.db.update("""
            insert into oss_ak_meter(request_id,key_hash,since_sec,sealed_before)
            values(?,?,?,?) on duplicate key update key_hash=key_hash
            """,id,hash,start,start);
    }

    // Before this feature was enabled, only masked IDs were stored outside the vault.
    private void discover(long now){
        var rows=l.db.queryForList("""
            select s.request_id,s.username,s.uid,s.masked,timestampdiff(second,'1970-01-01',c.issued_at) as issued_sec
            from program_secrets s
            join credentials c on c.vault_ref=concat('program/',s.request_id) and c.kind='AK'
            join permission_projects p on p.id=s.scope_id
            join deliveries d on d.id=p.delivery_id
            join java_requests j on j.id=s.request_id and j.family='program' and j.data->>'$.batch'=d.batch_code
            where s.state='Active' and not exists
              (select 1 from oss_ak_meter m where m.request_id=s.request_id and m.ended_sec is null
                and m.since_sec>=timestampdiff(second,'1970-01-01',c.issued_at)-3599)
            """);
        for(var row:rows){
            int id=((Number)row.get("request_id")).intValue();
            String name=(String)row.get("username");
            try{
                var user=l.test.call(TestRam.Op.GetUser,"UserName",name);
                if(!row.get("uid").equals(user.at("/User/UserId").asText()))continue;
                var reply=l.test.call(TestRam.Op.ListAccessKeys,"UserName",name);
                var keys=reply.at("/AccessKeys/AccessKey");
                if(reply.path("IsTruncated").asBoolean()||!keys.isArray()||keys.size()!=1)continue;
                String kid=keys.get(0).path("AccessKeyId").asText();
                if(kid.length()<=8||kid.contains("*")||!row.get("masked").equals(kid.substring(0,4)+"****"+kid.substring(kid.length()-4)))continue;
                long issued=((Number)row.get("issued_sec")).longValue();
                String hash=RamArchive.hash(kid);
                register(id,hash,Math.max(issued,now-7*24*HOUR));
                l.db.update("""
                    update oss_ak_meter set ended_sec=? where request_id=? and key_hash<>?
                    and ended_sec is null and since_sec<?
                    """,issued,id,hash,issued-3599);
            }catch(RuntimeException e){LOG.warn("存量交付 AK 计量绑定失败，申请 {}",id);}
        }
        l.db.update("""
            update oss_ak_meter m join program_secrets s on s.request_id=m.request_id
            set m.ended_sec=? where m.ended_sec is null and s.state<>'Active'
            """,now);
    }

    // A retried download has a new request ID. Replayed copies of one log count once.
    static String query(List<Key> keys,long cutoff){
        var hashes=keys.stream().map(k->{
            require(k.hash.matches("[0-9a-f]{64}"),"计量标识异常");
            return "'"+k.hash+"'";
        }).collect(Collectors.joining(","));
        return """
            * | SELECT fingerprint,
                sum(case when ts < %1$d then n else 0 end) AS frozen_bytes,
                sum(case when ts >= %1$d then n else 0 end) AS recent_bytes
            FROM (
                SELECT lower(to_hex(sha256(to_utf8(access_id)))) AS fingerprint, request_id,
                    min(__time__) AS ts, max(cast(response_body_length AS bigint)) AS n
                FROM log
                WHERE operation='GetObject' AND cast(http_status AS varchar) IN ('200','206')
                    AND regexp_like(lower(host), '^([a-z0-9-]+[.])?oss-[a-z0-9-]+-internal[.]aliyuncs[.]com(:[0-9]+)?$')
                    AND lower(to_hex(sha256(to_utf8(access_id)))) IN (%2$s)
                GROUP BY access_id,bucket,request_id
            ) AS downloads GROUP BY fingerprint LIMIT 100
            """.formatted(cutoff,hashes);
    }

    static final class Incomplete extends RuntimeException {}
    static List<Map<String,String>> results(Client client,Source source,int from,int to,String sql) throws Exception{
        var request=new GetLogsRequest(source.project,source.store,from,to,"oss_access_log",sql,0,100,false);
        request.SetAccurate(true);
        var response=client.GetLogs(request);
        if(!response.IsCompleted())throw new Incomplete();
        require((response.getLimited()==0||response.getLimited()>=64)&&response.GetCount()<=64,
            "OSS 日志结果不完整");
        var rows=new ArrayList<Map<String,String>>();
        for(var log:response.GetLogs()){
            var fields=new HashMap<String,String>();
            for(var item:log.GetLogItem().mContents)fields.put(item.GetKey(),item.GetValue());
            rows.add(fields);
        }
        return rows;
    }
    static Map<String,Counts> read(Client client,Source source,int from,int to,String sql) throws Exception{
        var rows=new HashMap<String,Counts>();
        for(var fields:results(client,source,from,to,sql)){
            String hash=fields.get("fingerprint");
            var counts=new Counts(Long.parseLong(fields.get("frozen_bytes")),Long.parseLong(fields.get("recent_bytes")));
            require(hash!=null&&rows.put(hash,counts)==null,"OSS 日志分组异常");
        }
        return rows;
    }

    // The caller selects an owner, never an AK, a logstore or a date range.
    static boolean belongs(ObjectNode item,String member,Integer root){
        if(item.path("company").asBoolean())return false;
        return root==null ? !item.has("root")&&"memberAk".equals(item.path("usage").asText())&&member.equals(item.path("member").asText())
            : !item.has("member")&&"projectAk".equals(item.path("usage").asText())&&root==item.path("root").asInt();
    }
    private Map<String,Long> weeklyKeys(String member,Integer root,long start){
        var keys=new TreeMap<String,Long>();
        var archive=new RamArchive(l);
        archive.identify();
        String owner=root==null?
            "p.kind='PERSON_API' and s.scope_id is null and p.scope_id is null and m.enabled=1 and m.login=s.owner_login and m.login=?":
            "p.kind='PROJECT_API' and p.scope_id=s.scope_id and g.archived_at is null and g.root_request=?";
        var managed=l.db.queryForList("""
            select s.uid,s.username,s.masked from program_secrets s
            join principals p on p.external_id=s.uid and p.cloud_uid=? and p.disabled_at is null
            left join members m on m.id=p.member_id
            left join permission_projects g on g.id=s.scope_id
            where s.state<>'Deleted' and
            """+owner,l.test.pin,root==null?member:root);
        for(var row:managed){
            String name=(String)row.get("username");
            archive.checkUser(name,(String)row.get("uid"));
            var ids=archive.keyIds(name,null).stream().filter(id->
                row.get("masked").equals(id.substring(0,4)+"****"+id.substring(id.length()-4))).toList();
            require(ids.size()==1,"AK 身份未核实");
            keys.put(ids.getFirst(),start);
        }
        for(var item:archive.imported().values()){
            if(!belongs(item,member,root))continue;
            archive.checkUser(item.path("name").asText(),item.path("uid").asText());
            var snapshot=item.deepCopy();
            var ids=archive.keys(snapshot);
            require(snapshot.path("keySet").equals(item.path("keySet")),"绑定 AK 已变化");
            // Never attribute a previous owner's downloads to a newly bound account.
            long bound=LocalDateTime.parse(item.path("at").asText().replace(' ','T')).atZone(Ledger.ZONE).toEpochSecond();
            for(String id:ids)keys.merge(id,Math.max(start,bound),Math::max);
        }
        return keys;
    }

    // IDs are local to this request. Only the verified company's own OSS store may use the ID index.
    static String weeklyQuery(Map<String,Long> keys,long start,long from,long to,boolean indexed){
        require(!keys.isEmpty()&&keys.size()<=64,"AK 范围未核实");
        var ids=new StringJoiner(" OR ","(",")");
        var scope=new StringJoiner(" OR ");
        for(var entry:keys.entrySet()){
            String id=entry.getKey();
            require(id.matches("[A-Za-z0-9]{9,64}"),"AK 标识异常");
            long since=entry.getValue();
            if(since>=to)continue;
            if(indexed)ids.add("access_id:\""+id+"\"");
            scope.add("(lower(to_hex(sha256(to_utf8(access_id))))='"+RamArchive.hash(id)+"'"+
                (since>from?" AND __time__ >= "+since:"")+")");
        }
        if(scope.length()==0)return "";
        String search=indexed?ids+" AND operation:GetObject AND (http_status:200 OR http_status:206)":"*";
        // SLS can override the API window when SQL references __time__. Keep both bounds explicit.
        return """
            %s | SELECT cast(floor((ts-%d)/86400.0) as bigint) AS day_index,
                sum(case when internal_flag=1 then n else 0 end) as internal_bytes,
                sum(case when internal_flag=0 then n else 0 end) as public_bytes
            FROM (
                SELECT min(__time__) AS ts, max(cast(response_body_length AS bigint)) AS n,
                    max(case when regexp_like(lower(host), '^([a-z0-9-]+[.])?oss-[a-z0-9-]+-internal[.]aliyuncs[.]com(:[0-9]+)?$') then 1 else 0 end) AS internal_flag
                FROM log
                WHERE operation='GetObject' AND cast(http_status AS varchar) IN ('200','206')
                    AND regexp_like(lower(host), '^([a-z0-9-]+[.])?oss-[a-z0-9-]+[.]aliyuncs[.]com(:[0-9]+)?$')
                    AND __time__ >= %d AND __time__ < %d AND request_id<>'' AND (%s)
                GROUP BY access_id,bucket,request_id
            ) AS downloads GROUP BY 1 LIMIT 8
            """.formatted(search,start,from,to,scope);
    }

    interface Window { List<Map<String,String>> read(int from,int to) throws Exception; }
    static boolean sumWindow(Window window,int from,int to,int day,long[] internal,long[] internet) throws Exception{
        if(from>=to)return false;
        List<Map<String,String>> rows;
        try{rows=window.read(from,to);}
        catch(Incomplete e){
            if(to-from<=HOUR)throw e;
            int mid=from+(to-from)/2;
            boolean left=sumWindow(window,from,mid,day,internal,internet);
            boolean right=sumWindow(window,mid,to,day,internal,internet);
            return left||right;
        }
        if(rows.isEmpty())return false;
        var row=rows.getFirst();
        require(rows.size()==1&&Integer.parseInt(row.get("day_index"))==day,"流量日期异常");
        long in=Long.parseLong(row.get("internal_bytes")),out=Long.parseLong(row.get("public_bytes"));
        require(in>=0&&out>=0,"流量数据不完整");
        internal[day]=Math.addExact(internal[day],in);
        internet[day]=Math.addExact(internet[day],out);
        return true;
    }

    private final java.util.concurrent.Semaphore queries=new java.util.concurrent.Semaphore(2);
    ObjectNode weekly(String member,Integer root){
        var result=l.mapper.createObjectNode();
        if(!enabled())return result.put("status","未接入 OSS 访问日志");
        if(!queries.tryAcquire())return result.put("status","查询繁忙，请稍后重试");
        try{
            var now=Instant.now();
            var first=now.atZone(Ledger.ZONE).toLocalDate().minusDays(6);
            long start=first.atStartOfDay(Ledger.ZONE).toEpochSecond();
            var keys=weeklyKeys(member,root,start);
            if(keys.isEmpty())return result.put("status",root==null?"暂无个人 AK":"暂无项目专用 AK");
            long deadline=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(35);
            long[] internet=new long[7],internal=new long[7];
            boolean matched=false;
            for(var source:sources){
                var session=l.test.session();
                var client=new Client("https://"+source.region+".log.aliyuncs.com",session.id,session.secret);
                try{
                    if(session.token!=null)client.setSecurityToken(session.token);
                    boolean indexed=source.companyIndex(l.test);
                    Window window=(from,to)->{
                        if(System.nanoTime()-deadline>=0)throw new java.util.concurrent.TimeoutException();
                        String sql=weeklyQuery(keys,start,from,to,indexed);
                        return sql.isEmpty()?List.of():results(client,source,from,to,sql);
                    };
                    for(int day=0;day<7;day++){
                        int from=Math.toIntExact(start+day*86400L);
                        int to=Math.toIntExact(Math.min(from+86400L,now.getEpochSecond()));
                        matched|=sumWindow(window,from,to,day,internal,internet);
                    }
                }finally{client.shutdown();}
            }
            if(!matched)return result.put("status","近七天未匹配到 OSS 下载记录");
            result.put("first",first.toString());
            result.set("internet",l.mapper.valueToTree(internet));
            result.set("internal",l.mapper.valueToTree(internal));
            return result;
        }catch(Incomplete|java.util.concurrent.TimeoutException e){
            return result.put("status","日志查询未完整返回，请稍后重试");
        }catch(Exception e){
            LOG.warn("七日 OSS 流量未核实 ({})",e.getClass().getSimpleName());
            return result.put("status","无法核实流量，请检查云连接、AK 归属和日志权限");
        }finally{queries.release();}
    }

    // Re-read the most recent hour (and the current partial hour) to absorb late logs.
    static long cutoff(long to){return to-to%HOUR-HOUR;}
    boolean save(Key key,long until,Counts counts){
        // One atomic checkpoint. Retrying a stale read cannot add sealed bytes twice.
        long next=Math.max(key.from,cutoff(until));
        return l.db.update("""
            update oss_ak_meter set sealed_bytes=sealed_bytes+?,recent_bytes=?,sealed_before=?,through_sec=?
            where key_hash=? and sealed_before=? and through_sec=? and through_sec<?
            and ?+?>=recent_bytes
            """,counts.sealed,counts.recent,next,until,key.hash,key.from,key.through,until,counts.sealed,counts.recent)==1;
    }
    void sync(){
        if(!enabled()||!l.live())return;
        if(l.test.operator==null){publish("等待云连接");return;}
        long now=Instant.now().getEpochSecond(),to=now-180;
        var clients=new HashMap<String,Client>();
        try{
            l.test.verifyOperator();
            discover(now);
            var pending=l.db.query("""
                select key_hash,sealed_before,through_sec from oss_ak_meter
                where ended_sec is null or sealed_before<=ended_sec order by sealed_before
                """,(rs,i)->new Key(rs.getString(1),rs.getLong(2),rs.getLong(3)));
            boolean partial=false;
            for(int i=0;i<pending.size();){
                long from=pending.get(i).from;
                int end=i+1;
                while(end<pending.size()&&end-i<64&&pending.get(end).from==from)end++;
                var keys=pending.subList(i,end);
                i=end;
                if(to<=from)continue;
                long until=Math.min(from+24*HOUR,to);
                long next=Math.max(from,cutoff(until));
                var totals=new HashMap<String,Counts>();
                String sql=query(keys,next);
                for(var source:sources){
                    var session=l.test.session();
                    var client=clients.computeIfAbsent(source.region+"/"+session.id,k->{
                        var logs=new Client("https://"+source.region+".log.aliyuncs.com",session.id,session.secret);
                        if(session.token!=null)logs.setSecurityToken(session.token);
                        return logs;
                    });
                    var values=read(client,source,Math.toIntExact(from),Math.toIntExact(until),sql);
                    require(keys.stream().map(Key::hash).toList().containsAll(values.keySet()),"OSS 计量标识不匹配");
                    values.forEach((hash,counts)->totals.merge(hash,counts,Counts::plus));
                }
                for(var key:keys){
                    var counts=totals.getOrDefault(key.hash,new Counts(0,0));
                    if(!save(key,until,counts))partial=true;
                }
            }
            publish(partial?"部分日志待核实":"");
        }catch(Exception e){
            LOG.warn("OSS 内网计量同步失败，保留上次读数 ({})",e.getClass().getSimpleName());
            publish("同步失败，保留上次读数");
        }finally{clients.values().forEach(Client::shutdown);}
    }
    private void publish(String status){
        snapshot=new Snapshot(status,System.currentTimeMillis());
    }

    void attach(List<ObjectNode> projects,Snapshot state){
        var batches=new HashMap<Integer,ObjectNode>();
        for(var p:projects)for(var b:p.path("deliveries")){
            int id=b.path("programId").asInt();
            if(id>0&&b.has("authorization"))batches.put(id,(ObjectNode)b);
        }
        if(batches.isEmpty())return;
        for(var b:batches.values())b.putObject("ossMeter").put("status",!enabled()?"未接入 OSS 日志":
            state.status.isEmpty()?"等待核对项目 AK":state.status);
        if(!enabled())return;
        try{
            l.db.query("""
                select m.request_id,d.batch_code,sum(m.sealed_bytes+m.recent_bytes),min(m.since_sec),
                    max(m.through_sec),min(case when m.ended_sec is null or m.sealed_before<=m.ended_sec then m.through_sec end)
                from oss_ak_meter m join program_secrets s on s.request_id=m.request_id
                join permission_projects p on p.id=s.scope_id join deliveries d on d.id=p.delivery_id
                group by m.request_id,d.batch_code
                """,rs->{
                var b=batches.get(rs.getInt(1));
                if(b==null||!b.path("batch").asText().equals(rs.getString(2))||rs.getLong(5)==0)return;
                long through=rs.getLong(6);
                boolean done=rs.wasNull();
                String status=done?"计量结束":state.status;
                if(status.isEmpty()&&through<Instant.now().getEpochSecond()-900)status="数据延迟";
                long bytes=rs.getLong(3);
                if(bytes==0&&status.isEmpty())status="暂无匹配的下载日志";
                b.putObject("ossMeter").put("status",status).put("bytes",bytes)
                    .put("since",rs.getLong(4)*1000).put("through",(done||through==0?rs.getLong(5):through)*1000);
            });
        }catch(org.springframework.dao.DataAccessException e){
            for(var b:batches.values())b.putObject("ossMeter").put("status","计量暂不可用");
        }
    }
}

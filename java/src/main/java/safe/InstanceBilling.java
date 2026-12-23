package safe;

import com.fasterxml.jackson.databind.JsonNode;
import java.math.BigDecimal;
import java.time.*;
import java.util.*;
import static safe.TestRam.require;

final class InstanceBilling {
    static final ZoneId ZONE=ZoneId.of("Asia/Shanghai");
    static final org.slf4j.Logger LOG=org.slf4j.LoggerFactory.getLogger(InstanceBilling.class);
    static String category(String name){
        String s=name.toLowerCase(Locale.ROOT);
        if(s.contains("disk"))return "云盘";
        if(s.contains("traffic")||s.contains("bandwidth")||s.contains("flow"))return "公网";
        if(s.contains("instance")||s.contains("cpu")||s.contains("memory")||s.contains("gpu"))return "计算";
        if(s.contains("image"))return "镜像";
        return "其他";
    }
    static Map<String,BigDecimal> charges(TestRam ram,String id,LocalDate day){
        var sums=new TreeMap<String,BigDecimal>();
        String token="";
        var seen=new HashSet<String>();
        int count=0;
        do{
            require(seen.add(token)&&seen.size()<500,"账单分页异常");
            var args=new ArrayList<>(List.of("BillingCycle",YearMonth.from(day).toString(),"Granularity","DAILY",
                "BillingDate",day.toString(),"InstanceID",id,"IsBillingItem","true","MaxResults","300"));
            if(!token.isEmpty())Collections.addAll(args,"NextToken",token);
            var result=ram.call(TestRam.Op.DescribeInstanceBill,args.toArray(String[]::new));
            var data=result.path("Data");
            require(result.path("Success").asBoolean()&&data.path("Items").isArray(),"账单未完整返回");
            for(var row:data.path("Items")){
                require(id.equals(row.path("InstanceID").asText())&&day.toString().equals(row.path("BillingDate").asText())
                    &&"CNY".equals(row.path("Currency").asText())&&row.hasNonNull("PretaxAmount"),"账单实例、日期或币种不匹配");
                sums.merge(category(row.path("BillingItemCode").asText()),new BigDecimal(row.get("PretaxAmount").asText()),BigDecimal::add);
                count++;
            }
            token=data.path("NextToken").asText("");
            if(token.isEmpty())require(data.path("TotalCount").asText().equals(Integer.toString(count)),"账单缺页");
        }while(!token.isEmpty());
        return sums;
    }
    static void sync(Ledger l){
        var day=LocalDate.now(ZONE);
        var roots=l.db.queryForList("select root_request from permission_projects where archived_at is null and root_request is not null",Integer.class);
        for(int root:roots){
            try{
                var team=l.latest(root);
                if(team.path("personal").asBoolean())continue;
                var hits=new HashMap<String,Set<String>>();
                GroupInstances.search(l.test,GroupInstances.scopes(l,"cto",root),(scope,id)->{
                    require(id.matches("i-[a-zA-Z0-9-]{1,60}"),"无效实例");
                    hits.computeIfAbsent(id,k->new TreeSet<>()).add(String.join("，",scope.tags().entrySet().stream().map(e->e.getKey()+" = "+e.getValue()).toList()));
                });
                for(var e:hits.entrySet())l.db.update("""
                    insert into ecs_cost_day(bill_day,instance_id,root_id,labels,observed_at) values(?,?,?,?,utc_timestamp())
                    on duplicate key update observed_at=utc_timestamp()
                    """,day,e.getKey(),root,l.mapper.valueToTree(e.getValue()).toString());
            }catch(RuntimeException ex){LOG.warn("实例归属同步失败，组 {}，{}",root,ex.getClass().getSimpleName());}
        }
        // Re-read recent days and settle last month after the provider closes it.
        var jobs=l.db.queryForList("""
            select bill_day,instance_id from ecs_cost_day
            where bill_day>=? or synced_at is null or failed=1 or
              (bill_day>=? and bill_day<? and synced_at<?)
            group by bill_day,instance_id order by min(synced_at),bill_day desc,instance_id limit 300
            """,day.minusDays(2),day.withDayOfMonth(1).minusMonths(1),day.withDayOfMonth(1),
            day.getDayOfMonth()>=4?day.withDayOfMonth(4).atStartOfDay().minusHours(8):LocalDate.of(1970,1,1).atStartOfDay());
        for(var job:jobs){
            String id=job.get("instance_id").toString();
            var date=LocalDate.parse(job.get("bill_day").toString());
            try{
                var amounts=charges(l.test,id,date);
                l.db.update("""
                    update ecs_cost_day set charges=coalesce(?,charges),synced_at=utc_timestamp(),failed=0
                    where bill_day=? and instance_id=?
                    """,amounts.isEmpty()?null:l.mapper.valueToTree(amounts).toString(),date,id);
            }catch(RuntimeException ex){
                l.db.update("update ecs_cost_day set failed=1,synced_at=utc_timestamp() where bill_day=? and instance_id=?",date,id);
                LOG.warn("账单读取失败，{}",ex.getClass().getSimpleName());
            }
            try{Thread.sleep(550);}catch(InterruptedException ex){Thread.currentThread().interrupt();return;}
        }
    }
    static Object summary(Ledger l,int root){
        var today=LocalDate.now(ZONE);
        var result=l.mapper.createObjectNode();
        var machines=result.putObject("machines");
        var tags=result.putObject("tags");
        l.db.query("""
            select d.*,exists(select 1 from ecs_cost_day x where x.bill_day=d.bill_day and x.instance_id=d.instance_id and x.root_id<>d.root_id) as overlap_flag
            from ecs_cost_day d where d.root_id=? order by d.bill_day
            """,rs->{
            String date=rs.getString("bill_day"),id=rs.getString("instance_id");
            if(!result.has("since"))result.put("since",date);
            if(rs.getBoolean("overlap_flag")){result.put("conflict",true);return;}
            var m=machines.withObject("/"+id);
            m.put("lastSeen",date);
            if(rs.getBoolean("failed")){result.put("failed",true);m.put("failed",true);}
            String synced=rs.getString("synced_at");
            if(synced!=null&&synced.compareTo(result.path("updated").asText())>0)result.put("updated",synced);
            if(rs.getString("charges")==null){result.put("pending",true);return;}
            JsonNode lines=l.parse(rs.getString("charges"));
            var sum=BigDecimal.ZERO;
            for(var e:lines.properties()){
                var v=e.getValue().decimalValue();
                sum=sum.add(v);
                add(m.withObject("/items"),e.getKey(),v);
            }
            m.withObject("/days").put(date,sum);
            for(var target:List.of(result,m)){
                add(target,"total",sum);
                if(date.startsWith(YearMonth.from(today).toString()))add(target,"month",sum);
                if(date.equals(today.toString()))add(target,"today",sum);
            }
            for(var tag:l.parse("{\"t\":"+rs.getString("labels")+"}").get("t"))add(tags,tag.asText(),sum);
        },root);
        return result;
    }
    static void add(com.fasterxml.jackson.databind.node.ObjectNode out,String key,BigDecimal amount){
        out.put(key,out.path(key).decimalValue().add(amount));
    }
}

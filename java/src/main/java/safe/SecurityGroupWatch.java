package safe;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.*;
import java.util.function.Function;
import static safe.Ledger.current;

/** Read-only ingress checks. Exposure of a rule alone does not establish network reachability. */
final class SecurityGroupWatch {
    record Alert(String region,String id,String name,String rule,String source,String protocol,String ports,boolean red){}
    record Status(UUID revision,String at,boolean running,boolean failed,int count){}
    record Report(Status status,int regions,int groups,List<String> gaps,List<Alert> rows){}
    private volatile Report latest=new Report(new Status(UUID.randomUUID(),"",false,false,0),0,0,List.of(),List.of());
    private Thread worker;
    private boolean stopped;
    Report report(){return latest;}
    private void state(boolean running,boolean failed){
        var s=new Status(UUID.randomUUID(),latest.status.at,running,failed,latest.rows.size());
        latest=new Report(s,latest.regions,latest.groups,latest.gaps,latest.rows);
    }
    synchronized Status start(Ledger l){
        if(!stopped&&worker==null){
            state(true,false);
            worker=Thread.ofVirtual().name("security-group-watch").start(()->{
                Report result=null;
                try{result=scan(l);}
                catch(RuntimeException ex){
                    org.slf4j.LoggerFactory.getLogger(SecurityGroupWatch.class).warn("安全组读取未完成 ({})",ex.getClass().getSimpleName());
                }finally{
                    synchronized(this){
                        if(result!=null)latest=result;
                        else state(false,true);
                        worker=null;
                    }
                }
            });
        }
        return latest.status;
    }
    synchronized void stop(){
        stopped=true;
        if(worker!=null)worker.interrupt();
    }
    private static Collection<?> items(Ledger l,String kind,String region){
        return (Collection<?>)EcsCatalog.read(l,"cto",kind,region).get("items");
    }
    private Report scan(Ledger l){
        var regions=items(l,"region","");
        current(!regions.isEmpty());
        int checked=0,covered=0;
        var rows=new ArrayList<Alert>();
        var gaps=new LinkedHashSet<String>();
        for(Object item:regions){
            current(!Thread.currentThread().isInterrupted());
            String region=((ObjectNode)item).path("id").asText();
            Collection<?> groups;
            try{groups=items(l,"securitygroup",region);covered++;}
            catch(RuntimeException e){gaps.add(region);continue;}
            for(Object entry:groups){
                current(!Thread.currentThread().isInterrupted());
                var group=(ObjectNode)entry;
                String id=group.path("id").asText();
                try{
                    read(region,id,group.path("name").asText(),token->{
                        var args=new ArrayList<>(List.of("RegionId",region,"SecurityGroupId",id,"Direction","ingress","MaxResults","500"));
                        if(!token.isEmpty())Collections.addAll(args,"NextToken",token);
                        return l.test.call(TestRam.Op.DescribeSecurityGroupAttribute,args.toArray(String[]::new));
                    },rows,gaps);
                    checked++;
                }catch(RuntimeException e){gaps.add(region+" / "+id);}
            }
        }
        current(covered>0);
        l.test.verifyOperator();
        rows.sort(Comparator.comparing(Alert::red).reversed());
        return new Report(new Status(UUID.randomUUID(),Ledger.time(),false,false,rows.size()),covered,checked,List.copyOf(gaps),List.copyOf(rows));
    }
    static void read(String region,String id,String name,Function<String,JsonNode> page,List<Alert> rows,Set<String> gaps){
        String token="";
        var tokens=new HashSet<String>();
        do{
            current(!Thread.currentThread().isInterrupted()&&tokens.size()<500&&tokens.add(token));
            var response=page.apply(token);
            var rules=response.at("/Permissions/Permission");
            current(id.equals(response.path("SecurityGroupId").asText())&&rules.isArray());
            for(var rule:rules){
                if("egress".equalsIgnoreCase(rule.path("Direction").asText())||"drop".equalsIgnoreCase(rule.path("Policy").asText()))continue;
                String key=region+" / "+id;
                if(!"accept".equalsIgnoreCase(rule.path("Policy").asText())||!rule.path("SourcePrefixListId").asText("").isEmpty()){
                    gaps.add(key);
                    continue;
                }
                String source=rule.path("SourceCidrIp").asText("");
                if(source.isEmpty())source=rule.path("Ipv6SourceCidrIp").asText("");
                if(!source.endsWith("/0"))continue;
                String protocol=rule.path("IpProtocol").asText("").toUpperCase(Locale.ROOT);
                String ports=rule.path("PortRange").asText("");
                boolean all="ALL".equals(protocol);
                boolean red=all;
                if(!rule.path("PortRangeListId").asText("").isEmpty()){
                    ports="端口列表待核实";
                    gaps.add(key);
                }else if(!all&&!protocol.startsWith("ICMP")&&!protocol.equals("GRE")){
                    if(ports.equals("-1/-1"))red=true;
                    else if(ports.matches("[0-9]{1,5}/[0-9]{1,5}")){
                        String[] range=ports.split("/");
                        int from=Integer.parseInt(range[0]),to=Integer.parseInt(range[1]);
                        red=from<=22&&to>=22||from<=3389&&to>=3389;
                    }else gaps.add(key);
                }
                rows.add(new Alert(region,id,name,rule.path("SecurityGroupRuleId").asText(""),source,protocol,all?"全部":ports,red));
            }
            token=response.path("NextToken").asText("");
        }while(!token.isEmpty());
    }
}

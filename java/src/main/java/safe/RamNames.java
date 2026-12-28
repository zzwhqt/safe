package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.github.houbb.pinyin.constant.enums.PinyinStyleEnum;
import com.github.houbb.pinyin.util.PinyinHelper;
import java.util.Locale;
import java.util.Set;
import java.util.function.Predicate;
import static safe.Ledger.*;
import static safe.TestRam.require;

final class RamNames {
    static String base(boolean project,boolean console,String label){
        return base(project?"project":"member",console,label);
    }
    static String base(String type,boolean console,String label){
        String slug=PinyinHelper.toPinyin(label,PinyinStyleEnum.INPUT,"").toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]","");
        require(!slug.isEmpty(),"姓名或项目名需包含可转为拼音的汉字、字母或数字");
        return "safe-"+type+"-"+(console?"ram-":"ak-")+slug;
    }

    static String available(String base,Predicate<String> taken){
        for(int i=1;;i++){
            String suffix=i==1?"":"-"+i;
            String name=base.substring(0,Math.min(base.length(),64-suffix.length()))+suffix;
            if(!taken.test(name))return name;
        }
    }

    static String team(Ledger l,TestRam ram,String label,boolean console){
        return team(l,ram,label,console,"",Set.of());
    }
    static String team(Ledger l,TestRam ram,String label,boolean console,String current,Set<String> reserved){
        String base=base("team",console,label);
        return available(base,name->{
            if(name.equals(current))return false;
            if(reserved.contains(name))return true;
            if(l.live()&&l.db.queryForObject("select count(*) from principals where cloud_uid=? and external_id=?",Integer.class,ram.pin,name)>0)return true;
            try{
                var g=ram.call(TestRam.Op.GetGroup,"GroupName",name).path("Group");
                require(!g.path("GroupId").asText().isBlank()&&name.equalsIgnoreCase(g.path("GroupName").asText()),"无法核实云用户组");
                return true;
            }catch(Problem e){
                if("GetGroup · EntityNotExist.Group".equals(e.getMessage()))return false;
                throw e;
            }
        });
    }

    static String allocate(Ledger l,boolean project,boolean console,String label){
        String base=base(project,console,label);
        // Match the common prefix even for the longest "-<int>" suffix.
        int common=Math.min(base.length(),64-1-Integer.toString(Integer.MAX_VALUE).length());
        String pattern=base.substring(0,common)+"%";
        var reserved=new java.util.HashSet<String>();
        if(l.live())reserved.addAll(l.db.queryForList("select username from program_secrets where username like ?",String.class,pattern));
        if(!project&&console)reserved.addAll(l.db.queryForList("select name from test_targets where name like ?",String.class,pattern));
        return available(base,name->{
            // Deleted keys retain their unique username in the audit ledger.
            if(reserved.contains(name))return true;
            try{
                var user=l.test.call(TestRam.Op.GetUser,"UserName",name).path("User");
                require(!user.path("UserId").asText().isBlank()&&name.equalsIgnoreCase(user.path("UserName").asText()),"无法核实 RAM 用户名");
                return true;
            }catch(Problem e){
                if("GetUser · EntityNotExist.User".equals(e.getMessage()))return false;
                throw e;
            }
        });
    }

    // Resolve names before the approval journal and any group or role writes.
    static void prepare(Ledger l,String family,ObjectNode row){
        if(family.equals("grants")&&"create".equals(row.path("operation").asText())){
            String member=PEOPLE.get(row.get("person").asInt());
            row.withObject("/review").put("account",allocate(l,false,true,NAMES.get(member)));
        }else if(family.equals("program")&&!row.has("targetKey")&&"approve".equals(row.path("operation").asText())){
            int root=row.path("root").asInt();
            String label=root>0?l.latest(root).get("name").asText():NAMES.get(row.get("applicant").asText());
            row.put("name",allocate(l,root>0,row.path("console").asBoolean(),label));
        }else if((family.equals(DeliveryGroups.SHARED)||family.equals(ProjectRoles.FAMILY)&&row.has("programId"))
                &&!row.path("renew").asBoolean()&&!row.path("revoke").asBoolean()&&!row.path("editRole").asBoolean()){
            row.put("programName",allocate(l,true,false,l.latest(row.get("root").asInt()).get("name").asText()));
        }
    }

    static boolean personal(String name){
        return name.matches("safe-lab-(?!api-)[a-z0-9-]{1,32}")||
            name.length()<=64&&name.matches("safe-member-ram-[a-z0-9]+(-[a-z0-9]+)*");
    }
    static boolean program(String name){
        return name.matches("safe-lab-api-[1-9][0-9]*")||
            name.length()<=64&&name.matches("safe-(member|project)-(ram|ak)-[a-z0-9]+(-[a-z0-9]+)*");
    }
    static String recorded(ObjectNode row){
        int id=row.get("id").asInt();
        String name=row.path("name").asText("safe-lab-api-"+id);
        String type=(row.path("root").asInt()==0?"member-":"project-")+(row.path("console").asBoolean()?"ram":"ak");
        require(!row.has("targetKey")&&program(name)&&(name.equals("safe-lab-api-"+id)||name.startsWith("safe-"+type+"-")),"程序身份不匹配");
        return name;
    }
}

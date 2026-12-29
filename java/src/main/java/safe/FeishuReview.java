package safe;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.Set;
import java.util.UUID;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import static safe.Ledger.*;

// Only the verified card worker may enter here. No card value supplies a command or a grant.
final class FeishuReview {
    static boolean supported(String family,ObjectNode row){
        if(family==null||row==null||!row.path("id").isInt()||row.path("id").asInt()<=0||
            !Set.of("待审批","待 CTO 审批").contains(row.path("status").asText())||
            row.path("direct").asBoolean()||row.has("batch")||row.has("sourceRequest")||
            row.has("deliveryBatch")||row.has("deliveryProject"))return false;
        boolean draft=row.path("requestedDocument").isObject()&&row.path("requestedPolicies").isArray();
        int root=row.path("root").asInt(-1);
        return switch(family){
            case "grants" -> "create".equals(row.path("operation").asText())&&row.path("basic").asBoolean();
            case "program" -> !row.has("operation")&&!row.has("keyState")&&
                (root==0&&row.path("basic").asBoolean()&&!row.has("targetKey")||root>0&&draft);
            case "oss" -> root>0&&!row.path("personal").asBoolean()&&switch(row.path("teamOp").asText()){
                case "join","members" -> row.path("membership").asBoolean();
                case "create","shared" -> !row.path("membership").asBoolean()&&draft&&row.path("requestedNotes").isArray();
                default -> false;
            };
            case SharedKeys.FAMILY -> root>0&&draft&&row.path("requestedNotes").isArray();
            case RamArchive.FAMILY -> draft&&row.path("requestedRemove").isArray();
            case EcsGroups.FAMILY -> row.path("permissions").isArray();
            case InstanceTags.FAMILY -> root>0&&row.path("tags").isArray();
            case Workloads.FAMILY -> root>0&&row.path("requestedDocument").isObject();
            case ProjectRoles.FAMILY -> root>0&&row.path("requested").isArray();
            default -> false;
        };
    }

    static Command command(String family,ObjectNode row,int version,boolean approve,String reason){
        allow(supported(family,row));
        String action=switch(family){
            case "grants" -> "accountReview";
            case InstanceTags.FAMILY -> "tagReview";
            case "program",ProjectRoles.FAMILY -> family;
            default -> family+"Review";
        };
        String note=reason==null?"":reason.strip();
        if(!approve&&note.isEmpty())note="飞书驳回";
        check(note.length()<=400&&note.indexOf(0)<0);
        var d=row.objectNode().put("id",row.path("id").asInt());
        if(action.equals("program")||action.equals(ProjectRoles.FAMILY))d.put("operation",approve?"approve":"reject");
        else d.put("approve",approve);
        if(!approve)d.put(action.equals("program")?"reason":"note",note);
        else if(family.equals("grants")||family.equals("program")&&row.path("root").asInt()==0){
            // PersonalIdentity.baseline regenerates the protection policy from the basic request.
            d.putArray("policies");
        }else if(family.equals(ProjectRoles.FAMILY))d.set("permissions",row.get("requested").deepCopy());
        else if(family.equals(EcsGroups.FAMILY))d.set("permissions",row.get("permissions").deepCopy());
        else if(family.equals("program")||family.equals(RamArchive.FAMILY)||family.equals(SharedKeys.FAMILY)||
                family.equals("oss")&&!row.path("membership").asBoolean()){
            ObjectNode doc=row.get("requestedDocument").deepCopy();
            if(row.has("requestedScope"))doc.set("applicationTags",row.get("requestedScope").deepCopy());
            d.set("document",doc);
            d.set("policies",row.get("requestedPolicies").deepCopy());
            if(row.has("requestedGuards"))d.set("guards",row.get("requestedGuards").deepCopy());
            if(family.equals(SharedKeys.FAMILY)||family.equals("oss"))d.set("notes",row.get("requestedNotes").deepCopy());
            if(family.equals(RamArchive.FAMILY))d.set("remove",row.get("requestedRemove").deepCopy());
        }
        check(d.toString().length()<=32000);
        return new Command(version,action,d,null);
    }

    static void decide(Ledger l,String family,ObjectNode row,int version,UUID key,boolean approve,String reason) throws Exception{
        allow(l.live()&&TransactionSynchronizationManager.isActualTransactionActive());
        var cmd=command(family,row,version,approve,reason);
        if(!CommandGuard.enter(l,"cto",key,cmd))return;
        var pending=l.find(family,row.get("id").asInt());
        current(pending.equals(row));
        ExecutionLog.feishuReview(()->{
            switch(family){
                case "program" -> ProgramKeys.review(l,pending,cmd.data());
                case ProjectRoles.FAMILY -> new ProjectRoles(l).review(pending,cmd.data());
                default -> l.review(cmd.action(),family,pending,cmd.data());
            }
        });
    }
}

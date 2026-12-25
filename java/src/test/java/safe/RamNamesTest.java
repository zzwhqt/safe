package safe;

import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import java.util.Set;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class RamNamesTest {
    @Test void examples(){
        assertEquals("safe-team-ram-shipinshuiyin",RamNames.base("team",true,"视频水印"));
        assertEquals("safe-team-ak-shipinshuiyin",RamNames.base("team",false,"视频水印"));
        assertEquals("safe-member-ram-zhaojiajun",RamNames.base(false,true,"赵佳俊"));
        assertEquals("safe-member-ak-zhaojiajun",RamNames.base(false,false,"赵佳俊"));
        assertEquals("safe-project-ram-shipinshuiyin",RamNames.base(true,true,"视频水印"));
        String base=RamNames.base(true,false,"视频水印");
        assertEquals("safe-project-ak-shipinshuiyin",base);
        assertEquals(base,RamNames.available(base,n->false));
        assertEquals(base+"-2",RamNames.available(base,base::equals));
        assertEquals(base+"-3",RamNames.available(base,Set.of(base,base+"-2")::contains));
        assertEquals("safe-project-ak-qa12",RamNames.base(true,false,"QA-12"));
        assertThrows(Ledger.Problem.class,()->RamNames.base(true,false,"---"));
    }
    @Test void longNamesAndLegacy(){
        String base=RamNames.base(true,true,"项目".repeat(20));
        String first=RamNames.available(base,n->false),second=RamNames.available(base,first::equals);
        assertEquals(64,first.length());
        assertEquals(first.substring(0,62)+"-2",second);
        assertTrue(RamNames.program(second));
        var group=JsonNodeFactory.instance.objectNode().put("root",4);
        assertEquals("safe-lab-g-4",TestRam.group(group));
        assertEquals("safe-lab-ak-g-4",SharedKeys.group(group));
        assertEquals("safe-team-ram-new",TestRam.group(group.put("cloudTarget","safe-team-ram-new")));
        assertEquals("safe-team-ak-new",SharedKeys.group(group.put("cloudTarget","safe-team-ak-new")));
        assertFalse(RamNames.personal(second));
        assertTrue(RamNames.personal("safe-lab-zhao"));
        assertFalse(RamNames.personal("safe-lab-api-3"));
        var row=JsonNodeFactory.instance.objectNode().put("id",3).put("name","safe-lab-api-3");
        assertEquals("safe-lab-api-3",RamNames.recorded(row));
        assertThrows(Ledger.Problem.class,()->RamNames.recorded(row.put("name","safe-lab-api-4")));
        assertThrows(Ledger.Problem.class,()->RamNames.recorded(row.put("name",second)));
    }
}

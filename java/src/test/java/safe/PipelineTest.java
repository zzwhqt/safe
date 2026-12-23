package safe;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class PipelineTest {
    @Test void snapshotsMustMatchRunAndCannotInferUploadFromCompletion()throws Exception{
        var json=new ObjectMapper();
        var d=json.createObjectNode().put("batch_id",42).put("customer_id",12).put("status","completed");
        d.putObject("transfer_run").put("run_id",20);
        var p=d.putObject("transfer_progress").put("run_id",18).put("total_bytes",1000).put("uploaded_bytes",700);
        assertFalse(Pipeline.normalize(d,42).has("uploaded"));
        p.put("run_id",20);
        assertEquals(700,Pipeline.normalize(d,42).path("uploaded").asLong());
        p.put("uploaded_bytes",1001);
        assertFalse(Pipeline.normalize(d,42).has("uploaded"));
        d.remove("transfer_progress");
        assertFalse(Pipeline.normalize(d,42).has("uploadedSeconds"));
        assertThrows(Ledger.Problem.class,()->Pipeline.normalize(d,99));
    }
}

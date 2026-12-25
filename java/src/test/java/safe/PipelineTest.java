package safe;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class PipelineTest {
    @Test void configIsLocalToEachService(@org.junit.jupiter.api.io.TempDir java.nio.file.Path temp)throws Exception{
        var json=new ObjectMapper();
        var home=java.nio.file.Files.createDirectory(temp.resolve("ram-test"));
        java.nio.file.Files.writeString(home.resolve("account.sha256"),"0".repeat(64));
        var ram=new TestRam(json,true,home.toString(),18780,false);
        var l=new Ledger(null,json,null,null,ram);
        l.mysql=true;
        java.nio.file.Files.writeString(temp.resolve("pipeline.json"),"{}");
        assertFalse(l.pipeline.enabled());
        java.nio.file.Files.writeString(home.resolve("pipeline.json"),"{}");
        assertTrue(l.pipeline.enabled());
        l.mysql=false;
        assertFalse(l.pipeline.enabled());
    }
    @Test void packagingAndBatchTotalsAreIndependentOfTransfer(){
        var json=new ObjectMapper();
        var data=json.createObjectNode().put("batch_id",1).put("customer_id",7).put("total_duration",7200)
            .put("packaged_duration",3600.25).put("uploaded_duration",900);
        var batch=json.createObjectNode();
        var parts=batch.putObject("sourceManifest").put("source","pipeline").put("hours",2).putArray("batches");
        parts.add(Pipeline.normalize(data,1));
        parts.add(Pipeline.normalize(data.put("batch_id",2).put("packaged_duration",0).put("uploaded_duration",0),2));
        var pipeline=new Pipeline(null);
        pipeline.attach(batch,false);
        assertEquals(3600.25/3600,batch.get("packagedHours").asDouble());
        assertEquals(4,batch.get("totalHours").asDouble());
        assertFalse(batch.has("pipelineHours"));
        assertTrue(batch.get("pipelinePartial").asBoolean());
        data.remove("packaged_duration");
        data.remove("uploaded_duration");
        parts.add(Pipeline.normalize(data.put("batch_id",3),3).put("seconds",7200));
        pipeline.attach(batch,false);
        assertTrue(batch.get("packagedHours").isNull());
        assertEquals(6,batch.get("totalHours").asDouble());
        data.remove("total_duration");
        parts.add(Pipeline.normalize(data.put("batch_id",4),4));
        pipeline.attach(batch,false);
        assertTrue(batch.get("totalHours").isNull());
    }
    @Test void snapshotsMustMatchRunAndCannotInferUploadFromCompletion()throws Exception{
        var json=new ObjectMapper();
        var d=json.createObjectNode().put("batch_id",42).put("customer_id",12).put("status","completed");
        d.putObject("transfer_run").put("run_id",20);
        var p=d.putObject("transfer_progress").put("run_id",18).put("total_bytes",1000).put("uploaded_bytes",700);
        assertFalse(Pipeline.normalize(d,42).has("uploaded"));
        p.put("run_id",20);
        assertEquals(700,Pipeline.normalize(d,42).path("uploaded").asLong());
        assertFalse(Pipeline.normalize(d,42).path("transferComplete").asBoolean());
        p.put("uploaded_bytes",1000);
        assertTrue(Pipeline.normalize(d,42).path("transferComplete").asBoolean());
        p.put("uploaded_bytes",1001);
        assertFalse(Pipeline.normalize(d,42).has("uploaded"));
        d.remove("transfer_progress");
        assertFalse(Pipeline.normalize(d,42).has("uploadedSeconds"));
        assertThrows(Ledger.Problem.class,()->Pipeline.normalize(d,99));
    }
}

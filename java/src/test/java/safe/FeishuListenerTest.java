package safe;

import com.lark.oapi.core.utils.Jsons;
import com.lark.oapi.event.cardcallback.model.P2CardActionTrigger;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class FeishuListenerTest {
    private final FeishuClient client=mock(FeishuClient.class);
    private final FeishuActions actions=mock(FeishuActions.class);
    private final FeishuClient.Settings app=new FeishuClient.Settings("cli_fixture","tenant","fixture");
    private static final String REF="d043a948-af0b-4974-8800-ac846fc8d900";
    private static final String EVENT="""
        {"schema":"2.0","header":{"event_type":"card.action.trigger","event_id":"e1",
          "app_id":"cli_fixture","tenant_key":"tenant"},
         "event":{"operator":{"open_id":"ou_actor","tenant_key":"tenant"},
          "context":{"open_message_id":"om_card"},
          "action":{"tag":"button","value":{"ref":"%s","decision":"approve"}}}}
        """.formatted(REF);

    @Test void disabledUnlessBothFeaturesEnabled(){
        for(boolean[] flags:new boolean[][]{{false,false},{true,false},{false,true}}){
            var listener=new FeishuListener(client,actions,flags[0],flags[1]);
            listener.start();
            assertFalse(listener.ready());
        }
        verifyNoInteractions(client,actions);
    }

    @Test void sdkCallbackUsesOperatorAndMessageAndOnlyAcceptsKnownActions(){
        var listener=new FeishuListener(client,actions,true,true);
        var input=Jsons.DEFAULT.fromJson(EVENT,P2CardActionTrigger.class);
        var event=input.getEvent();
        var button=event.getAction();
        when(actions.accept("cli_fixture","tenant","ou_actor","om_card","e1",REF,"approve","")).thenReturn(true);
        assertTrue(listener.accept(app,input));
        button.getValue().put("decision","reject");
        button.setFormValue(java.util.Map.of("reason"," 范围过大 "));
        when(actions.accept("cli_fixture","tenant","ou_actor","om_card","e1",REF,"reject","范围过大")).thenReturn(true);
        assertTrue(listener.accept(app,input));
        clearInvocations(actions);
        button.getValue().put("decision","other");
        assertFalse(listener.accept(app,input));
        button.getValue().put("decision","reject");
        button.getValue().put("ref","invalid");
        assertFalse(listener.accept(app,input));
        button.getValue().put("ref",REF);
        event.getOperator().setTenantKey("another");
        assertFalse(listener.accept(app,input));
        event.getOperator().setTenantKey("tenant");
        input.getHeader().setAppId("cli_another");
        assertFalse(listener.accept(app,input));
        input.getHeader().setAppId("cli_fixture");
        event.setContext(null);
        assertFalse(listener.accept(app,input));
        verifyNoInteractions(actions);
    }
}

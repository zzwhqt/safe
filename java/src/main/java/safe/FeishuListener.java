package safe;

import com.lark.oapi.event.EventDispatcher;
import com.lark.oapi.event.cardcallback.P2CardActionTriggerHandler;
import com.lark.oapi.event.cardcallback.model.CallBackToast;
import com.lark.oapi.event.cardcallback.model.P2CardActionTrigger;
import com.lark.oapi.event.cardcallback.model.P2CardActionTriggerResponse;
import com.lark.oapi.ws.Client;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/** Card callbacks only arrive through the app-authenticated SDK connection. */
@Component
final class FeishuListener {
    private static final Logger log=LoggerFactory.getLogger(FeishuListener.class);
    private final FeishuClient client;
    private final FeishuActions actions;
    private final boolean enabled;
    private volatile Client socket;
    private volatile FeishuClient.Settings connected;
    private volatile boolean stopped;

    FeishuListener(FeishuClient client,FeishuActions actions,
                   @Value("${safe.feishu.cards:false}") boolean cards,
                   @Value("${safe.feishu.notifications:false}") boolean notifications){
        this.client=client;
        this.actions=actions;
        this.enabled=cards&&notifications;
    }

    boolean ready(){
        var app=connected;
        return !stopped&&app!=null&&app.equals(client.settings().orElse(null));
    }

    @EventListener(ApplicationReadyEvent.class)
    void start(){
        if(!enabled)return;
        var app=client.settings().orElse(null);
        if(app==null){
            log.warn("飞书卡片未启动，请核对本环境的应用配置");
            return;
        }
        Thread.ofVirtual().name("feishu-cards").start(()->connect(app));
    }

    private void connect(FeishuClient.Settings app){
        try{
            var events=EventDispatcher.newBuilder("","").onP2CardActionTrigger(new P2CardActionTriggerHandler(){
                @Override public P2CardActionTriggerResponse handle(P2CardActionTrigger input){
                    try{
                        if(!stopped&&app.equals(client.settings().orElse(null))&&accept(app,input))
                            return toast("info","已受理，请等待处理结果");
                        return toast("error","当前操作无效，请在工作台核对");
                    }catch(RuntimeException failure){
                        log.warn("飞书审批回调未完成，请核对申请状态");
                        return toast("error","暂时无法确认，请在工作台核对");
                    }
                }
            }).build();
            var ws=new Client.Builder(app.appId(),app.appSecret()).eventHandler(events)
                .onReconnecting(()->connected=null).onReconnected(()->connected=app).build();
            socket=ws;
            if(stopped)return;
            ws.start();
            ws.awaitReady(30000);
            if(stopped){ws.close();return;}
            connected=app;
            log.info("飞书审批长连接已就绪");
        }catch(Exception|LinkageError failure){
            if(!stopped)log.warn("飞书审批长连接未就绪，请核对应用配置和网络后重启服务");
            stop();
        }
    }

    @PreDestroy
    void stop(){
        stopped=true;
        connected=null;
        Client ws=socket;
        if(ws!=null)ws.close();
    }

    private static P2CardActionTriggerResponse toast(String type,String text){
        var toast=new CallBackToast();
        toast.setType(type);
        toast.setContent(text);
        var response=new P2CardActionTriggerResponse();
        response.setToast(toast);
        return response;
    }

    boolean accept(FeishuClient.Settings app,P2CardActionTrigger input){
        if(input==null||!"2.0".equals(input.getSchema()))return false;
        var h=input.getHeader();
        var e=input.getEvent();
        if(h==null||!"card.action.trigger".equals(h.getEventType())||!app.appId().equals(h.getAppId())
                ||!app.tenantKey().equals(h.getTenantKey())||h.getEventId()==null
                ||!h.getEventId().matches("[a-zA-Z0-9_-]{1,128}")||e==null||e.getOperator()==null
                ||!app.tenantKey().equals(e.getOperator().getTenantKey())||e.getContext()==null)return false;
        String actor=e.getOperator().getOpenId(),message=e.getContext().getOpenMessageId();
        var action=e.getAction();
        if(actor==null||!actor.matches("ou_[a-zA-Z0-9_-]{1,125}")||message==null
                ||!message.matches("om_[a-zA-Z0-9_-]{1,125}")||action==null||!"button".equals(action.getTag()))return false;
        var value=action.getValue();
        if(value==null||!(value.get("ref") instanceof String ref)
                ||!ref.matches("[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
                ||!(value.get("decision") instanceof String decision)
                ||!("approve".equals(decision)||"reject".equals(decision)))return false;
        var form=action.getFormValue();
        Object reason=form==null?"":form.getOrDefault("reason","");
        if(!(reason instanceof String text)||text.length()>200||("approve".equals(decision)&&!text.isBlank()))return false;
        return actions.accept(app.appId(),app.tenantKey(),actor,message,h.getEventId(),ref,decision,text.strip());
    }
}

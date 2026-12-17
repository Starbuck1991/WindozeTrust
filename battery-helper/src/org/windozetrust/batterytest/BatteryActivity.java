package org.windozetrust.batterytest;

import android.app.Activity;
import android.content.*;
import android.os.*;
import android.media.MediaPlayer;
import android.net.Uri;
import android.util.AtomicFile;
import android.view.*;
import android.widget.*;
import org.json.JSONObject;
import java.io.*;
import java.nio.charset.StandardCharsets;

public final class BatteryActivity extends Activity {
    private final Handler timer = new Handler(Looper.getMainLooper());
    private VideoView video;
    private BatteryManager battery;
    private String token;
    private long heartbeat, started;
    private boolean ready, stopping, receiverRegistered;
    private int target=20, lastPosition=-1, stalled;
    private String reason="initializing";
    private final BroadcastReceiver receiver = new BroadcastReceiver() {
        @Override public void onReceive(Context c, Intent i) {
            if ("org.windozetrust.batterytest.HEARTBEAT".equals(i.getAction())
                    && token.equals(i.getStringExtra("token"))) heartbeat=SystemClock.elapsedRealtime();
        }
    };
    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        token=getIntent().getStringExtra("token");
        if(token==null || !token.matches("[a-zA-Z0-9_-]{8,100}")) { finish(); return; }
        target=getIntent().getIntExtra("target",20);
        if(target!=10 && target!=20 && target!=60) { finish(); return; }
        battery=(BatteryManager)getSystemService(BATTERY_SERVICE);
        started=heartbeat=SystemClock.elapsedRealtime();
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        WindowManager.LayoutParams p=getWindow().getAttributes();
        p.screenBrightness=0.5f; // Window override; global system settings are unchanged.
        if(Build.VERSION.SDK_INT>=23) {
            Display d=getWindowManager().getDefaultDisplay();
            Display.Mode current=d.getMode();
            for(Display.Mode m:d.getSupportedModes()) {
                if(m.getPhysicalWidth()==current.getPhysicalWidth() && m.getPhysicalHeight()==current.getPhysicalHeight()
                        && Math.abs(m.getRefreshRate()-60f)<0.2f) {p.preferredDisplayModeId=m.getModeId();break;}
            }
        }
        getWindow().setAttributes(p);
        getWindow().getDecorView().setSystemUiVisibility(5894);
        video=new VideoView(this);
        android.widget.FrameLayout layout=new android.widget.FrameLayout(this);
        layout.setBackgroundColor(0xff000000);
        android.widget.FrameLayout.LayoutParams vp=new android.widget.FrameLayout.LayoutParams(-1,-1,Gravity.CENTER);
        layout.addView(video,vp);setContentView(layout);
        IntentFilter filter=new IntentFilter("org.windozetrust.batterytest.HEARTBEAT");
        if(Build.VERSION.SDK_INT>=33) registerReceiver(receiver,filter,Context.RECEIVER_EXPORTED);
        else registerReceiver(receiver,filter);
        receiverRegistered=true;
        video.setOnPreparedListener(mp->{mp.setLooping(true);mp.setVolume(0f,0f);ready=true;reason="playing";video.start();});
        video.setOnErrorListener((mp,what,extra)->{stop("playback_error");return true;});
        video.setVideoURI(Uri.parse("android.resource://"+getPackageName()+"/"+R.raw.workload));
        video.start();timer.post(tick);
    }
    private void property(JSONObject o,String key,int prop) throws Exception {
        long v=battery.getLongProperty(prop);
        if(v!=Long.MIN_VALUE && v!=Integer.MIN_VALUE)o.put(key,v);
    }
    private Intent status(){return registerReceiver(null,new IntentFilter(Intent.ACTION_BATTERY_CHANGED));}
    private void writeStatus(Intent i) {
        try {
            JSONObject o=new JSONObject();
            o.put("token",token);o.put("elapsed_ms",SystemClock.elapsedRealtime()-started);
            o.put("workload",ready&&!stopping&&video.isPlaying());o.put("reason",reason);
            o.put("position_ms",video==null?0:video.getCurrentPosition());
            o.put("brightness_window",0.5);
            o.put("refresh_hz",getWindowManager().getDefaultDisplay().getRefreshRate());
            if(i!=null) {
                int level=i.getIntExtra(BatteryManager.EXTRA_LEVEL,-1);
                int scale=i.getIntExtra(BatteryManager.EXTRA_SCALE,-1);
                if(level>=0&&scale>0)o.put("soc",100.0*level/scale);
                int voltage=i.getIntExtra(BatteryManager.EXTRA_VOLTAGE,-1);
                if(voltage>0)o.put("voltage_mv",voltage);
                int temp=i.getIntExtra(BatteryManager.EXTRA_TEMPERATURE,Integer.MIN_VALUE);
                if(temp!=Integer.MIN_VALUE)o.put("temperature_deci_c",temp);
                if(i.hasExtra(BatteryManager.EXTRA_PLUGGED))o.put("plugged",i.getIntExtra(BatteryManager.EXTRA_PLUGGED,-1));
                o.put("health",i.getIntExtra(BatteryManager.EXTRA_HEALTH,0));
                o.put("status",i.getIntExtra(BatteryManager.EXTRA_STATUS,0));
            }
            property(o,"current_ua",BatteryManager.BATTERY_PROPERTY_CURRENT_NOW);
            property(o,"current_avg_ua",BatteryManager.BATTERY_PROPERTY_CURRENT_AVERAGE);
            property(o,"charge_uah",BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER);
            property(o,"energy_nwh",BatteryManager.BATTERY_PROPERTY_ENERGY_COUNTER);
            if(Build.VERSION.SDK_INT>=29){
                PowerManager power=(PowerManager)getSystemService(POWER_SERVICE);
                o.put("thermal_status",power.getCurrentThermalStatus());
            }
            AtomicFile f=new AtomicFile(new File(getFilesDir(),"status.json"));
            FileOutputStream out=f.startWrite();
            try {out.write(o.toString().getBytes(StandardCharsets.UTF_8));f.finishWrite(out);}catch(Exception e){f.failWrite(out);}
        }catch(Exception ignored){}
    }
    private final Runnable tick=new Runnable(){@Override public void run(){
        if(stopping)return;
        Intent i=status();
        if(i==null||!i.hasExtra(BatteryManager.EXTRA_PLUGGED)||i.getIntExtra(BatteryManager.EXTRA_PLUGGED,-1)!=0){stop("external_power_or_unknown");return;}
        int temp=i.getIntExtra(BatteryManager.EXTRA_TEMPERATURE,Integer.MIN_VALUE);
        if(temp==Integer.MIN_VALUE || temp>=450){stop("battery_temperature_or_unknown");return;}
        int health=i.getIntExtra(BatteryManager.EXTRA_HEALTH,0);
        if(health!=BatteryManager.BATTERY_HEALTH_GOOD){stop("battery_health_not_good");return;}
        int level=i.getIntExtra(BatteryManager.EXTRA_LEVEL,-1),scale=i.getIntExtra(BatteryManager.EXTRA_SCALE,-1);
        if(level<0||scale<=0){stop("soc_unknown");return;}
        if(100.0*level/scale<=target){stop("target_reached");return;}
        if(Build.VERSION.SDK_INT>=29 && ((PowerManager)getSystemService(POWER_SERVICE)).getCurrentThermalStatus()>=PowerManager.THERMAL_STATUS_SEVERE){stop("thermal_status");return;}
        if(SystemClock.elapsedRealtime()-heartbeat>25000){stop("heartbeat_timeout");return;}
        if(SystemClock.elapsedRealtime()-started>24*3600000L){stop("time_limit");return;}
        if(ready){
            int pos=video.getCurrentPosition();
            if(!video.isPlaying()||pos==lastPosition)stalled++;else stalled=0;
            lastPosition=pos;
            if(stalled>=5){stop("playback_stalled");return;}
        } else if(SystemClock.elapsedRealtime()-started>15000){stop("playback_not_ready");return;}
        writeStatus(i);timer.postDelayed(this,1000);
    }};
    private void stop(String why){
        if(stopping)return;stopping=true;reason=why;
        timer.removeCallbacksAndMessages(null);writeStatus(status());
        if(video!=null)video.stopPlayback();
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        finish();
    }
    @Override protected void onPause(){super.onPause();if(!stopping)stop("activity_not_foreground");}
    @Override protected void onDestroy(){timer.removeCallbacksAndMessages(null);if(receiverRegistered)unregisterReceiver(receiver);if(video!=null)video.stopPlayback();super.onDestroy();}
}

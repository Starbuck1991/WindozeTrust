package org.windozetrust.batterytest;

import android.app.Activity;
import android.content.*;
import android.os.*;
import android.provider.Settings;
import android.media.MediaPlayer;
import android.media.AudioManager;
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
    private WifiWorkload wifi;
    private boolean wifiStarted;
    private boolean resumed, focused, hadPlayback, recovering;
    private long focusEpoch, recoverySince, completedRecoveryMs;
    private int recoveryStableTicks, recoveryPosition=-1;
    private BatteryManager battery;
    private String token;
    private long heartbeat, started;
    private boolean ready, stopping, receiverRegistered, brightnessChanged, audioChanged, conditionsReady, refreshSupported;
    private AudioManager audio;
    private int originalVolume=-1, stableRateTicks=0;
    private String originalMinRate, originalPeakRate;
    private boolean refreshRestorePending;
    private int originalBrightness=-1, originalMode=-1;
    private static final int TEST_BRIGHTNESS=128;
    private int target=20, lastPosition=-1, stalled;
    private String reason="initializing";
    // Device-clock integration; the existing one-second status tick is reused.
    // No additional ADB traffic or per-second disk history.
    private long integralTime=-1,previousCurrent,previousVoltage;
    private boolean previousCurrentValid,previousEnergyValid,previousWork;
    private long currentMs,energyMs,workMs,readingCount,currentChanges;
    private double integratedMah,integratedWh;
    private void integrate(JSONObject o) throws Exception {
        long t=o.getLong("elapsed_ms"), ua=o.optLong("current_ua",Long.MIN_VALUE);
        long mv=o.optLong("voltage_mv",Long.MIN_VALUE);
        boolean discharge=o.optInt("plugged",-1)==0;
        boolean ci=discharge&&ua>=-50000000L&&ua<=50000000L;
        boolean ei=ci&&mv>=2000L&&mv<=20000L;
        boolean work=o.optBoolean("workload",false)||("target_reached".equals(reason)&&previousWork&&resumed&&focused&&!recovering);
        if(ci)readingCount++;
        long dt=t-integralTime;
        if(integralTime>=0&&dt>0&&dt<=2500L){
            if(ci&&previousCurrentValid){
                integratedMah+=(-((double)ua+previousCurrent)*0.5)*dt/3600000000.0;
                currentMs+=dt;if(ua!=previousCurrent)currentChanges++;
            }
            if(ei&&previousEnergyValid){
                integratedWh+=(-((double)ua*mv+(double)previousCurrent*previousVoltage)*0.5)*dt/3600000000000000.0;
                energyMs+=dt;
            }
            if(discharge&&previousCurrentValid&&previousWork&&work)workMs+=dt;
        }
        integralTime=t;previousCurrent=ua;previousVoltage=mv;
        previousCurrentValid=ci;previousEnergyValid=ei;previousWork=work&&discharge;
        o.put("integrated_mah",integratedMah);o.put("integrated_wh",integratedWh);
        o.put("integrated_current_ms",currentMs);o.put("integrated_energy_ms",energyMs);o.put("integrated_work_ms",workMs);
        o.put("current_readings",readingCount);o.put("current_changes",currentChanges);
    }
    private final BroadcastReceiver receiver = new BroadcastReceiver() {
        @Override public void onReceive(Context c, Intent i) {
            if ("org.windozetrust.batterytest.HEARTBEAT".equals(i.getAction())
                    && token.equals(i.getStringExtra("token"))) heartbeat=SystemClock.elapsedRealtime();
        }
    };
    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        // A recovery command is only allowed to bring the existing instance
        // forward. Never start a new measurement or overwrite its snapshot.
        if(getIntent().getBooleanExtra("recover_only",false)){finish();return;}
        token=getIntent().getStringExtra("token");
        if(token==null || !token.matches("[a-zA-Z0-9_-]{8,100}")) { finish(); return; }
        target=getIntent().getIntExtra("target",20);
        if(target!=10 && target!=20 && target!=60) { finish(); return; }
        battery=(BatteryManager)getSystemService(BATTERY_SERVICE);
        audio=(AudioManager)getSystemService(AUDIO_SERVICE);
        originalMinRate=getIntent().getStringExtra("original_min_rate");
        originalPeakRate=getIntent().getStringExtra("original_peak_rate");
        refreshRestorePending=originalMinRate!=null&&originalPeakRate!=null;
        started=heartbeat=SystemClock.elapsedRealtime();
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        WindowManager.LayoutParams p=getWindow().getAttributes();
        p.screenBrightness=WindowManager.LayoutParams.BRIGHTNESS_OVERRIDE_NONE; // Use verified system brightness.
        if(Build.VERSION.SDK_INT>=23) {
            Display d=getWindowManager().getDefaultDisplay();
            Display.Mode current=d.getMode();
            for(Display.Mode m:d.getSupportedModes()) {
                if(m.getPhysicalWidth()==current.getPhysicalWidth() && m.getPhysicalHeight()==current.getPhysicalHeight()
                        && Math.abs(m.getRefreshRate()-60f)<0.2f) {p.preferredDisplayModeId=m.getModeId();refreshSupported=true;break;}
            }
        }
        getWindow().setAttributes(p);
        getWindow().getDecorView().setSystemUiVisibility(5894);
        // Center-crop the fixed 16:9 workload to cover the display without stretching
        // or leaving permanent letterbox/pillarbox bands on OLED devices.
        video=new VideoView(this) {
            @Override protected void onMeasure(int widthSpec, int heightSpec) {
                int w=View.MeasureSpec.getSize(widthSpec), h=View.MeasureSpec.getSize(heightSpec);
                if(w<=0||h<=0){super.onMeasure(widthSpec,heightSpec);return;}
                if((long)w*1080>=(long)h*1920)
                    setMeasuredDimension(w,(int)Math.ceil(w*1080.0/1920.0));
                else
                    setMeasuredDimension((int)Math.ceil(h*1920.0/1080.0),h);
            }
        };
        android.widget.FrameLayout layout=new android.widget.FrameLayout(this);
        layout.setBackgroundColor(0xff000000);
        layout.setClipChildren(true);layout.setClipToPadding(true);
        android.widget.FrameLayout.LayoutParams vp=new android.widget.FrameLayout.LayoutParams(-1,-1,Gravity.CENTER);
        layout.addView(video,vp);setContentView(layout);
        IntentFilter filter=new IntentFilter("org.windozetrust.batterytest.HEARTBEAT");
        if(Build.VERSION.SDK_INT>=33) registerReceiver(receiver,filter,Context.RECEIVER_EXPORTED);
        else registerReceiver(receiver,filter);
        receiverRegistered=true;
        try{wifi=new WifiWorkload(this,getIntent().getStringExtra("wifi_host"),getIntent().getIntExtra("wifi_port",0),getIntent().getStringExtra("wifi_phone"),token);}
        catch(Exception e){stop("wifi_setup_failed");return;}
        if(!refreshSupported){stop("refresh_60_unsupported");return;}
        if(!prepareBrightness()){stop("brightness_setup_failed");return;}
        if(!prepareAudio()){stop("audio_setup_failed");return;}
        video.setOnPreparedListener(mp->{mp.setLooping(true);mp.setVolume(0f,0f);ready=true;video.start();});
        video.setOnErrorListener((mp,what,extra)->{stop("playback_error");return true;});
        video.setVideoURI(Uri.parse("android.resource://"+getPackageName()+"/"+R.raw.workload));
        video.start();timer.post(tick);
    }
    private int readBrightness(){return Settings.System.getInt(getContentResolver(),Settings.System.SCREEN_BRIGHTNESS,-1);}
    private int readMode(){return Settings.System.getInt(getContentResolver(),Settings.System.SCREEN_BRIGHTNESS_MODE,-1);}
    private boolean brightnessVerified(){int b=readBrightness();return readMode()==Settings.System.SCREEN_BRIGHTNESS_MODE_MANUAL&&(b==127||b==128);}
    private boolean prepareBrightness(){
        try{
            if(!Settings.System.canWrite(this))return false;
            originalBrightness=getIntent().getIntExtra("original_brightness",-1);
            originalMode=getIntent().getIntExtra("original_brightness_mode",-1);
            if(originalBrightness<0||originalBrightness>255||(originalMode!=0&&originalMode!=1)
                    ||(originalMode==0&&readBrightness()!=originalBrightness)||readMode()!=originalMode)return false;
            // Keep the original value before the first write, including partial setup failures.
            brightnessChanged=true;
            if(!Settings.System.putInt(getContentResolver(),Settings.System.SCREEN_BRIGHTNESS_MODE,Settings.System.SCREEN_BRIGHTNESS_MODE_MANUAL))return false;
            return Settings.System.putInt(getContentResolver(),Settings.System.SCREEN_BRIGHTNESS,TEST_BRIGHTNESS)&&brightnessVerified();
        }catch(Exception e){return false;}
    }
    private void restoreBrightness(){
        if(!brightnessChanged)return;
        try{
            boolean b=Settings.System.putInt(getContentResolver(),Settings.System.SCREEN_BRIGHTNESS,originalBrightness);
            boolean m=Settings.System.putInt(getContentResolver(),Settings.System.SCREEN_BRIGHTNESS_MODE,originalMode);
            if(b&&m&&readMode()==originalMode&&(originalMode==1||readBrightness()==originalBrightness))brightnessChanged=false;
        }catch(Exception ignored){}
    }
    private boolean prepareAudio(){
        try{
            originalVolume=getIntent().getIntExtra("original_media_volume",-1);
            if(audio==null||originalVolume<0||audio.getStreamVolume(AudioManager.STREAM_MUSIC)!=originalVolume)return false;
            if(originalVolume==0)return true; // Preserve mute state if already silent.
            if(audio.isVolumeFixed())return false;
            audioChanged=true;
            audio.setStreamVolume(AudioManager.STREAM_MUSIC,0,0);
            return true; // Audio service may apply the change asynchronously.
        }catch(Exception e){return false;}
    }
    private int mediaVolume(){try{return audio==null?-1:audio.getStreamVolume(AudioManager.STREAM_MUSIC);}catch(Exception e){return -1;}}
    private void restoreAudio(){
        if(!audioChanged)return;
        try{audio.setStreamVolume(AudioManager.STREAM_MUSIC,originalVolume,0);if(mediaVolume()==originalVolume)audioChanged=false;}catch(Exception ignored){}
    }
    private float modeRefreshHz(){return getWindowManager().getDefaultDisplay().getMode().getRefreshRate();}
    private boolean refreshVerified(){float rate=modeRefreshHz();return Math.abs(rate-60f)<=0.25f;}
    // Shell ADB sets the private Android refresh keys. On devices permitting
    // writes to these keys, restore locally as well if the connection is lost.
    private void restoreRefresh(){
        if(!refreshRestorePending)return;
        try{
            boolean a=Settings.System.putString(getContentResolver(),"min_refresh_rate","null".equals(originalMinRate)?null:originalMinRate);
            boolean b=Settings.System.putString(getContentResolver(),"peak_refresh_rate","null".equals(originalPeakRate)?null:originalPeakRate);
            if(a&&b)refreshRestorePending=false;
        }catch(Exception ignored){}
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
            WifiWorkload.Snapshot w=wifi==null?null:wifi.snapshot();
            boolean wifiOk=w!=null&&w.verified();
            o.put("wifi_verified",wifiOk);
            if(w!=null){o.put("wifi_bytes",w.bytes);o.put("wifi_bursts",w.bursts);o.put("wifi_age_ms",w.ageMs());}
            o.put("foreground_verified",resumed&&focused&&!recovering);
            o.put("focus_epoch",focusEpoch);
            o.put("focus_recovery_ms",completedRecoveryMs+(recovering?SystemClock.elapsedRealtime()-recoverySince:0L));
            o.put("workload",ready&&conditionsReady&&wifiOk&&resumed&&focused&&!recovering&&!stopping&&video.isPlaying());o.put("reason",!stopping&&hadPlayback&&!recovering&&!wifiOk?"recovering_wifi":reason);
            o.put("position_ms",video==null?0:video.getCurrentPosition());
            o.put("brightness_system_raw",readBrightness());
            o.put("brightness_mode",readMode());
            o.put("brightness_verified",brightnessVerified());
            o.put("refresh_hz",modeRefreshHz());
            o.put("display_reported_hz",getWindowManager().getDefaultDisplay().getRefreshRate());
            o.put("refresh_verified",refreshVerified());
            o.put("media_volume",mediaVolume());
            if(audio!=null)o.put("media_volume_max",audio.getStreamMaxVolume(AudioManager.STREAM_MUSIC));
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
            integrate(o);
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
        // A complete session-specific LAN segment proves the desktop workload
        // server is alive even if its independent ADB transport is unavailable.
        WifiWorkload.Snapshot contact=wifi==null?null:wifi.snapshot();
        long lastContact=contact!=null?Math.max(heartbeat,contact.lastComplete):heartbeat;
        if(SystemClock.elapsedRealtime()-lastContact>(hadPlayback?75000L:25000L)){stop("heartbeat_timeout");return;}
        if(SystemClock.elapsedRealtime()-started>24*3600000L){stop("time_limit");return;}
        if(!brightnessVerified()){stop("brightness_changed_or_unverified");return;}
        if(mediaVolume()!=0){
            stableRateTicks=0;
            if(conditionsReady||SystemClock.elapsedRealtime()-started>10000){stop("media_volume_changed_or_unverified");return;}
        }
        // A temporary overlay/app can change the active display mode. Wait
        // for the original test screen, but never count the interval.
        if(hadPlayback&&(!resumed||!focused))beginRecovery();
        if(recovering){
            if(SystemClock.elapsedRealtime()-recoverySince>45000L){stop("focus_recovery_timeout");return;}
            WifiWorkload.Snapshot w=wifi.snapshot();
            if(w.bursts==0||w.ageMs()>60000L){stop("wifi_stream_failed");return;}
            if(resumed&&focused&&ready){
                if(!video.isPlaying())video.start();
                int pos=video.getCurrentPosition();
                if(video.isPlaying()&&pos!=recoveryPosition&&refreshVerified()&&w.verified()){
                    if(++recoveryStableTicks>=2){
                        completedRecoveryMs+=SystemClock.elapsedRealtime()-recoverySince;
                        recovering=false;reason="playing";stalled=0;lastPosition=-1;
                    }
                }else recoveryStableTicks=0;
                recoveryPosition=pos;
            }else recoveryStableTicks=0;
            if(recovering){writeStatus(i);timer.postDelayed(this,1000);return;}
        }
        if(!refreshVerified()){
            stableRateTicks=0;
            if(conditionsReady||SystemClock.elapsedRealtime()-started>10000){stop("refresh_60_unverified");return;}
        }else if(mediaVolume()==0&&!conditionsReady&&++stableRateTicks>=2){conditionsReady=true;}
        if(ready&&conditionsReady){
            if(!wifiStarted){wifiStarted=true;wifi.start();}
            WifiWorkload.Snapshot w=wifi.snapshot();
            if((!hadPlayback&&w.bursts==0&&SystemClock.elapsedRealtime()-started>25000L)||
                    (w.bursts>0&&w.ageMs()>60000L)){
                stop("wifi_stream_failed");return;
            }
            if(w.verified()&&resumed&&focused&&video.isPlaying()){reason="playing";hadPlayback=true;}
            else if(hadPlayback&&!w.verified()){reason="recovering_wifi";}
        }
        if(!hadPlayback&&SystemClock.elapsedRealtime()-started>30000L){stop("playback_not_ready");return;}
        if(ready&&resumed&&focused){
            int pos=video.getCurrentPosition();
            if(!video.isPlaying()||pos==lastPosition)stalled++;else stalled=0;
            lastPosition=pos;
            if(stalled>=5){stop("playback_stalled");return;}
        } else if(!ready&&SystemClock.elapsedRealtime()-started>15000){stop("playback_not_ready");return;}
        writeStatus(i);timer.postDelayed(this,1000);
    }};
    private void stop(String why){
        if(stopping)return;stopping=true;reason=why;
        timer.removeCallbacksAndMessages(null);writeStatus(status());
        if(wifi!=null)wifi.stop();
        if(video!=null)video.stopPlayback();
        restoreAudio();restoreRefresh();restoreBrightness();
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        finish();
    }
    private void beginRecovery(){
        if(stopping||recovering||!hadPlayback)return;
        recovering=true;focusEpoch++;recoverySince=SystemClock.elapsedRealtime();
        recoveryStableTicks=0;recoveryPosition=-1;reason="recovering_focus";
    }
    private void resumeVideoIfVisible(){
        if(!stopping&&resumed&&focused&&video!=null){
            getWindow().getDecorView().setSystemUiVisibility(5894);
            video.start();
        }
    }
    @Override protected void onResume(){super.onResume();resumed=true;resumeVideoIfVisible();}
    @Override public void onWindowFocusChanged(boolean hasFocus){
        super.onWindowFocusChanged(hasFocus);focused=hasFocus;
        if(!hasFocus)beginRecovery();else resumeVideoIfVisible();
    }
    @Override protected void onPause(){
        resumed=false;beginRecovery();super.onPause();
        // Keep the activity, heartbeat, network worker and original settings.
        // VideoView recreates its surface on return; do not stop the session.
        if(!stopping&&hadPlayback&&video!=null&&video.isPlaying())video.pause();
    }
    @Override protected void onDestroy(){if(wifi!=null)wifi.stop();restoreAudio();restoreRefresh();restoreBrightness();timer.removeCallbacksAndMessages(null);if(receiverRegistered)unregisterReceiver(receiver);if(video!=null)video.stopPlayback();super.onDestroy();}
}

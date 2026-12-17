package org.windozetrust.batterytest;
import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.view.View;
import android.view.WindowManager;
public final class PanelPatternActivity extends Activity {
    private final Handler timer=new Handler(Looper.getMainLooper());
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        getWindow().getDecorView().setSystemUiVisibility(5894);
        setContentView(new View(this) {
            private final Paint p=new Paint();
            @Override protected void onDraw(Canvas c) {
                c.drawColor(Color.BLACK);
                p.setColor(Color.WHITE);
                float sz=Math.min(getWidth(),getHeight())*.07f;
                c.drawRect((getWidth()-sz)/2,(getHeight()-sz)/2,(getWidth()+sz)/2,(getHeight()+sz)/2,p);
            }
        });
        timer.postDelayed(this::finish,120000);
    }
    @Override protected void onPause(){super.onPause();finish();}
    @Override protected void onDestroy(){timer.removeCallbacksAndMessages(null);super.onDestroy();}
}
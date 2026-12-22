package com.doctorwindoze.windozetrust.metadata;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.util.Base64;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Locale;

public final class MetadataInstrumentation extends Instrumentation {
    private Bundle args;
    @Override public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        args=arguments;
        start();
    }
    private static ArrayList<String> paths(ApplicationInfo app) {
        ArrayList<String> result=new ArrayList<>();
        if(app.sourceDir!=null) result.add(app.sourceDir);
        if(app.splitSourceDirs!=null) Collections.addAll(result,app.splitSourceDirs);
        Collections.sort(result);
        return result;
    }
    private static JSONArray hashes(ArrayList<String> files) throws Exception {
        if(files.isEmpty()||files.size()>128) throw new Exception("Invalid APK count");
        ArrayList<String> result=new ArrayList<>();
        byte[] buffer=new byte[128*1024];
        long total=0;
        for(String path:files) {
            File file=new File(path);
            long length=file.length();
            if(length<=0||length>512L*1024*1024||(total+=length)>1024L*1024*1024) throw new Exception("APK size limit");
            MessageDigest digest=MessageDigest.getInstance("SHA-256");
            long count=0;
            try(FileInputStream stream=new FileInputStream(file)) {
                int n;
                while((n=stream.read(buffer))!=-1) {
                    count+=n;
                    if(count>length) throw new Exception("APK changed");
                    digest.update(buffer,0,n);
                }
            }
            if(count!=length||file.length()!=length) throw new Exception("APK changed");
            StringBuilder hex=new StringBuilder(64);
            for(byte b:digest.digest()) hex.append(String.format(Locale.ROOT,"%02x",b&255));
            result.add(hex.toString());
        }
        Collections.sort(result);
        return new JSONArray(result);
    }
    private static JSONObject inspect(Context ctx, String name) throws Exception {
        PackageManager pm=ctx.getPackageManager();
        PackageInfo before=pm.getPackageInfo(name,0);
        ApplicationInfo app=before.applicationInfo;
        if(app==null) throw new Exception("Not installed");
        ArrayList<String> files=paths(app);
        JSONArray proof=hashes(files);
        JSONObject out=new JSONObject();
        out.put("package",name);
        out.put("hashes",proof);
        String label=null;
        if(app.nonLocalizedLabel!=null) label=app.nonLocalizedLabel.toString();
        if(label==null&&app.labelRes!=0) {
            try {
                Context pkg=ctx.createPackageContext(name,0);
                Configuration cfg=new Configuration(pkg.getResources().getConfiguration());
                cfg.setLocale(new Locale("es","ES"));
                label=pkg.createConfigurationContext(cfg).getResources().getText(app.labelRes).toString();
            } catch(Exception ignored) {}
        }
        if(label==null) {
            try {label=pm.getApplicationLabel(app).toString();} catch(Exception ignored) {}
        }
        if(label!=null) {
            label=label.trim();
            if(!label.isEmpty()&&!label.equals(name)&&label.length()<=200) out.put("name",label);
        }
        if(app.icon!=0) {
            Bitmap bitmap=null;
            try {
                Drawable drawable=pm.getApplicationIcon(app);
                bitmap=Bitmap.createBitmap(96,96,Bitmap.Config.ARGB_8888);
                Canvas canvas=new Canvas(bitmap);
                drawable.setBounds(0,0,96,96);
                drawable.draw(canvas);
                ByteArrayOutputStream bytes=new ByteArrayOutputStream();
                if(bitmap.compress(Bitmap.CompressFormat.PNG,100,bytes)&&bytes.size()<=48*1024)
                    out.put("icon_png_base64",Base64.encodeToString(bytes.toByteArray(),Base64.NO_WRAP));
            } catch(Exception ignored) {} finally {if(bitmap!=null) bitmap.recycle();}
        }
        PackageInfo after=pm.getPackageInfo(name,0);
        if(after.applicationInfo==null||before.lastUpdateTime!=after.lastUpdateTime||
                before.versionCode!=after.versionCode||!files.equals(paths(after.applicationInfo)))
            throw new Exception("Package changed");
        return out;
    }
    @Override public void onStart() {
        Bundle result=new Bundle();
        try {
            String requested=args.getString("packages","");
            String[] names=requested.split(",");
            if(names.length>12) throw new Exception("Too many packages");
            JSONArray rows=new JSONArray();
            for(String name:names) {
                if(!name.matches("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)*")||name.length()>255) continue;
                try { rows.put(inspect(getTargetContext(),name)); }
                catch(Exception ignored) {}
            }
            result.putString("metadata",rows.toString());
            finish(Activity.RESULT_OK,result);
        } catch(Exception e) {
            result.putString("error","Metadata collection failed");
            finish(Activity.RESULT_CANCELED,result);
        }
    }
}

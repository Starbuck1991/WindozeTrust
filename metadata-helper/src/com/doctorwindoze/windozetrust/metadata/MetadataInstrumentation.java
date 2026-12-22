package com.doctorwindoze.windozetrust.metadata;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ResolveInfo;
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
    private static String detail(Exception error) {
        String msg=error.getMessage();
        return error.getClass().getSimpleName()+(msg==null?"":": "+msg.substring(0,Math.min(msg.length(),180)));
    }
    private static String raster(Drawable drawable) throws Exception {
        if(drawable==null) return null;
        for(int size:new int[]{96,80,64,48,32}) {
            Bitmap bitmap=Bitmap.createBitmap(size,size,Bitmap.Config.ARGB_8888);
            try {
                Canvas canvas=new Canvas(bitmap);
                drawable.setBounds(0,0,size,size);
                drawable.draw(canvas);
                ByteArrayOutputStream bytes=new ByteArrayOutputStream();
                if(bitmap.compress(Bitmap.CompressFormat.PNG,100,bytes)&&bytes.size()<=48*1024)
                    return Base64.encodeToString(bytes.toByteArray(),Base64.NO_WRAP);
            } finally {bitmap.recycle();}
        }
        throw new Exception("PNG size limit");
    }
    private static Drawable launcherIcon(PackageManager pm,String name,ApplicationInfo app,JSONArray warnings) {
        try {
            Intent intent=new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(name);
            Intent launch=pm.getLaunchIntentForPackage(name);
            ArrayList<ResolveInfo> activities=new ArrayList<>(pm.queryIntentActivities(intent,PackageManager.MATCH_DISABLED_COMPONENTS));
            // Prefer the actual launch component on phones with several aliases.
            if(launch!=null&&launch.getComponent()!=null)
                Collections.sort(activities,(a,b)->Boolean.compare(
                    b.activityInfo!=null&&launch.getComponent().getClassName().equals(b.activityInfo.name),
                    a.activityInfo!=null&&launch.getComponent().getClassName().equals(a.activityInfo.name)));
            for(ResolveInfo info:activities) {
                if(info.activityInfo==null||!name.equals(info.activityInfo.packageName)) continue;
                try {
                    int resource=info.getIconResource();
                    if(resource!=0) {
                        String resourcePackage=info.resolvePackageName!=null?info.resolvePackageName:name;
                        if(name.equals(resourcePackage)) {
                            Drawable icon=pm.getDrawable(name,resource,app);
                            if(icon!=null) return icon;
                        }
                    }
                } catch(Exception e) {warnings.put("Icono lanzador: "+detail(e));}
            }
        } catch(Exception e) {warnings.put("Consulta lanzador: "+detail(e));}
        // getApplicationIcon may return Android's generic icon; only accept
        // a real package resource, not the generic placeholder.
        if(app.icon!=0) {
            try {return pm.getDrawable(name,app.icon,app);}
            catch(Exception e) {warnings.put("Icono aplicación: "+detail(e));}
        }
        return null;
    }
    private static JSONObject inspect(Context ctx, String name,boolean proofRequested) throws Exception {
        PackageManager pm=ctx.getPackageManager();
        PackageInfo before=pm.getPackageInfo(name,0);
        ApplicationInfo app=before.applicationInfo;
        if(app==null) throw new Exception("Not installed");
        ArrayList<String> files=paths(app);
        JSONObject out=new JSONObject();
        JSONArray warnings=new JSONArray();
        out.put("package",name);
        out.put("hashes",new JSONArray());
        String label=null;
        if(app.nonLocalizedLabel!=null) label=app.nonLocalizedLabel.toString();
        if(label==null&&app.labelRes!=0) {
            try {
                Context pkg=ctx.createPackageContext(name,0);
                Configuration cfg=new Configuration(pkg.getResources().getConfiguration());
                cfg.setLocale(new Locale("es","ES"));
                label=pkg.createConfigurationContext(cfg).getResources().getText(app.labelRes).toString();
            } catch(Exception e) {warnings.put("Nombre localizado: "+detail(e));}
        }
        if(label==null) {
            try {label=pm.getApplicationLabel(app).toString();} catch(Exception e) {warnings.put("Nombre: "+detail(e));}
        }
        if(label!=null) {
            label=label.trim();
            if(!label.isEmpty()&&!label.equals(name)&&label.length()<=200) out.put("name",label);
        }
        if(!out.has("name")) warnings.put("Nombre de aplicación no disponible");
        try {
            String image=raster(launcherIcon(pm,name,app,warnings));
            if(image!=null) out.put("icon_png_base64",image);
            else warnings.put("Icono propio no disponible");
        } catch(Exception e) {warnings.put("Renderizado icono: "+detail(e));}
        // Hashing is independent of visual metadata. A large/unreadable APK
        // may prevent historical enrichment but not the current display.
        if(proofRequested) {
            try {out.put("hashes",hashes(files));}
            catch(Exception e) {warnings.put("Huella histórica: "+detail(e));}
        }
        out.put("warnings",warnings);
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
            java.util.HashSet<String> proofNames=new java.util.HashSet<>(java.util.Arrays.asList(args.getString("proof","").split(",")));
            if(names.length>12) throw new Exception("Too many packages");
            JSONArray rows=new JSONArray();
            for(String name:names) {
                if(!name.matches("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)*")||name.length()>255) continue;
                try { rows.put(inspect(getTargetContext(),name,proofNames.contains(name))); }
                catch(Exception e) {
                    JSONObject failed=new JSONObject();
                    failed.put("package",name);
                    failed.put("hashes",new JSONArray());
                    failed.put("warnings",new JSONArray().put(detail(e)));
                    rows.put(failed);
                }
            }
            result.putString("metadata",rows.toString());
            finish(Activity.RESULT_OK,result);
        } catch(Exception e) {
            result.putString("error","Metadata collection failed");
            finish(Activity.RESULT_CANCELED,result);
        }
    }
}

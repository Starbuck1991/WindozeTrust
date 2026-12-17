package org.windozetrust.batterytest;

import android.app.Activity;
import android.os.Bundle;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.hardware.camera2.*;
import android.hardware.camera2.params.OutputConfiguration;
import android.hardware.camera2.params.SessionConfiguration;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.graphics.SurfaceTexture;
import android.graphics.ImageFormat;
import android.graphics.BitmapFactory;
import android.media.Image;
import android.media.ImageReader;
import android.media.MediaRecorder;
import android.media.MediaExtractor;
import android.media.MediaFormat;
import android.view.Surface;
import android.view.TextureView;
import android.view.WindowManager;
import android.widget.*;
import android.util.Size;
import android.util.Range;
import org.json.*;
import java.util.*;
import java.io.*;
import java.nio.ByteBuffer;
import java.util.concurrent.atomic.AtomicBoolean;

/** Controlled Camera2 tests. No network, audio recording or shared-storage access.
 * The desktop explicitly starts each test, retrieves only technical JSON and
 * removes this temporary app. No photos or videos are kept in the user's gallery.
 */
public final class CameraProbeActivity extends Activity {
    private HandlerThread worker;
    private Handler h;
    private CameraManager manager;
    private CameraDevice camera;
    private CameraCaptureSession session;
    private Surface preview;
    private TextureView texture;
    private TextView status;
    private ImageReader jpeg;
    private MediaRecorder recorder;
    private File videoFile;
    private boolean recording=false;
    private final AtomicBoolean finished=new AtomicBoolean(false);
    private String token,kind,logical,physical;
    private int width,height,fps;
    private boolean maxResolution;
    private CameraCharacteristics characteristics;
    private final TreeSet<String> active=new TreeSet<>();
    private final TreeSet<String> signals=new TreeSet<>();
    private int frames=0;
    private int eisMode=-1;
    private boolean previewStarted=false;
    private final ArrayList<Surface> outputs=new ArrayList<>();

    private static String safeMessage(Throwable e){return e.getClass().getSimpleName();}
    private static boolean validId(String id){return id!=null&&id.matches("[A-Za-z0-9._-]{1,64}");}
    @Override public void onCreate(Bundle b){
        super.onCreate(b);
        token=getIntent().getStringExtra("wt_token");
        if(token==null||!token.matches("[A-Za-z0-9_-]{8,80}")){finish();return;}
        kind=getIntent().getStringExtra("wt_kind");
        if(!Arrays.asList("inventory","sensor","photo","video","eis").contains(kind)){finish();return;}
        logical=getIntent().getStringExtra("wt_logical");physical=getIntent().getStringExtra("wt_physical");
        if(physical==null)physical="";
        width=getIntent().getIntExtra("wt_width",0);height=getIntent().getIntExtra("wt_height",0);fps=getIntent().getIntExtra("wt_fps",30);
        maxResolution=getIntent().getBooleanExtra("wt_max",false);
        manager=(CameraManager)getSystemService(CAMERA_SERVICE);
        worker=new HandlerThread("WT-camera");worker.start();h=new Handler(worker.getLooper());
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        LinearLayout layout=new LinearLayout(this);layout.setOrientation(LinearLayout.VERTICAL);
        status=new TextView(this);status.setPadding(16,16,16,16);status.setText("WindozeTrust · Preparando Camera2");layout.addView(status);
        texture=new TextureView(this);layout.addView(texture,new LinearLayout.LayoutParams(-1,0,1));setContentView(layout);
        if("inventory".equals(kind)){h.post(()->inventory());return;}
        if(!validId(logical)||(!physical.isEmpty()&&!validId(physical))){fail("Identificador de cámara inválido");return;}
        texture.setSurfaceTextureListener(new TextureView.SurfaceTextureListener(){
            public void onSurfaceTextureAvailable(SurfaceTexture t,int w,int ht){h.post(()->open(t));}
            public void onSurfaceTextureSizeChanged(SurfaceTexture t,int w,int ht){}
            public boolean onSurfaceTextureDestroyed(SurfaceTexture t){return true;}
            public void onSurfaceTextureUpdated(SurfaceTexture t){}
        });
        if(texture.isAvailable())h.post(()->open(texture.getSurfaceTexture()));
        h.postDelayed(()->fail("Tiempo de espera de Camera2 agotado"),22000);
    }
    private void text(String s){runOnUiThread(()->{if(status!=null)status.setText(s);});}
    private static JSONArray sizes(Size[] values){
        JSONArray a=new JSONArray();if(values!=null)for(Size v:values){if(v.getWidth()>0&&v.getHeight()>0)a.put(v.getWidth()+"x"+v.getHeight());}return a;
    }
    private JSONObject describe(String id,String parent,CameraCharacteristics c) throws Exception{
        JSONObject o=new JSONObject();o.put("id",id);o.put("parent",parent);
        Integer facing=c.get(CameraCharacteristics.LENS_FACING);o.put("facing",facing==null?"unknown":facing==CameraCharacteristics.LENS_FACING_FRONT?"front":facing==CameraCharacteristics.LENS_FACING_BACK?"back":"external");
        StreamConfigurationMap map=c.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
        o.put("photo",sizes(map==null?null:map.getOutputSizes(ImageFormat.JPEG)));
        JSONArray video=new JSONArray();
        if(map!=null){Size[] modes=map.getOutputSizes(MediaRecorder.class);if(modes!=null)for(Size s:modes){long ns=0;try{ns=map.getOutputMinFrameDuration(MediaRecorder.class,s);}catch(Exception ignored){}video.put(s.getWidth()+"x"+s.getHeight()+"@"+(ns>0?Math.round(1000000000.0/ns):0));}}
        o.put("video",video);
        JSONArray max=new JSONArray();
        if(Build.VERSION.SDK_INT>=31){StreamConfigurationMap mm=c.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP_MAXIMUM_RESOLUTION);if(mm!=null)max=sizes(mm.getOutputSizes(ImageFormat.JPEG));}
        o.put("photo_max",max);
        int[] stabilization=c.get(CameraCharacteristics.CONTROL_AVAILABLE_VIDEO_STABILIZATION_MODES);
        boolean eis=false;if(stabilization!=null)for(int mode:stabilization)if(mode==CameraMetadata.CONTROL_VIDEO_STABILIZATION_MODE_ON)eis=true;o.put("eis",eis);
        JSONArray rate=new JSONArray();Range<Integer>[] fps=c.get(CameraCharacteristics.CONTROL_AE_AVAILABLE_TARGET_FPS_RANGES);if(fps!=null)for(Range<Integer> r:fps){rate.put(r.getUpper());}o.put("fps",rate);
        return o;
    }
    private void inventory(){
        try{
            JSONArray list=new JSONArray();
            Set<String> logicalIds=new HashSet<>(Arrays.asList(manager.getCameraIdList()));
            for(String id:manager.getCameraIdList()){
                CameraCharacteristics c=manager.getCameraCharacteristics(id);list.put(describe(id,"",c));
                if(Build.VERSION.SDK_INT>=28)for(String child:new TreeSet<>(c.getPhysicalCameraIds())){
                    if(logicalIds.contains(child))continue;
                    try{list.put(describe(child,id,manager.getCameraCharacteristics(child)));}catch(Exception e){
                        JSONObject o=new JSONObject();o.put("id",child);o.put("parent",id);o.put("facing","unknown");o.put("photo",new JSONArray());o.put("photo_max",new JSONArray());o.put("video",new JSONArray());o.put("fps",new JSONArray());o.put("eis",false);list.put(o);
                    }
                }
            }
            JSONObject o=new JSONObject();o.put("status","ok");o.put("cameras",list);complete(o);
        }catch(Exception e){fail("No se pudo enumerar Camera2: "+safeMessage(e));}
    }
    private static Size select(Size[] values,int w,int h,boolean largest){
        if(values==null||values.length==0)return null;Size best=null;
        for(Size s:values){if(w>0&&h>0){if(s.getWidth()==w&&s.getHeight()==h)return s;continue;}
            if(best==null||largest&&(long)s.getWidth()*s.getHeight()>(long)best.getWidth()*best.getHeight())best=s;
        }return best;
    }
    private static Size previewSize(Size[] values){
        if(values==null||values.length==0)return null;
        Size best=null;for(Size s:values){if(s.getWidth()>1920||s.getHeight()>1080)continue;if(best==null||(long)s.getWidth()*s.getHeight()>(long)best.getWidth()*best.getHeight())best=s;}
        return best!=null?best:values[0];
    }
    private void open(SurfaceTexture t){
        if(finished.get()||previewStarted)return;previewStarted=true;
        try{
            if(!Arrays.asList(manager.getCameraIdList()).contains(logical))throw new IllegalArgumentException("logical");
            CameraCharacteristics logicalChars=manager.getCameraCharacteristics(logical);
            if(!physical.isEmpty()&&(Build.VERSION.SDK_INT<28||!logicalChars.getPhysicalCameraIds().contains(physical))){fail("Android no expone este sensor físico a la cámara lógica");return;}
            characteristics=physical.isEmpty()?logicalChars:manager.getCameraCharacteristics(physical);
            StreamConfigurationMap map=characteristics.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            if(map==null){fail("Camera2 no proporciona configuraciones para este sensor");return;}
            Size p=previewSize(map.getOutputSizes(SurfaceTexture.class));if(p==null){fail("No hay salida de vista previa compatible");return;}
            t.setDefaultBufferSize(p.getWidth(),p.getHeight());preview=new Surface(t);outputs.add(preview);
            if("photo".equals(kind)){
                StreamConfigurationMap photoMap=map;
                if(maxResolution&&Build.VERSION.SDK_INT>=31){photoMap=characteristics.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP_MAXIMUM_RESOLUTION);}
                Size s=select(photoMap==null?null:photoMap.getOutputSizes(ImageFormat.JPEG),width,height,true);
                if(s==null){fail("La resolución JPEG solicitada no está disponible");return;}
                width=s.getWidth();height=s.getHeight();jpeg=ImageReader.newInstance(width,height,ImageFormat.JPEG,2);
                jpeg.setOnImageAvailableListener(r->onJpeg(r),h);outputs.add(jpeg.getSurface());
            }else if("video".equals(kind)||"eis".equals(kind)){
                Size s=select(map.getOutputSizes(MediaRecorder.class),width,height,false);
                if(s==null){fail("La resolución de vídeo solicitada no está disponible");return;}
                width=s.getWidth();height=s.getHeight();
                if("eis".equals(kind)){int[] modes=characteristics.get(CameraCharacteristics.CONTROL_AVAILABLE_VIDEO_STABILIZATION_MODES);boolean supported=false;if(modes!=null)for(int mode:modes)if(mode==CameraMetadata.CONTROL_VIDEO_STABILIZATION_MODE_ON)supported=true;if(!supported){fail("Camera2 no declara EIS activable");return;}}
                videoFile=new File(getCacheDir(),"wt-"+token+".mp4");recorder=new MediaRecorder();
                recorder.setVideoSource(MediaRecorder.VideoSource.SURFACE);recorder.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4);
                recorder.setVideoEncoder(MediaRecorder.VideoEncoder.H264);recorder.setVideoSize(width,height);
                recorder.setVideoFrameRate(fps);recorder.setVideoEncodingBitRate((int)Math.min(40000000L,Math.max(2000000L,(long)width*height*fps/8)));
                recorder.setOutputFile(videoFile.getAbsolutePath());recorder.prepare();outputs.add(recorder.getSurface());
            }
            manager.openCamera(logical,new CameraDevice.StateCallback(){
               public void onOpened(CameraDevice d){if(finished.get()){d.close();return;}camera=d;configure();}
               public void onDisconnected(CameraDevice d){d.close();fail("Cámara desconectada");}
               public void onError(CameraDevice d,int error){d.close();fail("Camera2 rechazó la apertura (código "+error+")");}
            },h);
        }catch(Exception e){fail("No se pudo preparar la cámara: "+safeMessage(e));}
    }
    private void configure(){
        try{
            CameraCaptureSession.StateCallback cb=new CameraCaptureSession.StateCallback(){
                public void onConfigured(CameraCaptureSession s){if(finished.get()){s.close();return;}session=s;startPreview();}
                public void onConfigureFailed(CameraCaptureSession s){s.close();fail("El HAL rechazó la combinación solicitada de salidas");}
            };
            if(Build.VERSION.SDK_INT>=28){
                List<OutputConfiguration> conf=new ArrayList<>();
                for(Surface s:outputs){
                    OutputConfiguration o=new OutputConfiguration(s);
                    if(!physical.isEmpty())o.setPhysicalCameraId(physical);
                    if(Build.VERSION.SDK_INT>=31&&maxResolution&&s!=preview)o.addSensorPixelModeUsed(CameraMetadata.SENSOR_PIXEL_MODE_MAXIMUM_RESOLUTION);
                    conf.add(o);
                }
                camera.createCaptureSession(new SessionConfiguration(SessionConfiguration.SESSION_REGULAR,conf,r->h.post(r),cb));
            }else camera.createCaptureSession(outputs,cb,h);
        }catch(Exception e){fail("No se pudo configurar la sesión Camera2: "+safeMessage(e));}
    }
    private final CameraCaptureSession.CaptureCallback capture=new CameraCaptureSession.CaptureCallback(){
        @Override public void onCaptureCompleted(CameraCaptureSession s,CaptureRequest req,TotalCaptureResult r){
            if(finished.get())return;frames++;
            if(Build.VERSION.SDK_INT>=29){String a=r.get(CaptureResult.LOGICAL_MULTI_CAMERA_ACTIVE_PHYSICAL_ID);if(validId(a))active.add(a);}
            if(Build.VERSION.SDK_INT>=28)for(String id:r.getPhysicalCameraResults().keySet())if(validId(id))active.add(id);
            Integer e=r.get(CaptureResult.CONTROL_VIDEO_STABILIZATION_MODE);if(e!=null)eisMode=e;
            if(Build.VERSION.SDK_INT>=31){Integer p=r.get(CaptureResult.SENSOR_PIXEL_MODE);if(p!=null)signals.add("Camera2 CaptureResult SENSOR_PIXEL_MODE="+p);}
            if("sensor".equals(kind)&&frames>=5)done(new JSONArray());
        }
    };
    private void startPreview(){
        try{
            boolean movie="video".equals(kind)||"eis".equals(kind);
            CaptureRequest.Builder b=camera.createCaptureRequest(movie?CameraDevice.TEMPLATE_RECORD:CameraDevice.TEMPLATE_PREVIEW);
            b.addTarget(preview);
            if(movie){
                b.addTarget(outputs.get(1));
                Range<Integer>[] ranges=characteristics.get(CameraCharacteristics.CONTROL_AE_AVAILABLE_TARGET_FPS_RANGES);
                Range<Integer> chosen=null;
                if(ranges!=null)for(Range<Integer> r:ranges){if(r.getUpper()==fps&&r.getLower()==fps){chosen=r;break;}if(chosen==null&&r.getUpper()==fps)chosen=r;}
                if(chosen==null){fail("No hay rango de frecuencia de fotogramas compatible");return;}
                b.set(CaptureRequest.CONTROL_AE_TARGET_FPS_RANGE,chosen);
                if("eis".equals(kind))b.set(CaptureRequest.CONTROL_VIDEO_STABILIZATION_MODE,CameraMetadata.CONTROL_VIDEO_STABILIZATION_MODE_ON);
                }
            session.setRepeatingRequest(b.build(),capture,h);
            if(movie){recorder.start();recording=true;}
            text(movie?"Grabando 4 segundos sin audio…":"photo".equals(kind)?"Preparando una fotografía de prueba…":"Comprobando vista previa del sensor…");
            if(movie)h.postDelayed(()->finishMovie(),4200);
            else if("photo".equals(kind))h.postDelayed(()->takePhoto(),1000);
        }catch(Exception e){fail("No se pudo iniciar el flujo: "+safeMessage(e));}
    }
    private void takePhoto(){
        if(finished.get())return;try{
            CaptureRequest.Builder b=camera.createCaptureRequest(CameraDevice.TEMPLATE_STILL_CAPTURE);b.addTarget(jpeg.getSurface());
            if(Build.VERSION.SDK_INT>=31&&maxResolution)b.set(CaptureRequest.SENSOR_PIXEL_MODE,CameraMetadata.SENSOR_PIXEL_MODE_MAXIMUM_RESOLUTION);
            session.capture(b.build(),capture,h);
        }catch(Exception e){fail("No se pudo capturar JPEG: "+safeMessage(e));}
    }
    private void onJpeg(ImageReader reader){
        if(finished.get())return;
        try(Image img=reader.acquireNextImage()){
            if(img==null)return;ByteBuffer b=img.getPlanes()[0].getBuffer();byte[] bytes=new byte[b.remaining()];b.get(bytes);
            BitmapFactory.Options opts=new BitmapFactory.Options();opts.inJustDecodeBounds=true;BitmapFactory.decodeByteArray(bytes,0,bytes.length,opts);
            if(opts.outWidth<=0||opts.outHeight<=0){fail("No se pudo interpretar el JPEG capturado");return;}
            JSONObject c=new JSONObject();c.put("width",opts.outWidth);c.put("height",opts.outHeight);c.put("format","JPEG");c.put("fps",JSONObject.NULL);c.put("duration_seconds",JSONObject.NULL);c.put("source","Archivo: JPEG privado generado por Camera2");
            done(new JSONArray().put(c));
        }catch(Exception e){fail("No se pudo analizar JPEG: "+safeMessage(e));}
    }
    private void finishMovie(){
        if(finished.get())return;
        try{
            session.stopRepeating();recorder.stop();recording=false;recorder.release();recorder=null;
            MediaExtractor ex=new MediaExtractor();
            try{
                ex.setDataSource(videoFile.getAbsolutePath());int track=-1;
                for(int i=0;i<ex.getTrackCount();i++){String mime=ex.getTrackFormat(i).getString(MediaFormat.KEY_MIME);if(mime!=null&&mime.startsWith("video/")){track=i;break;}}
                if(track<0){fail("El archivo grabado no contiene una pista de vídeo");return;}
                MediaFormat f=ex.getTrackFormat(track);ex.selectTrack(track);
                long min=Long.MAX_VALUE,max=Long.MIN_VALUE,count=0;
                while(ex.getSampleTime()>=0&&count<100000){long t=ex.getSampleTime();min=Math.min(min,t);max=Math.max(max,t);count++;if(!ex.advance())break;}
                JSONObject c=new JSONObject();c.put("width",f.getInteger(MediaFormat.KEY_WIDTH));c.put("height",f.getInteger(MediaFormat.KEY_HEIGHT));c.put("format",f.getString(MediaFormat.KEY_MIME));
                c.put("fps",count>1&&max>min?(count-1)*1000000.0/(max-min):JSONObject.NULL);
                c.put("duration_seconds",f.containsKey(MediaFormat.KEY_DURATION)?f.getLong(MediaFormat.KEY_DURATION)/1000000.0:JSONObject.NULL);
                c.put("source","Archivo: pista de vídeo privada generada por Camera2");
                done(new JSONArray().put(c));
            }finally{ex.release();}
        }catch(Exception e){fail("No se pudo grabar o analizar vídeo: "+safeMessage(e));}
    }
    private void done(JSONArray captures){
        try{
            JSONObject o=new JSONObject();o.put("status","ok");o.put("logical",logical);o.put("physical",physical);o.put("frames",frames);o.put("active",new JSONArray(active));o.put("captures",captures);o.put("signals",new JSONArray(signals));o.put("eis_mode",eisMode);complete(o);
        }catch(Exception e){fail("No se pudo generar resultado");}
    }
    private void fail(String message){
        if(finished.get())return;
        try{JSONObject o=new JSONObject();o.put("status","unavailable");o.put("detail",message);complete(o);}catch(Exception e){finished.set(true);cleanup();}
    }
    private void complete(JSONObject o){
        if(!finished.compareAndSet(false,true))return;
        cleanup();
        try{
            File dir=getFilesDir();File tmp=new File(dir,token+".tmp"),target=new File(dir,token+".json");
            try(FileOutputStream out=new FileOutputStream(tmp)){out.write(o.toString().getBytes("UTF-8"));}
            if(!tmp.renameTo(target))throw new IOException("result");
            text("WindozeTrust · Prueba terminada. Vuelve al PC.");
        }catch(Exception e){text("No se pudo escribir el resultado.");}
    }
    private void cleanup(){
        try{if(session!=null){session.close();session=null;}}catch(Exception ignored){}
        try{if(camera!=null){camera.close();camera=null;}}catch(Exception ignored){}
        try{if(recorder!=null){if(recording)try{recorder.stop();}catch(Exception ignored){}recorder.release();recorder=null;}}catch(Exception ignored){}
        recording=false;
        try{if(jpeg!=null){jpeg.close();jpeg=null;}}catch(Exception ignored){}
        try{if(preview!=null){preview.release();preview=null;}}catch(Exception ignored){}
        if(videoFile!=null)videoFile.delete();
    }
    @Override protected void onPause(){super.onPause();if(h!=null&&!finished.get())h.post(()->fail("La aplicación auxiliar dejó de estar en primer plano"));}
    @Override protected void onDestroy(){if(h!=null)h.post(()->{cleanup();if(worker!=null)worker.quitSafely();});super.onDestroy();}
}

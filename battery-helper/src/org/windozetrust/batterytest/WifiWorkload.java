package org.windozetrust.batterytest;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.SystemClock;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URL;

/** A buffered streaming simulation. The decoded video remains a fixed local file. */
final class WifiWorkload {
    static final long BURST_BYTES=5_000_000L, PERIOD_MS=10_000L;
    static final class Snapshot {
        final long bytes,bursts,lastComplete;
        final boolean failed;
        Snapshot(long bytes,long bursts,long lastComplete,boolean failed){
            this.bytes=bytes;this.bursts=bursts;this.lastComplete=lastComplete;this.failed=failed;
        }
        boolean verified(){return !failed&&bursts>0&&SystemClock.elapsedRealtime()-lastComplete<=19_000L;}
        long ageMs(){return bursts==0?-1:SystemClock.elapsedRealtime()-lastComplete;}
    }
    private final ConnectivityManager connectivity;
    private final String phoneIp;
    private final URL endpoint;
    private volatile boolean stopped;
    private volatile Snapshot state=new Snapshot(0,0,0,false);
    private Thread worker;
    WifiWorkload(Context context,String host,int port,String phoneIp,String token) throws Exception {
        if(!privateIpv4(host)||!privateIpv4(phoneIp)||port<1||port>65535||
                token==null||!token.matches("[a-zA-Z0-9_-]{8,100}"))throw new IllegalArgumentException("Invalid private endpoint");
        connectivity=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
        this.phoneIp=phoneIp;
        endpoint=new URL("http",host,port,"/"+token+"/segment");
    }
    private static boolean privateIpv4(String s){
        if(s==null||!s.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}"))return false;
        String[] parts=s.split("\\.");int[] ip=new int[4];
        for(int i=0;i<4;i++){ip[i]=Integer.parseInt(parts[i]);if(ip[i]>255)return false;}
        return ip[0]==10||(ip[0]==172&&ip[1]>=16&&ip[1]<=31)||(ip[0]==192&&ip[1]==168);
    }
    Snapshot snapshot(){return state;}
    private Network wifiNetwork(){
        if(connectivity==null)return null;
        for(Network n:connectivity.getAllNetworks()){
            NetworkCapabilities capability=connectivity.getNetworkCapabilities(n);
            if(capability==null||!capability.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    ||capability.hasTransport(NetworkCapabilities.TRANSPORT_VPN))continue;
            LinkProperties props=connectivity.getLinkProperties(n);
            if(props==null)continue;
            for(LinkAddress address:props.getLinkAddresses())
                if(phoneIp.equals(address.getAddress().getHostAddress()))return n;
        }
        return null;
    }
    void start(){
        if(worker!=null)return;
        worker=new Thread(this::run,"wt-battery-wifi");
        worker.setDaemon(true);worker.start();
    }
    void stop(){stopped=true;if(worker!=null)worker.interrupt();}
    private void run(){
        long next=SystemClock.elapsedRealtime();byte[] buffer=new byte[65536];
        try{
            while(!stopped){
                long delay=next-SystemClock.elapsedRealtime();
                if(delay>0)Thread.sleep(delay);
                if(stopped)return;
                long begin=SystemClock.elapsedRealtime();
                try{
                if(begin-next>1000L)throw new IllegalStateException("Wi-Fi cadence missed");
                Network wifi=wifiNetwork();if(wifi==null)throw new IllegalStateException("Wi-Fi no longer verified");
                HttpURLConnection c=(HttpURLConnection)wifi.openConnection(endpoint,Proxy.NO_PROXY);
                c.setConnectTimeout(2000);c.setReadTimeout(2000);
                c.setInstanceFollowRedirects(false);c.setUseCaches(false);
                c.setRequestProperty("Accept-Encoding","identity");
                c.setRequestProperty("Connection","close");
                try{
                    if(c.getResponseCode()!=200||c.getContentLength()!=BURST_BYTES)
                        throw new IllegalStateException("Unexpected segment");
                    long received=0;
                    try(InputStream input=c.getInputStream()){
                        while(received<BURST_BYTES&&!stopped){
                            if(SystemClock.elapsedRealtime()-begin>=9000L)throw new IllegalStateException("Segment too slow");
                            int n=input.read(buffer,0,(int)Math.min(buffer.length,BURST_BYTES-received));
                            if(n<0)throw new IllegalStateException("Incomplete segment");
                            received+=n;
                        }
                    }
                    if(stopped)return;
                    long complete=SystemClock.elapsedRealtime();
                    if(received!=BURST_BYTES||complete-begin>=9000L)throw new IllegalStateException("Segment incomplete or late");
                    Snapshot old=state;
                    state=new Snapshot(old.bytes+received,old.bursts+1,complete,false);
                }finally{c.disconnect();}
                }catch(Exception e){
                    if(stopped)return;
                    Snapshot old=state;
                    state=new Snapshot(old.bytes,old.bursts,old.lastComplete,true);
                }
                // Retry on a future cadence boundary. Do not send catch-up bursts.
                next+=PERIOD_MS;
                while(next<=SystemClock.elapsedRealtime())next+=PERIOD_MS;
            }
        }catch(Exception e){
            if(!stopped){Snapshot old=state;state=new Snapshot(old.bytes,old.bursts,old.lastComplete,true);}
        }
    }
}

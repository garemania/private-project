package com.phoneshield.security;
import android.app.*;
import android.app.job.*;
import android.content.*;
import android.os.Build;
import java.util.*;

public class MonitorJob extends JobService {
    static final int ID=8042;
    static final String CHANNEL="security_checks";
    static final String PREF="shield";
    private volatile Thread worker;
    static void channel(Context c){
        c.getSystemService(NotificationManager.class).createNotificationChannel(new NotificationChannel(CHANNEL,"보안 점검 알림",NotificationManager.IMPORTANCE_DEFAULT));
    }
    static boolean enable(Context c){
        JobInfo job=new JobInfo.Builder(ID,new ComponentName(c,MonitorJob.class)).setPeriodic(60*60*1000L).setPersisted(true).build();
        boolean ok=c.getSystemService(JobScheduler.class).schedule(job)==JobScheduler.RESULT_SUCCESS;
        if(ok)c.getSharedPreferences(PREF,0).edit().putBoolean("enabled",true).apply();
        return ok;
    }
    static void disable(Context c){
        c.getSharedPreferences(PREF,0).edit().putBoolean("enabled",false).remove("fingerprint").apply();
        c.getSystemService(JobScheduler.class).cancel(ID);
    }
    static boolean enabled(Context c){return c.getSharedPreferences(PREF,0).getBoolean("enabled",false);}
    static String notificationText(int suspicious, int appWarnings, int deviceWarnings){
        if(suspicious>0)return "의심 설치 "+suspicious+"개 · 앱 경고 총 "+appWarnings+"개";
        if(appWarnings==0)return "기기 설정 확인 "+deviceWarnings+"개 · 앱 경고 없음";
        if(deviceWarnings==0)return "앱 경고 "+appWarnings+"개";
        return "앱 경고 "+appWarnings+"개 · 기기 설정 확인 "+deviceWarnings+"개";
    }
    static String warningFingerprint(String title,String detail){
        return title+"\n"+detail.replace("\n이전 정상 점검 이후의 설치 기록","")
            .replace("\n이전 목록에 없던 앱 (새 설치로 단정할 수 없음)","");
    }
    @Override public boolean onStartJob(JobParameters p){
        if(!enabled(this))return false;
        worker=new Thread(()->{
            try{
                Scan.Result r=Scan.run(this);
                List<String> warnings=new ArrayList<>();
                for(Scan.Finding f:r.findings)if(f.warning)warnings.add(warningFingerprint(f.title,f.detail));
                Collections.sort(warnings);
                String fp=String.join("\n---\n",warnings);
                android.content.SharedPreferences prefs=getSharedPreferences(PREF,0);
                if(Thread.currentThread().isInterrupted()||!enabled(this))return;
                boolean changed=!fp.equals(prefs.getString("fingerprint",""));
                if(changed&&!warnings.isEmpty()){
                    NotificationManager nm=getSystemService(NotificationManager.class);
                    if(nm.areNotificationsEnabled()){
                        channel(this);
                        PendingIntent pi=PendingIntent.getActivity(this,0,new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
                        nm.notify(ID,new Notification.Builder(this,CHANNEL).setSmallIcon(android.R.drawable.ic_lock_lock).setContentTitle("폰쉴드 1.2.2 · 점검 결과 변경").setContentText(notificationText(r.suspiciousInstalls,r.high+r.review,r.settingsWarnings())).setContentIntent(pi).setAutoCancel(true).build());
                        prefs.edit().putString("fingerprint",fp).apply();
                    }
                }else if(warnings.isEmpty())prefs.edit().putString("fingerprint",fp).apply();
                prefs.edit().putLong("lastBackground",System.currentTimeMillis()).apply();
            }catch(Exception ignored){}finally{if(!Thread.currentThread().isInterrupted())jobFinished(p,false);}
        });worker.start();return true;
    }
    @Override public boolean onStopJob(JobParameters p){Thread t=worker;if(t!=null)t.interrupt();return enabled(this);}
}

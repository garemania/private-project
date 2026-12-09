package com.phoneshield.security;
import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.content.*;
import android.content.pm.*;
import android.os.Build;
import android.provider.Settings;
import android.provider.Telephony;
import android.telecom.TelecomManager;
import android.view.accessibility.AccessibilityManager;
import android.accessibilityservice.AccessibilityServiceInfo;
import java.util.*;
import static com.phoneshield.security.RiskRules.*;

final class Scan {
    static final class Finding {
        final String title, detail; final boolean warning; final Intent action;
        final String packageName;
        final long installedAt;
        final int severity;
        Finding(String t,String d,boolean w,Intent a){
            this(t,d,w,a,null,0,w?1:0);
        }
        Finding(String t,String d,boolean w,Intent a,String pkg,long installedAt,int severity){
            title=t;detail=d;warning=w;action=a;packageName=pkg;
            this.installedAt=installedAt;this.severity=severity;
        }
    }
    static final class Result {
        final List<Finding> findings=new ArrayList<>(); int apps, high, review, info, originUnknown, recent, suspiciousInstalls; boolean incomplete;
        int warnings(){int n=0;for(Finding f:findings)if(f.warning)n++;return n;}
        int settingsWarnings(){return Math.max(0,warnings()-high-review);}
        void add(String t,String d,boolean w,Intent a){findings.add(new Finding(t,d,w,a));}
    }
    static Intent settings(String a){return new Intent(a);}
    static Intent app(String p){return new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,android.net.Uri.parse("package:"+p));}
    static final String DEFAULTS="android.settings.MANAGE_DEFAULT_APPS_SETTINGS";
    static final String NOTIFICATION="android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS";
    static final String PREF="risk_snapshot_v1";
    static boolean has(int f,int m){return (f&m)!=0;}
    static int permission(String p){
        switch(p){
            case "android.permission.CAMERA":return CAMERA;
            case "android.permission.RECORD_AUDIO":return MIC;
            case "android.permission.READ_SMS":case "android.permission.RECEIVE_SMS":case "android.permission.SEND_SMS":return SMS;
            case "android.permission.READ_CALL_LOG":case "android.permission.WRITE_CALL_LOG":case "android.permission.CALL_PHONE":case "android.permission.ANSWER_PHONE_CALLS":return CALL;
            case "android.permission.READ_CONTACTS":return CONTACT;
            case "android.permission.ACCESS_FINE_LOCATION":case "android.permission.ACCESS_COARSE_LOCATION":case "android.permission.ACCESS_BACKGROUND_LOCATION":return LOCATION;
            case "android.permission.INTERNET":return INTERNET;
            default:return 0;
        }
    }
    static String labels(int f){
        String[] names={"카메라","마이크","문자","통화 관련","연락처","위치","접근성 활성","기기 관리자 활성","알림 접근 설정","통화 전환 서비스 선언","화면 덮기 선언","외부 앱 설치 선언","인터넷","기본 전화 앱","기본 문자 앱"};
        List<String> a=new ArrayList<>();for(int i=0;i<names.length;i++)if((f&(1<<i))!=0)a.add(names[i]);return String.join(", ",a);
    }
    static void addServiceCandidates(PackageManager pm,Set<String> out,String action,String binding){
        for(ResolveInfo ri:pm.queryIntentServices(new Intent(action),0))if(ri.serviceInfo!=null&&binding.equals(ri.serviceInfo.permission))out.add(ri.serviceInfo.packageName);
    }
    static String readDefault(Result r, SharedPreferences p, SharedPreferences.Editor e,String key,String current){
        if(current==null){r.add("기본 앱 정보 확인 불가",key+" · 시스템 설정에서 직접 확인하세요.",false,settings(DEFAULTS));r.incomplete=true;return null;}
        String first=p.getString(key,null);if(first==null)e.putString(key,current);
        if(first!=null&&!first.equals(current))r.add("기본 앱 변경 감지",key+" : "+first+" → "+current+"\n첫 검사 기준과 다릅니다. 직접 변경한 것인지 확인하세요.",false,settings(DEFAULTS));
        return first;
    }
    static synchronized Result run(Context c){
        Result r=new Result();PackageManager pm=c.getPackageManager();
        SharedPreferences prev=c.getSharedPreferences(PREF,0);SharedPreferences.Editor edit=prev.edit();
        Set<String> access=new HashSet<>(),admins=new HashSet<>(),notification=new HashSet<>(),redirect=new HashSet<>();
        boolean accessOK=true,adminOK=true,notifyOK=true,redirectOK=true,appsOK=true;
        try{KeyguardManager k=c.getSystemService(KeyguardManager.class);boolean locked=k!=null&&k.isDeviceSecure();r.add("화면 잠금",locked?"보안 잠금 설정됨":"보안 잠금을 설정하세요.",!locked,settings(Settings.ACTION_SECURITY_SETTINGS));}catch(Exception ex){r.incomplete=true;}
        try{boolean adb=Settings.Global.getInt(c.getContentResolver(),Settings.Global.ADB_ENABLED,0)==1;r.add("USB 디버깅",adb?"활성화됨. 사용하지 않으면 끄세요.":"활성화 신호 없음",adb,settings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));}catch(Exception ex){r.incomplete=true;}
        try{AccessibilityManager am=c.getSystemService(AccessibilityManager.class);for(AccessibilityServiceInfo i:am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)){if(i.getResolveInfo()!=null&&i.getResolveInfo().serviceInfo!=null)access.add(i.getResolveInfo().serviceInfo.packageName);else{ComponentName cn=ComponentName.unflattenFromString(i.getId());if(cn!=null)access.add(cn.getPackageName());else accessOK=false;}}}catch(Exception ex){accessOK=false;}
        try{DevicePolicyManager d=c.getSystemService(DevicePolicyManager.class);List<ComponentName> a=d.getActiveAdmins();if(a!=null)for(ComponentName x:a)admins.add(x.getPackageName());}catch(Exception ex){adminOK=false;}
        try{String raw=Settings.Secure.getString(c.getContentResolver(),"enabled_notification_listeners");if(raw!=null)for(String s:raw.split(":")){if(s.isEmpty())continue;ComponentName cn=ComponentName.unflattenFromString(s);if(cn!=null)notification.add(cn.getPackageName());else notifyOK=false;}}catch(Exception ex){notifyOK=false;}
        if(Build.VERSION.SDK_INT>=29)try{addServiceCandidates(pm,redirect,"android.telecom.CallRedirectionService","android.permission.BIND_CALL_REDIRECTION_SERVICE");}catch(Exception ex){redirectOK=false;}
        String dialer=null,sms=null,oldDialer=null,oldSms=null,systemDialer=null;
        try{TelecomManager tm=c.getSystemService(TelecomManager.class);dialer=tm.getDefaultDialerPackage();if(Build.VERSION.SDK_INT>=29)systemDialer=tm.getSystemDialerPackage();oldDialer=readDefault(r,prev,edit,"전화",dialer);}catch(Exception ex){r.incomplete=true;}
        try{sms=Telephony.Sms.getDefaultSmsPackage(c);oldSms=readDefault(r,prev,edit,"문자",sms);}catch(Exception ex){r.incomplete=true;}
        r.add("전화 가로채기 점검","현재 기본 전화: "+(dialer==null?"확인 불가":dialer)+"\n기본 문자: "+(sms==null?"확인 불가":sms)+"\n통화 전환 서비스 선언 앱: "+(redirectOK?redirect.size():"확인 불가")+"\n실제 통화 전환 활성 여부 및 착신 전환은 직접 확인해야 합니다.",false,settings(DEFAULTS));
        if(dialer!=null&&systemDialer!=null&&!dialer.equals(systemDialer))r.add("기본 전화 앱 확인","시스템 전화 앱과 다른 앱이 기본 전화 앱입니다. 정상 변경일 수 있습니다.",false,settings(DEFAULTS));
        r.add("알림 접근 점검","설정에서 읽은 허용 앱: "+(notifyOK?notification.size():"확인 불가")+"개. OS에 따라 정보가 제한될 수 있으며 실제 알림 수집 여부는 확인하지 않습니다.",false,settings(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS));
        r.add("원격 제어 점검","활성 접근성: "+(accessOK?access.size():"확인 불가")+"개 / 활성 기기 관리자: "+(adminOK?admins.size():"확인 불가")+"개. 정상 보조 기능도 포함됩니다.",false,settings(Settings.ACTION_ACCESSIBILITY_SETTINGS));
        if(!accessOK||!adminOK||!notifyOK||!redirectOK)r.incomplete=true;
        Set<String> seen=new HashSet<>();boolean baseline=prev.getBoolean("initialized",false);
        long now=System.currentTimeMillis(), lastComplete=baseline?prev.getLong("lastCompleteAt",0):0;
        try{
            for(PackageInfo p:pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)){
                if(p.applicationInfo==null||p.packageName.equals(c.getPackageName()))continue;
                String pkg=p.packageName;boolean system=(p.applicationInfo.flags&(ApplicationInfo.FLAG_SYSTEM|ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))!=0;
                if(system&&!access.contains(pkg)&&!admins.contains(pkg)&&!notification.contains(pkg)&&!redirect.contains(pkg)&&!pkg.equals(dialer)&&!pkg.equals(sms))continue;
                r.apps++;seen.add(pkg);int flags=0;
                if(p.requestedPermissions!=null)for(int i=0;i<p.requestedPermissions.length;i++){
                    String q=p.requestedPermissions[i];if(q.equals("android.permission.SYSTEM_ALERT_WINDOW"))flags|=OVERLAY;
                    if(q.equals("android.permission.REQUEST_INSTALL_PACKAGES"))flags|=INSTALL;
                    if(p.requestedPermissionsFlags!=null&&i<p.requestedPermissionsFlags.length&&(p.requestedPermissionsFlags[i]&PackageInfo.REQUESTED_PERMISSION_GRANTED)!=0)flags|=permission(q);
                }
                if(access.contains(pkg))flags|=ACCESS;if(admins.contains(pkg))flags|=ADMIN;if(notification.contains(pkg))flags|=NOTIFY;if(redirect.contains(pkg))flags|=REDIRECT;
                if(pkg.equals(dialer))flags|=DIALER;if(pkg.equals(sms))flags|=DEFAULT_SMS;
                String installer=null;
                boolean sourceRead=true, recordedFileSource=false;
                try{
                    if(Build.VERSION.SDK_INT>=30){
                        InstallSourceInfo sourceInfo=pm.getInstallSourceInfo(pkg);
                        installer=sourceInfo.getInstallingPackageName();
                        if(Build.VERSION.SDK_INT>=33){
                            int source=sourceInfo.getPackageSource();
                            recordedFileSource=source==PackageInstaller.PACKAGE_SOURCE_LOCAL_FILE
                                ||source==PackageInstaller.PACKAGE_SOURCE_DOWNLOADED_FILE;
                        }
                    }else installer=pm.getInstallerPackageName(pkg);
                }catch(Exception ex){sourceRead=false;}
                Origin origin=origin(system,sourceRead,installer,recordedFileSource);
                if(origin==Origin.UNVERIFIED)r.originUnknown++;
                String key="app."+pkg;
                long install=p.firstInstallTime>0&&p.firstInstallTime<=now?p.firstInstallTime:0;
                boolean wasSeen=baseline&&prev.contains(key+".flags");
                boolean sameInstall=wasSeen&&install>0&&prev.getLong(key+".time",-1)==install;
                boolean recent=recentInstall(origin,install,now);
                boolean freshSinceScan=!system&&!sameInstall&&installedSince(install,lastComplete,now);
                if(recent)r.recent++;
                int added=sameInstall?(flags&~prev.getInt(key+".flags",0))&NEW_SENSITIVE:0;
                int pending=sameInstall?(prev.getInt(key+".pending",0)|added)&flags:0;
                boolean changed=(pkg.equals(dialer)&&oldDialer!=null&&!pkg.equals(oldDialer))||(pkg.equals(sms)&&oldSms!=null&&!pkg.equals(oldSms));
                Signal signal=signal(flags,origin,pending,changed,recent);
                // Never persist a partial privilege snapshot; that would manufacture changes later.
                if(!r.incomplete){edit.putLong(key+".time",install).putInt(key+".flags",flags).putInt(key+".pending",pending);}
                if(signal==Signal.NONE&&!recent)continue;
                int risk=signal.level;
                boolean suspicious=suspiciousInstall(origin,signal);
                if(suspicious)r.suspiciousInstalls++;
                if(risk==2)r.high++;else if(risk==1)r.review++;else r.info++;
                String source=origin==Origin.SYSTEM?"시스템 앱":origin==Origin.STORE?
                    ("com.android.vending".equals(installer)?"Google Play":"Galaxy Store"):
                    origin==Origin.FILE?"파일 설치 기록":origin==Origin.OTHER_INSTALLER?"다른 설치 프로그램 ("+installer+")":"확인 불가";
                String detail="근거: "+(signal==Signal.NONE?"최근 7일 이내의 설치 기록이며 위험 조합은 확인되지 않음":signal.reason)
                    +"\n설치 출처: "+source+"\n최초 설치 기록: "+
                    (install==0?"확인 불가":java.text.DateFormat.getDateTimeInstance().format(new java.util.Date(install)))+
                    "\n권한/기능: "+(flags==0?"해당 없음":labels(flags))+"\n패키지: "+pkg;
                if(freshSinceScan)detail+="\n이전 정상 점검 이후의 설치 기록";
                else if(baseline&&!wasSeen&&!system)detail+="\n이전 목록에 없던 앱 (새 설치로 단정할 수 없음)";
                if(pending!=0)detail+="\n이전 검사 후 추가: "+labels(pending);
                if(changed&&signal!=Signal.DEFAULT_CHANGED)detail+="\n기본 전화/문자 앱 변경";
                if(risk>0)detail+="\n설치 기록과 권한 신호입니다. 악성 앱이나 실제 탈취가 확인된 것은 아닙니다.";
                String prefix=suspicious?"의심 설치 · ":risk==2?"우선 점검 · ":risk==1?"추가 확인 · ":recent?"최근 설치 · ":"앱 참고 · ";
                CharSequence label;
                try{label=pm.getApplicationLabel(p.applicationInfo);}catch(Exception ex){label=pkg;}
                r.findings.add(new Finding(prefix+label,detail,risk>0,app(pkg),pkg,install,risk));
            }
        }catch(Exception ex){r.incomplete=true;appsOK=false;}
        if(appsOK&&!r.incomplete){for(String k:prev.getAll().keySet())if(k.startsWith("app.")&&k.endsWith(".flags")){String pkg=k.substring(4,k.length()-6);if(!seen.contains(pkg))edit.remove(k).remove("app."+pkg+".time").remove("app."+pkg+".pending");}edit.putBoolean("initialized",true).putLong("lastCompleteAt",now).apply();}
        if(r.originUnknown>0)r.add("설치 출처 확인 불가",r.originUnknown+"개 앱의 출처를 확인할 수 없었습니다. 출처 미확인 자체는 위험 경고로 세지 않습니다.",false,null);
        r.add("권한 변화 추적",baseline?"이전 검사와 비교합니다. 추가된 권한은 해제될 때까지 기록합니다.":"첫 정상 완료 검사가 기준입니다. 이전 설치나 권한 부여 이력은 복원할 수 없습니다.",false,null);
        r.add("보안 업데이트","보안 패치 날짜: "+Build.VERSION.SECURITY_PATCH,false,settings(Settings.ACTION_SETTINGS));
        if(r.incomplete)r.add("일부 검사 미완료","일부 정보를 읽지 못했습니다. 위험이 없다는 뜻이 아닙니다. 이전 비교 기준은 유지합니다.",false,null);
        return r;
    }
}

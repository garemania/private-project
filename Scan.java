package com.phoneshield.security;
import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.content.*;
import android.content.pm.*;
import android.os.Build;
import android.provider.Settings;
import android.view.accessibility.AccessibilityManager;
import android.accessibilityservice.AccessibilityServiceInfo;
import java.util.*;

final class Scan {
    static final class Finding {
        final String title, detail; final boolean warning; final Intent action;
        Finding(String t,String d,boolean w,Intent a){title=t;detail=d;warning=w;action=a;}
    }
    static final class Result {
        final List<Finding> findings = new ArrayList<>(); int apps; boolean incomplete;
        int warnings(){int n=0; for(Finding f:findings)if(f.warning)n++;return n;}
        void add(String t,String d,boolean w,Intent a){findings.add(new Finding(t,d,w,a));}
    }
    static Intent settings(String action){return new Intent(action);}
    static Intent app(String pkg){return new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,android.net.Uri.parse("package:"+pkg));}
    static Result run(Context c){
        Result r = new Result();
        try {
            KeyguardManager k=c.getSystemService(KeyguardManager.class);
            boolean safe=k!=null&&k.isDeviceSecure();
            r.add("화면 잠금",safe?"PIN·패턴·비밀번호 잠금 사용 중":"보안 화면 잠금을 설정하세요.",!safe,settings(Settings.ACTION_SECURITY_SETTINGS));
        }catch(Exception e){r.incomplete=true;}
        try {
            boolean adb=Settings.Global.getInt(c.getContentResolver(),Settings.Global.ADB_ENABLED,0)==1;
            r.add("USB 디버깅",adb?"사용 중 · 필요하지 않으면 끄세요.":"활성화 신호 없음",adb,settings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));
        }catch(Exception e){r.incomplete=true;}
        try {
            AccessibilityManager am=c.getSystemService(AccessibilityManager.class);
            List<AccessibilityServiceInfo> list=am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
            for(AccessibilityServiceInfo info:list){
                String name=info.getId();
                try{name=info.getResolveInfo().loadLabel(c.getPackageManager()).toString()+" · "+info.getId();}catch(Exception ignored){}
                r.add("접근성 서비스 사용 중",name+"\n본인이 활성화한 서비스인지 확인하세요.",true,settings(Settings.ACTION_ACCESSIBILITY_SETTINGS));
            }
            if(list.isEmpty())r.add("접근성 서비스","활성 서비스 없음",false,settings(Settings.ACTION_ACCESSIBILITY_SETTINGS));
        }catch(Exception e){r.incomplete=true;}
        try {
            DevicePolicyManager d=c.getSystemService(DevicePolicyManager.class);
            List<ComponentName> admins=d.getActiveAdmins();
            if(admins!=null)for(ComponentName a:admins)r.add("기기 관리자 활성",a.getPackageName()+" · 본인이 승인했는지 확인",true,settings(Settings.ACTION_SECURITY_SETTINGS));
            if(admins==null||admins.isEmpty())r.add("기기 관리자","활성 관리자 없음(현재 사용자 기준)",false,settings(Settings.ACTION_SECURITY_SETTINGS));
        }catch(Exception e){r.incomplete=true;}
        try {
            PackageManager pm=c.getPackageManager();
            Set<String> sensitive=new LinkedHashSet<>(Arrays.asList("android.permission.READ_SMS","android.permission.RECEIVE_SMS","android.permission.SEND_SMS","android.permission.READ_CALL_LOG","android.permission.RECORD_AUDIO","android.permission.CAMERA","android.permission.READ_CONTACTS","android.permission.ACCESS_FINE_LOCATION"));
            for(PackageInfo p:pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)){
                if(p.applicationInfo==null || (p.applicationInfo.flags&ApplicationInfo.FLAG_SYSTEM)!=0 || p.packageName.equals(c.getPackageName()))continue;
                r.apps++;
                List<String> notes=new ArrayList<>(); List<String> granted=new ArrayList<>();
                if(p.requestedPermissions!=null && p.requestedPermissionsFlags!=null)for(int i=0;i<p.requestedPermissions.length && i<p.requestedPermissionsFlags.length;i++){
                    String permission=p.requestedPermissions[i];
                    if(sensitive.contains(permission)&&(p.requestedPermissionsFlags[i]&PackageInfo.REQUESTED_PERMISSION_GRANTED)!=0)granted.add(permission.substring(permission.lastIndexOf('.')+1));
                    if(permission.equals("android.permission.REQUEST_INSTALL_PACKAGES")||permission.equals("android.permission.SYSTEM_ALERT_WINDOW"))notes.add(permission.endsWith("REQUEST_INSTALL_PACKAGES")?"외부 앱 설치 권한 선언":"다른 앱 위 표시 권한 선언");
                }
                String installer=null; boolean sourceKnown=true;
                try{installer=Build.VERSION.SDK_INT>=30?pm.getInstallSourceInfo(p.packageName).getInstallingPackageName():pm.getInstallerPackageName(p.packageName);}catch(Exception e){sourceKnown=false;}
                if(sourceKnown && installer==null)notes.add("설치 출처 정보 없음");
                else if(sourceKnown && !Arrays.asList("com.android.vending","com.sec.android.app.samsungapps").contains(installer))notes.add("설치 출처: "+installer);
                if(!granted.isEmpty())notes.add("허용된 민감 권한: "+String.join(", ",granted));
                if(!notes.isEmpty())r.add(pm.getApplicationLabel(p.applicationInfo).toString(),p.packageName+"\n"+String.join("\n",notes)+"\n정상 앱에도 해당할 수 있습니다.",true,app(p.packageName));
            }
        }catch(Exception e){r.incomplete=true;}
        r.add("보안 업데이트", "보안 패치 날짜: "+Build.VERSION.SECURITY_PATCH+"\n최신 여부는 시스템 설정에서 확인하세요.",false,settings(Settings.ACTION_SETTINGS));
        if(r.incomplete)r.add("일부 검사 미완료","기기 정책 또는 OS 제한으로 일부 정보에 접근하지 못했습니다.",true,null);
        return r;
    }
}

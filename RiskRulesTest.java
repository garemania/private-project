package com.phoneshield.security;
import static com.phoneshield.security.RiskRules.*;
import static com.phoneshield.security.RiskRules.Origin.*;
import static com.phoneshield.security.RiskRules.Signal.*;

public class RiskRulesTest {
    static int n;
    static void expect(String name, Object want, Object actual){
        if(want!=actual)throw new AssertionError(name+": expected "+want+" but got "+actual);
        n++;
    }
    static void t(String name, Signal want, int f, Origin o, int added, boolean changed){
        expect(name,want,signal(f,o,added,changed));
    }
    public static void main(String[] args){
        expect("Play source",STORE,origin(false,true,"com.android.vending"));
        expect("Galaxy Store source",STORE,origin(false,true,"com.sec.android.app.samsungapps"));
        expect("system source",SYSTEM,origin(true,false,null));
        expect("no install record",UNVERIFIED,origin(false,true,null));
        expect("blank install record",UNVERIFIED,origin(false,true," "));
        expect("blocked install query",UNVERIFIED,origin(false,false,"com.android.vending"));
        expect("other installer",Origin.OTHER_INSTALLER,origin(false,true,"test.example.installer"));

        t("ordinary store messenger",NONE,CAMERA|MIC|CONTACT|INTERNET,STORE,0,false);
        t("ordinary unknown-source camera",NONE,CAMERA|INTERNET,UNVERIFIED,0,false);
        t("ordinary unknown-source maps",NONE,LOCATION|INTERNET,UNVERIFIED,0,false);
        t("no source plus admin/internet offers no independent evidence",NONE,ADMIN|INTERNET,UNVERIFIED,0,false);
        t("system administrator",NONE,ADMIN|INTERNET,SYSTEM,0,false);
        t("store accessibility and notifications",NONE,ACCESS|NOTIFY|INTERNET,STORE,0,false);
        t("store wearable notification access",NONE,NOTIFY|INTERNET,STORE,0,false);
        t("overlay and installer declarations are not active access",NONE,OVERLAY|INSTALL|INTERNET,UNVERIFIED,0,false);
        t("redirect declaration never proves active diversion",REDIRECTION_DECLARED,REDIRECT|INTERNET,Origin.OTHER_INSTALLER,0,false);
        t("other source camera stays informational",Signal.OTHER_INSTALLER,CAMERA|INTERNET,Origin.OTHER_INSTALLER,0,false);
        t("other source offline stays informational",Signal.OTHER_INSTALLER,0,Origin.OTHER_INSTALLER,0,false);
        t("known-store mic change remains visible but is not warning",RECENT_PERMISSION,MIC|INTERNET,STORE,MIC,false);
        t("admin-only permission change is informational",RECENT_PERMISSION,ADMIN|INTERNET,UNVERIFIED,ADMIN,false);
        t("new notification access on store wearable is informational",RECENT_PERMISSION,NOTIFY|INTERNET,STORE,NOTIFY,false);
        t("other source remote-control permission needs review",CONTROL_FROM_OTHER_INSTALLER,ACCESS|INTERNET,Origin.OTHER_INSTALLER,0,false);
        t("explicit unusual source and text permission combination",OTHER_INSTALLER_PHONE_DATA,SMS|INTERNET,Origin.OTHER_INSTALLER,0,false);
        t("known store does not bypass control and SMS",CONTROL_AND_PHONE_DATA,ACCESS|SMS|INTERNET,STORE,0,false);
        t("built-in apps aren't blanket exempt from strong evidence",CONTROL_AND_PHONE_DATA,ADMIN|CALL|INTERNET,SYSTEM,0,false);
        t("unknown source still warns with strong evidence",CONTROL_AND_PHONE_DATA,ACCESS|CALL|INTERNET,UNVERIFIED,0,false);
        t("notification and telephony risk",NOTIFICATION_AND_PHONE_DATA,NOTIFY|SMS|INTERNET,Origin.OTHER_INSTALLER,0,false);
        t("two actual controls merit review",TWO_CONTROL_CHANNELS,ACCESS|ADMIN|INTERNET,STORE,0,false);
        t("legitimate default change is not labelled confirmed interception",DEFAULT_CHANGED,DIALER,STORE,0,true);
        t("sensitive default change triggers high warning",CHANGED_DEFAULT_AND_CONTROL,DEFAULT_SMS|NOTIFY|INTERNET,UNVERIFIED,0,true);
        t("first scan is not a verified default change",NONE,DIALER,UNVERIFIED,0,false);
        expect("store installer overrides conflicting file hint",STORE,origin(false,true,"com.android.vending",true));
        expect("Galaxy installer overrides conflicting file hint",STORE,origin(false,true,"com.sec.android.app.samsungapps",true));
        expect("explicit file source can be present without installer",FILE,origin(false,true,null,true));
        expect("failed query is not positive file origin",UNVERIFIED,origin(false,false,null,true));
        expect("system version never treated as file origin",SYSTEM,origin(true,true,null,true));
        long now=1_800_000_000_000L;
        expect("current install record",true,recentInstall(STORE,now,now));
        expect("seven day inclusive cutoff",true,recentInstall(STORE,now-RECENT_INSTALL_WINDOW_MS,now));
        expect("older than window",false,recentInstall(STORE,now-RECENT_INSTALL_WINDOW_MS-1,now));
        expect("unknown zero install date",false,recentInstall(UNVERIFIED,0,now));
        expect("future install date",false,recentInstall(Origin.OTHER_INSTALLER,now+1,now));
        expect("system image install not listed as new app",false,recentInstall(SYSTEM,now,now));
        expect("first scan is not since last scan",false,installedSince(now-10,0,now));
        expect("previously unseen old app was not installed since latest scan",false,installedSince(now-20,now-10,now));
        expect("timestamp equal to previous scan doesn't prove a change",false,installedSince(now-20,now-20,now));
        expect("clock skew does not prove install since last scan",false,installedSince(now+10,now-20,now));
        expect("recent install with prior complete baseline",true,installedSince(now-5,now-10,now));
        expect("recent camera plus no source remains benign",NONE,signal(CAMERA|INTERNET,UNVERIFIED,0,false,true));
        expect("recent explicit file install plus camera is context only",FILE_INSTALL,signal(CAMERA|INTERNET,FILE,0,false,true));
        Signal audit=signal(ACCESS|INTERNET,FILE,0,false,true);
        expect("active access and file source needs review",CONTROL_FROM_OTHER_INSTALLER,audit);
        expect("classify file plus active access as suspicious",true,suspiciousInstall(FILE,audit));
        expect("multiple active controls on recent file install raises priority",RECENT_EXTERNAL_MULTIPLE_CONTROLS,signal(ACCESS|NOTIFY|INTERNET,FILE,0,false,true));
        expect("old same combination retains original review level",CONTROL_FROM_OTHER_INSTALLER,signal(ACCESS|NOTIFY|INTERNET,FILE,0,false,false));
        expect("recent store install is not escalated by accessibility and notifications",NONE,signal(ACCESS|NOTIFY|INTERNET,STORE,0,false,true));
        expect("recent missing-source app not escalated without independent risk",NONE,signal(ACCESS|NOTIFY|INTERNET,UNVERIFIED,0,false,true));
        expect("missing-source existing strong risk still shown",CONTROL_AND_PHONE_DATA,signal(ACCESS|SMS|INTERNET,UNVERIFIED,0,false,true));
        expect("missing source alone doesn't label a warning a suspicious installation",false,suspiciousInstall(UNVERIFIED,CONTROL_AND_PHONE_DATA));
        expect("file-origin declaration isn't an active control warning",false,suspiciousInstall(FILE,REDIRECTION_DECLARED));
        expect("default change only isn't suspicious installation",false,suspiciousInstall(FILE,DEFAULT_CHANGED));
        System.out.println("Risk rules: "+n+" passed");
    }
}

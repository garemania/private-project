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
        System.out.println("Risk rules: "+n+" passed");
    }
}

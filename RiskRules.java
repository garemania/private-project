package com.phoneshield.security;

final class RiskRules {
    static final int CAMERA=1, MIC=2, SMS=4, CALL=8, CONTACT=16, LOCATION=32,
        ACCESS=64, ADMIN=128, NOTIFY=256, REDIRECT=512, OVERLAY=1024, INSTALL=2048,
        INTERNET=4096, DIALER=8192, DEFAULT_SMS=16384;
    static final int PRIVATE=CAMERA|MIC|SMS|CALL|CONTACT|LOCATION;
    static final int CONTROL=ACCESS|ADMIN|NOTIFY|DIALER|DEFAULT_SMS;
    static final int NEW_SENSITIVE=PRIVATE|CONTROL;
    static int level(int flags, boolean unfamiliarSource, boolean noLauncher, int added, boolean roleChanged) {
        boolean data=(flags&(SMS|CALL|CONTACT|MIC|CAMERA|LOCATION))!=0;
        boolean net=(flags&INTERNET)!=0;
        boolean control=(flags&(ACCESS|ADMIN|NOTIFY))!=0;
        boolean capture=(flags&(SMS|CALL|NOTIFY))!=0;
        if(roleChanged || (unfamiliarSource && (flags&(DIALER|DEFAULT_SMS))!=0) || (unfamiliarSource && ((control && (net||data||noLauncher)) ||
            ((flags&REDIRECT)!=0 && (net||noLauncher)) || (noLauncher && data && net))) ||
            ((flags&ACCESS)!=0 && (flags&(ADMIN|NOTIFY))!=0 && net) ||
            ((added&CONTROL)!=0 && (unfamiliarSource||noLauncher||capture))) return 2;
        if ((added&(ACCESS|ADMIN|NOTIFY))!=0 || (unfamiliarSource && ((data&&net)||control||(flags&REDIRECT)!=0)) ||
            (noLauncher && (control||capture) && net) ||
            ((added&NEW_SENSITIVE)!=0 && (unfamiliarSource||noLauncher)) ||
            (control && (flags&(SMS|CALL))!=0 && net)) return 1;
        return 0;
    }
}

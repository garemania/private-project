package com.phoneshield.security;

final class RiskRules {
    static final int CAMERA=1, MIC=2, SMS=4, CALL=8, CONTACT=16, LOCATION=32,
        ACCESS=64, ADMIN=128, NOTIFY=256, REDIRECT=512, OVERLAY=1024, INSTALL=2048,
        INTERNET=4096, DIALER=8192, DEFAULT_SMS=16384;
    static final int PRIVATE=CAMERA|MIC|SMS|CALL|CONTACT|LOCATION;
    static final int CONTROL=ACCESS|ADMIN|NOTIFY|DIALER|DEFAULT_SMS;
    static final int NEW_SENSITIVE=PRIVATE|CONTROL;
    enum Origin { SYSTEM, STORE, UNVERIFIED, OTHER_INSTALLER }
    enum Signal {
        NONE(0,""), RECENT_PERMISSION(0,"이전 점검 이후 민감 권한 또는 역할이 추가됨"),
        OTHER_INSTALLER(0,"공식 스토어가 아닌 다른 설치 프로그램 기록"),
        REDIRECTION_DECLARED(0,"통화 전환 서비스를 선언했으나 사용 여부는 확인되지 않음"),
        DEFAULT_CHANGED(1,"기본 전화 또는 문자 앱이 이전 기준과 달라짐"),
        CONTROL_FROM_OTHER_INSTALLER(1,"다른 설치 프로그램을 통해 설치된 앱에 제어 또는 알림 접근이 활성화됨"),
        TWO_CONTROL_CHANNELS(1,"접근성 및 기기 관리 권한이 모두 활성화됨"),
        OTHER_INSTALLER_PHONE_DATA(1,"다른 설치 프로그램을 통해 설치된 앱에 통화/문자 권한과 인터넷 권한이 부여됨"),
        CONTROL_AND_PHONE_DATA(2,"활성 접근성 또는 기기 관리와 통화/문자 접근 및 인터넷 권한이 결합됨"),
        NOTIFICATION_AND_PHONE_DATA(2,"다른 설치 프로그램을 통해 설치된 앱에 알림 접근, 통화/문자 접근 및 인터넷 권한이 결합됨"),
        CHANGED_DEFAULT_AND_CONTROL(2,"변경된 기본 전화/문자 앱에 접근성, 기기 관리 또는 알림 접근이 활성화됨");
        final int level; final String reason;
        Signal(int level,String reason){this.level=level;this.reason=reason;}
    }
    static Origin origin(boolean system, boolean read, String installer){
        if(system)return Origin.SYSTEM;
        if(!read||installer==null||installer.trim().isEmpty())return Origin.UNVERIFIED;
        if("com.android.vending".equals(installer)||"com.sec.android.app.samsungapps".equals(installer))return Origin.STORE;
        return Origin.OTHER_INSTALLER;
    }
    static Signal signal(int f, Origin origin, int added, boolean roleChanged){
        boolean other=origin==Origin.OTHER_INSTALLER;
        boolean deviceControl=(f&(ACCESS|ADMIN))!=0;
        boolean notifications=(f&NOTIFY)!=0;
        boolean phoneData=(f&(SMS|CALL))!=0;
        boolean internet=(f&INTERNET)!=0;
        if(roleChanged&&(deviceControl||notifications))return Signal.CHANGED_DEFAULT_AND_CONTROL;
        if(deviceControl&&phoneData&&internet)return Signal.CONTROL_AND_PHONE_DATA;
        if(other&&notifications&&phoneData&&internet)return Signal.NOTIFICATION_AND_PHONE_DATA;
        if(roleChanged)return Signal.DEFAULT_CHANGED;
        if(other&&(deviceControl||notifications))return Signal.CONTROL_FROM_OTHER_INSTALLER;
        if((f&(ACCESS|ADMIN))==(ACCESS|ADMIN))return Signal.TWO_CONTROL_CHANNELS;
        if(other&&phoneData&&internet)return Signal.OTHER_INSTALLER_PHONE_DATA;
        if((added&NEW_SENSITIVE)!=0)return Signal.RECENT_PERMISSION;
        if((f&REDIRECT)!=0&&other)return Signal.REDIRECTION_DECLARED;
        if(other)return Signal.OTHER_INSTALLER;
        return Signal.NONE;
    }
}

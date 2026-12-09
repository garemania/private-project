package com.phoneshield.security;

final class RiskRules {
    static final int CAMERA=1, MIC=2, SMS=4, CALL=8, CONTACT=16, LOCATION=32,
        ACCESS=64, ADMIN=128, NOTIFY=256, REDIRECT=512, OVERLAY=1024, INSTALL=2048,
        INTERNET=4096, DIALER=8192, DEFAULT_SMS=16384;
    static final int PRIVATE=CAMERA|MIC|SMS|CALL|CONTACT|LOCATION;
    static final int CONTROL=ACCESS|ADMIN|NOTIFY|DIALER|DEFAULT_SMS;
    static final int NEW_SENSITIVE=PRIVATE|CONTROL;
    static final long RECENT_INSTALL_WINDOW_MS=7L*24*60*60*1000;
    enum Origin { SYSTEM, STORE, UNVERIFIED, OTHER_INSTALLER, FILE }
    enum Signal {
        NONE(0,""), RECENT_PERMISSION(0,"이전 점검 이후 민감 권한 또는 역할이 추가됨"),
        OTHER_INSTALLER(0,"다른 설치 프로그램의 기록이 확인됨"),
        FILE_INSTALL(0,"설치 기록에 파일 설치로 표시됨"),
        REDIRECTION_DECLARED(0,"통화 전환 서비스를 선언했으나 사용 여부는 확인되지 않음"),
        DEFAULT_CHANGED(1,"기본 전화 또는 문자 앱이 이전 기준과 달라짐"),
        CONTROL_FROM_OTHER_INSTALLER(1,"다른 설치 경로가 기록된 앱에 제어 또는 알림 접근이 활성화됨"),
        TWO_CONTROL_CHANNELS(1,"접근성 및 기기 관리 권한이 모두 활성화됨"),
        OTHER_INSTALLER_PHONE_DATA(1,"다른 설치 경로가 기록된 앱에 통화/문자 권한과 인터넷 권한이 부여됨"),
        CONTROL_AND_PHONE_DATA(2,"활성 접근성 또는 기기 관리와 통화/문자 접근 및 인터넷 권한이 결합됨"),
        NOTIFICATION_AND_PHONE_DATA(2,"다른 설치 경로가 기록된 앱에 알림 접근, 통화/문자 접근 및 인터넷 권한이 결합됨"),
        RECENT_EXTERNAL_MULTIPLE_CONTROLS(2,"최근 다른 경로로 설치된 기록과 활성 제어 기능 두 가지 이상이 함께 확인됨"),
        CHANGED_DEFAULT_AND_CONTROL(2,"변경된 기본 전화/문자 앱에 접근성, 기기 관리 또는 알림 접근이 활성화됨");
        final int level; final String reason;
        Signal(int level,String reason){this.level=level;this.reason=reason;}
    }
    static Origin origin(boolean system, boolean read, String installer){
        return origin(system,read,installer,false);
    }
    static Origin origin(boolean system, boolean read, String installer, boolean recordedFileSource){
        if(system)return Origin.SYSTEM;
        if(!read)return Origin.UNVERIFIED;
        if("com.android.vending".equals(installer)||"com.sec.android.app.samsungapps".equals(installer))return Origin.STORE;
        if(recordedFileSource)return Origin.FILE;
        if(installer==null||installer.trim().isEmpty())return Origin.UNVERIFIED;
        return Origin.OTHER_INSTALLER;
    }
    static boolean otherSource(Origin origin){return origin==Origin.OTHER_INSTALLER||origin==Origin.FILE;}
    static boolean recentInstall(Origin origin,long firstInstall,long now){
        return origin!=Origin.SYSTEM&&firstInstall>0&&firstInstall<=now&&now-firstInstall<=RECENT_INSTALL_WINDOW_MS;
    }
    static boolean installedSince(long firstInstall,long lastComplete,long now){
        return lastComplete>0&&lastComplete<now&&firstInstall>lastComplete&&firstInstall<=now;
    }
    static boolean suspiciousInstall(Origin origin,Signal signal){
        return otherSource(origin)&&signal.level>0&&signal!=Signal.DEFAULT_CHANGED;
    }
    static Signal signal(int f,Origin origin,int added,boolean roleChanged){
        return signal(f,origin,added,roleChanged,false);
    }
    static Signal signal(int f, Origin origin, int added, boolean roleChanged, boolean recent){
        boolean other=otherSource(origin);
        boolean deviceControl=(f&(ACCESS|ADMIN))!=0;
        boolean notifications=(f&NOTIFY)!=0;
        boolean phoneData=(f&(SMS|CALL))!=0;
        boolean internet=(f&INTERNET)!=0;
        if(roleChanged&&(deviceControl||notifications))return Signal.CHANGED_DEFAULT_AND_CONTROL;
        if(deviceControl&&phoneData&&internet)return Signal.CONTROL_AND_PHONE_DATA;
        if(other&&notifications&&phoneData&&internet)return Signal.NOTIFICATION_AND_PHONE_DATA;
        if(other&&recent&&Integer.bitCount(f&(ACCESS|ADMIN|NOTIFY))>=2)return Signal.RECENT_EXTERNAL_MULTIPLE_CONTROLS;
        if(roleChanged)return Signal.DEFAULT_CHANGED;
        if(other&&(deviceControl||notifications))return Signal.CONTROL_FROM_OTHER_INSTALLER;
        if((f&(ACCESS|ADMIN))==(ACCESS|ADMIN))return Signal.TWO_CONTROL_CHANNELS;
        if(other&&phoneData&&internet)return Signal.OTHER_INSTALLER_PHONE_DATA;
        if((added&NEW_SENSITIVE)!=0)return Signal.RECENT_PERMISSION;
        if((f&REDIRECT)!=0&&other)return Signal.REDIRECTION_DECLARED;
        if(origin==Origin.FILE)return Signal.FILE_INSTALL;
        if(other)return Signal.OTHER_INSTALLER;
        return Signal.NONE;
    }
}

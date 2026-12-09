package com.phoneshield.security;
import static com.phoneshield.security.RiskRules.*;
public class RiskRulesTest {
    static int n;
    static void test(String name, int expected, int f, boolean u, boolean h, int a, boolean r) {
        int actual=level(f,u,h,a,r); if(actual!=expected)throw new AssertionError(name+": "+actual); n++;
    }
    public static void main(String[] args){
        test("normal messenger",0,CAMERA|MIC|CONTACT|INTERNET,false,false,0,false);
        test("normal camera",0,CAMERA|MIC,false,false,0,false);
        test("store maps",0,LOCATION|INTERNET,false,false,0,false);
        test("legitimate accessibility",0,ACCESS|INTERNET,false,false,0,false);
        test("store wearable notification access",0,NOTIFY|INTERNET,false,false,0,false);
        test("unknown benign offline",0,0,true,false,0,false);
        test("hidden passive helper",0,INTERNET,false,true,0,false);
        test("sideload camera network",1,CAMERA|INTERNET,true,false,0,false);
        test("hidden data capture",2,SMS|INTERNET,true,true,0,false);
        test("remote control",2,ACCESS|INTERNET,true,false,0,false);
        test("notification theft",2,NOTIFY|INTERNET,true,false,0,false);
        test("redirect candidate",2,REDIRECT|INTERNET,true,false,0,false);
        test("changed dialer",2,DIALER,false,false,0,true);
        test("access and admin",2,ACCESS|ADMIN|INTERNET,false,false,0,false);
        test("new notification access on hidden app",2,NOTIFY|INTERNET,false,true,NOTIFY,false);
        test("ordinary new mic permission",0,MIC|INTERNET,false,false,MIC,false);
        test("new sensitive hidden",1,CAMERA,false,true,CAMERA,false);
        test("unknown default dialer at first scan",2,DIALER,true,false,0,false);
        test("new accessibility on store app",1,ACCESS|INTERNET,false,false,ACCESS,false);
        System.out.println("Risk rules: "+n+" passed");
    }
}

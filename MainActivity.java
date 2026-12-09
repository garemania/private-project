package com.phoneshield.security;

import android.Manifest;
import android.app.Activity;
import android.app.NotificationManager;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.text.InputType;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

public class MainActivity extends Activity {
    static final int NAVY=0xff101c30, NAVY_END=0xff183e44, GREEN=0xff07665e, BG=0xffeef3f7,
        INK=0xff132538, MUTED=0xff485d71, BORDER=0xffd8e3eb, PALE=0xffeef7f6,
        LIGHT=0xffd4e7ee, AQUA=0xffa8f1d9, AMBER=0xff864005, AMBER_BG=0xfffff4df,
        RED=0xff842830, RED_BG=0xffffeff0;
    LinearLayout root, results;
    TextView summary, monitorStatus, linkResult, lastScan, suspiciousCount, recentCount;
    Button scanButton, monitorButton;
    EditText url;
    boolean running=false;

    int dp(float n){return (int)(getResources().getDisplayMetrics().density*n+.5f);}
    GradientDrawable shape(int color,int radius){return shape(color,radius,0);}
    GradientDrawable shape(int color,int radius,int stroke){
        GradientDrawable g=new GradientDrawable();g.setColor(color);g.setCornerRadius(dp(radius));
        if(stroke!=0)g.setStroke(dp(1),stroke);
        return g;
    }
    TextView text(String s,int size,int color,boolean bold){
        TextView v=new TextView(this);v.setText(s);v.setTextSize(size);v.setTextColor(color);
        v.setLineSpacing(dp(2),1f);if(bold)v.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        return v;
    }
    TextView heading(String s,int size,int color){
        TextView v=text(s,size,color,true);if(Build.VERSION.SDK_INT>=28)v.setAccessibilityHeading(true);return v;
    }
    LinearLayout group(){LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.VERTICAL);return l;}
    LinearLayout row(){LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.HORIZONTAL);return l;}
    void pad(View v,int h,int vert){v.setPadding(dp(h),dp(vert),dp(h),dp(vert));}
    void add(LinearLayout parent,View v,int margin){
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.bottomMargin=dp(margin);parent.addView(v,p);
    }
    void weight(LinearLayout parent,View v,int gap){
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(0,-2,1);p.setMarginEnd(dp(gap));parent.addView(v,p);
    }
    void square(LinearLayout parent,View v,int side,int gap){
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(dp(side),dp(side));p.setMarginEnd(dp(gap));parent.addView(v,p);
    }
    LinearLayout surface(LinearLayout parent,int color,int margin){
        LinearLayout c=group();pad(c,16,15);c.setBackground(shape(color,18,BORDER));add(parent,c,margin);return c;
    }
    Button button(String s,int dark,Runnable cb){
        return styledButton(s,dark==0?PALE:dark,dark==0?GREEN:Color.WHITE,dark==0?BORDER:0,cb);
    }
    Button styledButton(String s,int fill,int ink,int stroke,Runnable cb){
        Button b=new Button(this);b.setAllCaps(false);b.setText(s);b.setTextSize(15);b.setTextColor(ink);
        b.setTypeface(Typeface.DEFAULT,Typeface.BOLD);b.setGravity(Gravity.CENTER);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x22709091),shape(fill,12,stroke),null));
        b.setStateListAnimator(null);b.setMinHeight(dp(48));pad(b,10,9);b.setOnClickListener(v->cb.run());return b;
    }
    void open(Intent i){
        try{startActivity(i);}catch(Exception e){Toast.makeText(this,"기기 설정에서 직접 확인하세요.",Toast.LENGTH_LONG).show();}
    }
    LinearLayout disclosure(LinearLayout parent,String title,String hint){
        LinearLayout box=surface(parent,Color.WHITE,10);
        LinearLayout contents=group();contents.setVisibility(View.GONE);
        Button toggle=styledButton(title+" 펼치기",PALE,INK,0,()->{});
        toggle.setGravity(Gravity.START|Gravity.CENTER_VERTICAL);
        toggle.setOnClickListener(v->{
            boolean expanded=contents.getVisibility()!=View.VISIBLE;
            contents.setVisibility(expanded?View.VISIBLE:View.GONE);
            toggle.setText(title+(expanded?" 접기":" 펼치기"));
        });
        add(box,toggle,7);add(box,text(hint,13,MUTED,false),7);add(box,contents,0);
        return contents;
    }
    TextView metric(LinearLayout metrics,String label,int gap){
        LinearLayout tile=group();pad(tile,12,9);tile.setBackground(shape(0xff244650,14,0xff49717a));
        TextView name=text(label,13,LIGHT,true);
        name.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);add(tile,name,3);
        TextView value=text("—",27,Color.WHITE,true);
        value.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_YES);
        value.setContentDescription(label+" · 아직 점검하지 않음");
        add(tile,value,0);weight(metrics,tile,gap);return value;
    }
    void metricValue(TextView view,String label,int n,boolean caution){
        view.setText(String.valueOf(n));view.setTextColor(caution?0xffffcf8c:Color.WHITE);
        view.setContentDescription(label+" "+n+"개");
    }
    void dashboard(){
        LinearLayout header=group();pad(header,17,16);
        GradientDrawable paint=new GradientDrawable(GradientDrawable.Orientation.TL_BR,new int[]{NAVY,NAVY_END});
        paint.setCornerRadius(dp(22));header.setBackground(paint);add(root,header,13);
        LinearLayout brand=row();brand.setGravity(Gravity.CENTER_VERTICAL);
        ImageView shield=new ImageView(this);shield.setImageResource(R.drawable.shield);pad(shield,7,7);
        shield.setScaleType(ImageView.ScaleType.FIT_CENTER);shield.setBackground(shape(0xffeefaf6,15));
        shield.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);square(brand,shield,48,11);
        LinearLayout identity=group();add(identity,text("PHONE SHIELD  /  1.2.2",11,AQUA,true),1);
        add(identity,heading("폰쉴드",25,Color.WHITE),0);weight(brand,identity,0);add(header,brand,11);
        summary=text("설치 앱과 보안 설정을 확인합니다.",14,LIGHT,false);
        summary.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);add(header,summary,10);
        LinearLayout metrics=row();suspiciousCount=metric(metrics,"의심 설치",8);recentCount=metric(metrics,"최근 설치",0);add(header,metrics,12);
        scanButton=styledButton("지금 전체 점검",AQUA,NAVY,0,this::scan);add(header,scanButton,6);
        lastScan=text("",12,LIGHT,false);add(header,lastScan,0);refreshLastScan();
    }
    @Override public void onCreate(Bundle state){
        super.onCreate(state);MonitorJob.channel(this);
        ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);scroll.setBackgroundColor(BG);
        root=group();pad(root,14,14);root.setFocusableInTouchMode(true);
        scroll.addView(root);setContentView(scroll);
        dashboard();
        results=group();add(root,results,2);
        LinearLayout toolsHeading=group();pad(toolsHeading,3,6);
        add(toolsHeading,heading("점검 도구",20,INK),0);add(root,toolsHeading,5);

        LinearLayout m=disclosure(root,"자동 점검","약 1시간 간격으로 확인하고 변경 사항을 알립니다.");
        monitorStatus=text("",14,MUTED,false);add(m,monitorStatus,7);
        monitorButton=button("자동 점검 시작",GREEN,this::toggleMonitor);add(m,monitorButton,7);
        add(m,text("절전 정책에 따라 점검이 늦어질 수 있어요. 실시간 설치 차단 기능은 아닙니다.",13,MUTED,false),0);

        LinearLayout link=disclosure(root,"스미싱 링크 확인","받은 링크를 열지 않고 주소 형식만 확인합니다.");
        url=new EditText(this);url.setSingleLine(true);url.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_URI);
        url.setHint("주소 입력: https://example.com");url.setTextSize(15);url.setMinHeight(dp(48));add(link,url,8);
        url.setText(getSharedPreferences(MonitorJob.PREF,0).getString("lastUrl",""));
        add(link,button("주소 형식 검사",GREEN,()->{
            String input=url.getText().toString();
            String result=TextUtils.join("\n\n",LinkCheck.check(input));linkResult.setText(result);
            getSharedPreferences(MonitorJob.PREF,0).edit().putString("lastUrl",input).putString("lastLinkResult",result).apply();
        }),8);
        linkResult=text(getSharedPreferences(MonitorJob.PREF,0).getString("lastLinkResult","외부 사이트에 접속하지 않습니다."),14,MUTED,false);
        linkResult.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);add(link,linkResult,8);
        add(link,button("저장된 링크 및 검사 결과 삭제",0,()->{
            getSharedPreferences(MonitorJob.PREF,0).edit().remove("lastUrl").remove("lastLinkResult").apply();
            url.setText("");linkResult.setText("외부 사이트에 접속하지 않습니다.");
        }),7);
        add(link,text("마지막 주소와 결과는 기기에만 저장돼요. 민감한 주소는 검사한 뒤 지우세요.",13,MUTED,false),0);

        LinearLayout shortcuts=disclosure(root,"보안 설정 바로가기","앱 설치 출처, 접근성, 알림 접근, 기본 앱 설정을 확인합니다.");
        add(shortcuts,button("기기 보안 설정",0,()->open(new Intent(Settings.ACTION_SECURITY_SETTINGS))),6);
        add(shortcuts,button("알 수 없는 앱 설치 설정",0,()->open(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES))),6);
        add(shortcuts,button("알림 접근 권한 설정",0,()->open(new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))),6);
        add(shortcuts,button("접근성 설정",0,()->open(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))),6);
        add(shortcuts,button("기본 전화·문자 앱 설정",0,()->open(new Intent(Scan.DEFAULTS))),0);

        add(root,text("설치 기록과 권한에서 확인할 항목을 찾습니다. 악성코드 확정, 차단 또는 치료 기능은 아닙니다.",13,MUTED,false),4);
        root.requestFocus();scan();refreshMonitor();
    }
    @Override protected void onResume(){super.onResume();if(monitorStatus!=null)refreshMonitor();}
    void refreshMonitor(){
        boolean on=MonitorJob.enabled(this);long last=getSharedPreferences(MonitorJob.PREF,0).getLong("lastBackground",0);
        boolean alerts=getSystemService(NotificationManager.class).areNotificationsEnabled();
        monitorStatus.setText((on?"예약 점검 켜짐":"예약 점검 꺼짐")+" · 알림 "+(alerts?"허용":"차단")+"\n최근 자동 점검: "+
            (last==0?"기록 없음":DateFormat.getDateTimeInstance().format(new Date(last))));
        monitorButton.setText(on?"자동 점검 중지":"자동 점검 시작");
    }
    void toggleMonitor(){
        if(MonitorJob.enabled(this)){MonitorJob.disable(this);refreshMonitor();return;}
        if(Build.VERSION.SDK_INT>=33&&checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED){
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},101);return;
        }
        startMonitor();
    }
    @Override public void onRequestPermissionsResult(int req,String[] p,int[] g){
        super.onRequestPermissionsResult(req,p,g);
        if(req==101){
            if(g.length>0&&g[0]==PackageManager.PERMISSION_GRANTED)startMonitor();
            else Toast.makeText(this,"알림 권한을 허용해야 자동 점검 알림을 받을 수 있습니다.",Toast.LENGTH_LONG).show();
        }
    }
    void startMonitor(){
        if(!MonitorJob.enable(this))Toast.makeText(this,"예약 점검 등록 실패",Toast.LENGTH_LONG).show();
        refreshMonitor();
    }
    void scan(){
        if(running)return;running=true;scanButton.setEnabled(false);scanButton.setAlpha(.75f);
        scanButton.setText("점검 중…");summary.setText("설치 기록과 권한을 확인하고 있어요.");
        new Thread(()->{
            Scan.Result r;
            try{r=Scan.run(this);}
            catch(RuntimeException e){
                runOnUiThread(()->{if(!isFinishing()&&!isDestroyed()){
                    scanFinished();summary.setText("점검을 마치지 못했습니다. 다시 시도해 주세요.");
                }});
                return;
            }
            runOnUiThread(()->{if(isFinishing()||isDestroyed())return;scanFinished();render(r);});
        },"phoneshield-scan").start();
    }
    void scanFinished(){running=false;scanButton.setEnabled(true);scanButton.setAlpha(1f);scanButton.setText("지금 전체 점검");}
    void refreshLastScan(){
        long last=getSharedPreferences(MonitorJob.PREF,0).getLong("lastManual",0);
        boolean incomplete=getSharedPreferences(MonitorJob.PREF,0).getBoolean("lastManualIncomplete",false);
        lastScan.setText(last==0?"이전 점검 기록 없음":"최근 점검 "+DateFormat.getDateTimeInstance().format(new Date(last))+
            (incomplete?" · 일부 확인 불가":""));
    }
    int findingGroup(Scan.Finding f){
        if(f.title.startsWith("의심 설치 · "))return 0;
        if(f.title.startsWith("우선 점검")||f.title.startsWith("추가 확인"))return 1;
        if(f.title.startsWith("최근 설치 · "))return 2;
        return f.warning?3:4;
    }
    void appIcon(LinearLayout titleRow,String packageName){
        if(packageName==null||packageName.isEmpty())return;
        try{
            ImageView icon=new ImageView(this);icon.setImageDrawable(getPackageManager().getApplicationIcon(packageName));
            icon.setScaleType(ImageView.ScaleType.FIT_CENTER);pad(icon,3,3);icon.setBackground(shape(BG,10));
            icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);square(titleRow,icon,35,8);
        }catch(PackageManager.NameNotFoundException|RuntimeException ignored){}
    }
    void findingCard(LinearLayout parent,Scan.Finding f,int category){
        boolean high=f.severity>=2;
        int tone=high?RED:f.warning?AMBER:INK;
        int fill=high?RED_BG:f.warning?AMBER_BG:Color.WHITE;
        LinearLayout item=surface(parent,fill,8);
        LinearLayout titleRow=row();titleRow.setGravity(Gravity.CENTER_VERTICAL);
        appIcon(titleRow,f.packageName);
        String title=f.title.replaceFirst("^(의심 설치|최근 설치|우선 점검|추가 확인|앱 참고) · ","");
        String tag=f.warning&&category<=1?(high?"우선 점검":"추가 확인"):null;
        LinearLayout line=group();if(tag!=null)add(line,text(tag,12,tone,true),2);add(line,heading(title,17,tone),0);
        weight(titleRow,line,0);add(item,titleRow,6);
        add(item,text(f.detail,14,MUTED,false),f.action==null?0:8);
        if(f.action!=null)add(item,button(f.packageName!=null?"앱 정보 열기":"관련 설정 열기",0,()->open(f.action)),0);
    }
    void section(LinearLayout parent,String title,String hint){
        LinearLayout label=group();pad(label,3,5);
        add(label,heading(title,21,INK),3);if(hint!=null)add(label,text(hint,13,MUTED,false),0);
        add(parent,label,5);
    }
    void render(Scan.Result r){
        getSharedPreferences(MonitorJob.PREF,0).edit().putLong("lastManual",System.currentTimeMillis())
            .putInt("lastManualWarnings",r.warnings()).putBoolean("lastManualIncomplete",r.incomplete).apply();
        refreshLastScan();
        summary.setText(r.apps+"개 앱 점검 · 앱 경고 "+(r.high+r.review)+"개"+(r.incomplete?" · 일부 확인 불가":""));
        metricValue(suspiciousCount,"의심 설치",r.suspiciousInstalls,r.suspiciousInstalls>0);
        metricValue(recentCount,"최근 설치",r.recent,false);
        results.removeAllViews();
        List<List<Scan.Finding>> groups=new ArrayList<>();
        for(int i=0;i<5;i++)groups.add(new ArrayList<>());
        for(Scan.Finding f:r.findings)groups.get(findingGroup(f)).add(f);
        for(int i=0;i<3;i++)groups.get(i).sort((a,b)->{
            int severity=Integer.compare(b.severity,a.severity);
            return severity!=0?severity:Long.compare(b.installedAt,a.installedAt);
        });

        section(results,"의심 설치","설치 기록과 권한을 함께 보고 확인이 필요한 앱을 먼저 보여드려요.");
        if(groups.get(0).isEmpty()){
            LinearLayout empty=surface(results,PALE,8);
            add(empty,text(r.incomplete?"확인한 범위에서 의심 설치 신호 없음":"의심 설치 신호 없음",16,GREEN,true),3);
            add(empty,text(r.incomplete?"일부 앱 또는 설정은 확인하지 못했습니다.":"확인 가능한 기록과 권한을 기준으로 한 결과입니다.",13,MUTED,false),0);
        }else for(Scan.Finding f:groups.get(0))findingCard(results,f,0);

        if(!groups.get(1).isEmpty()){
            section(results,"다른 앱 경고","최근 설치 여부와 별개로 권한이나 기본 앱 변경을 확인하세요.");
            for(Scan.Finding f:groups.get(1))findingCard(results,f,1);
        }
        section(results,"최근 설치","최근 7일 기준이에요. 경고가 붙은 앱은 위에 표시합니다.");
        if(groups.get(2).isEmpty()){
            LinearLayout empty=surface(results,Color.WHITE,8);
            add(empty,text("별도로 표시할 최근 설치 앱이 없어요.",14,MUTED,false),0);
        }else for(Scan.Finding f:groups.get(2))findingCard(results,f,2);

        if(!groups.get(3).isEmpty()){
            LinearLayout setup=disclosure(results,"기기 설정 확인 "+r.settingsWarnings()+"개","앱 위험과 별개인 기기의 설정 항목입니다.");
            for(Scan.Finding f:groups.get(3))findingCard(setup,f,3);
        }
        if(!groups.get(4).isEmpty()){
            LinearLayout context=disclosure(results,"참고 정보","설치 출처, 권한 변화 및 확인 가능한 점검 범위를 봅니다.");
            for(Scan.Finding f:groups.get(4))findingCard(context,f,4);
        }
    }
}

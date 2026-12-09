package com.phoneshield.security;
import android.Manifest;
import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.*;
import android.provider.Settings;
import android.view.*;
import android.widget.*;
import java.text.DateFormat;
import java.util.Date;

public class MainActivity extends Activity {
    static final int NAVY=0xff101c30, GREEN=0xff087f72, BG=0xfff1f5f9, INK=0xff18283e, MUTED=0xff53657a, AMBER=0xff97520c;
    LinearLayout root, results; TextView summary, monitorStatus, linkResult, lastScan; Button scanButton, monitorButton; EditText url;
    boolean running=false;
    int dp(float n){return (int)(getResources().getDisplayMetrics().density*n+.5f);}
    GradientDrawable bg(int color,int radius){GradientDrawable g=new GradientDrawable();g.setColor(color);g.setCornerRadius(dp(radius));return g;}
    TextView text(String s,int size,int color,boolean bold){TextView v=new TextView(this);v.setText(s);v.setTextSize(size);v.setTextColor(color);v.setLineSpacing(dp(3),1f);if(bold)v.setTypeface(Typeface.DEFAULT,Typeface.BOLD);return v;}
    LinearLayout group(){LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.VERTICAL);return l;}
    void add(LinearLayout parent,View v,int margin){LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.bottomMargin=dp(margin);parent.addView(v,p);}
    LinearLayout card(){LinearLayout c=group();c.setPadding(dp(16),dp(16),dp(16),dp(16));c.setBackground(bg(Color.WHITE,16));add(root,c,12);return c;}
    Button button(String s,int color,Runnable cb){Button b=new Button(this);b.setAllCaps(false);b.setText(s);b.setTextSize(15);b.setTextColor(Color.WHITE);b.setBackground(bg(color,10));b.setMinHeight(dp(48));b.setPadding(dp(12),dp(9),dp(12),dp(9));b.setOnClickListener(v->cb.run());return b;}
    void open(Intent i){try{startActivity(i);}catch(Exception e){Toast.makeText(this,"기기 설정에서 직접 확인하세요.",Toast.LENGTH_LONG).show();}}
    @Override public void onCreate(Bundle state){super.onCreate(state);MonitorJob.channel(this);
        ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);scroll.setBackgroundColor(BG);
        root=group();root.setPadding(dp(16),dp(16),dp(16),dp(20));scroll.addView(root);setContentView(scroll);
        LinearLayout header=group();header.setPadding(dp(20),dp(22),dp(20),dp(20));header.setBackground(bg(NAVY,18));add(root,header,12);
        add(header,text("PHONE SHIELD  /  1.2.1",12,0xff8ce4d2,true),9);add(header,text("폰쉴드",32,Color.WHITE,true),4);add(header,text("스마트폰 보안 점검센터",16,0xffd7e4f2,false),15);
        summary=text("검사 준비 중",19,Color.WHITE,true);add(header,summary,9);lastScan=text("",12,0xffd7e4f2,false);add(header,lastScan,12);refreshLastScan();scanButton=button("지금 전체 점검",GREEN,this::scan);add(header,scanButton,0);
        LinearLayout m=card();add(m,text("자동 점검",20,INK,true),7);monitorStatus=text("",14,MUTED,false);add(m,monitorStatus,9);
        monitorButton=button("자동 점검 시작",GREEN,this::toggleMonitor);add(m,monitorButton,7);add(m,text("약 1시간 간격의 예약 검사입니다. OS 절전 정책에 따라 지연될 수 있습니다. 실시간 차단 기능은 아닙니다.",12,MUTED,false),0);
        LinearLayout link=card();add(link,text("스미싱 링크 확인",20,INK,true),6);add(link,text("문자나 메신저에서 받은 링크를 열지 말고 붙여넣으세요.",14,MUTED,false),8);
        url=new EditText(this);url.setSingleLine(true);url.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_VARIATION_URI);url.setHint("https://example.com");url.setTextSize(15);add(link,url,8);
        url.setText(getSharedPreferences(MonitorJob.PREF,0).getString("lastUrl",""));
        add(link,button("주소 형식 검사",NAVY,()->{String input=url.getText().toString();String result=android.text.TextUtils.join("\n\n",LinkCheck.check(input));linkResult.setText(result);getSharedPreferences(MonitorJob.PREF,0).edit().putString("lastUrl",input).putString("lastLinkResult",result).apply();}),8);
        linkResult=text(getSharedPreferences(MonitorJob.PREF,0).getString("lastLinkResult","외부 사이트에 접속하지 않습니다."),14,MUTED,false);add(link,linkResult,8);
        add(link,button("저장된 링크 및 검사 결과 삭제",NAVY,()->{getSharedPreferences(MonitorJob.PREF,0).edit().remove("lastUrl").remove("lastLinkResult").apply();url.setText("");linkResult.setText("외부 사이트에 접속하지 않습니다.");}),7);
        add(link,text("마지막으로 검사한 주소와 결과만 기기에 저장합니다. 인증 링크 등 민감한 주소는 저장하지 않도록 검사 후 삭제하세요.",12,MUTED,false),0);
        LinearLayout shortcuts=card();add(shortcuts,text("보안 설정 바로가기",20,INK,true),10);
        add(shortcuts,button("기기 보안 설정",NAVY,()->open(new Intent(Settings.ACTION_SECURITY_SETTINGS))),8);
        add(shortcuts,button("알 수 없는 앱 설치 설정",NAVY,()->open(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES))),8);
        add(shortcuts,button("알림 접근 권한 설정",NAVY,()->open(new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))),8);
        add(shortcuts,button("접근성 설정",NAVY,()->open(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))),8);
        add(shortcuts,button("기본 전화·문자 앱 설정",NAVY,()->open(new Intent(Scan.DEFAULTS))),0);
        results=group();add(root,results,0);
        add(root,text("이 앱은 기기 내 설정·설치 앱의 경고 신호만 확인합니다. 악성코드 판정, 네트워크 차단, 감염 치료는 수행하지 않습니다. 인터넷·SMS·카메라·마이크 접근 권한을 요청하지 않습니다.",12,MUTED,false),0);
        scan();refreshMonitor();
    }
    @Override protected void onResume(){super.onResume();if(monitorStatus!=null)refreshMonitor();}
    void refreshMonitor(){boolean on=MonitorJob.enabled(this);long last=getSharedPreferences(MonitorJob.PREF,0).getLong("lastBackground",0);
        boolean alerts=getSystemService(NotificationManager.class).areNotificationsEnabled();monitorStatus.setText((on?"예약 점검 활성화":"예약 점검 꺼짐")+" · 알림 "+(alerts?"허용":"차단")+"\n최근 자동 점검: "+(last==0?"기록 없음":DateFormat.getDateTimeInstance().format(new Date(last))));monitorButton.setText(on?"자동 점검 중지":"자동 점검 시작");}
    void toggleMonitor(){if(MonitorJob.enabled(this)){MonitorJob.disable(this);refreshMonitor();return;}
        if(Build.VERSION.SDK_INT>=33&&checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED){requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},101);return;}startMonitor();}
    @Override public void onRequestPermissionsResult(int req,String[] p,int[] g){super.onRequestPermissionsResult(req,p,g);if(req==101){if(g.length>0&&g[0]==PackageManager.PERMISSION_GRANTED)startMonitor();else Toast.makeText(this,"알림 권한을 허용해야 자동 점검 알림을 받을 수 있습니다.",Toast.LENGTH_LONG).show();}}
    void startMonitor(){if(!MonitorJob.enable(this))Toast.makeText(this,"예약 점검 등록 실패",Toast.LENGTH_LONG).show();refreshMonitor();}
    void scan(){if(running)return;running=true;scanButton.setEnabled(false);summary.setText("기기 보안 점검 중…");new Thread(()->{
        Scan.Result r=Scan.run(this);runOnUiThread(()->{if(isFinishing()||isDestroyed())return;running=false;scanButton.setEnabled(true);render(r);});}).start();}
    void refreshLastScan(){long last=getSharedPreferences(MonitorJob.PREF,0).getLong("lastManual",0);int count=getSharedPreferences(MonitorJob.PREF,0).getInt("lastManualWarnings",0);boolean incomplete=getSharedPreferences(MonitorJob.PREF,0).getBoolean("lastManualIncomplete",false);lastScan.setText(last==0?"이전 수동 점검 기록 없음":"최근 수동 점검: "+DateFormat.getDateTimeInstance().format(new Date(last))+" · 확인 필요 "+count+"개"+(incomplete?" · 일부 미완료":""));}
    int findingGroup(Scan.Finding f){return f.title.startsWith("우선 점검")?0:f.title.startsWith("추가 확인")?1:f.warning?2:3;}
    void render(Scan.Result r){
        getSharedPreferences(MonitorJob.PREF,0).edit().putLong("lastManual",System.currentTimeMillis())
            .putInt("lastManualWarnings",r.warnings()).putBoolean("lastManualIncomplete",r.incomplete).apply();
        refreshLastScan();
        summary.setText("앱 경고 "+(r.high+r.review)+"개 (우선 "+r.high+" · 추가 "+r.review+")"
            +"\n기기 설정 확인 "+r.settingsWarnings()+"개 · 앱 참고 "+r.info+"개"
            +"\n앱 "+r.apps+"개 점검"+(r.incomplete?" · 일부 확인 불가":""));
        results.removeAllViews();
        r.findings.sort(java.util.Comparator.comparingInt(this::findingGroup));
        String[] sections={"우선 점검 앱","추가 확인 앱","기기 설정 확인","참고 정보"};
        int group=-1;
        for(Scan.Finding f:r.findings){
            int next=findingGroup(f);
            if(next!=group){group=next;add(results,text(sections[group],21,INK,true),10);}
            LinearLayout c=group();c.setPadding(dp(15),dp(13),dp(15),dp(13));c.setBackground(bg(Color.WHITE,12));add(results,c,8);
            String title=f.title.replaceFirst("^(우선 점검|추가 확인|앱 참고) · ","");
            add(c,text(title,15,f.warning?AMBER:INK,true),5);
            add(c,text(f.detail,13,MUTED,false),f.action==null?0:7);
            if(f.action!=null)add(c,button("관련 설정 열기",NAVY,()->open(f.action)),0);
        }
    }
}

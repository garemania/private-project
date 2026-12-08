package com.phoneshield.security;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class LinkCheck {
    public static List<String> check(String input) {
        List<String> out = new ArrayList<>();
        String s = input == null ? "" : input.trim();
        if (s.isEmpty()) { out.add("링크를 입력하세요."); return out; }
        try {
            URI u = new URI(s);
            String scheme = u.getScheme();
            if (scheme == null || !(scheme.equalsIgnoreCase("https") || scheme.equalsIgnoreCase("http"))) {
                out.add("HTTP/HTTPS 웹 주소가 아닙니다. 열지 말고 확인하세요."); return out;
            }
            String host = u.getHost();
            if (host == null || host.isEmpty()) { out.add("호스트를 확인할 수 없는 주소입니다."); return out; }
            host = host.toLowerCase(Locale.ROOT);
            if (scheme.equalsIgnoreCase("http")) out.add("암호화되지 않은 HTTP 연결입니다.");
            if (u.getUserInfo() != null) out.add("사용자 정보(@)가 포함된 주소입니다. 실제 접속 대상에 주의하세요.");
            if (host.matches("[0-9.]+") || host.contains(":")) out.add("도메인 대신 IP 주소를 사용합니다.");
            if (host.contains("xn--")) out.add("국제화 도메인(Punycode)입니다. 유사 문자 여부를 확인하세요.");
            if (host.matches("(bit\\.ly|tinyurl\\.com|t\\.co|is\\.gd|cutt\\.ly|han\\.gl)\\.?")) out.add("단축 URL입니다. 최종 목적지가 확인되지 않습니다.");
            if (u.getPort() != -1 && u.getPort() != 80 && u.getPort() != 443) out.add("일반적이지 않은 포트 번호를 사용합니다.");
            String path = u.getPath();
            if (path != null && path.toLowerCase(Locale.ROOT).endsWith(".apk")) out.add("APK 설치 파일 링크입니다. 출처를 확인하세요.");
            if (s.length() > 250) out.add("긴 주소입니다. 실제 목적지와 매개변수를 확인하세요.");
            if (out.isEmpty()) out.add("형식상 경고 신호 없음. 실제 사이트의 안전성은 확인하지 않았습니다.");
        } catch (Exception e) { out.add("정상적인 웹 주소 형식이 아닙니다."); }
        return out;
    }
}

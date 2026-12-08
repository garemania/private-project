import com.phoneshield.security.LinkCheck;
public class LinkCheckTest {
  static void expect(String input,String marker){if(LinkCheck.check(input).stream().noneMatch(s->s.contains(marker)))throw new AssertionError(input+": "+LinkCheck.check(input));}
  public static void main(String[] args){
    expect("https://example.com","형식상 경고 신호 없음");
    expect("http://example.com","HTTP 연결");
    expect("https://example.com@evil.test","사용자 정보");
    expect("https://192.0.2.1/","IP 주소");
    expect("https://xn--e1afmkfd.test/","Punycode");
    expect("https://bit.ly/abc","단축 URL");
    expect("https://example.com/install.apk","APK 설치");
    expect("https://example.com:8888/","포트 번호");
    expect("javascript:alert(1)","HTTP/HTTPS");
    expect("", "링크를 입력");
    expect("https://", "정상적인 웹 주소");
    System.out.println("PASS: 11 URL rule tests");
  }
}

package clientguard;
/** Header layouts: the known socket fingerprint (direct + proxy), look-alikes, Java, others. */
public class ClassifyTest {
  static int fails;
  static void check(String name, String req, ClientGuard.HttpKind want) {
    ClientGuard.HttpKind got = ClientGuard.classify(req);
    System.out.println((got == want ? "ok   " : "FAIL ") + name + " -> " + got);
    if (got != want) fails++;
  }
  public static void main(String[] a) {
    String n = "\r\n";
    String mc = "X-Minecraft-Username: P" + n + "X-Minecraft-UUID: 0" + n + "X-Minecraft-Version: 26.2" + n
      + "X-Minecraft-Version-ID: 26.2" + n + "X-Minecraft-Pack-Format: 88.0" + n + "User-Agent: Minecraft Java/26.2" + n;
    String get = "GET /cg/x.zip HTTP/1.1" + n, host = "Host: 1.2.3.4:25569" + n;
    check("socket fingerprint", get + host + mc + "Connection: keep-alive" + n + "Accept: */*" + n + n, ClientGuard.HttpKind.SOCKET_EXACT);
    check("socket fingerprint via proxy", "GET http://1.2.3.4:25569/cg/x.zip HTTP/1.1" + n + host + mc + "Proxy-Authorization: Basic eA==" + n + "Proxy-Connection: keep-alive" + n + "Accept: */*" + n + n, ClientGuard.HttpKind.SOCKET_EXACT);
    check("look-alike + Accept-Encoding", get + host + mc + "Accept-Encoding: gzip" + n + "Connection: keep-alive" + n + "Accept: */*" + n + n, ClientGuard.HttpKind.SOCKET_LIKE);
    check("look-alike, no game headers", get + host + "User-Agent: Java" + n + "Connection: keep-alive" + n + "Accept: */*" + n + n, ClientGuard.HttpKind.SOCKET_LIKE);
    check("look-alike, duplicate header", get + host + mc + "User-Agent: x" + n + "Connection: keep-alive" + n + "Accept: */*" + n + n, ClientGuard.HttpKind.SOCKET_LIKE);
    check("look-alike, proxy line w/o proxy", get + host + mc + "Proxy-Connection: keep-alive" + n + "Accept: */*" + n + n, ClientGuard.HttpKind.SOCKET_LIKE);
    check("Java 25", get + mc + host + "Accept: */*" + n + "Connection: keep-alive" + n + n, ClientGuard.HttpKind.JAVA);
    check("Java 21 accept", get + mc + host + "Accept: text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2" + n + "Connection: keep-alive" + n + n, ClientGuard.HttpKind.JAVA);
    check("Java via proxy", "GET http://1.2.3.4:25569/cg/x.zip HTTP/1.1" + n + mc + host + "Accept: */*" + n + "Proxy-Connection: keep-alive" + n + n, ClientGuard.HttpKind.PROXIED);
    check("OkHttp", get + host + "Connection: Keep-Alive" + n + "Accept-Encoding: gzip" + n + "User-Agent: okhttp/4" + n + n, ClientGuard.HttpKind.OTHER);
    check("curl", get + host + "User-Agent: curl/8" + n + "Accept: */*" + n + n, ClientGuard.HttpKind.OTHER);
    System.out.println(fails == 0 ? "ALL PASS" : fails + " FAILED");
  }
}

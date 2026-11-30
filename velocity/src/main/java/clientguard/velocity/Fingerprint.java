package clientguard.velocity;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** Download fingerprint and pack helpers. classify() is the same rule as the Paper plugin's ClientGuard.classify. */
final class Fingerprint {
    private Fingerprint() { }

    enum Kind { SOCKET_EXACT, SOCKET_LIKE, JAVA, PROXIED, OTHER }

    private static final String CRLF = "\r\n";
    private static final Set<String> GAME_HEADERS = Set.of("x-minecraft-username", "x-minecraft-uuid", "x-minecraft-version",
            "x-minecraft-version-id", "x-minecraft-pack-format", "user-agent");

    static Kind classify(String req) {
        String[] l = req.strip().split(CRLF);
        if (l.length < 4) return Kind.OTHER;
        String last = l[l.length - 1], second = l[l.length - 2], third = l[l.length - 3];
        if (l[1].startsWith("Host: ") && last.equals("Accept: */*")
                && (second.equals("Connection: keep-alive") || second.equals("Proxy-Connection: keep-alive"))) {
            boolean proxied = second.startsWith("Proxy-");
            if (proxied != l[0].matches("GET https?://\\S+ HTTP/1\\.1")) return Kind.SOCKET_LIKE;
            if (!proxied && !l[0].matches("GET /\\S* HTTP/1\\.1")) return Kind.SOCKET_LIKE;
            Set<String> names = new HashSet<>();
            for (int i = 2; i < l.length - 2; i++) {
                int c = l[i].indexOf(": ");
                if (c <= 0) return Kind.SOCKET_LIKE;
                String n = l[i].substring(0, c);
                if (proxied && n.equals("Proxy-Authorization") && i == l.length - 3) continue;
                if (!GAME_HEADERS.contains(n.toLowerCase(Locale.ROOT)) || !names.add(n.toLowerCase(Locale.ROOT))) return Kind.SOCKET_LIKE;
            }
            if (!names.contains("user-agent") || !names.contains("x-minecraft-username")) return Kind.SOCKET_LIKE;
            return Kind.SOCKET_EXACT;
        }
        if (l[0].matches("GET https?://.*")) return Kind.PROXIED;
        if (third.startsWith("Host: ") && second.startsWith("Accept: ") && last.equals("Connection: keep-alive"))
            return Kind.JAVA;
        return Kind.OTHER;
    }

    static String text(Kind k) {
        return switch (k) {
            case JAVA -> "downloaded (vanilla Java HTTP)";
            case SOCKET_EXACT -> "downloaded (known cheat-client fingerprint)";
            case SOCKET_LIKE -> "downloaded (hand-written HTTP)";
            case PROXIED -> "downloaded (through an HTTP proxy)";
            case OTHER -> "downloaded (other HTTP client)";
        };
    }

    /** A tiny empty pack, unique per check. */
    static byte[] probePack(String token) throws Exception {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(bo)) {
            z.putNextEntry(new ZipEntry("pack.mcmeta"));
            z.write(("{\"pack\":{\"description\":\"check " + token + "\",\"min_format\":1,\"max_format\":9999,\"pack_format\":80}}")
                    .getBytes(StandardCharsets.UTF_8));
            z.closeEntry();
        }
        return bo.toByteArray();
    }

    /** Offset of the zip end record's comment-length field; the per-player copy replaces everything after it. */
    static int cut(byte[] b) {
        for (int i = b.length - 22; i >= Math.max(0, b.length - 65557); i--)
            if (b[i] == 0x50 && b[i + 1] == 0x4b && b[i + 2] == 0x05 && b[i + 3] == 0x06) return i + 20;
        throw new IllegalArgumentException("not a zip file");
    }

    static byte[] tail(String token) {
        byte[] c = ("ClientGuard " + token).getBytes(StandardCharsets.US_ASCII);
        byte[] t = new byte[2 + c.length];
        t[0] = (byte) c.length; t[1] = (byte) (c.length >> 8);
        System.arraycopy(c, 0, t, 2, c.length);
        return t;
    }

    static byte[] sha1(byte[]... parts) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        for (byte[] p : parts) md.update(p);
        return md.digest();
    }
}

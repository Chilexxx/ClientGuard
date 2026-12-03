package clientguard;

import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelOutboundHandlerAdapter;
import io.netty.channel.ChannelPromise;
import org.bukkit.Bukkit;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Checks the download of the server's OWN resource pack(s), with no extra prompt.
 * Every outgoing "resource pack push" is rewritten to point at ClientGuard, which serves the very same pack with a
 * per-player marker in the zip comment (so its SHA-1 differs per player and the client downloads it fresh), and
 * records the raw HTTP request, the same fingerprint the probe pack gives.
 */
final class ServerPacks {
    /** One original pack, with the SHA-1 state of everything before the zip comment (cheap per-player hashes). */
    record Pack(String url, byte[] bytes, int cut, MessageDigest prefix) { }

    /** One player's copy of one pack. */
    static final class Hit {
        final UUID player; final String url, token; final byte[] tail; final String sha1;
        volatile String request, from; volatile long at; volatile boolean applied;
        Hit(UUID player, String url, String token, byte[] tail, String sha1) {
            this.player = player; this.url = url; this.token = token; this.tail = tail; this.sha1 = sha1;
        }
    }

    private final ClientGuard pl;
    private final Map<String, Pack> packs = new ConcurrentHashMap<>();
    private final Set<String> fetching = ConcurrentHashMap.newKeySet();
    final Map<String, Hit> byToken = new ConcurrentHashMap<>();
    final Map<UUID, Hit> lastHit = new ConcurrentHashMap<>();
    private final byte[] secret;

    ServerPacks(ClientGuard pl) {
        this.pl = pl;
        String s = pl.data.getString("wrap-secret");
        if (s == null) {
            byte[] r = new byte[16];
            new SecureRandom().nextBytes(r);
            s = HexFormat.of().formatHex(r);
            pl.data.set("wrap-secret", s);
        }
        secret = s.getBytes(StandardCharsets.UTF_8);
    }

    boolean on() { return pl.getConfig().getBoolean("pack.wrap-server-packs", false); }

    /** Fetch server.properties' pack now, so it is ready before the first player joins. */
    void prefetch() {
        String u = Bukkit.getServer().getResourcePack();
        if (on() && u != null && !u.isBlank()) fetch(u);
    }

    private void fetch(String url) {
        if (packs.containsKey(url) || !fetching.add(url)) return;
        Thread t = new Thread(() -> {
            try {
                long max = pl.getConfig().getLong("pack.wrap-max-mb", 250) * 1024 * 1024;
                HttpClient c = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL)
                        .connectTimeout(Duration.ofSeconds(15)).build();
                HttpResponse<InputStream> r = c.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofMinutes(5))
                        .header("User-Agent", "ClientGuard").build(), HttpResponse.BodyHandlers.ofInputStream());
                if (r.statusCode() != 200) throw new IllegalStateException("HTTP " + r.statusCode());
                ByteArrayOutputStream bo = new ByteArrayOutputStream();
                try (InputStream in = r.body()) {
                    byte[] buf = new byte[65536];
                    for (int n; (n = in.read(buf)) > 0; ) {
                        bo.write(buf, 0, n);
                        if (bo.size() > max) throw new IllegalStateException("bigger than pack.wrap-max-mb");
                    }
                }
                Pack p = build(url, bo.toByteArray());
                packs.put(url, p);
                pl.getLogger().info("Server pack ready for download checks (" + (p.bytes().length / 1024) + " KB): " + url);
            } catch (Exception e) {
                pl.getLogger().warning("Cannot fetch the server pack " + url + " - its downloads are not checked: " + e.getMessage());
            } finally {
                fetching.remove(url);
            }
        }, "ClientGuard-pack-fetch");
        t.setDaemon(true);
        t.start();
    }

    /** Finds the zip's end record; cut = offset of its comment-length field. */
    static Pack build(String url, byte[] b) throws Exception {
        int eocd = -1;
        for (int i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) {
            if (b[i] == 0x50 && b[i + 1] == 0x4b && b[i + 2] == 0x05 && b[i + 3] == 0x06) { eocd = i; break; }
        }
        if (eocd < 0) throw new IllegalStateException("not a zip file");
        int cut = eocd + 20;
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        md.update(b, 0, cut);
        return new Pack(url, b, cut, md);
    }

    /** The bytes after Pack.cut for one player: comment length + "ClientGuard <token>". */
    static byte[] tail(String token) {
        byte[] c = ("ClientGuard " + token).getBytes(StandardCharsets.US_ASCII);
        byte[] t = new byte[2 + c.length];
        t[0] = (byte) c.length; t[1] = (byte) (c.length >> 8);
        System.arraycopy(c, 0, t, 2, c.length);
        return t;
    }

    /** Same token (same zip, same hash: the client's cache holds) for one player and pack within one refresh window. */
    private String token(UUID player, String url) throws Exception {
        long hours = Math.max(1, pl.getConfig().getLong("pack.wrap-refresh-hours", 24));
        long window = System.currentTimeMillis() / (hours * 3_600_000L);
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(secret);
        md.update((player + "|" + url + "|" + window).getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(md.digest()).substring(0, 20);
    }

    // ------------------------------------------------------------ the outgoing packet
    private volatile Constructor<?> ctor;
    private volatile Method mId, mUrl, mHash, mRequired, mPrompt;

    /** Outbound handler added to every game connection. */
    final class Rewriter extends ChannelOutboundHandlerAdapter {
        @Override public void write(ChannelHandlerContext ctx, Object msg, ChannelPromise promise) throws Exception {
            if (msg != null && msg.getClass().getSimpleName().equals("ClientboundResourcePackPushPacket")) {
                try { msg = rewrite(ctx.channel(), msg); }
                catch (Throwable t) { pl.getLogger().fine("server pack rewrite: " + t); }
            }
            super.write(ctx, msg, promise);
        }
    }

    private Object rewrite(Channel ch, Object msg) throws Exception {
        if (!on()) return msg;
        Class<?> k = msg.getClass();
        if (ctor == null) {
            mId = k.getMethod("id"); mUrl = k.getMethod("url"); mHash = k.getMethod("hash");
            mRequired = k.getMethod("required"); mPrompt = k.getMethod("prompt");
            ctor = k.getConstructor(UUID.class, String.class, String.class, boolean.class, Optional.class);
        }
        String url = (String) mUrl.invoke(msg);
        if (url == null || !url.startsWith("http") || url.contains("/cg/") || url.contains("/cgw/")) return msg;   // our own checks
        Pack pack = packs.get(url);
        if (pack == null) { fetch(url); return msg; }                                     // not ready: unchanged
        Object conn = ch.pipeline().get("packet_handler");
        if (conn == null) return msg;
        UUID player = owner(conn);
        String base = base(conn);
        if (player == null || base == null) return msg;
        String token = token(player, url);
        Hit hit = byToken.computeIfAbsent(token, t -> {
            byte[] tail = tail(t);
            try {
                MessageDigest md = (MessageDigest) pack.prefix().clone();
                md.update(tail);
                return new Hit(player, url, t, tail, HexFormat.of().formatHex(md.digest()));
            } catch (CloneNotSupportedException e) { throw new IllegalStateException(e); }
        });
        return ctor.newInstance(mId.invoke(msg), base + "/cgw/" + token + ".zip", hit.sha1,
                mRequired.invoke(msg), mPrompt.invoke(msg));
    }

    private static UUID owner(Object conn) {
        try {
            Object listener = conn.getClass().getMethod("getPacketListener").invoke(conn);
            Object profile = listener.getClass().getMethod("getOwner").invoke(listener);
            for (String m : new String[]{"id", "getId"}) {
                try { return (UUID) profile.getClass().getMethod(m).invoke(profile); } catch (NoSuchMethodException ignored) { }
            }
        } catch (Throwable ignored) { }
        return null;
    }

    /** public-url, else the address the player typed (game port mode: that port; standalone: the http port). */
    private String base(Object conn) {
        String pub = pl.getConfig().getString("pack.public-url", "").trim();
        if (!pub.isEmpty()) return pub.replaceAll("/+$", "");
        try {
            InetSocketAddress vh = (InetSocketAddress) conn.getClass().getField("virtualHost").get(conn);
            if (vh == null) return null;
            String host = vh.getHostString();
            try {
                InetAddress ip = InetAddress.getByName(host);
                if (!ip.isLoopbackAddress() && (ip.isSiteLocalAddress() || ip.isLinkLocalAddress())) host = ip.getHostAddress();
            } catch (Exception ignored) { }
            if (host.contains(":") && !host.startsWith("[")) host = "[" + host + "]";
            boolean gamePort = "game-port".equalsIgnoreCase(pl.getConfig().getString("pack.mode", "standalone"));
            int port = gamePort ? vh.getPort() : pl.getConfig().getInt("pack.http-port", 25569);
            return "http://" + host + ":" + port;
        } catch (Throwable t) {
            return null;
        }
    }

    // ------------------------------------------------------------ serving
    /** HTTP answer for /cgw/<token>.zip, or null when the token is unknown. */
    byte[][] answer(String token, String head, String from) {
        Hit h = byToken.get(token);
        Pack p = h == null ? null : packs.get(h.url);
        if (p == null) return null;
        if (h.request == null) {
            h.request = head; h.from = from; h.at = System.currentTimeMillis(); h.applied = false;
            lastHit.put(h.player, h);
            Bukkit.getScheduler().runTask(pl, () -> pl.serverPackDownloaded(h));
        }
        long len = (long) p.cut() + h.tail.length;
        byte[] top = ("HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: " + len
                + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        return new byte[][]{top, p.bytes(), h.tail, new byte[]{(byte) (p.cut() >>> 24), (byte) (p.cut() >>> 16), (byte) (p.cut() >>> 8), (byte) p.cut()}};
    }

    /** Writes an answer() to a netty channel without copying the pack. */
    static void write(ChannelHandlerContext ctx, byte[][] a) {
        int cut = ((a[3][0] & 0xff) << 24) | ((a[3][1] & 0xff) << 16) | ((a[3][2] & 0xff) << 8) | (a[3][3] & 0xff);
        ctx.write(Unpooled.wrappedBuffer(a[0]));
        ctx.write(Unpooled.wrappedBuffer(a[1], 0, cut));
        ctx.writeAndFlush(Unpooled.wrappedBuffer(a[2])).addListener(f -> ctx.close());
    }

    /** Writes an answer() to a plain socket stream. */
    static void write(java.io.OutputStream out, byte[][] a) throws java.io.IOException {
        int cut = ((a[3][0] & 0xff) << 24) | ((a[3][1] & 0xff) << 16) | ((a[3][2] & 0xff) << 8) | (a[3][3] & 0xff);
        out.write(a[0]);
        out.write(a[1], 0, cut);
        out.write(a[2]);
    }
}

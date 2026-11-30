package clientguard.velocity;

import com.google.inject.Inject;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.DisconnectEvent;
import com.velocitypowered.api.event.player.PlayerChannelRegisterEvent;
import com.velocitypowered.api.event.player.PlayerClientBrandEvent;
import com.velocitypowered.api.event.player.PlayerResourcePackStatusEvent;
import com.velocitypowered.api.event.player.ServerPostConnectEvent;
import com.velocitypowered.api.event.player.ServerResourcePackSendEvent;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.Plugin;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.proxy.messages.ChannelIdentifier;
import com.velocitypowered.api.proxy.player.ResourcePackInfo;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextColor;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

/**
 * ClientGuard for Velocity: the checks a proxy can run. Client brand and plugin channels, a probe resource pack
 * served by the proxy, and a download check on the packs the backend servers send (one place for the whole
 * network). Results go to staff on the proxy and, with a MySQL database, to the network tables the Paper plugin
 * uses, so every backend counts them. The sign check needs a world: it runs in the Paper plugin on the backends.
 */
@Plugin(id = "clientguard", name = "ClientGuard", version = "1.0.0",
        description = "Detects hacked, modified and bot clients (proxy checks)", authors = {"Chilexxx"})
public final class VelocityGuard {
    private static final TextColor ACCENT = TextColor.color(0x4FC3F7), CHEAT = TextColor.color(0xFF4B4B),
            CLEAN = TextColor.color(0x5BE37D), MUTED = TextColor.color(0x9AA4AE);
    private static final String CRLF = "\r\n";

    /** What is known about a player on this proxy. */
    static final class Session {
        final Map<String, Integer> reasons = new LinkedHashMap<>();
        final Map<String, String> details = new LinkedHashMap<>();
        final Set<String> channels = ConcurrentHashMap.newKeySet();
        volatile String brand, packSummary = "-";
        boolean alerted; int written;
        // probe pack
        String token; UUID packId; byte[] zip; volatile String request; final List<String> statuses = new ArrayList<>();
        boolean finished;
        int score() { synchronized (this) { return reasons.values().stream().mapToInt(Integer::intValue).sum(); } }
    }

    /** One player's copy of one backend pack. */
    record Wrap(UUID player, String url, byte[] tail, byte[] sha1) { }

    private final ProxyServer proxy;
    private final Path dir;
    private final Logger log = Logger.getLogger("ClientGuard");
    private Properties cfg = new Properties();
    private final Map<UUID, Session> sessions = new ConcurrentHashMap<>();
    private final Map<String, Session> byToken = new ConcurrentHashMap<>();
    private final Map<String, byte[]> packs = new ConcurrentHashMap<>();             // original backend packs by URL
    private final Set<String> fetching = ConcurrentHashMap.newKeySet();
    private final Map<String, Wrap> wraps = new ConcurrentHashMap<>();
    private final Map<UUID, String> wrappedIds = new ConcurrentHashMap<>();       // backend pack ids handed out as copies
    private final byte[] secret = new byte[16];
    private ServerSocket http;
    private final ExecutorService pool = Executors.newFixedThreadPool(4, r -> { Thread t = new Thread(r, "ClientGuard-http"); t.setDaemon(true); return t; });
    private final ExecutorService db = Executors.newSingleThreadExecutor(r -> { Thread t = new Thread(r, "ClientGuard-db"); t.setDaemon(true); return t; });
    private Connection conn;

    @Inject
    public VelocityGuard(ProxyServer proxy, @DataDirectory Path dir) {
        this.proxy = proxy;
        this.dir = dir;
        new SecureRandom().nextBytes(secret);
    }

    // ================================================================ config
    private String c(String k, String def) { return cfg.getProperty(k, def).trim(); }
    private boolean b(String k, boolean def) { return Boolean.parseBoolean(c(k, String.valueOf(def))); }
    private int i(String k, int def) { try { return Integer.parseInt(c(k, String.valueOf(def))); } catch (NumberFormatException e) { return def; } }

    private void loadConfig() throws Exception {
        Files.createDirectories(dir);
        Path f = dir.resolve("config.properties");
        if (!Files.exists(f)) try (InputStream in = getClass().getResourceAsStream("/config.properties")) {
            Files.copy(in, f);
        }
        Properties p = new Properties();
        try (var r = Files.newBufferedReader(f, StandardCharsets.UTF_8)) { p.load(r); }
        cfg = p;
    }

    /** "key:Name,key:Name" in config order: hacked clients first, loaders last. */
    private String lookup(List<String> texts) {
        for (String pair : c("client-names", "").split(",")) {
            int x = pair.indexOf(':');
            if (x <= 0) continue;
            String key = pair.substring(0, x).trim().toLowerCase(Locale.ROOT);
            for (String t : texts) if (t != null && t.toLowerCase(Locale.ROOT).contains(key)) return pair.substring(x + 1).trim();
        }
        return null;
    }

    private boolean isCheat(String name) {
        for (String n : c("cheat-clients", "").split(",")) if (n.trim().equalsIgnoreCase(name)) return true;
        return false;
    }

    private int weight(String id) { return i("weight." + id, switch (id) {
        case "known-cheat", "socket-http" -> 10;
        case "fake-pack-status", "pack-declined-stayed" -> 8;
        case "custom-http", "brand-spoof" -> 6;
        case "other-http", "pack-refused" -> 3;
        default -> 0;
    }); }

    // ================================================================ lifecycle
    @Subscribe
    public void onInit(ProxyInitializeEvent e) {
        try { loadConfig(); } catch (Exception ex) { log.severe("config: " + ex); }
        startHttp();
        startDb();
        proxy.getCommandManager().register(proxy.getCommandManager().metaBuilder("cgproxy").aliases("cgp").plugin(this).build(), new Cmd());
        log.info("ClientGuard (proxy) enabled - server name \"" + c("server-name", "proxy") + "\"");
    }

    @Subscribe
    public void onShutdown(ProxyShutdownEvent e) {
        try { if (http != null) http.close(); } catch (Exception ignored) { }
        pool.shutdownNow();
        db.execute(() -> { try { if (conn != null) conn.close(); } catch (Exception ignored) { } });
        db.shutdown();
    }

    private void startHttp() {
        if (!b("pack.enabled", true) && !b("pack.wrap-server-packs", true)) return;
        int port = i("pack.http-port", 25569);
        try {
            http = new ServerSocket();
            http.bind(new InetSocketAddress(port), 64);
            Thread t = new Thread(() -> {
                while (http != null && !http.isClosed()) {
                    try { Socket s = http.accept(); pool.execute(() -> serve(s)); } catch (Exception ignored) { }
                }
            }, "ClientGuard-http-accept");
            t.setDaemon(true);
            t.start();
            log.info("Pack checks served on port " + port);
        } catch (Exception ex) {
            log.severe("Cannot open pack port " + port + " - pack checks are off: " + ex.getMessage());
            http = null;
        }
    }

    // ================================================================ passive checks
    @Subscribe
    public void onBrand(PlayerClientBrandEvent e) {
        Session s = session(e.getPlayer());
        s.brand = e.getBrand();
        judgeIdentity(e.getPlayer(), s);
    }

    @Subscribe
    public void onChannels(PlayerChannelRegisterEvent e) {
        Session s = session(e.getPlayer());
        for (ChannelIdentifier id : e.getChannels()) s.channels.add(id.getId());
        judgeIdentity(e.getPlayer(), s);
    }

    private Session session(Player p) { return sessions.computeIfAbsent(p.getUniqueId(), k -> new Session()); }

    private void judgeIdentity(Player p, Session s) {
        List<String> texts = new ArrayList<>(s.channels);
        texts.add(s.brand);
        String name = lookup(texts);
        if (name != null && isCheat(name)) add(p, s, "known-cheat", name + " recognised by its brand or channels");
        boolean vanilla = s.brand != null && s.brand.equalsIgnoreCase("vanilla");
        if (vanilla && s.channels.stream().anyMatch(ch -> !ch.startsWith("minecraft:")))
            add(p, s, "brand-spoof", "brand \"vanilla\" but mod channels " + s.channels);
        judge(p, s);
    }

    @Subscribe
    public void onQuit(DisconnectEvent e) {
        Session s = sessions.remove(e.getPlayer().getUniqueId());
        if (s != null && s.token != null) byToken.remove(s.token);
    }

    // ================================================================ probe pack (from the proxy)
    @Subscribe
    public void onFirstServer(ServerPostConnectEvent e) {
        if (e.getPreviousServer() != null || !b("pack.enabled", true) || http == null) return;
        Player p = e.getPlayer();
        proxy.getScheduler().buildTask(this, () -> probe(p)).delay(i("join-delay-seconds", 3), TimeUnit.SECONDS).schedule();
    }

    private void probe(Player p) {
        if (!p.isActive()) return;
        Session s = session(p);
        if (s.token != null) return;
        try {
            s.token = HexFormat.of().formatHex(Fingerprint.sha1(UUID.randomUUID().toString().getBytes())).substring(0, 24);
            s.zip = Fingerprint.probePack(s.token);
            s.packId = UUID.randomUUID();
            byToken.put(s.token, s);
            ResourcePackInfo info = proxy.createResourcePackBuilder(base(p) + "/cg/" + s.token + ".zip")
                    .setId(s.packId).setHash(Fingerprint.sha1(s.zip)).setShouldForce(b("pack.required", false))
                    .setPrompt(Component.text(c("pack.prompt", "Client check"))).build();
            p.sendResourcePackOffer(info);
            proxy.getScheduler().buildTask(this, () -> finishProbe(p, s)).delay(i("result-timeout-seconds", 60), TimeUnit.SECONDS).schedule();
        } catch (Exception ex) { log.warning("probe pack for " + p.getUsername() + ": " + ex); }
    }

    @Subscribe
    public void onPackStatus(PlayerResourcePackStatusEvent e) {
        if (wrappedIds.containsKey(e.getPackId()))
            log("server pack " + e.getPlayer().getUsername() + ": status " + e.getStatus());
        Session s = sessions.get(e.getPlayer().getUniqueId());
        if (s == null || s.packId == null || !s.packId.equals(e.getPackId())) return;
        String st = e.getStatus().name();
        synchronized (s.statuses) { s.statuses.add(st); }
        if (!st.equals("ACCEPTED") && !st.equals("DOWNLOADED"))
            proxy.getScheduler().buildTask(this, () -> finishProbe(e.getPlayer(), s)).delay(1, TimeUnit.SECONDS).schedule();
    }

    private void finishProbe(Player p, Session s) {
        synchronized (s) { if (s.finished) return; s.finished = true; }
        List<String> st; synchronized (s.statuses) { st = new ArrayList<>(s.statuses); }
        if (s.request != null) {
            Fingerprint.Kind k = Fingerprint.classify(s.request);
            scoreDownload(p, s, k, s.request, "probe pack");
        } else if (st.contains("DOWNLOADED") || st.contains("SUCCESSFUL")) {
            add(p, s, "fake-pack-status", "reported the pack " + st + " without ever downloading it");
            s.packSummary = "fake status " + st;
        } else if (st.contains("FAILED_DOWNLOAD") || st.contains("INVALID_URL")) {
            add(p, s, "pack-refused", "refused the pack without connecting " + st + " (pack blocker)");
            s.packSummary = "refused " + st;
        } else if (st.contains("DECLINED") && b("pack.required", false) && p.isActive()) {
            add(p, s, "pack-declined-stayed", "declined the required pack and stayed");
            s.packSummary = "declined and stayed";
        } else s.packSummary = st.isEmpty() ? "no answer" : st.toString().toLowerCase(Locale.ROOT);
        log("check " + p.getUsername() + ": score " + s.score() + " " + s.reasons.keySet() + " | pack: " + s.packSummary + " | brand " + s.brand);
        judge(p, s);
        byToken.remove(s.token);
    }

    private void scoreDownload(Player p, Session s, Fingerprint.Kind k, String req, String what) {
        if (k == Fingerprint.Kind.SOCKET_EXACT) add(p, s, "socket-http", what + ": request matches a known socket-HTTP client exactly");
        else if (k == Fingerprint.Kind.SOCKET_LIKE) add(p, s, "custom-http", what + ": fetched by hand-written socket HTTP code");
        else if (k == Fingerprint.Kind.OTHER) add(p, s, "other-http", what + ": downloaded by a non-Java HTTP client");
        if (!req.contains("X-Minecraft-Username:")) add(p, s, "other-http", what + ": request without the game's X-Minecraft headers");
        s.packSummary = what + ": " + Fingerprint.text(k);
    }

    // ================================================================ the backend servers' own packs
    @Subscribe
    public com.velocitypowered.api.event.EventTask onBackendPack(ServerResourcePackSendEvent e) {
        if (!b("pack.wrap-server-packs", true) || http == null) return null;
        String url = e.getProvidedResourcePack().getUrl();
        if (url == null || url.contains("/cg/") || url.contains("/cgw/")) return null;
        if (packs.containsKey(url)) { wrapPack(e); return null; }
        // first time this pack is seen: fetch it once (the event waits), then hand out the copy
        return com.velocitypowered.api.event.EventTask.async(() -> { fetchNow(url); if (packs.containsKey(url)) wrapPack(e); });
    }

    private void wrapPack(ServerResourcePackSendEvent e) {
        ResourcePackInfo in = e.getProvidedResourcePack();
        String url = in.getUrl();
        byte[] orig = packs.get(url);
        Player p = e.getServerConnection().getPlayer();
        // Velocity will not swap a pack the player already has loaded (same id): leave it, the result of the
        // earlier download stands
        for (ResourcePackInfo applied : p.getAppliedResourcePacks())
            if (applied.getId().equals(in.getId())) { log("server pack " + p.getUsername() + ": already loaded, not checked again this session"); return; }
        try {
            long hours = Math.max(1, i("pack.wrap-refresh-hours", 24));
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(secret);
            md.update((p.getUniqueId() + "|" + url + "|" + System.currentTimeMillis() / (hours * 3_600_000L)).getBytes(StandardCharsets.UTF_8));
            String token = HexFormat.of().formatHex(md.digest()).substring(0, 20);
            Wrap w = wraps.computeIfAbsent(token, t -> {
                try {
                    int cut = Fingerprint.cut(orig);
                    byte[] tail = Fingerprint.tail(t);
                    MessageDigest h = MessageDigest.getInstance("SHA-1");
                    h.update(orig, 0, cut); h.update(tail);
                    return new Wrap(p.getUniqueId(), url, tail, h.digest());
                } catch (Exception ex) { throw new IllegalStateException(ex); }
            });
            e.setProvidedResourcePack(in.asBuilder(base(p) + "/cgw/" + token + ".zip").setHash(w.sha1()).build());
            wrappedIds.put(in.getId(), p.getUsername());
            log("server pack " + p.getUsername() + ": handed out own copy " + token + " of " + url);
        } catch (Exception ex) { log.warning("server pack for " + p.getUsername() + ": " + ex); }
    }

    private void fetchNow(String url) {
        synchronized (fetching) {
            if (packs.containsKey(url)) return;
            try {
                HttpClient hc = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).connectTimeout(Duration.ofSeconds(15)).build();
                HttpResponse<byte[]> r = hc.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofMinutes(5)).build(),
                        HttpResponse.BodyHandlers.ofByteArray());
                if (r.statusCode() != 200) throw new IllegalStateException("HTTP " + r.statusCode());
                if (r.body().length > (long) i("pack.wrap-max-mb", 250) * 1024 * 1024) throw new IllegalStateException("too big");
                Fingerprint.cut(r.body());
                packs.put(url, r.body());
                log.info("Server pack ready for download checks (" + r.body().length / 1024 + " KB): " + url);
            } catch (Exception ex) {
                log.warning("Cannot fetch server pack " + url + " - its downloads are not checked: " + ex.getMessage());
            }
        }
    }

    // ================================================================ HTTP
    private String base(Player p) {
        String pub = c("pack.public-url", "");
        if (!pub.isEmpty()) return pub.replaceAll("/+$", "");
        String host = p.getVirtualHost().map(InetSocketAddress::getHostString).orElse("localhost");
        if (host.contains(":") && !host.startsWith("[")) host = "[" + host + "]";
        return "http://" + host + ":" + i("pack.http-port", 25569);
    }

    private void serve(Socket sock) {
        try (sock) {
            sock.setSoTimeout(5000);
            InputStream in = sock.getInputStream();
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int b, st = 0;
            while (head.size() < 16384 && (b = in.read()) != -1) {
                head.write(b);
                st = (b == '\r' && (st == 0 || st == 2)) ? st + 1 : (b == '\n' && (st == 1 || st == 3)) ? st + 1 : 0;
                if (st == 4) break;
            }
            String req = head.toString(StandardCharsets.ISO_8859_1);
            String[] first = req.split(CRLF, 2)[0].split(" ");
            String path = first.length > 1 ? first[1] : "";
            String token = path.replaceAll("^.*/", "").replace(".zip", "");
            OutputStream out = sock.getOutputStream();
            if (first[0].equals("GET") && path.contains("/cgw/") && wraps.containsKey(token)) {
                Wrap w = wraps.get(token);
                byte[] orig = packs.get(w.url());
                if (orig != null) {
                    int cut = Fingerprint.cut(orig);
                    out.write(("HTTP/1.1 200 OK" + CRLF + "Content-Type: application/zip" + CRLF + "Content-Length: " + (cut + w.tail().length)
                            + CRLF + "Connection: close" + CRLF + CRLF).getBytes(StandardCharsets.ISO_8859_1));
                    out.write(orig, 0, cut);
                    out.write(w.tail());
                    out.flush();
                    proxy.getPlayer(w.player()).ifPresent(p -> {
                        Session s = session(p);
                        scoreDownload(p, s, Fingerprint.classify(req), req, "server pack");
                        log("server pack " + p.getUsername() + ": " + Fingerprint.classify(req) + " | " + req.strip().replace(CRLF, " \\n "));
                        judge(p, s);
                    });
                    return;
                }
            }
            Session s = byToken.get(token);
            if (first[0].equals("GET") && path.contains("/cg/") && s != null) {
                if (s.request == null) s.request = req;
                out.write(("HTTP/1.1 200 OK" + CRLF + "Content-Type: application/zip" + CRLF + "Content-Length: " + s.zip.length
                        + CRLF + "Connection: close" + CRLF + CRLF).getBytes(StandardCharsets.ISO_8859_1));
                out.write(s.zip);
                out.flush();
                return;
            }
            out.write(("HTTP/1.1 404 Not Found" + CRLF + "Content-Length: 0" + CRLF + "Connection: close" + CRLF + CRLF).getBytes(StandardCharsets.ISO_8859_1));
        } catch (Exception ignored) { }
    }

    // ================================================================ scoring, alerts
    private void add(Player p, Session s, String id, String text) {
        int w = weight(id);
        synchronized (s) { s.reasons.merge(id, w, Math::max); s.details.put(id, text); }
    }

    private String client(Session s) {
        if (s.reasons.containsKey("socket-http")) return c("fingerprint-name", "Packet client") + " (download fingerprint)";
        List<String> texts = new ArrayList<>(s.channels);
        texts.add(s.brand);
        String name = lookup(texts);
        boolean vanilla = s.brand != null && s.brand.equalsIgnoreCase("vanilla");
        if (name == null) name = s.brand == null ? "Unknown client" : vanilla ? (s.score() > 0 ? "Modified client" : "Vanilla") : "Unknown client (brand \"" + s.brand + "\")";
        return name + (vanilla && !name.equals("Vanilla") ? " posing as Vanilla" : "");
    }

    private void judge(Player p, Session s) {
        int score = s.score();
        if (score < i("alert-score", 3) || score <= s.written) return;
        s.written = score;
        String client = client(s);
        Map<String, Integer> rs; Map<String, String> ds;
        synchronized (s) { rs = new LinkedHashMap<>(s.reasons); ds = new LinkedHashMap<>(s.details); }
        StringBuilder why = new StringBuilder();
        rs.forEach((id, w) -> { if (w > 0) why.append("\n+").append(w).append(' ').append(id).append(" - ").append(ds.getOrDefault(id, "")); });
        log("ALERT " + p.getUsername() + " is using " + client + " - score " + score + why.toString().replace("\n", "; "));
        Component line = Component.text("ClientGuard", ACCENT).append(Component.text(" | ", NamedTextColor.DARK_GRAY))
                .append(Component.text("[proxy] ", MUTED)).append(Component.text("⚠ ", CHEAT))
                .append(Component.text(p.getUsername(), NamedTextColor.WHITE)).append(Component.text(" · ", NamedTextColor.DARK_GRAY))
                .append(Component.text(client, CHEAT)).append(Component.text(" · " + score + " pts", CHEAT))
                .hoverEvent(Component.text(("Findings:" + why).strip(), MUTED));
        String perm = c("alert-permission", "clientguard.alerts");
        for (Player staff : proxy.getAllPlayers()) if (staff.hasPermission(perm)) staff.sendMessage(line);
        proxy.getConsoleCommandSource().sendMessage(line);
        s.alerted = true;
        toNetwork(p, client, score, rs, ds);
    }

    private synchronized void log(String line) {
        try {
            Files.createDirectories(dir);
            Files.writeString(dir.resolve("detections.log"), LocalDateTime.now().withNano(0) + " " + line + System.lineSeparator(),
                    StandardCharsets.UTF_8, java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
        } catch (Exception ignored) { }
    }

    // ================================================================ network database (MySQL, shared with the Paper plugin)
    private void startDb() {
        if (!b("network.enabled", false)) return;
        db.execute(() -> {
            try {
                conn = DriverManager.getConnection("jdbc:mysql://" + c("network.mysql.host", "localhost") + ":" + i("network.mysql.port", 3306)
                        + "/" + c("network.mysql.database", "clientguard") + "?useSSL=" + b("network.mysql.ssl", false)
                        + "&allowPublicKeyRetrieval=true&autoReconnect=true&characterEncoding=utf8",
                        c("network.mysql.user", "clientguard"), c("network.mysql.password", ""));
                try (Statement st = conn.createStatement()) {
                    st.execute("CREATE TABLE IF NOT EXISTS cg_players (uuid VARCHAR(36) PRIMARY KEY, name VARCHAR(16), client VARCHAR(160),"
                            + " score INT, reasons TEXT, server VARCHAR(64), updated BIGINT, clean_at BIGINT)");
                    st.execute("CREATE TABLE IF NOT EXISTS cg_alerts (id BIGINT AUTO_INCREMENT PRIMARY KEY, at BIGINT, server VARCHAR(64),"
                            + " uuid VARCHAR(36), name VARCHAR(16), client VARCHAR(160), score INT, reasons TEXT)");
                }
                log.info("Network results on (MySQL): flags from the proxy count on every server");
            } catch (Exception ex) {
                log.severe("Network database not reachable: " + ex.getMessage());
                conn = null;
            }
        });
    }

    private void toNetwork(Player p, String client, int score, Map<String, Integer> rs, Map<String, String> ds) {
        if (conn == null) return;
        StringBuilder enc = new StringBuilder();
        rs.forEach((id, w) -> { if (w > 0) enc.append(id).append('\t').append(w).append('\t')
                .append(ds.getOrDefault(id, "").replace('\t', ' ').replace('\n', ' ')).append('\n'); });
        String server = c("server-name", "proxy"), cl = client.length() > 160 ? client.substring(0, 160) : client;
        UUID id = p.getUniqueId(); String name = p.getUsername(); long now = System.currentTimeMillis();
        db.execute(() -> {
            try {
                try (PreparedStatement st = conn.prepareStatement("INSERT INTO cg_players (uuid, name, client, score, reasons, server, updated, clean_at)"
                        + " VALUES (?,?,?,?,?,?,?,0) ON DUPLICATE KEY UPDATE name=VALUES(name), client=VALUES(client), score=VALUES(score),"
                        + " reasons=VALUES(reasons), server=VALUES(server), updated=VALUES(updated)")) {
                    st.setString(1, id.toString()); st.setString(2, name); st.setString(3, cl); st.setInt(4, score);
                    st.setString(5, enc.toString()); st.setString(6, server); st.setLong(7, now); st.executeUpdate();
                }
                try (PreparedStatement st = conn.prepareStatement("INSERT INTO cg_alerts (at, server, uuid, name, client, score, reasons) VALUES (?,?,?,?,?,?,?)")) {
                    st.setLong(1, now); st.setString(2, server); st.setString(3, id.toString()); st.setString(4, name);
                    st.setString(5, cl); st.setInt(6, score); st.setString(7, enc.toString()); st.executeUpdate();
                }
            } catch (Exception ex) { log.warning("network write: " + ex.getMessage()); }
        });
    }

    // ================================================================ /cgproxy
    private final class Cmd implements SimpleCommand {
        @Override public void execute(Invocation inv) {
            String[] a = inv.arguments();
            var src = inv.source();
            if (a.length >= 1 && a[0].equalsIgnoreCase("reload")) {
                try { loadConfig(); src.sendMessage(Component.text("ClientGuard (proxy) reloaded. Port/database changes need a restart.", CLEAN)); }
                catch (Exception ex) { src.sendMessage(Component.text("Reload failed: " + ex.getMessage(), CHEAT)); }
                return;
            }
            if (a.length >= 2 && a[0].equalsIgnoreCase("info")) {
                var p = proxy.getPlayer(a[1]);
                if (p.isEmpty()) { src.sendMessage(Component.text("Player not online.", CHEAT)); return; }
                Session s = session(p.get());
                boolean bad = s.score() >= i("alert-score", 3);
                src.sendMessage(Component.text(p.get().getUsername() + "  " + (bad ? "Flagged" : "No findings on the proxy"), bad ? CHEAT : CLEAN));
                src.sendMessage(Component.text("Client: " + client(s) + " | brand: " + s.brand + " | score: " + s.score(), MUTED));
                src.sendMessage(Component.text("Pack: " + s.packSummary + " | channels: " + s.channels, MUTED));
                synchronized (s) { s.reasons.forEach((id, w) -> { if (w > 0) src.sendMessage(Component.text("  +" + w + " " + id + " - " + s.details.getOrDefault(id, ""), CHEAT)); }); }
                return;
            }
            src.sendMessage(Component.text("/cgp info <player> - proxy findings | /cgp reload", ACCENT));
        }

        @Override public boolean hasPermission(Invocation inv) { return inv.source().hasPermission("clientguard.admin"); }
    }
}

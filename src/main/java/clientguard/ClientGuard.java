package clientguard;

import com.destroystokyo.paper.event.server.AsyncTabCompleteEvent;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.papermc.paper.event.packet.UncheckedSignChangeEvent;
import io.papermc.paper.math.Position;
import net.kyori.adventure.key.Key;
import net.kyori.adventure.resource.ResourcePackInfo;
import net.kyori.adventure.resource.ResourcePackRequest;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.Material;
import org.bukkit.block.Block;
import org.bukkit.block.BlockState;
import org.bukkit.block.Sign;
import org.bukkit.block.TileState;
import org.bukkit.block.data.BlockData;
import org.bukkit.block.sign.Side;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerRegisterChannelEvent;
import org.bukkit.event.player.PlayerResourcePackStatusEvent;
import org.bukkit.event.player.PlayerResourcePackStatusEvent.Status;
import org.bukkit.plugin.java.JavaPlugin;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileWriter;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * ClientGuard: finds hacked, modified and bot clients, including ones that hide or spoof what they are.
 *
 * <p>Checks, each adding configurable points:
 * <ul>
 * <li><b>Pack download fingerprint</b>: a tiny, unique resource pack is offered and served by this plugin. Java's
 *     HttpURLConnection (vanilla) writes "game headers, Host, Accept, Connection"; clients with their own socket HTTP code write
 *     "Host" right after the request line and ends with "Connection, Accept". Any other shape = another HTTP stack.</li>
 * <li><b>Fake pack status</b>: the client reports DOWNLOADED/SUCCESSFULLY_LOADED for a pack it never fetched
 *     (the pack is new every time, so no cache can explain it) - what pack-probe blockers do.</li>
 * <li><b>Sign probe</b> (client-side virtual sign): a vanilla translation and the jump keybind must come back
 *     translated; untranslated = a translation/keybind blocker. Mod translation keys reveal installed mods.</li>
 * <li><b>Brand spoof</b>: brand "vanilla" while plugin channels are registered or mod translations resolve.</li>
 * <li><b>Command scan</b>: requests to complete bare command names ("/", "/a", "/pl", "/ver"...). Vanilla completes
 *     command names itself and never asks the server; plugin scanners in hacked clients do.</li>
 * </ul>
 */
public final class ClientGuard extends JavaPlugin implements Listener {

    private static final String CRLF = "\r\n";
    private static final Key HOOK_KEY = Key.key("clientguard", "pack_http");
    private static final PlainTextComponentSerializer PLAIN = PlainTextComponentSerializer.plainText();

    /** One probe of one player. */
    private static final class Probe {
        final UUID player; final String name; final UUID packId = UUID.randomUUID();
        final String token = UUID.randomUUID().toString().replace("-", "");
        byte[] zip; String url;
        volatile String httpRequest; volatile String httpFrom;
        final List<Status> statuses = new ArrayList<>();
        Location signAt; String[] signLines; boolean finished; boolean signOpened; boolean signStarted;
        final List<String> linkAnswers = new java.util.concurrent.CopyOnWriteArrayList<>();   // fake-link check
        boolean linkSent;
        long pushedAt;                                     // when the pack prompt was sent
        boolean baseSet; float baseYaw, basePitch;         // view direction once the prompt is on screen
        volatile String activeWhilePrompt;                 // what the player did while the prompt should block them
        /** One mod check on the sign: a translation key (unresolved = "-") or a keybind (unresolved = its raw name). */
        record ModProbe(String mod, String key, boolean keybind) {}
        final List<ModProbe> modProbes = new ArrayList<>();
        Probe(Player p) { player = p.getUniqueId(); name = p.getName(); }
    }

    /** What is known about a player this session. */
    static final class Session {
        final Map<String, Integer> reasons = new LinkedHashMap<>();
        final Set<String> channels = ConcurrentHashMap.newKeySet();
        int commandScans; boolean alerted;
        volatile boolean checking; boolean exempt; long checkedAt;      // for the players window
        String packSummary = "-", signSummary = "-", linkSummary = "-";
        String networkClient; boolean localPoints; int networkWritten;   // network-wide results
        long networkCleanAt;                                             // passed a check on another server
        boolean shownNow;                                                // the last result went to staff chat
        final List<String> mods = new ArrayList<>();      // mods seen through the sign probe
        final Set<String> scanProbes = ConcurrentHashMap.newKeySet();
        int score() { return reasons.values().stream().mapToInt(Integer::intValue).sum(); }
    }

    /** Commands plugin scanners ask the server to complete. Vanilla completes command names itself, never asks. */
    static final Set<String> SCAN_PROBES = Set.of("/", "/ ", "/plugins", "/pl", "/bukkit:plugins", "/bukkit:pl",
            "/ver", "/version", "/about", "/icanhasbukkit", "/bukkit:ver", "/bukkit:version", "/help", "/?",
            "/bukkit:help", "/minecraft:help");
    static final int SCAN_PROBE_MIN = 4;

    private final Map<UUID, Probe> probes = new ConcurrentHashMap<>();
    private final Map<String, Probe> byToken = new ConcurrentHashMap<>();
    final Map<UUID, Session> sessions = new ConcurrentHashMap<>();
    YamlConfiguration data;
    private File dataFile;

    private ServerSocket httpServer;
    private ThreadPoolExecutor httpPool;
    private boolean gamePortHooked, channelsHooked;
    ServerPacks serverPacks;
    NetworkStore network;

    // ================================================================ lifecycle
    @Override public void onEnable() {
        saveDefaultConfig();
        dataFile = new File(getDataFolder(), "players.yml");
        data = YamlConfiguration.loadConfiguration(dataFile);
        serverPacks = new ServerPacks(this);
        getServer().getPluginManager().registerEvents(this, this);
        startPackServer();
        serverPacks.prefetch();
        network = new NetworkStore(this);
        network.start();
        Bukkit.getScheduler().runTaskTimer(this, this::publishOnline, 100L, 100L);   // network players window
        getLogger().info("ClientGuard enabled (pack mode: " + getConfig().getString("pack.mode") + ")");
    }

    @Override public void onDisable() {
        stopPackServer();
        for (Player p : Bukkit.getOnlinePlayers()) FakeLink.remove(p);
        if (network != null) network.stop();
        saveData();
    }

    private void startPackServer() {
        boolean wrap = serverPacks != null && serverPacks.on();
        if (!getConfig().getBoolean("pack.enabled", true) && !wrap) return;
        String mode = getConfig().getString("pack.mode", "standalone").toLowerCase(Locale.ROOT);
        if (mode.equals("game-port") || wrap) hookChannels(mode.equals("game-port"), wrap);
        if (mode.equals("game-port")) return;
        int port = getConfig().getInt("pack.http-port", 25569);
        try {
            httpServer = new ServerSocket();
            httpServer.bind(new InetSocketAddress(port), 64);
            httpPool = new ThreadPoolExecutor(2, 4, 30, TimeUnit.SECONDS, new ArrayBlockingQueue<>(32),
                    r -> { Thread t = new Thread(r, "ClientGuard-http"); t.setDaemon(true); return t; },
                    (r, ex) -> { });                                   // overloaded: drop, the socket times out
            Thread acceptor = new Thread(this::acceptLoop, "ClientGuard-http-accept");
            acceptor.setDaemon(true);
            acceptor.start();
            getLogger().info("Probe pack HTTP server on port " + port);
        } catch (Exception e) {
            getLogger().severe("Cannot open HTTP port " + port + " - the pack checks are off: " + e.getMessage());
            httpServer = null;
        }
    }

    private void stopPackServer() {
        try { if (httpServer != null) httpServer.close(); } catch (Exception ignored) { }
        httpServer = null;
        if (httpPool != null) httpPool.shutdownNow();
        httpPool = null;
        if (channelsHooked) {
            try {
                Class<?> holder = Class.forName("io.papermc.paper.network.ChannelInitializeListenerHolder");
                holder.getMethod("removeListener", Key.class).invoke(null, HOOK_KEY);
            } catch (Throwable ignored) { }
            gamePortHooked = false;
            channelsHooked = false;
        }
    }

    // ================================================================ pack HTTP: standalone port
    private void acceptLoop() {
        ServerSocket ss = httpServer;
        while (ss != null && !ss.isClosed()) {
            try {
                Socket s = ss.accept();
                ThreadPoolExecutor pool = httpPool;
                if (pool == null) { s.close(); continue; }
                pool.execute(() -> serveSocket(s));
            } catch (Exception e) {
                if (!ss.isClosed()) getLogger().fine("http accept: " + e);
            }
        }
    }

    private void serveSocket(Socket sock) {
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
            OutputStream out = sock.getOutputStream();
            byte[][] wrapped = wrapAnswer(head.toString(StandardCharsets.ISO_8859_1), sock.getInetAddress().getHostAddress());
            if (wrapped != null) { ServerPacks.write(out, wrapped); out.flush(); return; }
            out.write(httpAnswer(head.toString(StandardCharsets.ISO_8859_1), sock.getInetAddress().getHostAddress()));
            out.flush();
        } catch (Exception ignored) { }
    }

    // ================================================================ pack HTTP: on the game port (no proxy)
    /** Adds a first pipeline handler to every game connection: one that starts with "GET " is answered here. */
    private void hookChannels(boolean sniff, boolean wrap) {
        try {
            Class<?> holder = Class.forName("io.papermc.paper.network.ChannelInitializeListenerHolder");
            Class<?> listener = Class.forName("io.papermc.paper.network.ChannelInitializeListener");
            Object proxy = Proxy.newProxyInstance(getClassLoader(), new Class<?>[]{listener}, (o, m, args) -> {
                if (m.getName().equals("afterInitChannel")) {
                    Channel ch = (Channel) args[0];
                    if (sniff) ch.pipeline().addFirst("clientguard_http", new HttpSniffer());
                    if (wrap) {
                        try { ch.pipeline().addBefore("packet_handler", "clientguard_packs", serverPacks.new Rewriter()); }
                        catch (Exception noHandler) { ch.pipeline().addLast("clientguard_packs", serverPacks.new Rewriter()); }
                    }
                    return null;
                }
                return switch (m.getName()) {
                    case "hashCode" -> System.identityHashCode(o);
                    case "equals" -> o == args[0];
                    case "toString" -> "ClientGuardHook";
                    default -> null;
                };
            });
            Method add = holder.getMethod("addListener", Key.class, listener);
            add.invoke(null, HOOK_KEY, proxy);
            channelsHooked = true;
            gamePortHooked = sniff;
            if (sniff) getLogger().info("Pack checks served on the game port " + Bukkit.getPort());
            if (wrap) getLogger().info("Server resource pack downloads are checked (pack.wrap-server-packs)");
        } catch (Throwable t) {
            getLogger().severe("game-port mode is not supported by this server build (" + t + ") - use standalone");
        }
    }

    private final class HttpSniffer extends ChannelInboundHandlerAdapter {
        private final ByteArrayOutputStream seen = new ByteArrayOutputStream();
        private boolean http;

        @Override public void channelRead(ChannelHandlerContext ctx, Object msg) {
            if (!(msg instanceof ByteBuf buf)) { ctx.fireChannelRead(msg); return; }
            byte[] chunk = new byte[buf.readableBytes()];
            buf.getBytes(buf.readerIndex(), chunk);
            buf.release();
            seen.writeBytes(chunk);
            if (!http) {
                byte[] h = seen.toByteArray();
                byte[] get = {'G', 'E', 'T', ' '};
                for (int i = 0; i < Math.min(4, h.length); i++) {
                    if (h[i] != get[i]) {                 // a Minecraft connection: step aside, hand the bytes on
                        ctx.pipeline().remove(this);
                        ctx.fireChannelRead(Unpooled.wrappedBuffer(h));
                        return;
                    }
                }
                if (h.length < 4) return;
                http = true;
            }
            String req = seen.toString(StandardCharsets.ISO_8859_1);
            int end = req.indexOf(CRLF + CRLF);
            if (end < 0 && seen.size() < 16384) return;
            String from = ctx.channel().remoteAddress() instanceof InetSocketAddress a ? a.getAddress().getHostAddress() : "?";
            byte[][] wrapped = wrapAnswer(req.substring(0, end < 0 ? req.length() : end + 4), from);
            if (wrapped != null) { ServerPacks.write(ctx, wrapped); return; }
            byte[] resp = httpAnswer(req.substring(0, end < 0 ? req.length() : end + 4), from);
            ctx.writeAndFlush(Unpooled.wrappedBuffer(resp)).addListener(f -> ctx.close());
        }
    }

    /** /cgw/<token>.zip = a player's copy of the server's own pack; null for anything else. */
    private byte[][] wrapAnswer(String head, String from) {
        String[] parts = head.split(CRLF, 2)[0].split(" ");
        if (parts.length < 2 || !parts[0].equals("GET") || !parts[1].contains("/cgw/") || serverPacks == null) return null;
        return serverPacks.answer(parts[1].replaceAll("^.*/", "").replace(".zip", ""), head, from);
    }

    // ================================================================ server pack results
    static String kindText(HttpKind k) {
        return switch (k) {
            case JAVA -> "downloaded (vanilla Java HTTP)";
            case SOCKET_EXACT -> "downloaded (known cheat-client fingerprint)";
            case SOCKET_LIKE -> "downloaded (hand-written HTTP)";
            case PROXIED -> "downloaded (through an HTTP proxy)";
            case OTHER -> "downloaded (other HTTP client)";
        };
    }

    /** Called on the main thread when a player downloads their copy of the server pack. */
    void serverPackDownloaded(ServerPacks.Hit h) {
        HttpKind kind = classify(h.request);
        data.set(h.player + ".wrap.kind", kind.name());
        data.set(h.player + ".wrap.at", h.at);
        log("server pack request from " + h.from + " for " + h.player + ": " + kind + " " + h.request.strip().replace(CRLF, " \\n "));
        Player p = Bukkit.getPlayer(h.player);
        Session s = p == null ? null : sessions.get(h.player);
        if (s != null) applyServerPack(p, s, h);                 // not joined yet: applied on join
    }

    /** Scores the server-pack download: a fresh one (h) or, for a cached pack, the stored result of an earlier one. */
    private void applyServerPack(Player p, Session s, ServerPacks.Hit h) {
        HttpKind kind; String when;
        if (h != null) {
            if (h.applied) return;
            h.applied = true;
            kind = classify(h.request);
            when = "server pack";
            if (!h.request.contains("X-Minecraft-Username:")) addReason(p, s, "other-http", "server pack request without the game's X-Minecraft headers");
        } else {
            String k = data.getString(p.getUniqueId() + ".wrap.kind");
            if (k == null) return;
            kind = HttpKind.valueOf(k);
            when = "server pack, downloaded " + new java.text.SimpleDateFormat("dd MMM HH:mm")
                    .format(new java.util.Date(data.getLong(p.getUniqueId() + ".wrap.at")));
        }
        if (kind == HttpKind.SOCKET_EXACT) addReason(p, s, "socket-http", when + ": request matches a known socket-HTTP client exactly");
        else if (kind == HttpKind.SOCKET_LIKE) addReason(p, s, "custom-http", when + ": fetched by hand-written socket HTTP code");
        else if (kind == HttpKind.OTHER) addReason(p, s, "other-http", when + ": downloaded by a non-Java HTTP client");
        s.packSummary = when + ": " + kindText(kind);
        if (s.checkedAt == 0) s.checkedAt = System.currentTimeMillis();
        if (h != null && kind != HttpKind.JAVA && kind != HttpKind.PROXIED) recordHistory(p, s);
        if (s.score() >= getConfig().getInt("alert-score", 3) && !s.alerted) judge(p, s);
    }

    // ================================================================ pack HTTP: shared answer
    private byte[] httpAnswer(String head, String from) {
        String first = head.split(CRLF, 2)[0];
        String[] parts = first.split(" ");
        String path = parts.length > 1 ? parts[1] : "";
        String token = path.replaceAll("^.*/", "").replace(".zip", "");
        Probe pr = byToken.get(token);
        if (pr == null || !parts[0].equals("GET")) {
            return ("HTTP/1.1 404 Not Found" + CRLF + "Content-Length: 0" + CRLF + "Connection: close" + CRLF + CRLF)
                    .getBytes(StandardCharsets.ISO_8859_1);
        }
        if (pr.httpRequest == null) { pr.httpRequest = head; pr.httpFrom = from; }
        byte[] top = ("HTTP/1.1 200 OK" + CRLF + "Content-Type: application/zip" + CRLF + "Content-Length: "
                + pr.zip.length + CRLF + "Connection: close" + CRLF + CRLF).getBytes(StandardCharsets.ISO_8859_1);
        byte[] out = new byte[top.length + pr.zip.length];
        System.arraycopy(top, 0, out, 0, top.length);
        System.arraycopy(pr.zip, 0, out, top.length, pr.zip.length);
        return out;
    }

    /**
     * SOCKET_EXACT = a known hand-written socket-HTTP request, exactly (named by fingerprint-names.socket-http).
     * SOCKET_LIKE = the same layout with other headers (another client with its own HTTP code): flagged, not named.
     */
    enum HttpKind { SOCKET_EXACT, SOCKET_LIKE, JAVA, PROXIED, OTHER }

    /** The only headers the known socket client puts between Host and Connection: the game's own download headers. */
    private static final Set<String> GAME_HEADERS = Set.of("x-minecraft-username", "x-minecraft-uuid", "x-minecraft-version",
            "x-minecraft-version-id", "x-minecraft-pack-format", "user-agent");

    /** Which HTTP stack wrote this request, by the order and set of its header lines. */
    static HttpKind classify(String req) {
        String[] l = req.strip().split(CRLF);
        if (l.length < 4) return HttpKind.OTHER;
        String last = l[l.length - 1], second = l[l.length - 2], third = l[l.length - 3];
        // known socket client: GET | Host | game headers | [Proxy-Authorization] | (Proxy-)Connection: keep-alive | Accept: */*
        if (l[1].startsWith("Host: ") && last.equals("Accept: */*")
                && (second.equals("Connection: keep-alive") || second.equals("Proxy-Connection: keep-alive"))) {
            boolean proxied = second.startsWith("Proxy-");
            if (proxied != l[0].matches("GET https?://\\S+ HTTP/1\\.1")) return HttpKind.SOCKET_LIKE;
            if (!proxied && !l[0].matches("GET /\\S* HTTP/1\\.1")) return HttpKind.SOCKET_LIKE;
            Set<String> names = new java.util.HashSet<>();
            for (int i = 2; i < l.length - 2; i++) {
                int c = l[i].indexOf(": ");
                if (c <= 0) return HttpKind.SOCKET_LIKE;
                String n = l[i].substring(0, c);
                if (proxied && n.equals("Proxy-Authorization") && i == l.length - 3) continue;
                if (!GAME_HEADERS.contains(n.toLowerCase(Locale.ROOT)) || !names.add(n.toLowerCase(Locale.ROOT))) return HttpKind.SOCKET_LIKE;
            }
            // the game always sends these two; that client passes the game's headers through unchanged
            if (!names.contains("user-agent") || !names.contains("x-minecraft-username")) return HttpKind.SOCKET_LIKE;
            return HttpKind.SOCKET_EXACT;
        }
        // an absolute URI means the request went through an HTTP proxy the player set up: order not comparable
        if (l[0].matches("GET https?://.*")) return HttpKind.PROXIED;
        // Java HttpURLConnection: GET | headers | Host | Accept | Connection: keep-alive
        if (third.startsWith("Host: ") && second.startsWith("Accept: ") && last.equals("Connection: keep-alive"))
            return HttpKind.JAVA;
        return HttpKind.OTHER;
    }

    private static byte[] makePack(String token) throws Exception {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(bo)) {
            z.putNextEntry(new ZipEntry("pack.mcmeta"));
            z.write(("{\"pack\":{\"description\":\"check " + token + "\",\"min_format\":1,\"max_format\":9999,\"pack_format\":80}}")
                    .getBytes(StandardCharsets.UTF_8));
            z.closeEntry();
        }
        return bo.toByteArray();
    }

    // ================================================================ events
    private boolean exempt(Player p) {
        if (p.hasPermission("clientguard.bypass")) return true;
        if (data.isSet("exempt." + p.getUniqueId())) return true;                       // /cg exempt
        if (network != null && network.exempt.contains(p.getUniqueId())) return true;   // /cg exempt on another server
        String prefix = getConfig().getString("exempt-uuid-prefix", "");
        if (!prefix.isEmpty() && p.getUniqueId().toString().startsWith(prefix)) return true;
        String brand = p.getClientBrandName();
        if (brand != null) for (String b : getConfig().getStringList("exempt-brands"))
            if (brand.toLowerCase(Locale.ROOT).contains(b.toLowerCase(Locale.ROOT))) return true;
        return false;
    }

    @EventHandler public void onJoin(PlayerJoinEvent e) {
        Player p = e.getPlayer();
        Session joined = new Session();
        sessions.put(p.getUniqueId(), joined);
        if (network.on()) network.load(p.getUniqueId(), rec -> {
            if (rec != null) joined.networkCleanAt = rec.cleanAt();
            applyNetwork(p, joined, rec);
        });
        if (serverPacks.on()) Bukkit.getScheduler().runTaskLater(this, () -> {
            if (!p.isOnline() || exempt(p)) return;
            ServerPacks.Hit h = serverPacks.lastHit.get(p.getUniqueId());
            boolean fresh = h != null && System.currentTimeMillis() - h.at < 600_000L;
            applyServerPack(p, joined, fresh ? h : null);       // cached pack: no new download, use the last one
        }, 40L);
        if (!getConfig().getBoolean("probe-on-join", true)) return;
        Bukkit.getScheduler().runTaskLater(this, () -> {
            if (!p.isOnline()) return;
            // passed recently here or on another server of the network: not checked again
            long last = Math.max(data.getLong(p.getUniqueId() + ".clean", 0), joined.networkCleanAt);
            long hours = getConfig().getLong("recheck-hours", 12);
            if (hours > 0 && System.currentTimeMillis() - last < hours * 3600_000L) return;
            if (exempt(p)) { Session s = sessions.get(p.getUniqueId()); if (s != null) s.exempt = true; return; }
            startProbe(p);
        },
                getConfig().getLong("join-delay-ticks", 60));
    }

    // the players window: nothing can be taken out of it
    @EventHandler(ignoreCancelled = false) public void onMenuClick(org.bukkit.event.inventory.InventoryClickEvent e) {
        if (!(e.getInventory().getHolder(false) instanceof PlayersMenu menu)) return;
        e.setCancelled(true);
        if (e.getClickedInventory() == e.getView().getTopInventory()) menu.click(e.getRawSlot(), e.getClick());
    }

    @EventHandler public void onMenuDrag(org.bukkit.event.inventory.InventoryDragEvent e) {
        if (e.getInventory().getHolder(false) instanceof PlayersMenu) e.setCancelled(true);
    }

    @EventHandler public void onQuit(PlayerQuitEvent e) {
        Probe pr = probes.remove(e.getPlayer().getUniqueId());
        if (pr != null) byToken.remove(pr.token);
        sessions.remove(e.getPlayer().getUniqueId());
    }

    /** Channels a proxy (BungeeCord, Velocity) or the game itself registers for every player: not the client's mods. */
    private boolean proxyChannel(String ch) {
        String c = ch.toLowerCase(Locale.ROOT);
        if (c.equals("bungeecord") || c.startsWith("bungeecord:") || c.startsWith("velocity:") || c.startsWith("minecraft:")) return true;
        for (String x : getConfig().getStringList("ignored-channels")) if (c.equalsIgnoreCase(x)) return true;
        return false;
    }

    @EventHandler public void onChannel(PlayerRegisterChannelEvent e) {
        Session s = sessions.get(e.getPlayer().getUniqueId());
        if (s != null && !proxyChannel(e.getChannel())) s.channels.add(e.getChannel());
    }

    @EventHandler public void onTab(AsyncTabCompleteEvent e) {
        if (!(e.getSender() instanceof Player p) || !e.isCommand()) return;
        String buf = e.getBuffer();
        Session s = sessions.get(p.getUniqueId());
        if (s == null) return;
        // plugin scanners send these; vanilla never asks the server to complete a bare command name,
        // so none of them can come from a vanilla client
        if (SCAN_PROBES.contains(buf) && s.scanProbes.add(buf) && s.scanProbes.size() == SCAN_PROBE_MIN) {
            Bukkit.getScheduler().runTask(this, () -> {
                if (!p.isOnline() || exempt(p)) return;
                addReason(p, s, "scan-probes", "sent plugin-scan probes " + s.scanProbes);
                judge(p, s);
            });
        }
        if (!buf.startsWith("/") || buf.contains(" ")) return;
        int n;
        synchronized (s) { n = ++s.commandScans; }
        if (n == getConfig().getInt("command-scan-threshold", 10)) {
            Bukkit.getScheduler().runTask(this, () -> {
                if (!p.isOnline() || exempt(p)) return;
                addReason(p, s, "command-scan", "asked the server to complete " + n + "+ bare command names (plugin scanner)");
                judge(p, s);
            });
        }
    }

    @EventHandler public void onPackStatus(PlayerResourcePackStatusEvent e) {
        Probe pr = probes.get(e.getPlayer().getUniqueId());
        if (pr == null || !pr.packId.equals(e.getID())) return;
        boolean first;
        synchronized (pr.statuses) { first = pr.statuses.isEmpty(); pr.statuses.add(e.getStatus()); }
        Player p = e.getPlayer();
        // the prompt is gone once answered: only now is it safe to open (and force-close) the sign editor,
        // which would otherwise close the prompt too
        if (first) startSign(p, pr, 10L);
        if (e.getStatus() == Status.DECLINED && packRequired()) {
            // a vanilla client leaves the server by itself when it declines a required pack
            Bukkit.getScheduler().runTaskLater(this, () -> {
                if (!p.isOnline() || exempt(p)) return;
                Session s = sessions.get(p.getUniqueId());
                if (s == null) return;
                addReason(p, s, "pack-declined-stayed", "declined a REQUIRED pack and stayed connected (vanilla disconnects)");
                judge(p, s);
            }, 100L);
        }
        if (e.getStatus() != Status.ACCEPTED && e.getStatus() != Status.DOWNLOADED) maybeFinishSoon(p, pr);
    }

    /** While the pack prompt is open a vanilla player cannot look around or type: doing so means it was never shown. */
    private void promptActivity(Player p, String what) {
        Probe pr = probes.get(p.getUniqueId());
        if (pr == null || pr.zip == null || pr.activeWhilePrompt != null || pr.signStarted) return;
        synchronized (pr.statuses) { if (!pr.statuses.isEmpty()) return; }
        if (System.currentTimeMillis() - pr.pushedAt < 2000) return;    // give the prompt time to appear
        pr.activeWhilePrompt = what;
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onPromptMove(PlayerMoveEvent e) {
        Probe pr = probes.get(e.getPlayer().getUniqueId());
        if (pr == null || pr.zip == null || e.getPlayer().isInsideVehicle()) return;
        if (System.currentTimeMillis() - pr.pushedAt < 2000) return;
        Location to = e.getTo();
        if (!pr.baseSet) { pr.baseSet = true; pr.baseYaw = to.getYaw(); pr.basePitch = to.getPitch(); return; }
        float dy = Math.abs(((to.getYaw() - pr.baseYaw) % 360 + 540) % 360 - 180), dp = Math.abs(to.getPitch() - pr.basePitch);
        if (dy > 3 || dp > 3) promptActivity(e.getPlayer(), "turned the camera");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPromptCommand(PlayerCommandPreprocessEvent e) { promptActivity(e.getPlayer(), "typed a command"); }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPromptChat(io.papermc.paper.event.player.AsyncChatEvent e) {
        Player p = e.getPlayer();
        Bukkit.getScheduler().runTask(this, () -> promptActivity(p, "typed in chat"));
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onVirtualSign(UncheckedSignChangeEvent e) {
        Probe pr = probes.get(e.getPlayer().getUniqueId());
        if (pr == null || pr.signAt == null) return;
        var pos = e.getEditedBlockPosition();
        if (pos.blockX() != pr.signAt.getBlockX() || pos.blockY() != pr.signAt.getBlockY() || pos.blockZ() != pr.signAt.getBlockZ()) return;
        e.setCancelled(true);
        List<Component> lines = e.lines();
        String[] out = new String[4];
        for (int i = 0; i < 4; i++) out[i] = i < lines.size() && lines.get(i) != null ? PLAIN.serialize(lines.get(i)) : "";
        pr.signLines = out;
        restoreSignBlock(e.getPlayer(), pr);
        maybeFinishSoon(e.getPlayer(), pr);
    }

    // ================================================================ the probe
    public void startProbe(Player p) { startProbe(p, true); }

    /** withPack false (/cg check, the players window): sign + brand checks only, no resource-pack prompt. */
    public void startProbe(Player p, boolean withPack) {
        if (probes.containsKey(p.getUniqueId())) return;
        sessions.computeIfAbsent(p.getUniqueId(), k -> new Session()).checking = true;
        Probe pr = new Probe(p);
        probes.put(p.getUniqueId(), pr);

        // fake-link check: a pack that cannot exist. Vanilla rejects it silently, pack spoofers claim they loaded it.
        if (getConfig().getBoolean("fake-link-probe", true) && !exempt(p)) {
            try {
                FakeLink.send(p, pr.linkAnswers::add);
                pr.linkSent = true;
            } catch (Exception ex) {
                getLogger().warning("fake-link check for " + p.getName() + " failed: " + ex);
            }
        }

        if (withPack && getConfig().getBoolean("pack.enabled", true) && (httpServer != null || gamePortHooked)) {
            try {
                pr.zip = makePack(pr.token);
                pr.url = packBase(p) + "/cg/" + pr.token + ".zip";
                byToken.put(pr.token, pr);
                String sha1 = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-1").digest(pr.zip));
                ResourcePackInfo info = ResourcePackInfo.resourcePackInfo(pr.packId, URI.create(pr.url), sha1);
                p.sendResourcePacks(ResourcePackRequest.resourcePackRequest().packs(info).replace(false)
                        .required(packRequired())
                        .prompt(Component.text(getConfig().getString("pack.prompt", "Client check"))));
            } catch (Exception ex) {
                getLogger().warning("pack probe for " + p.getName() + " failed: " + ex);
            }
        }
        pr.pushedAt = System.currentTimeMillis();
        if (pr.zip == null) startSign(p, pr, 20L);                // no pack prompt: sign right away
        // no pack answer by the deadline: run the sign check now and finish shortly after
        Bukkit.getScheduler().runTaskLater(this, () -> {
            if (pr.finished) return;
            if (!pr.signStarted && startSign(p, pr, 1L)) Bukkit.getScheduler().runTaskLater(this, () -> finish(p, pr), 40L);
            else finish(p, pr);
        }, getConfig().getLong("result-timeout-ticks", 1200));
    }

    /** pack.required: true / false, or auto = force the probe pack only when the server forces its own pack
     *  (require-resource-pack in server.properties), so players are never forced where they are not already. */
    private boolean packRequired() {
        String v = String.valueOf(getConfig().get("pack.required", "auto")).trim().toLowerCase(Locale.ROOT);
        if (v.equals("true")) return true;
        if (v.equals("false")) return false;
        return Bukkit.getServer().isResourcePackRequired();
    }

    /** Starts the sign check once per probe. False when it is off. */
    private boolean startSign(Player p, Probe pr, long delay) {
        if (pr.signStarted || !getConfig().getBoolean("sign-probe", true)) return false;
        pr.signStarted = true;
        Bukkit.getScheduler().runTaskLater(this, () -> signProbe(p, pr), delay);
        return true;
    }

    /** Points for a finding. A weight missing from an older config.yml uses the built-in default, never 0. */
    int weight(String id) {
        String path = "weights." + id;
        if (getConfig().isSet(path)) return getConfig().getInt(path);
        var def = getConfig().getDefaults();
        return def != null ? def.getInt(path, 0) : 0;
    }

    private String packBase(Player p) {
        String pub = getConfig().getString("pack.public-url", "").trim();
        if (!pub.isEmpty()) return pub.replaceAll("/+$", "");
        String host = p.getVirtualHost() != null ? p.getVirtualHost().getHostString() : "";
        if (host == null || host.isBlank()) host = Bukkit.getIp().isBlank() ? "localhost" : Bukkit.getIp();
        try {                                       // a hosts-file name -> its IP (some clients want a literal IP match on LAN)
            InetAddress ip = InetAddress.getByName(host);
            if (!ip.isLoopbackAddress() && (ip.isSiteLocalAddress() || ip.isLinkLocalAddress())) host = ip.getHostAddress();
        } catch (Exception ignored) { }
        if (host.contains(":") && !host.startsWith("[")) host = "[" + host + "]";
        int port = gamePortHooked ? Bukkit.getPort() : getConfig().getInt("pack.http-port", 25569);
        return "http://" + host + ":" + port;
    }

    private void signProbe(Player p, Probe pr) {
        if (!p.isOnline() || pr.finished || probes.get(p.getUniqueId()) != pr) return;
        var top = p.getOpenInventory().getType();
        if (top != org.bukkit.event.inventory.InventoryType.CRAFTING && top != org.bukkit.event.inventory.InventoryType.CREATIVE) {
            Bukkit.getScheduler().runTaskLater(this, () -> signProbe(p, pr), 20L);   // a container is open: try later
            return;
        }
        Location feet = p.getLocation().getBlock().getLocation();
        Location at = hiddenSpot(feet);                                  // client-side only, out of sight if possible
        BlockData data = Bukkit.createBlockData(Material.OAK_SIGN);
        if (!(data.createBlockState() instanceof Sign sign)) return;
        var side = sign.getSide(Side.FRONT);
        side.line(0, Component.translatable("block.minecraft.stone"));   // vanilla translation: must resolve
        side.line(1, Component.keybind("key.jump"));                      // vanilla keybind: must resolve
        List<Component> a = new ArrayList<>(), b = new ArrayList<>();
        ConfigurationSection mods = getConfig().getConfigurationSection("mod-keys");
        if (mods != null) for (String name : mods.getKeys(false))
            pr.modProbes.add(new Probe.ModProbe(name, mods.getString(name, "x"), false));
        ConfigurationSection binds = getConfig().getConfigurationSection("mod-keybinds");
        if (binds != null) for (String name : binds.getKeys(false))
            pr.modProbes.add(new Probe.ModProbe(name, binds.getString(name, "x"), true));
        for (int i = 0; i < pr.modProbes.size(); i++) {
            Probe.ModProbe m = pr.modProbes.get(i);
            // a keybind that the client knows shows its bound key; an unknown one shows its raw name (vanilla)
            (i % 2 == 0 ? a : b).add(m.keybind() ? Component.keybind(m.key()) : Component.translatable(m.key(), "-"));
        }
        side.line(2, Component.join(net.kyori.adventure.text.JoinConfiguration.separator(Component.text("|")), a));
        side.line(3, Component.join(net.kyori.adventure.text.JoinConfiguration.separator(Component.text("|")), b));
        pr.signAt = at;
        p.sendBlockChange(at, data);
        p.sendBlockUpdate(at, sign);
        Location where = at;
        // Open and close in the same tick: both packets reach the client together, it handles them before its next
        // frame, so the editor is never drawn. Closing makes the client send the resolved text back.
        Bukkit.getScheduler().runTaskLater(this, () -> {
            if (p.isOnline() && !pr.finished && !p.isDead()) {
                pr.signOpened = true;
                if (!openCloseBundled(p, where)) {              // fallback: two packets in the same tick
                    p.openVirtualSign(Position.block(where), Side.FRONT);
                    p.closeInventory();
                }
                restoreSignBlock(p, pr);
            }
        }, 2L);
    }

    /** A block buried in solid ground under the player (nothing to see), else just above the head. */
    private static Location hiddenSpot(Location feet) {
        for (int dy = 2; dy <= 4; dy++) {
            Block b = feet.clone().subtract(0, dy, 0).getBlock();
            if (b.getType().isOccluding() && b.getRelative(0, 1, 0).getType().isOccluding()
                    && b.getRelative(0, -1, 0).getType().isOccluding()
                    && b.getRelative(1, 0, 0).getType().isOccluding() && b.getRelative(-1, 0, 0).getType().isOccluding()
                    && b.getRelative(0, 0, 1).getType().isOccluding() && b.getRelative(0, 0, -1).getType().isOccluding())
                return b.getLocation();
        }
        Location up = feet.clone().add(0, 2, 0);
        return up.getBlock().getType().isAir() ? up : feet;
    }

    /** Sends "open sign editor" + "close screen" as ONE bundle packet: the client handles a bundle in a single
     *  step, so no frame is ever drawn with the editor open, and closing makes it send the text back. */
    private boolean openCloseBundled(Player p, Location at) {
        try {
            Object handle = p.getClass().getMethod("getHandle").invoke(p);
            Object conn = handle.getClass().getField("connection").get(handle);
            ClassLoader cl = handle.getClass().getClassLoader();
            Class<?> bp = Class.forName("net.minecraft.core.BlockPos", true, cl);
            Object pos = bp.getConstructor(int.class, int.class, int.class).newInstance(at.getBlockX(), at.getBlockY(), at.getBlockZ());
            Object open = Class.forName("net.minecraft.network.protocol.game.ClientboundOpenSignEditorPacket", true, cl)
                    .getConstructor(bp, boolean.class).newInstance(pos, true);
            Object close = Class.forName("net.minecraft.network.protocol.game.ClientboundContainerClosePacket", true, cl)
                    .getConstructor(int.class).newInstance(0);
            Object bundle = Class.forName("net.minecraft.network.protocol.game.ClientboundBundlePacket", true, cl)
                    .getConstructor(Iterable.class).newInstance(List.of(open, close));
            Class<?> packet = Class.forName("net.minecraft.network.protocol.Packet", true, cl);
            conn.getClass().getMethod("send", packet).invoke(conn, bundle);
            return true;
        } catch (Throwable t) {
            if (!bundleWarned) { bundleWarned = true; getLogger().warning("bundled sign check unavailable, using two packets: " + t); }
            return false;
        }
    }
    private boolean bundleWarned;

    private void restoreSignBlock(Player p, Probe pr) {
        Location at = pr.signAt;
        if (at == null || !p.isOnline()) return;
        Block real = at.getBlock();
        p.sendBlockChange(at, real.getBlockData());
        BlockState st = real.getState();
        if (st instanceof TileState ts) p.sendBlockUpdate(at, ts);
    }

    private void maybeFinishSoon(Player p, Probe pr) {
        boolean packDone;
        synchronized (pr.statuses) {
            packDone = pr.zip == null || pr.statuses.stream().anyMatch(s -> s != Status.ACCEPTED && s != Status.DOWNLOADED);
        }
        boolean signDone = !getConfig().getBoolean("sign-probe", true) || pr.signLines != null;
        if (packDone && signDone) Bukkit.getScheduler().runTaskLater(this, () -> finish(p, pr), 20L);
    }

    private void finish(Player p, Probe pr) {
        if (pr.finished) return;
        pr.finished = true;
        probes.remove(pr.player, pr);
        Bukkit.getScheduler().runTaskLater(this, () -> byToken.remove(pr.token), 1200L);   // late retries still served
        if (!p.isOnline()) return;
        Session s = sessions.computeIfAbsent(p.getUniqueId(), k -> new Session());
        List<String> info = new ArrayList<>();

        // ---- fake link (how and why: see FakeLink)
        if (pr.linkSent) {
            List<String> link = new ArrayList<>(pr.linkAnswers);
            info.add("fake link: " + link);
            if (FakeLink.faked(link))
                addReason(p, s, "fake-link", "said a resource pack with an impossible link was loaded (fakes its pack answers)");
            s.linkSummary = FakeLink.faked(link) ? "claims it loaded a pack that cannot exist"
                    : link.isEmpty() ? "no answer" : "rejected, like vanilla";
        }

        // ---- pack
        List<Status> st;
        synchronized (pr.statuses) { st = new ArrayList<>(pr.statuses); }
        if (pr.zip != null) {
            boolean claimedLoaded = st.contains(Status.DOWNLOADED) || st.contains(Status.SUCCESSFULLY_LOADED);
            if (pr.httpRequest != null) {
                HttpKind kind = classify(pr.httpRequest);
                info.add("pack: " + kind + " " + st);
                if (kind == HttpKind.SOCKET_EXACT) addReason(p, s, "socket-http", "pack request matches a known socket-HTTP client exactly");
                else if (kind == HttpKind.SOCKET_LIKE) addReason(p, s, "custom-http", "pack fetched by hand-written socket HTTP code (not Java, not a known fingerprint)");
                else if (kind == HttpKind.OTHER) addReason(p, s, "other-http", "pack downloaded by a non-Java HTTP client");
                if (!pr.httpRequest.contains("X-Minecraft-Username:"))
                    addReason(p, s, "other-http", "pack request without the game's X-Minecraft headers");
            } else if (claimedLoaded) {
                addReason(p, s, "fake-pack-status", "reported the pack " + st + " without ever downloading it");
            } else if (st.contains(Status.FAILED_DOWNLOAD) || st.contains(Status.INVALID_URL)) {
                // the client said it could not download, yet it never even connected to the pack address
                addReason(p, s, "pack-refused", "refused the pack without connecting " + st + " (pack blocker)");
            } else if (st.isEmpty() && pr.activeWhilePrompt != null) {
                addReason(p, s, "pack-ignored", "never answered the pack prompt but " + pr.activeWhilePrompt
                        + " meanwhile (the prompt was hidden)");
            } else if (st.isEmpty()) {
                info.add("pack: no answer and no activity (AFK?) - no points");
            } else {
                info.add("pack: not downloaded " + st + " (declined / disabled - no points)");
            }
        }

        // ---- sign
        String brand = p.getClientBrandName();
        boolean saysVanilla = brand != null && brand.equalsIgnoreCase("vanilla");
        List<String> modsFound = new ArrayList<>();
        if (getConfig().getBoolean("sign-probe", true)) {
            if (pr.signLines == null) {
                // only when the editor was really opened on a living player (a dead player sees the death screen)
                if (pr.signOpened) addReason(p, s, "sign-ignored", "never answered the sign editor");
                else info.add("sign: not opened");
            } else {
                String[] l = pr.signLines;
                info.add("sign: " + String.join(" | ", l));
                boolean allEmpty = l[0].isEmpty() && l[1].isEmpty() && l[2].isEmpty() && l[3].isEmpty();
                if (allEmpty) addReason(p, s, "sign-ignored", "sent the sign back empty");
                else {
                    if (l[0].equals("block.minecraft.stone") || l[0].isEmpty())
                        addReason(p, s, "translation-blocked", "vanilla translation came back untranslated (translation blocker)");
                    if (l[1].equals("key.jump") || l[1].isEmpty())
                        addReason(p, s, "keybind-blocked", "vanilla keybind came back as its raw name (keybind blocker)");
                    String[] ga = l[2].split("\\|", -1), gb = l[3].split("\\|", -1);
                    for (int i = 0; i < pr.modProbes.size(); i++) {
                        String[] g = i % 2 == 0 ? ga : gb;
                        int idx = i / 2;
                        Probe.ModProbe m = pr.modProbes.get(i);
                        if (idx >= g.length || g[idx].isEmpty()) continue;
                        boolean found = m.keybind() ? !g[idx].equals(m.key()) : !g[idx].equals("-");
                        if (found && !modsFound.contains(m.mod())) modsFound.add(m.mod());
                    }
                    if (!modsFound.isEmpty()) info.add("mods: " + String.join(", ", modsFound));
                }
            }
        }

        // ---- brand
        Set<String> channels = s.channels;
        if (saysVanilla && (!modsFound.isEmpty() || !channels.isEmpty())) {
            addReason(p, s, "brand-spoof", "brand \"vanilla\" but " + (!modsFound.isEmpty() ? "mods " + modsFound : "")
                    + (!modsFound.isEmpty() && !channels.isEmpty() ? " and " : "") + (!channels.isEmpty() ? "channels " + channels : ""));
        } else if (brand != null && !saysVanilla) {
            addReason(p, s, "modded-brand", "brand \"" + brand + "\"");
            if (!modsFound.isEmpty()) addReason(p, s, "mod-found", "mods " + modsFound);
        }
        if (brand == null) info.add("no brand sent");
        synchronized (s) { s.mods.clear(); s.mods.addAll(modsFound); }
        checkKnownCheat(p, s, brand, saysVanilla);

        log(p.getName() + " probe: client " + identify(p, s) + " | score " + s.score() + " " + s.reasons.keySet()
                + " | " + String.join(" ; ", info));
        if (pr.httpRequest != null) log("  request from " + pr.httpFrom + ": " + pr.httpRequest.strip().replace(CRLF, " \\n "));
        if (pr.zip != null || "-".equals(s.packSummary)) s.packSummary = pr.zip == null ? "not checked" : pr.httpRequest != null
                ? switch (classify(pr.httpRequest)) {
                    case JAVA -> "downloaded (vanilla Java HTTP)";
                    case SOCKET_EXACT -> "downloaded (known cheat-client fingerprint)";
                    case SOCKET_LIKE -> "downloaded (hand-written HTTP)";
                    case PROXIED -> "downloaded (through an HTTP proxy)";
                    case OTHER -> "downloaded (other HTTP client)";
                  }
                : st.isEmpty() ? "no answer" : st.toString().toLowerCase(Locale.ROOT);
        s.signSummary = pr.signLines == null ? (pr.signOpened ? "no answer" : "not opened")
                : s.reasons.containsKey("translation-blocked") || s.reasons.containsKey("keybind-blocked") ? "blocked" : "answered";
        s.checkedAt = System.currentTimeMillis();
        s.checking = false;
        s.shownNow = false;
        judge(p, s);
        boolean clean = s.score() < getConfig().getInt("alert-score", 3);
        if (clean && getConfig().getBoolean("chat-every-check", true)) { staffChat(Messages.line(this, p, s)); s.shownNow = true; }
        // whoever asked for this check always gets the answer, also inside the alert cooldown
        List<CommandSender> asked = requesters.remove(p.getUniqueId());
        String perm = getConfig().getString("alert-permission", "clientguard.alerts");
        if (asked != null) for (CommandSender c : asked)
            if (!s.shownNow || !c.hasPermission(perm) || !(c instanceof Player)) c.sendMessage(Messages.line(this, p, s));
        recordHistory(p, s);
        if (s.score() < getConfig().getInt("alert-score", 3)) {
            data.set(p.getUniqueId() + ".clean", System.currentTimeMillis());
            data.set(p.getUniqueId() + ".name", p.getName());
            saveData();
            if (network != null) network.markClean(p.getUniqueId(), p.getName());
        }
    }

    final Map<UUID, Map<String, String>> details = new ConcurrentHashMap<>();

    private void addReason(Player p, Session s, String id, String text) {
        int w = weight(id);
        synchronized (s) { s.reasons.merge(id, w, Math::max); if (w > 0) s.localPoints = true; }
        details.computeIfAbsent(p.getUniqueId(), k -> new ConcurrentHashMap<>()).put(id, text);
    }

    /** Reasons that mean the client hides or fakes something. */
    private static final List<String> HIDING = List.of("fake-pack-status", "fake-link", "translation-blocked", "keybind-blocked",
            "brand-spoof", "pack-refused", "other-http", "custom-http", "sign-ignored");

    /** First "client-names" entry (in config order: hacked clients first, loaders last) found in any of the texts. */
    private String lookup(List<String> texts) {
        ConfigurationSection map = getConfig().getConfigurationSection("client-names");
        if (map == null) return null;
        for (String key : map.getKeys(false)) {
            String k = key.toLowerCase(Locale.ROOT);
            for (String t : texts) if (t != null && t.toLowerCase(Locale.ROOT).contains(k)) return map.getString(key);
        }
        return null;
    }

    /** A client named in cheat-clients (found in its brand, channels or mod translations) is flagged, not just named. */
    private void checkKnownCheat(Player p, Session s, String brand, boolean vanillaBrand) {
        List<String> mods;
        synchronized (s) { mods = new ArrayList<>(s.mods); }
        String name = lookup(texts(s, mods, brand, vanillaBrand));
        if (name == null) return;
        for (String cheat : getConfig().getStringList("cheat-clients")) {
            if (cheat.equalsIgnoreCase(name)) {
                String where = !mods.isEmpty() ? "mods " + mods : !s.channels.isEmpty() ? "channels " + s.channels : "brand \"" + brand + "\"";
                addReason(p, s, "known-cheat", name + " recognised by its " + where);
                return;
            }
        }
    }

    private static List<String> texts(Session s, List<String> mods, String brand, boolean vanillaBrand) {
        List<String> texts = new ArrayList<>(mods);
        texts.addAll(s.channels);
        if (!vanillaBrand && brand != null) texts.add(brand);
        return texts;
    }

    /** The client's name as far as the checks can tell, e.g. "Meteor Client", "Lunar Client", "Fabric (with Sodium)". */
    String identify(Player p, Session s) {
        if (s.networkClient != null && !s.localPoints) return s.networkClient;   // flagged on another server
        String brand = p.getClientBrandName();
        boolean vanillaBrand = brand != null && brand.equalsIgnoreCase("vanilla");
        List<String> mods;
        synchronized (s) { mods = new ArrayList<>(s.mods); }
        boolean hiding = HIDING.stream().anyMatch(s.reasons::containsKey);
        boolean scanned = s.reasons.containsKey("scan-probes");
        boolean scanner = scanned || s.reasons.containsKey("command-scan");
        boolean socketHttp = s.reasons.containsKey("socket-http");
        // a bot or headless client renders no screens: it never answers the sign editor, and fakes or skips the pack
        boolean bot = s.reasons.containsKey("sign-ignored") && (s.reasons.containsKey("fake-pack-status")
                || s.reasons.containsKey("pack-ignored") || brand == null);

        String known = getConfig().getString("fingerprint-names.socket-http", "Packet client");
        String scanName = getConfig().getString("fingerprint-names.scan-probes", "");
        String name;
        if (socketHttp && scanned) name = known + " (confirmed: download fingerprint + plugin scan)";
        else if (socketHttp) name = known + " (download fingerprint)";
        else if (scanned && !scanName.isBlank()) name = "likely " + scanName + " (plugin-scan probes)";
        else if (bot && lookup(texts(s, mods, brand, vanillaBrand)) == null)
            name = "Bot / headless client" + (vanillaBrand ? " posing as Vanilla" : "");
        else if (s.reasons.containsKey("custom-http") && lookup(texts(s, mods, brand, vanillaBrand)) == null)
            name = "Modified client with its own download code" + (vanillaBrand ? " posing as Vanilla" : "");
        else {
            // brand, plugin channels and mods are all searched; config order makes a hacked client beat its loader
            name = lookup(texts(s, mods, brand, vanillaBrand));
            if (name == null) {
                if (brand == null) name = "Unknown client (no brand sent)";
                else if (vanillaBrand) name = (hiding || scanner || !mods.isEmpty() || !s.channels.isEmpty())
                        ? "Modified client posing as Vanilla" : "Vanilla";
                else name = "Unknown client (brand \"" + brand + "\")";
            } else if (vanillaBrand) {
                name = name + " posing as Vanilla";
            }
        }
        StringBuilder out = new StringBuilder(name);
        if (!mods.isEmpty()) out.append(" (with ").append(String.join(", ", mods)).append(")");
        List<String> tags = new ArrayList<>();
        if (hiding && !socketHttp) tags.add("hides itself");
        if (scanner) tags.add("plugin scanner");
        if (!tags.isEmpty()) out.append(" [").append(String.join(", ", tags)).append("]");
        return out.toString();
    }

    /** To everyone with the alert permission (ops by default). */
    private void staffChat(Component c) {
        String perm = getConfig().getString("alert-permission", "clientguard.alerts");
        for (Player staff : Bukkit.getOnlinePlayers()) if (staff.hasPermission(perm)) staff.sendMessage(c);
    }

    private void judge(Player p, Session s) {
        int score = s.score();
        Map<String, String> d = details.getOrDefault(p.getUniqueId(), Map.of());
        List<String> scored = new ArrayList<>();
        s.reasons.forEach((id, w) -> { if (w > 0) scored.add(id + "(+" + w + "): " + d.getOrDefault(id, "")); });
        String client = identify(p, s);
        if (score >= getConfig().getInt("alert-score", 3)) {
            String msg = "[ClientGuard] " + p.getName() + " is using " + client + " - score " + score + " - " + String.join("; ", scored);
            boolean quiet = quiet(p.getUniqueId(), score);           // already announced, or /cg suppress
            log((quiet ? "ALERT (not repeated) " : "ALERT ") + msg);
            if (!quiet) { staffChat(Messages.line(this, p, s)); noteAlert(p.getUniqueId(), score); s.shownNow = true; }
            s.alerted = true;
            if (s.localPoints && score > s.networkWritten && network != null) {      // share it with the network
                s.networkWritten = score;
                Map<String, Integer> rs; synchronized (s) { rs = new LinkedHashMap<>(s.reasons); }
                network.flagged(p, client, score, rs, new LinkedHashMap<>(d), !quiet);
            }
        }
    }

    // ================================================================ network-wide results
    /** A flag stored by any server of the network counts here too. */
    private void applyNetwork(Player p, Session s, NetworkStore.Record rec) {
        if (rec == null || !p.isOnline() || sessions.get(p.getUniqueId()) != s || exempt(p)) return;
        long days = getConfig().getLong("network.remember-days", 30);
        if (rec.score() < getConfig().getInt("alert-score", 3)) return;
        if (days > 0 && System.currentTimeMillis() - rec.updated() > days * 86_400_000L) return;
        String when = new java.text.SimpleDateFormat("dd MMM HH:mm").format(new java.util.Date(rec.updated()));
        String where = rec.server().equals(network.server) ? "here" : "on " + rec.server();
        Map<String, String> d = details.computeIfAbsent(p.getUniqueId(), k -> new ConcurrentHashMap<>());
        synchronized (s) {
            rec.reasons().forEach((id, w) -> {
                s.reasons.merge(id, w, Math::max);
                d.putIfAbsent(id, "(" + where + ", " + when + ") " + rec.details().getOrDefault(id, ""));
            });
        }
        s.networkClient = rec.client() + " (flagged " + where + ", " + when + ")";
        if (s.checkedAt == 0) s.checkedAt = rec.updated();
        log("network: " + p.getName() + " was flagged " + where + " at " + when + ": " + rec.client() + " score " + rec.score());
        judge(p, s);
    }

    /** Every few seconds: this server's players and their results, for /cg players on every server. */
    private void publishOnline() {
        if (network == null || !network.on()) return;
        List<NetworkStore.Online> rows = new ArrayList<>();
        for (Player p : Bukkit.getOnlinePlayers()) {
            Session s = sessions.get(p.getUniqueId());
            Messages.State st = Messages.state(this, p, s);
            String enc = "";
            if (s != null) { Map<String, Integer> rs; synchronized (s) { rs = new LinkedHashMap<>(s.reasons); }
                enc = NetworkStore.encode(rs, details.getOrDefault(p.getUniqueId(), Map.of())); }
            rows.add(new NetworkStore.Online(p.getUniqueId(), p.getName(), network.server, s == null ? "-" : identify(p, s),
                    st.name(), s == null ? 0 : s.score(), enc, String.valueOf(p.getClientBrandName()), 0));
        }
        network.publish(rows);
    }

    /** Every finished check, for /cg history: in the network database, or in players.yml (last 20). */
    private void recordHistory(Player p, Session s) {
        Map<String, Integer> rs; synchronized (s) { rs = new LinkedHashMap<>(s.reasons); }
        String client = identify(p, s);
        if (network != null && network.on()) {
            network.addHistory(p.getUniqueId(), p.getName(), client, s.score(),
                    NetworkStore.encode(rs, details.getOrDefault(p.getUniqueId(), Map.of())));
            return;
        }
        List<String> h = new ArrayList<>(data.getStringList(p.getUniqueId() + ".history"));
        h.add(0, System.currentTimeMillis() + "\t" + client + "\t" + s.score() + "\t"
                + String.join(", ", rs.entrySet().stream().filter(e -> e.getValue() > 0).map(Map.Entry::getKey).toList()));
        while (h.size() > 20) h.remove(h.size() - 1);
        data.set(p.getUniqueId() + ".history", h);
        data.set(p.getUniqueId() + ".name", p.getName());
        saveData();
    }

    private UUID uuidOf(String name) {
        Player on = Bukkit.getPlayerExact(name);
        if (on != null) return on.getUniqueId();
        var off = Bukkit.getOfflinePlayerIfCached(name);
        return off != null ? off.getUniqueId() : null;
    }

    private final Map<UUID, long[]> localLastAlert = new ConcurrentHashMap<>();
    private final Map<UUID, List<CommandSender>> requesters = new ConcurrentHashMap<>();

    /** /cg check and right-click in the window: a check without the pack; the result goes to whoever asked. */
    void requestCheck(Player p, CommandSender by) {
        requesters.computeIfAbsent(p.getUniqueId(), k -> new java.util.concurrent.CopyOnWriteArrayList<>()).add(by);
        startProbe(p, false);
        by.sendMessage(Messages.note("Checking " + p.getName() + " (no resource pack) - result in a few seconds."));
    }

    private void noteAlert(UUID id, int score) {
        long[] v = {System.currentTimeMillis(), score};
        localLastAlert.put(id, v);
        if (network != null) network.noteAlert(id, v[0], score);
    }

    /** True = do not show this alert: the player is suppressed (/cg suppress), or the same finding was already
     *  announced on any server within alert-cooldown-minutes (no repeat when they change zones). */
    boolean quiet(UUID id, int score) {
        long now = System.currentTimeMillis();
        if (data.getLong("suppress." + id + ".until", 0) > now) return true;
        if (network != null && network.suppressed.getOrDefault(id, 0L) > now) return true;
        long cool = getConfig().getLong("alert-cooldown-minutes", 60) * 60_000L;
        for (long[] last : new long[][]{localLastAlert.get(id), network == null ? null : network.lastAlert.get(id)})
            if (last != null && now - last[0] < cool && score <= last[1]) return true;
        return false;
    }

    /** An alert written by another server of the network. */
    void networkAlert(String from, String name, String client, int score, String enc) {
        Map<String, Integer> rs = new LinkedHashMap<>(); Map<String, String> ds = new LinkedHashMap<>();
        NetworkStore.decode(enc, rs, ds);
        log("ALERT (" + from + ") " + name + " is using " + client + " - score " + score);
        staffChat(Messages.networkLine(from, name, client, score, rs, ds));
    }

    // ================================================================ commands
    @Override public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (args.length == 0) { Messages.help(sender, label); return true; }
        switch (args[0].toLowerCase(Locale.ROOT)) {
            case "reload" -> {
                reloadConfig();
                stopPackServer();
                startPackServer();
                network.stop();
                network = new NetworkStore(this);
                network.start();
                sender.sendMessage("ClientGuard reloaded.");
            }
            case "check" -> {
                Player p = args.length > 1 ? Bukkit.getPlayerExact(args[1]) : null;
                if (p == null) { sender.sendMessage(Messages.error("Player not online.")); return true; }
                requestCheck(p, sender);
            }
            case "info" -> {
                Player p = args.length > 1 ? Bukkit.getPlayerExact(args[1]) : null;
                if (p == null) { sender.sendMessage(Messages.error("Player not online.")); return true; }
                Messages.info(this, sender, p, sessions.computeIfAbsent(p.getUniqueId(), k -> new Session()));
            }
            case "points", "score", "explain" -> Messages.points(this, sender);
            case "history" -> {
                if (args.length < 2) { sender.sendMessage(Messages.error("/cg history <player>")); return true; }
                if (network.on()) network.history(args[1], list -> Messages.history(sender, args[1], list));
                else {
                    UUID id = uuidOf(args[1]);
                    List<NetworkStore.Hist> list = new ArrayList<>();
                    if (id != null) for (String line : data.getStringList(id + ".history")) {
                        String[] f = line.split("\t", 4);
                        if (f.length == 4) list.add(new NetworkStore.Hist(Long.parseLong(f[0]), "here", f[1], Integer.parseInt(f[2]), f[3]));
                    }
                    Messages.history(sender, args[1], list);
                }
            }
            case "exempt" -> {
                if (args.length < 2) {
                    var sec = data.getConfigurationSection("exempt");
                    List<String> names = new ArrayList<>();
                    if (sec != null) for (String k : sec.getKeys(false)) names.add(sec.getString(k));
                    sender.sendMessage(Messages.note("Exempt here: " + (names.isEmpty() ? "nobody" : String.join(", ", names))
                            + (network.on() ? " | network-wide: " + network.exempt.size() + " players" : "")
                            + ". Toggle with /cg exempt <player>."));
                    return true;
                }
                UUID id = uuidOf(args[1]);
                if (id == null) { sender.sendMessage(Messages.error("Unknown player (never joined this server): " + args[1])); return true; }
                boolean now = !(data.isSet("exempt." + id) || network.exempt.contains(id));
                data.set("exempt." + id, now ? args[1] : null);
                saveData();
                network.setExempt(id, args[1], sender.getName(), now);
                Session cur = sessions.get(id);
                if (cur != null) cur.exempt = now;
                sender.sendMessage(Messages.note(args[1] + (now ? " is now exempt: never checked or flagged" : " is no longer exempt")
                        + (network.on() ? " (whole network)." : ".")));
            }
            case "loadtest" -> {
                if (!network.on()) { sender.sendMessage(Messages.error("Load test needs network: enabled (it uses the database).")); return true; }
                int n = args.length > 1 ? Math.max(1, Math.min(5000, Integer.parseInt(args[1]))) : 500;
                sender.sendMessage(Messages.note("Load test: " + n + " fake players on server \"loadtest\"..."));
                double msptBefore = Bukkit.getAverageTickTime();
                network.loadTest(n, t -> {
                    String res = "database write " + t[0] + " ms, read " + t[1] + " ms (off the main thread), " + t[2] + " fake players seen";
                    if (sender instanceof Player viewer) {
                        long a = System.nanoTime();
                        new PlayersMenu(this, viewer).open(0);
                        long ms = (System.nanoTime() - a) / 1_000_000;
                        res += "; window opened in " + ms + " ms";
                    }
                    res += String.format("; tick time %.1f ms before, %.1f ms now (50 ms = lag)", msptBefore, Bukkit.getAverageTickTime());
                    log("loadtest " + n + ": " + res);
                    sender.sendMessage(Messages.note(res + ". The fake players vanish within a minute."));
                });
            }
            case "suppress", "mute" -> {
                if (args.length < 2) {
                    List<String> names = new ArrayList<>();
                    var sec = data.getConfigurationSection("suppress");
                    long now = System.currentTimeMillis();
                    if (sec != null) for (String k : sec.getKeys(false))
                        if (sec.getLong(k + ".until", 0) > now) names.add(sec.getString(k + ".name"));
                    sender.sendMessage(Messages.note("Alerts hidden until midnight: " + (names.isEmpty() ? "nobody" : String.join(", ", names))
                            + (network.on() ? " | network-wide: " + network.suppressed.size() : "") + ". Toggle with /cg suppress <player>."));
                    return true;
                }
                UUID id = uuidOf(args[1]);
                if (id == null) { sender.sendMessage(Messages.error("Unknown player (never joined this server): " + args[1])); return true; }
                long now = System.currentTimeMillis();
                boolean on = !(data.getLong("suppress." + id + ".until", 0) > now || network.suppressed.getOrDefault(id, 0L) > now);
                long until = on ? java.time.LocalDate.now().plusDays(1).atStartOfDay(java.time.ZoneId.systemDefault()).toInstant().toEpochMilli() : 0;
                data.set("suppress." + id, on ? Map.of("name", args[1], "until", until) : null);
                saveData();
                network.setSuppress(id, args[1], sender.getName(), until);
                sender.sendMessage(Messages.note(on ? "Alerts for " + args[1] + " are hidden until midnight" + (network.on() ? " on the whole network" : "")
                        + ". Still logged and shown in /cg players." : "Alerts for " + args[1] + " are shown again."));
            }
            case "lookup" -> {
                if (args.length < 2) { sender.sendMessage(Messages.error("/cg lookup <player>")); return true; }
                if (!network.on()) { sender.sendMessage(Messages.error("Network results are off (network.enabled in config.yml).")); return true; }
                network.loadByName(args[1], rec -> sender.sendMessage(rec == null
                        ? Messages.note(args[1] + " has no stored flag on the network.")
                        : Messages.networkLine(rec.server(), rec.name(), rec.client(), rec.score(), rec.reasons(), rec.details())));
            }
            case "clear" -> {
                if (args.length < 2) { sender.sendMessage(Messages.error("/cg clear <player>")); return true; }
                network.loadByName(args[1], rec -> {
                    UUID id = rec != null ? rec.uuid() : Bukkit.getOfflinePlayer(args[1]).getUniqueId();
                    network.clear(id, () -> {
                        data.set(id + ".wrap", null);
                        data.set(id + ".history", null);
                        data.set(id + ".clean", null);
                        saveData();
                        Session cur = sessions.get(id);
                        if (cur != null) { synchronized (cur) { cur.reasons.clear(); } cur.networkClient = null; cur.alerted = false; cur.localPoints = false; cur.networkWritten = 0; }
                        sender.sendMessage(Messages.note("Cleared " + args[1] + ": flag and history removed" + (network.on() ? " on the whole network." : ".")));
                    });
                });
            }
            case "players", "gui", "menu", "list" -> {
                if (!(sender instanceof Player viewer)) { sender.sendMessage("Open it in game."); return true; }
                new PlayersMenu(this, viewer).open(0);
            }
            default -> Messages.help(sender, label);
        }
        return true;
    }

    @Override public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (args.length == 1) return List.of("players", "check", "info", "history", "lookup", "suppress", "exempt", "clear", "points", "reload");
        if (args.length == 2) return Bukkit.getOnlinePlayers().stream().map(Player::getName).toList();
        return List.of();
    }

    // ================================================================ storage / log
    private void saveData() {
        try { data.save(dataFile); } catch (Exception e) { getLogger().warning("players.yml: " + e.getMessage()); }
    }

    private synchronized void log(String s) {
        getLogger().info(s);
        try (FileWriter fw = new FileWriter(new File(getDataFolder(), "detections.log"), true)) {
            fw.write(LocalDateTime.now().withNano(0) + " " + s + System.lineSeparator());
        } catch (Exception ignored) { }
    }
}

package clientguard;

import org.bukkit.Bukkit;
import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.entity.Player;

import java.io.File;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

/**
 * Network-wide results: every server of a network writes its findings to ONE database (MySQL, or an SQLite file
 * the servers share) and reads them when a player joins, so a player flagged on one server is flagged on all.
 * New alerts from the other servers are shown to this server's staff. All database work runs off the main thread.
 */
final class NetworkStore {
    /** A stored player result. reasons: id -> points, details: id -> text. */
    record Record(UUID uuid, String name, String client, int score, Map<String, Integer> reasons,
                  Map<String, String> details, String server, long updated, long cleanAt) { }

    /** A player online somewhere on the network, as its server last reported it (every few seconds). */
    record Online(UUID uuid, String name, String server, String client, String state, int score, String reasons,
                  String brand, long updated) { }

    /** One past check. */
    record Hist(long at, String server, String client, int score, String reasons) { }

    /** Refreshed every poll: who is online where, every stored flag, the network exempt list. */
    volatile List<Online> online = List.of();
    volatile List<Record> flaggedAll = List.of();
    volatile Set<UUID> exempt = Set.of();
    /** Last alert per player on any server: {time, score}. Alerts within the cooldown are not repeated. */
    final Map<UUID, long[]> lastAlert = new java.util.concurrent.ConcurrentHashMap<>();
    /** /cg suppress: player -> alerts hidden until this time. */
    volatile Map<UUID, Long> suppressed = Map.of();

    private final ClientGuard pl;
    private final ExecutorService db = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "ClientGuard-db"); t.setDaemon(true); return t;
    });
    private Connection conn;
    private boolean mysql;
    private long lastAlertId = -1;
    private int pollTask = -1;
    final String server;

    NetworkStore(ClientGuard pl) {
        this.pl = pl;
        String n = pl.getConfig().getString("network.server-name", "").trim();
        server = n.isEmpty() ? "port " + Bukkit.getPort() : n;
    }

    boolean on() { return conn != null; }

    void start() {
        ConfigurationSection c = pl.getConfig().getConfigurationSection("network");
        if (c == null || !c.getBoolean("enabled", false)) return;
        db.execute(() -> {
            try {
                connect(c);
                try (ResultSet r = conn.createStatement().executeQuery("SELECT MAX(id) FROM cg_alerts")) {
                    lastAlertId = r.next() ? r.getLong(1) : 0;
                }
                try (PreparedStatement st = conn.prepareStatement("SELECT uuid, at, score FROM cg_alerts WHERE at>?")) {
                    st.setLong(1, System.currentTimeMillis() - 86_400_000L);
                    try (ResultSet r = st.executeQuery()) {
                        while (r.next()) noteAlert(UUID.fromString(r.getString(1)), r.getLong(2), r.getInt(3));
                    }
                }
                refresh();
                pl.getLogger().info("Network results on (" + (mysql ? "MySQL" : "SQLite") + "), this server: " + server);
            } catch (Exception e) {
                pl.getLogger().severe("Network database not reachable - results stay on this server: " + e.getMessage());
                conn = null;
            }
        });
        long every = Math.max(1, c.getLong("alert-poll-seconds", 3)) * 20L;
        pollTask = Bukkit.getScheduler().runTaskTimerAsynchronously(pl, () -> db.execute(() -> { pollAlerts(); refresh(); }), every, every).getTaskId();
    }

    void stop() {
        if (pollTask >= 0) Bukkit.getScheduler().cancelTask(pollTask);
        db.execute(() -> { try { if (conn != null) conn.close(); } catch (Exception ignored) { } conn = null; });
        db.shutdown();
    }

    private void connect(ConfigurationSection c) throws Exception {
        mysql = !"sqlite".equalsIgnoreCase(c.getString("type", "mysql"));
        if (mysql) {
            String url = "jdbc:mysql://" + c.getString("mysql.host", "localhost") + ":" + c.getInt("mysql.port", 3306) + "/"
                    + c.getString("mysql.database", "clientguard") + "?useSSL=" + c.getBoolean("mysql.ssl", false)
                    + "&allowPublicKeyRetrieval=true&autoReconnect=true&characterEncoding=utf8";
            try { Class.forName("com.mysql.cj.jdbc.Driver"); } catch (ClassNotFoundException ignored) { }
            conn = DriverManager.getConnection(url, c.getString("mysql.user", "root"), c.getString("mysql.password", ""));
        } else {
            File f = new File(c.getString("sqlite-file", "plugins/ClientGuard/network.db"));
            if (f.getParentFile() != null) f.getParentFile().mkdirs();
            try { Class.forName("org.sqlite.JDBC"); } catch (ClassNotFoundException ignored) { }
            conn = DriverManager.getConnection("jdbc:sqlite:" + f.getPath());
            try (Statement s = conn.createStatement()) {
                s.execute("PRAGMA journal_mode=WAL");
                s.execute("PRAGMA busy_timeout=5000");
            }
        }
        String auto = mysql ? "BIGINT AUTO_INCREMENT PRIMARY KEY" : "INTEGER PRIMARY KEY AUTOINCREMENT";
        try (Statement s = conn.createStatement()) {
            s.execute("CREATE TABLE IF NOT EXISTS cg_players (uuid VARCHAR(36) PRIMARY KEY, name VARCHAR(16), client VARCHAR(160),"
                    + " score INT, reasons TEXT, server VARCHAR(64), updated BIGINT, clean_at BIGINT)");
            s.execute("CREATE TABLE IF NOT EXISTS cg_alerts (id " + auto + ", at BIGINT, server VARCHAR(64), uuid VARCHAR(36),"
                    + " name VARCHAR(16), client VARCHAR(160), score INT, reasons TEXT)");
            s.execute("CREATE TABLE IF NOT EXISTS cg_online (uuid VARCHAR(36) PRIMARY KEY, name VARCHAR(16), server VARCHAR(64),"
                    + " client VARCHAR(160), state VARCHAR(16), score INT, reasons TEXT, brand VARCHAR(64), updated BIGINT)");
            s.execute("CREATE TABLE IF NOT EXISTS cg_suppress (uuid VARCHAR(36) PRIMARY KEY, name VARCHAR(16), until_at BIGINT, by_name VARCHAR(32))");
            s.execute("CREATE TABLE IF NOT EXISTS cg_exempt (uuid VARCHAR(36) PRIMARY KEY, name VARCHAR(16), by_name VARCHAR(32), at BIGINT)");
            s.execute("CREATE TABLE IF NOT EXISTS cg_history (id " + auto + ", at BIGINT, server VARCHAR(64), uuid VARCHAR(36),"
                    + " name VARCHAR(16), client VARCHAR(160), score INT, reasons TEXT)");
        }
    }

    private boolean alive() {
        try {
            if (conn != null && conn.isValid(2)) return true;
            ConfigurationSection c = pl.getConfig().getConfigurationSection("network");
            if (c == null) return false;
            connect(c);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    // ------------------------------------------------------------ encode reasons: id \t points \t detail, one per line
    static String encode(Map<String, Integer> reasons, Map<String, String> details) {
        StringBuilder b = new StringBuilder();
        reasons.forEach((id, w) -> {
            if (w <= 0) return;
            b.append(id).append('\t').append(w).append('\t')
                    .append(details.getOrDefault(id, "").replace('\t', ' ').replace('\n', ' ')).append('\n');
        });
        return b.toString();
    }

    static void decode(String s, Map<String, Integer> reasons, Map<String, String> details) {
        if (s == null) return;
        for (String line : s.split("\n")) {
            String[] f = line.split("\t", 3);
            if (f.length < 2) continue;
            try { reasons.put(f[0], Integer.parseInt(f[1])); } catch (NumberFormatException ignored) { continue; }
            details.put(f[0], f.length > 2 ? f[2] : "");
        }
    }

    // ------------------------------------------------------------ writes
    /** A player was flagged here: store it for the network and announce it to the other servers. */
    void flagged(Player p, String client, int score, Map<String, Integer> reasons, Map<String, String> details, boolean announce) {
        if (!on()) return;
        UUID id = p.getUniqueId(); String name = p.getName(); long now = System.currentTimeMillis();
        String enc = encode(reasons, details);
        db.execute(() -> {
            if (!alive()) return;
            try {
                upsert(id, name, client, score, enc, now);
                if (announce) try (PreparedStatement st = conn.prepareStatement(
                        "INSERT INTO cg_alerts (at, server, uuid, name, client, score, reasons) VALUES (?,?,?,?,?,?,?)")) {
                    st.setLong(1, now); st.setString(2, server); st.setString(3, id.toString()); st.setString(4, name);
                    st.setString(5, cut(client, 160)); st.setInt(6, score); st.setString(7, enc);
                    st.executeUpdate();
                }
            } catch (Exception e) { pl.getLogger().warning("network write: " + e.getMessage()); }
        });
    }

    private void upsert(UUID id, String name, String client, int score, String enc, long now) throws Exception {
        String sql = mysql
                ? "INSERT INTO cg_players (uuid, name, client, score, reasons, server, updated, clean_at) VALUES (?,?,?,?,?,?,?,0)"
                  + " ON DUPLICATE KEY UPDATE name=VALUES(name), client=VALUES(client), score=VALUES(score),"
                  + " reasons=VALUES(reasons), server=VALUES(server), updated=VALUES(updated)"
                : "INSERT INTO cg_players (uuid, name, client, score, reasons, server, updated, clean_at) VALUES (?,?,?,?,?,?,?,0)"
                  + " ON CONFLICT(uuid) DO UPDATE SET name=excluded.name, client=excluded.client, score=excluded.score,"
                  + " reasons=excluded.reasons, server=excluded.server, updated=excluded.updated";
        try (PreparedStatement st = conn.prepareStatement(sql)) {
            st.setString(1, id.toString()); st.setString(2, name); st.setString(3, cut(client, 160)); st.setInt(4, score);
            st.setString(5, enc); st.setString(6, server); st.setLong(7, now);
            st.executeUpdate();
        }
    }

    /** /cg clear: forget a player's stored flag network-wide. */
    void clear(UUID id, Runnable done) {
        if (!on()) { done.run(); return; }
        db.execute(() -> {
            if (alive()) try {
                for (String table : new String[]{"cg_players", "cg_history"})
                    try (PreparedStatement st = conn.prepareStatement("DELETE FROM " + table + " WHERE uuid=?")) {
                        st.setString(1, id.toString()); st.executeUpdate();
                    }
            } catch (Exception e) { pl.getLogger().warning("network clear: " + e.getMessage()); }
            Bukkit.getScheduler().runTask(pl, done);
        });
    }

    // ------------------------------------------------------------ reads (callbacks run on the main thread)
    void load(UUID id, Consumer<Record> then) { query("uuid=?", id.toString(), then); }

    void loadByName(String name, Consumer<Record> then) { query("LOWER(name)=LOWER(?)", name, then); }

    private void query(String where, String arg, Consumer<Record> then) {
        if (!on()) { then.accept(null); return; }
        db.execute(() -> {
            Record rec = null;
            if (alive()) try (PreparedStatement st = conn.prepareStatement(
                    "SELECT uuid, name, client, score, reasons, server, updated, clean_at FROM cg_players WHERE " + where + " ORDER BY updated DESC")) {
                st.setString(1, arg);
                try (ResultSet r = st.executeQuery()) {
                    if (r.next()) {
                        Map<String, Integer> reasons = new LinkedHashMap<>(); Map<String, String> details = new LinkedHashMap<>();
                        decode(r.getString(5), reasons, details);
                        rec = new Record(UUID.fromString(r.getString(1)), r.getString(2), r.getString(3), r.getInt(4),
                                reasons, details, r.getString(6), r.getLong(7), r.getLong(8));
                    }
                }
            } catch (Exception e) { pl.getLogger().warning("network read: " + e.getMessage()); }
            Record out = rec;
            Bukkit.getScheduler().runTask(pl, () -> then.accept(out));
        });
    }

    /** Alerts written by the other servers since the last poll, shown to this server's staff. */
    private void pollAlerts() {
        if (conn == null || lastAlertId < 0 || !alive()) return;
        try (PreparedStatement st = conn.prepareStatement(
                "SELECT id, server, name, client, score, reasons, uuid FROM cg_alerts WHERE id > ? ORDER BY id")) {
            st.setLong(1, lastAlertId);
            try (ResultSet r = st.executeQuery()) {
                while (r.next()) {
                    lastAlertId = r.getLong(1);
                    if (server.equals(r.getString(2))) continue;
                    String from = r.getString(2), name = r.getString(3), client = r.getString(4), enc = r.getString(6);
                    int score = r.getInt(5);
                    UUID who = UUID.fromString(r.getString(7));
                    Bukkit.getScheduler().runTask(pl, () -> { if (!pl.quiet(who, score)) pl.networkAlert(from, name, client, score, enc);
                        noteAlert(who, System.currentTimeMillis(), score); });
                }
            }
        } catch (Exception e) { pl.getLogger().fine("network poll: " + e.getMessage()); }
    }

    void noteAlert(UUID id, long at, int score) {
        lastAlert.merge(id, new long[]{at, score}, (o, n) -> n[0] >= o[0] ? new long[]{n[0], Math.max(n[1], o[1])} : o);
    }

    /** Hides a player's alerts on every server until the given time (0 = lift it). */
    void setSuppress(UUID id, String name, String by, long until) {
        Map<UUID, Long> copy = new java.util.HashMap<>(suppressed);
        if (until > 0) copy.put(id, until); else copy.remove(id);
        suppressed = Map.copyOf(copy);
        if (!on()) return;
        db.execute(() -> {
            if (!alive()) return;
            try {
                try (PreparedStatement st = conn.prepareStatement("DELETE FROM cg_suppress WHERE uuid=?")) {
                    st.setString(1, id.toString()); st.executeUpdate();
                }
                if (until > 0) try (PreparedStatement st = conn.prepareStatement("INSERT INTO cg_suppress (uuid, name, until_at, by_name) VALUES (?,?,?,?)")) {
                    st.setString(1, id.toString()); st.setString(2, name); st.setLong(3, until); st.setString(4, by); st.executeUpdate();
                }
            } catch (Exception e) { pl.getLogger().warning("network suppress: " + e.getMessage()); }
        });
    }

    /** A passed check counts on every server (no re-check on the next zone). */
    void markClean(UUID id, String name) {
        if (!on()) return;
        long now = System.currentTimeMillis();
        db.execute(() -> {
            if (!alive()) return;
            String sql = mysql
                    ? "INSERT INTO cg_players (uuid, name, client, score, reasons, server, updated, clean_at) VALUES (?,?,'',0,'',?,0,?)"
                      + " ON DUPLICATE KEY UPDATE name=VALUES(name), clean_at=VALUES(clean_at)"
                    : "INSERT INTO cg_players (uuid, name, client, score, reasons, server, updated, clean_at) VALUES (?,?,'',0,'',?,0,?)"
                      + " ON CONFLICT(uuid) DO UPDATE SET name=excluded.name, clean_at=excluded.clean_at";
            try (PreparedStatement st = conn.prepareStatement(sql)) {
                st.setString(1, id.toString()); st.setString(2, name); st.setString(3, server); st.setLong(4, now); st.executeUpdate();
            } catch (Exception e) { pl.getLogger().fine("network clean: " + e.getMessage()); }
        });
    }

    // ------------------------------------------------------------ online players, exempt list, history
    /** This server's online players (built on the main thread); stored off the main thread. */
    void publish(List<Online> rows) {
        if (!on()) return;
        long now = System.currentTimeMillis();
        db.execute(() -> publishNow(server, rows, now));
    }

    /** Runs on the db thread. */
    private void publishNow(String server, List<Online> rows, long now) {
        {
            if (!alive()) return;
            String sql = mysql
                    ? "INSERT INTO cg_online (uuid, name, server, client, state, score, reasons, brand, updated) VALUES (?,?,?,?,?,?,?,?,?)"
                      + " ON DUPLICATE KEY UPDATE name=VALUES(name), server=VALUES(server), client=VALUES(client), state=VALUES(state),"
                      + " score=VALUES(score), reasons=VALUES(reasons), brand=VALUES(brand), updated=VALUES(updated)"
                    : "INSERT INTO cg_online (uuid, name, server, client, state, score, reasons, brand, updated) VALUES (?,?,?,?,?,?,?,?,?)"
                      + " ON CONFLICT(uuid) DO UPDATE SET name=excluded.name, server=excluded.server, client=excluded.client,"
                      + " state=excluded.state, score=excluded.score, reasons=excluded.reasons, brand=excluded.brand, updated=excluded.updated";
            try {
                boolean auto = conn.getAutoCommit();
                conn.setAutoCommit(false);
                try (PreparedStatement st = conn.prepareStatement(sql)) {
                    for (Online o : rows) {
                        st.setString(1, o.uuid().toString()); st.setString(2, o.name()); st.setString(3, server);
                        st.setString(4, cut(o.client(), 160)); st.setString(5, o.state()); st.setInt(6, o.score());
                        st.setString(7, o.reasons()); st.setString(8, cut(o.brand(), 64)); st.setLong(9, now);
                        st.addBatch();
                    }
                    st.executeBatch();
                }
                try (PreparedStatement st = conn.prepareStatement("DELETE FROM cg_online WHERE server=? AND updated<?")) {
                    st.setString(1, server); st.setLong(2, now); st.executeUpdate();          // players who left
                }
                conn.commit();
                conn.setAutoCommit(auto);
            } catch (Exception e) {
                try { conn.rollback(); conn.setAutoCommit(true); } catch (Exception ignored) { }
                pl.getLogger().fine("network publish: " + e.getMessage());
            }
        }
    }

    /** /cg loadtest: n fake players on a fake server "loadtest"; reports {write ms, read ms, rows seen}. */
    void loadTest(int n, Consumer<long[]> done) {
        db.execute(() -> {
            String[] clients = {"Vanilla", "Fabric (with Sodium)", "Meteor Client posing as Vanilla", "Lunar Client", "Wurst", "Forge"};
            String[] states = {"CLEAN", "MODDED", "CHEAT", "CLEAN", "CHEAT", "MODDED"};
            List<Online> rows = new ArrayList<>();
            java.util.Random r = new java.util.Random(1);
            for (int i = 0; i < n; i++) {
                int k = r.nextInt(clients.length);
                boolean bad = states[k].equals("CHEAT");
                rows.add(new Online(UUID.nameUUIDFromBytes(("loadtest" + i).getBytes()), "LoadBot" + i, "loadtest", clients[k],
                        states[k], bad ? 16 : 0, bad ? "known-cheat\t10\tload test\nbrand-spoof\t6\tload test\n" : "", "vanilla", 0));
            }
            long t0 = System.nanoTime();
            publishNow("loadtest", rows, System.currentTimeMillis());
            long t1 = System.nanoTime();
            refresh();
            long t2 = System.nanoTime();
            long seen = online.stream().filter(o -> o.server().equals("loadtest")).count();
            long[] out = {(t1 - t0) / 1_000_000, (t2 - t1) / 1_000_000, seen};
            Bukkit.getScheduler().runTask(pl, () -> done.accept(out));
        });
        // the fake players disappear by themselves (no updates for 20 s); remove the rows too
        Bukkit.getScheduler().runTaskLaterAsynchronously(pl, () -> db.execute(() -> {
            if (alive()) try (PreparedStatement st = conn.prepareStatement("DELETE FROM cg_online WHERE server='loadtest'")) {
                st.executeUpdate();
            } catch (Exception ignored) { }
        }), 20L * 60);
    }

    private void refresh() {
        if (conn == null || !alive()) return;
        long now = System.currentTimeMillis();
        try {
            List<Online> on = new ArrayList<>();
            try (PreparedStatement st = conn.prepareStatement(
                    "SELECT uuid, name, server, client, state, score, reasons, brand, updated FROM cg_online WHERE updated>?")) {
                st.setLong(1, now - 20_000L);
                try (ResultSet r = st.executeQuery()) {
                    while (r.next()) on.add(new Online(UUID.fromString(r.getString(1)), r.getString(2), r.getString(3),
                            r.getString(4), r.getString(5), r.getInt(6), r.getString(7), r.getString(8), r.getLong(9)));
                }
            }
            List<Record> fl = new ArrayList<>();
            long days = pl.getConfig().getLong("network.remember-days", 30);
            try (PreparedStatement st = conn.prepareStatement(
                    "SELECT uuid, name, client, score, reasons, server, updated FROM cg_players WHERE score>=? AND updated>? ORDER BY updated DESC LIMIT 5000")) {
                st.setInt(1, pl.getConfig().getInt("alert-score", 3));
                st.setLong(2, days > 0 ? now - days * 86_400_000L : 0);
                try (ResultSet r = st.executeQuery()) {
                    while (r.next()) {
                        Map<String, Integer> reasons = new LinkedHashMap<>(); Map<String, String> details = new LinkedHashMap<>();
                        decode(r.getString(5), reasons, details);
                        fl.add(new Record(UUID.fromString(r.getString(1)), r.getString(2), r.getString(3), r.getInt(4),
                                reasons, details, r.getString(6), r.getLong(7), 0));
                    }
                }
            }
            Set<UUID> ex = new HashSet<>();
            try (ResultSet r = conn.createStatement().executeQuery("SELECT uuid FROM cg_exempt")) {
                while (r.next()) ex.add(UUID.fromString(r.getString(1)));
            }
            Map<UUID, Long> sup = new java.util.HashMap<>();
            try (PreparedStatement st = conn.prepareStatement("SELECT uuid, until_at FROM cg_suppress WHERE until_at>?")) {
                st.setLong(1, now);
                try (ResultSet r = st.executeQuery()) { while (r.next()) sup.put(UUID.fromString(r.getString(1)), r.getLong(2)); }
            }
            online = List.copyOf(on); flaggedAll = List.copyOf(fl); exempt = Set.copyOf(ex); suppressed = Map.copyOf(sup);
        } catch (Exception e) { pl.getLogger().fine("network refresh: " + e.getMessage()); }
    }

    void setExempt(UUID id, String name, String by, boolean exempted) {
        if (!on()) return;
        Set<UUID> copy = new HashSet<>(exempt);
        if (exempted) copy.add(id); else copy.remove(id);
        exempt = Set.copyOf(copy);
        db.execute(() -> {
            if (!alive()) return;
            try {
                try (PreparedStatement st = conn.prepareStatement("DELETE FROM cg_exempt WHERE uuid=?")) {
                    st.setString(1, id.toString()); st.executeUpdate();
                }
                if (exempted) try (PreparedStatement st = conn.prepareStatement("INSERT INTO cg_exempt (uuid, name, by_name, at) VALUES (?,?,?,?)")) {
                    st.setString(1, id.toString()); st.setString(2, name); st.setString(3, by); st.setLong(4, System.currentTimeMillis());
                    st.executeUpdate();
                }
            } catch (Exception e) { pl.getLogger().warning("network exempt: " + e.getMessage()); }
        });
    }

    void addHistory(UUID id, String name, String client, int score, String enc) {
        if (!on()) return;
        long now = System.currentTimeMillis();
        db.execute(() -> {
            if (!alive()) return;
            try (PreparedStatement st = conn.prepareStatement(
                    "INSERT INTO cg_history (at, server, uuid, name, client, score, reasons) VALUES (?,?,?,?,?,?,?)")) {
                st.setLong(1, now); st.setString(2, server); st.setString(3, id.toString()); st.setString(4, name);
                st.setString(5, cut(client, 160)); st.setInt(6, score); st.setString(7, enc);
                st.executeUpdate();
            } catch (Exception e) { pl.getLogger().fine("network history: " + e.getMessage()); }
        });
    }

    void history(String name, Consumer<List<Hist>> then) {
        db.execute(() -> {
            List<Hist> out = new ArrayList<>();
            if (alive()) try (PreparedStatement st = conn.prepareStatement(
                    "SELECT at, server, client, score, reasons FROM cg_history WHERE LOWER(name)=LOWER(?) ORDER BY at DESC LIMIT 15")) {
                st.setString(1, name);
                try (ResultSet r = st.executeQuery()) {
                    while (r.next()) out.add(new Hist(r.getLong(1), r.getString(2), r.getString(3), r.getInt(4), r.getString(5)));
                }
            } catch (Exception e) { pl.getLogger().warning("network history read: " + e.getMessage()); }
            Bukkit.getScheduler().runTask(pl, () -> then.accept(out));
        });
    }

    private static String cut(String s, int n) { return s == null ? null : s.length() > n ? s.substring(0, n) : s; }
}

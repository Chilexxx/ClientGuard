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
import java.util.LinkedHashMap;
import java.util.Map;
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
                  Map<String, String> details, String server, long updated) { }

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
                pl.getLogger().info("Network results on (" + (mysql ? "MySQL" : "SQLite") + "), this server: " + server);
            } catch (Exception e) {
                pl.getLogger().severe("Network database not reachable - results stay on this server: " + e.getMessage());
                conn = null;
            }
        });
        long every = Math.max(1, c.getLong("alert-poll-seconds", 3)) * 20L;
        pollTask = Bukkit.getScheduler().runTaskTimerAsynchronously(pl, () -> db.execute(this::pollAlerts), every, every).getTaskId();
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
    void flagged(Player p, String client, int score, Map<String, Integer> reasons, Map<String, String> details) {
        if (!on()) return;
        UUID id = p.getUniqueId(); String name = p.getName(); long now = System.currentTimeMillis();
        String enc = encode(reasons, details);
        db.execute(() -> {
            if (!alive()) return;
            try {
                upsert(id, name, client, score, enc, now);
                try (PreparedStatement st = conn.prepareStatement(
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
            if (alive()) try (PreparedStatement st = conn.prepareStatement("DELETE FROM cg_players WHERE uuid=?")) {
                st.setString(1, id.toString()); st.executeUpdate();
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
                    "SELECT uuid, name, client, score, reasons, server, updated FROM cg_players WHERE " + where + " ORDER BY updated DESC")) {
                st.setString(1, arg);
                try (ResultSet r = st.executeQuery()) {
                    if (r.next()) {
                        Map<String, Integer> reasons = new LinkedHashMap<>(); Map<String, String> details = new LinkedHashMap<>();
                        decode(r.getString(5), reasons, details);
                        rec = new Record(UUID.fromString(r.getString(1)), r.getString(2), r.getString(3), r.getInt(4),
                                reasons, details, r.getString(6), r.getLong(7));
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
                "SELECT id, server, name, client, score, reasons FROM cg_alerts WHERE id > ? ORDER BY id")) {
            st.setLong(1, lastAlertId);
            try (ResultSet r = st.executeQuery()) {
                while (r.next()) {
                    lastAlertId = r.getLong(1);
                    if (server.equals(r.getString(2))) continue;
                    String from = r.getString(2), name = r.getString(3), client = r.getString(4), enc = r.getString(6);
                    int score = r.getInt(5);
                    Bukkit.getScheduler().runTask(pl, () -> pl.networkAlert(from, name, client, score, enc));
                }
            }
        } catch (Exception e) { pl.getLogger().fine("network poll: " + e.getMessage()); }
    }

    private static String cut(String s, int n) { return s == null ? null : s.length() > n ? s.substring(0, n) : s; }
}

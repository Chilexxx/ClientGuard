package clientguard;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextColor;
import net.kyori.adventure.text.format.TextDecoration;
import org.bukkit.Bukkit;
import org.bukkit.Material;
import org.bukkit.entity.Player;
import org.bukkit.event.inventory.ClickType;
import org.bukkit.inventory.Inventory;
import org.bukkit.inventory.InventoryHolder;
import org.bukkit.inventory.ItemStack;
import org.bukkit.inventory.meta.ItemMeta;
import org.bukkit.inventory.meta.SkullMeta;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Date;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * /cg players: players and their clients, 45 per page, flagged first.
 * Scopes: this server, the whole network (online on any server), or every stored flag (offline players too).
 */
final class PlayersMenu implements InventoryHolder {
    static final int PER_PAGE = 45;
    private static final int PREV = 45, SCOPE = 46, FILTER = 47, SUMMARY = 49, REFRESH = 51, NEXT = 53;

    enum Filter { ALL, FLAGGED, MODDED, CLEAN, UNCHECKED }
    enum Scope { SERVER, NETWORK, FLAGS }

    /** One head: a local player (p, s set) or a row from another server / the flag store. */
    private record Row(UUID id, String name, Player p, ClientGuard.Session s, Messages.State st, String client,
                       String server, int score, String brand, Map<String, Integer> reasons, Map<String, String> details,
                       long when, boolean online) { }

    private final ClientGuard pl;
    private final Player viewer;
    private Filter filter = Filter.ALL;
    private Scope scope = Scope.SERVER;
    private int page;
    private Inventory inv;
    private final Row[] slots = new Row[PER_PAGE];

    PlayersMenu(ClientGuard pl, Player viewer) {
        this.pl = pl; this.viewer = viewer;
        if (pl.network != null && pl.network.on()) scope = Scope.NETWORK;
    }

    @Override public Inventory getInventory() { return inv; }

    private boolean net() { return pl.network != null && pl.network.on(); }

    private List<Row> rows() {
        List<Row> all = new ArrayList<>();
        Set<UUID> here = new HashSet<>();
        if (scope != Scope.FLAGS) for (Player p : Bukkit.getOnlinePlayers()) {
            ClientGuard.Session s = pl.sessions.get(p.getUniqueId());
            Messages.State st = Messages.state(pl, p, s);
            Map<String, Integer> rs = new LinkedHashMap<>();
            if (s != null) synchronized (s) { rs.putAll(s.reasons); }
            all.add(new Row(p.getUniqueId(), p.getName(), p, s, st, s == null ? "-" : pl.identify(p, s),
                    pl.network != null ? pl.network.server : "here", s == null ? 0 : s.score(), String.valueOf(p.getClientBrandName()),
                    rs, pl.details.getOrDefault(p.getUniqueId(), Map.of()), s == null ? 0 : s.checkedAt, true));
            here.add(p.getUniqueId());
        }
        if (scope == Scope.NETWORK && net()) for (NetworkStore.Online o : pl.network.online) {
            if (here.contains(o.uuid())) continue;
            Map<String, Integer> rs = new LinkedHashMap<>(); Map<String, String> ds = new LinkedHashMap<>();
            NetworkStore.decode(o.reasons(), rs, ds);
            Messages.State st;
            try { st = Messages.State.valueOf(o.state()); } catch (Exception e) { st = Messages.State.UNCHECKED; }
            all.add(new Row(o.uuid(), o.name(), null, null, st, o.client(), o.server(), o.score(), o.brand(), rs, ds, 0, true));
        }
        if (scope == Scope.FLAGS && net()) {
            Set<UUID> online = new HashSet<>();
            for (NetworkStore.Online o : pl.network.online) online.add(o.uuid());
            for (Player p : Bukkit.getOnlinePlayers()) online.add(p.getUniqueId());
            for (NetworkStore.Record r : pl.network.flaggedAll)
                all.add(new Row(r.uuid(), r.name(), Bukkit.getPlayer(r.uuid()), null, Messages.State.CHEAT, r.client(), r.server(),
                        r.score(), "-", r.reasons(), r.details(), r.updated(), online.contains(r.uuid())));
        }
        return all;
    }

    void open(int newPage) {
        if (!net() && scope != Scope.SERVER) scope = Scope.SERVER;
        List<Row> all = rows();
        Map<Messages.State, Integer> counts = new EnumMap<>(Messages.State.class);
        for (Row r : all) counts.merge(r.st, 1, Integer::sum);

        List<Row> rows = all.stream().filter(this::matches)
                .sorted(Comparator.comparingInt((Row r) -> r.st.ordinal())
                        .thenComparing((Row r) -> r.online ? 0 : 1)
                        .thenComparing((Row r) -> -r.score)
                        .thenComparing(r -> r.name, String.CASE_INSENSITIVE_ORDER))
                .toList();
        int pages = Math.max(1, (rows.size() + PER_PAGE - 1) / PER_PAGE);
        page = Math.max(0, Math.min(newPage, pages - 1));

        Component title = Component.text("ClientGuard ", Messages.ACCENT)
                .append(Component.text(scopeName(scope).toLowerCase() + " " + (page + 1) + "/" + pages, NamedTextColor.DARK_GRAY));
        boolean reuse = inv != null && viewer.getOpenInventory().getTopInventory() == inv;
        if (!reuse) inv = Bukkit.createInventory(this, 54, title);
        inv.clear();
        java.util.Arrays.fill(slots, null);

        for (int i = 0; i < PER_PAGE; i++) {
            int idx = page * PER_PAGE + i;
            if (idx >= rows.size()) break;
            Row r = rows.get(idx);
            inv.setItem(i, head(r));
            slots[i] = r;
        }

        ItemStack pane = item(Material.GRAY_STAINED_GLASS_PANE, Component.text(" "), List.of());
        for (int i = 45; i < 54; i++) inv.setItem(i, pane);
        if (page > 0) inv.setItem(PREV, item(Material.ARROW, txt("← Previous page", Messages.ACCENT),
                List.of(txt("Page " + page + " of " + pages, Messages.MUTED))));
        if (page < pages - 1) inv.setItem(NEXT, item(Material.ARROW, txt("Next page →", Messages.ACCENT),
                List.of(txt("Page " + (page + 2) + " of " + pages, Messages.MUTED))));

        List<Component> sl = new ArrayList<>();
        for (Scope sc : Scope.values()) {
            boolean ok = sc == Scope.SERVER || net();
            sl.add(txt((sc == scope ? "▶ " : "  ") + scopeName(sc) + (ok ? "" : " (network off)"),
                    sc == scope ? NamedTextColor.WHITE : Messages.MUTED));
        }
        sl.add(txt("Click to switch", NamedTextColor.DARK_GRAY));
        inv.setItem(SCOPE, item(Material.COMPASS, txt("Where: " + scopeName(scope), Messages.ACCENT), sl));

        List<Component> fl = new ArrayList<>();
        for (Filter f : Filter.values())
            fl.add(txt((f == filter ? "▶ " : "  ") + nice(f), f == filter ? NamedTextColor.WHITE : Messages.MUTED));
        fl.add(txt("Click to switch", NamedTextColor.DARK_GRAY));
        inv.setItem(FILTER, item(Material.HOPPER, txt("Show: " + nice(filter), Messages.ACCENT), fl));

        int flagged = counts.getOrDefault(Messages.State.CHEAT, 0);
        List<Component> sum = new ArrayList<>();
        sum.add(txt(all.size() + (scope == Scope.FLAGS ? " stored flags" : " players online") + " (" + scopeName(scope).toLowerCase() + ")", NamedTextColor.WHITE));
        sum.add(count("Flagged", flagged, Messages.CHEAT));
        if (scope != Scope.FLAGS) {
            sum.add(count("Checking", counts.getOrDefault(Messages.State.CHECKING, 0), Messages.CHECKING));
            sum.add(count("Modded, no cheats", counts.getOrDefault(Messages.State.MODDED, 0), Messages.MODDED));
            sum.add(count("Clean", counts.getOrDefault(Messages.State.CLEAN, 0), Messages.CLEAN));
            sum.add(count("Not checked / exempt", counts.getOrDefault(Messages.State.UNCHECKED, 0)
                    + counts.getOrDefault(Messages.State.EXEMPT, 0), Messages.MUTED));
        }
        if (filter != Filter.ALL) sum.add(txt(rows.size() + " shown", NamedTextColor.DARK_GRAY));
        inv.setItem(SUMMARY, item(flagged > 0 ? Material.RED_CONCRETE : Material.LIME_CONCRETE,
                txt(flagged > 0 ? "⚠ " + flagged + " flagged" : "✔ Nobody flagged",
                        flagged > 0 ? Messages.CHEAT : Messages.CLEAN), sum));
        inv.setItem(REFRESH, item(Material.CLOCK, txt("Refresh", Messages.ACCENT),
                List.of(txt("Reload the list" + (net() ? " (network data is a few seconds old)" : ""), Messages.MUTED))));

        if (!reuse) viewer.openInventory(inv);
    }

    void click(int slot, ClickType type) {
        if (slot < 0 || slot >= 54) return;
        if (slot < PER_PAGE) {
            Row r = slots[slot];
            if (r == null) return;
            Player p = Bukkit.getPlayer(r.id);
            if (p != null) {                                   // on this server: full card, re-check possible
                if (type.isRightClick()) {
                    pl.startProbe(p, false);
                    viewer.sendMessage(Messages.note("Checking " + p.getName() + " - the result appears in chat."));
                    open(page);
                } else {
                    viewer.closeInventory();
                    Messages.info(pl, viewer, p, pl.sessions.computeIfAbsent(p.getUniqueId(), k -> new ClientGuard.Session()));
                }
            } else {                                           // another server or offline: what the network knows
                viewer.closeInventory();
                viewer.sendMessage(Messages.networkLine(r.server, r.name, r.client, r.score, r.reasons, r.details));
                viewer.sendMessage(Messages.note(r.online ? r.name + " is on " + r.server + ". Join that server to check again."
                        : r.name + " is offline. /cg history " + r.name + " shows every check."));
            }
            return;
        }
        switch (slot) {
            case PREV -> open(page - 1);
            case NEXT -> open(page + 1);
            case REFRESH -> open(page);
            case SCOPE -> {
                Scope[] sc = Scope.values();
                do scope = sc[(scope.ordinal() + (type.isRightClick() ? sc.length - 1 : 1)) % sc.length];
                while (scope != Scope.SERVER && !net());
                open(0);
            }
            case FILTER -> {
                Filter[] f = Filter.values();
                filter = f[(filter.ordinal() + (type.isRightClick() ? f.length - 1 : 1)) % f.length];
                open(0);
            }
            default -> { }
        }
    }

    private boolean matches(Row r) {
        return switch (filter) {
            case ALL -> true;
            case FLAGGED -> r.st == Messages.State.CHEAT;
            case MODDED -> r.st == Messages.State.MODDED;
            case CLEAN -> r.st == Messages.State.CLEAN;
            case UNCHECKED -> r.st == Messages.State.UNCHECKED || r.st == Messages.State.EXEMPT
                    || r.st == Messages.State.CHECKING;
        };
    }

    private static String nice(Filter f) {
        return switch (f) {
            case ALL -> "All players";
            case FLAGGED -> "Flagged";
            case MODDED -> "Modded";
            case CLEAN -> "Clean";
            case UNCHECKED -> "Not checked";
        };
    }

    private static String scopeName(Scope s) {
        return switch (s) {
            case SERVER -> "This server";
            case NETWORK -> "Whole network";
            case FLAGS -> "All flags (offline too)";
        };
    }

    private ItemStack head(Row r) {
        ItemStack it = new ItemStack(Material.PLAYER_HEAD);
        SkullMeta m = (SkullMeta) it.getItemMeta();
        if (r.p != null) m.setPlayerProfile(r.p.getPlayerProfile());
        else m.setPlayerProfile(Bukkit.createProfile(r.id, r.name));
        TextColor c = Messages.color(r.st);
        String icon = switch (r.st) { case CHEAT -> "⚠ "; case CLEAN -> "✔ "; case MODDED -> "◆ "; default -> "• "; };
        m.displayName(Component.text(icon, c).append(Component.text(r.name, r.st == Messages.State.CHEAT
                ? Messages.CHEAT : NamedTextColor.WHITE)).decoration(TextDecoration.ITALIC, false));
        List<Component> lore = new ArrayList<>();
        lore.add(kv("Client", r.client, c));
        lore.add(kv("Status", Messages.label(r.st), c));
        if (net()) lore.add(kv(r.online ? "Server" : "Flagged on", r.server + (r.online ? "" : " (offline)"), Messages.ACCENT));
        if (r.p != null) lore.add(Component.text("Brand: ", Messages.MUTED).append(Messages.brand(pl, r.p, r.s)).decoration(TextDecoration.ITALIC, false));
        else if (!"-".equals(r.brand)) lore.add(kv("Brand", r.brand, NamedTextColor.WHITE));
        if (r.score > 0) lore.add(kv("Score", r.score + " pts", Messages.CHEAT));
        List<String> hits = new ArrayList<>();
        for (Map.Entry<String, Integer> e : r.reasons.entrySet()) if (e.getValue() > 0) hits.add(e.getKey() + " +" + e.getValue());
        if (!hits.isEmpty()) lore.add(kv("Findings", String.join(", ", hits), Messages.CHEAT));
        if (r.s != null) {
            synchronized (r.s) { if (!r.s.mods.isEmpty()) lore.add(kv("Mods", String.join(", ", r.s.mods), Messages.MODDED)); }
            if (!"-".equals(r.s.packSummary)) lore.add(kv("Pack", r.s.packSummary, Messages.MUTED));
            if (!"-".equals(r.s.signSummary)) lore.add(kv("Sign", r.s.signSummary, Messages.MUTED));
            if (r.s.checkedAt > 0) lore.add(kv("Checked", new SimpleDateFormat("HH:mm:ss").format(new Date(r.s.checkedAt)), Messages.MUTED));
        } else if (r.when > 0) lore.add(kv("Flagged", new SimpleDateFormat("dd MMM HH:mm").format(new Date(r.when)), Messages.MUTED));
        if (r.p != null && r.st == Messages.State.UNCHECKED) {
            long last = pl.data.getLong(r.id + ".clean", 0);
            if (last > 0) lore.add(kv("Passed", new SimpleDateFormat("dd MMM HH:mm").format(new Date(last)), Messages.CLEAN));
        }
        lore.add(Component.empty());
        lore.add(txt(r.p != null ? "Left-click: details   Right-click: check again" : "Click: details", NamedTextColor.DARK_GRAY));
        m.lore(lore);
        it.setItemMeta(m);
        return it;
    }

    private static Component kv(String k, String v, TextColor c) {
        if (v == null) v = "-";
        if (v.length() > 60) v = v.substring(0, 57) + "...";
        return Component.text(k + ": ", Messages.MUTED).append(Component.text(v, c)).decoration(TextDecoration.ITALIC, false);
    }

    private static Component count(String k, int n, TextColor c) {
        return Component.text(n + " ", c).append(Component.text(k, Messages.MUTED)).decoration(TextDecoration.ITALIC, false);
    }

    private static Component txt(String s, TextColor c) {
        return Component.text(s, c).decoration(TextDecoration.ITALIC, false);
    }

    private static ItemStack item(Material mat, Component name, List<Component> lore) {
        ItemStack it = new ItemStack(mat);
        ItemMeta m = it.getItemMeta();
        m.displayName(name.decoration(TextDecoration.ITALIC, false));
        if (!lore.isEmpty()) m.lore(lore);
        it.setItemMeta(m);
        return it;
    }
}

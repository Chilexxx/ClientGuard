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
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** /cg players: every online player with their client, 45 per page, flagged first. */
final class PlayersMenu implements InventoryHolder {
    static final int PER_PAGE = 45;
    private static final int PREV = 45, FILTER = 47, SUMMARY = 49, REFRESH = 51, NEXT = 53;

    enum Filter { ALL, FLAGGED, MODDED, CLEAN, UNCHECKED }

    private record Row(Player p, ClientGuard.Session s, Messages.State st, String client) { }

    private final ClientGuard pl;
    private final Player viewer;
    private Filter filter = Filter.ALL;
    private int page;
    private Inventory inv;
    private final UUID[] slots = new UUID[PER_PAGE];

    PlayersMenu(ClientGuard pl, Player viewer) { this.pl = pl; this.viewer = viewer; }

    @Override public Inventory getInventory() { return inv; }

    void open(int newPage) {
        List<Row> all = new ArrayList<>();
        for (Player p : Bukkit.getOnlinePlayers()) {
            ClientGuard.Session s = pl.sessions.get(p.getUniqueId());
            Messages.State st = Messages.state(pl, p, s);
            all.add(new Row(p, s, st, s == null ? "-" : pl.identify(p, s)));
        }
        Map<Messages.State, Integer> counts = new EnumMap<>(Messages.State.class);
        for (Row r : all) counts.merge(r.st, 1, Integer::sum);

        List<Row> rows = all.stream().filter(this::matches)
                .sorted(Comparator.comparingInt((Row r) -> r.st.ordinal())
                        .thenComparing((Row r) -> -(r.s == null ? 0 : r.s.score()))
                        .thenComparing(r -> r.p.getName(), String.CASE_INSENSITIVE_ORDER))
                .toList();
        int pages = Math.max(1, (rows.size() + PER_PAGE - 1) / PER_PAGE);
        page = Math.max(0, Math.min(newPage, pages - 1));

        Component title = Component.text("ClientGuard ", Messages.ACCENT)
                .append(Component.text("players " + (page + 1) + "/" + pages, NamedTextColor.DARK_GRAY));
        boolean reuse = inv != null && viewer.getOpenInventory().getTopInventory() == inv;
        if (!reuse) inv = Bukkit.createInventory(this, 54, title);
        inv.clear();
        java.util.Arrays.fill(slots, null);

        for (int i = 0; i < PER_PAGE; i++) {
            int idx = page * PER_PAGE + i;
            if (idx >= rows.size()) break;
            Row r = rows.get(idx);
            inv.setItem(i, head(r));
            slots[i] = r.p.getUniqueId();
        }

        ItemStack pane = item(Material.GRAY_STAINED_GLASS_PANE, Component.text(" "), List.of());
        for (int i = 45; i < 54; i++) inv.setItem(i, pane);
        if (page > 0) inv.setItem(PREV, item(Material.ARROW, txt("← Previous page", Messages.ACCENT),
                List.of(txt("Page " + page + " of " + pages, Messages.MUTED))));
        if (page < pages - 1) inv.setItem(NEXT, item(Material.ARROW, txt("Next page →", Messages.ACCENT),
                List.of(txt("Page " + (page + 2) + " of " + pages, Messages.MUTED))));

        List<Component> fl = new ArrayList<>();
        for (Filter f : Filter.values())
            fl.add(txt((f == filter ? "▶ " : "  ") + nice(f), f == filter ? NamedTextColor.WHITE : Messages.MUTED));
        fl.add(txt("Click to switch", NamedTextColor.DARK_GRAY));
        inv.setItem(FILTER, item(Material.HOPPER, txt("Show: " + nice(filter), Messages.ACCENT), fl));

        int flagged = counts.getOrDefault(Messages.State.CHEAT, 0);
        List<Component> sum = new ArrayList<>();
        sum.add(txt(all.size() + " players online", NamedTextColor.WHITE));
        sum.add(count("Flagged", flagged, Messages.CHEAT));
        sum.add(count("Checking", counts.getOrDefault(Messages.State.CHECKING, 0), Messages.CHECKING));
        sum.add(count("Modded, no cheats", counts.getOrDefault(Messages.State.MODDED, 0), Messages.MODDED));
        sum.add(count("Clean", counts.getOrDefault(Messages.State.CLEAN, 0), Messages.CLEAN));
        sum.add(count("Not checked / exempt", counts.getOrDefault(Messages.State.UNCHECKED, 0)
                + counts.getOrDefault(Messages.State.EXEMPT, 0), Messages.MUTED));
        if (filter != Filter.ALL) sum.add(txt(rows.size() + " shown", NamedTextColor.DARK_GRAY));
        inv.setItem(SUMMARY, item(flagged > 0 ? Material.RED_CONCRETE : Material.LIME_CONCRETE,
                txt(flagged > 0 ? "⚠ " + flagged + " flagged" : "✔ Nobody flagged",
                        flagged > 0 ? Messages.CHEAT : Messages.CLEAN), sum));
        inv.setItem(REFRESH, item(Material.CLOCK, txt("Refresh", Messages.ACCENT),
                List.of(txt("Reload the list", Messages.MUTED))));

        if (!reuse) viewer.openInventory(inv);
    }

    void click(int slot, ClickType type) {
        if (slot < 0 || slot >= 54) return;
        if (slot < PER_PAGE) {
            UUID id = slots[slot];
            Player p = id == null ? null : Bukkit.getPlayer(id);
            if (p == null) { open(page); return; }
            if (type.isRightClick()) {
                pl.startProbe(p, false);
                viewer.sendMessage(Messages.note("Checking " + p.getName() + " - the result appears in chat."));
                open(page);
            } else {
                viewer.closeInventory();
                Messages.info(pl, viewer, p, pl.sessions.computeIfAbsent(p.getUniqueId(), k -> new ClientGuard.Session()));
            }
            return;
        }
        switch (slot) {
            case PREV -> open(page - 1);
            case NEXT -> open(page + 1);
            case REFRESH -> open(page);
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

    private ItemStack head(Row r) {
        ItemStack it = new ItemStack(Material.PLAYER_HEAD);
        SkullMeta m = (SkullMeta) it.getItemMeta();
        m.setPlayerProfile(r.p.getPlayerProfile());
        TextColor c = Messages.color(r.st);
        String icon = switch (r.st) { case CHEAT -> "⚠ "; case CLEAN -> "✔ "; case MODDED -> "◆ "; default -> "• "; };
        m.displayName(Component.text(icon, c).append(Component.text(r.p.getName(), r.st == Messages.State.CHEAT
                ? Messages.CHEAT : NamedTextColor.WHITE, TextDecoration.BOLD)).decoration(TextDecoration.ITALIC, false));
        List<Component> lore = new ArrayList<>();
        lore.add(kv("Client", r.client, c));
        lore.add(kv("Status", Messages.label(r.st), c));
        lore.add(Component.text("Brand: ", Messages.MUTED).append(Messages.brand(pl, r.p, r.s)).decoration(TextDecoration.ITALIC, false));
        if (r.s != null) {
            if (r.s.score() > 0) lore.add(kv("Score", r.s.score() + " pts", Messages.CHEAT));
            Map<String, Integer> reasons = r.s.reasons;
            List<String> hits = new ArrayList<>();
            for (Map.Entry<String, Integer> e : reasons.entrySet()) if (e.getValue() > 0) hits.add(e.getKey() + " +" + e.getValue());
            if (!hits.isEmpty()) lore.add(kv("Findings", String.join(", ", hits), Messages.CHEAT));
            synchronized (r.s) { if (!r.s.mods.isEmpty()) lore.add(kv("Mods", String.join(", ", r.s.mods), Messages.MODDED)); }
            if (!"-".equals(r.s.packSummary)) lore.add(kv("Pack", r.s.packSummary, Messages.MUTED));
            if (!"-".equals(r.s.signSummary)) lore.add(kv("Sign", r.s.signSummary, Messages.MUTED));
            if (r.s.checkedAt > 0) lore.add(kv("Checked", new SimpleDateFormat("HH:mm:ss").format(new Date(r.s.checkedAt)), Messages.MUTED));
        }
        if (r.st == Messages.State.UNCHECKED) {
            long last = pl.data.getLong(r.p.getUniqueId() + ".clean", 0);
            if (last > 0) lore.add(kv("Passed", new SimpleDateFormat("dd MMM HH:mm").format(new Date(last)), Messages.CLEAN));
        }
        lore.add(Component.empty());
        lore.add(txt("Left-click: details   Right-click: check again", NamedTextColor.DARK_GRAY));
        m.lore(lore);
        it.setItemMeta(m);
        return it;
    }

    private static Component kv(String k, String v, TextColor c) {
        if (v.length() > 60) v = v.substring(0, 57) + "...";
        return Component.text(k + ": ", Messages.MUTED).append(Component.text(v, c)).decoration(TextDecoration.ITALIC, false);
    }

    private static Component count(String k, int n, TextColor c) {
        return Component.text(n + " ", c, TextDecoration.BOLD).append(Component.text(k, Messages.MUTED))
                .decoration(TextDecoration.ITALIC, false);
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

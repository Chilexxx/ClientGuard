package clientguard;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.JoinConfiguration;
import net.kyori.adventure.text.event.ClickEvent;
import net.kyori.adventure.text.event.HoverEvent;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextColor;
import net.kyori.adventure.text.format.TextDecoration;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Chat output: one styled line per result, details on hover, more on click. */
final class Messages {
    private Messages() { }

    static final TextColor ACCENT = TextColor.color(0x4FC3F7);
    static final TextColor CHEAT = TextColor.color(0xFF4B4B);
    static final TextColor MODDED = TextColor.color(0xFFC94A);
    static final TextColor CLEAN = TextColor.color(0x5BE37D);
    static final TextColor CHECKING = TextColor.color(0x7FD3FF);
    static final TextColor MUTED = TextColor.color(0x9AA4AE);
    static final TextColor DIM = NamedTextColor.DARK_GRAY;

    /** What the window and chat show for a player. */
    enum State { CHEAT, CHECKING, MODDED, CLEAN, UNCHECKED, EXEMPT }

    static State state(ClientGuard pl, Player p, ClientGuard.Session s) {
        if (s == null) return State.UNCHECKED;
        if (s.score() >= pl.getConfig().getInt("alert-score", 3)) return State.CHEAT;
        if (s.checking) return State.CHECKING;
        if (s.exempt) return State.EXEMPT;
        if (s.checkedAt == 0) return State.UNCHECKED;
        return pl.identify(p, s).startsWith("Vanilla") ? State.CLEAN : State.MODDED;
    }

    static TextColor color(State st) {
        return switch (st) {
            case CHEAT -> CHEAT;
            case CHECKING -> CHECKING;
            case MODDED -> MODDED;
            case CLEAN -> CLEAN;
            case UNCHECKED, EXEMPT -> MUTED;
        };
    }

    static String label(State st) {
        return switch (st) {
            case CHEAT -> "Flagged";
            case CHECKING -> "Checking...";
            case MODDED -> "Modded, no cheats found";
            case CLEAN -> "Clean";
            case UNCHECKED -> "Not checked this session";
            case EXEMPT -> "Exempt";
        };
    }

    static Component prefix() {
        return Component.text().append(Component.text("ClientGuard", ACCENT)).append(Component.text(" | ", DIM)).build();
    }

    static Component error(String text) { return prefix().append(Component.text(text, CHEAT)); }

    static Component note(String text) { return prefix().append(Component.text(text, MUTED)); }

    /** The result line: "ClientGuard » ⚠ Steve · Meteor Client posing as Vanilla · 16 pts", hover + click for more. */
    static Component line(ClientGuard pl, Player p, ClientGuard.Session s) {
        State st = state(pl, p, s);
        TextColor c = color(st);
        String icon = switch (st) { case CHEAT -> "⚠ "; case CLEAN -> "✔ "; case MODDED -> "◆ "; default -> "• "; };
        Component tail = st == State.CHEAT
                ? Component.text(s.score() + " pts", CHEAT)
                : Component.text(st == State.CLEAN ? "clean" : st == State.MODDED ? "no cheats found" : label(st).toLowerCase(), c);
        return prefix()
                .append(Component.text(icon, c))
                .append(Component.text(p.getName(), NamedTextColor.WHITE))
                .append(Component.text(" · ", DIM))
                .append(Component.text(pl.identify(p, s), c))
                .append(Component.text(" · ", DIM))
                .append(tail)
                .hoverEvent(HoverEvent.showText(card(pl, p, s)))
                .clickEvent(ClickEvent.runCommand("/cg info " + p.getName()));
    }

    /** The detail card used on hover and in /cg info. */
    static Component card(ClientGuard pl, Player p, ClientGuard.Session s) {
        return Component.join(JoinConfiguration.newlines(), cardLines(pl, p, s, true));
    }

    static List<Component> cardLines(ClientGuard pl, Player p, ClientGuard.Session s, boolean withHint) {
        State st = state(pl, p, s);
        List<Component> out = new ArrayList<>();
        out.add(Component.text().append(Component.text(p.getName(), NamedTextColor.WHITE))
                .append(Component.text("  " + label(st), color(st))).build());
        out.add(row("Client", pl.identify(p, s), color(st)));
        out.add(Component.text("Brand: ", MUTED).append(brand(pl, p, s)));
        out.add(row("Score", s.score() + " pts", s.score() > 0 ? CHEAT : CLEAN)
                .hoverEvent(HoverEvent.showText(Component.text("Each finding adds points. " + pl.getConfig().getInt("alert-score", 3)
                        + "+ = flagged (red alert to staff).\nClick: /cg points", MUTED)))
                .clickEvent(ClickEvent.runCommand("/cg points")));
        Map<String, String> d = pl.details.getOrDefault(p.getUniqueId(), Map.of());
        boolean any = false;
        for (Map.Entry<String, Integer> r : s.reasons.entrySet()) {
            if (r.getValue() <= 0) continue;
            if (!any) { out.add(Component.text("Findings", MUTED)); any = true; }
            out.add(Component.text().append(Component.text("  +" + r.getValue() + " ", CHEAT))
                    .append(Component.text(r.getKey(), NamedTextColor.WHITE))
                    .append(Component.text(" - " + d.getOrDefault(r.getKey(), ""), MUTED)).build());
        }
        synchronized (s) { if (!s.mods.isEmpty()) out.add(row("Mods seen", String.join(", ", s.mods), MODDED)); }
        out.add(row("Pack check", s.packSummary, NamedTextColor.WHITE));
        out.add(row("Sign check", s.signSummary, NamedTextColor.WHITE));
        out.add(row("Fake link check", s.linkSummary, s.reasons.containsKey("fake-link") ? CHEAT : NamedTextColor.WHITE));
        if (withHint) out.add(Component.text("Click for details", DIM, TextDecoration.ITALIC));
        return out;
    }

    /** The brand, marked fake when it says vanilla but a non-vanilla client was found. */
    static Component brand(ClientGuard pl, Player p, ClientGuard.Session s) {
        String b = String.valueOf(p.getClientBrandName());
        if (s != null && b.toLowerCase().contains("vanilla") && s.checkedAt > 0 && !pl.identify(p, s).startsWith("Vanilla"))
            return Component.text().append(Component.text(b, CHEAT, TextDecoration.STRIKETHROUGH))
                    .append(Component.text("  fake - spoofed", CHEAT)).build();
        return Component.text(b, NamedTextColor.WHITE);
    }

    private static Component row(String key, String value, TextColor valueColor) {
        return Component.text(key + ": ", MUTED).append(Component.text(value, valueColor));
    }

    /** /cg info: the card in chat plus buttons. */
    static void info(ClientGuard pl, CommandSender to, Player p, ClientGuard.Session s) {
        to.sendMessage(Component.text("─".repeat(20), DIM));
        for (Component c : cardLines(pl, p, s, false)) to.sendMessage(c);
        to.sendMessage(Component.text(" ")
                .append(button("Check again", "/cg check " + p.getName(), ACCENT))
                .append(Component.text("  "))
                .append(button("All players", "/cg players", ACCENT)));
        to.sendMessage(Component.text("─".repeat(20), DIM));
    }

    /** What each finding means, for /cg points. Order = strongest first. */
    static final String[][] FINDINGS = {
        {"known-cheat", "a known cheat client was recognised (Wurst, Meteor, Aoba...)"},
        {"socket-http", "the pack was downloaded by a known cheat client's own code"},
        {"scan-probes", "the client scanned the server's plugins"},
        {"fake-pack-status", "said the pack loaded but never downloaded it"},
        {"fake-link", "said it loaded a pack whose link cannot exist; vanilla rejects it silently"},
        {"pack-declined-stayed", "declined a required pack and did not leave"},
        {"custom-http", "the pack was downloaded by hand-written (non-game) code"},
        {"pack-ignored", "hid the pack prompt and kept playing"},
        {"translation-blocked", "hides vanilla text from the server (anti-detection)"},
        {"brand-spoof", "says \"vanilla\" but mods were found"},
        {"command-scan", "asked for many command names (plugin scanner)"},
        {"keybind-blocked", "hides key bindings from the server (anti-detection)"},
        {"other-http", "the pack was downloaded by a non-game HTTP client"},
        {"pack-refused", "blocked the pack without trying to download it"},
        {"sign-ignored", "never answered the hidden sign check (bot?)"},
        {"modded-brand", "honest modded client (Fabric, Forge, Lunar...): info only"},
        {"mod-found", "mods seen (Sodium, Mod Menu...): info only"},
    };

    static void points(ClientGuard pl, CommandSender to) {
        int alert = pl.getConfig().getInt("alert-score", 3);
        to.sendMessage(Component.text("─".repeat(20), DIM));
        to.sendMessage(prefix().append(Component.text("how the score works", NamedTextColor.WHITE)));
        to.sendMessage(Component.text("Every check that finds something adds points. Points add up per player.", MUTED));
        to.sendMessage(Component.text().append(Component.text("  0 ", CLEAN)).append(Component.text("clean or honest modded client", MUTED)).build());
        to.sendMessage(Component.text().append(Component.text("  " + alert + "+ ", CHEAT)).append(Component.text("flagged: red alert to staff", MUTED)).build());
        to.sendMessage(Component.text("ClientGuard never kicks or bans: staff decide.", MUTED));
        to.sendMessage(Component.text("Findings (hover for details):", MUTED));
        for (String[] f : FINDINGS) {
            int w = pl.weight(f[0]);
            to.sendMessage(Component.text().append(Component.text(String.format("  +%-2d ", w), w > 0 ? CHEAT : MUTED))
                    .append(Component.text(f[0], NamedTextColor.WHITE))
                    .hoverEvent(HoverEvent.showText(Component.text(f[1], MUTED))).build());
        }
        to.sendMessage(Component.text("─".repeat(20), DIM));
    }

    /** A flag from another server (or a stored one): "ClientGuard | [survival] ⚠ Steve · Meteor Client · 16 pts". */
    static Component networkLine(String server, String name, String client, int score, Map<String, Integer> reasons, Map<String, String> details) {
        List<Component> hover = new ArrayList<>();
        hover.add(Component.text().append(Component.text(name, NamedTextColor.WHITE)).append(Component.text("  Flagged on " + server, CHEAT)).build());
        hover.add(row("Client", client, CHEAT));
        hover.add(row("Score", score + " pts", CHEAT));
        reasons.forEach((id, w) -> hover.add(Component.text().append(Component.text("  +" + w + " ", CHEAT))
                .append(Component.text(id, NamedTextColor.WHITE)).append(Component.text(" - " + details.getOrDefault(id, ""), MUTED)).build()));
        return prefix().append(Component.text("[" + server + "] ", MUTED))
                .append(Component.text("\u26a0 ", CHEAT)).append(Component.text(name, NamedTextColor.WHITE))
                .append(Component.text(" \u00b7 ", DIM)).append(Component.text(client, CHEAT))
                .append(Component.text(" \u00b7 ", DIM)).append(Component.text(score + " pts", CHEAT))
                .hoverEvent(HoverEvent.showText(Component.join(JoinConfiguration.newlines(), hover)));
    }

    /** /cg history: newest first. */
    static void history(CommandSender to, String name, List<NetworkStore.Hist> list) {
        to.sendMessage(Component.text("\u2500".repeat(20), DIM));
        to.sendMessage(prefix().append(Component.text("history of " + name, NamedTextColor.WHITE)));
        if (list.isEmpty()) to.sendMessage(Component.text("No checks recorded yet.", MUTED));
        java.text.SimpleDateFormat f = new java.text.SimpleDateFormat("dd MMM HH:mm");
        for (NetworkStore.Hist h : list) {
            boolean bad = h.score() > 0;
            String ids = h.reasons();
            if (ids != null && ids.contains("\t")) {                    // network form: id \t points \t detail lines
                Map<String, Integer> rs = new java.util.LinkedHashMap<>(); Map<String, String> ds = new java.util.LinkedHashMap<>();
                NetworkStore.decode(ids, rs, ds);
                ids = String.join(", ", rs.keySet());
            }
            to.sendMessage(Component.text().append(Component.text(f.format(new java.util.Date(h.at())) + " ", MUTED))
                    .append(Component.text("[" + h.server() + "] ", DIM))
                    .append(Component.text(h.client(), bad ? CHEAT : CLEAN))
                    .append(Component.text(bad ? "  " + h.score() + " pts" : "  clean", bad ? CHEAT : CLEAN))
                    .hoverEvent(HoverEvent.showText(Component.text(ids == null || ids.isEmpty() ? "no findings" : ids, MUTED))).build());
        }
        to.sendMessage(Component.text("\u2500".repeat(20), DIM));
    }

    static Component button(String text, String command, TextColor c) {
        return Component.text("[" + text + "]", c)
                .hoverEvent(HoverEvent.showText(Component.text(command, MUTED)))
                .clickEvent(ClickEvent.runCommand(command));
    }

    static void help(CommandSender to, String label) {
        to.sendMessage(prefix().append(Component.text("commands", NamedTextColor.WHITE)));
        to.sendMessage(cmd(label, "players", "window with every online player and their client"));
        to.sendMessage(cmd(label, "info <player>", "result and findings"));
        to.sendMessage(cmd(label, "check <player>", "check again now (no resource pack)"));
        to.sendMessage(cmd(label, "history <player>", "every past check of a player"));
        to.sendMessage(cmd(label, "suppress <player>", "hide this player's alerts until midnight (toggle)"));
        to.sendMessage(cmd(label, "exempt <player>", "never check or flag this player (toggle)"));
        to.sendMessage(cmd(label, "lookup <player>", "stored flag from any server of the network"));
        to.sendMessage(cmd(label, "clear <player>", "forget a player's flag and history (whole network)"));
        to.sendMessage(cmd(label, "points", "how the score works"));
        to.sendMessage(cmd(label, "reload", "reload config.yml"));
    }

    private static Component cmd(String label, String args, String what) {
        String c = "/" + label + " " + args;
        return Component.text("  " + c, ACCENT).append(Component.text("  " + what, MUTED))
                .clickEvent(ClickEvent.suggestCommand("/" + label + " " + args.split(" ")[0] + " "));
    }
}

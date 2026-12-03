package clientguard;

import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import org.bukkit.entity.Player;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

/**
 * The fake-link check: catches clients that fake their resource pack answers, without any real pack.
 *
 * <p>How it works: the player is offered a resource pack whose link cannot exist ({@value #URL}).
 * <ul>
 *   <li>The vanilla game only accepts http and https links. It answers "invalid URL" at once: no prompt, no
 *       download, no message, nothing on screen.</li>
 *   <li>A client that blocks or spoofs server packs often answers "accepted / downloaded / loaded" to everything it
 *       does not want to download. Nothing can be loaded from this link, so that answer is a lie: finding
 *       "fake-link".</li>
 * </ul>
 *
 * <p>What it does not touch: the server's real resource pack. The fake pack has its own id and is never added to the
 * player's packs. The answer is taken out of the connection here, before the server or any other plugin sees it, so a
 * plugin that kicks players whose pack failed does not react to it.
 *
 * <p>Only a claimed success counts. "Invalid URL", "failed", "declined" (older game versions) and no answer are fine.
 */
final class FakeLink {
    private FakeLink() { }

    static final String URL = "invalid://clientguard";
    private static final String HANDLER = "clientguard_link";

    /** True when the client claims it took a pack that cannot exist. */
    static boolean faked(List<String> answers) {
        return answers.contains("ACCEPTED") || answers.contains("DOWNLOADED") || answers.contains("SUCCESSFULLY_LOADED");
    }

    /** Offers the fake pack; each answer goes to {@code answer} (on a network thread). */
    static void send(Player p, Consumer<String> answer) throws Exception {
        Object handle = p.getClass().getMethod("getHandle").invoke(p);
        Object listener = handle.getClass().getField("connection").get(handle);
        Channel ch = channel(listener);
        Catcher catcher = (Catcher) ch.pipeline().get(HANDLER);
        if (catcher == null) ch.pipeline().addBefore("packet_handler", HANDLER, catcher = new Catcher());
        UUID id = UUID.randomUUID();
        catcher.waiting.put(id, answer);

        ClassLoader cl = handle.getClass().getClassLoader();
        Object push = Class.forName("net.minecraft.network.protocol.common.ClientboundResourcePackPushPacket", true, cl)
                .getConstructor(UUID.class, String.class, String.class, boolean.class, Optional.class)
                .newInstance(id, URL, "", false, Optional.empty());
        Class<?> packet = Class.forName("net.minecraft.network.protocol.Packet", true, cl);
        listener.getClass().getMethod("send", packet).invoke(listener, push);
    }

    /** Removes the catcher from a player's connection (plugin disable). */
    static void remove(Player p) {
        try {
            Object handle = p.getClass().getMethod("getHandle").invoke(p);
            Channel ch = channel(handle.getClass().getField("connection").get(handle));
            if (ch.pipeline().get(HANDLER) != null) ch.pipeline().remove(HANDLER);
        } catch (Exception ignored) { }
    }

    private static Channel channel(Object listener) throws Exception {
        Object conn = listener.getClass().getField("connection").get(listener);
        return (Channel) conn.getClass().getField("channel").get(conn);
    }

    /** Takes the answers to the fake pack out of the connection; every other packet passes untouched. */
    private static final class Catcher extends ChannelInboundHandlerAdapter {
        final Map<UUID, Consumer<String>> waiting = new ConcurrentHashMap<>();

        @Override public void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
            if (msg.getClass().getSimpleName().equals("ServerboundResourcePackPacket")) {
                Consumer<String> answer = waiting.get((UUID) msg.getClass().getMethod("id").invoke(msg));
                if (answer != null) {
                    answer.accept(String.valueOf(((Enum<?>) msg.getClass().getMethod("action").invoke(msg)).name()));
                    return;                                        // ours: the server never sees it
                }
            }
            ctx.fireChannelRead(msg);
        }
    }
}

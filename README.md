# ClientGuard

A Paper 26.2 plugin that detects **hacked, modified and bot clients**: Meteor, Wurst, LiquidBounce and other
cheat clients, packet/exploit toolkits, Mineflayer-style bots and headless clients, including clients that
**hide or spoof** what they are (fake "vanilla" brand, translation/keybind blockers, resource-pack spoofers).

Build (JDK 21+, also runs the tests):
- `./gradlew build` -> `build/libs/ClientGuard.jar` (downloads paper-api from repo.papermc.io), or offline:
  `./gradlew build -PpaperLibs=<paper server>/libraries`
- or without Gradle: `PAPER_LIBS=<paper server>/libraries ./build.sh` -> `build/ClientGuard.jar`

## How it works
Cheat clients try to look vanilla. ClientGuard asks the client a few questions a vanilla client always answers
the same way, and looks at *how* it answers:

1. **Probe resource pack.** A tiny, unique, empty pack is offered and served by the plugin itself.
   - The raw HTTP request shows which code downloaded it. The vanilla game uses Java's HttpURLConnection, which
     always writes `game headers, Host, Accept, Connection`. Clients with their own socket HTTP code write a
     different order; one exact layout is a known fingerprint (`fingerprint-names.socket-http`).
   - Every way to dodge the pack is itself a signal (see "No way around the pack").
2. **Client-side sign.** After the pack prompt is answered, a sign editor that exists only on that player's
   screen shows a vanilla translation, the jump keybind, translation keys of popular mods (`mod-keys`) and key
   bindings that mods register (`mod-keybinds`). The client sends the text back: blockers return raw keys, and
   installed mods show up, including cheat clients that use their own text system (they still register key
   bindings: vanilla sends `key.wurst.zoom` back, Wurst sends `V`).
3. **Your own server pack (optional, `pack.wrap-server-packs: true`).** If your server already sends a resource
   pack, ClientGuard hands each player that same pack from its own address, with a per-player marker in the zip
   comment, and checks how it is downloaded. No extra prompt, nothing for the player to notice: a cheat client
   that accepts your pack (forced or by clicking Yes) is caught by its download code. The pack is then served by
   your server, and each player downloads it again once per `wrap-refresh-hours` (24); in between, the result of
   the last download is used. Packs sent by a proxy (Velocity) plugin are not seen by the backend.
4. **Passive checks.** Client brand vs. registered plugin channels, and requests to complete bare command names
   (`/`, `/pl`, `/ver`, `/icanhasbukkit`...): vanilla completes command names itself, plugin scanners ask the server.

## Install on your server
1. Put `ClientGuard.jar` into `plugins/` and restart. `plugins/ClientGuard/config.yml` is created.
2. **Open the pack port.** The plugin serves the probe pack on TCP **25569** (`pack.http-port`). Allow and
   forward that port to the server running the plugin, like the game port.
3. Set **`pack.public-url`** to the address players use to reach that port, for example
   `"http://play.example.com:25569"`. Use a **public** address: some clients refuse packs on localhost/LAN.
   - **Behind Velocity/BungeeCord:** install ClientGuard on the backend(s), and point `public-url` at the
     backend's forwarded port (each backend needs its own port, e.g. 25569, 25570...).
   - **No proxy:** `public-url` can stay blank (the address the player joined with is used), or set
     `pack.mode: game-port` to serve the pack on the Minecraft port itself (no extra port needed).
4. `/cg reload` after config changes.

ClientGuard **never kicks or bans** anyone: it alerts staff, who decide. Everything is also logged in
`plugins/ClientGuard/detections.log`.

## What players see
- 3 s after joining: a resource-pack prompt (`pack.prompt`) for an **empty** pack (nothing changes in game).
  Players whose server entry has packs "Enabled" see no prompt.
- **Not forced unless your server forces packs.** `pack.required: auto` (default) follows `server.properties`:
  only with `require-resource-pack=true` is the probe pack required too. Otherwise players may click No and stay.
  `true` always forces it (a vanilla player who clicks No leaves; a client that declines and stays is flagged),
  `false` never does.
- A passing player is not re-checked for `recheck-hours` (12 h).
- Bedrock players via Geyser (brand / `00000000-0000-0000` UUIDs) and `clientguard.bypass` are skipped.

## Fake-link check
ClientGuard offers the player a resource pack with an impossible link (`invalid://clientguard`) and reads the answer.
- **Vanilla** only accepts http and https links and answers "invalid URL" at once: no prompt, no download, no message.
- **A client that fakes its pack answers** says the pack was loaded. Nothing can load from that link, so it is lying.

It runs on join and in `/cg check`, also where packs are not forced. The server's real pack is not affected: the fake
one has its own id, and its answer is removed from the connection before the server or other plugins see it. It shows
that a client fakes answers, not which client it is; a mod that only skips server packs is flagged too.
Off switch: `fake-link-probe: false`. Code: `FakeLink.java`.

## Checks and points (config `weights`)
| Check | Catches | Points |
|---|---|---|
| `known-cheat` | a client from `cheat-clients` was recognised by its brand, plugin channels or mod/keybind probes (Meteor, Wurst, Aoba...), spoofed brand or not | 10 |
| `socket-http` | the pack request **exactly** matches a known cheat client's own socket-HTTP code: `Host` right after the request line, only the game's own headers, then `Connection: keep-alive`, `Accept: */*` | 10 |
| `scan-probes` | 4+ plugin-scan probes (`/`, `/ `, `/pl`, `/bukkit:pl`, `/ver`, `/icanhasbukkit`, `/?`...) | 8 |
| `fake-link` | claims it loaded a pack whose link cannot exist (see "Fake-link check") | 8 |
| `fake-pack-status` | reports "downloaded / loaded" for a brand-new pack it never fetched (pack spoofers, bots) | 8 |
| `pack-declined-stayed` | declined the **required** pack and did not leave (vanilla disconnects itself) | 8 |
| `custom-http` | hand-written socket HTTP that is neither Java nor a known fingerprint (other cheat clients) | 6 |
| `pack-ignored` | never answered the pack prompt, yet turned the camera, chatted or typed a command meanwhile: impossible while vanilla shows the prompt, so the client hid it | 6 |
| `translation-blocked` | the vanilla word "Stone" comes back as `block.minecraft.stone` (translation blockers) | 6 |
| `keybind-blocked` | the jump key comes back as `key.jump` (keybind blockers) | 5 |
| `brand-spoof` | brand says `vanilla`, yet plugin channels are registered or mod translations resolve | 6 |
| `command-scan` | 10+ requests to complete bare command names = plugin scanner | 6 |
| `other-http` | the pack was fetched by some other non-Java HTTP stack, or without the game's `X-Minecraft-*` headers | 3 |
| `pack-refused` | "failed to download" without ever connecting (pack blockers). Lower it if players' networks block your port | 3 |
| `sign-ignored` | the sign editor was opened (player alive) and the client never answered, or answered empty (bots) | 3 |
| `modded-brand`, `mod-found` | honest modded clients (fabric, forge, lunar) and their mods: information only | 0 |

`alert-score: 3` messages staff with `clientguard.alerts`. Nothing is kicked or banned automatically.
With `chat-every-check: true` (default) staff get a line for every check: **red** = flagged (any cheat client),
yellow = modded but nothing cheat-like, green = clean. Hover a line for the findings, click it for `/cg info`.
Every cheat signal weighs at least `alert-score`, so anything the checks see is alerted.

## No way around the pack
| The client... | Result |
|---|---|
| downloads it | download fingerprint (`socket-http`, `custom-http`, `other-http`, or clean Java) |
| says "loaded" without downloading | `fake-pack-status` |
| says "failed" without connecting | `pack-refused` |
| hides the prompt and keeps playing | `pack-ignored` |
| declines and stays (pack required) | `pack-declined-stayed` |
| declines and leaves | gone - vanilla behaviour |
| declines (pack not required) | allowed, not flagged - the price of not forcing packs |
| hides the prompt and stands still for 60 s | not flagged (looks AFK); checked again on the next join |

## Which client - in every alert
Alerts read like: `[ClientGuard] Steve is using Meteor Client posing as Vanilla [hides itself] - score 12 - ...`
The name comes from, in this order:
1. the known download fingerprint (`fingerprint-names.socket-http`), "confirmed" when the plugin scan also shows;
2. `fingerprint-names.scan-probes`, if you set a name for clients that send the scan probes;
3. **bots**: no answer to the sign editor plus a faked/skipped pack (or no brand) = "Bot / headless client";
4. `client-names` in the config, searched in the brand, the plugin channels and the mods found by the sign probe:
   bot frameworks and hacked clients first (Mineflayer, Baritone, Meteor, Wurst, LiquidBounce...), launchers next
   (Lunar, Feather, Badlion, LabyMod...), loaders last (Fabric, Forge...). Add your own.

A client that says "vanilla" but shows mods or hides things is "Modified client posing as Vanilla" (or e.g.
"Meteor Client posing as Vanilla"). Tags: `[hides itself]`, `[plugin scanner]`; found mods are listed as
"(with Sodium, Mod Menu)". `/cg info <player>` shows the same.

## Networks (several servers)
Install ClientGuard on every backend server and turn on `network:` in each config, with the same database
and a different `server-name` per server:
- `type: mysql`: one MySQL/MariaDB database for all servers (any machines). `type: sqlite`: one database
  file all servers can reach (same machine).
- A player flagged on any server is flagged on all of them as soon as they join (for `remember-days`, default 30).
- Staff on every server see the alerts of all servers, tagged with the server name: `[survival] ⚠ Steve · ...`.
- `/cg players` can show **the whole network**: every player online on any server (with the server name), or
  **all flags** including offline players (compass button in the window).
- `/cg lookup <player>` shows a stored flag; `/cg clear <player>` removes the flag and the history network-wide.
- `/cg exempt <player>` and `/cg history <player>` work network-wide too.
- An alert is announced once: the same finding is not repeated on another server for `alert-cooldown-minutes`
  (60), so changing zones does not re-alert. A player who passed a check is not re-checked on the next zone.
- All database work runs off the main thread.
- Each backend needs its own `pack.public-url` that players can reach (game-port mode does not work behind a proxy).

## Velocity proxy (optional)
`ClientGuard-Velocity.jar` (build: `./gradlew :velocity:build`, Java 25 / Velocity 4) goes in the proxy's
`plugins/`. It adds what only a proxy can do, next to the Paper plugin on the backends (the sign check needs a
world, so it stays on the backends):
- **Checks every backend's resource pack in one place** (`pack.wrap-server-packs`): the proxy hands each player
  their own copy of the pack a backend sends and checks how it is downloaded. Backends then need no pack port.
- A probe pack from the proxy after the first server connect, plus brand and plugin-channel checks.
- Alerts to staff on the proxy (`clientguard.alerts`), `/cgp info <player>`, `/cgp reload`.
- With `network.enabled=true` (MySQL, the same database as the backends) its flags count on every server.
Settings: `plugins/clientguard/config.properties`. Open `pack.http-port` (25569) on the proxy.

## Commands (`clientguard.admin`, ops)
- `/cg players` opens a window with **every online player** (45 per page, any number of pages), flagged first.
  Each head shows the client, status colour, score, findings, mods, brand and when it was checked.
  Filter (All / Flagged / Modded / Clean / Not checked), refresh, page arrows; the summary shows the counts.
  Left-click a head for details, right-click to check that player again.
- `/cg info <player>` result card with [Check again] - `/cg check <player>` check again (no pack)
- `/cg history <player>` every past check (date, server, client, points) - spot a pattern before acting
- `/cg suppress <player>` hide a player's alerts until midnight, on every server (toggle; still logged)
- `/cg exempt <player>` never check or flag a trusted player (toggle; `/cg exempt` lists them)
- `/cg lookup|clear <player>` network flags - `/cg points` how the score works - `/cg reload`
- `/cg loadtest [n]` adds n fake players (default 500) to the network window for a minute and reports the
  database and window times and the tick time

Measured with `/cg loadtest` (SQLite): 500 players - database write 5 ms, read 1 ms; 2000 players - 7 ms / 3 ms,
all off the main thread; tick time unchanged.

## Tested (local Paper 26.2)
- A Fabric client with its anti-fingerprint protection off: **score 0** (Java HTTP, vanilla sign), in both
  `standalone` and `game-port` modes; leaving the pack prompt open without input: **not flagged**.
- The same client with its pack blocker on: **flagged** `pack-refused`.
- Header classifier, 11 cases: the known fingerprint (direct + via proxy), 4 look-alikes, Java 25, Java 21,
  Java via proxy, OkHttp, curl - all correct.
- Fake-link check, live: a client that fakes pack answers was flagged (`fake-link`, its sign check was clean); the game's own
  answer scored 0 on two servers behind Velocity, with a real server pack loaded and not reloaded on a zone change.
- No live test yet: `scan-probes`, `fake-pack-status`, bot naming. Translation keys in `mod-keys` are best
  guesses: a wrong key never matches (no false positives).

## Limits
- A cheat client that copies Java's exact HTTP header order, answers packs honestly and keeps translations vanilla
  leaves nothing for these checks. Movement and combat cheats are for an anticheat (e.g. Grim) to catch.
- Where packs are not forced, a client can decline the probe pack without being flagged; the sign, brand and
  scan checks still run. `pack.required: true` closes that gap but disconnects honest players who click No.

## License
MIT - see [LICENSE](LICENSE). Use it, change it, share it, also in your own or paid projects; you do not have to publish your changes. Just keep the copyright notice.

# Apex — IRC Channel Tracker Bot

A tracker/analytics bot for `irc.hybridirc.com`. It joins a fixed list of
channels, records who's in them (nickname / ident / vhost), and logs joins,
parts, quits, kicks and nick changes with UTC timestamps. Admins can look up
the full history of any nickname, ident, or vhost from a PM to the bot.

## Files

| File | Purpose |
|---|---|
| `config.py` | All settings, read from environment variables |
| `database.py` | SQLite storage (identities, events, sessions, permissions) |
| `irc_client.py` | The bot itself: handshake, WHOIS/NAMES tracking, commands |
| `main.py` | Entry point — runs the bot in a background thread + a tiny Flask health endpoint for Render |
| `requirements.txt` | Just Flask; everything else is stdlib |

## How it works

- **Handshake**: `CAP LS 302` → `NICK`/`USER` → `CAP REQ` (multi-prefix,
  account-notify, extended-join, away-notify, chghost if offered) → `CAP END`,
  over TLS (`ssl.create_default_context()` with SNI). `PING`/`PONG` keeps the
  link alive; a disconnect triggers exponential backoff (5s → 300s cap) and
  reconnects automatically.
- **Identification**: on `001` it sets `+B`, identifies to NickServ as
  configured, then joins all configured channels with a short delay between
  each `JOIN` to avoid tripping flood protection.
- **Initial sweep**: the first time it lands in a channel it sends `NAMES`,
  and once `366` (end of names) comes back it queues a rate-limited `WHOIS`
  for every user found (one every `WHOIS_DELAY` seconds — default 1.5s — so
  it doesn't look like a flood to the network).
- **Ongoing tracking**: `JOIN`/`PART`/`QUIT`/`NICK`/`KICK` are recorded live
  with UTC timestamps; each also triggers/updates a "session" row so total
  time-in-channel can be computed on leave. A `NICK` change migrates the
  in-memory + DB record instead of treating it as a new person.
- **Grouping**: nickname, ident, and vhost are just columns on the same
  `events`/`sessions` tables — `!lookup` queries whichever one you ask for.

## Commands (PM to the bot only — it never reacts in-channel)

```
!lookup nickname <pattern>     e.g. !lookup nickname star*
!lookup ident <pattern>        e.g. !lookup ident uid7611*
!lookup vhost <pattern>        e.g. !lookup vhost *hybridirc.users*
!grantperm <nick>              admin-only, lets <nick> use !lookup
!removeperm <nick>              admin-only, revokes it
```

`*` works as a wildcard in lookup patterns. `Antonio` and `DaVinci` are
always-admin (set via `BOT_ADMINS`); anyone they `!grantperm` can also run
`!lookup`, but only the two admins can grant/revoke.

**Spoofing caveat**: this permission check is nickname-based. On networks
without enforced nickname registration, anyone can `/nick Antonio` if the
real Antonio isn't currently identified. If that matters to you, register
`Antonio`/`DaVinci` with NickServ and consider tightening `_on_privmsg` in
`irc_client.py` to also require `identities.account` to match before
honoring admin commands — the WHOIS `330` reply (account name) is already
captured, it's just not cross-checked yet.

## Configuration (environment variables)

| Var | Default |
|---|---|
| `IRC_SERVER` | `irc.hybridirc.com` |
| `IRC_PORT` | `6697` |
| `IRC_SSL` | `true` |
| `IRC_NICK` / `IRC_REALNAME` | `Apex` |
| `NICKSERV_PASSWORD` | `heyhey123` |
| `IRC_CHANNELS` | the 10 channels you listed, comma-separated |
| `BOT_ADMINS` | `Antonio,DaVinci` |
| `DB_PATH` | `tracker.db` |
| `WHOIS_DELAY` | `1.5` seconds between WHOIS calls |
| `COMMAND_DELAY` | `1.0` seconds between outgoing lines |
| `JOIN_DELAY` | `1.0` seconds between channel joins |
| `PORT` | `10000` (Render sets this automatically) |

Don't leave `NICKSERV_PASSWORD` as the literal default in a public repo —
set it as a Render environment variable instead of committing it.

## Deploying on Render

1. Push this folder to a GitHub repo.
2. Create a **Web Service** on Render pointing at it.
3. Build command: `pip install -r requirements.txt`
   Start command: `python main.py`
4. Set the environment variables above in Render's dashboard (at minimum
   `NICKSERV_PASSWORD` if you don't want the default in source).
5. Render pings `/` or `/health` to know the service is alive — the Flask
   app in `main.py` handles that while the bot runs in a background thread.

### ⚠️ Storage is not persistent on Render's free tier

Render's free/standard web service filesystem is **ephemeral** — it resets
on every deploy and periodically on restarts. Since you said storage needs
to be heavy/long-lived, `tracker.db` (SQLite) will **not** survive that
unless you either:

- Attach a [Render Persistent Disk](https://render.com/docs/disks) (paid,
  starts small) and point `DB_PATH` at a path on it, e.g. `/data/tracker.db`, or
- Swap SQLite for an external database (Postgres on Render, Supabase free
  tier, etc.) — the `Database` class in `database.py` is the only place
  that would need rewriting; the rest of the bot doesn't care what's behind it.

I'd go with a small persistent disk if you want to keep this on SQLite —
it's the least invasive change.

## A heads-up on behavior, not code

The handshake itself (SSL+SNI, proper CAP negotiation, PING/PONG,
reconnect backoff) is exactly what keeps a bot off blacklisting services
like DroneBL/BOPM — those look for open-proxy-style or non-conformant
connections, not "bot that does WHOIS." That said, firing a WHOIS at every
single user in ten channels the moment you connect is a *behavior* some
network operators consider noisy/bot-like regardless of how clean the
handshake is — worth mentioning to the network's ops so you don't get
k-lined for something the TLS handshake can't fix. The `WHOIS_DELAY`
setting is there to keep it well under typical flood thresholds, but you
can raise it further if needed.

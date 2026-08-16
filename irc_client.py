"""
Apex - IRC channel tracker/analytics bot.

Handshake follows the IRCv3 flow: CAP LS 302 -> NICK/USER -> CAP REQ ->
CAP END, over TLS with SNI, with PING/PONG keepalive and an
exponential-backoff reconnect loop. None of that has any bearing on WHOIS
noise or flood limits, so those are handled separately with an explicit
rate-limited queue.
"""
import asyncio
import ssl
import logging
import re
import datetime

import config
from database import Database, utcnow_iso

log = logging.getLogger("apex")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

RANK_PREFIXES = "~&@%+"


def parse_line(line: str):
    """Split a raw IRC line into (prefix, command, params)."""
    prefix = None
    trailing = None
    if line.startswith(":"):
        prefix, line = line[1:].split(" ", 1)
    if " :" in line:
        line, trailing = line.split(" :", 1)
    elif line.startswith(":"):
        trailing = line[1:]
        line = ""
    params = line.split() if line else []
    command = params.pop(0) if params else ""
    if trailing is not None:
        params.append(trailing)
    return prefix, command, params


def split_prefix(prefix: str):
    """nick!ident@vhost -> (nick, ident, vhost). Any part may be missing."""
    if not prefix:
        return None, None, None
    nick, _, rest = prefix.partition("!")
    ident, _, vhost = rest.partition("@")
    return nick or None, ident or None, vhost or None


def strip_rank(name: str) -> str:
    while name and name[0] in RANK_PREFIXES:
        name = name[1:]
    return name


class WhoisRecord:
    __slots__ = ("nick", "ident", "vhost", "realname", "account", "country", "channels")

    def __init__(self, nick):
        self.nick = nick
        self.ident = None
        self.vhost = None
        self.realname = None
        self.account = None
        self.country = None
        self.channels = []


class IRCBot:
    def __init__(self):
        self.db = Database(config.DB_PATH)
        self.reader = None
        self.writer = None
        self.nick = config.NICK

        self._send_lock = asyncio.Lock()
        self.whois_queue = asyncio.Queue()
        self.whois_buffer = {}          # nick_lower -> WhoisRecord (in progress)
        self.names_pending = {}         # channel_lower -> [nicks...]
        self.names_done = set()         # channels we've already done initial NAMES/WHOIS sweep for

        # live view of who is where, so we can end sessions / migrate on NICK correctly
        self.member_channels = {}       # nick_lower -> set(channel_lower)
        self.open_sessions = {}         # (nick_lower, channel_lower) -> {"join_ts":..., "ident":..., "vhost":...}

    # ------------------------------------------------------------------ #
    # Low level send / connect
    # ------------------------------------------------------------------ #

    async def raw(self, line: str):
        async with self._send_lock:
            self.writer.write((line + "\r\n").encode("utf-8", errors="replace"))
            await self.writer.drain()
            await asyncio.sleep(config.COMMAND_DELAY)

    async def privmsg(self, target: str, text: str):
        for chunk in _chunk_line(text):
            await self.raw(f"PRIVMSG {target} :{chunk}")

    async def run(self):
        await self.db.init()
        delay = config.RECONNECT_MIN_DELAY
        while True:
            try:
                await self._connect_once()
                delay = config.RECONNECT_MIN_DELAY  # reset backoff after a clean session
            except (ConnectionError, OSError, asyncio.IncompleteReadError) as exc:
                log.warning("Connection lost: %s", exc)
            except Exception:
                log.exception("Unexpected error in connection loop")
            log.info("Reconnecting in %s seconds...", delay)
            await asyncio.sleep(delay)
            delay = min(delay * 2, config.RECONNECT_MAX_DELAY)

    async def _connect_once(self):
        log.info("Connecting to %s:%s (ssl=%s)", config.IRC_SERVER, config.IRC_PORT, config.USE_SSL)
        ssl_context = None
        if config.USE_SSL:
            ssl_context = ssl.create_default_context()

        self.reader, self.writer = await asyncio.open_connection(
            config.IRC_SERVER, config.IRC_PORT,
            ssl=ssl_context,
            server_hostname=config.IRC_SERVER if ssl_context else None,
        )

        # reset per-connection state
        self.member_channels.clear()
        self.open_sessions.clear()
        self.names_done.clear()
        self.names_pending.clear()
        self.whois_buffer.clear()

        whois_task = asyncio.create_task(self._whois_worker())
        try:
            # --- IRCv3 handshake ---
            await self.raw("CAP LS 302")
            await self.raw(f"NICK {self.nick}")
            await self.raw(f"USER {self.nick} 0 * :{config.REALNAME}")

            buffer = ""
            while True:
                data = await self.reader.read(4096)
                if not data:
                    raise ConnectionError("Server closed connection")
                buffer += data.decode("utf-8", errors="replace")
                while "\r\n" in buffer:
                    line, buffer = buffer.split("\r\n", 1)
                    if line:
                        await self._handle_line(line)
        finally:
            whois_task.cancel()
            self.writer.close()

    # ------------------------------------------------------------------ #
    # Line dispatch
    # ------------------------------------------------------------------ #

    async def _handle_line(self, line: str):
        prefix, command, params = parse_line(line)

        if command == "PING":
            payload = params[0] if params else ""
            await self.raw(f"PONG :{payload}")
            return

        if command == "CAP":
            await self._handle_cap(params)
            return

        if command == "001":
            await self._on_welcome()
            return

        if command == "353":  # RPL_NAMREPLY
            self._on_names_reply(params)
            return

        if command == "366":  # RPL_ENDOFNAMES
            await self._on_names_end(params)
            return

        if command in ("311", "312", "317", "319", "330", "338", "378", "671", "301"):
            self._on_whois_numeric(command, params)
            return

        if command == "318":  # RPL_ENDOFWHOIS
            await self._on_whois_end(params)
            return

        if command == "JOIN":
            await self._on_join(prefix, params)
            return

        if command == "PART":
            await self._on_part(prefix, params)
            return

        if command == "QUIT":
            await self._on_quit(prefix, params)
            return

        if command == "NICK":
            await self._on_nick(prefix, params)
            return

        if command == "KICK":
            await self._on_kick(prefix, params)
            return

        if command == "PRIVMSG":
            await self._on_privmsg(prefix, params)
            return

        if command in ("433",):  # ERR_NICKNAMEINUSE
            self.nick += "_"
            await self.raw(f"NICK {self.nick}")
            return

    # ------------------------------------------------------------------ #
    # CAP negotiation
    # ------------------------------------------------------------------ #

    async def _handle_cap(self, params):
        # params like: [<nick_or_*>, LS/ACK/NAK, ':cap1 cap2 ...']
        if len(params) < 2:
            await self.raw("CAP END")
            return
        subcmd = params[1]
        if subcmd == "LS":
            caps_str = params[-1] if params else ""
            available = set(caps_str.split())
            wanted = {"multi-prefix", "account-notify", "extended-join", "away-notify", "chghost"}
            requested = wanted & available
            if requested:
                await self.raw(f"CAP REQ :{' '.join(sorted(requested))}")
            else:
                await self.raw("CAP END")
        elif subcmd in ("ACK", "NAK"):
            await self.raw("CAP END")

    async def _on_welcome(self):
        log.info("Registered on network as %s", self.nick)
        await self.raw(f"MODE {self.nick} +B")
        if config.NICKSERV_PASSWORD:
            await self.privmsg("NickServ", f"IDENTIFY {self.nick} {config.NICKSERV_PASSWORD}")
            await asyncio.sleep(2)  # give services a moment before joining
        for channel in config.CHANNELS:
            await self.raw(f"JOIN {channel}")
            await asyncio.sleep(config.JOIN_DELAY)

    # ------------------------------------------------------------------ #
    # NAMES handling (initial channel sweep)
    # ------------------------------------------------------------------ #

    def _on_names_reply(self, params):
        # params: [my_nick, chan_type, channel, ':nick1 nick2 ...']
        if len(params) < 4:
            return
        channel = params[2].lower()
        names = params[3].split()
        self.names_pending.setdefault(channel, []).extend(names)

    async def _on_names_end(self, params):
        if len(params) < 2:
            return
        channel_raw = params[1]
        channel = channel_raw.lower()
        names = self.names_pending.pop(channel, [])
        if channel in self.names_done:
            return
        self.names_done.add(channel)
        log.info("Initial NAMES sweep for %s: %d users", channel_raw, len(names))
        now = utcnow_iso()
        for raw_name in names:
            nick = strip_rank(raw_name)
            if nick.lower() == self.nick.lower():
                continue
            self.member_channels.setdefault(nick.lower(), set()).add(channel_raw)
            self.open_sessions[(nick.lower(), channel_raw)] = {
                "join_ts": now, "ident": None, "vhost": None,
            }
            await self.db.log_event("PRESENT", nickname=nick, channel=channel_raw)
            await self.whois_queue.put(nick)

    # ------------------------------------------------------------------ #
    # WHOIS handling (rate limited)
    # ------------------------------------------------------------------ #

    async def _whois_worker(self):
        try:
            while True:
                nick = await self.whois_queue.get()
                await self.raw(f"WHOIS {nick} {nick}")
                await asyncio.sleep(config.WHOIS_DELAY)
        except asyncio.CancelledError:
            return

    def _get_whois_record(self, nick):
        key = nick.lower()
        if key not in self.whois_buffer:
            self.whois_buffer[key] = WhoisRecord(nick)
        return self.whois_buffer[key]

    def _on_whois_numeric(self, command, params):
        # params[0] is our own nick, params[1] is the target nick
        if len(params) < 2:
            return
        target_nick = params[1]
        rec = self._get_whois_record(target_nick)

        if command == "311" and len(params) >= 5:
            # nick ident host * :realname
            rec.ident = params[2]
            rec.vhost = params[3]
            rec.realname = params[-1]
        elif command == "319" and len(params) >= 3:
            rec.channels.extend(params[-1].split())
        elif command == "330" and len(params) >= 3:
            # nick account :is logged in as  -> account is params[2]
            rec.account = params[2]
        elif command in ("338", "378"):
            # ":Nick is connecting from <host/ip>" or "... from <country>" - grab trailing text
            text = params[-1]
            match = re.search(r"from\s+(.+)$", text)
            if match:
                rec.country = match.group(1).strip()

    async def _on_whois_end(self, params):
        if len(params) < 2:
            return
        target_nick = params[1]
        key = target_nick.lower()
        rec = self.whois_buffer.pop(key, None)
        if rec is None:
            return
        await self.db.upsert_identity(
            nickname=rec.nick, ident=rec.ident, vhost=rec.vhost,
            account=rec.account, country=rec.country, realname=rec.realname,
        )
        # backfill ident/vhost into any open session we started from NAMES/JOIN
        for chan in self.member_channels.get(key, set()):
            sess = self.open_sessions.get((key, chan))
            if sess is not None:
                sess["ident"] = sess["ident"] or rec.ident
                sess["vhost"] = sess["vhost"] or rec.vhost

    # ------------------------------------------------------------------ #
    # Membership tracking: JOIN / PART / QUIT / NICK / KICK
    # ------------------------------------------------------------------ #

    async def _on_join(self, prefix, params):
        nick, ident, vhost = split_prefix(prefix)
        if not nick or nick.lower() == self.nick.lower():
            return
        channel = params[0]
        key = nick.lower()

        await self.db.upsert_identity(nick, ident, vhost)
        await self.db.log_event("JOIN", nickname=nick, ident=ident, vhost=vhost, channel=channel)

        self.member_channels.setdefault(key, set()).add(channel)
        self.open_sessions[(key, channel)] = {
            "join_ts": utcnow_iso(), "ident": ident, "vhost": vhost,
        }
        # enrich with a WHOIS for country/account/other channels
        await self.whois_queue.put(nick)

    async def _end_session(self, nick, channel, event_type, reason=None):
        key = nick.lower()
        sess = self.open_sessions.pop((key, channel), None)
        ident = sess["ident"] if sess else None
        vhost = sess["vhost"] if sess else None
        await self.db.log_event(event_type, nickname=nick, ident=ident, vhost=vhost,
                                 channel=channel, reason=reason)
        if sess is not None:
            await self.db.close_session(nick, ident, vhost, channel, sess["join_ts"], utcnow_iso())
        chans = self.member_channels.get(key)
        if chans is not None:
            chans.discard(channel)
            if not chans:
                self.member_channels.pop(key, None)

    async def _on_part(self, prefix, params):
        nick, _, _ = split_prefix(prefix)
        if not nick or nick.lower() == self.nick.lower():
            return
        channel = params[0]
        reason = params[1] if len(params) > 1 else None
        await self._end_session(nick, channel, "PART", reason)

    async def _on_quit(self, prefix, params):
        nick, _, _ = split_prefix(prefix)
        if not nick or nick.lower() == self.nick.lower():
            return
        reason = params[0] if params else None
        key = nick.lower()
        for channel in list(self.member_channels.get(key, set())):
            await self._end_session(nick, channel, "QUIT", reason)

    async def _on_kick(self, prefix, params):
        if len(params) < 2:
            return
        channel, kicked_nick = params[0], params[1]
        reason = params[2] if len(params) > 2 else None
        if kicked_nick.lower() == self.nick.lower():
            return
        await self._end_session(kicked_nick, channel, "KICK", reason)

    async def _on_nick(self, prefix, params):
        old_nick, ident, vhost = split_prefix(prefix)
        if not old_nick or not params:
            return
        new_nick = params[0]
        if old_nick.lower() == self.nick.lower():
            self.nick = new_nick
            return

        old_key, new_key = old_nick.lower(), new_nick.lower()
        channels = self.member_channels.pop(old_key, set())
        self.member_channels[new_key] = channels

        for channel in channels:
            sess = self.open_sessions.pop((old_key, channel), None)
            if sess is not None:
                self.open_sessions[(new_key, channel)] = sess
            await self.db.log_event("NICK", nickname=new_nick, old_nickname=old_nick,
                                     ident=ident, vhost=vhost, channel=channel)

        await self.db.upsert_identity(new_nick, ident, vhost)
        await self.whois_queue.put(new_nick)

    # ------------------------------------------------------------------ #
    # Command handling (admin PM only)
    # ------------------------------------------------------------------ #

    async def _on_privmsg(self, prefix, params):
        if len(params) < 2:
            return
        target, text = params[0], params[1]
        # only react in a private query to the bot, never in a channel
        if target.lower() != self.nick.lower():
            return
        sender_nick, _, _ = split_prefix(prefix)
        if not sender_nick or not text.startswith("!"):
            return

        parts = text.strip().split()
        cmd = parts[0].lower()
        args = parts[1:]

        is_admin = sender_nick.lower() in config.ADMINS

        if cmd == "!grantperm":
            if not is_admin:
                return
            if not args:
                await self.privmsg(sender_nick, "Usage: !grantperm <username>")
                return
            await self.db.grant_permission(args[0], sender_nick)
            await self.privmsg(sender_nick, f"Granted lookup permission to {args[0]}.")
            return

        if cmd == "!removeperm":
            if not is_admin:
                return
            if not args:
                await self.privmsg(sender_nick, "Usage: !removeperm <username>")
                return
            await self.db.remove_permission(args[0])
            await self.privmsg(sender_nick, f"Removed lookup permission from {args[0]}.")
            return

        if cmd == "!lookup":
            allowed = is_admin or await self.db.has_permission(sender_nick)
            if not allowed:
                return  # silently ignore, per spec: bot doesn't react for unauthorized users
            if len(args) < 2 or args[0].lower() not in ("nickname", "ident", "vhost"):
                await self.privmsg(sender_nick, "Usage: !lookup <nickname|ident|vhost> <pattern>")
                return
            field, pattern = args[0].lower(), " ".join(args[1:])
            await self._handle_lookup(sender_nick, field, pattern)
            return

    async def _handle_lookup(self, requester, field, pattern):
        result = await self.db.lookup(field, pattern)
        identities = result["identities"]
        sessions = result["sessions"]

        if not identities and not sessions:
            await self.privmsg(requester, f"No records found for {field} matching '{pattern}'.")
            return

        await self.privmsg(requester, f"--- Lookup: {field}='{pattern}' ---")
        for ident_row in identities[:10]:
            await self.privmsg(
                requester,
                f"{ident_row['nickname']}!{ident_row['ident']}@{ident_row['vhost']} "
                f"acct={ident_row['account']} country={ident_row['country']} "
                f"first={ident_row['first_seen']} last={ident_row['last_seen']}",
            )

        await self.privmsg(requester, f"-- Session history (most recent {min(len(sessions), 15)}) --")
        for i, s in enumerate(sessions[:15], start=1):
            duration = _format_duration(s["duration_seconds"])
            await self.privmsg(
                requester,
                f"{i}) {s['channel']} joined {s['join_ts']} left {s['leave_ts']} "
                f"(stayed {duration}) as {s['nickname']}!{s['ident']}@{s['vhost']}",
            )


def _format_duration(seconds):
    if seconds is None:
        return "unknown"
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}h {m}m {s}s"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"


def _chunk_line(text: str, max_len: int = 420):
    """Split a long reply into IRC-safe chunks (line length limits)."""
    text = text or ""
    if len(text) <= max_len:
        return [text]
    chunks = []
    while text:
        chunks.append(text[:max_len])
        text = text[max_len:]
    return chunks

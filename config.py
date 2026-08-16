"""
Configuration for the Apex IRC tracker bot.
Everything is overridable via environment variables so nothing sensitive
(like the NickServ password) has to live hard-coded in source control.
"""
import os


def _split_csv(value: str):
    return [item.strip() for item in value.split(",") if item.strip()]


# --- Connection ---
IRC_SERVER = os.environ.get("IRC_SERVER", "irc.hybridirc.com")
IRC_PORT = int(os.environ.get("IRC_PORT", "6697"))
USE_SSL = os.environ.get("IRC_SSL", "true").lower() in ("1", "true", "yes")

# --- Identity ---
NICK = os.environ.get("IRC_NICK", "Apex")
REALNAME = os.environ.get("IRC_REALNAME", "Apex")
NICKSERV_PASSWORD = os.environ.get("NICKSERV_PASSWORD", "heyhey123")

# --- Channels to join on connect ---
CHANNELS = _split_csv(os.environ.get(
    "IRC_CHANNELS",
    "#chatwithworld,#lobby,#chatindian,#friendschatroom.net,#Games,"
    "#CWWHelp,#allindiachat.com,#desilivechat.com,#pakindiachat.com,#xossip"
))

# --- Access control ---
# Nicknames (case-insensitive) that always have !lookup / !grantperm / !removeperm access.
ADMINS = [a.lower() for a in _split_csv(os.environ.get("BOT_ADMINS", "Antonio,DaVinci"))]

# --- Storage ---
DB_PATH = os.environ.get("DB_PATH", "tracker.db")

# --- Flood / rate-limit protection ---
WHOIS_DELAY = float(os.environ.get("WHOIS_DELAY", "1.5"))       # seconds between /whois calls
COMMAND_DELAY = float(os.environ.get("COMMAND_DELAY", "1.0"))   # seconds between generic outgoing lines
JOIN_DELAY = float(os.environ.get("JOIN_DELAY", "1.0"))         # seconds between JOIN commands on connect

# --- Reconnect backoff ---
RECONNECT_MIN_DELAY = int(os.environ.get("RECONNECT_MIN_DELAY", "5"))
RECONNECT_MAX_DELAY = int(os.environ.get("RECONNECT_MAX_DELAY", "300"))

# --- Web keep-alive (Render) ---
PORT = int(os.environ.get("PORT", "10000"))

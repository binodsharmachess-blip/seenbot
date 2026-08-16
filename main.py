"""
Entry point for Render (or any host that expects a web process).

Render web services require something bound to $PORT, so we run a tiny
Flask app for health checks in the main thread, and run the actual IRC
bot's asyncio event loop in a background thread.
"""
import asyncio
import logging
import threading

from flask import Flask

import config
from irc_client import IRCBot

log = logging.getLogger("apex.web")

app = Flask(__name__)
_bot_status = {"connected_since": None, "state": "starting"}


@app.route("/")
def index():
    return {"service": "apex-irc-tracker", "status": _bot_status}, 200


@app.route("/health")
def health():
    return {"ok": True}, 200


def _run_bot_forever():
    bot = IRCBot()
    asyncio.run(bot.run())


def main():
    bot_thread = threading.Thread(target=_run_bot_forever, daemon=True, name="irc-bot")
    bot_thread.start()
    app.run(host="0.0.0.0", port=config.PORT, threaded=True)


if __name__ == "__main__":
    main()

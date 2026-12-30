"""Credits the deposits of many customers who all pay to one Stellar account. Each customer has
a number of their own, sent as a muxed address or as an ID memo.

Python 3.9+, no dependencies. Save it next to webhook_receiver.py. https://docs.lumeus.dev/guides/webhooks/credit-deposits
"""
import json
import os
import sqlite3
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urljoin

from webhook_receiver import WebhookError, verify_webhook

ACCOUNT = os.environ["ACCOUNT"]
TOKENS = os.environ["TOKENS"].split(",")  # such as native,USDC:G...: always with the issuer
NETWORK = os.environ.get("NETWORK", "testnet")
SECRETS = [s for s in (os.environ.get("WEBHOOK_SECRET"), os.environ.get("WEBHOOK_NEXT_SECRET")) if s]


def connect():
    return sqlite3.connect("deposits.db", timeout=30, isolation_level=None)  # each statement is a transaction


db = connect()
db.executescript("""PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS customer (id TEXT PRIMARY KEY);
  CREATE TABLE IF NOT EXISTS event (
    network TEXT, id TEXT, result TEXT, customer TEXT, token TEXT, amount_raw TEXT, tx_hash TEXT, body TEXT,
    PRIMARY KEY (network, id));
  CREATE TABLE IF NOT EXISTS checkpoint (one INTEGER PRIMARY KEY CHECK (one = 1), ledger INTEGER)""")
for customer in filter(None, os.environ.get("CUSTOMERS", "").split(",")):
    db.execute("INSERT OR IGNORE INTO customer VALUES (?)", (customer,))


def decide(db, e):
    """What to do with an event: 'credit', 'ignore', or the reason why a person has to look at it."""
    if e["kind"] != "token_transfer":
        return "ignore"
    if e["type"] == "clawback" and e.get("from") == ACCOUNT:
        return "clawback"  # the issuer took money back
    if e["type"] not in ("transfer", "mint") or e.get("to") != ACCOUNT:
        return "ignore"  # a payout or a fee
    if e.get("asset") not in TOKENS:
        return "wrong_token"  # anyone can issue a token called USDC
    if e.get("from") == ACCOUNT:
        return "from_own_account"
    # Not e["memo"]: every event of a transaction carries it, trades too.
    if not e.get("to_muxed_id"):
        return "text_memo" if e.get("to_muxed_text") else "no_reference"
    known = db.execute("SELECT 1 FROM customer WHERE id = ?", (e["to_muxed_id"],)).fetchone()
    return "credit" if known else "unknown_customer"


def record(db, e, source):
    """Stores an event once, whichever way it came. The credit is the stored row, so both happen or neither."""
    result = decide(db, e)
    if result == "ignore":
        return
    network = "mainnet" if e["network"] == "pubnet" else e["network"]
    if network != NETWORK:
        raise ValueError("an event of another network")
    token, customer = e.get("asset") or e.get("contract_address"), e.get("to_muxed_id")
    row = (network, e["id"], result, customer, token, e["amount_raw"], e["tx_hash"], json.dumps(e))
    if db.execute("INSERT OR IGNORE INTO event VALUES (?, ?, ?, ?, ?, ?, ?, ?)", row).rowcount:
        print(f"{result} {e['amount']} {token} customer {customer or '-'} {e['id']} ({source})", flush=True)


def check(db):
    """Reads the ledgers since the last check from the History API and stores what no webhook brought."""
    saved = db.execute("SELECT ledger FROM checkpoint").fetchone()
    since = saved[0] + 1 if saved else int(os.environ["START_LEDGER"])
    path = f"/v1/history/accounts/{ACCOUNT}?order=asc&limit=200&since_ledger={since}"
    while path:
        request = urllib.request.Request(urljoin(os.environ["API_URL"], path), headers={
            "Authorization": f"Bearer {os.environ['LUMEUS_API_KEY']}", "User-Agent": "deposits/1.0"})
        with urllib.request.urlopen(request, timeout=60) as response:  # raises: the next check begins at the same ledger
            page = json.load(response)
        for e in page["_embedded"]["records"]:
            record(db, e, "history")
        if page["range_complete"]:
            db.execute("INSERT OR REPLACE INTO checkpoint VALUES (1, ?)", (page["scanned_through_ledger"],))
        path = None if page["range_complete"] else page["_links"]["next"]["href"]


def check_again():
    db = connect()
    while True:
        try:
            check(db)
        except Exception as error:
            print("check failed:", error, file=sys.stderr, flush=True)
        time.sleep(float(os.environ.get("CHECK_SECONDS", "600")))


class Receiver(BaseHTTPRequestHandler):
    def answer(self, status):
        self.send_response(status)
        self.end_headers()

    def do_POST(self):
        try:
            raw_body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            context = verify_webhook(raw_body, self.headers, SECRETS)["context"]
            if context["network"] != NETWORK or context["subscription_id"] != os.environ["SUBSCRIPTION_ID"]:
                raise WebhookError("another_endpoint")
        except (WebhookError, ValueError) as error:
            print("rejected:", error, file=sys.stderr, flush=True)
            return self.answer(400)
        try:
            if context["lane"] != "test":
                record(db, json.loads(raw_body), "webhook")
        except Exception as error:
            print("not stored:", error, file=sys.stderr, flush=True)
            return self.answer(500)  # Lumeus sends it again
        self.answer(204)  # only now: the event is stored

    def log_message(self, *args):
        pass


port = int(os.environ.get("PORT", "3000"))
server = HTTPServer(("", port), Receiver)  # opens the port
print(f"listening on :{port}", flush=True)
threading.Thread(target=check_again, daemon=True).start()
server.serve_forever()

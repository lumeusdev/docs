"""Follows Stellar live and misses nothing. Python 3.9+, standard library only.

    LUMEUS_API_KEY=lum_test_... python3 stream_events.py "asset=native&event_type=transfer"

Stop it, cut the network, start it again: it goes on after the last event it handled,
up to 7 days back. The filters are the query parameters of GET /v1/stream.
"""
import http.client
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request


class Refused(Exception):
    """A wrong key or filter, no credits, a cursor over 7 days old, or a newer client has our place."""


def follow(url, api_key, query, cursor=""):
    """Yields frames: {"cursor", "event"}, or {"cursor", "ledger", ...} at the end of a ledger."""
    wait = 1
    while True:
        at_least = 0  # seconds that the server asks for
        target = f"{url}?{query}" + (f"&cursor={cursor}" if cursor else "")
        request = urllib.request.Request(target, headers={"Authorization": f"Bearer {api_key}", "User-Agent": "lumeus-example"})
        try:
            with urllib.request.urlopen(request, timeout=45) as response:  # Lumeus sends something every 15 s
                data = None
                for line in response:
                    if line.startswith(b"data: "):
                        data = line[6:]
                    elif line == b"\n" and data:  # only whole frames
                        frame, data = json.loads(data), None
                        if frame.get("code") == "stream_replaced":
                            raise Refused(frame["message"])
                        if "code" not in frame:  # a goodbye: connect again
                            yield frame
                            cursor, wait = frame["cursor"], 1
        except urllib.error.HTTPError as error:
            if error.code < 500 and error.code != 429:
                raise Refused(error.read().decode()) from None
            at_least = int(error.headers.get("Retry-After") or 0)
        except (OSError, http.client.HTTPException):
            pass  # the connection is gone or silent
        time.sleep(max(at_least, wait * random.uniform(0.5, 1)))
        wait = min(wait * 2, 30)


if __name__ == "__main__":
    url = os.environ.get("LUMEUS_STREAM_URL", "https://api-testnet.lumeus.dev/v1/stream")
    file = os.environ.get("CURSOR_FILE", "stream-cursor.txt")
    saved = open(file).read() if os.path.exists(file) else ""
    query = sys.argv[1] if len(sys.argv) > 1 else "asset=native"
    for frame in follow(url, os.environ.get("LUMEUS_API_KEY", ""), query, saved):
        if event := frame.get("event"):
            print(event["id"], event["type"], event.get("amount", ""), event.get("asset", ""), event.get("from", ""), "->", event.get("to", ""), flush=True)
        # Save the cursor after your work. In one database transaction with it, every event counts exactly once.
        with open(file + ".new", "w") as new:
            new.write(frame["cursor"])
        os.replace(file + ".new", file)

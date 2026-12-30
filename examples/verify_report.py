"""Checks signed reports and corrections of the Lumeus RWA API without a network.

Python 3.9+ and one package: pip install cryptography

  curl -fsS https://api.lumeus.dev/v1/rwa/methods > keys.json        # once; keep it
  python3 verify_report.py keys.json report.json [report.csv]
  python3 verify_report.py --corrections keys.json corrections.json   # a page of GET /v1/rwa/corrections

What the file must be is yours to say. The program never guesses it from the file, and it
fails when there was nothing to check.

Every error is a VerifyError whose text is a short code, for example wrong_signature.
"""
import base64
import hashlib
import json
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

REPORT = "application/vnd.lumeus.rwa.report.v1+json"
CORRECTION = "application/vnd.lumeus.rwa.correction.v1+json"


class VerifyError(Exception):
    pass


def _public_key(keys, key_id):
    """The public key for a key ID, from the "keys" of GET /v1/rwa/methods."""
    key = next((k for k in keys if k["key_id"] == key_id), None)
    if key is None:
        raise VerifyError("unknown_key")
    if key["algorithm"] != "Ed25519":
        raise VerifyError("unknown_algorithm")
    if key["status"] not in ("current", "retired"):
        raise VerifyError("revoked_key")
    raw = base64.b64decode(key["public_key"])
    if len(raw) != 32 or key_id != "ed25519-" + hashlib.sha256(raw).hexdigest()[:16]:
        raise VerifyError("wrong_key_id")
    return Ed25519PublicKey.from_public_bytes(raw)


def verify_statement(statement, payload_type, key_id, signature, keys, expected_type):
    """Signed is: DSSEv1, length of the type, type, length of the statement, statement.

    statement must be the bytes as they were received, never written again.
    """
    if payload_type != expected_type:
        raise VerifyError("wrong_payload_type")
    kind = payload_type.encode()
    message = b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(statement), statement)
    try:
        _public_key(keys, key_id).verify(base64.b64decode(signature), message)
    except InvalidSignature:
        raise VerifyError("wrong_signature") from None
    return json.loads(statement)


def verify_report(data, keys, csv=None):
    """A report file: one row per line, then the statement, then the signature."""
    lines = data.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    if len(lines) < 4 or lines[0] != b'{"rows":[' or lines[-3] != b"],":
        raise VerifyError("not_a_report_file")
    statement, signature = lines[-2], lines[-1]
    if not (statement.startswith(b'"statement":') and statement.endswith(b",")
            and signature.startswith(b'"signature":') and signature.endswith(b"}")):
        raise VerifyError("not_a_report_file")
    signed = json.loads(signature[len(b'"signature":'):-1])
    if signed is None:  # exports have no signature
        raise VerifyError("not_signed")
    result = verify_statement(statement[len(b'"statement":'):-1], signed["payload_type"], signed["key_id"],
                              signed["signature"], keys, REPORT)
    rows = lines[1:-3]
    digest = hashlib.sha256()
    for i, row in enumerate(rows):
        if i < len(rows) - 1:
            if not row.endswith(b","):
                raise VerifyError("not_a_report_file")
            row = row[:-1]
        digest.update(row + b"\n")
    if len(rows) != result["rows"] or digest.hexdigest() != result["rows_sha256"]:
        raise VerifyError("rows_do_not_match")
    if csv is not None and hashlib.sha256(csv).hexdigest() != result["csv_sha256"]:
        raise VerifyError("csv_does_not_match")
    return result


def verify_correction(record, keys):
    """A record of GET /v1/rwa/corrections. Use what it returns: the fields around the
    statement are not signed."""
    return verify_statement(record["statement"].encode(), record["payload_type"], record["key_id"],
                            record["signature"], keys, CORRECTION)


def verify_corrections(data, keys):
    """A page of GET /v1/rwa/corrections with at least one record. Returns the signed statements."""
    try:
        records = json.loads(data)["_embedded"]["records"]
    except (ValueError, KeyError, TypeError):
        records = None  # no JSON, or something else
    if not isinstance(records, list):
        raise VerifyError("not_a_corrections_file")
    if not records:
        raise VerifyError("nothing_to_check")
    return [verify_correction(record, keys) for record in records]


def main(args):
    corrections = args[:1] == ["--corrections"]
    args = args[1:] if corrections else args
    if not 2 <= len(args) <= (2 if corrections else 3) or any(a.startswith("--") for a in args):
        raise VerifyError("usage: python3 verify_report.py keys.json report.json [report.csv] | --corrections keys.json corrections.json")

    def read(path):
        with open(path, "rb") as f:
            return f.read()

    keys = json.loads(read(args[0]))["keys"]
    data = read(args[1])
    if corrections:
        checked = verify_corrections(data, keys)
        for s in checked:
            print(f"valid correction: {s['reason']}")
        print(f"{len(checked)} corrections checked")
        return
    s = verify_report(data, keys, read(args[2]) if len(args) > 2 else None)
    print(f"valid report: {s['asset']['id']}, ledger {s['ledger']}, {s['rows']} rows, data version {s['data_version']}")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except VerifyError as error:
        sys.exit(f"not valid: {error}")

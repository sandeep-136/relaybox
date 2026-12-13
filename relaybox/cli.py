"""Small CLI: migrate the database, create an API key, run the worker once."""

import argparse
import time

from . import db, security, worker


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="relaybox")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate", help="apply pending migrations")
    k = sub.add_parser("key", help="create or list API keys")
    k.add_argument("action", choices=["create", "list"])
    k.add_argument("--label", default="cli")
    sub.add_parser("run-once", help="forward everything that is due, then exit")
    args = p.parse_args(argv)

    c = db.connect()
    try:
        applied = db.migrate(c)
        if args.cmd == "migrate":
            print("applied: %s" % (", ".join(applied) or "nothing to do"))
        elif args.cmd == "key":
            if args.action == "create":
                key, prefix, hashed = security.new_api_key()
                db.insert(c, "api_keys", {"label": args.label, "prefix": prefix,
                                          "key_hash": hashed, "created_at": time.time()})
                print("created key for %r: %s" % (args.label, key))
                print("store it now - only its hash is kept")
            else:
                for row in db.rows(c, "SELECT id, label, prefix, revoked_at FROM api_keys"):
                    print("%s  %-16s %s%s" % (row["id"], row["label"], row["prefix"],
                                              "  (revoked)" if row["revoked_at"] else ""))
        else:
            print(worker.run_once(c))
    finally:
        c.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

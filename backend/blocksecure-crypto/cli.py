"""
JSON command-line interface so ANY backend (Node.js, Go, Python) can call the
crypto functions. Every command prints one JSON object to stdout.

  python cli.py hash-file --file report.pdf
  python cli.py sign-record --key keys/alice_private.pem --sender alice --receiver bob --hash <hex>
  python cli.py verify --registry users.json --verifier bob --record record.json --sig <b64> --file report.pdf
"""
import argparse
import json

import blocksecure_crypto as bc
from blocksecure_security import verify_received
from user_registry import Registry

p = argparse.ArgumentParser()
sub = p.add_subparsers(dest="cmd", required=True)

a = sub.add_parser("hash-file"); a.add_argument("--file", required=True)
b = sub.add_parser("sign-record")
b.add_argument("--key", required=True); b.add_argument("--sender", required=True)
b.add_argument("--receiver", required=True); b.add_argument("--hash", required=True)
c = sub.add_parser("verify")
c.add_argument("--registry", default="users.json"); c.add_argument("--verifier", required=True)
c.add_argument("--record", required=True, help="path to JSON record file")
c.add_argument("--sig", required=True); c.add_argument("--file", required=True)

args = p.parse_args()
if args.cmd == "hash-file":
    print(json.dumps({"fileHash": bc.hash_file(args.file)}))
elif args.cmd == "sign-record":
    rec = bc.make_record(args.sender, args.receiver, args.hash)
    print(json.dumps({"record": rec,
                      "signature": bc.sign_record(bc.load_private_key(args.key), rec)}))
else:
    rec = json.load(open(args.record))
    print(json.dumps(verify_received(Registry(args.registry), args.verifier,
                                     rec, args.sig, open(args.file, "rb").read())))
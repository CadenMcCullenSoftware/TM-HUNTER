# TM-HUNTER application

Python 3.10+. Desktop: `python tm_hunter.py gui` (requires Tkinter). Tests: `python -m unittest -v`. CLI help: `python tm_hunter.py --help`.

Provide IOC JSON containing a nonempty `sha256` array of confirmed 64-character hashes.

```sh
python tm_hunter.py scan /path/to/directory --iocs iocs.json --report report.json
python tm_hunter.py quarantine /path/to/file --sha256 CONFIRMED_SHA256 --approve
python tm_hunter.py list
python tm_hunter.py restore ENTRY_ID --approve
```

Global `--vault DIRECTORY` must precede the subcommand. Quarantine copies and verifies a file before unlinking its original path. Restore verifies the payload and refuses existing destinations. The GUI requires individual confirmation for quarantine and restoration.

## Limitations

File-level quarantine only, not complete RAT eradication. No process termination, persistence cleanup, host isolation or power cycling. No-match reports do not establish absence of compromise. Scans with errors exit 2; other operational errors exit 1. Vault payloads are not encrypted or execution-blocked. Directory mode 0700 does not configure Windows ACLs. Local logs are not tamper-proof. File owner, ACLs, alternate streams, extended attributes and timestamps are not preserved. Already-open handles and hard links are not neutralized. Path checks are not race-free against a concurrent adversary. Restore trusts vault metadata and destination directories. Interrupted operations may leave partial copies, copied records, or outdated status; inspect manually before retrying. Metadata writes are not transactional. Run one instance per vault.

This repository revision is reconstructed from the earlier generated application; it is not byte-identical to that ZIP. Included tests are provided for local verification; this revision has not yet been executed or GUI-tested.

## Library references

- https://docs.python.org/3/library/tkinter.html
- https://docs.python.org/3/library/hashlib.html
- https://docs.python.org/3/library/pathlib.html

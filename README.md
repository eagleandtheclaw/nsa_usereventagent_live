# UserEventAgent sanitized stack samples

This public repository contains periodic, sanitized stack reports for live `UserEventAgent` processes on one macOS host. A root-owned collector runs `/usr/bin/sample` against each live `UserEventAgent` process, signs the original report, and keeps it on the host. This repository receives only stack symbols, module names, sample counts, capture timestamps, and integrity hashes. Process IDs, thread and dispatch-queue names, addresses, image UUIDs, file paths, and raw reports are not published.

Each file under `samples/` is an xz-compressed JSON record. `previous_public_body_sha256` links each record to the one before it, and `PUBLIC_CHAIN_HEAD.json` names the newest record. `original_body_sha256` and `original_compressed_sha256` identify the signed local original each record was derived from. `src/capture.py` is the collector that produced the originals, and `SOURCE_HASHES.json` records its SHA-256.

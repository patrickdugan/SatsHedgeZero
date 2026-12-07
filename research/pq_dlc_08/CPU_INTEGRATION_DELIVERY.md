# PQ-DLC-08 CPU integration delivery

The original CPU archive is published byte-for-byte in this directory. This is the tested overlay for base commit 9d8bcefaa16ee1b429e33e273f79c60a22c0ad59, containing prepared_custody.py, core_bridge.py, 41 CPU tests, receipts, the optional SQLite patch, SHA256SUMS and NEON_HANDOFF.md. No new Core, GPU or Lean results are claimed.

Archive SHA-256: 1ffeb26c6db0ed656a22794b33d09b220516fd17bf50427b2c2b53cc0348a5ba
Git blob: 0c89131d047e8f4738b73ad776ee3ae73f0c8ca7
Archive bytes: 28525

From a clean isolated checkout of this branch:

```bash
archive=research/pq_dlc_08/bundles/pq_dlc_08_cpu_integration.tar.gz
printf '%s  %s\n' 1ffeb26c6db0ed656a22794b33d09b220516fd17bf50427b2c2b53cc0348a5ba "$archive" | sha256sum -c -
tar -xzf "$archive"
sha256sum -c SHA256SUMS
python3 -W ignore::ResourceWarning -m unittest discover -s research/pq_dlc_08 -p 'test_*.py' -v
```

Then read the extracted NEON_HANDOFF.md. Preserve previous experiments and keep production custody disabled. The archive contains byte-identical inherited custody.py, preparation_model.py and test_preparation_model.py. Extract only into a clean disposable worktree.

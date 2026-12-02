# Parametric Platform v1.8.7 Public Beta

Use [START_HERE.md](START_HERE.md) for offline installation and updates. See [LOCAL-NODES.md](LOCAL-NODES.md) for locally trusted development editions and [RELEASE-NOTES.md](RELEASE-NOTES.md) for supported scope.

## Reproduce the packaged Engine and Launcher

Use Python 3.15.2, the measured archive environment. From this source tree run the following commands with fresh output paths:

```sh
python3 distribution/rebuild-qualified.py distribution/engine.json engine.tar.gz
python3 distribution/rebuild-qualified.py distribution/launcher.json launcher.tar.gz
```

Each recipe verifies its input members and the output archive SHA-256. Compare both resulting digests with component-index.json in the offline distribution. The development Node and its receipt-bound review file are separate downloads.

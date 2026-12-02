# v1.8.7 installation and update

Use the verified offline medium and the same standard account and XDG locations as the installation. Stop the Engine in the Launcher, check recovery and close the Launcher. Preserve unresolved invocations. Confirm the root, predecessor and successor security heads and exact index digest through the independently authenticated project channel in START_HERE.md. These steps require the genuine detached signature supplied in the final release.

From the extracted recipient directory, after verifying the complete inventory, set the following shell variables:

```sh
medium="$PWD"
store="${XDG_DATA_HOME:-$HOME/.local/share}/parametric-platform/components"
index=557fd247397efbda74e018da4b60cbdae5d685cd7182771b0cc3ee375c616f44
status=c91e5df25e05f672b898331ae1bb95c3526ce3ccdc8eb6a13a3be8e68b54921d
selection() { /usr/bin/python3 -ISB -c 'import json,sys; s=json.load(open(sys.argv[1]));print(s["current"])' "$store/active.json"; }
current=$(selection)
manager="$store/generations/$current/areas/E-runtime-infrastructure/distribution/component-admin.py"
admin() { /usr/bin/python3 -ISB "$manager" "$@"; }
```

## Existing v1.8.6 installation with official genesis revision 1

Read the installed inventory with `admin inventory`. Confirm the selected generation, admission and history reader floors, and the revision 1 status digest below. If your authenticated head differs, obtain instructions for that head. Prepare while the predecessor is still active, inspect the proposed target and record the exact generation from the JSON response.

```sh
old=adce115755d03f2bbbcc48bc9f94f451ec6fc4b8a901cc5319d070a5796303af
admin prepare "$medium" "$index" --expected-current "$current" --expected-policy-revision 1 --expected-policy-sha256 "$old"
```

With the Engine still stopped, import the verified revision 2 bridge. Confirm the acknowledged revision and digest before proceeding. Enter the reviewed target generation when prompted:

```sh
admin refresh-offline "$medium/security/status.json" "$status" "$medium/security/status.sig"
read -r -p 'Reviewed target generation: ' target
admin activate "$target" --expected-current "$current" --expected-policy-revision 2 --expected-policy-sha256 "$status"
```

Open the permanent Launcher, enter `version`, and check v1.8.7, the selected official editions, security status, reader floors and recovery. If a command refuses or the outcome is uncertain, stop, inspect the selected state and use supported recovery. A rollback to an older index requires its own applicable authenticated bridge. Preserve the active security floor.

## Fresh installation

After the fresh bootstrap in START_HERE.md, use the commands above to identify the current manager. Run the two commands below and confirm each result before continuing.

```sh
admin refresh-offline "$medium/security/status.json" "$status" "$medium/security/status.sig"
admin establish-provenance "$current" 2 "$status" "$index"
```

Open the Launcher and select official Nodes in Components. For local development, follow LOCAL-NODES.md. Each new local import and trust decision uses the installation-local authority.

# GIMP plug-in source delivery

From this directory, verify the manifest, then invoke the included source writer using CPython 3.12 from the supplied source directory.

```sh
sha256sum --strict -c SHA256SUMS
(cd source && python3.12 -B ../package-module.py .. ../../gimp-module-output)
```

The output directory must be new. The issued module digest is b13278b15b14a5fdea89aef87f68d628ef94300c6751eae1f95f880fe311ba20. The editable plug-in, GPL license, change history and enrollment helper are together under source/areas/C-application-execution/gimp/native/. SOURCE-AND-INSTALL.md gives the modification, installation and launch procedure. Host prerequisites include the reference AppImage, Python 3.11 or later for enrollment and the OpenSSL CLI. Enroll a private copy of the source in a fresh standard-user profile. The operator holds the local peer credentials. Changed code requires its own measured identity and independently established trust to participate in governed execution.

The source distribution grants GPL-3.0-or-later rights for the adapted plug-in. Keep the license, attribution and change notices with redistributions. The separate Platform Agreement and official admission program preserve those rights. No consumer hardware is sold, lent or transferred as part of this software distribution. Distribution with a device requires a new analysis.


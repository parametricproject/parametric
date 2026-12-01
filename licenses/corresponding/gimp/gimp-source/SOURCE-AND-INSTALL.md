# GIMP restricted plug-in • source, packaging and installation

The issued GIMP Node 0.1.0-dev.2 contains the editable, interpreted GPL-3.0-or-later plug-in. The recipe mentioned in native/PROVENANCE.md is **areas/C-application-execution/gimp/node-product.json** inside the module. It is a declarative input. The historical archive writer is **areas/E-runtime-infrastructure/distribution/products.py** in the issuer source. The supplement includes that exact writer and the ZIP wrapper. This clarifies the provenance wording for recipients of the immutable object.

| Input or step | Where to find it |
|---|---|
| Preferred editable form, license and dated changes | In the issued module and source tree under areas/C-application-execution/gimp/native/ use parametric-gimp.py, COPYING and PROVENANCE.md. Upstream is Viesar Lab GIMP MCP 0.6.0 at f25a74a5ced0586adb49d64692f4f465a391404c. |
| Build and modify the plug-in | Edit a separate copy of parametric-gimp.py using a text editor. There is no compilation or generated Python source. The plug-in imports Python standard-library modules and the Gimp 3.0 and Gegl 0.4 introspection bindings available in the reference GIMP environment. |
| Install an independent copy | Use a fresh standard-user test environment, the executable GIMP 3.2.2 Linux x86-64 reference AppImage (SHA-256 cf1e7f089c58bd5e923f7e3d5a60982a9b5c454a7ea9a8f9d781d4553f12f284), Python with hashlib.file_digest and the OpenSSL command. From the copied native directory run `python3 enroll.py /absolute/path/to/reference.AppImage`. The script copies the neighboring source, sets its executable mode, creates local TLS peers and a new dedicated profile, and prints the operator launch command. Use that command for this profile. Preserve its private keys locally. Refer to the distributed standalone trust guide for independently governed integration of changed bytes. Official admission applies to exact official receipts. |
| Package the reviewed module | At issuance source e814fc658fe78b9c5425db38097ae818ea4c29c3, Product.node reads node-product.json, module.package.json and the Area D descriptor. For the application archive Product.archive selects all Git-tracked files under the recipe's application_files plus the historical root LICENSE supplied here. It preserves executable bits, sorts paths and writes timestamp-zero tar/gzip. The inventory in module-files.sha256 lists every issued member. |
| Other product layers | The image-editor r2 descriptor, r2.json and instructions-r2.txt listed in agent_files form the Primary archive. Product.node creates the binding, receipt and copies the historical docs/user/CORE_NODES.md guide. beta_zip.py wraps the resulting checksummed product. The published receipt identifies the full historical checkout, which the historical whole-product CLI validates. The source-only plug-in installation above requires neither that checkout nor a new Node edition. |

For a private module archive using the supplied historical writer in an extracted source tree, save this supplement outside that tree, with its files together. The following Python fragment runs from the source root and takes the supplement directory and a new output directory as arguments. It uses the issued member list instead of a private Git index and calls the historical archive method. The enclosing product and signatures are separate. An edited module has its own identity.

```python
from pathlib import Path
import importlib.util
import json
import sys

supplement = Path(sys.argv[1]).resolve()
output = Path(sys.argv[2]).resolve()
spec = importlib.util.spec_from_file_location("historical_products", supplement / "products.py")
writer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(writer)
writer.ROOT = Path.cwd()
recipe = json.loads((writer.ROOT / "areas/C-application-execution/gimp/node-product.json").read_bytes())
output.mkdir(exist_ok=False)
# Supply the original tracked inputs to the writer. This omits its whole-product Git preflight.
product = writer.Product.__new__(writer.Product)
product.files = [line.split("  ", 1)[1] for line in (supplement / "module-files.sha256").read_text().splitlines()]
product.artifacts = []
product.directory = output
product.archive(recipe["application_archive"], recipe["application_files"], {"LICENSE": supplement / "LICENSE"})
print(product.artifacts)
```

The independent modification and packaging instructions describe source handling. A modified copy needs its own reviewed resource pins and operator trust disposition for governed execution. The official receipt, signing authority and independent per-operation approval remain separate.

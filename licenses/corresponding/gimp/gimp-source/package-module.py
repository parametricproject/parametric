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

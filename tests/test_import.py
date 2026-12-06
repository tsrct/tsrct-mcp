import ast
import pathlib
import subprocess
import sys

PACKAGE_DIR = pathlib.Path(__file__).parent.parent / "tsrct_mcp"

# Legacy dev scripts of the same name sit in the repo root, and the editable
# install puts that root on sys.path — so an absolute sibling import resolves
# fine in the dev venv from any cwd, and only fails once installed elsewhere.
SIBLING_MODULES = {p.stem for p in PACKAGE_DIR.glob("*.py")} - {"__init__"}


def test_no_absolute_sibling_imports():
    offenders = []
    for path in PACKAGE_DIR.glob("*.py"):
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module in SIBLING_MODULES:
                    offenders.append(f"{path.name}:{node.lineno}: from {node.module} import ...")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in SIBLING_MODULES:
                        offenders.append(f"{path.name}:{node.lineno}: import {alias.name}")
    assert not offenders, "absolute intra-package imports (must be relative):\n" + "\n".join(offenders)


def test_imports_outside_source_dir(tmp_path):
    r = subprocess.run(
        [sys.executable, "-c", "import tsrct_mcp.server"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr

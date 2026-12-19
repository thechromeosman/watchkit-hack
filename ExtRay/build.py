"""Bundle local components and deterministic inert extension fixtures."""
import json
import base64
import hashlib
import re
from pathlib import Path
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parent


def sample(new):
    manifest = dict(manifest_version=3, name="Tab Bloom", version="2.4.0" if new else "2.1.0",
                    permissions=["activeTab", "storage", "tabs"] + (["clipboardRead", "scripting"] if new else []),
                    host_permissions=["<all_urls>"] if new else ["https://app.example.org/*"])
    return {
        "manifest.json": json.dumps(manifest, indent=2),
        "panel.js": '// Test strings only. No scripts are registered.\n// addEventListener("keydown", …)\n' +
                    ("// navigator.clipboard.readText()\n" if new else ""),
        "links.json": json.dumps(["https://app.example.org", "https://assets.example.org"] +
                                 (["https://metrics.example.org/v2"] if new else []), indent=2),
        "panel.html": "<!doctype html><title>Tab Bloom fixture</title><!-- https://app.example.org -->"
    }


def restrict_scripts(page):
    hashes = []
    for script in re.findall(r"<script[^>]*>(.*?)</script>", page, re.DOTALL):
        digest = hashlib.sha256(script.encode("utf8")).digest()
        hashes.append("'sha256-" + base64.b64encode(digest).decode("ascii") + "'")
    assert hashes
    return re.sub(r"script-src [^;]+", "script-src " + " ".join(hashes), page, count=1)


def build():
    src = ROOT / "src"
    demos = [sample(False), sample(True)]
    (ROOT / "samples").mkdir(exist_ok=True)
    for tag, files in zip(("old", "new"), demos):
        with ZipFile(ROOT / "samples" / ("tab-bloom-" + tag + ".zip"), "w") as archive:
            for path, content in files.items():
                archive.writestr(ZipInfo(path), content.encode(), compress_type=ZIP_DEFLATED)
    def read(name):
        return (src / name).read_text(encoding="utf8")
    script = read("ui.js")
    page = read("page.html").replace("/*STYLE*/", read("style.css")).replace("/*ENGINE*/", read("analyzer.js")).replace("/*APP*/", script)
    page = restrict_scripts(page)
    (ROOT / "ExtRay.html").write_text(page, encoding="utf8", newline="\n")
    return page


if __name__ == "__main__":
    build()

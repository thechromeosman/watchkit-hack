"""Generate both offline browser bundles. Dependencies: Python 3.10+ standard library."""
from pathlib import Path
import sys
sys.dont_write_bytecode = True
from ExtRay.build import build, restrict_scripts

ROOT = Path(__file__).resolve().parent


def component(name):
    return (ROOT / "studio" / name).read_text(encoding="utf8")


def bundle():
    page = build()
    page = page.replace("<title>ExtRay • Extension inspector", "<title>Watchkit • Local security tools")
    page = page.replace("<body>", '<body class="dark">').replace("connect-src 'none'", "connect-src 'self'; img-src data:")
    page = page.replace("</style>", component("studio.css") + "</style>")
    page = page[:page.index("<header>")] + component("header.html") + page[page.index('<section class="hero"'):]
    page = page.replace("</main>", component("views.html") + "</main>")
    page = page.replace("</body>", "<script>" + component("app.js") + "</script>\n</body>")
    page = page.replace("__WATCHKIT_VERSION__", (ROOT / "VERSION").read_text(encoding="ascii").strip())
    page = restrict_scripts(page)
    (ROOT / "Watchkit.html").write_text(page, encoding="utf8", newline="\n")


if __name__ == "__main__":
    bundle()

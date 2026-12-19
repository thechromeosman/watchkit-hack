"""Build project sources and, by default, the Windows bundle."""
from pathlib import Path
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED
import hashlib
import os
import struct
import subprocess
import sys

root = Path(__file__).resolve().parent
os.chdir(root)
version = Path("VERSION").read_text(encoding="ascii").strip()
out = root / "dist"
source_only = sys.argv[1:] == ["--source-only"]
if sys.argv[1:] and not source_only:
    raise SystemExit("Usage: python package_release.py [--source-only]")
out.mkdir(exist_ok=True)
if source_only:
    subprocess.run([sys.executable, "-B", "build.py"],check=True)
else:
    subprocess.run([sys.executable,"-B","release.py"],check=True)
    binary = out / "Watchkit.exe"
    pe = binary.read_bytes()
    offset = struct.unpack_from("<I",pe,60)[0]
    if (pe[:2] != b"MZ" or pe[offset:offset+4] != b"PE\0\0" or
            struct.unpack_from("<H",pe,offset+4)[0] != 0x8664 or
            struct.unpack_from("<H",pe,offset+24+68)[0] != 2 or
            version.encode("utf-16-le") not in pe or
            version.encode() not in Path("Watchkit.html").read_bytes() or
            Path("Watchkit.html").read_bytes() not in pe):
        raise RuntimeError("Windows executable, resource or dashboard mismatch")
    expected = (out/"SHA256SUMS.txt").read_text().split()[0]
    if hashlib.sha256(pe).hexdigest()!=expected:
        raise RuntimeError("Executable checksum mismatch")

def archive(path, files):
    tmp = path.with_suffix(".tmp")
    with ZipFile(tmp,"w",compression=ZIP_DEFLATED,compresslevel=9) as z:
        for name, data in sorted(files.items()):
            item=ZipInfo(name, (2026,12,17,0,0,0))
            item.create_system=3
            item.external_attr=(0o100755 if name.endswith(".exe") else 0o100644)<<16
            z.writestr(item,data,compress_type=ZIP_DEFLATED,compresslevel=9)
    with ZipFile(tmp) as z:
        if z.testzip() is not None or set(z.namelist())!=set(files):
            raise RuntimeError("Invalid release archive")
    tmp.replace(path)
    print(path.name,hashlib.sha256(path.read_bytes()).hexdigest())

# Keep .git, local exports, environment files, logs and installed tools out of releases.
patterns = [
    ".github/workflows/verify.yml",".gitignore",".gitattributes","VERSION","START-HERE.txt",
    "README.md","SECURITY.md","CHANGELOG.md","CONTRIBUTING.md","go.mod","*.go","build.py",
    "linux_release.py","packaging/linux/*","release.py","package_release.py","docs/*.md","docs/watchkit.svg","Watchkit.html",
    "CommitGuard/go.mod","CommitGuard/main.go","CommitGuard/README.md","CommitGuard/guard/*.go",
    "NetLantern/*.py","NetLantern/README.md","NetLantern/known.example.json","NetLantern/http.example.ndjson",
    "ExtRay/README.md","ExtRay/ExtRay.html","ExtRay/build.py","ExtRay/analyzer.test.cjs",
    "ExtRay/samples/tab-bloom-*.zip","ExtRay/src/*.js","ExtRay/src/*.html","ExtRay/src/*.css",
    "studio/*.js","studio/*.css","studio/*.html","studio/resources.py","tests/*.py"]
sources = {}
for pattern in patterns:
    paths = list(root.glob(pattern))
    if not paths:
        raise RuntimeError("Missing project inputs for "+pattern)
    for file in paths:
        if file.is_symlink() or not file.is_file() or not file.resolve().is_relative_to(root):
            raise RuntimeError("Unexpected release path")
        sources["Watchkit/"+file.relative_to(root).as_posix()] = file.read_bytes()
src = out / f"Watchkit-{version}-source.zip"
archive(src,sources)
if not source_only:
    archive(out / f"Watchkit-{version}-Windows-x64.zip", {
        "Watchkit.exe":pe,"SHA256SUMS.txt":(out/"SHA256SUMS.txt").read_bytes(),
        "START-HERE.txt":Path("START-HERE.txt").read_bytes()})

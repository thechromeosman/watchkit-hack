"""Build the portable Windows x64 GUI from source, without downloading Go modules."""
import hashlib
import os
from pathlib import Path
import subprocess
from build import ROOT, bundle
from studio.resources import windows_resources

os.chdir(ROOT)
bundle()
dest=ROOT / "dist"
dest.mkdir(exist_ok=True)
binary=dest / "Watchkit.exe"
obj=ROOT / "watchkit_windows_amd64.syso"
with obj.open("xb") as f:
    f.write(windows_resources())
try:
    subprocess.run(["go","build","-buildvcs=false","-trimpath","-ldflags=-s -w -H=windowsgui -buildid=",
                    "-o",str(binary),"."],check=True,
                   env=dict(os.environ, GOOS="windows",GOARCH="amd64",CGO_ENABLED="0",GOPROXY="off",GOTOOLCHAIN="local"))
finally:
    obj.unlink()
checksum=hashlib.sha256(binary.read_bytes()).hexdigest()
(dest / "SHA256SUMS.txt").write_text(checksum+"  Watchkit.exe\n",encoding="ascii",newline="\n")
print("Watchkit.exe",checksum)

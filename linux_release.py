"""Build local desktop packages on Linux. Only build tools need Go and Python."""
import argparse
from pathlib import Path
import gzip
import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tempfile

from build import ROOT, bundle

ASSETS = ROOT / "packaging" / "linux"
OUT = ROOT / "dist"
EPOCH = int(os.environ.get("SOURCE_DATE_EPOCH","1797465600"))
VERSION = (ROOT/"VERSION").read_text().strip()
PV = VERSION.replace("-rc.", "~rc.")
os.chdir(ROOT)


def run(*args):
    subprocess.run([str(arg) for arg in args], check=True)


def populate(stage):
    binary = stage/"usr/bin/watchkit"
    binary.parent.mkdir(parents=True)
    env = dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH="amd64", GOAMD64="v1",
               GOTOOLCHAIN="local", GOPROXY="off", GOFLAGS="")
    subprocess.run(["go","build","-trimpath","-buildvcs=false","-ldflags=-s -w -buildid=",
                    "-o", str(binary),"."], check=True,env=env)
    binary.chmod(0o755)
    if subprocess.check_output([binary,"--version"],text=True).strip()!="Watchkit "+VERSION:
        raise RuntimeError("Unexpected executable version")
    goroot=Path(subprocess.check_output(["go","env","GOROOT"],text=True).strip())
    for src, dst in [
        (ASSETS/"watchkit.desktop","applications/watchkit.desktop"),
        (ASSETS/"watchkit.svg","icons/hicolor/scalable/apps/watchkit.svg"),
        (ASSETS/"README.md","doc/watchkit/README.md"),
        (ASSETS/"copyright","doc/watchkit/copyright"),
        (ROOT/"SECURITY.md","doc/watchkit/SECURITY.md"),
        (ROOT/"CHANGELOG.md","doc/watchkit/CHANGELOG.md"),
        (goroot/"LICENSE","licenses/watchkit/Go-LICENSE")]:
        path=stage/"usr/share"/dst
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(src.read_bytes())
    man=stage/"usr/share/man/man1/watchkit.1.gz"
    man.parent.mkdir(parents=True)
    man.write_bytes(gzip.compress((ASSETS/"watchkit.1").read_bytes(),mtime=0))
    for f in stage.rglob("*"):
        f.chmod(0o755 if f.is_dir() or f==binary else 0o644)
        os.utime(f,(EPOCH,EPOCH))


def rpm(stage,work):
    top=work/"rpmbuild"
    for folder in ("BUILD","BUILDROOT","RPMS","SOURCES","SPECS","SRPMS"):
        (top/folder).mkdir(exist_ok=True,parents=True)
    run("rpmbuild","-bb","--target","x86_64",
        "--define",f"_topdir {top}","--define",f"kitroot {stage}","--define",f"kitversion {PV}",
        "--define","_buildhost watchkit.local","--define","use_source_date_epoch_as_buildtime 1",
        "--define","build_mtime_policy clamp_to_source_date_epoch","--define","_binary_payload w7.xzdio",
        ASSETS/"watchkit.spec")
    files=list((top/"RPMS").rglob("*.rpm"))
    if len(files)!=1:raise RuntimeError("Expected exactly one RPM")
    rpm_file=OUT/files[0].name
    shutil.copyfile(files[0],rpm_file)
    run("rpmkeys","--checksig",rpm_file)
    return rpm_file


def deb(stage):
    blocks=sum((p.stat().st_size+1023)//1024 if p.is_file() else 1 for p in stage.rglob("*"))
    meta=stage/"DEBIAN"
    meta.mkdir(mode=0o755)
    (meta/"control").write_text(f"""Package: watchkit
Version: {PV}-1
Architecture: amd64
Section: utils
Priority: optional
Maintainer: Watchkit local builds <watchkit@localhost.invalid>
Installed-Size: {blocks}
Depends: git, xdg-utils, zenity | kdialog
Description: Local extension, Git and network review tools
 Inspect browser extensions, review staged changes and monitor local
 device metadata in a browser. Includes an optional managed Git hook.
""", encoding="ascii")
    files=sorted(f for f in (stage/"usr").rglob("*") if f.is_file())
    (meta/"md5sums").write_text("".join(hashlib.md5(f.read_bytes(),usedforsecurity=False).hexdigest()+
        "  "+f.relative_to(stage).as_posix()+"\n" for f in files))
    for p in meta.iterdir():
        p.chmod(0o644)
    deb_file=OUT/f"watchkit_{PV}-1_amd64.deb"
    run("dpkg-deb","--root-owner-group","-Zxz","-z7","--build",stage,deb_file)
    run("dpkg-deb","--field",deb_file,"Package","Version","Architecture")
    return deb_file


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--format",choices=["both","rpm","deb"],default="both")
    opts=parser.parse_args()
    if sys.platform!="linux" or platform.machine()!="x86_64":
        raise SystemExit("Build this version on Linux x86_64")
    os.environ["SOURCE_DATE_EPOCH"]=str(EPOCH)
    os.umask(0o022)
    run("desktop-file-validate",ASSETS/"watchkit.desktop")
    OUT.mkdir(exist_ok=True)
    bundle()
    packages=[]
    with tempfile.TemporaryDirectory(prefix="watchkit-") as folder:
        work=Path(folder)
        stage=work/"payload"
        populate(stage)
        if opts.format in ("rpm","both"):
            packages.append(rpm(stage,work))
        if opts.format in ("deb","both"):
            packages.append(deb(stage))
    sums="".join(hashlib.sha256(p.read_bytes()).hexdigest()+"  "+p.name+"\n" for p in packages)
    (OUT/"SHA256SUMS-linux.txt").write_text(sums)
    print(sums)

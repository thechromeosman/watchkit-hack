"""Check the compiled app's command modes and its Git hook on a Windows or Linux runner."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import subprocess
import sys

binary = Path(sys.argv[1]).resolve()
assert binary.is_file()
with TemporaryDirectory() as tmp:
    env = {k:v for k,v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=str(Path(tmp)/"empty-config"), GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="Fixture", GIT_COMMITTER_NAME="Fixture",
               GIT_AUTHOR_EMAIL="fixture@example.invalid", GIT_COMMITTER_EMAIL="fixture@example.invalid")
    def run(*args, code=0):
        r = subprocess.run(args, cwd=tmp, capture_output=True, text=True, timeout=30, env=env)
        assert r.returncode==code, (args,r.returncode,r.stderr,r.stdout)
        return r.stdout
    run("git","init","-q")
    assert run(binary,"status").strip()=="absent"
    run(binary,"install")
    assert run(binary,"status").strip()=="managed"
    run(binary,"install",code=2)
    f=Path(tmp,"sample.txt")
    value="synthetic-value-only"
    f.write_text("TOKEN={}\n".format(value))
    run("git","add","sample.txt")
    raw=run(binary,"check","--json",code=1)
    assert value not in raw and json.loads(raw)["findings"][0]["line"]==1
    run("git","commit","-qm","blocked",code=1)
    f.write_text("demo=on\n")
    run("git","add","sample.txt")
    run("git","commit","-qm","allowed")
    run(binary,"uninstall")
    assert run(binary,"status").strip()=="absent"
    assert not Path(tmp,".git","hooks","pre-commit").exists()
    assert not list(Path(tmp,".git","hooks").glob("pre-commit.commitguard*"))
print("Release hook smoke test passed")

"""Exercise the installed Linux application and Git. Desktop commands are stubs.
Only the browser and chooser handoffs are replaced. No live requests to a network.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.request

from playwright.sync_api import sync_playwright, expect

binary = Path(sys.argv[1]).resolve()
assert binary.is_file()

with tempfile.TemporaryDirectory() as temp:
    work = Path(temp)
    project = work / "demo with spaces ü"
    project.mkdir()
    run = {k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
    run.update(PATH=str(work)+os.pathsep+run["PATH"], HOME=str(work), DISPLAY=":fixture",
               XDG_CURRENT_DESKTOP="GNOME", CAPTURE=str(work/"url"), SELECTED=str(project))
    for name,body in {
        "xdg-open": 'printf "%s" "$1" > "$CAPTURE"',
        "zenity": 'test "$1" = "--file-selection" || exit 2\nprintf "%s\\n" "$SELECTED"'
    }.items():
        helper=work/name
        helper.write_text("#!/bin/sh\n"+body+"\n")
        helper.chmod(0o700)
    def git(*args):
        return subprocess.run(["git",*args],cwd=project,env=run,check=True,capture_output=True)
    git("init","-q")
    fixture=project/"app.cfg"
    value="sample test only"
    fixture.write_text('password="{}"\n'.format(value))
    git("add",".")
    server=subprocess.Popen([binary],cwd=work,env=run)
    try:
        for _ in range(120):
            if (work/"url").exists() and (work/"url").stat().st_size>0:break
            time.sleep(.05)
        launch=(work/"url").read_text()
        assert launch.startswith("http://127.0.0.1:") and "/#" in launch
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(executable_path=os.getenv("CHROMIUM"))
            page=browser.new_page()
            page.set_default_timeout(6500)
            errors=[]
            page.on("pageerror",lambda e:errors.append(str(e)))
            page.goto(launch)
            expect(page.locator("#extReady")).to_be_visible()
            expect(page.locator("#report")).to_be_hidden()
            expect(page.locator("#netReport")).to_be_empty()
            expect(page.locator("#gitReport")).to_be_empty()
            page.locator("#guide").click()
            page.locator("#runDiagnostics").click()
            expect(page.locator("#body")).to_contain_text("Desktop folder picker")
            expect(page.locator(".weight").filter(has_text="Desktop folder picker")).to_contain_text("Ready")
            page.locator("#close").click()
            page.locator('[data-view="git"]').click()
            expect(page.locator("#gitReady")).to_contain_text("No repository selected")
            expect(page.locator("#saveGit")).to_be_hidden()
            page.locator("#pickRepo").click()
            expect(page.locator("#gitReport")).to_contain_text("sensitive assignment")
            assert value not in page.locator("#gitReport").inner_text()
            expect(page.locator("#gitReport")).to_contain_text(str(project))
            with page.expect_download() as exported:
                page.locator("#saveGit").click()
            content=exported.value.path().read_text()
            assert value not in content and not json.loads(content)["sample"]
            assert json.loads(content)["findings"][0]["file"]=="app.cfg"
            page.locator("#hook").click()
            page.locator("#install").click()
            expect(page.locator("#hookState")).to_contain_text("installed")
            assert (project/".git/hooks/pre-commit").is_file()
            fixture.write_text("mode=demo\n")
            git("add",".")
            page.locator("#scanGit").click()
            expect(page.locator("#gitReport")).to_contain_text("No matches")
            page.locator("#hook").click()
            page.locator("#uninstall").click()
            expect(page.locator("#hookState")).to_contain_text("Hook off")
            assert not (project/".git/hooks/pre-commit").exists()
            page.locator("#gitClear").click()
            expect(page.locator("#gitReport")).to_be_empty()
            expect(page.locator("#saveGit")).to_be_hidden()
            page.locator("#powerBtn").click()
            page.locator("#quitOK").click()
            expect(page.locator("main")).to_contain_text("Watchkit closed")
            browser.close()
            assert not errors,errors
        assert server.wait(timeout=10)==0
    finally:
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=5)
print("PASS — Linux launch handoff, browser, temporary repository, redaction, hook management and shutdown")

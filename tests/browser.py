"""Optional Chromium integration checks. No real extension, repository, or adapter needed."""
from io import BytesIO
import json
import hashlib
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1]
NEW = ROOT / "ExtRay" / "samples" / "tab-bloom-new.zip"
OLD = ROOT / "ExtRay" / "samples" / "tab-bloom-old.zip"


def check_clean(page, desktop):
    # Check the generated bundle as well as the visible state. A hidden demo
    # could reappear on reset, cancel or a failed action.
    expect(page.locator(".build")).to_have_text("v"+(ROOT/"VERSION").read_text().strip())
    for marker in ["Load sample report", "Sample report", "Tab Bloom", "calendar-app", "Studio speaker",
                   "Office printer", "192.168.4.13", "Synthetic data", "deviceExample", "gitExample"]:
        assert marker not in page.content(), marker
    for tab, title in [("ext","No package selected"),("git","No repository selected"),("net","Monitoring is off")]:
        page.locator(f'[data-view="{tab}"]').click()
        ready=page.locator("#"+tab+"Ready")
        expect(ready).to_be_visible()
        expect(ready).to_contain_text(title if desktop or tab=="ext" else "Open the desktop app")
        page.locator("#"+tab+"Help").click()
        expect(page.locator("#modal")).to_be_visible()
        page.locator("#close").click()
        expect(page.locator(".gauge, #gitReport .row, #netReport .row, .chips, #observedPoints use")).to_have_count(0)
        for action in ["save","saveGit","saveNet","compareBtn","hook","knownBtn","logBtn"]:
            expect(page.locator("#"+action)).to_be_hidden()
    page.locator('[data-view="ext"]').click()


def extension(page):
    expect(page.locator("#extReady")).to_be_visible()
    expect(page.locator("#report")).to_be_hidden()
    expect(page.locator("#save")).to_be_disabled()
    expect(page.locator(".gauge")).to_have_count(0)
    page.locator("#picker").set_input_files({"name":"invalid.zip","mimeType":"application/zip","buffer":b"no"})
    expect(page.locator("#status")).to_contain_text("Analysis failed")
    expect(page.locator("#status")).not_to_contain_text("Previous report")
    expect(page.locator("#report")).to_be_hidden()
    page.locator("#picker").set_input_files(str(NEW))
    expect(page.locator(".gauge strong")).to_have_text("70")
    expect(page.locator("#extReady")).to_be_hidden()
    expect(page.locator("#artifact")).to_contain_text(hashlib.sha256(NEW.read_bytes()).hexdigest())
    page.locator('[data-tab="Domains"]').click()
    page.locator("#filter").fill("metrics")
    expect(page.locator("#results details")).to_have_count(1)
    page.locator("#results summary").first.click()
    expect(page.locator("#results .description")).to_contain_text("links.json")
    page.locator("#compareBtn").click()
    with page.expect_file_chooser() as fc:
        page.locator("#older").click()
    fc.value.set_files(str(OLD))
    expect(page.locator("#results")).to_contain_text("Score change +56")
    with page.expect_download() as download:
        page.locator("#save").click()
    export = json.loads(download.value.path().read_text())
    assert export["changes"]["delta"] == 56 and not export["sample"]
    data = BytesIO()
    with ZipFile(data, "w") as z:
        z.writestr("manifest.json", json.dumps({"name": "<b>Example</b>", "version": "3", "manifest_version": 2}))
    with page.expect_file_chooser() as fc:
        page.locator("#open").click()
    fc.value.set_files({"name":"sample.xpi", "mimeType":"application/zip","buffer":data.getvalue()})
    expect(page.locator(".package h3")).to_have_text("<b>Example</b>")
    expect(page.locator(".package h3 b")).to_have_count(0)
    page.locator("#picker").set_input_files({"name":"broken.crx","mimeType":"application/octet-stream","buffer":b"no"})
    expect(page.locator("#status")).to_contain_text("Previous report unchanged")
    expect(page.locator(".package h3")).to_have_text("<b>Example</b>")
    page.locator("#reset").click()
    expect(page.locator("#extReady")).to_be_visible()
    expect(page.locator("#report")).to_be_hidden()
    expect(page.locator(".gauge, #results details")).to_have_count(0)
    expect(page.locator("#artifact")).to_be_empty()
    expect(page.locator("#status")).to_be_hidden()
    expect(page.locator("#save")).to_be_disabled()
    assert page.locator("#picker").evaluate("el=>el.files.length") == 0


def dashboard(page):
    page.locator("#theme").click()
    expect(page.locator("body")).not_to_have_class("dark")
    page.locator("#theme").click()
    page.locator("#guide").click()
    for name in ["Ext", "Git", "Net", "Privacy"]:
        page.locator("#help"+name).click()
        page.get_by_text("Back to Help").click()
    page.locator("#close").click()
    for width in [1366, 768, 390, 320]:
        page.set_viewport_size({"width":width,"height":825})
        for view in ["ext","git","net"]:
            page.locator(f'[data-view="{view}"]').click()
            assert page.evaluate("document.documentElement.scrollWidth<=window.innerWidth"), (view,width)
    page.set_viewport_size({"width":1200,"height":820})
    check_clean(page,False)
    for view,button in [("git","pickRepo"),("net","startNet")]:
        page.locator(f'[data-view="{view}"]').click()
        page.locator("#"+button).click()
        expect(page.locator("#body")).to_contain_text("Watchkit.exe")
        page.locator("#close").click()


def desktop(page, exe):
    server = subprocess.Popen([exe,"--local-server"], stdout=subprocess.PIPE, text=True)
    try:
        url = server.stdout.readline().strip()
        assert url.startswith("http://127.0.0.1:")
        page.goto(url)
        expect(page.locator("#powerBtn")).to_be_visible()
        assert page.evaluate("api('ping').then(r=>r.ok)")
        page.locator("#guide").click()
        page.locator("#runDiagnostics").click()
        expect(page.locator("#body")).to_contain_text("CommitGuard self-test")
        expect(page.locator(".weight").filter(has_text="CommitGuard self-test")).to_contain_text("Ready")
        if os.name=="nt":
            expect(page.locator("#body .med")).to_have_count(0)
        page.locator("#close").click()
        page.reload()
        expect(page.locator("#powerBtn")).to_be_visible()
        assert page.evaluate("api('ping').then(r=>r.ok)")
        check_clean(page,True)
        extension(page)
        # Keep the real authenticated server for startup / shutdown. Replace the
        # desktop calls below with deterministic responses on both platforms.
        calls=[]
        def action(route):
            kind = route.request.post_data_json["action"]
            calls.append(kind)
            response = {
                "pick": {"folder":"C:/Testing","selection":"ref"},
                "check":{"hook_state":"absent","added_lines":12,"binary_skipped":0,"findings":[]},
                "install":{"message":"Installed in test only"},
                "uninstall":{"message":"Removed in test only"},
                "adapters":[{"name":"Simulated LAN","ip":"192.168.4.2","id":"1@192.168.4.2"},
                            {"name":"Another LAN","ip":"192.168.4.2","id":"2@192.168.4.2"}],
                "observe":{"devices":[{"ip":"192.168.4.9","mac":"02:00:00:00:00:09","hints":["Printer"],"possible_http":True}],"warnings":[],"mdns":True},
                "stop":{"ok":True}
            }.get(kind)
            if kind=="pick" and calls.count(kind)==1:
                response={"cancelled":True}
            if kind=="adapters" and calls.count(kind)==1:
                response=[]
            if kind=="observe" and calls.count(kind)==1:
                response={"error":"Cache unavailable"}
            if kind=="observe" and calls.count(kind)==2:
                response={"devices":[],"mdns":False,"warnings":[]}
            if kind=="check" and calls.count(kind)>1:
                response={"error":"Incomplete test scan"}
            if kind=="status":
                response={"state":"managed"}
            if response is None:
                route.continue_()
            else:
                route.fulfill(json=response)
        page.route("**/action", action)
        page.locator('[data-view="git"]').click()
        assert all(kind=="ping" for kind in calls), calls
        page.locator("#pickRepo").click()
        expect(page.locator("#pickRepo")).to_be_enabled()
        expect(page.locator("#gitReady")).to_be_visible()
        expect(page.locator("#gitReport")).to_be_empty()
        expect(page.locator("#saveGit")).to_be_hidden()
        page.locator("#pickRepo").click()
        expect(page.locator("#gitReport")).to_contain_text("No matches")
        expect(page.locator("#gitReport")).to_contain_text("C:/Testing")
        with page.expect_download() as exported:
            page.locator("#saveGit").click()
        review=json.loads(exported.value.path().read_text())
        assert not review["sample"] and review["checked_at"] and review["added_lines"]==12
        for op in ["install","uninstall"]:
            page.locator("#hook").click()
            other="uninstall" if op=="install" else "install"
            expect(page.locator("#"+other)).to_be_disabled()
            page.locator("#"+op).click()
            expect(page.locator("#gitStatus")).to_contain_text("in test only")
        page.locator("#scanGit").click()
        expect(page.locator("#gitStatus")).to_contain_text("Incomplete test scan")
        expect(page.locator("#saveGit")).to_be_disabled()
        page.locator("#hook").click()
        expect(page.locator("#uninstall")).to_be_enabled()
        expect(page.locator("#install")).to_be_disabled()
        page.locator("#close").click()
        page.locator("#gitClear").click()
        expect(page.locator("#gitReport")).to_be_empty()
        expect(page.locator("#gitReady")).to_be_visible()
        page.locator('[data-view="net"]').click()
        expect(page.locator("#netReady")).to_be_visible()
        assert "observe" not in calls and "adapters" not in calls
        page.locator("#startNet").click()
        expect(page.locator("#netStatus")).to_contain_text("No active private IPv4 adapter")
        expect(page.locator("#netReport")).to_be_empty()
        expect(page.locator("#saveNet")).to_be_hidden()
        assert "observe" not in calls
        page.locator("#startNet").click()
        page.locator("#begin").click()
        expect(page.locator("#netStatus")).to_contain_text("Cache unavailable")
        expect(page.locator("#netReady")).to_be_visible()
        expect(page.locator("#netReport")).to_be_empty()
        expect(page.locator("#saveNet")).to_be_hidden()
        page.locator("#startNet").click()
        page.locator("#begin").click()
        expect(page.locator("#netReport")).to_contain_text("No private IPv4 devices")
        expect(page.locator("#netReport .row")).to_have_count(0)
        expect(page.locator("#observedPoints use")).to_have_count(0)
        expect(page.locator("#liveLabel")).to_contain_text("Live")
        page.locator("#netClear").click()
        expect(page.locator("#netReport")).to_be_empty()
        expect(page.locator("#netReady")).to_be_visible()
        page.locator("#startNet").click()
        page.locator("#mdns").check()
        page.locator("#begin").click()
        expect(page.locator("#netReport")).to_contain_text("192.168.4.9")
        expect(page.locator("#netReport")).to_contain_text("Simulated LAN")
        expect(page.locator("#observedPoints use")).to_have_count(1)
        with page.expect_download() as exported:
            page.locator("#saveNet").click()
        inventory=json.loads(exported.value.path().read_text())
        assert not inventory["sample"] and inventory["observed_at"] and len(inventory["devices"])==1
        assert inventory["devices"][0]["ip"]=="192.168.4.9"
        page.get_by_text("Mark known",exact=True).click()
        expect(page.locator("#netReport")).to_contain_text("Known device")
        page.locator("#startNet").click()
        expect(page.locator("#netReport")).to_contain_text("Observation paused")
        for adapter,expected in [("2@192.168.4.2","Unlisted device"),("1@192.168.4.2","Known device")]:
            page.locator("#startNet").click()
            page.locator("#adapter").select_option(adapter)
            page.locator("#begin").click()
            expect(page.locator("#netReport")).to_contain_text(expected)
            page.locator("#startNet").click()
        page.locator("#logFile").set_input_files({"name":"invalid.ndjson","mimeType":"text/plain",
                                                 "buffer":b'{"scheme":"http","peer":"256.0.1.2"}'})
        expect(page.locator("#netStatus")).to_contain_text("Invalid input")
        page.locator("#knownFile").set_input_files(str(ROOT / "NetLantern" / "known.example.json"))
        expect(page.locator("#netStatus")).to_have_text("Loaded locally.")
        page.locator("#logBtn").click()
        page.locator("#clearLog").click()
        page.locator("#netClear").click()
        expect(page.locator("#netReport")).to_be_empty()
        expect(page.locator("#saveNet")).to_be_disabled()
        check_clean(page,True)
        page.locator("#powerBtn").click()
        page.locator("#quitOK").click()
        expect(page.locator("main")).to_contain_text("Watchkit closed")
        assert server.wait(timeout=10)==0
        assert all(k in calls for k in ["pick","check","install","uninstall","adapters","observe","stop","quit"])
    finally:
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=5)


if __name__=="__main__":
    with sync_playwright() as p, TemporaryDirectory() as temp:
        browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM"))
        page = browser.new_page()
        page.set_default_timeout(5000)
        errors=[]
        page.on("pageerror",lambda e:errors.append(str(e)))
        page.on("console",lambda m: print(m.text[:200]) if m.type=="error" else None)
        for file in [ROOT / "ExtRay" / "ExtRay.html", ROOT / "Watchkit.html"]:
            page.goto(file.as_uri())
            extension(page)
            print(file.name, "PASS")
        dashboard(page)
        print("Dashboard and responsive layouts PASS")
        if os.name == "nt":
            exe = ROOT / "dist" / "Watchkit.exe"
        else:
            exe = Path(temp) / "watchkit"
            subprocess.run(["go","build","-buildvcs=false","-o",str(exe),"."],cwd=ROOT,check=True)
        desktop(page,exe)
        print("Local server, diagnostics and simulated desktop workflows PASS")
        browser.close()
        assert not errors, errors

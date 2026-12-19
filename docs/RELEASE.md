# Windows release checklist

## Publish with a graphical Git client

1. Extract the source ZIP. The project root contains README.md, go.mod and the .github folder.
2. In GitHub Desktop use **File → New repository**. Choose a repository name and an empty parent folder. Leave the optional starter README unchecked.
3. Copy the contents of the extracted project root into that repository. Include hidden folders, especially .github. Open the Changes list and confirm that source files appear directly at the root. Keep private reports, generated executables and personal device lists out of Git.
4. Decide on a license before inviting reuse. The supplied source includes no license grant. Review the project name and availability before publishing.
5. Commit the reviewed files, then use **Publish repository**. Choose visibility deliberately. The supplied workflow runs after a push when GitHub Actions is enabled.
6. Check **Actions → Verify and package**. The Windows job builds the application and tests the compiled Git hook in a temporary repository. Inspect failures before creating a release.
7. Download the Windows artifact from the successful run. On a Windows x64 test machine, open the app without elevation and perform the checks below. For a candidate, mark the release as a pre-release and tag it v1.1.0-rc.3 and attach the tested Watchkit.exe with its matching SHA256SUMS.txt. State the signing status and tested Windows versions. Do not mix checksums across builds.

## Verification before a stable tag

Use the current Windows x64 candidate. Require the Windows and Linux jobs to finish successfully. Run **Help → Run system checks** on Windows and verify the native folder picker, real default-browser launch, and passive adapter selection in the checks below. Record Windows version, browser, Git version and results. Use a new version and rebuild after any code change. A release candidate should keep its original version string and matching checksum.

## Manual acceptance

- Open Help, switch themes, verify all three tools start without findings and confirm a clean quit.
- Open the newer sample extension ZIP and compare the older one. Look for the new host, the clipboard match and a 56-point score increase.
- In a disposable trusted Git project, stage a synthetic test value, run a check and confirm the value is absent from the report. Use Manage hook, verify a blocked commit and a corrected commit, and then remove the hook. Check that another existing hook is preserved.
- On an authorized test network, choose the expected adapter. Verify the first cache snapshot against the operating system. Test marking and forgetting a known test device, saving and reloading the known list, pausing and quitting. Test mDNS separately where available.
- Verify paths with spaces, a non-English account name and an empty repository. Check the browser opens, the Windows picker is usable and no terminal window is required.
- Verify the new executable's digest and document what was actually tested. Use a publisher certificate before claiming a signed release.

## Suggested repository description

Three local Windows tools for browser extension review, staged Git secret checks and passive network visibility.

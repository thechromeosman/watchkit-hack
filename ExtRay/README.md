# ExtRay

Open **ExtRay.html** in a recent Chromium or Firefox browser. This standalone file needs no server. It is also embedded in the Linux and Windows dashboards.

1. Open a CRX, XPI or ZIP extension package from disk. A ZIP must have a manifest.json at its root.
2. Expand findings to inspect source locations. For an optional comparison, choose **Compare versions** and open an earlier file.
3. Use **Export JSON** to save the report or **Clear report** to discard it.

The source archive includes extension fixtures for automated tests. Those files are never loaded by the dashboard unless selected manually.

## Model

The tool reads CRX2/CRX3 envelopes and unencrypted ZIP/XPI packages with a root manifest.json in memory. Stored and raw DEFLATE entries are supported. Text entries undergo size and CRC checks. It never runs package scripts, navigates to extracted links or installs extensions. Signature verification, deobfuscation, complete manifest validation and runtime behavior analysis are outside the model.

A report includes the selected filename and, where the Web Crypto API is available, a SHA-256 digest of the complete input. The digest identifies bytes, without proving publisher identity.

The rule table is in **src/analyzer.js** and the Help panel. Findings count once per category, with optional permissions weighted at half rounded up. Broad host scopes share a category. The sum is capped at 100. A score below 25 is lower, 25–59 is moderate and 60+ is elevated review priority. These are heuristic thresholds, with no calibrated probability of malicious activity.

Comparisons show added and removed permission declarations, literal hosts and matched code categories. Check the identity of both packages independently. Repeat counts and arbitrary source edits are outside the comparison. Domains can come from examples, assets, links or configuration. Host matching covers common literal URL formats and can miss dynamic hosts. The reported domains are not a tracker blocklist.

## Limits

32 MiB package, 3,000 entries, 96 MiB declared total size, 8 MiB per inspected text file, 32 MiB total inspected text, 60,000 references, 1,000 hosts and 25 seconds of worker time. Unsupported or malformed input produces an error and leaves the previous report intact. Binary and unsupported file types are counted as skipped. Read the limits before interpreting a low score.

Run `python build.py` here to regenerate the standalone file and fixtures. Run the parent build script to refresh the suite as well.

[Chromium CRX3 envelope](https://chromium.googlesource.com/chromium/src/+/HEAD/components/crx_file/crx3.proto) · [Extension permissions](https://developer.chrome.com/docs/extensions/develop/concepts/declare-permissions)

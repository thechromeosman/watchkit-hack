# CommitGuard

A Go pre-commit check for newly staged text. The Linux and Windows dashboards use this same package. Linux packages also provide `watchkit check`, `watchkit status`, `watchkit install` and `watchkit uninstall`. A standalone CLI is available from this directory.

## Start

```powershell
go build -o commitguard.exe .
.\commitguard.exe demo
```

The synthetic demo intentionally returns exit code 1. In a trusted Git repository run the built program by its full path with one of the following commands.

| Command | Effect |
| --- | --- |
| `check` | Print file, line and rule. This is the default CLI action. |
| `check --json` | Print a machine-readable report. |
| `status` | Report the managed hook state without creating or editing files. |
| `install` | Add a private executable copy and a pre-commit script to Git's shared hooks folder. |
| `uninstall` | Remove only a matching script and helper pair. |
| `demo --json` | Demonstrate detection without reading a repository. |

Use Git for Windows on Windows. A custom hooks path or existing pre-commit hook prevents automatic installation. Hook installation affects linked worktrees that share Git's hooks folder. To upgrade, first remove the managed hook, then install the new version. Git hooks run locally and can be bypassed. Use an independent review step for shared projects.

## Detection

- Reads the index through Git, disables external diff and text conversion, and scans only added lines. The scan covers the entire index even when started from a child folder with relative diffs enabled. A second filename pass flags staged .env and .env.* paths. Common .example, .sample, .template and .dist suffixes are exempt from the filename rule. Their contents still get scanned.
- Looks for provider token formats, credential-bearing URLs, private-key headers, sensitive assignments and long mixed-case strings containing digits with at least 4.35 bits of Shannon entropy per character. A match is a prompt for review. It does not establish that a credential is active.
- Exit 0 means no matching rule in inspected text. Exit 1 means findings. Exit 2 indicates incomplete analysis or incorrect use. A Git hook fails closed on either nonzero code.
- Paths and line numbers are included. Matched line contents and matched values are omitted. Keep secrets out of filenames as well.

The scanner skips binary patches. Incomplete hunk counts cause the check to stop. Large lines at or above the 4 MiB scanner limit stop the scan. The report lists up to 100 findings. It can miss encoded, split or unfamiliar formats. Check existing history separately. Remove sensitive values from staged content, review the diff and restage the correction. Follow the provider's revocation process if a real secret has been exposed.

[Git hook documentation](https://git-scm.com/docs/githooks) · [Git diff documentation](https://git-scm.com/docs/git-diff)

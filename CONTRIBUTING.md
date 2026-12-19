# Contributing

1. Add a small synthetic test that shows the behavior. Keep real device data, extension packages and credentials out of the repository.
2. Edit the source under the relevant tool or **studio/**. Regenerate the HTML bundles with `python build.py` from the root.
3. Run the test commands in the README. When a detection rule changes, include both a positive example and a harmless counterexample.
4. For interface changes, check light and dark themes, keyboard navigation and a narrow window. Test startup, real input, cancellation, failure and clearing a report.
5. Describe the change, any new data access, test results and remaining limits in the pull request.

Review [Security and privacy](SECURITY.md) before sharing an issue or report.

# Release Notes

## Pre v1 releases

### Before v0.4

Test releases, may have minor issues.

### v0.4

Test release.

It is a working version of the library at a given point in time, before any
BETA/1.0 release.

We plan to export more parameters and accept more checks but verification is
supported and the information for the minimum verification use case is
returned.

### v0.5

-   Adds `InsecureSkipChallengeChecker`.
-   Fixes `AttestationApplicationIdConstraint.DEFAULT_MAX_OS_VERSION` to use the
    KeyMint `OS_VERSION` format (`159999` for Android 15) instead of the Android
    SDK level (`35`), enabling the default Android ≤ 15 `UnknownPackage`
    fallback, and rejects non-positive `osVersion` values in
    `ALLOW_UNKNOWN_PACKAGE`.

This is another working version of the library, before any BETA/1.0 release.

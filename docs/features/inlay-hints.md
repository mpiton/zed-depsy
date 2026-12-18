---
title: Inlay Hints
layout: default
parent: Features
nav_order: 1
description: "Version status displayed inline next to dependencies"
---

# Inlay Hints
{: .no_toc }

Real-time version information displayed inline next to your dependencies.
{: .fs-6 .fw-300 }

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## Overview

Inlay hints appear at the end of each dependency line, showing the current version status at a glance. No need to hover or click - you can see outdated dependencies immediately.

## Hint Types

### Up to Date

```text
serde = "1.0.210"     ✓
```

The `✓` symbol indicates your version matches the latest available version.

### Update Available

```text
tokio = "1.35.0"      -> 1.36.0
```

The `-> X.Y.Z` format shows the latest version available. Click the code action to update.

### npm version breakdown

Set `lsp.depsy.initialization_options.inlay_hints.show_version_breakdown` to `true` in Zed to see more update options in `package.json`. This setting defaults to `false`.

```text
"example": "1.2.3"  ↑ latest 3.0.0 | ↑ major 2.8.1 | ↑ minor 1.9.0 | ↑ patch 1.2.5
```

Depsy starts from the version declared in `package.json`. For a range, it uses the version from the lockfile when that version still satisfies the current range. It offers the stable `latest` tag, then the highest eligible release in the next available major, the current major, and the current minor. It skips duplicate targets, prereleases, deprecated releases and versions above `latest`.

Click a version label with an update command to apply it to the open manifest. For example, clicking `patch 1.2.5` changes `^1.2.3` to `^1.2.5`. A target that leaves the range unchanged is informational. Ranges with only an upper bound, such as `<2.0.0` or `<=2.0.0`, keep the regular hint. Catalog references and compound ranges also use the regular hint when Depsy cannot apply any target. You can undo the edit. Depsy does not run the package manager or modify the lockfile. The code action menu still targets `latest`.

### Vulnerabilities Detected

```text
ring = "0.16.20"      ⚠ 2 vulns
```

The `⚠ N vulns` indicator shows the number of known vulnerabilities. Hover for details.

### Deprecated Package

```text
old-package = "1.0.0"  ⚠ Deprecated
```

The package maintainer has marked this package as deprecated. Consider finding an alternative.

Set `deprecated.show_in_hints` to `false`, or list the package in `deprecated.allow`, to hide this marker. See [Configuration]({% link configuration.md %}).

### Yanked Version

```text
problematic = "0.5.0"  ⊘ Yanked
```

The specific version has been yanked/withdrawn from the registry. Update immediately.

### Local/Path Dependency

```text
my-lib = { path = "../my-lib" }  → Local
```

Local path dependencies don't have registry versions to check.

### Unknown Package

```text
typo-package = "1.0.0"  ? Unknown
```

The package couldn't be found on the registry. Check the package name for typos.

## Configuration

### Enable/Disable Hints

```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "inlay_hints": {
          "enabled": true
        }
      }
    }
  }
}
```

### Warning Markers and Inline Diagnostics

Depsy's `diagnostics.inline` setting also controls warning markers in version hints.
`full` keeps the standard markers. `compact` omits warnings that the diagnostic
already reports. `off` hides the warning markers and keeps available version
updates visible. A dependency on the latest version omits the `✓` hint when the
inline mode or `security.show_in_hints: false` hides its warning. A deprecation
hidden by `deprecated.allow` or `deprecated.show_in_hints: false` does not count
as a hidden warning: the `✓` hint stays when the package has no other warning.
Hover over the dependency for warning details. See [Configuration]({% link configuration.md %}#diagnostics).

### Hide Up-to-Date Hints

To reduce visual noise, hide hints for packages that are already current:

```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "inlay_hints": {
          "enabled": true,
          "show_up_to_date": false
        }
      }
    }
  }
}
```

With this setting, only packages needing attention are shown.

## Hover Information

Hovering over any dependency reveals detailed information:

- **Package description** from the registry
- **Homepage URL** if available
- **Repository URL** for source code
- **License** (SPDX identifier)
- **All available versions** for reference
- **Vulnerability details** if any exist

Local dependencies in `package.json` (`workspace:`, `file:`, `link:`, a relative path or a git URL) are not looked up in the registry. Their hover says the dependency is local, then lists the transitive vulnerabilities the lockfile attributes to it.

## Refresh Behavior

- Hints update automatically when you save the file
- Background refresh occurs based on cache TTL (default: 1 hour)
- Force refresh by clearing the cache and restarting Zed

## Troubleshooting

### Hints Not Appearing

1. Verify the extension is installed and enabled
2. Check that `inlay_hints.enabled` is `true`
3. Ensure the file type is supported
4. Check network connectivity to registries

### Stale Hints

1. Keep the manifest open: data past its cache lifetime (`cache.ttl_secs`, 1 hour by default) is fetched again in the background, and the hints update by themselves. Lowering the setting also applies to data already cached; raising it only applies to data fetched afterwards
2. Clear the cache manually:
   ```bash
   rm -rf ~/.cache/depsy/
   ```
3. Restart Zed

### "Unknown" for Valid Packages

1. Check package name spelling
2. Verify network access to the registry
3. Check if the registry is experiencing issues
4. For scoped npm packages, ensure format is correct (`@scope/name`)

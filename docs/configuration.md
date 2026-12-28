---
title: Configuration
layout: default
nav_order: 3
description: "Configure Depsy settings in Zed Editor"
---

# Configuration
{: .no_toc }

Customize Depsy behavior through Zed settings.
{: .fs-6 .fw-300 }

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## Configuration Location

Configure Depsy in your Zed `settings.json`:

- **User settings**: `~/.config/zed/settings.json` (Linux) or `~/Library/Application Support/Zed/settings.json` (macOS)
- **Project settings**: `.zed/settings.json` in your project root

## Full Configuration Example

```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "inlay_hints": {
          "enabled": true,
          "show_up_to_date": true
        },
        "diagnostics": {
          "enabled": true,
          "inline": "full"
        },
        "cache": {
          "ttl_secs": 3600
        },
        "security": {
          "enabled": true,
          "show_in_hints": true,
          "show_diagnostics": true,
          "min_severity": "low"
        },
        "ignore": ["internal-*", "test-pkg"]
      }
    }
  }
}
```

## Configuration Options Reference

### Inlay Hints

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `inlay_hints.enabled` | boolean | `true` | Enable/disable inlay hints |
| `inlay_hints.show_up_to_date` | boolean | `true` | Show hints for up-to-date packages |
| `inlay_hints.show_version_breakdown` | boolean | `false` | Show distinct major, minor and patch targets alongside latest for npm |

**Example:**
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

### Diagnostics

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `diagnostics.enabled` | boolean | `true` | Enable or disable dependency diagnostics |
| `diagnostics.inline` | string | `"full"` | Display of vulnerability, deprecation and yanked version warnings in Zed |

Set `lsp.depsy.initialization_options.diagnostics.inline` in Zed. This does not change scanning, version updates, hover, or the severity of project diagnostics.

- `full` keeps the standard messages.
- `compact` displays a combined count of direct and transitive findings or a short status such as `⚠ Deprecated`. The details follow on subsequent lines in project diagnostics.
- `off` hides the inline warning text. Zed trims messages before rendering their first line, so Depsy uses a zero-width space on that line. A small background mark may remain.

Zed shows the first line of each diagnostic inline when `diagnostics.inline.enabled` is enabled in the editor. Its severity filter still applies. In `compact` mode, Depsy omits repeated warning markers from version hints when it publishes the corresponding diagnostics. Vulnerabilities below `security.min_severity` can still appear in version hints if `security.show_in_hints` is enabled. In `off` mode, version updates remain visible without warning markers. A dependency on the latest version omits the `✓` hint when the inline mode or `security.show_in_hints: false` hides its warning. A deprecation hidden by `deprecated.allow` or `deprecated.show_in_hints: false` does not count as a hidden warning: the `✓` hint stays when the package has no other warning.

Version update diagnostics and the informational `→ Local` message keep their standard format. A transitive vulnerability warning on a local path or Git dependency follows `diagnostics.inline`. Depsy requests one space on each side of its version hints in all three modes.

**Example:**
```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "diagnostics": {
          "enabled": true,
          "inline": "compact"
        }
      }
    }
  }
}
```

### Cache

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `cache.ttl_secs` | number | `3600` | Version cache time-to-live in seconds (1 hour default) |
| `cache.debounce_ms` | number | `200` | Debounce delay for file change notifications (ms) |

{: .note }
Numbers outside 60–315360000 (10 years), negative ones included, are clamped with a warning in the log, and fractions of a second are dropped. The setting sets the TTL of entries fetched after the change. An existing entry lasts for the shorter of the TTL it was written with and the current one, so lowering the setting also applies to it and raising it does not. An expired entry is fetched again in the background while a manifest that uses it is open.

{: .warning }
A `cache.ttl_secs` shorter than the time needed to fetch a whole manifest keeps the background refresh running without end, and update code actions can disappear for packages whose data has already expired. The crates.io API, which gives descriptions, links and licenses, allows one request per second, so a `Cargo.toml` with 100 dependencies needs about 100 seconds to load them. The versions of crates.io packages do not have this limit.

**Example:**
```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "cache": {
          "ttl_secs": 7200
        }
      }
    }
  }
}
```

{: .note }
The cache is stored in your system's cache directory. Increasing TTL reduces network requests but may show stale data.

### Security (Vulnerability Scanning)

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `security.enabled` | boolean | `true` | Enable/disable vulnerability scanning |
| `security.show_in_hints` | boolean | `true` | Show vulnerability count in inlay hints |
| `security.show_diagnostics` | boolean | `true` | Show vulnerability diagnostics |
| `security.min_severity` | string | `"low"` | Minimum severity to report: `low`, `medium`, `high`, `critical` |
| `security.cache_ttl_secs` | number | `21600` | Vulnerability cache TTL in seconds (6 hours default) |

**Example:**
```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "security": {
          "enabled": true,
          "show_in_hints": true,
          "show_diagnostics": true,
          "min_severity": "high"
        }
      }
    }
  }
}
```

### Deprecated Packages

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `deprecated.show_in_hints` | boolean | `true` | Show the `⚠ Deprecated` marker in inlay hints |
| `deprecated.show_diagnostics` | boolean | `true` | Show the deprecated diagnostic |
| `deprecated.allow` | string[] | `[]` | Package names or glob patterns whose deprecation is hidden on both surfaces |

Allowed packages are still checked for new versions and for vulnerabilities. Patterns match the declared name and, for an npm alias, the aliased package. Hiding a deprecation also drops the RustSec "unmaintained" advisory that reported it, for direct and transitive packages. Hover still lists that advisory, and the vulnerability report lists it for direct dependencies. Yanked warnings follow `diagnostics.inline`. With `off`, the warning remains in Project Diagnostics when diagnostics are enabled.

**Example:**
```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "deprecated": {
          "show_in_hints": true,
          "show_diagnostics": false,
          "allow": ["fxhash", "@types/*"]
        }
      }
    }
  }
}
```

### Ignore Patterns

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `ignore` | string[] | `[]` | Package names or glob patterns to ignore |

Ignored packages are never looked up on their registry and get no inlay hint or diagnostic; their hover says they are ignored. When vulnerability scanning is enabled, their names are still sent to OSV.dev, and their hover lists what OSV found.

**Example:**
```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "ignore": [
          "internal-*",
          "my-private-pkg",
          "@company/*"
        ]
      }
    }
  }
}
```

### Private Registries

Configure custom registries for private packages. See [Private Registries]({% link registries/private.md %}) for detailed setup.

#### Cargo Alternative Registries

| Option | Type | Description |
|--------|------|-------------|
| `registries.cargo.registries` | object | Map of registry name to configuration |
| `registries.cargo.registries.<name>.index_url` | string | Sparse index URL (without `sparse+` prefix) |
| `registries.cargo.registries.<name>.auth` | object | Optional authentication configuration |
| `registries.cargo.registries.<name>.auth.type` | string | Auth type (`"env"`) |
| `registries.cargo.registries.<name>.auth.variable` | string | Environment variable containing the token |

**Example:**
```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "registries": {
          "cargo": {
            "registries": {
              "my-registry": {
                "index_url": "https://my-registry.example.com/api/v1/crates",
                "auth": {
                  "type": "env",
                  "variable": "MY_REGISTRY_TOKEN"
                }
              }
            }
          }
        }
      }
    }
  }
}
```

{: .note }
Dependencies using an alternative registry must specify it in `Cargo.toml`: `my-crate = { version = "0.1.0", registry = "my-registry" }`. Dependencies without a `registry` field are fetched from crates.io. Authentication falls back to `~/.cargo/credentials.toml` if not configured in LSP settings.

#### Project npm registries

At startup the language server reads registry URLs from `.npmrc` in the workspace root. A project can use a default registry and a separate one for a scope.

```ini
registry = https://packages.example.org/npm/
@tools:registry = https://packages.example.org/tools/
```

Here `@tools/cli` uses the scoped registry and `react` uses the default. A non-blank `registries.npm.url` overrides the project default. Set it to `https://registry.npmjs.org` to use npmjs.org as the default even when the project declares a different registry. A non-blank `registries.npm.scoped.<scope>.url` overrides the corresponding project mapping. Other scopes retain their project mappings. If both default URL settings are absent, Depsy uses npmjs.org.

Use a regular UTF-8 file of at most 1 MiB and literal HTTPS URLs. Depsy skips lookups for invalid mappings. If a scope key is malformed and Depsy cannot identify the scope, it skips lookups for scoped packages with no specific mapping. If the file exists but cannot be read, explicitly mapped scopes and the explicit default for unscoped packages remain available. Registry URLs read from the workspace allow redirects only on the same HTTPS origin and limit package metadata responses to 48 MiB.

Configure authentication with an explicit HTTPS URL and an environment token, under `registries.npm` for the default registry or under `registries.npm.scoped.<scope>` for a scope. The token applies to every request using that same registry URL, scoped or not. An auth-only entry cannot attach a token to a project-selected URL: `registries.npm.auth` without a non-blank `registries.npm.url` is ignored with a warning, even when `.npmrc` sets a default registry. When `registries.npm.auth` and a scoped entry configure a token for the same registry URL, the token of `registries.npm.auth` is sent and a warning names the overridden scope. If a token variable is unset or blank, Depsy logs a warning and does not send the token of that entry; requests to its URL can still carry the token of another scoped entry that shares the URL. An unset `registries.npm.auth` variable does not fall back to the scoped token for that URL. One token applies per registry URL: when several scoped entries configure different tokens for the same URL, the token of the first scope in ascending order of the scope name as written in the settings is sent, among the entries with a usable token, and a warning names the overridden scopes. The order is byte-wise: a name starting with `@` sorts before a name without it, and uppercase sorts before lowercase. A scoped entry shadowed by another spelling of the same scope (`team` next to `@team`) with a different URL is ignored with a warning.

Depsy ignores authentication entries in `.npmrc` and does not expand environment variables or search parent, nested or user-level configuration files. Restart the language server after editing `.npmrc`. Registry selection does not change OSV queries.

At startup, the Depsy logs list each scope mapped in `.npmrc` with the source of its registry (LSP settings or project `.npmrc`) and the registry host, with the port when the URL sets a non-default one. A warning reports each scope whose lookups are skipped, and another reports skipped lookups for scopes with no mapping. The logs never show URL paths or tokens.

#### npm Scoped Registries

| Option | Type | Description |
|--------|------|-------------|
| `registries.npm.url` | string | Explicit default registry URL. Omit it or use an empty string to read the project default. |
| `registries.npm.auth` | object | Token for the explicit default registry: `{ "type": "env", "variable": "<NAME>" }`. Requires an HTTPS `registries.npm.url`. |
| `registries.npm.scoped` | object | Scoped registry configuration |

**Example:**
```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "registries": {
          "npm": {
            "url": "https://registry.npmjs.org",
            "scoped": {
              "company": {
                "url": "https://npm.company.com",
                "auth": {
                  "type": "env",
                  "variable": "COMPANY_NPM_TOKEN"
                }
              }
            }
          }
        }
      }
    }
  }
}
```

{: .warning }
Scope names should **not** include the `@` prefix. Use `"company"` not `"@company"`.

## Cache Locations

Depsy stores cached data in your system's cache directory:

| Platform | Location |
|----------|----------|
| Linux | `~/.cache/depsy/cache.db` |
| macOS | `~/Library/Caches/depsy/cache.db` |
| Windows | `%LOCALAPPDATA%\depsy\cache.db` |

### Clearing the Cache

To force refresh all package data:

```bash
# Linux
rm -rf ~/.cache/depsy/

# macOS
rm -rf ~/Library/Caches/depsy/

# Windows
rmdir /s %LOCALAPPDATA%\depsy
```

Then restart Zed. The cache will rebuild as you open dependency files.

## Configuration Tips

### Offline Work

Cached registry data stays available offline for 7 days after its lifetime ends (`cache.ttl_secs`, 1 hour by default), shown as it was last fetched. That window is not configurable. Update code actions need data within that lifetime, so they are not offered on older data.

### Noisy Projects

For projects with many internal packages, use ignore patterns:

```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "ignore": ["@internal/*", "dev-*"]
      }
    }
  }
}
```

### Security-Focused Setup

For strict security scanning:

```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "security": {
          "enabled": true,
          "show_in_hints": true,
          "show_diagnostics": true,
          "min_severity": "medium"
        }
      }
    }
  }
}
```

### Minimal UI

For a cleaner interface showing only updates:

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

## Troubleshooting Configuration

### Configuration Not Applying

1. Verify JSON syntax is valid
2. Ensure settings are under the correct path:
   ```json
   {
     "lsp": {
       "depsy": {
         "initialization_options": {
           // settings here
         }
       }
     }
   }
   ```
3. Restart Zed after configuration changes
4. Check for typos in setting names and verify option value types. If the server cannot parse initialization options, it uses defaults for other features and skips npm registry lookups until the settings are corrected and the server is restarted. The warning in the Depsy logs names the path of the invalid option, for example `registries.npm.scoped.tools.auth`, and the kind of problem. It never shows the option value.

### Debugging

Run Zed with debug logging to see configuration loading:

```bash
RUST_LOG=debug zed --foreground
```

### Environment Variables

The LSP reads a small set of environment variables. Most users do not need to set
any of them; they exist for advanced configuration and tests.

| Variable | Used by | Description |
|----------|---------|-------------|
| `RUST_LOG` | `tracing-subscriber` | Log filter (e.g. `debug`, `depsy_lsp=trace`). |
| `OSV_ENDPOINT` | `depsy-lsp scan` | Override the OSV.dev base URL for vulnerability queries. Honored only by the `scan` subcommand (see `depsy-lsp/src/main.rs::run_scan`); `profile-parse`, `profile-registry`, and `profile-full` construct `OsvClient::default()` directly and ignore this variable. Used by the integration test harness to point at a local mock server; can also be set to a private OSV-compatible mirror. |
| `CARGO_HOME` | Cargo registry auth resolver | Standard Cargo variable. When set, the LSP reads `${CARGO_HOME}/credentials.toml` instead of `~/.cargo/credentials.toml` to discover alternative registry tokens. |
| `<TOKEN_VAR>` (e.g. `GITHUB_TOKEN`, `COMPANY_NPM_TOKEN`) | `EnvTokenProvider` in `src/auth/mod.rs` | Read at LSP startup for every registry whose settings declare `"auth": { "type": "env", "variable": "<NAME>" }` (Cargo alternative registries, the npm default registry through `registries.npm.auth`, and npm scoped registries — see the configuration examples above). The variable name is whatever the JSON references; there are no hardcoded names. Depsy reads registry URLs from the project `.npmrc`. Token parsing and `${VAR}` expansion in that file remain test-only. |

#### Example — pointing `scan` at a mock OSV server

```bash
OSV_ENDPOINT=http://127.0.0.1:8787 \
    depsy-lsp scan --file Cargo.toml
```

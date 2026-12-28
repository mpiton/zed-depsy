---
title: Rust
layout: default
parent: Languages
nav_order: 1
description: "Rust/Cargo.toml support"
---

# Rust
{: .no_toc }

Support for Rust projects using Cargo.toml.
{: .fs-6 .fw-300 }

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## Supported Files

| File | Description |
|------|-------------|
| `Cargo.toml` | Main dependency manifest |

### Lockfile Resolution

Depsy reads `Cargo.lock` to show resolved versions and eliminate false-positive "update available" warnings when using minimal version syntax (e.g., `serde = "1.0"`).

## Registries

### crates.io (Default)

**crates.io** - The official Rust package registry

- Versions: `https://index.crates.io` (sparse index, no rate limit)
- Description, links and license: `https://crates.io/api/v1`, 1 request per second (strictly enforced)
- Documentation: [crates.io](https://crates.io)

### Alternative Registries

Depsy supports querying alternative Cargo registries (Kellnr, Cloudsmith, Artifactory, etc.) for dependencies that specify a `registry` field in `Cargo.toml`.

Configure alternative registries in your Zed `settings.json`:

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

- The `index_url` is the sparse index URL (without the `sparse+` prefix)
- Authentication can be configured via LSP settings or falls back to `~/.cargo/credentials.toml`
- Dependencies without a `registry` field are fetched from crates.io as usual

## Dependency Formats

Depsy parses all standard Cargo dependency formats:

### Simple Version

```toml
[dependencies]
serde = "1.0"
```

### Version with Features

```toml
[dependencies]
tokio = { version = "1.0", features = ["full"] }
```

### Inline Table

```toml
[dependencies]
serde = { version = "1.0", features = ["derive"] }
```

### Development Dependencies

```toml
[dev-dependencies]
criterion = "0.5"
```

### Build Dependencies

```toml
[build-dependencies]
cc = "1.0"
```

### Target-Specific Dependencies

```toml
[target.'cfg(unix)'.dependencies]
nix = "0.29"
```

The `dev-dependencies` and `build-dependencies` variants work the same way, and
the target can be an explicit triple instead of a `cfg` expression:

```toml
[target.'cfg(windows)'.dev-dependencies]
windows-sys = "0.59"

[target.x86_64-unknown-linux-gnu.build-dependencies]
cc = "1.0"
```

## Version Specification

Cargo uses semantic versioning with these operators:

| Syntax | Meaning |
|--------|---------|
| `"1.0.0"` | Exactly 1.0.0 |
| `"^1.0"` | >=1.0.0, <2.0.0 (default) |
| `"~1.0"` | >=1.0.0, <1.1.0 |
| `"*"` | Any version |
| `">=1.0"` | 1.0.0 or higher |
| `">=1.0, <2.0"` | Range |

## Special Cases

### Workspace Dependencies

```toml
[workspace.dependencies]
serde = "1.0"

[dependencies]
serde = { workspace = true }
```

Depsy tracks workspace dependencies in the root `Cargo.toml`.

### Path Dependencies

```toml
[dependencies]
my-crate = { path = "../my-crate" }
```

Path dependencies show `→ Local` hint (no registry lookup).

### Git Dependencies

```toml
[dependencies]
my-crate = { git = "https://github.com/user/repo" }
```

Git dependencies show `→ Local` hint (no registry lookup).

A `path` or `git` dependency that also sets `version`, such as
`my-crate = { version = "0.3", path = "../my-crate" }`, is still treated as
local: no crates.io lookup, update action or version completion.

### Alternative Registry Dependencies

```toml
[dependencies]
my-crate = { version = "0.1.0", registry = "my-registry" }
```

Dependencies with a `registry` field are fetched from the configured alternative registry. See [Alternative Registries](#alternative-registries) above for setup.

### Yanked Versions

Yanked versions on crates.io show `⊘ Yanked` hint. These versions should be updated immediately.

## Vulnerability Database

Rust vulnerabilities are sourced from:
- [RustSec Advisory Database](https://rustsec.org/)
- GitHub Security Advisories

## Example Cargo.toml

```toml
[package]
name = "my-project"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = { version = "1.0", features = ["derive"] }  # ✓
tokio = { version = "1.35", features = ["full"] }   # -> 1.36.0
anyhow = "1.0"                                       # ✓
ring = "0.16"                                        # ⚠ 2 vulns

[dev-dependencies]
criterion = "0.5"                                    # ✓
```

## Troubleshooting

### Rate Limiting

The crates.io API has a strict rate limit (1 req/s). Versions come from the sparse index, which has none, so they do not wait for it. The exception is a crate written with `-` for `_`, or the reverse: Depsy asks the API for its published name first. Descriptions, links and licenses load in the background, one crate per second: with a large `Cargo.toml` they can take a few minutes to all show up the first time.

### Name Normalization

Crate names are normalized: `foo-bar` and `foo_bar` are equivalent. Depsy handles this automatically.

### Workspace Resolution

For workspace projects, open the root `Cargo.toml` to see all dependencies. Individual member `Cargo.toml` files inherit workspace versions.

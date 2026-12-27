---
title: Private Registries
layout: default
parent: Registries
nav_order: 1
description: "Configure private package registries for enterprise environments"
---

# Private Registries
{: .no_toc }

Configure Depsy to work with private package registries for enterprise environments.
{: .fs-6 .fw-300 }

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## Overview

Depsy supports custom registry configuration for organizations that need to:
- Host internal packages privately
- Use self-hosted registry solutions (Verdaccio, Artifactory, etc.)
- Comply with security requirements by proxying public registries
- Mix public and private packages in the same project

## Supported Ecosystems

| Ecosystem | Custom Registry | Scoped Registries | Authentication |
|-----------|-----------------|-------------------|----------------|
| npm | Yes | Yes | Environment Variables |
| Cargo | Yes | N/A (uses `registry` field) | Environment Variables, `~/.cargo/credentials.toml` |
| PyPI | Planned | - | - |
| Other | Not yet | - | - |

## Cargo Configuration

Depsy supports alternative Cargo registries using the sparse index protocol. This works with self-hosted registries like Kellnr, Cloudsmith, Artifactory, and others.

### Configuring Registries

Add your alternative registries in Zed `settings.json`:

```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "registries": {
          "cargo": {
            "registries": {
              "my-registry": {
                "index_url": "https://my-registry.example.com/api/v1/crates"
              }
            }
          }
        }
      }
    }
  }
}
```

### Using Alternative Registries in Cargo.toml

Dependencies must specify which registry to use via the `registry` field:

```toml
[dependencies]
# Fetched from the configured "my-registry" alternative registry
my-private-crate = { version = "0.1.0", registry = "my-registry" }

# Fetched from crates.io (default)
serde = { version = "1.0", features = ["derive"] }
```

### Authentication

Cargo registry authentication supports two methods (in order of priority):

1. **LSP configuration** (recommended for CI/CD):

```json
{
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
```

2. **Cargo credentials file** (fallback):

Depsy reads tokens from `~/.cargo/credentials.toml` automatically:

```toml
[registries.my-registry]
token = "Bearer my-token-here"
```

### Common Cargo Registry Solutions

| Registry | Use Case | Example Index URL |
|----------|----------|-------------------|
| **Kellnr** | Self-hosted, small teams | `https://kellnr.example.com/api/v1/crates` |
| **Cloudsmith** | Cloud-hosted private registry | `https://dl.cloudsmith.io/basic/org/repo/cargo/index/` |
| **Artifactory** | Enterprise artifact management | `https://artifactory.company.com/cargo-local` |
| **Depot Packages** | Cloud-hosted private registry and crates.io cache | `https://packages.depot.dev/<org-id>/cargo/<repository>/index/` |

### Cache Behavior

Packages fetched from an alternative Cargo registry, or from a non-default npm or Maven registry, use a key prefixed with a digest of the registry URL (e.g., `{digest}@crates:my-crate`), because the disk cache is shared by all your projects. Two different registries never share rows, even under the same Cargo registry name (trailing slashes and surrounding whitespace in the URL are ignored), and neither the URL nor the registry name is stored in the cache.

A dependency naming a Cargo registry that the project does not configure is fetched from crates.io. Its data is cached under the crates.io key `crates:my-crate`, so it never reaches a project that configures that registry. A warning is logged only when that fetch happens: a fresh `crates:my-crate` row, possibly written by another project, is reused without one.

A Cargo registry declared with an empty `index_url` is ignored, with a warning in the logs at startup. Depsy does not look up its crates at all: they may be private, so their names are not sent to crates.io and no crates.io data is shown for them.

## npm Configuration

If the workspace already specifies HTTPS registries in its root `.npmrc`, Depsy reads `registry` and `@scope:registry` at startup. See [Project npm registries]({% link configuration.md %}#project-npm-registries) for precedence and file requirements. Use the settings below to override individual mappings or configure authentication.

### Single Registry (All Packages)

Route all npm packages through a private registry:

```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "registries": {
          "npm": {
            "url": "https://npm.company.com"
          }
        }
      }
    }
  }
}
```

All packages (`express`, `lodash`, etc.) will be fetched from `https://npm.company.com`.

### Scoped Registries (Public + Private Mix)

Use different registries for different package scopes:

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
                "url": "https://npm.company.com"
              },
              "internal": {
                "url": "https://npm.company.com"
              }
            }
          }
        }
      }
    }
  }
}
```

This routes:
- `express` → `https://registry.npmjs.org/express` (public)
- `@company/utils` → `https://npm.company.com/@company/utils` (private)
- `@internal/logger` → `https://npm.company.com/@internal/logger` (private)

{: .warning }
Scope names in configuration should **not** include the `@` prefix. Use `"company"` not `"@company"`.

### Common Private Registry Solutions

| Registry | Use Case | Example URL |
|----------|----------|-------------|
| **Verdaccio** | Local development, small teams | `http://localhost:4873` |
| **Artifactory** | Enterprise artifact management | `https://artifactory.company.com/api/npm/npm-local` |
| **Depot Packages** | Cloud-hosted private registry and npm cache | `https://packages.depot.dev/<org-id>/npm/<repository>/` |
| **npm Enterprise** | Scalable private npm | `https://npm.company.com` |
| **GitHub Packages** | GitHub-integrated CI/CD | `https://npm.pkg.github.com` |
| **GitLab Packages** | GitLab-integrated CI/CD | `https://gitlab.company.com/api/v4/packages/npm/` |
| **AWS CodeArtifact** | AWS-native artifact management | `https://domain-123456789012.d.codeartifact.region.amazonaws.com/npm/repo/` |

## Authentication

Depsy reads authentication tokens from **environment variables only**. Tokens are never stored in configuration files.

### Setting Up Authentication

1. **Set the environment variable** before starting Zed:

```bash
# npm private registry
export COMPANY_NPM_TOKEN="npm_xxxxxxxxxxxxxxxxxxxxxxxxxx"

# GitHub Packages
export GITHUB_TOKEN="ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
```

2. **Configure authentication in Zed settings**:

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
              },
              "github": {
                "url": "https://npm.pkg.github.com",
                "auth": {
                  "type": "env",
                  "variable": "GITHUB_TOKEN"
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

One token applies per registry URL; a trailing slash does not make a different URL. If several scoped entries use the same URL with different tokens, Depsy sends the token of the first scope in ascending order of the scope name as written in the settings, among the entries whose token variable holds a usable value. The order is byte-wise: a name starting with `@` sorts before a name without it, and uppercase sorts before lowercase. It logs a warning that names the winning scope, each overridden scope and the registry host, never the URL path. Entries that resolve to the same token do not produce a warning.

### Default npm Registry

To authenticate the default npm registry, add `auth` next to `registries.npm.url`:

```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "registries": {
          "npm": {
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
```

The token is sent with every request to that registry URL, for unscoped packages and for scoped packages that resolve to the same URL.

- `registries.npm.auth` requires a non-blank HTTPS `registries.npm.url`. Without it, Depsy logs a warning and sends no token, even when the project `.npmrc` sets a default registry. A cloned repository cannot choose the host that receives the token.
- If the token variable is unset or blank, or its value is not a valid HTTP header value, Depsy logs a warning and sends no token.
- If a scoped entry configures `auth` for the same registry URL, the token of `registries.npm.auth` is sent and a warning names the overridden scope. This also holds when the `registries.npm.auth` token is unset or invalid: the scoped token is not used as a fallback for that URL.
- A `registries.npm.auth` entry whose `type` is not `env`, or whose `variable` is empty, is ignored with a warning. It does not take precedence: a scoped token configured for the same registry URL is still sent.

### Authentication Type

Currently, only the `env` authentication type is supported:

| Type | Description |
|------|-------------|
| `env` | Read token from environment variable |

The token is sent as a Bearer token in the `Authorization` header for HTTPS requests only.

### Security Best Practices

1. **Never hardcode tokens** in configuration files
2. **Use environment variables** for all tokens
3. **HTTPS only** - authentication headers are only sent over HTTPS
4. **Least privilege** - use read-only tokens when possible
5. **Rotate tokens regularly** - regenerate tokens periodically
6. **Use secret managers** in CI/CD:

```bash
# AWS Secrets Manager
export COMPANY_NPM_TOKEN=$(aws secretsmanager get-secret-value \
  --secret-id npm/token --query SecretString --output text)

# HashiCorp Vault
export COMPANY_NPM_TOKEN=$(vault kv get -field=token secret/npm)

# GitHub Actions - use ${{ secrets.NPM_TOKEN }} in workflow
```

### Token Rotation

When rotating tokens:

1. Generate new token in registry
2. Update environment variable
3. Restart Zed to apply changes

```bash
export COMPANY_NPM_TOKEN="npm_new_token_here"
# Restart Zed or reload window
```

## Complete Configuration Example

Full configuration for an organization using multiple registries:

```json
{
  "lsp": {
    "depsy": {
      "initialization_options": {
        "registries": {
          "npm": {
            "url": "https://registry.npmjs.org",
            "scoped": {
              "acme": {
                "url": "https://npm.acme-corp.com",
                "auth": {
                  "type": "env",
                  "variable": "ACME_NPM_TOKEN"
                }
              },
              "acme-internal": {
                "url": "https://npm.acme-corp.com",
                "auth": {
                  "type": "env",
                  "variable": "ACME_NPM_TOKEN"
                }
              },
              "github": {
                "url": "https://npm.pkg.github.com",
                "auth": {
                  "type": "env",
                  "variable": "GITHUB_TOKEN"
                }
              }
            }
          }
        },
        "inlay_hints": {
          "enabled": true
        },
        "security": {
          "enabled": true
        }
      }
    }
  }
}
```

With environment:

```bash
export ACME_NPM_TOKEN="npm_xxxxxxxxxxxxx"
export GITHUB_TOKEN="ghp_xxxxxxxxxxxxx"
```

## Troubleshooting

### 401 Unauthorized

**Symptoms**: Package info not loading, error in logs

**Solutions**:
1. Verify environment variable is set: `echo $COMPANY_NPM_TOKEN`
2. Check token has read permissions on the registry
3. Ensure token hasn't expired
4. Verify the variable name in config matches exactly

### 404 Package Not Found

**Symptoms**: `? Unknown` hint for private packages

**Solutions**:
1. Verify package name and scope spelling
2. Check registry URL is correct
3. Ensure the package exists in the private registry
4. Verify scope is configured (without `@` prefix)

### Connection Timeout

**Symptoms**: Slow or failed package lookups

**Solutions**:
1. Check network connectivity to registry
2. Verify firewall allows HTTPS to registry URL
3. Check if VPN is required for internal registries
4. Verify registry URL is accessible in browser

### Configuration Not Applied

**Symptoms**: Still using public registry despite configuration

**Solutions**:
1. Verify JSON syntax is valid
2. Check settings path: `lsp.depsy.initialization_options.registries`
3. Restart Zed after configuration changes
4. Check for typos in scope names

### Debug Logging

Enable debug logging to troubleshoot registry issues:

```bash
RUST_LOG=debug zed --foreground
```

Look for log entries like:
```
[DEBUG] Querying registry: https://npm.company.com/@company/utils
[DEBUG] Using auth header: Bearer npm_... (redacted)
[DEBUG] Response status: 200 OK
```

## Future Enhancements

### PyPI Custom Registries (Planned)

```json
{
  "registries": {
    "pypi": {
      "url": "https://pypi.company.com/simple",
      "auth": {
        "type": "env",
        "variable": "PYPI_TOKEN"
      }
    }
  }
}
```

### Credential File Support (Planned)

Support for reading tokens from:
- `.npmrc` files

## References

- [npm Registry API](https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md)
- [npm Scoped Packages](https://docs.npmjs.com/cli/v6/using-npm/scope)
- [Verdaccio Documentation](https://verdaccio.org/docs/what-is-verdaccio)
- [Artifactory npm Registry](https://jfrog.com/help/r/jfrog-artifactory-documentation/npm-registry)
- [GitHub Packages npm Registry](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-npm-registry)
- [AWS CodeArtifact](https://docs.aws.amazon.com/codeartifact/latest/ug/npm-auth.html)

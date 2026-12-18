//! Read registry locations from the workspace .npmrc at LSP startup.
//! Authentication and environment expansion are deliberately separate.

use std::io;
use std::path::Path;

use tokio::io::AsyncReadExt;
use url::Url;

use crate::config::{NpmRegistryConfig, NpmRoute, ProjectNpmRegistries, ProjectNpmRoute};

const MAX_NPMRC_BYTES: u64 = 1024 * 1024;

// npm's INI parser treats ; and # as comments outside quotes unless escaped.
fn registry_value(value: &str) -> Option<String> {
    let value = value.trim();
    if let Some(quote @ ('"' | '\'')) = value.chars().next() {
        let (url, rest) = value[1..].split_once(quote)?;
        let rest = rest.trim_start();
        return (rest.is_empty() || rest.starts_with(['#', ';'])).then(|| url.to_owned());
    }

    let mut url = String::new();
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '#' | ';' => break,
            '\\' if chars.peek().is_some_and(|&next| matches!(next, '#' | ';')) => {
                url.extend(chars.next());
            }
            _ => url.push(c),
        }
    }
    Some(url.trim_end().to_owned())
}

fn registry_url(value: &str) -> Option<String> {
    let value = registry_value(value)?;
    if value.contains(['$', '\\']) || value.chars().any(char::is_whitespace) {
        return None;
    }
    // URL parsers can otherwise turn a missing authority into a host.
    let (_, authority) = value.split_once("://")?;
    if authority.starts_with('/') {
        return None;
    }
    let url = Url::parse(&value).ok()?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    Some(url.as_str().trim_end_matches('/').to_owned())
}

fn valid_scope(scope: &str) -> bool {
    !scope.is_empty()
        && scope
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&c))
}

fn parse_registries(text: &str) -> ProjectNpmRegistries {
    let mut result = ProjectNpmRegistries::default();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.starts_with(['#', ';']) {
            continue;
        }
        let (key, value) = line.split_once('=').unwrap_or((line, ""));
        let Some(key) = registry_value(key) else {
            // Recover only enough of an unterminated quoted key to recognize a
            // registry declaration. The value in that line is still unusable.
            let key = key.trim_start_matches(['\'', '"']);
            if key.eq_ignore_ascii_case("registry") {
                result.default = Some(ProjectNpmRoute::Blocked);
            } else if key.starts_with('@') && key.to_ascii_lowercase().contains(":registry") {
                result.block_unmapped_scopes = true;
            }
            continue;
        };
        let key = key.trim();
        let scope = if key.eq_ignore_ascii_case("registry") {
            None
        } else if let Some((name, option)) = key.strip_prefix('@').and_then(|k| k.split_once(':'))
            && option.trim().eq_ignore_ascii_case("registry")
        {
            Some(name.trim())
        } else {
            continue;
        };

        if let Some(scope) = scope
            && !valid_scope(scope)
        {
            if let Some((name, _)) = scope.split_once('/')
                && valid_scope(name)
            {
                tracing::warn!(scope = name, "Malformed .npmrc scope key");
                // A package-specific typo must not replace a real scope mapping.
                result
                    .scoped
                    .entry_ref(name)
                    .or_insert(ProjectNpmRoute::Blocked);
            } else {
                tracing::warn!("Cannot identify .npmrc scope. Blocking unmapped scoped packages");
                result.block_unmapped_scopes = true;
            }
            continue;
        }

        let route = registry_url(value).map_or_else(
            || {
                tracing::warn!(
                    registry = scope.unwrap_or("default"),
                    "Invalid .npmrc registry URL"
                );
                ProjectNpmRoute::Blocked
            },
            ProjectNpmRoute::Url,
        );
        match scope {
            Some(scope) => {
                result.scoped.insert(scope.to_owned(), route);
            }
            None => result.default = Some(route),
        }
    }
    result
}

async fn read_project_file(path: &Path) -> io::Result<Option<String>> {
    let meta = match tokio::fs::symlink_metadata(path).await {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if !meta.is_file() || meta.len() > MAX_NPMRC_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Bound the read even if the file grows after the metadata check.
    let mut text = String::new();
    let file = tokio::fs::File::open(path).await?;
    let size = file
        .take(MAX_NPMRC_BYTES + 1)
        .read_to_string(&mut text)
        .await?;
    if size as u64 > MAX_NPMRC_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(text))
}

/// Apply workspace registry URLs before constructing the npm client and cache keys.
/// Explicit LSP settings win independently for the default and each scope.
pub(crate) async fn apply_project(root: &Path, config: &mut NpmRegistryConfig) {
    config.project = match read_project_file(&root.join(".npmrc")).await {
        Ok(Some(content)) => parse_registries(&content),
        Ok(None) => ProjectNpmRegistries::default(),
        Err(_) => {
            tracing::warn!(
                "Cannot read project .npmrc as a regular UTF-8 file of at most 1 MiB. Blocking automatic npm lookups"
            );
            ProjectNpmRegistries::unavailable()
        }
    };
}

pub(crate) fn log_default_route(config: &NpmRegistryConfig) {
    match config.default_route() {
        NpmRoute::BuiltIn => tracing::info!("Using the built-in default npm registry"),
        NpmRoute::Explicit(_) => tracing::info!("Using the default npm registry from LSP settings"),
        NpmRoute::Project(url) => {
            tracing::info!(
                host = registry_host(url),
                "Using the default npm registry from project .npmrc"
            );
        }
        NpmRoute::Blocked => tracing::warn!("Default npm registry lookups are blocked"),
    }
}

/// Loggable line about the scoped routes of the project .npmrc.
///
/// Carries the registry host and port only. The URL path can identify a private repository.
#[derive(Debug, PartialEq, Eq)]
enum ScopedRouteLog<'a> {
    /// An explicit LSP setting overrides the project route.
    Settings {
        scope: &'a str,
        host: Option<String>,
    },
    Project {
        scope: &'a str,
        host: Option<String>,
    },
    Blocked {
        scope: &'a str,
    },
    /// Scopes without a registry mapping are blocked.
    UnmappedBlocked,
}

/// Host of a registry URL, with its port when the URL sets a non-default one.
pub(crate) fn registry_host(url: &str) -> Option<String> {
    let url = Url::parse(url).ok()?;
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

fn scoped_route_logs(config: &NpmRegistryConfig) -> Vec<ScopedRouteLog<'_>> {
    let mut scopes: Vec<&str> = config.project.scoped.keys().map(String::as_str).collect();
    scopes.sort_unstable();
    let mut logs: Vec<_> = scopes
        .into_iter()
        .filter_map(|scope| match config.scoped_route(scope)? {
            NpmRoute::Explicit(url) => Some(ScopedRouteLog::Settings {
                scope,
                host: registry_host(url),
            }),
            NpmRoute::Project(url) => Some(ScopedRouteLog::Project {
                scope,
                host: registry_host(url),
            }),
            NpmRoute::Blocked => Some(ScopedRouteLog::Blocked { scope }),
            NpmRoute::BuiltIn => None,
        })
        .collect();
    if config.project.block_unmapped_scopes {
        logs.push(ScopedRouteLog::UnmappedBlocked);
    }
    logs
}

/// Log the route of each scope from the project .npmrc, so that a missing
/// version of a scoped package can be traced to its registry.
pub(crate) fn log_scoped_routes(config: &NpmRegistryConfig) {
    for log in scoped_route_logs(config) {
        match log {
            ScopedRouteLog::Settings { scope, host } => {
                tracing::info!(scope, host, "Using a scoped npm registry from LSP settings");
            }
            ScopedRouteLog::Project { scope, host } => {
                tracing::info!(
                    scope,
                    host,
                    "Using a scoped npm registry from project .npmrc"
                );
            }
            ScopedRouteLog::Blocked { scope } => {
                tracing::warn!(scope, "npm registry lookups are blocked for the scope");
            }
            ScopedRouteLog::UnmappedBlocked => {
                tracing::warn!(
                    "npm registry lookups are blocked for scopes without a registry mapping"
                );
            }
        }
    }
}

#[cfg(test)]
fn parse_token_from_content(content: &str) -> Option<String> {
    for line in content.lines() {
        let line = line.trim();

        // Skip comments
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }

        // Look for _authToken patterns
        // Format: _authToken=TOKEN or //registry.example.com/:_authToken=TOKEN
        if let Some(token_part) = extract_auth_token(line) {
            return resolve_env_var(token_part);
        }
    }

    None
}

#[cfg(test)]
fn extract_auth_token(line: &str) -> Option<&str> {
    // Direct _authToken=...
    if let Some(token) = line.strip_prefix("_authToken=") {
        return Some(token.trim());
    }

    // Registry-specific: //registry.example.com/:_authToken=...
    if line.starts_with("//")
        && let Some(idx) = line.find(":_authToken=")
    {
        return Some(line[idx + 12..].trim());
    }

    None
}

#[cfg(test)]
fn resolve_env_var(value: &str) -> Option<String> {
    // Handle ${VAR} syntax
    if let Some(inner) = value.strip_prefix("${").and_then(|v| v.strip_suffix('}')) {
        return std::env::var(inner).ok();
    }

    // Handle $VAR syntax (without braces)
    if let Some(var_name) = value.strip_prefix('$')
        && !var_name.contains('{')
    {
        return std::env::var(var_name).ok();
    }

    // Return as-is if not an env var reference
    if !value.is_empty() {
        Some(value.to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    #[test]
    fn test_parse_direct_token() {
        let content = "_authToken=npm_abc123";
        assert_eq!(
            parse_token_from_content(content),
            Some("npm_abc123".to_string())
        );
    }

    #[test]
    fn test_parse_registry_scoped_token() {
        let content = "//npm.company.com/:_authToken=npm_xyz789";
        assert_eq!(
            parse_token_from_content(content),
            Some("npm_xyz789".to_string())
        );
    }

    #[test]
    #[serial]
    fn test_parse_env_var_token() {
        // SAFETY: serial_test ensures this test runs exclusively, preventing race conditions
        unsafe {
            std::env::set_var("TEST_NPM_TOKEN", "env_token_value");
        }
        let content = "_authToken=${TEST_NPM_TOKEN}";
        assert_eq!(
            parse_token_from_content(content),
            Some("env_token_value".to_string())
        );
        // SAFETY: serial_test ensures this test runs exclusively, preventing race conditions
        unsafe {
            std::env::remove_var("TEST_NPM_TOKEN");
        }
    }

    #[test]
    #[serial]
    fn test_parse_env_var_without_braces() {
        // SAFETY: serial_test ensures this test runs exclusively, preventing race conditions
        unsafe {
            std::env::set_var("TEST_NPM_TOKEN2", "env_value2");
        }
        let content = "_authToken=$TEST_NPM_TOKEN2";
        assert_eq!(
            parse_token_from_content(content),
            Some("env_value2".to_string())
        );
        // SAFETY: serial_test ensures this test runs exclusively, preventing race conditions
        unsafe {
            std::env::remove_var("TEST_NPM_TOKEN2");
        }
    }

    #[test]
    fn test_skip_comments() {
        let content = r#"
# This is a comment
; Another comment
_authToken=real_token
"#;
        assert_eq!(
            parse_token_from_content(content),
            Some("real_token".to_string())
        );
    }

    #[test]
    fn test_parse_registry_url() {
        let content = "registry=https://npm.company.com";
        assert_eq!(
            parse_registries(content).default,
            Some(ProjectNpmRoute::Url("https://npm.company.com".into()))
        );
    }

    #[test]
    fn test_parse_registry_with_other_config() {
        let content = r#"
# npm config
registry=https://private.registry.com
_authToken=secret
save-exact=true
"#;
        assert_eq!(
            parse_registries(content).default,
            Some(ProjectNpmRoute::Url("https://private.registry.com".into()))
        );
    }

    #[test]
    fn test_missing_token_returns_none() {
        let content = "registry=https://example.com";
        assert_eq!(parse_token_from_content(content), None);
    }

    #[test]
    fn test_missing_env_var_returns_none() {
        let content = "_authToken=${NONEXISTENT_VAR_12345}";
        assert_eq!(parse_token_from_content(content), None);
    }
}

#[cfg(test)]
mod registry_tests {
    use super::*;
    use crate::config::{AuthConfig, DEFAULT_NPM_REGISTRY_URL, NpmScopedConfig};

    fn npmrc(text: &str) -> NpmRegistryConfig {
        NpmRegistryConfig {
            project: parse_registries(text),
            ..Default::default()
        }
    }

    #[test]
    fn reads_quoted_and_mixed_case_project_keys_and_ignores_auth() {
        let npm = npmrc(concat!(
            "\u{feff}Registry=https://old.example/",
            r#"
; registry=https://ignored.example
'registry' = "https://packages.example/api/npm/all/" ; comment
"@tools:registry"=https://packages.example/api/npm/tools/
@tools:registry = https://tools.example/ # last wins
'@other:Registry'='https://other.example/npm/'
@acme~labs:registry=https://legacy.example/
_authToken=ignored
//tools.example/:_authToken=ignored
"#
        ));
        assert_eq!(
            npm.url_for("react"),
            NpmRoute::Project("https://packages.example/api/npm/all")
        );
        assert_eq!(
            npm.url_for("@tools/pkg"),
            NpmRoute::Project("https://tools.example")
        );
        assert_eq!(
            npm.url_for("@other/pkg"),
            NpmRoute::Project("https://other.example/npm")
        );
        assert_eq!(
            npm.url_for("@acme~labs/pkg"),
            NpmRoute::Project("https://legacy.example")
        );
        assert!(npm.scoped.is_empty());
        assert_eq!(
            npmrc("\u{feff}Registry=https://bom.example/").url_for("express"),
            NpmRoute::Project("https://bom.example")
        );
    }

    #[test]
    fn preserves_quoted_and_escaped_semicolons_and_strips_ini_comments() {
        for (value, expected) in [
            (
                r#""https://packages.example/api;channel=stable/npm/" ; comment"#,
                NpmRoute::Project("https://packages.example/api;channel=stable/npm"),
            ),
            (
                r"https://packages.example/api\;channel=stable/npm/ # comment",
                NpmRoute::Project("https://packages.example/api;channel=stable/npm"),
            ),
            (
                "https://packages.example/npm/;comment",
                NpmRoute::Project("https://packages.example/npm"),
            ),
            (
                r#""https://packages.example/npm/#fragment""#,
                NpmRoute::Blocked,
            ),
        ] {
            assert_eq!(
                npmrc(&format!("registry={value}")).url_for("react"),
                expected,
                "{value}"
            );
        }
    }

    #[test]
    fn malformed_scope_blocks_the_identified_scope_without_overwriting_valid_routes() {
        let invalid = "@acme~labs/package:registry=https://private.example/";
        let valid = "@acme~labs:registry=https://legacy.example/";
        let npm = npmrc(invalid);
        assert_eq!(npm.url_for("@acme~labs/another"), NpmRoute::Blocked);
        assert_eq!(npm.url_for("@acme/another"), NpmRoute::BuiltIn);
        for text in [format!("{valid}\n{invalid}"), format!("{invalid}\n{valid}")] {
            assert_eq!(
                npmrc(&text).url_for("@acme~labs/pkg"),
                NpmRoute::Project("https://legacy.example")
            );
        }
    }

    #[test]
    fn unknown_scope_blocks_only_unmapped_scoped_packages() {
        let invalid = "@${SCOPE}:registry=https://private.example/";
        let valid = "@tools:registry=https://tools.example/";
        for text in [format!("{valid}\n{invalid}"), format!("{invalid}\n{valid}")] {
            let mut npm = npmrc(&text);
            npm.scoped.insert(
                "@manual".into(),
                NpmScopedConfig {
                    url: "https://manual.example".into(),
                    auth: None,
                },
            );
            assert_eq!(npm.url_for("@unknown/pkg"), NpmRoute::Blocked);
            assert_eq!(
                npm.url_for("@tools/pkg"),
                NpmRoute::Project("https://tools.example")
            );
            assert_eq!(
                npm.url_for("@manual/pkg"),
                NpmRoute::Explicit("https://manual.example")
            );
            assert_eq!(npm.url_for("react"), NpmRoute::BuiltIn);
        }
    }

    #[test]
    fn malformed_private_urls_never_become_public_lookups() {
        for value in [
            "",
            "http://private.example",
            "https:private.example",
            "https:///private.example",
            "https://user:pass@example.org",
            "https://example.org/?token=test",
            "file:///tmp",
            "https://example.org/${TOKEN}",
            r#""https://a.example"#,
            r#""https://a.example" junk"#,
        ] {
            let npm = npmrc(&format!("registry={value}\n@private:registry={value}"));
            assert_eq!(npm.url_for("react"), NpmRoute::Blocked, "{value}");
            assert_eq!(npm.url_for("@private/pkg"), NpmRoute::Blocked, "{value}");
        }
        assert_eq!(npmrc("registry").url_for("react"), NpmRoute::Blocked);
    }

    #[test]
    fn scoped_route_logs_name_scope_kind_and_host_only() {
        let mut npm = npmrc(concat!(
            "@tools:registry=https://tools.example/api/npm/private/\n",
            "@ported:registry=https://tools.example:8443/api/npm/other/\n",
            "@broken:registry=http://insecure.example/\n",
            "@manual:registry=https://project.example/\n",
            "@opaque:registry=https://project.example/\n",
        ));
        for (scope, url) in [
            ("@manual", "https://manual.example/secret-path"),
            ("@opaque", "not a url"),
        ] {
            npm.scoped.insert(
                scope.into(),
                NpmScopedConfig {
                    url: url.into(),
                    auth: None,
                },
            );
        }
        let expected = [
            ScopedRouteLog::Blocked { scope: "broken" },
            ScopedRouteLog::Settings {
                scope: "manual",
                host: Some("manual.example".into()),
            },
            ScopedRouteLog::Settings {
                scope: "opaque",
                host: None,
            },
            ScopedRouteLog::Project {
                scope: "ported",
                host: Some("tools.example:8443".into()),
            },
            ScopedRouteLog::Project {
                scope: "tools",
                host: Some("tools.example".into()),
            },
        ];
        assert_eq!(scoped_route_logs(&npm), expected);
        assert!(scoped_route_logs(&NpmRegistryConfig::default()).is_empty());
    }

    #[test]
    fn scoped_route_logs_report_blocked_unmapped_scopes() {
        let mut npm = npmrc("@tools:registry=https://tools.example/\n");
        npm.project.block_unmapped_scopes = true;
        assert_eq!(
            scoped_route_logs(&npm),
            [
                ScopedRouteLog::Project {
                    scope: "tools",
                    host: Some("tools.example".into()),
                },
                ScopedRouteLog::UnmappedBlocked,
            ]
        );
    }

    #[tokio::test]
    async fn manual_registry_overrides_are_independent_and_projects_are_isolated() {
        let root = tempfile::tempdir().unwrap();
        let mut npm = NpmRegistryConfig::default();
        apply_project(root.path(), &mut npm).await;
        assert_eq!(npm.url_for("react"), NpmRoute::BuiltIn);
        std::fs::write(root.path().join(".npmrc"),
            "registry=https://project.example/\n@dev:registry=https://dev.example/\n@tools:registry=https://tools.example/",
        ).unwrap();
        npm.url = Some("https://manual.example".into());
        npm.scoped.insert(
            "@dev".into(),
            NpmScopedConfig {
                url: "https://manual-dev.example".into(),
                auth: Some(AuthConfig {
                    auth_type: "env".into(),
                    variable: "EXAMPLE_TOKEN".into(),
                }),
            },
        );
        npm.scoped.insert(
            "tools".into(),
            NpmScopedConfig {
                url: "  ".into(),
                auth: None,
            },
        );
        apply_project(root.path(), &mut npm).await;
        assert_eq!(
            npm.url_for("react"),
            NpmRoute::Explicit("https://manual.example")
        );
        assert_eq!(
            npm.url_for("@dev/lib"),
            NpmRoute::Explicit("https://manual-dev.example")
        );
        assert_eq!(
            npm.scoped["@dev"].auth.as_ref().unwrap().variable,
            "EXAMPLE_TOKEN"
        );
        assert_eq!(
            npm.url_for("@tools/lib"),
            NpmRoute::Project("https://tools.example")
        );
        let mut project = NpmRegistryConfig::default();
        apply_project(root.path(), &mut project).await;
        assert_eq!(
            project.url_for("@unmapped/lib"),
            NpmRoute::Project("https://project.example")
        );
        assert_eq!(
            project.url_for("@dev/lib"),
            NpmRoute::Project("https://dev.example")
        );
    }

    #[tokio::test]
    async fn invalid_project_file_blocks_automatic_lookups_but_preserves_manual_settings() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(".npmrc");
        for content in [vec![0xff], vec![b'x'; MAX_NPMRC_BYTES as usize + 1]] {
            std::fs::write(&path, content).unwrap();
            let mut npm = NpmRegistryConfig::default();
            npm.scoped.insert(
                "dev".into(),
                NpmScopedConfig {
                    url: "https://dev.example".into(),
                    auth: None,
                },
            );
            apply_project(root.path(), &mut npm).await;
            assert_eq!(npm.url_for("example"), NpmRoute::Blocked);
            assert_eq!(
                npm.url_for("@dev/lib"),
                NpmRoute::Explicit("https://dev.example")
            );
            npm.url = Some(DEFAULT_NPM_REGISTRY_URL.into());
            apply_project(root.path(), &mut npm).await;
            assert_eq!(
                npm.url_for("example"),
                NpmRoute::Explicit(DEFAULT_NPM_REGISTRY_URL)
            );
            assert_eq!(npm.url_for("@private/pkg"), NpmRoute::Blocked);
            assert_eq!(
                npm.url_for("@dev/lib"),
                NpmRoute::Explicit("https://dev.example")
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn does_not_follow_parent_files_or_symlinks() {
        let parent = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir_in(parent.path()).unwrap();
        let path = parent.path().join(".npmrc");
        std::fs::write(&path, "registry=https://parent.example/").unwrap();
        let mut npm = NpmRegistryConfig::default();
        apply_project(project.path(), &mut npm).await;
        assert_eq!(npm.url_for("react"), NpmRoute::BuiltIn);
        std::os::unix::fs::symlink(path, project.path().join(".npmrc")).unwrap();
        apply_project(project.path(), &mut npm).await;
        assert_eq!(npm.url_for("react"), NpmRoute::Blocked);
    }
}

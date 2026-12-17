//! Read registry locations from the workspace .npmrc at LSP startup.
//! Authentication and environment expansion are deliberately separate.

use std::io;
use std::path::Path;

use hashbrown::HashMap;
use tokio::io::AsyncReadExt;
use url::Url;

use crate::config::{NpmRegistryConfig, NpmScopedConfig};

const MAX_NPMRC_BYTES: u64 = 1024 * 1024;

/// Keep a broken private mapping distinct from an absent one. An empty URL
/// would cause NpmRegistry to fall back to the default (possibly public) host.
pub(crate) const BLOCKED: &str = "disabled:invalid-npmrc";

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

fn parse_registries(text: &str) -> (Option<String>, HashMap<String, NpmScopedConfig>) {
    let mut default = None;
    let mut scoped = HashMap::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.starts_with(['#', ';']) {
            continue;
        }
        let (key, value) = line.split_once('=').unwrap_or((line, ""));
        let key = key.trim();
        let scope = if key.eq_ignore_ascii_case("registry") {
            None
        } else if let Some((name, option)) = key.strip_prefix('@').and_then(|k| k.split_once(':'))
            && option.trim().eq_ignore_ascii_case("registry")
            && !name.trim().is_empty()
        {
            Some(name.trim())
        } else {
            continue;
        };
        if let Some(scope) = scope {
            let end = scope
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
                .unwrap_or(scope.len());
            if end != scope.len() {
                tracing::warn!("Invalid .npmrc registry scope. Skipping lookups for this mapping");
                if end > 0 {
                    scoped.insert(
                        scope[..end].to_owned(),
                        NpmScopedConfig {
                            url: BLOCKED.to_owned(),
                            auth: None,
                        },
                    );
                }
                continue;
            }
        }
        let url = registry_url(value).unwrap_or_else(|| {
            tracing::warn!("Unsupported .npmrc registry. Skipping lookups for this mapping");
            BLOCKED.to_owned()
        });
        if let Some(scope) = scope {
            scoped.insert(scope.to_owned(), NpmScopedConfig { url, auth: None });
        } else {
            default = Some(url);
        }
    }
    (default, scoped)
}

async fn read_project_file(path: &Path) -> io::Result<String> {
    let meta = tokio::fs::symlink_metadata(path).await?;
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
    Ok(text)
}

/// Apply workspace registry URLs before constructing the npm client and cache keys.
/// Explicit LSP settings win independently for the default and each scope.
pub(crate) async fn apply_project(root: &Path, config: &mut NpmRegistryConfig, explicit_url: bool) {
    let content = match read_project_file(&root.join(".npmrc")).await {
        Ok(content) => content,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return,
        Err(_) => {
            tracing::warn!(
                "Cannot read project .npmrc as a regular UTF-8 file of at most 1 MiB. Skipping automatic npm lookups"
            );
            if !explicit_url {
                config.url = BLOCKED.to_owned();
            }
            return;
        }
    };
    let (default, mut automatic) = parse_registries(&content);
    if !explicit_url && let Some(url) = default {
        config.url = url;
    }
    // Never redirect an explicitly configured authentication provider.
    for key in config.scoped.keys() {
        let key = key.trim();
        automatic.remove(key.strip_prefix('@').unwrap_or(key));
    }
    config.scoped.extend(automatic);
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
            parse_registries(content).0,
            Some("https://npm.company.com".to_string())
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
            parse_registries(content).0,
            Some("https://private.registry.com".to_string())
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

    #[test]
    fn reads_project_entries_and_ignores_auth() {
        let (default, scoped) = parse_registries(
            r#"
; registry=https://ignored.example
registry = https://old.example/
registry = "https://packages.example/api/npm/all/" ; comment
@tools:registry=https://packages.example/api/npm/tools/
@tools:registry = https://tools.example/ # last wins
@other:registry='https://other.example/npm/'
_authToken=ignored
//tools.example/:_authToken=ignored
"#,
        );
        assert_eq!(
            default.as_deref(),
            Some("https://packages.example/api/npm/all")
        );
        assert_eq!(scoped.len(), 2);
        assert_eq!(scoped["tools"].url, "https://tools.example");
        assert_eq!(scoped["other"].url, "https://other.example/npm");
        assert!(scoped["tools"].auth.is_none());
    }

    #[test]
    fn preserves_quoted_and_escaped_semicolons_and_strips_ini_comments() {
        for (value, expected) in [
            (
                r#""https://packages.example/api;channel=stable/npm/" ; comment"#,
                "https://packages.example/api;channel=stable/npm",
            ),
            (
                r"https://packages.example/api\;channel=stable/npm/ # comment",
                "https://packages.example/api;channel=stable/npm",
            ),
            (
                "https://packages.example/npm/;comment",
                "https://packages.example/npm",
            ),
            (r#""https://packages.example/npm/#fragment""#, BLOCKED),
        ] {
            let (default, _) = parse_registries(&format!("registry={value}"));
            assert_eq!(default.as_deref(), Some(expected), "{value}");
        }
    }

    #[tokio::test]
    async fn malformed_scope_blocks_its_package_lookups_without_affecting_other_scopes() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join(".npmrc"),
            "@private/pkg:registry=https://private.example/\n@other-team:registry=https://other.example/",
        ).unwrap();
        let mut npm = NpmRegistryConfig::default();
        apply_project(root.path(), &mut npm, false).await;
        assert_eq!(npm.url_for("@private/pkg"), BLOCKED);
        assert_eq!(npm.url_for("@private/other"), BLOCKED);
        assert_eq!(npm.url_for("@other-team/pkg"), "https://other.example");
        assert_eq!(
            npm.url_for("react"),
            crate::config::DEFAULT_NPM_REGISTRY_URL
        );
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
        ] {
            let (default, scoped) =
                parse_registries(&format!("registry={value}\n@private:registry={value}"));
            assert_eq!(default.as_deref(), Some(BLOCKED));
            assert_eq!(scoped["private"].url, BLOCKED);
        }
    }

    #[tokio::test]
    async fn manual_registry_overrides_are_independent_and_projects_are_isolated() {
        let root = tempfile::tempdir().unwrap();
        let mut npm = NpmRegistryConfig::default();
        apply_project(root.path(), &mut npm, false).await;
        assert_eq!(npm.url, crate::config::DEFAULT_NPM_REGISTRY_URL);
        std::fs::write(
            root.path().join(".npmrc"),
            "registry=https://project.example/\n@dev:registry=https://dev.example/\n@tools:registry=https://tools.example/",
        ).unwrap();
        npm.url = "https://manual.example".into();
        npm.scoped.insert(
            "@dev".into(),
            NpmScopedConfig {
                url: "https://manual-dev.example".into(),
                auth: Some(crate::config::AuthConfig {
                    auth_type: "env".into(),
                    variable: "EXAMPLE_TOKEN".into(),
                }),
            },
        );
        apply_project(root.path(), &mut npm, true).await;
        assert_eq!(npm.url_for("react"), "https://manual.example");
        assert_eq!(npm.url_for("@dev/lib"), "https://manual-dev.example");
        assert_eq!(
            npm.scoped["@dev"].auth.as_ref().unwrap().variable,
            "EXAMPLE_TOKEN"
        );
        assert_eq!(npm.url_for("@tools/lib"), "https://tools.example");
        let mut project = NpmRegistryConfig::default();
        apply_project(root.path(), &mut project, false).await;
        assert_eq!(project.url_for("@unmapped/lib"), "https://project.example");
        assert_eq!(project.url_for("@dev/lib"), "https://dev.example");
    }

    #[tokio::test]
    async fn invalid_project_file_blocks_automatic_lookups_but_preserves_manual_settings() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(".npmrc");
        for content in [vec![0xff], vec![b'x'; MAX_NPMRC_BYTES as usize + 1]] {
            std::fs::write(&path, content).unwrap();
            let mut npm = NpmRegistryConfig::default();
            apply_project(root.path(), &mut npm, false).await;
            assert_eq!(npm.url_for("example"), BLOCKED);
            npm.url = "https://manual.example".into();
            apply_project(root.path(), &mut npm, true).await;
            assert_eq!(npm.url_for("example"), "https://manual.example");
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
        apply_project(project.path(), &mut npm, false).await;
        assert_eq!(npm.url, crate::config::DEFAULT_NPM_REGISTRY_URL);
        std::os::unix::fs::symlink(path, project.path().join(".npmrc")).unwrap();
        apply_project(project.path(), &mut npm, false).await;
        assert_eq!(npm.url, BLOCKED);
    }
}

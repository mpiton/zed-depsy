# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Bumped `quick-xml` from 0.42 to 0.43 and `rusqlite` from 0.43 to 0.44, and
  refreshed the language server, extension and fuzz lockfiles.
  `scheduled-thread-pool` stays at 0.2.7 in the language server lockfile: 0.2.8
  pulls in `parking_lot` 0.13, which needs Rust 1.95 while the crate declares
  1.94.
- The versions of crates.io packages come from the sparse index at
  `https://index.crates.io`, which has no rate limit, so a large `Cargo.toml` no
  longer waits one second per dependency. Descriptions, links and licenses still
  come from the crates.io API, one request per second, and show up once loaded.
  A crate written with `-` for `_`, or the reverse, also needs one API request to
  find its published name.
  Behind a firewall, allow `https://index.crates.io` as well as
  `https://crates.io`.

### Fixed

- crates.io lookups no longer read versions from the API, which stops returning
  them on 2027-02-01. Every lookup would have failed from that day (#480).
- Completions for a crate of an alternative Cargo registry list the highest
  version first, instead of giving the oldest one the `[Latest]` label.
- Completions for a crates.io package no longer give the `[Latest]` label to a
  backport published after the highest version.

### Security

- Updated `serde_json` from 1.0.154 to 1.0.157 in the extension and fuzz
  lockfiles to fix RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659.
- Replaced `chrono`, which is unmaintained (RUSTSEC-2026-0543), with `jiff` in
  the language server. Release dates already in the cache stay readable. Reports
  still print the local date, or the UTC date when the system's time zone cannot
  be found (#482).

## [2.3.0] - 2026-12-18

### Added

- Set `lsp.depsy.initialization_options.diagnostics.inline` to `full` (default)
  for standard warnings, `compact` for short warnings without repeated hint
  markers, or `off` to hide the inline warning text. The display modes preserve
  hover details and Project Diagnostics. To show inline diagnostics, enable
  `diagnostics.inline.enabled` in Zed.

- The language server reads default and scoped npm registry URLs from the
  workspace root `.npmrc` at startup. Use literal HTTPS URLs and a regular UTF-8
  file of at most 1 MiB. Invalid mappings skip lookups for the affected packages.
  Depsy skips lookups that could depend on an unreadable project file. Non-blank
  explicit registry URLs take precedence. Tokens configured for an explicit
  scoped registry apply only to requests using that registry URL. Depsy ignores
  `.npmrc` authentication entries and environment substitutions. Restart the
  language server after editing the file.

- Set `registries.npm.auth` to authenticate the default npm registry with a
  token read from an environment variable. It requires a non-blank HTTPS
  `registries.npm.url`: Depsy sends no token to a default registry chosen only
  by the project `.npmrc`. When a scoped entry configures a token for the same
  registry URL, `registries.npm.auth` takes precedence and a warning names the
  overridden scope. This also holds when its variable is unset or blank, or its
  token is not a valid header value: Depsy then sends no token to that URL.

- Set `inlay_hints.show_version_breakdown` to `true` to show clickable latest,
  major, minor and patch targets for npm `package.json`. The option defaults to
  `false`. Each click updates the selected dependency declaration.

### Changed

- Version hints now request right padding to separate them from trailing punctuation.

- Invalid LSP initialization options now pause npm lookups until the settings
  are corrected. This prevents a discarded private registry setting from
  sending package names to npmjs.org.

- The warning for invalid LSP initialization options now names the offending
  option, for example `registries.npm.scoped.tools.url`. It never includes the
  option value.

- The language server log now lists the registry of each npm scope read from
  the project `.npmrc`: the scope, whether the route comes from the project or
  from LSP settings, and the registry host with its port when the URL sets
  a non-default one. It also reports blocked scopes and blocked lookups for scopes without a mapping.

### Documentation

- The debounce section of `docs/architecture.md` no longer mentions a content
  equality check. Tests now cover two checks of the clickable npm update: the
  document version and the dependency line
  ([#460](https://github.com/mpiton/zed-depsy/issues/460)).

### Fixed

- With `diagnostics.inline` set to `off` or `compact`, a package on its latest
  version keeps its ` ✓` hint when its deprecation is hidden by
  `deprecated.allow` or `deprecated.show_in_hints: false`. The same applies
  in `full` with `security.show_in_hints: false` when the hidden deprecation
  is an unmaintained advisory. The hint was missing before
  ([#459](https://github.com/mpiton/zed-depsy/issues/459)).

- Setting `security.show_in_hints` to `false` hides vulnerability counts in
  version hints. Setting `security.show_diagnostics` to `false` suppresses
  direct and transitive vulnerability diagnostics. Both options apply in all
  inline modes.

- A blank token variable of an npm scoped registry no longer sends an empty
  `Authorization: Bearer` header. Depsy logs a warning and sends no token, as
  for an unset variable. A scoped token that is not a valid HTTP header value
  now logs a warning too.

- Two npm scoped registries that share a URL and configure different tokens
  no longer send a token that changes from one server start to the next
  ([#463](https://github.com/mpiton/zed-depsy/issues/463)). The token of the
  first scope in ascending byte-wise order of the scope name as written in the
  settings is sent, among the entries with a usable token, and a warning names
  the overridden scope. A scoped entry shadowed by another spelling of the same
  scope (`team` next to `@team`) with a different URL no longer provides a
  token.

- npm packages no longer show `? Unknown` when the registry returns a value
  that is not a string in the package `time` metadata, such as
  `"unpublished": null` from JFrog Artifactory
  ([#455](https://github.com/mpiton/zed-depsy/pull/455)). Such values are
  skipped, and the other release dates are kept.

### Security

- Bumped `serde_json` from 1.0.154 to 1.0.157 in the language server lockfile
  to fix RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659.

## [2.2.1] - 2026-11-29

### Changed

- A Cargo dependency declared with `path` or `git` is now treated as local
  ([#441](https://github.com/mpiton/zed-depsy/issues/441)). It gets the
  `→ Local` hint and hover, and is no longer looked up on crates.io or sent to
  OSV.dev, so an unpublished crate such as
  `my-crate = { version = "*", path = "../my-crate" }` no longer logs
  `Failed to fetch version info ... 404 Not Found` and does not need an
  `ignore` entry. A dependency with only `path` or `git` used to get no hint at
  all. A `path` or `git` dependency that also sets `version` no longer shows the
  crates.io version, and gets no update action, version completion or crates.io
  link. `depsy-lsp scan` leaves these crates out of its OSV.dev queries too.
  Vulnerable crates that such a dependency pulls in through `Cargo.lock` are
  still reported on its line.
- Bumped `rusqlite` from 0.42 to 0.43 and refreshed the language server,
  extension and fuzz lockfiles. `scheduled-thread-pool` stays at 0.2.7 in the
  language server lockfile: 0.2.8 pulls in `parking_lot` 0.13, which needs
  Rust 1.95 while the crate declares 1.94.

### Fixed

- Setting `inlay_hints.show_up_to_date` to `false` now hides the `✓` inlay hint
  for up-to-date dependencies
  ([#444](https://github.com/mpiton/zed-depsy/issues/444)). Up-to-date packages
  that still require attention (yanked, deprecated, or vulnerable) keep their
  inlay hints.
- Packages listed in `ignore` are no longer looked up on their registry when a
  manifest is opened or edited, or when one is hovered
  ([#439](https://github.com/mpiton/zed-depsy/issues/439)). A private crate
  such as `my-private-crate = { version = "*", path = "../my-private-crate" }`
  no longer logs `Failed to fetch version info ... 404 Not Found` once it is
  ignored. The hover of an ignored package says it is ignored, without the
  registry data that was cached before it was ignored, and keeps the OSV
  advisories reported for it.
- The vulnerability report reads the OSV results of every dependency instead
  of requiring registry data, so it keeps listing the advisories of ignored
  packages, and of packages whose registry lookup failed.

### Security

- Updated `url` from 2.5.8 to 2.5.9 (and `form_urlencoded` from 1.2.2 to 1.2.3)
  in the `depsy-lsp`, `depsy-zed`, and `depsy-lsp/fuzz` lockfiles to fix
  RUSTSEC-2026-0592 (stack overflow in `Url::origin()` on nested `blob:` URLs).

## [2.2.0] - 2026-11-12

### Added

- New `deprecated` settings section to quiet deprecation warnings
  ([#431](https://github.com/mpiton/zed-depsy/issues/431)).
  `show_in_hints` and `show_diagnostics` turn the marker off per surface, and
  `allow` takes package names or globs whose deprecation is hidden in inlay
  hints and diagnostics while version and vulnerability checks keep running.
  Hiding a deprecation also drops the RustSec "unmaintained" advisory behind
  it, for direct and transitive packages.

### Fixed

- Hovering a local dependency in `package.json` (`workspace:`, `file:`,
  `link:`, a relative path or a git URL) no longer asks the registry and no
  longer shows "Could not fetch package information."
  ([#434](https://github.com/mpiton/zed-depsy/issues/434)). The hover now says
  the dependency is local, and still lists the transitive vulnerabilities the
  lockfile attributes to it. `npm:` specs (an alias, or a tag or range of the
  package itself such as `npm:latest`) are still looked up.
- An `npm:` tag or range of the declared package (`"lodash": "npm:latest"`,
  `"lodash": "npm:^1.0.0"`) is no longer treated as a local dependency. The
  inlay hint and the diagnostics now compare it against the registry like the
  hover does, and the background refresh keeps its data current. A real alias
  (`npm:other@1`) keeps its `→ Local` hint unless OSV reports a finding on it.
- A dependency pinned to the `latest` tag (`"lodash": "latest"`,
  `"lodash": "npm:latest"`) no longer shows an update to the version it
  already follows when no lockfile resolves it.
- An npm alias of the declared package (`"lodash": "npm:lodash@^4.0.0"`) is
  compared by its range, so it no longer shows an update to the version it
  already accepts when no lockfile resolves it. Its inlay hint now shows the
  registry status instead of `→ Local`, in line with its diagnostic.
- Vulnerabilities are looked up for an `npm:` version or range of the declared
  package (`"lodash": "npm:4.17.20"`) when no lockfile resolves it. OSV was
  sent the spec with its `npm:` prefix and matched nothing.
- The "Update to" quick-fix is offered for `npm:` ranges of the declared
  package and keeps the prefix (`npm:^1.0.0` becomes `npm:^2.0.0`,
  `npm:lodash@^3.0.0` becomes `npm:lodash@^4.0.0`).
- A dependency that accepts any version (`"lodash": "*"`, `"lodash": "npm:*"`,
  `"lodash": "npm:lodash"`) no longer shows an update when no lockfile
  resolves it.
- A RustSec advisory now counts as "unmaintained" only when its
  `informational` field says so. A real vulnerability whose summary mentions
  "deprecated" or "maintained" no longer marks the package deprecated, and
  `deprecated.allow` cannot hide it.

### Changed

- Bumped `rusqlite` from 0.41 to 0.42 and `toml` from 1.1.8 to 1.2.1, and
  refreshed the language server, extension and fuzz lockfiles.
  `scheduled-thread-pool` stays at 0.2.7 in the language server lockfile:
  0.2.8 pulls in `parking_lot` 0.13, which needs Rust 1.95 while the crate
  declares 1.94.

### Security

- Bumped `rustix` from 1.1.5 to 1.1.6 in the language server lockfile to clear
  RUSTSEC-2026-0486 (unsound `xattr` calls with a zero-length buffer). It is
  only reached through the dev dependency `tempfile`.

## [2.1.2] - 2026-11-03

### Security

- Bumped `rustls` from 0.23.45 to 0.23.46 in the language server lockfile
  to fix RUSTSEC-2026-0346, RUSTSEC-2026-0347, RUSTSEC-2026-0348 and
  RUSTSEC-2026-0349.
- Bumped `rustls-webpki` from 0.103.15 to 0.103.16 and `webpki-root-certs`
  from 1.0.9 to 1.0.11 in the language server lockfile to fix
  RUSTSEC-2026-0382 and RUSTSEC-2026-0383 (distrusted intermediates could
  pass certificate verification).
- Bumped `tokio` from 1.53.2 to 1.54.1 to clear the RUSTSEC-2026-0386
  unsoundness warning.
- Applied the same `rustls`, `rustls-webpki` and `webpki-root-certs` bumps to
  the fuzz crate lockfile, which still carried the six advisories above.
- npm and Maven data fetched from a custom registry no longer lands under the
  key of the public registry in the user-wide `cache.db`. A `.zed/settings.json`
  setting `registries.npm.url`, a scoped npm registry or `registries.maven.url`
  could otherwise feed versions to every other project using the same package.
  Each non-default registry URL now has its own rows; default registries keep
  their existing rows. Rows written before this change stay under the public
  key until they expire.
- Alternative Cargo registries are now cached by a digest of their `index_url`
  instead of by registry name, so two projects giving the same name to different
  registries no longer read each other's rows in `cache.db`. A registry name the
  project does not configure is fetched from crates.io and now uses the crates.io
  key, where it used to write public data under the name a private registry may
  use. A registry declared with an empty `index_url` is ignored and its crates are
  not looked up, so their names never reach crates.io. Old
  `crates:{registry}:{name}` rows are no longer read and are removed by the usual
  expiry cleanup.

### Fixed

- Yarn 2+ (Berry) lockfiles are now read correctly. Before, every package got
  an empty locked version, so all dependencies in a `package.json` were reported
  as out of date ([#424](https://github.com/mpiton/zed-depsy/issues/424)). The
  dependency graph also holds clean package names now, so the scanner walks
  transitive dependencies of Berry projects. Aliased packages and the edges to
  them use the real name, in Yarn Classic too, and `workspace:`, `portal:`,
  `link:`, `file:` and `exec:` entries stay out. Berry entries with a key over
  1024 characters, written as `? key`, no longer overwrite the package before
  them.
- When an npm lockfile holds several versions of a package, a dependency now
  resolves to the version the lockfile records for its declared range, read from
  the keys of `yarn.lock` and the specifiers of `pnpm-lock.yaml`, instead of the
  first entry in the file, which could raise a false update hint. A newer version
  locked for another dependent is no longer picked, and `1.2`, `>=1 <2` and `||`
  ranges follow the lockfile like any other range. When several versions are
  locked and none is recorded for the range, as in a stale lockfile, no version
  is chosen. A `catalog:` dependency uses the range from its pnpm catalog. The
  `scan` command uses the same selection.
- A dependency declared as an npm alias, such as `"foo": "npm:bar@^1.0.0"`, is now
  checked for vulnerabilities under the real package, `bar`. Before, OSV was asked
  about the unrelated `foo` package, which could report its advisories and miss
  those of `bar`. The finding is still listed under `foo`, the name in the
  manifest, and diagnostics, inlay hints and hover now show it in the editor. The
  registry data of the unrelated `foo` is no longer shown on an alias. With
  `yarn.lock` and `pnpm-lock.yaml`, the transitive dependencies of `bar` are
  scanned too. `npm:^1.0.0`, with a range only, and the `npm:latest` tag keep
  meaning `foo`.
- A pnpm `catalog:` entry holding an npm alias, such as `foo: npm:bar@^1.0.0` in
  `pnpm-workspace.yaml`, is now checked under the real package, `bar`, in `scan`
  and in the editor, with or without a lockfile. A catalog entry declaring a local
  source such as `workspace:*` or `github:` now counts as local too, so the
  `catalog:` reference to it gets the local hint and is no longer looked up in the
  registry under its own name.
- An npm range locked at several versions, such as by two pnpm importers or two
  Yarn entries, now counts as unresolved instead of taking the first or last one;
  an exact pin still uses its matching candidate when present.
  A package locked several times at one version, as with pnpm peer variants or a
  Yarn `patch:` entry, resolves to that version.
- A `pnpm-lock.yaml` holding pnpm's own environment document is now read from its
  main document, so the pnpm tool package is no longer counted as a dependency.
- `scan` now finds transitive dependencies in a pnpm v9 `pnpm-lock.yaml`, which
  records edges under `snapshots:`. Before, only `packages:` was read, so a v9
  project reported advisories for its direct dependencies alone. Keys that differ
  only by peer suffix merge into one package, in v6 lockfiles too, and an alias
  edge such as `foo: bar@1.2.0` follows `bar`. `optionalDependencies` count as
  edges, as they do for Yarn.
- OSV queries no longer carry a version that is a local path, URL or protocol
  source, such as `file:packages/x` or a tarball URL holding a token. A direct
  dependency on such a source used to be sent as is. Those packages get no
  advisory. With `pnpm-lock.yaml`, their own dependencies are still scanned.
- `scan` and the editor now split OSV requests at OSV's limit of 1000 queries per
  batch, so a project with more packages no longer loses all its results.
- A manifest parse that finishes after a newer parse has started no longer
  overwrites the newer parse or its transitive vulnerability findings.
  Before, a slow registry fetch could keep the hints and diagnostics of
  dependencies an edit had removed until the next edit
  ([#412](https://github.com/mpiton/zed-depsy/pull/412)).
- Closing a manifest while its dependencies are still being fetched no
  longer lets that fetch put the document back into the server state.
- `cache.ttl_secs` now takes effect. It was parsed and then ignored, so
  version cache entries always lasted 1 hour. Values are clamped to the range
  from 60 seconds to 10 years. An entry already cached lasts for the shorter
  of the TTL it was written with and the current one.
- A dependency whose registry fetch failed no longer stays `? Unknown` until
  the manifest is closed and reopened. The language server retries every
  failed fetch in the background: network errors, timeouts and rate limits,
  and also packages the registry reports as missing, since a package that was
  just published or a private registry that was just configured can answer
  later. Refresh checks run every 10 seconds while a manifest that uses the
  package is open; repeated failures back off from 10 seconds up to 30 minutes
- Hints and diagnostics no longer turn `? Unknown` an hour after a manifest
  was opened. Registry data past its cache lifetime (`cache.ttl_secs`, 1 hour
  by default) is still shown, for up to 7 days, while the language server
  fetches it again. Update code actions still need data within that lifetime
- Vulnerabilities no longer disappear from a manifest left open past the
  6-hour lifetime of their OSV result. The language server queries OSV again
  in the background, and a failed query is retried with the same backoff
- A registry response that arrives after a newer one for the same package, from
  this window or another, no longer replaces the newer data in the cache

### Changed

- The registry data fetched for a manifest is written to the disk cache in one
  SQLite transaction instead of one per package
- Bumped `rusqlite` from 0.40 to 0.41, `aws-lc-rs` from 1.18.2 to 1.19.0 and the
  dev-only `codspeed-criterion-compat` from 5 to 6

## [2.1.1] - 2026-10-05

### Added

- `pnpm-workspace.yaml` is now a supported file: opening it shows inlay hints,
  diagnostics, vulnerability checks, hover, document links and update code
  actions on the entries of the default `catalog` and of named `catalogs`.
  `depsy-lsp scan --file pnpm-workspace.yaml` scans the catalog entries too.

### Fixed

- A package declared at two versions (in two manifests, or in two pnpm named
  catalogs) now shows the vulnerabilities and deprecation status of each
  version. OSV results were stored per package name, so the last version
  checked overwrote the other one
  ([#408](https://github.com/mpiton/zed-depsy/issues/408)).
- Vulnerability diagnostics are published again once the background OSV
  check finishes. Before, vulnerabilities reached the Problems panel only
  after the next edit, and transitive vulnerabilities never did.
- Transitive vulnerabilities already in the cache stay attributed when the
  OSV query fails. Before, a failed query cleared them from the document
  until the next successful check.
- An OSV result no longer clears a deprecation reported by the registry.
- Advisories that older releases stored in the version cache are no longer
  shown. Only the OSV check run by the current server counts.

### Security

- `rustls` 0.23.45 fixes RUSTSEC-2026-0285 (TLS 1.3 handshake messages
  accepted across encryption level boundaries), pulled in through `reqwest`.
  Lockfiles of `depsy-lsp`, `depsy-zed` and the fuzz crate are refreshed with
  semver-compatible updates, including `tokio` 1.53.2 and `clap` 4.6.7.

## [2.1.0] - 2026-09-13

### Changed

- The Zed extension installs the language-server release matching its own
  version, by direct download URL. Once the binary is on disk no network
  request is made at start-up, and `api.github.com` is no longer contacted at
  all. Older downloaded releases are removed after a verified download.
- CI runs the `depsy-zed` tests and clippy, and the release workflow rejects a
  tag that differs from the `depsy-zed/Cargo.toml` version.
- Rust dependencies refreshed: `dirs` 7, `reqwest` 0.13.5, `toml` 1.1.6 and
  `codspeed-criterion-compat` 5 for the benchmarks, plus lockfile refreshes in
  `depsy-lsp`, `depsy-zed` and the fuzz crate. `dirs` 7 only changes
  `preference_dir` on Windows, which Depsy does not use, so the cache location
  is unchanged.

### Fixed

- The language server starts without access to GitHub when an earlier release
  was already downloaded: the extension falls back to the newest one on disk
  and prints a line on stderr saying so. `lsp.depsy.binary.path` is now
  documented for offline installations.
  ([#400](https://github.com/mpiton/zed-depsy/issues/400))
- A download is verified in a staging directory and only moved into place
  once its checksum matches the published one. A download whose checksum file
  is missing or does not match is deleted instead of being started as is at
  the next launch, and a mismatch is reported by Zed instead of silently
  starting an older release.

## [2.0.2] - 2026-08-30

### Changed

- Rust dependencies refreshed: `tokio` 1.53.1, `clap` 4.6.6, `serde` 1.0.229,
  `serde_json` 1.0.151, `anyhow` 1.0.104, `futures` 0.3.34, `quick-xml` 0.42,
  `serial_test` 4, plus lockfile bumps for `toml`, `rusqlite` and `async-trait`.
  `quick-xml` 0.42 decodes at the reader level, so the Maven, Maven Central and
  NuGet XML parsers now work on `&str` instead of `&[u8]`; parsing behaviour and
  reported spans are unchanged.
- CI: `actions/setup-node` v7 and `CodSpeedHQ/action` v5.

### Fixed

- Cargo target-specific sections (`[target.'cfg(unix)'.dependencies]`,
  `[target.<triple>.dev-dependencies]`, and their `build-dependencies`
  variants) are now parsed, so their crates get versions, diagnostics, and
  update actions like any other dependency.
  ([#396](https://github.com/mpiton/zed-depsy/issues/396))
- The vulnerability report no longer counts a crate twice when it is declared in
  several sections at once — a common cross-platform pattern is to list the same
  crate under `[dependencies]` and one or more `[target.<cfg>.dependencies]`
  tables, which used to inflate the critical/high totals.
- Maven XML values containing an entity reference are no longer truncated.
  quick-xml reports `&amp;` as its own event between two text events, and the
  Maven parsers kept a single fragment instead of joining them, so
  `<description>Fast &amp; small</description>` surfaced as `small` in hover.
  Element text is now assembled across fragments in the pom parser,
  `maven-metadata.xml` and the pom metadata used for hover, and the reported
  spans cover the whole value. Numeric character references (`&#45;`) resolve as
  well; an entity that cannot be resolved is kept as written rather than dropped
  in free text such as `<description>` and `<url>`
  ([#394](https://github.com/mpiton/zed-depsy/issues/394))
- A `<![CDATA[...]]>` section inside a pom value is part of that value again,
  in the pom parser, `maven-metadata.xml` and the pom metadata used for hover.
  It was dropped and only the surrounding text survived.
- An `<exclusions>` block no longer renames the dependency that declares it.
  `<exclusion>` repeats `<groupId>` and `<artifactId>` for the artifact being
  excluded, and the parser committed those over the dependency's own
  coordinates, so hover, diagnostics and the update quick-fix all pointed at the
  excluded artifact. Only direct children of `<dependency>` are read now.
- A `<dependency>` whose `groupId`, `artifactId` or `version` the parser cannot
  read as written is skipped rather than reported under a value it made up. This
  covers a DTD-declared entity (`<version>&ver;</version>`, which would have
  been queried against Maven Central verbatim), a value interrupted by a comment
  (`<version>1.<!-- why -->7.30</version>`, which has no contiguous range for
  the update quick-fix to overwrite), a value written across two lines, and a
  `<version>` holding only whitespace. A comment placed *after* the value, as in
  `<version>1.7.30<!-- pinned --></version>`, is unaffected.
- A `<properties>` entry holding an entity the parser cannot resolve is dropped
  instead of being substituted into a coordinate. `<ver>&custom;</ver>` paired
  with `<version>${ver}</version>` reported the dependency at version
  `&custom;`, which was then queried against Maven Central; `${ver}` now stays
  unsubstituted, the same as a property that was never declared.
- A version in `maven-metadata.xml` holding an entity the parser cannot resolve
  is dropped instead of being interpolated into the pom URL. `<release>` and
  each `<version>` end up in `{base}/{group}/{artifact}/{v}/{artifact}-{v}.pom`,
  so the literal `&name;` became a request and was reported as the latest
  version.
- A `<dependency>` whose `<artifactId>` has no range on a single line is skipped
  rather than reported with a name span on line 0, which is where hover, the
  document link and the diagnostic were anchored. Applies to an artifactId
  written across two lines or interrupted by a comment, matching the rule
  already in place for `<version>`.
- A `Cargo.lock` holding several versions of the same crate no longer resolves
  to whichever entry appears first: the entry is matched against the
  requirement declared in `Cargo.toml`, so `serde = "~1.1"` no longer reports
  `1.2.0` as installed. The root package's own pin is validated the same way.
  Lockfile order is preserved among compatible entries, pre-release pins are
  kept, and anything `semver` cannot parse keeps the previous behaviour
  ([#392](https://github.com/mpiton/zed-depsy/pull/392))

## [2.0.1] - 2026-08-28

### Changed

- The Zed extension id is `depsy-lsp` instead of `depsy`: Zed's
  [publishing prerequisites](https://zed.dev/docs/extensions/publishing/prerequisites)
  require language-server-only extensions to carry an `-lsp` or
  `-language-server` suffix. The extension name stays "Depsy" and the
  settings key stays `lsp.depsy`.

## [2.0.0] - 2026-08-28

### Changed

- **Breaking:** the extension is renamed from Dependi to Depsy at the request
  of the Dependi (dependi.io) maintainers
  ([#377](https://github.com/mpiton/zed-dependi/issues/377)). The Zed extension
  id is now `depsy`, the language server binary is `depsy-lsp`, the settings
  key is `lsp.depsy`, and the cache lives in `~/.cache/depsy`. Existing users
  must install `depsy` and uninstall `dependi`. `lsp.dependi.initialization_options`
  is still read as a fallback so existing configuration keeps working.
- The "ignore this package" code action copies any entries from
  `lsp.dependi.initialization_options.ignore` into the new `lsp.depsy` list.
  Zed replaces arrays when it merges the two keys, so without this the first
  new ignore would drop every package ignored under the old key.

### Fixed

- CI: aarch64 Linux release builds with Rust 1.98 (cargo-zigbuild 0.23.2, rust-cross/cargo-zigbuild#452).

### Security

- Bump `h2` to 0.4.19 (RUSTSEC-2026-0258, unbounded empty HTTP/2 DATA frames).

## [1.10.0] - 2026-07-11

### Added

- Direct LSP support for `Directory.Build.props` and
  `Directory.Packages.props`, including concrete `PackageVersion` and
  `GlobalPackageReference` declarations with the existing NuGet version,
  security, and update features.
  ([#352](https://github.com/mpiton/zed-dependi/issues/352))

### Changed

- Removed generated coverage artifacts, duplicate registry guides, redundant
  documentation fixtures, and unused direct dependencies. The Tokio feature
  guard now checks the manifest directly without compiling temporary crates.

### Fixed

- Dependency update actions now preserve recognized version constraint
  operators, spacing, wrappers, and range-shaping precision across supported
  ecosystems. Unsafe compound or indirect declarations are omitted from
  individual and bulk updates instead of being replaced with a bare version.
  ([#351](https://github.com/mpiton/zed-dependi/issues/351))

### Security

- Updated `quick-xml` to 0.41.0 and `crossbeam-epoch` to 0.9.20 to address
  RUSTSEC-2026-0194, RUSTSEC-2026-0195, and RUSTSEC-2026-0204.

## [1.9.1] - 2026-06-29

### Documentation

- `docs/configuration.md`: added an **Environment Variables** subsection
  documenting `RUST_LOG`, `OSV_ENDPOINT`, `CARGO_HOME`, and the
  `EnvTokenProvider` token-variable pattern used by Cargo alternative
  registries and npm scoped registries. The `OSV_ENDPOINT` row now
  reflects that only the `scan` subcommand reads it (the three
  `profile-*` paths construct `OsvClient::default()` directly), and the
  token-variable row clarifies that `.npmrc` `${VAR}` expansion is
  test-only and not wired into the runtime auth path.
- `CONTRIBUTING.md`: added a **Developer Scripts** table covering
  `run-benchmarks.sh`, `scripts/coverage.sh`, `scripts/fuzz.sh`,
  `scripts/profile-*.sh`, and `scripts/check_mermaid_syntax.sh` so
  contributors discover the helper scripts without grepping the repo
  root. (`build-and-deploy.sh` is not included because it is
  `.gitignore`d as a personal dev helper, not a tracked file.)
- `docs/cli.md` and `README.md`: the `--no-use-lockfile` row now lists
  only the lockfiles `run_scan` actually wires into a graph
  (`Cargo.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`,
  `poetry.lock`, `uv.lock`, `Pipfile.lock`, `composer.lock`,
  `Gemfile.lock`), calls out `bun.lock` and `pdm.lock` as detected but
  empty, and notes that Go, Dart, .NET, and Maven have no lockfile
  graph parser yet. Avoids implying transitive-vuln coverage for
  ecosystems that fall through the `_ => {}` arm in `src/main.rs`.
- `docs/cli.md`: documented the `html` output format and the
  `--no-use-lockfile` flag on `dependi-lsp scan`. Extended the **Supported
  Files** table with Ruby (`Gemfile`) and Java (`pom.xml`). Python
  entries are limited to `requirements.txt` and `pyproject.toml` because
  `run_scan` in `dependi-lsp/src/main.rs` does not currently route
  `constraints.txt` or `hatch.toml`; a callout points readers to the
  broader LSP-mode coverage. The README CI/CD list mirrors the same
  scope and callout.
- `README.md`: re-synced with the current code:
  - Added Java/Maven Central to the **Supported Languages** table,
    the **CI/CD Supported Files** list, and the FAQ registries table.
    Added Ruby to the CLI **Supported Files** list (it was already in
    the main table but missing from the CI/CD section).
  - Added the `html` output format and `--no-use-lockfile` flag to the
    CI/CD **Options** table.
  - Refreshed the **Project Structure** tree with `parsers/maven.rs`,
    `parsers/pnpm_workspace.rs`, `parsers/json_spans.rs`,
    `parsers/lockfile_graph.rs`, `parsers/lockfile_resolver.rs`,
    `registries/maven_central.rs`, and `registries/url_sanitizer.rs`.
  - Updated the **Architecture** diagram to include `pom.xml`,
    `pnpm-workspace`, and the Maven Central registry node.

### Changed

- Declared `tokio` features explicitly in `dependi-lsp/Cargo.toml`: the
  trimmed set now includes `sync` and `time` alongside `rt-multi-thread`,
  `macros`, `io-util`, `io-std`, and `fs`. The crate uses
  `tokio::sync::{RwLock, Mutex, Semaphore}` and
  `tokio::time::{sleep, timeout, interval}` directly, so relying on
  transitive feature unification through other dependencies was fragile.
  Acceptance scenarios and `tokio_feature_set_test.rs` were updated to
  match the seven-feature set. Added a `tokio` entry under
  `[dev-dependencies]` with the `net` feature so the
  `vulnerabilities::osv` test server's use of `tokio::net::TcpListener`
  no longer depends on `wiremock`'s transitive feature enablement.
  ([#336](https://github.com/mpiton/zed-dependi/pull/336))
- Updated Rust dependencies and GitHub Actions to the latest Dependabot
  targets, including `anyhow`, `chrono`, `reqwest`, `rusqlite`,
  `serde_json`, `regex`, `serial_test`, `actions/checkout`, and
  `actions/cache`. The lockfile also updates `quinn-proto` to 0.11.15
  for the latest RustSec advisory, and checkout steps now disable
  persisted Git credentials. ([#348](https://github.com/mpiton/zed-dependi/pull/348))

## [1.9.0] - 2026-05-20

### Added

- Support pnpm workspace catalog dependencies from `pnpm-workspace.yaml`,
  including default catalog entries, shorthand `catalog:` references, and
  named catalog references such as `catalog:react18`. Diagnostics, inlay
  hints, and update code actions now resolve catalog-backed versions while
  preserving catalog markers. ([#318](https://github.com/mpiton/zed-dependi/pull/318))
- CodSpeed continuous performance testing for benchmarks on push and pull
  request workflows, plus the README CodSpeed badge. ([#282](https://github.com/mpiton/zed-dependi/pull/282))

### Changed

- Updated project dependencies across Rust crates, docs gems, and GitHub
  Actions workflows. This includes `tokio`, `reqwest`, `dashmap`,
  `hashbrown`, `quick-xml`, Jekyll, Just the Docs, `actions/setup-node`, and
  `moonrepo/setup-rust`. ([#319](https://github.com/mpiton/zed-dependi/pull/319))
- CI now validates the Jekyll documentation build on pull requests with Ruby
  3.2 and Bundler cache, while keeping GitHub Pages deployment restricted to
  pushes to `main`. ([#319](https://github.com/mpiton/zed-dependi/pull/319))

### Fixed

- Cargo parser span handling no longer panics on malformed multiline TOML
  strings that previously triggered `TextSize` underflow. Invalid ranges are
  skipped instead of crashing the parser. ([#288](https://github.com/mpiton/zed-dependi/pull/288))
- Cargo parser line ranges now exclude trailing newline bytes, preventing
  spans whose `line_end` points past the visible line content. ([#289](https://github.com/mpiton/zed-dependi/pull/289))
- Fuzz targets now validate the nested `name_span` and `version_span` API
  independently, restoring fuzz build compatibility after the span model
  change. ([#287](https://github.com/mpiton/zed-dependi/pull/287))

## [1.8.1] - 2026-05-01

### Fixed

- npm registry client now accepts both string and boolean values for the
  per-version `deprecated` field. Some packages (e.g. react 16.7.0,
  react-dom) publish `"deprecated": false`, which previously caused the
  whole package metadata response to fail JSON deserialization with
  "error decoding response body" — leaving versions, latest, and
  vulnerability info empty in the editor.

## [1.8.0] - 2026-04-28

### Added

- Architecture guide `docs/architecture.md` for contributors — covers the five
  layered modules (transport / handlers / providers / parsers + registries /
  cache), the request lifecycle including debounce and bounded concurrency, the
  hybrid memory + SQLite cache topology, the OSV vulnerability path, the five
  LSP providers, the auth subsystem (with explicit partial-implementation
  callout), and key design decisions (cache, runtime, debounce, span model,
  shared HTTP client). Includes four mermaid diagrams (system boundary,
  request lifecycle, cache topology, vulnerability flow)
  ([#232](https://github.com/mpiton/zed-dependi/issues/232))
- TDD validators for the architecture guide:
  `dependi-lsp/tests/architecture_doc_test.rs` checks every cited
  `dependi-lsp/src/...rs` path and line number resolves, every backticked
  struct/trait/enum claim maps to a real `pub` definition, and the doc has at
  least three mermaid diagrams; `scripts/check_mermaid_syntax.sh` validates
  every fenced ```mermaid block parses with `@mermaid-js/mermaid-cli`. Both
  wired into CI alongside a lychee link check
  ([#232](https://github.com/mpiton/zed-dependi/issues/232))
- Contributor tutorial `docs/adding-a-language.md` walks through adding
  support for a new language/ecosystem (Parser trait, Registry trait,
  backend wiring, tests). Worked example: Swift Package Manager. All Rust
  snippets in the tutorial are mirrored as compiled doctests in
  `dependi-lsp/src/docs/swift_tutorial_fixture.rs`, so they cannot drift
  from the real trait signatures.
  ([#233](https://github.com/mpiton/zed-dependi/issues/233))
- Cache RustSec advisory details fetched from OSV.dev with a hybrid
  memory + SQLite layer. `check_rustsec_unmaintained` now consults the
  cache before issuing per-advisory `GET /vulns/{id}` requests, with a
  24-hour TTL for found advisories and a 1-hour TTL for negative entries
  (404 from OSV). The cache lives in a separate SQLite database
  (`~/.cache/dependi/advisory_cache.db`) and is configurable via the new
  `AdvisoryCacheConfig`. Drastically reduces redundant network requests
  during repeated Rust dependency scans
  ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- `Ignore package "<name>"` quick-fix code action on every dependency. Adds
  the package to `lsp.dependi.initialization_options.ignore` in the workspace
  `.zed/settings.json`, creating the file if it does not exist, deduplicating
  if the package is already listed, and preserving any other settings
  ([#226](https://github.com/mpiton/zed-dependi/issues/226))
- Diagnostics and "Update" code actions now respect the `ignore` list
  (previously only inlay hints did), giving consistent silencing behavior for
  packages users have chosen to ignore
- `--output html` format for `dependi-lsp scan` — self-contained HTML report
  with summary table and separate Direct/Transitive sections, HTML-escaped
  against hostile advisory content, suitable for CI/CD artifacts
  ([#225](https://github.com/mpiton/zed-dependi/issues/225))
- Lockfile-based vulnerability scanning in the `dependi-lsp scan` CLI and in
  the LSP editor: when a manifest has an adjacent lockfile (`Cargo.lock`,
  `package-lock.json` (v2/v3 flat format; v1 legacy format not supported), `pnpm-lock.yaml` v6/v9, `yarn.lock` v1, `poetry.lock`,
  `uv.lock`, `Pipfile.lock`, `composer.lock`, `Gemfile.lock`), the scanner now
  uses the exact resolved versions **and** walks the full dependency graph to
  check transitive dependencies via OSV.dev.
- Transitive vulnerabilities are attributed to the direct dependency that
  introduces them (`npm audit` style) and surfaced in:
  - CLI reports (`summary`, `markdown`, `json`) under a distinct
    `Transitive dependencies` section, each entry tagged with the direct
    parent via `via_direct`.
  - LSP diagnostics on the direct dependency line, with the message
    summarizing up to 3 transitive CVEs (`N transitive CVE(s): pkg@ver (CVE-ID), ...`)
    and escalating severity when a transitive CVE is more critical than the
    direct ones.
  - LSP hover content, with a dedicated `Transitive vulnerabilities` section
    listing each CVE with severity, package@version, description, and link.
- `--no-use-lockfile` flag on `dependi-lsp scan` to disable lockfile detection
  for debugging or when only the manifest should be inspected.
- `VersionInfo.transitive_vulnerabilities: Vec<TransitiveVuln>` and new public
  `TransitiveVuln` type in `registries` for consumers of the public API.
- Support for Java/Maven projects (pom.xml):
  - Parse direct dependencies with `${properties}` substitution
  - Scope awareness (`test`/`provided` marked as dev dependencies)
  - Fetch versions and metadata from Maven Central (`maven-metadata.xml` + best-effort POM)
  - Vulnerability scanning via OSV.dev (Maven ecosystem)

### Changed

- Refactored `process_document` lockfile resolution into a new
  `LockfileResolver` trait + 8 ecosystem implementations (Cargo, npm,
  Python, Go, PHP, Dart, C#, Ruby). Removes ~440 lines of duplicated
  code from `backend.rs` and routes all ecosystems through a single
  `select_resolver` + `resolve_versions_from_lockfile` code path. Behavior is preserved (silent failure on parse error, identical
  `tracing::debug!` logs, `lockfile_graph` still populated for downstream
  vulnerability attribution) and Cargo multi-version disambiguation via
  `[package].name` is upheld through a dedicated `CargoResolver::resolve_version`
  override. Adds 9 end-to-end integration tests covering all ecosystems plus
  Maven (returns `None` as expected)
  ([#239](https://github.com/mpiton/zed-dependi/issues/239))
- Cache traits (`ReadCache`, `WriteCache`) are now async (AFIT). The SQLite cache offloads blocking `rusqlite` work to `tokio::task::spawn_blocking`, keeping the LSP event loop responsive under load. Reduces tail latency on operations that hit the persistent cache. (#235)
- Bump `hashbrown` from 0.16.1 to 0.17.0 (purely additive release, hashbrown MSRV 1.85 ≤ project MSRV 1.94)
- Bump `tokio` constraint from 1.50 to 1.52 in `dependi-lsp/Cargo.toml` (lockfile resolves 1.52.1; patch + minor, backwards compatible)
- Bump `actions/github-script` from v8 to v9 in `contributor-experience.yml` workflow (Octokit v7; inline scripts unaffected — no `require()` or `getOctokit` shadowing)
- Bump `quick-xml` from 0.38.4 to 0.39.2 in `dependi-lsp` (used by Maven `pom.xml` and `.csproj` parsers; release adds `read_text_into()` and fixes namespace scope tracking — no breaking API surface used by parsers)
- Bump `actions/upload-pages-artifact` from v4 to v5 in `pages.yml` workflow
- Bump `softprops/action-gh-release` from v2 to v3 in `release.yml` workflow
- Refresh all Cargo lockfiles (`dependi-lsp`, `dependi-zed`, `dependi-lsp/fuzz`) with latest semver-compatible transitive dependencies
- Track dependency name and version lines separately
- Refactor `parse_pyproject_toml` into focused per-section helpers (`parse_pep621_deps`, `parse_pep621_optional`, `parse_poetry_main`, `parse_poetry_dev_legacy`, `parse_poetry_groups`, `parse_pep735_groups`, `parse_hatch_envs`) and resolve dependency positions via taplo `text_range()` instead of repeated full-file line scans. Improves readability and eliminates O(deps × lines) scanning. ([#240](https://github.com/mpiton/zed-dependi/issues/240))
- npm and PHP parsers now read dependency name/version positions from a
  span-aware JSON parser (`json-spanned-value`) via a new shared
  `parsers::json_spans` helper module (`LineIndex`, `span_to_span`,
  `inner_string_span`), replacing the previous `find_dependency_position`
  string scan ([#236](https://github.com/mpiton/zed-dependi/issues/236))

### Performance

- Cut npm and PHP manifest parse time on large files by replacing the
  O(num_deps × document_length) string scan with span information
  produced directly by the JSON parser. Measured on `package.json` /
  `composer.json` with 100 dependencies: ~20 % faster for npm, ~17 %
  faster for PHP; gains scale with file size as the algorithm goes
  from quadratic to linear
  ([#236](https://github.com/mpiton/zed-dependi/issues/236))

### Fixed

- npm and PHP parsers no longer mismatch dependencies whose name appears
  in more than one section (e.g. both `dependencies` and
  `devDependencies`, or `require` and `require-dev`) when the version is
  identical in both. Spans now come straight from the parser instead of
  a content-wide string search, eliminating the disambiguation bug
  ([#236](https://github.com/mpiton/zed-dependi/issues/236))
- Poetry inline-table dependencies (`name = { version = "...", optional = true }`) now correctly propagate the `optional = true` flag to the parsed `Dependency`. Previously the flag was silently dropped. ([#240](https://github.com/mpiton/zed-dependi/issues/240))
- `pyproject.toml` `version_span` and `name_span` now point at the version literal and the package name only — not the surrounding quotes or the whole inline-table — so "Update to X.Y.Z" quick-fixes replace just the version and leave the rest of the dependency entry intact. Affects PEP 621 array deps, PEP 735 groups, Hatch envs, and Poetry simple-string + inline-table forms. ([#240](https://github.com/mpiton/zed-dependi/issues/240))
- Maven `pom.xml` parser now recognizes elements declared with a prefixed XML namespace (e.g. `<m:project xmlns:m="http://maven.apache.org/POM/4.0.0">`). Previously, `<m:dependencies>` / `<m:dependency>` were silently ignored because the parser compared raw qualified names (`m:project`) against bare local names (`project`); element matching now uses `local_name()` to strip the prefix. Default xmlns and bare poms are unaffected.
- `parse_package_lock_graph` no longer surfaces nested `node_modules/<a>/node_modules/<b>`
  copies. With the new graph-based resolver path, transitive nested entries
  could shadow the top-level direct dependency on a first-wins lookup and
  return the wrong version. The graph parser now reuses the same
  `extract_name_from_node_modules_path` helper as the flat parser, which
  skips nested entries
  ([#239](https://github.com/mpiton/zed-dependi/issues/239))
- `LockfileResolver::resolve_version` (default impl) now applies
  `normalize_name` to BOTH the dependency name and each `LockfilePackage.name`
  so resolvers whose `parse_graph` does not pre-normalize entries (e.g.,
  Composer, NuGet, Ruby) still match correctly
- `GoResolver::resolve_version` deduplicates identical version strings before
  the ambiguity check; repeated entries no longer force the result to `None`
  when only a single unique version is present
- Abort the previous advisory cache cleanup tasks when `initialize` rebuilds
  the runtime, instead of leaking them. `spawn_default_cleanup_task` now
  returns the `JoinHandle`, the backend tracks the handles in a `Mutex`, and
  reconfiguration drains-and-aborts before installing the new caches; without
  this the old tasks kept ticking forever holding `Arc` clones of the
  replaced memory/SQLite layers
  ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- Fall through to the negative cache and network when the positive
  advisory cache returns `NotFound`, instead of treating it as
  authoritative. Pre-split builds wrote 404s to the same SQLite layer with
  the long positive TTL; without this fall-through, an upgrading user
  would otherwise be stuck with 24 h-stale `NotFound` rows that never
  retry. Refreshing 200 responses overwrite the stale row via the
  existing UPSERT
  ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- Make `OsvClient::with_endpoint` fallible (`anyhow::Result<Self>`) and
  drop its `reqwest::Client::new()` fallback. `Client::new()` is itself
  `Client::builder().build().expect(...)` and panics under the same
  conditions as the failing `build()`, so the fallback was an illusion.
  The scan CLI handler logs and returns a non-zero exit code instead of
  panicking ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- Reuse the LSP's shared `reqwest::Client` for the `OsvClient` instead of
  building a second one. The new `OsvClient::with_shared_client_and_caches`
  takes the already-verified `Arc<Client>` so there is no second TLS
  builder failure point at startup, and `build_advisory_runtime` is
  genuinely infallible
  ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- Reconfigure the advisory cache trio (`advisory_cache`,
  `negative_advisory_cache`, `osv_client`) inside `LanguageServer::initialize`
  once the LSP receives client settings. Previously the caches were built
  from `Config::default()` at struct-construction time and never replaced,
  so user overrides for `db_path`, `ttl_secs`, `negative_ttl_secs`, or
  `enabled` had no runtime effect even though the wiring through
  `HybridAdvisoryCache::from_config` itself was correct
  ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- Create parent directories for a user-supplied `AdvisoryCacheConfig.db_path`
  before opening SQLite. Without this, a nested override silently degraded
  to the in-memory layer because `SqliteConnectionManager` could not find
  the directory ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- Drop writes when the advisory memory cache is configured with a zero TTL
  (i.e. `enabled = false`). Previously disabled-cache mode still inserted
  entries that were immediately expired but kept occupying memory until
  the cleanup task ran ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- Offload `MemoryAdvisoryCache::cleanup_expired` from the cleanup loop
  through `tokio::task::spawn_blocking` so a `DashMap::retain` over a very
  large cache cannot stall the runtime
  ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- Replace the flaky unwritable-path advisory cache test with a deterministic
  blocker file inside a `tempdir`, removing the dependency on
  `/this/path/should/not/exist/...` succeeding to fail
  ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- Isolate the advisory cache wiring smoke test behind a `tempdir`-scoped
  `db_path` so a previously persisted `RUSTSEC-2020-0036` row in the user's
  default cache cannot turn the miss assertion into a flake
  ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- Wire `AdvisoryCacheConfig` through `HybridAdvisoryCache::from_config` so
  user settings (`enabled`, `ttl_secs`, `negative_ttl_secs`, `db_path`)
  actually take effect; previously the backend instantiated the cache via
  `HybridAdvisoryCache::new()` and ignored every config field
  ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- Apply `negative_ttl_secs` (default 1 h) to OSV 404 responses; they were
  previously cached on the same 24 h schedule as positive entries, so a
  brand-new RUSTSEC ID that OSV had not yet ingested stayed hidden for a
  full day. 404s now live in a separate memory-only negative cache
  ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- Preserve the remaining TTL when backfilling the L1 advisory cache from
  L2: previously every L2 hit re-stamped the memory entry with
  `Instant::now()` and the full TTL, doubling the effective lifetime for
  entries already near SQLite expiry
  ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- Validate advisory IDs with an ASCII-alphanumeric/`-` whitelist (≤64 chars)
  before interpolation into URLs and use as cache keys, blocking malformed
  values returned in OSV responses
  ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- Drop the unusable `idx_advisory_expiry` index from the advisory schema:
  the cleanup query (`WHERE inserted_at + ttl_secs * ? < ?`) cannot use a
  composite index because of the arithmetic expression
  ([#237](https://github.com/mpiton/zed-dependi/issues/237))
- `dependi-lsp scan` now uses `effective_version()` (the resolved lockfile
  version when available) instead of the declared version specifier when
  querying OSV — previously the CLI queried using the specifier string (e.g.
  `^1.0`), which caused false negatives.
- Respect the `package` field of `Cargo.toml` dependencies
- `settings_edit::build_create_edit` now uses a full-document replace range
  instead of a zero-width insert at `(0,0)`. With `ignore_if_exists: true`,
  if `.zed/settings.json` appeared between read and apply the `CreateFile`
  would be skipped and the text edit would prepend new JSON to the existing
  file, corrupting it ([#226](https://github.com/mpiton/zed-dependi/issues/226))
- `find_workspace_root` now returns `None` when no ancestor contains `.zed/`
  instead of falling back to the manifest's parent directory. Prevents a
  stray `.zed/settings.json` being written to a nested directory when the
  real Zed workspace lives higher up; the Ignore code action degrades
  gracefully when no workspace root can be resolved
- `Backend::code_action` no longer holds a `DashMap` guard across `.await`
  boundaries; it now snapshots document state into owned values and drops
  the guard before any async I/O to avoid potential deadlocks
- `Ignore package` quick-fix now emitted for Maven property-reference
  dependencies (e.g., `${spring.version}`). These deps remain ineligible
  for the `Update` action (which would break property-driven version
  management) but can still be silenced. Also restored the pre-refactor
  behavior that `Update all N dependencies` considers every non-ignored
  dep in the file rather than only those inside the requested range
- Bare PEP 440 pre-release versions (e.g., `4.0.0a6`, `1.0b2`, `2.0rc1`,
  `1.0.0.dev1`) no longer trigger spurious downgrade suggestions in
  `compare_versions`. This scenario occurred with Python lockfile resolution
  (poetry/uv/pdm/pipenv) pinning a direct requirement to a 4.x pre-release
  while PyPI's latest stable was a lower major (e.g., apscheduler 3.11.x).
  `compare_versions` now retries semver parsing after stripping PEP 440
  pre-release markers when the initial parse fails
  ([#154](https://github.com/mpiton/zed-dependi/issues/154)).

### Security

- Limit concurrent OSV RustSec advisory detail requests to 5 per batch to avoid
  unbounded request bursts and reduce OSV API rate-limit risk
  ([#229](https://github.com/mpiton/zed-dependi/issues/229)).
- Lockfile reads are now capped at 50 MiB to prevent out-of-memory on hostile
  or corrupted inputs (both in CLI and LSP backend).
- Bump transitive `rand` from 0.9.2 to 0.9.4 via `cargo update` to address [RUSTSEC-2026-0097](https://rustsec.org/advisories/RUSTSEC-2026-0097.html) / [GHSA-cq8v-f236-94qc](https://github.com/rust-random/rand/security/advisories/GHSA-cq8v-f236-94qc) — unsoundness when the `log` and `thread_rng` features are combined with a custom logger that calls `rand::rng()` during a reseed cycle
- Bump transitive `rustls-webpki` from 0.103.10 to 0.103.12 via `cargo update` to address [RUSTSEC-2026-0098](https://rustsec.org/advisories/RUSTSEC-2026-0098.html) / [GHSA-965h-392x-2mh5](https://github.com/rustls/webpki/security/advisories/GHSA-965h-392x-2mh5) (URI name constraints ignored) and [RUSTSEC-2026-0099](https://rustsec.org/advisories/RUSTSEC-2026-0099.html) / [GHSA-xgp8-3hg3-c2mh](https://github.com/rustls/webpki/security/advisories/GHSA-xgp8-3hg3-c2mh) (wildcard DNS name constraints bypass)
- Reject non-`http(s)` repository and homepage URLs from npm and
  Packagist package metadata. The previous substring-based
  `normalize_repo_url` allowed `ssh`, `git+ssh`, `ftp`, `file`,
  `javascript`, `data`, `mailto`, and other schemes to pass through to
  the IDE; the `homepage` field was unsanitized entirely. The new
  shared `sanitize_repo_url` and `sanitize_external_url` helpers
  (backed by the `url` crate) drop any URL whose scheme falls outside
  the `{http, https}` allowlist, contain embedded credentials, or
  collapse to a bare host after stripping a trailing `.git`
  ([#230](https://github.com/mpiton/zed-dependi/issues/230), CWE-20).

### Documentation

- Enforce rustdoc quality via `[lints.rustdoc]` in `dependi-lsp/Cargo.toml`
  (`broken_intra_doc_links`, `invalid_codeblock_attributes`,
  `invalid_html_tags`, `invalid_rust_codeblocks`, `bare_urls` set to `deny`)
  and a `cargo doc --no-deps` step in the CI workflow. Fixes 5 pre-existing
  rustdoc warnings (`AdvisoryCacheConfig` intra-doc links in
  `cache/advisory/`, bare URL in `registries/npm.rs`, empty Rust code block
  in `bin/test_dates.rs`).
- Add comprehensive Rustdoc comments to `dependi-lsp` core modules
  (`lib.rs`, `backend.rs`, `parsers/`, `providers/`): every public item
  now has `///` docs covering summary, parameters, return value, errors,
  and panics where applicable; every module file has a `//!` header; 43
  doctests added on pure functions across manifest parsers, lockfile
  parsers, and provider helpers
  ([#231](https://github.com/mpiton/zed-dependi/issues/231)).

## [1.7.0] - 2026-04-07

### Added

- Add support for PEP 735 `[dependency-groups]` in `pyproject.toml` — versioned dependencies are parsed, `include-group` references and unversioned items are skipped ([#219](https://github.com/mpiton/zed-dependi/pull/219))
- Add support for Hatch environment dependencies in `pyproject.toml` (`[tool.hatch.envs.*]`) and `hatch.toml` (`[envs.*]`), parsing both `dependencies` and `extra-dependencies` ([#220](https://github.com/mpiton/zed-dependi/pull/220))

### Changed

- Bump `sha2` from 0.10 to 0.11 in dependi-zed (digest 0.11 migration)
- Bump `actions/configure-pages` from v5 to v6 and `actions/deploy-pages` from v4 to v5 in CI
- Update all Cargo lockfiles with latest compatible dependency versions

### Security

- Bump `requests` from 2.32.4 to 2.33.0 in Python fuzz corpus (`dependi-lsp/fuzz/corpus/fuzz_python/requirements.txt`) — insecure temp file reuse in `extract_zipped_paths()` ([#213](https://github.com/mpiton/zed-dependi/pull/213))

## [1.6.1] - 2026-03-25

### Fixed

- Fix false-positive "update available" diagnostic when `Cargo.lock` contains multiple versions of the same crate (e.g., `hashbrown 0.15.5` pulled by a transitive dep and `hashbrown 0.16.1` used directly). The root package's `dependencies` list is now used to select the correct locked version ([#210](https://github.com/mpiton/zed-dependi/issues/210))

## [1.6.0] - 2026-03-24

### Added

- Add Node.js lockfile version resolution to eliminate false-positive "update available" warnings for `package.json` dependencies ([#186](https://github.com/mpiton/zed-dependi/issues/186))
  - `package-lock.json` (npm lockfileVersion 1, 2, and 3)
  - `yarn.lock` (Yarn Classic v1 and Yarn Berry v2+)
  - `pnpm-lock.yaml` (pnpm v6 and v9)
  - `bun.lock` (Bun text JSONC format)
- Add Python lockfile version resolution to eliminate false-positive "update available" warnings for `pyproject.toml` and `requirements.txt` dependencies ([#186](https://github.com/mpiton/zed-dependi/issues/186))
  - `poetry.lock` (Poetry)
  - `uv.lock` (uv)
  - `pdm.lock` (PDM)
  - `Pipfile.lock` (Pipenv)
- Add Go lockfile version resolution to eliminate false-positive "update available" warnings for `go.mod` dependencies ([#186](https://github.com/mpiton/zed-dependi/issues/186))
  - `go.sum` (Go modules checksum database)
- Add PHP lockfile version resolution to eliminate false-positive "update available" warnings for `composer.json` dependencies ([#186](https://github.com/mpiton/zed-dependi/issues/186))
  - `composer.lock` (Composer)
- Add Dart lockfile version resolution (`pubspec.lock`) to eliminate false-positive update warnings
- Add C# lockfile version resolution (`packages.lock.json`) to eliminate false-positive update warnings
- Add Ruby lockfile version resolution (`Gemfile.lock`) to eliminate false-positive update warnings

### Changed

- Bump MSRV from 1.85 to 1.94; adopt stable let-chains, `fmt::from_fn` for
  zero-allocation display formatting, and inlined format args across the codebase
- Removed `String`-returning formatting functions as deprecated
- Use `hashbrown::Hash{Map, Set}` instead of the `std::collections::Hash{Map, Set}`,
  to enable more flexible usage and reduce allocations. Note: `hashbrown` uses `foldhash` by
  default, instead of the `std`'s default --- SipHash.
- Update `toml` 1.0.6 → 1.0.7
- Update transitive dependencies via `cargo update`

### Fixed

- Fix false-positive "update available" reports when using minimal version syntax (e.g., `bon = "3.9"`) by reading resolved versions from `Cargo.lock` ([#184](https://github.com/mpiton/zed-dependi/issues/184))
- Fix false-positive vulnerability reports by normalizing version operators before OSV.dev queries ([#181](https://github.com/mpiton/zed-dependi/issues/181))
- Use async I/O for lockfile discovery to avoid blocking the Tokio executor
- Fix GLIBC compatibility on older Linux systems (Ubuntu 22.04, WSL) by targeting GLIBC 2.17 with cargo-zigbuild ([#198](https://github.com/mpiton/zed-dependi/issues/198))
- Use `env::var_os` instead of `env::var` for `CARGO_HOME` to avoid failures on non-UTF-8 paths
- Fix hardcoded "crates.io" in yanked version diagnostics — now uses the correct registry name/URL for all ecosystems ([#201](https://github.com/mpiton/zed-dependi/issues/201))
- Fix future timestamps rendering as negative age (e.g., "-5 hours ago") due to clock skew — now shows "just now" ([#201](https://github.com/mpiton/zed-dependi/issues/201))
- Fix hover panel showing manifest version specifier instead of resolved lockfile version ([#201](https://github.com/mpiton/zed-dependi/issues/201))
- Fix `fmt_truncate_string` emitting "..." (3 chars) even when `max_chars` < 3 ([#201](https://github.com/mpiton/zed-dependi/issues/201))

### Security

- Update `rustls-webpki` 0.103.9 → 0.103.10 in fuzz lockfile (fixes certificate revocation enforcement bug, [GHSA-pwjx-qhcg-rvj4](https://github.com/rustls/webpki/security/advisories/GHSA-pwjx-qhcg-rvj4))
- Update `aws-lc-sys` 0.38.0 → 0.39.0 in fuzz lockfile (fixes CRL Distribution Point scope check and X.509 Name Constraints bypass)

## [1.5.0] - 2026-03-16

### Added

- Add clickable links on dependency names to open package registry pages (pub.dev, crates.io, npm, PyPI, etc.) (#171)
- Add Linux ARM64 (`aarch64-unknown-linux-gnu`) release binary for devcontainers on Apple Silicon (#169)

### Changed

- Replace `r2d2_sqlite` with custom `SqliteConnectionManager` to unblock `rusqlite` upgrades (#178)
- Bump `rusqlite` from 0.38 to 0.39 (bundled SQLite 3.51.3)
- Bump `reqwest` from 0.12 to 0.13 (rustls now default TLS backend, `rustls-tls` feature renamed to `rustls`)
- Bump `chrono` from 0.4.43 to 0.4.44
- Bump `toml` from 1.0.4 to 1.0.6
- Bump `tracing-subscriber` from 0.3.22 to 0.3.23

### Removed

- Remove `r2d2_sqlite` dependency (replaced by ~50-line custom implementation)

### Fixed

- Fix pubspec.yaml dependencies with inline comments showing as outdated (false positive) (#170)

### Security

- Bump `quinn-proto` from 0.11.13 to 0.11.14 to resolve RUSTSEC-2026-0037 (DoS via QUIC transport parameters)
- Bump `time` from 0.3.45 to 0.3.47 (fix DoS via stack exhaustion, RUSTSEC-2026-0009)

## [1.4.4] - 2026-03-05

### Fixed

- Disable ANSI escape sequences in LSP log output (#162)

### Changed

- Bump `actions/upload-artifact` from v6 to v7
- Bump `actions/download-artifact` from v7 to v8
- Bump `tokio` from 1.49 to 1.50
- Bump `toml` from 1.0.3 to 1.0.4

## [1.4.3] - 2026-02-24

### Fixed

- Handle pre-release versions in Python-compatible release operator (`~=`) (#154)
- Improve detection of Python requirements and constraints files

### Changed

- CI: grant `checks:write` permission to security-audit job

## [1.4.2] - 2026-02-23

### Fixed

- Handle Python-compatible release operator (`~=`) correctly in requirements.txt and pyproject.toml (#151)

### Security

- Bump `time` from 0.3.45 to 0.3.47 (fix DoS via stack exhaustion, RUSTSEC-2026-0009)

## [1.4.1] - 2026-02-22

### Added

- Support for `zed-python-requirements` extension for Python constraints and requirements files (#148)

### Changed

- Bump `anyhow` from 1.0.101 to 1.0.102
- Bump `clap` from 4.5.57 to 4.5.60
- Bump `futures` from 0.3.31 to 0.3.32
- Bump `toml` from 0.9.11 to 1.0.3
- Bump `serial_test` from 3.2.0 to 3.2.1

## [1.4.0] - 2026-02-09

### Added

- Cargo alternative registry support for private registries (Kellnr, Cloudsmith, Artifactory, etc.) (#133)
  - Sparse index protocol implementation for querying alternative Cargo registries
  - Per-dependency registry routing via the `registry` field in `Cargo.toml`
  - Authentication via LSP configuration (environment variables) or `~/.cargo/credentials.toml` fallback
  - Registry-scoped cache keys to prevent cross-registry collisions
  - Cross-platform `CARGO_HOME` resolution (Linux, macOS, Windows)

### Changed

- Bump `anyhow` from 1.0.100 to 1.0.101
- Bump `criterion` from 0.8.1 to 0.8.2
- Update 52 transitive dependencies via cargo update

### Removed

- Remove unused `serde_yaml` dependency (deprecated since March 2024, never imported)

## [1.3.3] - 2026-02-04

### Security

- Bump `bytes` from 1.11.0 to 1.11.1 (fix integer overflow in `BytesMut::reserve`)

### Changed

- Bump `clap` from 4.5.54 to 4.5.57

## [1.3.2] - 2026-01-31

### Fixed

- pub.dev registry now returns newest version as latest instead of oldest

## [1.3.1] - 2026-01-25

### Fixed

- Update Cargo.toml versions missed in v1.3.0 release

## [1.3.0] - 2026-01-25

### Added

- Workspace dependencies parsing for Cargo.toml (#114)

### Fixed

- Python pyproject.toml parser panics by switching to taplo for TOML parsing
- Python pyproject.toml detection for `[project.*]` subsections and inline comments
- Fuzz testing crashes in parsers (#115)

### Changed

- Updated chrono from 0.4.42 to 0.4.43
- Updated thiserror from 2.0.17 to 2.0.18

## [1.2.0] - 2026-01-10

### Added

- Comprehensive private registry configuration documentation
- Authentication token support for private npm registries
- Custom registry configuration with scope-based routing
- Test coverage infrastructure with cargo-tarpaulin
- SHA256 checksum verification for LSP binary downloads
- Cargo audit in CI for dependency vulnerability scanning
- CONTRIBUTING.md with contribution guidelines
- Troubleshooting guide and FAQ section
- Comprehensive registry API documentation
- CI/CD integration documentation for CLI scan command
- Benchmark suite with criterion for performance testing
- Fuzz testing for parsers with cargo-fuzz
- GitHub Pages documentation site

### Changed

- Lazy load vulnerability checks in background for better performance
- Debounce didChange notifications to reduce processing
- Split backend.rs into domain-specific modules
- Extract is_prerelease logic into shared version_utils module
- Extract truncate_string to shared utils module
- Split Cache trait into ReadCache and WriteCache
- Enable SQLite WAL mode and r2d2 connection pooling
- Share single HTTP client across all registry clients
- Rewrite CargoParser with taplo for structured TOML parsing
- Remove #[allow(dead_code)] directives and fix warnings
- Optimize parsing performance for Go, npm, PHP, and Ruby dependency files

### Fixed

- Remove broken discussions links and Zed Discord reference
- Fix YAML syntax error in contributor-experience workflow
- Fix CI paths for dependi-lsp build and binary
- Prevent overflow in profiling and cap network iterations
- Improve profiling command safety and accuracy
- Improve test accuracy and prevent over-stripping in parsers

### Security

- Add background cache cleanup to prevent unbounded memory growth
- Add descriptive suffix to vulnerability count in inlay hints

## [1.1.0] - 2025-01-07

### Added

- Semantic version update type in code action titles (major/minor/patch indicators)
- Actionable error states for unknown version status
- Release date display in version completions
- Yanked version warnings for Cargo dependencies
- Ruby/Bundler ecosystem support (Gemfile parsing, RubyGems registry)
- "Update all" code action to update all outdated dependencies at once
- Package deprecation warnings in inlay hints and diagnostics

### Changed

- Use ASCII arrow (->) for cross-platform compatibility

## [1.0.0] - 2025-01-05

### Added

- Marketplace installation instructions in README

### Changed

- Update tokio, clap, and toml dependencies
- Update Rust dependencies and add registry compliance
- Update dependencies and fix breaking changes

## [0.3.1] - 2025-12-13

### Added

- Windows build support in CI
- Demo GIF in README
- CLI scan command
- Enable Dependabot for dependency updates

### Changed

- Bump CI actions to latest versions (checkout v6, gh-release v2, artifacts v6/v7)
- Upgrade toml 0.8 to 0.9 and rusqlite 0.32 to 0.37

### Fixed

- Multi-platform release workflow
- Dead code clippy warnings
- Clippy warnings (collapsible_if, bool_comparison)

## [0.3.0] - 2025-12-13

### Added

- Security scanning via OSV.dev API
- Vulnerability diagnostics with configurable severity levels
- Support for new ecosystems:
  - PHP (composer.json) via Packagist
  - Dart (pubspec.yaml) via pub.dev
  - .NET (*.csproj) via NuGet
- YAML and XML support for extension

## [0.2.0] - 2025-12-13

### Added

- SQLite persistent cache for version data
- User configuration via LSP initialization options
- Configurable cache TTL
- Package ignore patterns
- Inlay hints enable/disable option
- Diagnostics enable/disable option

## [0.1.1] - 2025-12-13

### Fixed

- Use 'Go Mod' language type for go.mod files in Zed

## [0.1.0] - 2025-12-13

### Added

- Initial release of dependi-lsp
- Support for 5 ecosystems:
  - Rust (Cargo.toml) via crates.io
  - Node.js (package.json) via npm
  - Python (requirements.txt, pyproject.toml) via PyPI
  - Go (go.mod) via Go Proxy
- Inlay hints showing latest version information
- Diagnostics for outdated dependencies
- Code actions for updating dependencies
- In-memory caching for version data
- Parallel registry requests (5 concurrent)

[Unreleased]: https://github.com/mpiton/zed-depsy/compare/v2.3.0...HEAD
[2.3.0]: https://github.com/mpiton/zed-depsy/compare/v2.2.1...v2.3.0
[2.2.1]: https://github.com/mpiton/zed-depsy/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/mpiton/zed-depsy/compare/v2.1.2...v2.2.0
[2.1.2]: https://github.com/mpiton/zed-depsy/compare/v2.1.1...v2.1.2
[2.1.1]: https://github.com/mpiton/zed-depsy/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/mpiton/zed-depsy/compare/v2.0.2...v2.1.0
[2.0.2]: https://github.com/mpiton/zed-depsy/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/mpiton/zed-depsy/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/mpiton/zed-depsy/compare/v1.10.0...v2.0.0
[1.10.0]: https://github.com/mpiton/zed-dependi/compare/v1.9.1...v1.10.0
[1.9.1]: https://github.com/mpiton/zed-dependi/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/mpiton/zed-dependi/compare/v1.8.1...v1.9.0
[1.8.1]: https://github.com/mpiton/zed-dependi/compare/v1.8.0...v1.8.1
[1.8.0]: https://github.com/mpiton/zed-dependi/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/mpiton/zed-dependi/compare/v1.6.1...v1.7.0
[1.6.1]: https://github.com/mpiton/zed-dependi/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/mpiton/zed-dependi/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/mpiton/zed-dependi/compare/v1.4.4...v1.5.0
[1.4.4]: https://github.com/mpiton/zed-dependi/compare/v1.4.3...v1.4.4
[1.4.3]: https://github.com/mpiton/zed-dependi/compare/v1.4.2...v1.4.3
[1.4.2]: https://github.com/mpiton/zed-dependi/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/mpiton/zed-dependi/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/mpiton/zed-dependi/compare/v1.3.3...v1.4.0
[1.3.3]: https://github.com/mpiton/zed-dependi/compare/v1.3.2...v1.3.3
[1.3.2]: https://github.com/mpiton/zed-dependi/compare/v1.3.1...v1.3.2
[1.3.1]: https://github.com/mpiton/zed-dependi/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/mpiton/zed-dependi/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/mpiton/zed-dependi/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/mpiton/zed-dependi/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/mpiton/zed-dependi/compare/v0.3.1...v1.0.0
[0.3.1]: https://github.com/mpiton/zed-dependi/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/mpiton/zed-dependi/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/mpiton/zed-dependi/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/mpiton/zed-dependi/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/mpiton/zed-dependi/releases/tag/v0.1.0

# Changelog

Released versions are recorded in [GitHub Releases](https://github.com/giantswarm/kagent-extensions/releases).

## [Unreleased]

### Changed

- Load authentication, authorization, egress credential bindings and chart release settings from `extensions.yaml` at `/etc/kagent-extensions/extensions.yaml` by default. `--extensions-config` selects the file and explicit flags override its settings.

### Removed

- Remove all `KAGENT_EXTENSIONS_*` environment variable settings.

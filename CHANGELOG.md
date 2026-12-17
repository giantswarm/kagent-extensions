# Changelog

Released versions are recorded in [GitHub Releases](https://github.com/giantswarm/kagent-extensions/releases).

## [Unreleased]

### Added

- Review Substrate inventory as `list` on `substrateactors`, `substrateactortemplates` and `substrateworkers` in `api.kagent.dev`, per namespace: actors and templates are scoped by atespace, workers by namespace. Reviewed callers no longer always get an empty inventory.

### Changed

- Load authentication, authorization, egress credential bindings and chart release settings from `extensions.yaml` at `/etc/kagent-extensions/extensions.yaml` by default. `--extensions-config` selects the file and explicit flags override its settings. The repeated settings are `machineCallers` and `includeNamespaces`.

### Removed

- Remove all `KAGENT_EXTENSIONS_*` environment variable settings.

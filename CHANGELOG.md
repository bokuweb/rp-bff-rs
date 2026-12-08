# Changelog

## 0.2.0

### Added

- OpenID Connect Back-Channel Logout 1.0, RP side, off by default: `Config::backchannel_logout(true)` serves `POST /auth/backchannel-logout`, and a logout token from the OP ends the sessions it names on every instance. See the README.
- `SessionStore::put_logout`, `SessionStore::get_logouts` and `SessionStore::keeps_logout_markers`, implemented by `MemoryStore`, `DynamoStore` and `PostgresStore`.
- `LogoutKey`, `LogoutKind` and `LogoutMarker`.

### Changed

- A session lives at most `session_ttl` after its login started, as the instance reading it counts it, as well as until its own `expires_at`. Lowering `session_ttl` now also shortens the sessions that exist. Instances that share a store must use the same `session_ttl`.
- In store mode, `POST /auth/logout` sends no `id_token_hint` for a session that has expired or that the OP ended.

### Breaking

- `Session` has two new public fields, `op_sid` and `created_at`. Code that builds a `Session` with a struct literal must set them. Sessions stored by 0.1.0 still read: the fields default to `None` and the epoch.
- `ProviderError` has a new variant, `Config`, and `ConfigError` has `BackchannelLogoutNeedsStore` and `BackchannelLogoutNeedsMarkers`. Both enums are now `#[non_exhaustive]`, so a `match` on them needs a wildcard arm. `LogoutKind` is `#[non_exhaustive]` too.
- `SessionStore` has three new methods. All have default bodies, so a store written for 0.1.0 compiles unchanged and works while Back-Channel Logout is off. To use it with Back-Channel Logout, implement `put_logout` and `get_logouts`, and return true from `keeps_logout_markers`. `Bff::discover` refuses Back-Channel Logout with a store that returns false.

### Upgrading with Back-Channel Logout

Deploy 0.2.0 to every instance before you register `backchannel_logout_uri` at the OP: a 0.1.0 instance answers the OP's POST with 404. Sessions stored by 0.1.0 have no `op_sid`, so a token with only a `sid` cannot end them. A token with a `sub`, alone or with a `sid`, does.

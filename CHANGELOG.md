# 0.5.0

- biscuit-rust 7.1.0
- support for configurable step limits
- `AuthorizerLimits` is now exported from the module
- support for deserialization limits: `Biscuit.from_bytes`, `Biscuit.from_base64` and `UnverifiedBiscuit.from_base64` take an optional `DeserializationLimits` argument
- `UnverifiedBiscuit.from_bytes`
- `Algorithm` is hashable
- support for secp384r1 keys: `Algorithm.Secp384r1` and `ScopeKind.Secp384r1PublicKey`
- BREAKING: `KeyPair` is removed, use `PrivateKey` directly instead
- `ThirdPartyRequest` and `ThirdPartyBlock` can be serialized and deserialized with `to_bytes`, `to_base64`, `from_bytes` and `from_base64`
- `ThirdPartyRequest.create_block` no longer consumes the request
- `UnverifiedBiscuit` can be serialized (`to_bytes`, `to_base64`) and sealed, supports third-party blocks (`third_party_request`, `append_third_party`) and exposes `block_external_key` and `external_public_keys`
- `Biscuit.seal`, `Biscuit.root_key_id` and `Biscuit.external_public_keys`
- `PublicKey` and `PrivateKey` can be serialized to DER and PEM with `to_der` and `to_pem` (Amias Channer)
- `PublicKey.algorithm` and `PrivateKey.algorithm`
- `Authorizer.query_all`, to query facts from all the blocks regardless of trust scopes, and execution statistics: `Authorizer.execution_time`, `Authorizer.iterations` and `Authorizer.elapsed_steps`
- `Authorizer.query_exactly_one` and `Authorizer.fact_count`. `Authorizer.authorize`, `Authorizer.query`, `Authorizer.query_all` and `Authorizer.query_exactly_one` take optional `AuthorizerLimits` overriding the authorizer's limits for the call
- structured errors: all the exceptions raised by biscuit_auth inherit from `BiscuitError`, and carry the `kind` of error as a snake_case name (e.g. `"unknown_public_key"`). Exceptions keep biscuit-auth's message and can be pickled
  - when a token is rejected, `Authorizer.authorize` raises `UnauthorizedError` (a subclass of `AuthorizationError`) with the `matched_policy` (a `MatchedPolicy`, or `None`) and the `failed_checks` (a list of `FailedCheck`)
  - exceeded runtime limits raise `RunLimitError`, and `Authorizer.query_exactly_one` raises `UnexpectedQueryResultError` with the `expected` and `actual` number of facts (both are subclasses of `AuthorizationError`)
  - `DataLogError` carries the `parse_errors` (a list of `ParseError`), the `missing_parameters` and the `unused_parameters`
  - `BiscuitValidationError` carries the `limit` exceeded during deserialization and the `block_id` of the block exceeding it
- BREAKING: exceptions can't be instantiated from python anymore
- limits enums (`CheckKind`, `TermType`, etc.) can be pickled

# 0.4.0

- biscuit-rust 6.0.0
- support for third-party blocks (#46, #47)
- pre-built wheels for python 3.9-3.13
- pre-built wheels for musl
 
# 0.3.2

- build wheels for more python versions (#28):
  - unix: 3.7, 3.8, 3.9, 3.10, 3.11, 3.12, 3.13, pypy3.7, pypy3.8, pypy3.9, pypy3.10
  - windows: 3.7, 3.8, 3.9, 3.10, 3.11, 3.12

# 0.3.1

- musl wheels (#26)
- set limits on authorizer (#16)

# 0.3.0

- biscuit-rust 5.0.0
- support for `der` format for key pairs (#15)
- add type stubs (#13)

# 0.2.1

- support for `UnverifiedBiscuit`
- support for snapshots
- biscuit-rust 4.0.0

# 0.2.0

- support for root key id (#5)
- support for binding public keys in individual statements (#7)
- merge `add_code` and `add_code_with_parameters` in builders

# 0.1.0

Initial release

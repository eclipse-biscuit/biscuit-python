"""
Type stubs for lib.rs
"""

from __future__ import annotations
from datetime import timedelta
from typing_extensions import disjoint_base
from typing import Callable, Optional, Mapping, Any, List, Literal, Set, Union, TypeAlias, final

__all__ = [
    "PublicKey",
    "PrivateKey",
    "Biscuit",
    "BiscuitBuilder",
    "BlockBuilder",
    "Authorizer",
    "AuthorizerBuilder",
    "AuthorizerLimits",
    "Fact",
    "Rule",
    "Check",
    "Policy",
    "UnverifiedBiscuit",
    "Algorithm",
    "ThirdPartyRequest",
    "ThirdPartyBlock",
    "DeserializationLimits",
    "BlockLimits",
    "CheckKind",
    "TermType",
    "MapKeyType",
    "UnaryOpKind",
    "BinaryOpKind",
    "ScopeKind",
    "BiscuitError",
    "DataLogError",
    "AuthorizationError",
    "UnauthorizedError",
    "RunLimitError",
    "UnexpectedQueryResultError",
    "ParseError",
    "MatchedPolicy",
    "FailedCheck",
    "BiscuitBuildError",
    "BiscuitBlockError",
    "BiscuitValidationError",
    "BiscuitSerializationError",
    "Parameters",
    "ScopeParameters",
    "PublicKeyProvider",
    "ExternFunc",
    "Term",
]

# Base class for the exceptions raised by biscuit_auth
#
# Exceptions can only be raised by the library: they can't be instantiated from python
@disjoint_base
class BiscuitError(Exception):
    # The kind of error, as a snake_case name (e.g. `"unknown_public_key"`, `"parse_error"`)
    kind: str

# Invalid datalog, or a value that can't be converted to or from a datalog term
class DataLogError(BiscuitError):
    # The datalog parse errors (empty if the error is not a parse error)
    parse_errors: List[ParseError]
    # The parameters used in the datalog code without a value
    missing_parameters: List[str]
    # The parameter values not used in the datalog code
    unused_parameters: List[str]

# Authorization or a query could not complete
class AuthorizationError(BiscuitError):
    pass

# The token was evaluated and rejected
class UnauthorizedError(AuthorizationError):
    # The policy that matched, or `None` if no policy matched
    matched_policy: Optional[MatchedPolicy]
    # The checks that failed
    failed_checks: List[FailedCheck]

# The evaluation exceeded the authorizer's runtime limits
class RunLimitError(AuthorizationError):
    pass

# A query did not return the expected number of facts
class UnexpectedQueryResultError(AuthorizationError):
    # The expected number of facts
    expected: int
    # The number of facts returned by the query
    actual: int

class BiscuitBuildError(BiscuitError):
    pass

# A token, a snapshot or a third-party request or block could not be deserialized or verified
class BiscuitValidationError(BiscuitError):
    # The index of the block exceeding the deserialization limits (0 is the authority block)
    block_id: Optional[int]
    # The deserialization limit that was exceeded, as a snake_case name (e.g. `"too_many_facts"`)
    limit: Optional[str]

class BiscuitSerializationError(BiscuitError):
    pass

class BiscuitBlockError(BiscuitError):
    pass

# A datalog parse error
@final
class ParseError:
    def __new__(cls, input: str, message: Optional[str] = None) -> ParseError: ...

    # The input remaining where the error happened
    @property
    def input(self) -> str: ...

    # The error message, if any
    @property
    def message(self) -> Optional[str]: ...

# The policy that matched during authorization
@final
class MatchedPolicy:
    def __new__(cls, kind: Literal["allow", "deny"], policy_id: int, code: Optional[str]) -> MatchedPolicy: ...

    # The kind of policy: `"allow"` or `"deny"`
    @property
    def kind(self) -> Literal["allow", "deny"]: ...

    # The index of the policy in the authorizer
    @property
    def policy_id(self) -> int: ...

    # The policy's datalog code (`None` if the policy could not be found in the authorizer)
    @property
    def code(self) -> Optional[str]: ...

# A check that failed during authorization
@final
class FailedCheck:
    def __new__(cls, block_id: Optional[int], check_id: int, code: str) -> FailedCheck: ...

    # The index of the block containing the check (`None` for checks from the authorizer)
    @property
    def block_id(self) -> Optional[int]: ...

    # The index of the check in its block (or in the authorizer)
    @property
    def check_id(self) -> int: ...

    # The check's datalog code
    @property
    def code(self) -> str: ...

# Also defined at runtime, in add_type_aliases (src/lib.rs). Keep both in sync.

#: A datalog term, as a python value: `int`, `str`, `bytes`, `bool`, `datetime` (with a timezone),
#: a `set` of those, a `list` of terms, or a `dict` with `str` or `int` keys and term values
Term: TypeAlias = Any
#: Values for the parameters (`{name}`) in a datalog snippet, indexed by parameter name
Parameters: TypeAlias = Optional[Mapping[str, Term]]
#: Public keys for the public key parameters (`trusting {name}`) in a datalog snippet, indexed by parameter name
ScopeParameters: TypeAlias = Optional[Mapping[str, PublicKey]]
#: A function selecting the root public key used to verify a token. It is called
#: with the token's root key id (or `None` if it does not have one)
PublicKeyProvider: TypeAlias = Callable[[Optional[int]], PublicKey]
#: An external function, called by the datalog `.extern::name()` operations. It is called
#: with one argument for unary operations and two for binary operations, and returns a term
ExternFunc: TypeAlias = Union[Callable[[Term], Term], Callable[[Term, Term], Term]]

@final
class Algorithm:
    Ed25519: Algorithm
    Secp256r1: Algorithm
    Secp384r1: Algorithm

@final
class BiscuitBuilder:
    # Create a builder from a datalog snippet and optional parameter values
    #
    # :param source: a datalog snippet
    # :type source: str, optional
    # :param parameters: values for the parameters in the datalog snippet
    # :type parameters: dict, optional
    # :param scope_parameters: public keys for the public key parameters in the datalog snippet
    # :type scope_parameters: dict, optional
    def __new__(
        cls,
        source: Optional[str] = None,
        parameters: Parameters = None,
        scope_parameters: ScopeParameters = None,
    ) -> BiscuitBuilder: ...

    # Build a biscuit token, using the provided private key to sign the authority block
    #
    # :param root: a keypair that will be used to sign the authority block
    # :type root: PrivateKey
    # :return: a biscuit token
    # :rtype: Biscuit
    def build(self, root: PrivateKey) -> Biscuit: ...

    # Add code to the builder, using the provided parameters.
    #
    # :param source: a datalog snippet
    # :type source: str, optional
    # :param parameters: values for the parameters in the datalog snippet
    # :type parameters: dict, optional
    # :param scope_parameters: public keys for the public key parameters in the datalog snippet
    # :type scope_parameters: dict, optional
    def add_code(
        self,
        source: str,
        parameters: Parameters = None,
        scope_parameters: ScopeParameters = None,
    ) -> None: ...

    # Add a single fact to the builder. A single fact can be built with
    # the `Fact` class and its constructor
    #
    # :param fact: a datalog fact
    # :type fact: Fact
    def add_fact(self, fact: Fact) -> None: ...

    # Add a single rule to the builder. A single rule can be built with
    # the `Rule` class and its constructor
    #
    # :param rule: a datalog rule
    # :type rule: Rule
    def add_rule(self, rule: Rule) -> None: ...

    # Add a single check to the builder. A single check can be built with
    # the `Check` class and its constructor
    #
    # :param check: a datalog check
    # :type check: Check
    def add_check(self, check: Check) -> None: ...

    # Merge a `BlockBuilder` in this `BiscuitBuilder`. The `BlockBuilder` parameter will not be modified
    #
    # :param builder: a datalog BlockBuilder
    # :type builder: BlockBuilder
    def merge(self, builder: BlockBuilder) -> None: ...

    # Set the root key identifier for this `BiscuitBuilder`
    #
    # :param root_key_id: the root key identifier
    # :type root_key_id: int
    def set_root_key_id(self, root_key_id: int) -> None: ...

@final
class Biscuit:
    # Creates a BiscuitBuilder
    #
    # :return: an empty BiscuitBuilder
    # :rtype: BiscuitBuilder
    @staticmethod
    def builder() -> BiscuitBuilder: ...

    # Deserializes a token from raw data
    #
    # This will check the signature using the provided root key (or function)
    #
    # :param data: raw biscuit bytes
    # :type data: bytes
    # :param root: either a public key or a function taking an integer (or `None`) and returning an public key
    # :type root: function,PublicKey
    # :param limits: restrictions on the features the token may contain
    # :type limits: DeserializationLimits, optional
    # :return: the parsed and verified biscuit
    # :rtype: Biscuit
    @classmethod
    def from_bytes(
        cls,
        data: bytes,
        root: PublicKey | PublicKeyProvider,
        limits: Optional[DeserializationLimits] = None,
    ) -> Biscuit: ...

    # Deserializes a token from URL safe base 64 data
    #
    # This will check the signature using the provided root key (or function)
    #
    # :param data: a (url-safe) base64-encoded string
    # :type data: str
    # :param root: either a public key or a function taking an integer (or `None`) and returning an public key
    # :type root: function,PublicKey
    # :param limits: restrictions on the features the token may contain
    # :type limits: DeserializationLimits, optional
    # :return: the parsed and verified biscuit
    # :rtype: Biscuit
    @classmethod
    def from_base64(
        cls,
        data: str,
        root: PublicKey | PublicKeyProvider,
        limits: Optional[DeserializationLimits] = None,
    ) -> Biscuit: ...

    # Serializes to raw bytes
    #
    # :return: the serialized biscuit
    # :rtype: bytes
    def to_bytes(self) -> bytes: ...

    # Serializes to URL safe base 64 data
    #
    # :return: the serialized biscuit
    # :rtype: str
    def to_base64(self) -> str: ...

    # Returns the root key identifier for this `Biscuit` (or `None` if there is none)
    #
    # :return: the root key identifier
    # :rtype: int
    def root_key_id(self) -> Optional[int]: ...

    # Returns the number of blocks in the token
    #
    # :return: the number of blocks
    # :rtype: int
    def block_count(self) -> int: ...

    # Prints a block's content as Datalog code
    #
    # :param index: the block index
    # :type index: int
    # :return: the code for the corresponding block
    # :rtype: str
    def block_source(self, index: int) -> str: ...

    # Create a new `Biscuit` by appending an attenuation block
    #
    # :param block: a builder for the new block
    # :type block: BlockBuilder
    # :return: the attenuated biscuit
    # :rtype: Biscuit
    def append(self, block: BlockBuilder) -> Biscuit: ...

    # Seals the token, preventing further attenuation
    #
    # :return: the sealed biscuit
    # :rtype: Biscuit
    def seal(self) -> Biscuit: ...

    # Create a new `Biscuit` by appending a third-party attenuation block
    #
    # :param external_key: the public key of the third-party that signed the block.
    # :type external_key: PublicKey
    # :param block: the third party block to append
    # :type block: ThirdPartyBlock
    # :return: the attenuated biscuit
    # :rtype: Biscuit
    def append_third_party(
        self,
        external_key: PublicKey,
        block: ThirdPartyBlock,
    ) -> Biscuit: ...

    # Create a third-party request for generating third-party blocks.
    #
    # :return: the third-party request
    # :rtype: ThirdPartyRequest
    def third_party_request(self) -> ThirdPartyRequest: ...

    # The revocation ids of the token, encoded as hexadecimal strings
    @property
    def revocation_ids(self) -> List[str]: ...

    # Get the external key of a block if it exists
    #
    # :param index: the block index
    # :type index: int
    # :return: the public key if it exists
    # :rtype: PublicKey | None
    def block_external_key(self, index: int) -> Optional[PublicKey]: ...

    # The external keys of the token's blocks, in order (`None` for blocks that are not
    # third-party blocks)
    @property
    def external_public_keys(self) -> List[Optional[PublicKey]]: ...

# Runtime limits of the authorizer
@final
class AuthorizerLimits:
    max_facts: int
    max_iterations: int
    max_time: timedelta
    max_steps: int

@final
class AuthorizerBuilder:
    # Create a new authorizer from a datalog snippet and optional parameter values
    #
    # :param source: a datalog snippet
    # :type source: str, optional
    # :param parameters: values for the parameters in the datalog snippet
    # :type parameters: dict, optional
    # :param scope_parameters: public keys for the public key parameters in the datalog snippet
    # :type scope_parameters: dict, optional
    def __new__(
        cls,
        source: Optional[str] = None,
        parameters: Parameters = None,
        scope_parameters: ScopeParameters = None,
    ) -> AuthorizerBuilder: ...

    # Add code to the builder, using the provided parameters.
    #
    # :param source: a datalog snippet
    # :type source: str, optional
    # :param parameters: values for the parameters in the datalog snippet
    # :type parameters: dict, optional
    # :param scope_parameters: public keys for the public key parameters in the datalog snippet
    # :type scope_parameters: dict, optional
    def add_code(
        self,
        source: str,
        parameters: Parameters = None,
        scope_parameters: ScopeParameters = None,
    ) -> None: ...

    # Add a single fact to the authorizer. A single fact can be built with
    # the `Fact` class and its constructor
    #
    # :param fact: a datalog fact
    # :type fact: Fact
    def add_fact(self, fact: Fact) -> None: ...

    # Add a single rule to the authorizer. A single rule can be built with
    # the `Rule` class and its constructor
    #
    # :param rule: a datalog rule
    # :type rule: Rule
    def add_rule(self, rule: Rule) -> None: ...

    # Add a single check to the authorizer. A single check can be built with
    # the `Check` class and its constructor
    #
    # :param check: a datalog check
    # :type check: Check
    def add_check(self, check: Check) -> None: ...

    # Add a single policy to the authorizer. A single policy can be built with
    # the `Policy` class and its constructor
    #
    # :param policy: a datalog policy
    # :type policy: Policy
    def add_policy(self, policy: Policy) -> None: ...

    # Returns the runtime limits of the authorizer
    def limits(self) -> AuthorizerLimits: ...

    # Sets the runtime limits of the authorizer
    #
    # Those limits cover all the executions under the `authorize`, `query` and `query_all` methods
    def set_limits(self, limits: AuthorizerLimits) -> None: ...

    # adds a fact `time($current_time)` with the current time
    def set_time(self) -> None: ...

    # Merge another `AuthorizerBuilder` in this `AuthorizerBuilder`. The `AuthorizerBuilder` argument will not be modified
    #
    # :param builder: an AuthorizerBuilder
    # :type builder: AuthorizerBuilder
    def merge(self, builder: AuthorizerBuilder) -> None: ...

    # Merge a `BlockBuilder` in this `Authorizer`. The `BlockBuilder` will not be modified
    #
    # :param builder: a BlockBuilder
    # :type builder: BlockBuilder
    def merge_block(self, builder: BlockBuilder) -> None: ...

    # Register an external function, called by the datalog `.extern::name()` operations
    def register_extern_func(self, name: str, func: ExternFunc) -> None: ...

    # Register several external functions
    def register_extern_funcs(self, funcs: Mapping[str, ExternFunc]) -> None: ...

    # Replace all the registered external functions
    def set_extern_funcs(self, funcs: Mapping[str, ExternFunc]) -> None: ...

    # Take a snapshot of the authorizer builder and return it, base64-encoded
    #
    # :return: a snapshot as a base64-encoded string
    # :rtype: str
    def base64_snapshot(self) -> str: ...

    # Take a snapshot of the authorizer builder and return it, as raw bytes
    #
    # :return: a snapshot as raw bytes
    # :rtype: bytes
    def raw_snapshot(self) -> bytes: ...

    # Build an authorizer builder from a base64-encoded snapshot
    #
    # :param input: base64-encoded snapshot
    # :type input: str
    # :return: the authorizer builder
    # :rtype: AuthorizerBuilder
    @classmethod
    def from_base64_snapshot(cls, input: str) -> AuthorizerBuilder: ...

    # Build an authorizer builder from a snapshot's raw bytes
    #
    # :param input: raw snapshot bytes
    # :type input: bytes
    # :return: the authorizer builder
    # :rtype: AuthorizerBuilder
    @classmethod
    def from_raw_snapshot(cls, input: bytes) -> AuthorizerBuilder: ...

    # Build the `AuthorizerBuilder` with the provided `Biscuit`
    #
    # :param token: the token to authorize
    # :type token: Biscuit
    # :return: the authorizer
    # :rtype: Authorizer
    def build(self, token: Biscuit) -> Authorizer: ...

    # Build the `AuthorizerBuilder` without a token
    #
    # :return: the authorizer
    # :rtype: Authorizer
    def build_unauthenticated(self) -> Authorizer: ...

@final
class Authorizer:
    # Runs the authorization checks and policies
    #
    # Returns the index of the matching allow policy. Raises an `UnauthorizedError` carrying the
    # matched policy (if any) and the failed checks if the token is rejected, and a
    # `RunLimitError` if the evaluation exceeds the runtime limits
    #
    # :param limits: runtime limits overriding the authorizer's limits for this call
    # :type limits: AuthorizerLimits, optional
    # :return: the index of the matched allow rule
    # :rtype: int
    def authorize(self, limits: Optional[AuthorizerLimits] = None) -> int: ...

    # Query the authorizer by returning all the `Fact`s generated by the provided `Rule`. The generated facts won't be
    # added to the authorizer world.
    #
    # This function can be called before `authorize`, but in that case will only return facts that are directly defined,
    # not the facts generated by rules.
    #
    # :param rule: a rule that will be ran against the authorizer contents
    # :type rule: Rule
    # :param limits: runtime limits overriding the authorizer's limits for this call
    # :type limits: AuthorizerLimits, optional
    # :return: a list of generated facts
    # :rtype: list
    def query(self, rule: Rule, limits: Optional[AuthorizerLimits] = None) -> List[Fact]: ...

    # Query the authorizer by returning all the `Fact`s generated by the provided `Rule`, including
    # the facts generated by every block of the token. The generated facts won't be added to the
    # authorizer world.
    #
    # Unlike `query`, this ignores trust scopes: it sees facts from every block, not only the
    # ones from the authority block and the authorizer.
    #
    # :param rule: a rule that will be ran against the authorizer contents
    # :type rule: Rule
    # :param limits: runtime limits overriding the authorizer's limits for this call
    # :type limits: AuthorizerLimits, optional
    # :return: a list of generated facts
    # :rtype: list
    def query_all(self, rule: Rule, limits: Optional[AuthorizerLimits] = None) -> List[Fact]: ...

    # Query the authorizer like `query`, but expect exactly one result
    #
    # Raises an `UnexpectedQueryResultError` if the rule generates no facts or more than one
    #
    # :param rule: a rule that will be ran against the authorizer contents
    # :type rule: Rule
    # :param limits: runtime limits overriding the authorizer's limits for this call
    # :type limits: AuthorizerLimits, optional
    # :return: the generated fact
    # :rtype: Fact
    def query_exactly_one(self, rule: Rule, limits: Optional[AuthorizerLimits] = None) -> Fact: ...

    # The number of facts in the authorizer
    @property
    def fact_count(self) -> int: ...

    # The time spent evaluating Datalog so far (`None` if nothing was evaluated yet)
    @property
    def execution_time(self) -> Optional[timedelta]: ...

    # The number of fact generation iterations so far
    @property
    def iterations(self) -> int: ...

    # The number of Datalog steps taken so far
    #
    # A step is a fact matching a predicate of a rule body, given the variables already bound by
    # the previous predicates
    @property
    def elapsed_steps(self) -> int: ...

    # Take a snapshot of the authorizer and return it, base64-encoded
    #
    # :return: a snapshot as a base64-encoded string
    # :rtype: str
    def base64_snapshot(self) -> str: ...

    # Take a snapshot of the authorizer and return it, as raw bytes
    #
    # :return: a snapshot as raw bytes
    # :rtype: bytes
    def raw_snapshot(self) -> bytes: ...

    # Build an authorizer from a base64-encoded snapshot
    #
    # :param input: base64-encoded snapshot
    # :type input: str
    # :return: the authorizer
    # :rtype: Authorizer
    @classmethod
    def from_base64_snapshot(cls, input: str) -> Authorizer: ...

    # Build an authorizer from a snapshot's raw bytes
    #
    # :param input: raw snapshot bytes
    # :type input: bytes
    # :return: the authorizer
    # :rtype: Authorizer
    @classmethod
    def from_raw_snapshot(cls, input: bytes) -> Authorizer: ...

# Builder class allowing to create a block meant to be appended to an existing token
@final
class BlockBuilder:
    # Create a builder from a datalog snippet and optional parameter values
    #
    # :param source: a datalog snippet
    # :type source: str, optional
    # :param parameters: values for the parameters in the datalog snippet
    # :type parameters: dict, optional
    # :param scope_parameters: public keys for the public key parameters in the datalog snippet
    # :type scope_parameters: dict, optional
    def __new__(
        cls,
        source: Optional[str] = None,
        parameters: Parameters = None,
        scope_parameters: ScopeParameters = None,
    ) -> BlockBuilder: ...

    # Add a single fact to the builder. A single fact can be built with
    # the `Fact` class and its constructor
    #
    # :param fact: a datalog fact
    # :type fact: Fact
    def add_fact(self, fact: Fact) -> None: ...

    # Add a single rule to the builder. A single rule can be built with
    # the `Rule` class and its constructor
    #
    # :param rule: a datalog rule
    # :type rule: Rule
    def add_rule(self, rule: Rule) -> None: ...

    # Add a single check to the builder. A single check can be built with
    # the `Check` class and its constructor
    #
    # :param check: a datalog check
    # :type check: Check
    def add_check(self, check: Check) -> None: ...

    # Merge a `BlockBuilder` in this `BlockBuilder`. The `BlockBuilder` will not be modified
    #
    # :param builder: a datalog BlockBuilder
    # :type builder: BlockBuilder
    def merge(self, builder: BlockBuilder) -> None: ...

    # Add code to the builder, using the provided parameters.
    #
    # :param source: a datalog snippet
    # :type source: str, optional
    # :param parameters: values for the parameters in the datalog snippet
    # :type parameters: dict, optional
    # :param scope_parameters: public keys for the public key parameters in the datalog snippet
    # :type scope_parameters: dict, optional
    def add_code(
        self,
        source: str,
        parameters: Parameters = None,
        scope_parameters: ScopeParameters = None,
    ) -> None: ...

# public key
@final
class PublicKey:
    # Serializes a public key to raw bytes
    #
    # :return: the public key bytes
    # :rtype: bytes
    def to_bytes(self) -> bytes: ...

    # Serializes a public key to DER format
    #
    # :return: the public key DER bytes
    # :rtype: bytes
    def to_der(self) -> bytes: ...

    # Serializes a public key to PEM format
    #
    # :return: the public key PEM string
    # :rtype: str
    def to_pem(self) -> str: ...

    # Deserializes a public key from raw bytes
    #
    # :param data: the raw bytes
    # :type data: bytes
    # :param alg: the key algorithm
    # :type alg: Algorithm
    # :return: the public key
    # :rtype: PublicKey
    @classmethod
    def from_bytes(cls, data: bytes, alg: Algorithm) -> PublicKey: ...

    # Deserializes a public key from a hexadecimal string
    #
    # :param data: the hex-encoded string
    # :type data: str
    # :return: the public key
    # :rtype: PublicKey
    def __new__(cls, data: str) -> PublicKey: ...

    # Deserializes a public key from a DER buffer
    #
    # :param der: the DER buffer
    # :type der: bytes
    # :return: the public key
    # :rtype: PublicKey
    @classmethod
    def from_der(cls, der: bytes) -> PublicKey: ...

    # Deserializes a public key from a PEM string
    #
    # :param pem: the PEM string
    # :type pem: str
    # :return: the public key
    # :rtype: PublicKey
    @classmethod
    def from_pem(cls, pem: str) -> PublicKey: ...

    # The key's signature algorithm
    @property
    def algorithm(self) -> Algorithm: ...

# private key
@final
class PrivateKey:
    # Serializes a private key to raw bytes
    #
    # :return: the private key bytes
    # :rtype: bytes
    def to_bytes(self) -> bytes: ...

    # Serializes a private key to DER format
    #
    # :return: the private key DER bytes
    # :rtype: bytes
    def to_der(self) -> bytes: ...

    # Serializes a private key to PEM format
    #
    # :return: the private key PEM string
    # :rtype: str
    def to_pem(self) -> str: ...

    # Deserializes a private key from raw bytes
    #
    # :param data: the raw bytes
    # :type data: bytes
    # :param alg: the key algorithm
    # :type alg: Algorithm
    # :return: the private key
    # :rtype: PrivateKey
    @classmethod
    def from_bytes(cls, data: bytes, alg: Algorithm) -> PrivateKey: ...

    # Deserializes a private key from a hexadecimal string
    #
    # :param data: the hex-encoded string
    # :type data: str
    # :return: the private key
    # :rtype: PrivateKey
    def __new__(cls, data: str) -> PrivateKey: ...

    # Deserializes a private key from a DER buffer
    #
    # :param der: the DER buffer
    # :type der: bytes
    # :return: the private key
    # :rtype: PrivateKey
    @classmethod
    def from_der(cls, der: bytes) -> PrivateKey: ...

    # Deserializes a private key from a PEM string
    #
    # :param pem: the PEM string
    # :type pem: str
    # :return: the private key
    # :rtype: PrivateKey
    @classmethod
    def from_pem(cls, pem: str) -> PrivateKey: ...

    # Generate a random ed25519 private key
    @classmethod
    def random(cls) -> PrivateKey: ...

    # The public key part
    @property
    def public_key(self) -> PublicKey: ...

    # The key's signature algorithm
    @property
    def algorithm(self) -> Algorithm: ...

# A single datalog Fact
#
# :param source: a datalog fact (without the ending semicolon)
# :type source: str
# :param parameters: values for the parameters in the datalog fact
# :type parameters: dict, optional
@final
class Fact:
    # Build a datalog fact from the provided source and optional parameter values
    def __new__(cls, source: str, parameters: Parameters = None) -> Fact: ...

    # The fact name
    @property
    def name(self) -> str: ...

    # The fact terms
    @property
    def terms(self) -> List[Any]: ...

# A single datalog rule
#
# :param source: a datalog rule (without the ending semicolon)
# :type source: str
# :param parameters: values for the parameters in the datalog rule
# :type parameters: dict, optional
# :param scope_parameters: public keys for the public key parameters in the datalog rule
# :type scope_parameters: dict, optional
@final
class Rule:
    # Build a rule from the source and optional parameter values
    def __new__(
        cls,
        source: str,
        parameters: Parameters = None,
        scope_parameters: ScopeParameters = None,
    ) -> Rule: ...

# A single datalog check
#
# :param source: a datalog check (without the ending semicolon)
# :type source: str
# :param parameters: values for the parameters in the datalog check
# :type parameters: dict, optional
# :param scope_parameters: public keys for the public key parameters in the datalog check
# :type scope_parameters: dict, optional
@final
class Check:
    # Build a check from the source and optional parameter values
    def __new__(
        cls,
        source: str,
        parameters: Parameters = None,
        scope_parameters: ScopeParameters = None,
    ) -> Check: ...

# A single datalog policy
#
# :param source: a datalog policy (without the ending semicolon)
# :type source: str
# :param parameters: values for the parameters in the datalog policy
# :type parameters: dict, optional
# :param scope_parameters: public keys for the public key parameters in the datalog policy
# :type scope_parameters: dict, optional
@final
class Policy:
    # Build a check from the source and optional parameter values
    def __new__(
        cls,
        source: str,
        parameters: Parameters = None,
        scope_parameters: ScopeParameters = None,
    ) -> Policy: ...

# Representation of a biscuit token that has been parsed but not cryptographically verified
@final
class UnverifiedBiscuit:
    # Deserializes a token from raw data
    #
    # The signature will NOT be checked
    #
    # :param data: raw biscuit bytes
    # :type data: bytes
    # :param limits: restrictions on the features the token may contain
    # :type limits: DeserializationLimits, optional
    # :return: the parsed, unverified biscuit
    # :rtype: UnverifiedBiscuit
    @classmethod
    def from_bytes(
        cls, data: bytes, limits: Optional[DeserializationLimits] = None
    ) -> UnverifiedBiscuit: ...

    # Deserializes a token from URL safe base 64 data
    #
    # The signature will NOT be checked
    #
    # :param data: a (url-safe) base64-encoded string
    # :type data: str
    # :param limits: restrictions on the features the token may contain
    # :type limits: DeserializationLimits, optional
    # :return: the parsed, unverified biscuit
    # :rtype: UnverifiedBiscuit
    @classmethod
    def from_base64(
        cls, data: str, limits: Optional[DeserializationLimits] = None
    ) -> UnverifiedBiscuit: ...

    # Returns the root key identifier for this `UnverifiedBiscuit` (or `None` if there is none)
    #
    # :return: the root key identifier
    # :rtype: int
    def root_key_id(self) -> Optional[int]: ...

    # Returns the number of blocks in the token
    #
    # :return: the number of blocks
    # :rtype: int
    def block_count(self) -> int: ...

    # Prints a block's content as Datalog code
    #
    # :param index: the block index
    # :type index: int
    # :return: the code for the corresponding block
    # :rtype: str
    def block_source(self, index: int) -> str: ...

    # Create a new `UnverifiedBiscuit` by appending an attenuation block
    #
    # :param block: a builder for the new block
    # :type block: BlockBuilder
    # :return: the attenuated biscuit
    # :rtype: UnverifiedBiscuit
    def append(self, block: BlockBuilder) -> UnverifiedBiscuit: ...

    # Serializes to raw bytes
    #
    # :return: the serialized biscuit
    # :rtype: list
    def to_bytes(self) -> bytes: ...

    # Serializes to URL safe base 64 data
    #
    # :return: the serialized biscuit
    # :rtype: str
    def to_base64(self) -> str: ...

    # Seals the token, preventing further attenuation
    #
    # :return: the sealed biscuit
    # :rtype: UnverifiedBiscuit
    def seal(self) -> UnverifiedBiscuit: ...

    # Create a third-party request for generating third-party blocks.
    #
    # :return: the third-party request
    # :rtype: ThirdPartyRequest
    def third_party_request(self) -> ThirdPartyRequest: ...

    # Create a new `UnverifiedBiscuit` by appending a third-party attenuation block
    #
    # The block's signature is checked against this token, but the external key that signed
    # it is not: use `block_external_key` to check it.
    #
    # :param block: the third party block to append
    # :type block: ThirdPartyBlock
    # :return: the attenuated biscuit
    # :rtype: UnverifiedBiscuit
    def append_third_party(self, block: ThirdPartyBlock) -> UnverifiedBiscuit: ...

    # Get the external key of a block if it exists
    #
    # :param index: the block index
    # :type index: int
    # :return: the public key if it exists
    # :rtype: PublicKey | None
    def block_external_key(self, index: int) -> Optional[PublicKey]: ...

    # The external keys of the token's blocks, in order (`None` for blocks that are not
    # third-party blocks)
    @property
    def external_public_keys(self) -> List[Optional[PublicKey]]: ...

    # The revocation ids of the token, encoded as hexadecimal strings
    @property
    def revocation_ids(self) -> List[str]: ...

    # Verifies the token signature using the provided root key (or function)
    #
    # :param root: either a public key or a function taking an integer (or `None`) and returning an public key
    # :type root: function,PublicKey
    # :return: the verified biscuit
    # :rtype: Biscuit
    def verify(self, root: PublicKey | PublicKeyProvider) -> Biscuit: ...

# Third party block request
@final
class ThirdPartyRequest:
    # Deserializes a third-party request from raw bytes
    #
    # :param data: raw request bytes
    # :type data: bytes
    # :return: the third-party request
    # :rtype: ThirdPartyRequest
    @classmethod
    def from_bytes(cls, data: bytes) -> ThirdPartyRequest: ...

    # Deserializes a third-party request from URL safe base 64 data
    #
    # :param data: a (url-safe) base64-encoded string
    # :type data: str
    # :return: the third-party request
    # :rtype: ThirdPartyRequest
    @classmethod
    def from_base64(cls, data: str) -> ThirdPartyRequest: ...

    # Serializes to raw bytes
    #
    # :return: the serialized request
    # :rtype: list
    def to_bytes(self) -> bytes: ...

    # Serializes to URL safe base 64 data
    #
    # :return: the serialized request
    # :rtype: str
    def to_base64(self) -> str: ...

    # Create a third-party block
    #
    # :param private_key: the third-party's private key used to sign the block
    # :type external_key: PrivateKey
    # :param block: the block builder to be signed
    # :type block: BlockBuilder
    # :return: a signed block that can be appended to a Biscuit
    # :rtype: ThirdPartyBlock
    def create_block(
        self,
        private_key: PrivateKey,
        block: BlockBuilder
    ) -> ThirdPartyBlock: ...

# Third party block contents
@final
class ThirdPartyBlock:
    # Deserializes a third-party block from raw bytes
    #
    # The block's signature is checked when it is appended to a token
    #
    # :param data: raw block bytes
    # :type data: bytes
    # :return: the third-party block
    # :rtype: ThirdPartyBlock
    @classmethod
    def from_bytes(cls, data: bytes) -> ThirdPartyBlock: ...

    # Deserializes a third-party block from URL safe base 64 data
    #
    # The block's signature is checked when it is appended to a token
    #
    # :param data: a (url-safe) base64-encoded string
    # :type data: str
    # :return: the third-party block
    # :rtype: ThirdPartyBlock
    @classmethod
    def from_base64(cls, data: str) -> ThirdPartyBlock: ...

    # Serializes to raw bytes
    #
    # :return: the serialized block
    # :rtype: list
    def to_bytes(self) -> bytes: ...

    # Serializes to URL safe base 64 data
    #
    # :return: the serialized block
    # :rtype: str
    def to_base64(self) -> str: ...

# Kind of a datalog check, as used in `BlockLimits.allowed_check_kinds`
@final
class CheckKind:
    One: CheckKind
    All: CheckKind
    Reject: CheckKind

# Type of a datalog term, as used in `BlockLimits.allowed_term_types`
@final
class TermType:
    Integer: TermType
    String: TermType
    Date: TermType
    Bytes: TermType
    Bool: TermType
    Set: TermType
    Null: TermType
    Array: TermType
    Map: TermType

# Type of a map key, as used in `BlockLimits.allowed_map_key_types`
@final
class MapKeyType:
    Integer: MapKeyType
    String: MapKeyType

# Kind of a unary operation, as used in `BlockLimits.allowed_unary_ops`
@final
class UnaryOpKind:
    Negate: UnaryOpKind
    Parens: UnaryOpKind
    Length: UnaryOpKind
    TypeOf: UnaryOpKind
    Ffi: UnaryOpKind

# Kind of a binary operation, as used in `BlockLimits.allowed_binary_ops`
@final
class BinaryOpKind:
    LessThan: BinaryOpKind
    GreaterThan: BinaryOpKind
    LessOrEqual: BinaryOpKind
    GreaterOrEqual: BinaryOpKind
    Equal: BinaryOpKind
    Contains: BinaryOpKind
    Prefix: BinaryOpKind
    Suffix: BinaryOpKind
    Regex: BinaryOpKind
    Add: BinaryOpKind
    Sub: BinaryOpKind
    Mul: BinaryOpKind
    Div: BinaryOpKind
    And: BinaryOpKind
    Or: BinaryOpKind
    Intersection: BinaryOpKind
    Union: BinaryOpKind
    BitwiseAnd: BinaryOpKind
    BitwiseOr: BinaryOpKind
    BitwiseXor: BinaryOpKind
    NotEqual: BinaryOpKind
    HeterogeneousEqual: BinaryOpKind
    HeterogeneousNotEqual: BinaryOpKind
    LazyAnd: BinaryOpKind
    LazyOr: BinaryOpKind
    All: BinaryOpKind
    Any: BinaryOpKind
    Get: BinaryOpKind
    Ffi: BinaryOpKind
    TryOr: BinaryOpKind

# Kind of trusted scope, as used in `BlockLimits.allowed_trusting_scopes`
@final
class ScopeKind:
    Authority: ScopeKind
    Previous: ScopeKind
    Ed25519PublicKey: ScopeKind
    Secp256r1PublicKey: ScopeKind
    Secp384r1PublicKey: ScopeKind

# The features allowed within a single block of a token
#
# Sets are optional: `None` means that any valid element is allowed.
@final
class BlockLimits:
    allow_closures: bool
    max_block_size: int
    max_facts: int
    max_rules: int
    max_checks: int
    max_symbols_per_block: int
    max_public_keys_per_block: int
    max_context_length: int
    max_queries_per_check: int
    max_predicates_per_body: int
    max_expressions_per_body: int
    max_ops_per_expression: int
    max_terms_per_predicate: int
    max_name_length: int
    max_bytes_length: int
    max_string_length: int
    max_set_length: int
    max_array_length: int
    max_map_length: int
    allowed_check_kinds: Optional[Set[CheckKind]]
    allowed_term_types: Optional[Set[TermType]]
    allowed_map_key_types: Optional[Set[MapKeyType]]
    allowed_unary_ops: Optional[Set[UnaryOpKind]]
    allowed_binary_ops: Optional[Set[BinaryOpKind]]
    allowed_trusting_scopes: Optional[Set[ScopeKind]]
    allowed_unary_external_functions: Optional[Set[str]]
    allowed_binary_external_functions: Optional[Set[str]]

    # Limits which allow all features
    #
    # :return: the limits
    # :rtype: BlockLimits
    @staticmethod
    def allow_everything() -> BlockLimits: ...

    # Limits which allow no features
    #
    # :return: the limits
    # :rtype: BlockLimits
    @staticmethod
    def allow_nothing() -> BlockLimits: ...

# Restrictions on the features a token may contain, enforced while it is deserialized
#
# Sets are optional: `None` means that any valid element is allowed.
@final
class DeserializationLimits:
    allow_attenuations_with_external_signatures: bool
    allow_attenuations_without_external_signatures: bool
    allow_sealed_tokens: bool
    allow_unsealed_tokens: bool
    max_token_size: int
    max_blocks: int
    min_signature_version: int
    allowed_internal_signing_algorithms: Optional[Set[Algorithm]]
    allowed_external_signing_algorithms: Optional[Set[Algorithm]]
    authority: BlockLimits
    attenuations: BlockLimits

    # Limits which allow all features
    #
    # :return: the limits
    # :rtype: DeserializationLimits
    @staticmethod
    def allow_everything() -> DeserializationLimits: ...

    # Limits which allow no features
    #
    # :return: the limits
    # :rtype: DeserializationLimits
    @staticmethod
    def allow_nothing() -> DeserializationLimits: ...

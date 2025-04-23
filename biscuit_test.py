import json
import os
import pickle
from datetime import datetime, timedelta, timezone

import pytest

from biscuit_auth import Algorithm, Authorizer, AuthorizationError, AuthorizerBuilder, BinaryOpKind, Biscuit, BiscuitBuildError, BiscuitBlockError, BiscuitBuilder, BiscuitError, BiscuitSerializationError, BiscuitValidationError, BlockBuilder, DataLogError, BlockLimits, Check, CheckKind, DeserializationLimits, FailedCheck, Fact, MapKeyType, MatchedPolicy, ParseError, Policy, PrivateKey, PublicKey, Rule, ScopeKind, TermType, ThirdPartyBlock, ThirdPartyRequest, UnaryOpKind, UnauthorizedError, UnexpectedQueryResultError, RunLimitError, UnverifiedBiscuit

def test_fact():
    fact = Fact('fact(1, true, "", "Test", hex:aabbcc, 2023-04-29T01:00:00Z)')
    assert fact.name == "fact"
    assert fact.terms == [1, True, "", "Test", b'\xaa\xbb\xcc', datetime(2023, 4, 29, 1, 0, 0, tzinfo = timezone.utc)]

def test_fact_collection_terms():
    assert Fact('fact({1, 2, 3})').terms == [{1, 2, 3}]
    assert Fact('fact([1, 2, 3])').terms == [[1, 2, 3]]
    assert Fact('fact({"a": 1, "b": 2})').terms == [{"a": 1, "b": 2}]
    assert Fact('fact({1: "x", 2: "y"})').terms == [{1: "x", 2: "y"}]
    assert Fact('fact(null)').terms == [None]
    assert Fact('fact([1, {2, 3}, {"k": [4, 5]}, null])').terms == [[1, {2, 3}, {"k": [4, 5]}, None]]

def test_query_collection_terms():
    # collection terms also convert cleanly when returned from an authorizer query
    builder = AuthorizerBuilder()
    builder.add_fact(Fact('data({1, 2, 3}, [4, 5], {"k": 6}, null)'))
    authorizer = builder.build_unauthenticated()

    facts = authorizer.query(Rule("res($s, $a, $m, $n) <- data($s, $a, $m, $n)"))
    assert len(facts) == 1
    assert facts[0].terms == [{1, 2, 3}, [4, 5], {"k": 6}, None]

def test_biscuit_builder():
    private_key = PrivateKey.random()
    pubkey = PublicKey("ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189")

    builder = BiscuitBuilder(
      """
        string({str});
        int({int});
        bool({bool});
        bytes({bytes});
        datetime({datetime});
        set({set});
        array({array});
        map({map});
        check if true trusting {pubkey};
      """,
      { 'str': "1234",
        'int': 1,
        'bool': True,
        'bytes': b'\xaa\xbb',
        'datetime': datetime(2023, 4, 3, 10, 0, 0, tzinfo = timezone.utc),
        'set': {2, 3},
        'array': [2, True, "Test", ["inner"]],
        'map': { 'key': [{12: "value"}]}
      },
      { 'pubkey': pubkey }
    )

    builder.add_fact(Fact("fact(false)"));
    builder.add_fact(Fact("fact({f})", { 'f': True }));
    builder.add_rule(Rule("head($var) <- fact($var, {f})", { 'f': True }));
    builder.add_rule(Rule(
        "head($var) <- fact($var, {f}) trusting {pubkey}",
        { 'f': True },
        { 'pubkey': pubkey }
    ));
    builder.add_check(Check("check if fact($var, {f})", { 'f': True }));
    builder.add_check(Check("check if fact($var, {f}) trusting {pubkey}", { 'f': True }, { 'pubkey': pubkey }));
    builder.merge(BlockBuilder('builder(true);'))

    builder.add_code("add_code(true);")
    builder.add_code("add_code(true, {f});", { 'f': True})
    builder.add_code("check if add_code(true, {f}) trusting {pubkey};", { 'f': True}, { 'pubkey': pubkey })

    assert repr(builder) == """// no root key id set
string("1234");
int(1);
bool(true);
bytes(hex:aabb);
datetime(2023-04-03T10:00:00Z);
set({2, 3});
array([2, true, "Test", ["inner"]]);
map({"key": [{12: "value"}]});
fact(false);
fact(true);
builder(true);
add_code(true);
add_code(true, true);
head($var) <- fact($var, true);
head($var) <- fact($var, true) trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;
check if true trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;
check if fact($var, true);
check if fact($var, true) trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;
check if add_code(true, true) trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;
"""

    builder.build(private_key)
    assert True

def test_heterogeneous_set():
    with pytest.raises(ValueError, match="set elements must have the same type"):
        Fact("set({set})", { 'set': {2, "Test"} })

def test_block_builder():
    pubkey = PublicKey("ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189")
    builder = BlockBuilder(
      """
        string({str});
        int({int});
        bool({bool});
        bytes({bytes});
        datetime({datetime});
        check if true trusting {pubkey};
      """,
      { 'str': "1234",
        'int': 1,
        'bool': True,
        'bytes': b'\xaa\xbb',
        'datetime': datetime(2023, 4, 3, 10, 0, 0, tzinfo = timezone.utc),
      },
      { 'pubkey': pubkey }
    )

    builder.add_fact(Fact("fact(false)"));
    builder.add_fact(Fact("fact({f})", { 'f': True }));
    builder.add_rule(Rule("head($var) <- fact($var, {f})", { 'f': True }));
    builder.add_rule(Rule(
        "head($var) <- fact($var, {f}) trusting {pubkey}",
        { 'f': True },
        { 'pubkey': pubkey }
    ));
    builder.add_check(Check("check if fact($var, {f})", { 'f': True }));
    builder.add_check(Check("check if fact($var, {f}) trusting {pubkey}", { 'f': True }, { 'pubkey': pubkey }));
    builder.merge(BlockBuilder('builder(true);'))
    builder.add_code("add_code(true);")
    builder.add_code("add_code(true, {f});", { 'f': True})
    builder.add_code("check if add_code(true, {f}) trusting {pubkey};", { 'f': True}, { 'pubkey': pubkey })

    assert repr(builder) == """string("1234");
int(1);
bool(true);
bytes(hex:aabb);
datetime(2023-04-03T10:00:00Z);
fact(false);
fact(true);
builder(true);
add_code(true);
add_code(true, true);
head($var) <- fact($var, true);
head($var) <- fact($var, true) trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;
check if true trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;
check if fact($var, true);
check if fact($var, true) trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;
check if add_code(true, true) trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;
"""

def test_authorizer_builder():
    pubkey = PublicKey("ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189")
    builder = AuthorizerBuilder(
      """
        string({str});
        int({int});
        bool({bool});
        bytes({bytes});
        datetime({datetime});
        check if true trusting {pubkey};
        allow if true;
        allow if true trusting {pubkey};
      """,
      { 'str': "1234",
        'int': 1,
        'bool': True,
        'bytes': b'\xaa\xbb',
        'datetime': datetime(2023, 4, 3, 10, 0, 0, tzinfo = timezone.utc),
      },
      { 'pubkey': pubkey }
    )

    builder.add_fact(Fact("fact(false)"));
    builder.add_fact(Fact("fact({f})", { 'f': True }));
    builder.add_rule(Rule("head($var) <- fact($var, {f})", { 'f': True }));
    builder.add_rule(Rule(
        "head($var) <- fact($var, {f}) trusting {pubkey}",
        { 'f': True },
        { 'pubkey': pubkey }
    ));
    builder.add_check(Check("check if fact($var, {f})", { 'f': True }));
    builder.add_check(Check("check if fact($var, {f}) trusting {pubkey}", { 'f': True }, { 'pubkey': pubkey }));
    builder.add_policy(Policy("allow if fact($var, {f})", { 'f': True}))
    builder.add_policy(Policy("allow if fact($var, {f}) trusting {pubkey}", { 'f': True}, { 'pubkey': pubkey }))
    builder.merge_block(BlockBuilder('builder(true);'))
    builder.merge(AuthorizerBuilder('builder(false);'))
    builder.add_code("add_code(true);")
    builder.add_code("add_code(true, {f});", { 'f': True})
    builder.add_code("check if add_code(true, {f}) trusting {pubkey};", { 'f': True}, { 'pubkey': pubkey })

    assert repr(builder) == """string("1234");
int(1);
bool(true);
bytes(hex:aabb);
datetime(2023-04-03T10:00:00Z);
fact(false);
fact(true);
builder(true);
builder(false);
add_code(true);
add_code(true, true);
head($var) <- fact($var, true);
head($var) <- fact($var, true) trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;
check if true trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;
check if fact($var, true);
check if fact($var, true) trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;
check if add_code(true, true) trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;
allow if true;
allow if true trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;
allow if fact($var, true);
allow if fact($var, true) trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;
"""


def test_authorizer_limits():
    auth = AuthorizerBuilder()
    limits = auth.limits()
    limits.max_time = timedelta(microseconds=2000)
    limits.max_steps = 42
    auth.set_limits(limits)
    limits = auth.limits()
    assert limits.max_time.microseconds == 2000
    assert limits.max_steps == 42


def test_key_selection():
    private_key = PrivateKey("ed25519-private/473b5189232f3f597b5c2f3f9b0d5e28b1ee4e7cce67ec6b7fbf5984157a6b97")
    other_private_key = PrivateKey.random()

    def choose_key(kid):
        if kid is None:
            return other_private_key.public_key
        elif kid == 1:
            return private_key.public_key
        else:
            raise Exception("Unknown key identifier")

    biscuit_builder0 = BiscuitBuilder("user({id})", { 'id': "1234" })
    token0 = biscuit_builder0.build(other_private_key).to_base64()
    biscuit_builder1 = BiscuitBuilder("user({id})", { 'id': "1234" })
    biscuit_builder1.set_root_key_id(1)
    token1 = biscuit_builder1.build(private_key).to_base64()
    biscuit_builder2 = BiscuitBuilder("user({id})", { 'id': "1234" })
    biscuit_builder2.set_root_key_id(2)
    token2 = biscuit_builder2.build(private_key).to_base64()


    Biscuit.from_base64(token0, choose_key)
    Biscuit.from_base64(token0, other_private_key.public_key)
    Biscuit.from_base64(token1, choose_key)
    try:
      Biscuit.from_base64(token2, choose_key)
    except:
      pass

def test_unauthorized_error():
    authorizer = AuthorizerBuilder("check if true; reject if true; allow if false; deny if true;").build_unauthenticated()
    with pytest.raises(UnauthorizedError) as excinfo:
        authorizer.authorize()

    error = excinfo.value
    assert isinstance(error, AuthorizationError)
    assert isinstance(error, BiscuitError)
    assert error.matched_policy == MatchedPolicy("deny", 1, "deny if true")
    assert error.failed_checks == [FailedCheck(None, 1, "reject if true")]
    assert error.kind == "unauthorized"
    assert "deny policy matched" in str(error)

    unpickled = pickle.loads(pickle.dumps(error))
    assert type(unpickled) is UnauthorizedError
    assert str(unpickled) == str(error)
    assert unpickled.matched_policy == error.matched_policy
    assert unpickled.failed_checks == error.failed_checks

def test_unauthorized_error_without_matching_policy():
    root = PrivateKey.random()
    token = BiscuitBuilder("user(\"1234\"); check if false").build(root)

    with pytest.raises(UnauthorizedError) as excinfo:
        AuthorizerBuilder("allow if user(\"5678\")").build(token).authorize()
    assert excinfo.value.kind == "no_matching_policy"
    assert excinfo.value.matched_policy is None
    assert excinfo.value.failed_checks == [FailedCheck(0, 0, "check if false")]

    with pytest.raises(UnauthorizedError) as excinfo:
        AuthorizerBuilder("allow if user($u)").build(token).authorize()
    assert excinfo.value.matched_policy == MatchedPolicy("allow", 0, "allow if user($u)")
    assert excinfo.value.failed_checks == [FailedCheck(0, 0, "check if false")]

def test_matched_policy_and_failed_check():
    policy = MatchedPolicy("allow", 0, "allow if user($u)")
    assert repr(policy) == "MatchedPolicy(kind='allow', policy_id=0, code='allow if user($u)')"
    assert pickle.loads(pickle.dumps(policy)) == policy
    assert hash(policy) == hash(MatchedPolicy("allow", 0, "allow if user($u)"))
    with pytest.raises(ValueError):
        MatchedPolicy("maybe", 0, "allow if true")

    assert repr(MatchedPolicy("deny", 1, None)) == "MatchedPolicy(kind='deny', policy_id=1, code=None)"

    check = FailedCheck(None, 2, "check all true")
    assert repr(check) == "FailedCheck(block_id=None, check_id=2, code='check all true')"
    assert pickle.loads(pickle.dumps(check)) == check

def test_exceptions_cannot_be_instantiated():
    for exception in [BiscuitError, DataLogError, AuthorizationError, UnauthorizedError, RunLimitError, UnexpectedQueryResultError, BiscuitBuildError, BiscuitBlockError, BiscuitValidationError, BiscuitSerializationError]:
        with pytest.raises(TypeError):
            exception("message")

def test_datalog_error():
    with pytest.raises(DataLogError) as excinfo:
        Fact("fact(")
    error = excinfo.value
    assert error.kind == "parse_error"
    assert error.parse_errors == [ParseError("", "missing term")]
    assert error.missing_parameters == []
    assert error.unused_parameters == []

    unpickled = pickle.loads(pickle.dumps(error))
    assert type(unpickled) is DataLogError
    assert unpickled.parse_errors == error.parse_errors

    with pytest.raises(DataLogError) as excinfo:
        BlockBuilder("fact({a})", {"b": 1})
    assert excinfo.value.kind == "parameters"
    assert excinfo.value.parse_errors == []
    assert excinfo.value.missing_parameters == ["a"]

    with pytest.raises(DataLogError) as excinfo:
        Fact("fact(true)", {"a": 1})
    assert excinfo.value.unused_parameters == ["a"]

    assert repr(ParseError("x", None)) == "ParseError(input='x', message=None)"
    assert pickle.loads(pickle.dumps(ParseError("x", "y"))) == ParseError("x", "y")

def test_validation_error():
    root = PrivateKey.random()
    token = BiscuitBuilder("user(\"1234\"); right(\"read\")").build(root)
    data = token.to_bytes()

    with pytest.raises(BiscuitValidationError) as excinfo:
        Biscuit.from_bytes(data, PrivateKey.random().public_key)
    assert excinfo.value.kind == "signature"
    assert excinfo.value.block_id is None
    assert excinfo.value.limit is None

    with pytest.raises(BiscuitValidationError) as excinfo:
        Biscuit.from_bytes(data, lambda kid: None)
    assert excinfo.value.kind == "unknown_public_key"

    limits = DeserializationLimits.allow_everything()
    limits.authority.max_facts = 1
    with pytest.raises(BiscuitValidationError) as excinfo:
        Biscuit.from_bytes(data, root.public_key, limits)
    assert excinfo.value.kind == "block_limit"
    assert excinfo.value.block_id == 0
    assert excinfo.value.limit == "too_many_facts"

    limits = DeserializationLimits.allow_everything()
    limits.max_token_size = 1
    with pytest.raises(BiscuitValidationError) as excinfo:
        Biscuit.from_bytes(data, root.public_key, limits)
    assert excinfo.value.kind == "token_limit"
    assert excinfo.value.block_id is None
    assert excinfo.value.limit == "token_too_large"

    unpickled = pickle.loads(pickle.dumps(excinfo.value))
    assert type(unpickled) is BiscuitValidationError
    assert (unpickled.kind, unpickled.limit) == ("token_limit", "token_too_large")

def test_unexpected_query_result_error():
    authorizer = AuthorizerBuilder("u(1); u(2);").build_unauthenticated()
    with pytest.raises(UnexpectedQueryResultError) as excinfo:
        authorizer.query_exactly_one(Rule("r($u) <- u($u)"))
    assert excinfo.value.kind == "unexpected_query_result"
    assert (excinfo.value.expected, excinfo.value.actual) == (1, 2)

def test_enums_can_be_pickled():
    for value in [CheckKind.Reject, TermType.Integer, MapKeyType.String, UnaryOpKind.Negate, BinaryOpKind.LessThan, ScopeKind.Authority]:
        assert pickle.loads(pickle.dumps(value)) == value

def test_exception_hierarchy():
    for exception in [DataLogError, AuthorizationError, BiscuitBuildError, BiscuitBlockError, BiscuitValidationError, BiscuitSerializationError]:
        assert issubclass(exception, BiscuitError)
    assert issubclass(UnauthorizedError, AuthorizationError)
    assert issubclass(RunLimitError, AuthorizationError)
    assert issubclass(UnexpectedQueryResultError, AuthorizationError)

def test_complete_lifecycle():
    private_key = PrivateKey("ed25519-private/473b5189232f3f597b5c2f3f9b0d5e28b1ee4e7cce67ec6b7fbf5984157a6b97")

    biscuit_builder = BiscuitBuilder("user({id})", { 'id': "1234" })

    for right in ["read", "write"]:
        biscuit_builder.add_fact(Fact("fact({right})", { 'right': right}))

    token = biscuit_builder.build(private_key).append(BlockBuilder('check if user($u)')).to_base64()

    parsedToken = Biscuit.from_base64(token, private_key.public_key)

    authorizer = AuthorizerBuilder("allow if user({id})", { 'id': "1234" })

    print(authorizer)
    authorizer = authorizer.build(parsedToken)

    policy = authorizer.authorize()

    assert policy == 0

    rule = Rule("u($id) <- user($id), $id == {id}", { 'id': "1234"})
    facts = authorizer.query(rule)

    assert len(facts) == 1
    assert facts[0].name == "u"
    assert facts[0].terms == ["1234"]

def test_snapshot():
    private_key = PrivateKey("ed25519-private/473b5189232f3f597b5c2f3f9b0d5e28b1ee4e7cce67ec6b7fbf5984157a6b97")

    biscuit_builder = BiscuitBuilder("user({id})", { 'id': "1234" })

    for right in ["read", "write"]:
        biscuit_builder.add_fact(Fact("fact({right})", { 'right': right}))

    token = biscuit_builder.build(private_key).append(BlockBuilder('check if user($u)')).to_base64()

    parsedToken = Biscuit.from_base64(token, private_key.public_key)

    authorizer = AuthorizerBuilder("allow if user({id})", { 'id': "1234" })

    print(authorizer)
    authorizer = authorizer.build(parsedToken)

    snapshot = authorizer.base64_snapshot()
    parsed = Authorizer.from_base64_snapshot(snapshot)
    assert repr(authorizer) == repr(parsed)

    policy = parsed.authorize()

    assert policy == 0

    rule = Rule("u($id) <- user($id), $id == {id}", { 'id': "1234"})
    facts = parsed.query(rule)

    assert len(facts) == 1
    assert facts[0].name == "u"
    assert facts[0].terms == ["1234"]

    raw_snapshot = authorizer.raw_snapshot()
    parsed_from_raw = Authorizer.from_raw_snapshot(raw_snapshot)
    assert repr(authorizer) == repr(parsed_from_raw)

    raw_policy = parsed_from_raw.authorize()

    assert raw_policy == 0

    rule = Rule("u($id) <- user($id), $id == {id}", { 'id': "1234"})
    raw_facts = parsed_from_raw.query(rule)

    assert len(raw_facts) == 1
    assert raw_facts[0].name == "u"
    assert raw_facts[0].terms == ["1234"]

def test_builder_snapshot():
    authorizer = AuthorizerBuilder("allow if user({id})", { 'id': "1234" })

    print(authorizer)

    snapshot = authorizer.base64_snapshot()
    parsed = AuthorizerBuilder.from_base64_snapshot(snapshot)
    assert repr(authorizer) == repr(parsed)

    raw_snapshot = authorizer.raw_snapshot()
    parsed_from_raw = AuthorizerBuilder.from_raw_snapshot(raw_snapshot)
    assert repr(authorizer) == repr(parsed_from_raw)

def test_public_keys():
    # Happy path (hex to bytes and back)
    public_key_from_hex = PublicKey("ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189")
    public_key_bytes = bytes(public_key_from_hex.to_bytes())
    public_key_from_bytes = PublicKey.from_bytes(public_key_bytes, Algorithm.Ed25519)
    assert repr(public_key_from_bytes) == "ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189"

    # Not valid hex
    with pytest.raises(ValueError):
        PublicKey("notarealkey")

    # Valid hex, but too short
    with pytest.raises(ValueError):
        PublicKey("ed25519/deadbeef1234")

    # Not enough bytes
    with pytest.raises(ValueError):
        PublicKey.from_bytes(b"1230fw9ia3", Algorithm.Ed25519)

def test_private_keys():
    # Happy path (hex to bytes and back)
    private_key_from_hex = PrivateKey("ed25519-private/12aca40167fbdd1a11037e9fd440e3d510d9d9dea70a6646aa4aaf84d718d75a")
    private_key_bytes = bytes(private_key_from_hex.to_bytes())
    private_key_from_bytes = PrivateKey.from_bytes(private_key_bytes, Algorithm.Ed25519)
    assert repr(private_key_from_bytes) == "ed25519-private/12aca40167fbdd1a11037e9fd440e3d510d9d9dea70a6646aa4aaf84d718d75a"

    # Not valid hex
    with pytest.raises(ValueError):
        PrivateKey("notarealkey")

    # Valid hex, but too short
    with pytest.raises(ValueError):
        PrivateKey("ed25519-private/deadbeef1234")

    # Not enough bytes
    with pytest.raises(ValueError):
        PrivateKey.from_bytes(b"1230fw9ia3", Algorithm.Ed25519)

def test_secp384r1_keys():
    private_key = PrivateKey("secp384r1-private/56db210dd85f44e13cca5988507bc024e5d7ad301158e063cde0436ac4285a1895ef3cffb73f3f871193540c2abef26d")
    public_key = PublicKey("secp384r1/03c6d60b6d2f5dfcf0573e7755d52de4c47ac777b1a001630b44523c1e47afb73a43634167779bf08f04fc581ab251c870")
    assert repr(private_key.public_key) == repr(public_key)
    assert repr(PrivateKey.from_bytes(bytes(private_key.to_bytes()), Algorithm.Secp384r1)) == repr(private_key)
    assert repr(PublicKey.from_bytes(bytes(public_key.to_bytes()), Algorithm.Secp384r1)) == repr(public_key)

    token = BiscuitBuilder('user("1234")').build(private_key).to_base64()
    authorizer = AuthorizerBuilder('allow if user("1234")').build(Biscuit.from_base64(token, public_key))
    assert authorizer.authorize() == 0

    limits = DeserializationLimits.allow_everything()
    limits.allowed_internal_signing_algorithms = {Algorithm.Ed25519}
    with pytest.raises(BiscuitValidationError):
        Biscuit.from_base64(token, public_key, limits)


def test_biscuit_inspection():
    private_key = PrivateKey.random()
    pubkey = PublicKey("ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189")

    builder = BiscuitBuilder(
      """
        test({bool});
        check if true trusting {pubkey};
      """,
      { 'bool': True },
      { 'pubkey': pubkey }
    )

    print(builder)
    token1 = builder.build(private_key)
    print(token1.to_base64())

    builder.set_root_key_id(42)
    token2 = builder.build(private_key).append(BlockBuilder('test(false);'))
    print(token2.to_base64())

    utoken1 = UnverifiedBiscuit.from_base64(token1.to_base64())
    utoken2 = UnverifiedBiscuit.from_base64(token2.to_base64())

    assert utoken1.root_key_id() is None
    assert utoken2.root_key_id() == 42

    assert utoken1.block_count() == 1
    assert utoken2.block_count() == 2

    assert utoken1.block_source(0) == "test(true);\ncheck if true trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;\n"

    assert utoken2.block_source(0) == "test(true);\ncheck if true trusting ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189;\n"
    assert utoken2.block_source(1) == "test(false);\n"

def test_biscuit_revocation_ids():
    public_key = PublicKey("ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189")

    token = Biscuit.from_base64("Ep8BCjUKB3VzZXJfaWQKBWFsaWNlCgVmaWxlMRgDIgoKCAiACBIDGIEIIg4KDAgHEgMYgQgSAxiCCBIkCAASINFHns5iUW6aZiXA0GoqXyrpvFXrquiRGBZjPy3VJPoHGkAC0oew5bIngBkvg1FThYPBf30CAOBksyofzweJnmT_sQ5N4yT1xevHLImmPkJDFyJs9VXrQtroGy_UY5z3WREIGsgBCl4KATAKATEYAyouCgsIBBIDCIMIEgIYABIHCAISAwiDCBIICIAIEgMIhAgSDAgHEgMIhAgSAwiDCDIkCiIKAggbEgcIAhIDCIMIEgYIAxICGAASCwgEEgMIgwgSAhgAEiQIABIg2QCord1Cw30xC2Oea3AuAOPZ2Mvm9-EQmV3zN7zXwQEaQCLnXqIAz3srYrOJKY_g3slzt_nH5U52w8QYEdcuqCxoInvJB5t9BZht4X75MBzM3Aj1AjRVOGmH0ebuQ5GxnwYagwEKGQoFZmlsZTIYAyIOCgwIBxIDGIEIEgMYhQgSJAgAEiAMOoeV68xL1RTh_y4VeK3DUDBP_gnlPSsckzo87Pf7ihpAFAo2Mf7K5VC1HlC5uCK5R_tIXIAHCzRIL6EWzepWAUAWSh0KlZtA_tinJ-L2LAtXY1dgxIjIvw7agO5ZFVjECSIiCiBuSznFYC0NJn8VmDlZmiq1GpBSOERAwHjLZoQJG_24NA==", public_key)
    utoken = UnverifiedBiscuit.from_base64("Ep8BCjUKB3VzZXJfaWQKBWFsaWNlCgVmaWxlMRgDIgoKCAiACBIDGIEIIg4KDAgHEgMYgQgSAxiCCBIkCAASINFHns5iUW6aZiXA0GoqXyrpvFXrquiRGBZjPy3VJPoHGkAC0oew5bIngBkvg1FThYPBf30CAOBksyofzweJnmT_sQ5N4yT1xevHLImmPkJDFyJs9VXrQtroGy_UY5z3WREIGsgBCl4KATAKATEYAyouCgsIBBIDCIMIEgIYABIHCAISAwiDCBIICIAIEgMIhAgSDAgHEgMIhAgSAwiDCDIkCiIKAggbEgcIAhIDCIMIEgYIAxICGAASCwgEEgMIgwgSAhgAEiQIABIg2QCord1Cw30xC2Oea3AuAOPZ2Mvm9-EQmV3zN7zXwQEaQCLnXqIAz3srYrOJKY_g3slzt_nH5U52w8QYEdcuqCxoInvJB5t9BZht4X75MBzM3Aj1AjRVOGmH0ebuQ5GxnwYagwEKGQoFZmlsZTIYAyIOCgwIBxIDGIEIEgMYhQgSJAgAEiAMOoeV68xL1RTh_y4VeK3DUDBP_gnlPSsckzo87Pf7ihpAFAo2Mf7K5VC1HlC5uCK5R_tIXIAHCzRIL6EWzepWAUAWSh0KlZtA_tinJ-L2LAtXY1dgxIjIvw7agO5ZFVjECSIiCiBuSznFYC0NJn8VmDlZmiq1GpBSOERAwHjLZoQJG_24NA==")

    assert token.revocation_ids == [
        "02d287b0e5b22780192f8351538583c17f7d0200e064b32a1fcf07899e64ffb10e4de324f5c5ebc72c89a63e424317226cf555eb42dae81b2fd4639cf7591108",
        "22e75ea200cf7b2b62b389298fe0dec973b7f9c7e54e76c3c41811d72ea82c68227bc9079b7d05986de17ef9301cccdc08f5023455386987d1e6ee4391b19f06",
        "140a3631fecae550b51e50b9b822b947fb485c80070b34482fa116cdea560140164a1d0a959b40fed8a727e2f62c0b57635760c488c8bf0eda80ee591558c409"
    ]
    assert utoken.revocation_ids == [
        "02d287b0e5b22780192f8351538583c17f7d0200e064b32a1fcf07899e64ffb10e4de324f5c5ebc72c89a63e424317226cf555eb42dae81b2fd4639cf7591108",
        "22e75ea200cf7b2b62b389298fe0dec973b7f9c7e54e76c3c41811d72ea82c68227bc9079b7d05986de17ef9301cccdc08f5023455386987d1e6ee4391b19f06",
        "140a3631fecae550b51e50b9b822b947fb485c80070b34482fa116cdea560140164a1d0a959b40fed8a727e2f62c0b57635760c488c8bf0eda80ee591558c409"
    ]

def test_unverified_biscuit_signature_check():
    public_key = PublicKey("ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189")

    utoken = UnverifiedBiscuit.from_base64("Ep8BCjUKB3VzZXJfaWQKBWFsaWNlCgVmaWxlMRgDIgoKCAiACBIDGIEIIg4KDAgHEgMYgQgSAxiCCBIkCAASINFHns5iUW6aZiXA0GoqXyrpvFXrquiRGBZjPy3VJPoHGkAC0oew5bIngBkvg1FThYPBf30CAOBksyofzweJnmT_sQ5N4yT1xevHLImmPkJDFyJs9VXrQtroGy_UY5z3WREIGsgBCl4KATAKATEYAyouCgsIBBIDCIMIEgIYABIHCAISAwiDCBIICIAIEgMIhAgSDAgHEgMIhAgSAwiDCDIkCiIKAggbEgcIAhIDCIMIEgYIAxICGAASCwgEEgMIgwgSAhgAEiQIABIg2QCord1Cw30xC2Oea3AuAOPZ2Mvm9-EQmV3zN7zXwQEaQCLnXqIAz3srYrOJKY_g3slzt_nH5U52w8QYEdcuqCxoInvJB5t9BZht4X75MBzM3Aj1AjRVOGmH0ebuQ5GxnwYagwEKGQoFZmlsZTIYAyIOCgwIBxIDGIEIEgMYhQgSJAgAEiAMOoeV68xL1RTh_y4VeK3DUDBP_gnlPSsckzo87Pf7ihpAFAo2Mf7K5VC1HlC5uCK5R_tIXIAHCzRIL6EWzepWAUAWSh0KlZtA_tinJ-L2LAtXY1dgxIjIvw7agO5ZFVjECSIiCiBuSznFYC0NJn8VmDlZmiq1GpBSOERAwHjLZoQJG_24NA==")

    utoken.verify(public_key)

def test_append_on_unverified():
    utoken = UnverifiedBiscuit.from_base64("Ep8BCjUKB3VzZXJfaWQKBWFsaWNlCgVmaWxlMRgDIgoKCAiACBIDGIEIIg4KDAgHEgMYgQgSAxiCCBIkCAASINFHns5iUW6aZiXA0GoqXyrpvFXrquiRGBZjPy3VJPoHGkAC0oew5bIngBkvg1FThYPBf30CAOBksyofzweJnmT_sQ5N4yT1xevHLImmPkJDFyJs9VXrQtroGy_UY5z3WREIGsgBCl4KATAKATEYAyouCgsIBBIDCIMIEgIYABIHCAISAwiDCBIICIAIEgMIhAgSDAgHEgMIhAgSAwiDCDIkCiIKAggbEgcIAhIDCIMIEgYIAxICGAASCwgEEgMIgwgSAhgAEiQIABIg2QCord1Cw30xC2Oea3AuAOPZ2Mvm9-EQmV3zN7zXwQEaQCLnXqIAz3srYrOJKY_g3slzt_nH5U52w8QYEdcuqCxoInvJB5t9BZht4X75MBzM3Aj1AjRVOGmH0ebuQ5GxnwYagwEKGQoFZmlsZTIYAyIOCgwIBxIDGIEIEgMYhQgSJAgAEiAMOoeV68xL1RTh_y4VeK3DUDBP_gnlPSsckzo87Pf7ihpAFAo2Mf7K5VC1HlC5uCK5R_tIXIAHCzRIL6EWzepWAUAWSh0KlZtA_tinJ-L2LAtXY1dgxIjIvw7agO5ZFVjECSIiCiBuSznFYC0NJn8VmDlZmiq1GpBSOERAwHjLZoQJG_24NA==")

    utoken2 = utoken.append(BlockBuilder("check if true"))
    assert utoken2.block_source(3) == "check if true;\n"

def test_unverified_serialization_and_seal():
    root = PrivateKey.random()
    token = BiscuitBuilder("user(\"1234\")").build(root)

    utoken = UnverifiedBiscuit.from_base64(token.to_base64()).append(BlockBuilder("check if true"))
    assert UnverifiedBiscuit.from_bytes(utoken.to_bytes()).to_base64() == utoken.to_base64()

    verified = UnverifiedBiscuit.from_base64(utoken.to_base64()).verify(root.public_key)
    assert verified.block_count() == 2

    sealed = utoken.seal()
    with pytest.raises(BiscuitBuildError):
        sealed.append(BlockBuilder("check if true"))
    with pytest.raises(BiscuitBuildError):
        sealed.third_party_request()
    assert UnverifiedBiscuit.from_base64(sealed.to_base64()).verify(root.public_key).block_count() == 2

def test_unverified_third_party():
    root = PrivateKey.random()
    third_party = PrivateKey.random()
    token = BiscuitBuilder(
        "user(\"1234\"); check if group(\"admin\") trusting {tp}",
        scope_parameters={'tp': third_party.public_key},
    ).build(root)

    utoken = UnverifiedBiscuit.from_base64(token.to_base64())
    request = ThirdPartyRequest.from_base64(utoken.third_party_request().to_base64())
    block = request.create_block(third_party, BlockBuilder("group(\"admin\")"))

    utoken2 = utoken.append_third_party(ThirdPartyBlock.from_base64(block.to_base64()))
    assert utoken2.block_external_key(0) is None
    assert repr(utoken2.block_external_key(1)) == repr(third_party.public_key)
    assert [repr(k) if k else None for k in utoken2.external_public_keys] == [None, repr(third_party.public_key)]

    verified = utoken2.verify(root.public_key)
    assert AuthorizerBuilder("allow if user(\"1234\")").build(verified).authorize() == 0

    other = UnverifiedBiscuit.from_base64(BiscuitBuilder("user(\"5678\")").build(root).to_base64())
    with pytest.raises(BiscuitBuildError):
        other.append_third_party(block)


def test_keypair_from_private_key_der():
    private_key_der = bytes.fromhex("302e020100300506032b6570042204200499694d0da05dcac40052663e71d50c1539465f8926dfe92033cf7aaad53d65")
    private_key_hex = "ed25519-private/0499694d0da05dcac40052663e71d50c1539465f8926dfe92033cf7aaad53d65"
    private_key = PrivateKey.from_der(der=private_key_der)
    assert repr(private_key) == private_key_hex


def test_keypair_from_private_key_pem():
    private_key_pem = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIASZaU0NoF3KxABSZj5x1QwVOUZfiSbf6SAzz3qq1T1l\n-----END PRIVATE KEY-----"
    private_key_hex = "ed25519-private/0499694d0da05dcac40052663e71d50c1539465f8926dfe92033cf7aaad53d65"
    private_key = PrivateKey.from_pem(pem=private_key_pem)
    assert repr(private_key) == private_key_hex

def test_keys_to_der_and_pem():
    keys = [
        PrivateKey.random(),
        PrivateKey.from_bytes(bytes([1] * 32), Algorithm.Secp256r1),
        PrivateKey.from_bytes(bytes([1] * 48), Algorithm.Secp384r1),
    ]
    assert [k.algorithm for k in keys] == [Algorithm.Ed25519, Algorithm.Secp256r1, Algorithm.Secp384r1]
    assert [k.public_key.algorithm for k in keys] == [Algorithm.Ed25519, Algorithm.Secp256r1, Algorithm.Secp384r1]
    for private_key in keys:
        public_key = private_key.public_key

        assert type(private_key.to_der()) == bytes
        assert private_key.to_pem().startswith("-----BEGIN PRIVATE KEY-----\n")
        assert repr(PrivateKey.from_der(private_key.to_der())) == repr(private_key)
        assert repr(PrivateKey.from_pem(private_key.to_pem())) == repr(private_key)

        assert type(public_key.to_der()) == bytes
        assert public_key.to_pem().startswith("-----BEGIN PUBLIC KEY-----\n")
        assert repr(PublicKey.from_der(public_key.to_der())) == repr(public_key)
        assert repr(PublicKey.from_pem(public_key.to_pem())) == repr(public_key)

def test_authorizer_query_all_and_stats():
    root = PrivateKey.random()
    token = BiscuitBuilder("user(\"1234\")").build(root).append(BlockBuilder("x(1); x(2); check if user($u)"))
    authorizer = AuthorizerBuilder("allow if user($u); u($u) <- user($u)").build(token)

    assert authorizer.execution_time is None
    assert authorizer.iterations == 0
    assert authorizer.elapsed_steps == 0

    assert authorizer.query(Rule("r($x) <- x($x)")) == []
    assert sorted(f.terms[0] for f in authorizer.query_all(Rule("r($x) <- x($x)"))) == [1, 2]

    assert authorizer.authorize() == 0
    assert isinstance(authorizer.execution_time, timedelta)
    assert authorizer.iterations >= 1
    assert authorizer.elapsed_steps > 0

def test_authorizer_query_exactly_one_and_limits():
    root = PrivateKey.random()
    token = BiscuitBuilder("user(\"1234\"); right(\"read\"); right(\"write\")").build(root)
    builder = AuthorizerBuilder("allow if user($u); u($u) <- user($u)")
    authorizer = builder.build(token)

    assert authorizer.fact_count > 0
    assert authorizer.query_exactly_one(Rule("r($u) <- user($u)")).terms == ["1234"]
    with pytest.raises(UnexpectedQueryResultError):
        authorizer.query_exactly_one(Rule("r($r) <- right($r)"))
    with pytest.raises(UnexpectedQueryResultError):
        authorizer.query_exactly_one(Rule("r($r) <- missing($r)"))

    limits = builder.limits()
    limits.max_steps = 1
    with pytest.raises(RunLimitError) as excinfo:
        authorizer.query(Rule("r($r) <- right($r)"), limits)
    assert excinfo.value.kind == "too_many_steps"
    with pytest.raises(RunLimitError):
        authorizer.query_all(Rule("r($r) <- right($r)"), limits)
    with pytest.raises(RunLimitError):
        authorizer.query_exactly_one(Rule("r($u) <- user($u), right(\"read\")"), limits=limits)
    with pytest.raises(RunLimitError):
        builder.build(token).authorize(limits)

    assert len(authorizer.query(Rule("r($r) <- right($r)"))) == 2
    assert authorizer.authorize() == 0

def test_extern_func():
    def test(left, right):
        if left == right:
            return True
        else:
            return False

    authorizer = AuthorizerBuilder("""
    check if 2.extern::other();
    allow if 1.extern::test(1);
    """)
    authorizer.register_extern_funcs({
      'test': test,
      'other': lambda x : x == 2,
    })
    policy = authorizer.build_unauthenticated().authorize()
    assert policy == 0

def test_seal_and_root_key_id():
    root = PrivateKey.random()
    builder = BiscuitBuilder("user(\"1234\")")
    builder.set_root_key_id(12)
    token = builder.build(root).append(BlockBuilder("check if true"))
    assert token.root_key_id() == 12
    assert BiscuitBuilder("user(\"1234\")").build(root).root_key_id() is None

    sealed = token.seal()
    assert sealed.block_count() == 2
    with pytest.raises(BiscuitBuildError):
        sealed.append(BlockBuilder("check if true"))
    with pytest.raises(BiscuitBuildError):
        sealed.seal()

    parsed = Biscuit.from_base64(sealed.to_base64(), lambda kid: root.public_key)
    assert AuthorizerBuilder("allow if user(\"1234\")").build(parsed).authorize() == 0

def test_append_third_party():
    root_private_key = PrivateKey.random()
    biscuit_builder = BiscuitBuilder("user({id})", { 'id': "1234" })
    biscuit = biscuit_builder.build(root_private_key)

    third_party_private_key = PrivateKey.random()
    new_block = BlockBuilder("external_fact({fact})", { 'fact': "56" })
    third_party_request = biscuit.third_party_request()
    third_party_block = third_party_request.create_block(third_party_private_key, new_block)
    biscuit_with_third_party_block = biscuit.append_third_party(third_party_private_key.public_key, third_party_block)

    assert repr(biscuit_with_third_party_block.block_external_key(1)) == repr(third_party_private_key.public_key)
    assert [repr(k) if k else None for k in biscuit_with_third_party_block.external_public_keys] == [None, repr(third_party_private_key.public_key)]

def test_third_party_serialization():
    root_private_key = PrivateKey.random()
    biscuit = BiscuitBuilder("user({id})", { 'id': "1234" }).build(root_private_key)

    third_party_private_key = PrivateKey.random()
    request = ThirdPartyRequest.from_base64(biscuit.third_party_request().to_base64())
    assert ThirdPartyRequest.from_bytes(request.to_bytes()).to_base64() == request.to_base64()

    request.create_block(third_party_private_key, BlockBuilder("external_fact(\"56\")"))
    third_party_block = request.create_block(third_party_private_key, BlockBuilder("external_fact(\"56\")"))
    serialized_block = third_party_block.to_base64()
    assert ThirdPartyBlock.from_bytes(third_party_block.to_bytes()).to_base64() == serialized_block

    biscuit_with_third_party_block = biscuit.append_third_party(
        third_party_private_key.public_key,
        ThirdPartyBlock.from_base64(serialized_block),
    )
    assert repr(biscuit_with_third_party_block.block_external_key(1)) == repr(third_party_private_key.public_key)

    with pytest.raises(BiscuitValidationError):
        ThirdPartyBlock.from_base64("not a block")

def test_read_third_party_facts():
    root_private_key = PrivateKey.random()
    biscuit_builder = BiscuitBuilder("user({id})", { 'id': "1234" })
    biscuit = biscuit_builder.build(root_private_key)

    third_party_private_key = PrivateKey.random()
    new_block = BlockBuilder("external_fact({fact})", { 'fact': "56" })
    third_party_request = biscuit.third_party_request()
    third_party_block = third_party_request.create_block(third_party_private_key, new_block)
    biscuit_with_third_party_block = biscuit.append_third_party(third_party_private_key.public_key, third_party_block)


    authorizer  = AuthorizerBuilder("allow if true").build(biscuit_with_third_party_block)
    rule = Rule(f"ext_fact($fact) <- external_fact($fact) trusting {third_party_private_key.public_key}")
    facts = authorizer.query(rule)

    assert facts[0].terms[0] == "56"

def test_deserialization_limits():
    root = PrivateKey.random()
    token = BiscuitBuilder('user("1234"); right("read"); right("write");').build(root)
    token = token.append(BlockBuilder("check if user($u)"))
    data = token.to_bytes()
    b64 = token.to_base64()

    assert Biscuit.from_bytes(data, root.public_key, DeserializationLimits.allow_everything()).block_count() == 2

    limits = DeserializationLimits.allow_everything()
    limits.max_blocks = 1
    with pytest.raises(BiscuitValidationError, match="too many blocks"):
        Biscuit.from_bytes(data, root.public_key, limits)
    with pytest.raises(BiscuitValidationError, match="too many blocks"):
        Biscuit.from_base64(b64, root.public_key, limits=limits)
    with pytest.raises(BiscuitValidationError, match="too many blocks"):
        Biscuit.from_base64(b64, lambda kid: root.public_key, limits)
    with pytest.raises(BiscuitValidationError, match="too many blocks"):
        UnverifiedBiscuit.from_base64(b64, limits)
    with pytest.raises(BiscuitValidationError, match="too many blocks"):
        UnverifiedBiscuit.from_bytes(data, limits)

    limits = DeserializationLimits.allow_everything()
    limits.authority.max_facts = 2
    with pytest.raises(BiscuitValidationError, match="block 0 .* too many facts"):
        Biscuit.from_bytes(data, root.public_key, limits)

    limits = DeserializationLimits.allow_everything()
    limits.attenuations.allowed_check_kinds = {CheckKind.All}
    with pytest.raises(BiscuitValidationError, match="block 1 .* check kind is not allowed"):
        Biscuit.from_bytes(data, root.public_key, limits)

    limits = DeserializationLimits.allow_everything()
    limits.allowed_internal_signing_algorithms = {Algorithm.Secp256r1}
    with pytest.raises(BiscuitValidationError):
        Biscuit.from_bytes(data, root.public_key, limits)

    assert DeserializationLimits.allow_nothing().authority.allowed_term_types == set()
    assert DeserializationLimits.allow_everything().authority.allowed_term_types is None

def test_block_limits():
    root = PrivateKey.random()
    external = PrivateKey.random()
    token = BiscuitBuilder("""
      data({1, 2});
      map({"a": 1});
      check if data($d), $d.length() > 1;
      check if group("admin") trusting {external};
    """, None, { 'external': external.public_key }).build(root)
    data = token.to_bytes()

    cases = [
        ("allowed_term_types", {TermType.Integer, TermType.String, TermType.Map}, "term type"),
        ("allowed_map_key_types", {MapKeyType.Integer}, "map key type"),
        ("allowed_unary_ops", {UnaryOpKind.Negate}, "unary operation"),
        ("allowed_binary_ops", {BinaryOpKind.LessThan}, "binary operation"),
        ("allowed_trusting_scopes", {ScopeKind.Authority}, "trusted scope"),
    ]
    for (field, value, message) in cases:
        limits = DeserializationLimits.allow_everything()
        setattr(limits.authority, field, value)
        with pytest.raises(BiscuitValidationError, match=message):
            Biscuit.from_bytes(data, root.public_key, limits)

    authority = BlockLimits.allow_everything()
    authority.allowed_term_types = {TermType.Integer, TermType.String, TermType.Set, TermType.Map}
    authority.allowed_map_key_types = {MapKeyType.String}
    authority.allowed_unary_ops = {UnaryOpKind.Length}
    authority.allowed_binary_ops = {BinaryOpKind.GreaterThan}
    authority.allowed_trusting_scopes = {ScopeKind.Ed25519PublicKey}
    limits = DeserializationLimits.allow_everything()
    limits.authority = authority
    assert Biscuit.from_bytes(data, root.public_key, limits).block_count() == 1

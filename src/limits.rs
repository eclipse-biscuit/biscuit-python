/*
 * SPDX-FileCopyrightText: 2022 Josh Wright, Clément Delafargue
 *
 * SPDX-License-Identifier: Apache-2.0
 */
use std::collections::HashSet;
use std::hash::Hash;

use ::biscuit_auth::limits;
use pyo3::prelude::*;
use pyo3::types::PyType;

use crate::PyAlgorithm;

/// Restrictions on the features a token may contain, enforced while it is deserialized
///
/// Settings which apply to the token as a whole are attributes of `DeserializationLimits`
/// itself, while settings which apply within each block are part of `BlockLimits`. Separate
/// `BlockLimits` are used for the authority block and for attenuation blocks, so that
/// attenuations can be restricted more tightly than the authority block.
///
/// Sets are optional: `None` means that any valid element is allowed.
///
/// Start from `DeserializationLimits.allow_everything()` and restrict only what you need, or
/// start from `DeserializationLimits.allow_nothing()` and enable only the features you need.
#[pyclass(name = "DeserializationLimits")]
pub struct PyDeserializationLimits {
    /// whether attenuation blocks may be signed by a third party
    #[pyo3(get, set)]
    pub allow_attenuations_with_external_signatures: bool,
    /// whether attenuation blocks may be signed without a third party
    #[pyo3(get, set)]
    pub allow_attenuations_without_external_signatures: bool,
    /// whether the token may be sealed
    #[pyo3(get, set)]
    pub allow_sealed_tokens: bool,
    /// whether the token may be unsealed
    #[pyo3(get, set)]
    pub allow_unsealed_tokens: bool,
    /// maximum size of the serialized token, in bytes
    #[pyo3(get, set)]
    pub max_token_size: usize,
    /// maximum number of blocks, including the authority block
    #[pyo3(get, set)]
    pub max_blocks: usize,
    /// minimum signature scheme version for each block
    #[pyo3(get, set)]
    pub min_signature_version: u32,
    /// signing algorithms allowed for the keys which sign each block of the token and its proof
    #[pyo3(get, set)]
    pub allowed_internal_signing_algorithms: Option<HashSet<PyAlgorithm>>,
    /// signing algorithms allowed for the third party keys which sign attenuation blocks
    #[pyo3(get, set)]
    pub allowed_external_signing_algorithms: Option<HashSet<PyAlgorithm>>,
    /// limits for the authority block
    #[pyo3(get, set)]
    pub authority: Py<PyBlockLimits>,
    /// limits for each attenuation block
    #[pyo3(get, set)]
    pub attenuations: Py<PyBlockLimits>,
}

#[pymethods]
impl PyDeserializationLimits {
    /// Limits which allow all features
    ///
    /// :return: the limits
    /// :rtype: DeserializationLimits
    #[staticmethod]
    pub fn allow_everything(py: Python<'_>) -> PyResult<Self> {
        Self::from_rust(py, limits::DeserializationLimits::allow_everything())
    }

    /// Limits which allow no features
    ///
    /// Future versions of this library may add settings, which will be disallowed by these
    /// limits: tokens accepted by limits built from these may be rejected after upgrading,
    /// until those features are enabled.
    ///
    /// :return: the limits
    /// :rtype: DeserializationLimits
    #[staticmethod]
    pub fn allow_nothing(py: Python<'_>) -> PyResult<Self> {
        Self::from_rust(py, limits::DeserializationLimits::allow_nothing())
    }
}

impl PyDeserializationLimits {
    fn from_rust(py: Python<'_>, limits: limits::DeserializationLimits) -> PyResult<Self> {
        Ok(PyDeserializationLimits {
            allow_attenuations_with_external_signatures: limits
                .allow_attenuations_with_external_signatures,
            allow_attenuations_without_external_signatures: limits
                .allow_attenuations_without_external_signatures,
            allow_sealed_tokens: limits.allow_sealed_tokens,
            allow_unsealed_tokens: limits.allow_unsealed_tokens,
            max_token_size: limits.max_token_size,
            max_blocks: limits.max_blocks,
            min_signature_version: limits.min_signature_version,
            allowed_internal_signing_algorithms: from_rust_set(
                limits.allowed_internal_signing_algorithms,
            )?,
            allowed_external_signing_algorithms: from_rust_set(
                limits.allowed_external_signing_algorithms,
            )?,
            authority: Py::new(py, PyBlockLimits::from_rust(limits.authority)?)?,
            attenuations: Py::new(py, PyBlockLimits::from_rust(limits.attenuations)?)?,
        })
    }

    pub fn to_rust(&self, py: Python<'_>) -> limits::DeserializationLimits {
        let mut limits = limits::DeserializationLimits::allow_everything();
        limits.allow_attenuations_with_external_signatures =
            self.allow_attenuations_with_external_signatures;
        limits.allow_attenuations_without_external_signatures =
            self.allow_attenuations_without_external_signatures;
        limits.allow_sealed_tokens = self.allow_sealed_tokens;
        limits.allow_unsealed_tokens = self.allow_unsealed_tokens;
        limits.max_token_size = self.max_token_size;
        limits.max_blocks = self.max_blocks;
        limits.min_signature_version = self.min_signature_version;
        limits.allowed_internal_signing_algorithms =
            to_rust_set(&self.allowed_internal_signing_algorithms);
        limits.allowed_external_signing_algorithms =
            to_rust_set(&self.allowed_external_signing_algorithms);
        limits.authority = self.authority.borrow(py).to_rust();
        limits.attenuations = self.attenuations.borrow(py).to_rust();
        limits
    }
}

/// The features allowed within a single block of a token
///
/// Sets are optional: `None` means that any valid element is allowed.
#[pyclass(name = "BlockLimits")]
pub struct PyBlockLimits {
    /// whether closures (used by `.all()`, `.any()`, `&&` and `||`) are allowed
    #[pyo3(get, set)]
    pub allow_closures: bool,
    /// maximum size of the serialized block, in bytes
    #[pyo3(get, set)]
    pub max_block_size: usize,
    /// maximum number of facts
    #[pyo3(get, set)]
    pub max_facts: usize,
    /// maximum number of rules
    #[pyo3(get, set)]
    pub max_rules: usize,
    /// maximum number of checks
    #[pyo3(get, set)]
    pub max_checks: usize,
    /// maximum number of symbols defined by the block
    #[pyo3(get, set)]
    pub max_symbols_per_block: usize,
    /// maximum number of public keys defined by the block
    #[pyo3(get, set)]
    pub max_public_keys_per_block: usize,
    /// maximum length of the block context
    #[pyo3(get, set)]
    pub max_context_length: usize,
    /// maximum number of queries in a check
    #[pyo3(get, set)]
    pub max_queries_per_check: usize,
    /// maximum number of predicates in a rule or query body
    #[pyo3(get, set)]
    pub max_predicates_per_body: usize,
    /// maximum number of expressions in a rule or query body
    #[pyo3(get, set)]
    pub max_expressions_per_body: usize,
    /// maximum number of operations in an expression
    #[pyo3(get, set)]
    pub max_ops_per_expression: usize,
    /// maximum number of terms in a fact or predicate
    #[pyo3(get, set)]
    pub max_terms_per_predicate: usize,
    /// maximum length of a name (predicate, variable, closure parameter or external function)
    #[pyo3(get, set)]
    pub max_name_length: usize,
    /// maximum length of a bytes value
    #[pyo3(get, set)]
    pub max_bytes_length: usize,
    /// maximum length of a string
    #[pyo3(get, set)]
    pub max_string_length: usize,
    /// maximum number of elements in a set
    #[pyo3(get, set)]
    pub max_set_length: usize,
    /// maximum number of elements in an array
    #[pyo3(get, set)]
    pub max_array_length: usize,
    /// maximum number of entries in a map
    #[pyo3(get, set)]
    pub max_map_length: usize,
    /// allowed check kinds
    #[pyo3(get, set)]
    pub allowed_check_kinds: Option<HashSet<PyCheckKind>>,
    /// allowed term types
    #[pyo3(get, set)]
    pub allowed_term_types: Option<HashSet<PyTermType>>,
    /// allowed map key types
    #[pyo3(get, set)]
    pub allowed_map_key_types: Option<HashSet<PyMapKeyType>>,
    /// allowed unary operations
    #[pyo3(get, set)]
    pub allowed_unary_ops: Option<HashSet<PyUnaryOpKind>>,
    /// allowed binary operations
    #[pyo3(get, set)]
    pub allowed_binary_ops: Option<HashSet<PyBinaryOpKind>>,
    /// allowed trusted scopes
    #[pyo3(get, set)]
    pub allowed_trusting_scopes: Option<HashSet<PyScopeKind>>,
    /// allowed external functions with one argument
    #[pyo3(get, set)]
    pub allowed_unary_external_functions: Option<HashSet<String>>,
    /// allowed external functions with two arguments
    #[pyo3(get, set)]
    pub allowed_binary_external_functions: Option<HashSet<String>>,
}

#[pymethods]
impl PyBlockLimits {
    /// Limits which allow all features
    ///
    /// :return: the limits
    /// :rtype: BlockLimits
    #[staticmethod]
    pub fn allow_everything() -> PyResult<Self> {
        Self::from_rust(limits::BlockLimits::allow_everything())
    }

    /// Limits which allow no features
    ///
    /// Future versions of this library may add settings, which will be disallowed by these
    /// limits.
    ///
    /// :return: the limits
    /// :rtype: BlockLimits
    #[staticmethod]
    pub fn allow_nothing() -> PyResult<Self> {
        Self::from_rust(limits::BlockLimits::allow_nothing())
    }
}

impl PyBlockLimits {
    fn from_rust(limits: limits::BlockLimits) -> PyResult<Self> {
        Ok(PyBlockLimits {
            allow_closures: limits.allow_closures,
            max_block_size: limits.max_block_size,
            max_facts: limits.max_facts,
            max_rules: limits.max_rules,
            max_checks: limits.max_checks,
            max_symbols_per_block: limits.max_symbols_per_block,
            max_public_keys_per_block: limits.max_public_keys_per_block,
            max_context_length: limits.max_context_length,
            max_queries_per_check: limits.max_queries_per_check,
            max_predicates_per_body: limits.max_predicates_per_body,
            max_expressions_per_body: limits.max_expressions_per_body,
            max_ops_per_expression: limits.max_ops_per_expression,
            max_terms_per_predicate: limits.max_terms_per_predicate,
            max_name_length: limits.max_name_length,
            max_bytes_length: limits.max_bytes_length,
            max_string_length: limits.max_string_length,
            max_set_length: limits.max_set_length,
            max_array_length: limits.max_array_length,
            max_map_length: limits.max_map_length,
            allowed_check_kinds: from_rust_set(limits.allowed_check_kinds)?,
            allowed_term_types: from_rust_set(limits.allowed_term_types)?,
            allowed_map_key_types: from_rust_set(limits.allowed_map_key_types)?,
            allowed_unary_ops: from_rust_set(limits.allowed_unary_ops)?,
            allowed_binary_ops: from_rust_set(limits.allowed_binary_ops)?,
            allowed_trusting_scopes: from_rust_set(limits.allowed_trusting_scopes)?,
            allowed_unary_external_functions: limits.allowed_unary_external_functions,
            allowed_binary_external_functions: limits.allowed_binary_external_functions,
        })
    }

    pub fn to_rust(&self) -> limits::BlockLimits {
        let mut limits = limits::BlockLimits::allow_everything();
        limits.allow_closures = self.allow_closures;
        limits.max_block_size = self.max_block_size;
        limits.max_facts = self.max_facts;
        limits.max_rules = self.max_rules;
        limits.max_checks = self.max_checks;
        limits.max_symbols_per_block = self.max_symbols_per_block;
        limits.max_public_keys_per_block = self.max_public_keys_per_block;
        limits.max_context_length = self.max_context_length;
        limits.max_queries_per_check = self.max_queries_per_check;
        limits.max_predicates_per_body = self.max_predicates_per_body;
        limits.max_expressions_per_body = self.max_expressions_per_body;
        limits.max_ops_per_expression = self.max_ops_per_expression;
        limits.max_terms_per_predicate = self.max_terms_per_predicate;
        limits.max_name_length = self.max_name_length;
        limits.max_bytes_length = self.max_bytes_length;
        limits.max_string_length = self.max_string_length;
        limits.max_set_length = self.max_set_length;
        limits.max_array_length = self.max_array_length;
        limits.max_map_length = self.max_map_length;
        limits.allowed_check_kinds = to_rust_set(&self.allowed_check_kinds);
        limits.allowed_term_types = to_rust_set(&self.allowed_term_types);
        limits.allowed_map_key_types = to_rust_set(&self.allowed_map_key_types);
        limits.allowed_unary_ops = to_rust_set(&self.allowed_unary_ops);
        limits.allowed_binary_ops = to_rust_set(&self.allowed_binary_ops);
        limits.allowed_trusting_scopes = to_rust_set(&self.allowed_trusting_scopes);
        limits.allowed_unary_external_functions = self.allowed_unary_external_functions.clone();
        limits.allowed_binary_external_functions = self.allowed_binary_external_functions.clone();
        limits
    }
}

fn from_rust_set<T, U>(set: Option<HashSet<T>>) -> PyResult<Option<HashSet<U>>>
where
    U: TryFrom<T, Error = PyErr> + Hash + Eq,
{
    set.map(|set| set.into_iter().map(U::try_from).collect())
        .transpose()
}

fn to_rust_set<T, U>(set: &Option<HashSet<T>>) -> Option<HashSet<U>>
where
    T: Copy + Into<U>,
    U: Hash + Eq,
{
    set.as_ref()
        .map(|set| set.iter().copied().map(Into::into).collect())
}

/// declares a python enum mirroring a (non exhaustive) rust enum, with conversions both ways
macro_rules! py_enum {
    ($(#[$meta:meta])* $py_name:literal, $name:ident, $rust:ty, { $($variant:ident => $rust_variant:expr),* $(,)? }) => {
        $(#[$meta])*
        #[pyclass(eq, eq_int, hash, frozen, name = $py_name, module = "biscuit_auth", from_py_object)]
        #[derive(PartialEq, Eq, Hash, Clone, Copy)]
        pub enum $name {
            $($variant),*
        }

        #[pymethods]
        impl $name {
            fn __reduce__<'py>(
                slf: &Bound<'py, Self>,
            ) -> PyResult<(Bound<'py, PyAny>, (Bound<'py, PyType>, &'static str))> {
                let name = match *slf.get() {
                    $($name::$variant => stringify!($variant)),*
                };
                Ok((
                    slf.py().import("builtins")?.getattr("getattr")?,
                    (slf.py().get_type::<Self>(), name),
                ))
            }
        }

        impl From<$name> for $rust {
            fn from(value: $name) -> Self {
                match value {
                    $($name::$variant => $rust_variant),*
                }
            }
        }

        impl TryFrom<$rust> for $name {
            type Error = PyErr;

            fn try_from(value: $rust) -> PyResult<Self> {
                $(if value == $rust_variant {
                    return Ok($name::$variant);
                })*
                Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "unsupported value: {value:?}"
                )))
            }
        }
    };
}

py_enum!(
    /// Kind of a datalog check, as used in `BlockLimits.allowed_check_kinds`
    "CheckKind", PyCheckKind, limits::CheckKind, {
    One => limits::CheckKind::One,
    All => limits::CheckKind::All,
    Reject => limits::CheckKind::Reject,
});

py_enum!(
    /// Type of a datalog term, as used in `BlockLimits.allowed_term_types`
    "TermType", PyTermType, limits::TermType, {
    Integer => limits::TermType::Integer,
    String => limits::TermType::String,
    Date => limits::TermType::Date,
    Bytes => limits::TermType::Bytes,
    Bool => limits::TermType::Bool,
    Set => limits::TermType::Set,
    Null => limits::TermType::Null,
    Array => limits::TermType::Array,
    Map => limits::TermType::Map,
});

py_enum!(
    /// Type of a map key, as used in `BlockLimits.allowed_map_key_types`
    "MapKeyType", PyMapKeyType, limits::MapKeyType, {
    Integer => limits::MapKeyType::Integer,
    String => limits::MapKeyType::String,
});

py_enum!(
    /// Kind of a unary operation, as used in `BlockLimits.allowed_unary_ops`
    "UnaryOpKind", PyUnaryOpKind, limits::UnaryOpKind, {
    Negate => limits::UnaryOpKind::Negate,
    Parens => limits::UnaryOpKind::Parens,
    Length => limits::UnaryOpKind::Length,
    TypeOf => limits::UnaryOpKind::TypeOf,
    Ffi => limits::UnaryOpKind::Ffi,
});

py_enum!(
    /// Kind of a binary operation, as used in `BlockLimits.allowed_binary_ops`
    "BinaryOpKind", PyBinaryOpKind, limits::BinaryOpKind, {
    LessThan => limits::BinaryOpKind::LessThan,
    GreaterThan => limits::BinaryOpKind::GreaterThan,
    LessOrEqual => limits::BinaryOpKind::LessOrEqual,
    GreaterOrEqual => limits::BinaryOpKind::GreaterOrEqual,
    Equal => limits::BinaryOpKind::Equal,
    Contains => limits::BinaryOpKind::Contains,
    Prefix => limits::BinaryOpKind::Prefix,
    Suffix => limits::BinaryOpKind::Suffix,
    Regex => limits::BinaryOpKind::Regex,
    Add => limits::BinaryOpKind::Add,
    Sub => limits::BinaryOpKind::Sub,
    Mul => limits::BinaryOpKind::Mul,
    Div => limits::BinaryOpKind::Div,
    And => limits::BinaryOpKind::And,
    Or => limits::BinaryOpKind::Or,
    Intersection => limits::BinaryOpKind::Intersection,
    Union => limits::BinaryOpKind::Union,
    BitwiseAnd => limits::BinaryOpKind::BitwiseAnd,
    BitwiseOr => limits::BinaryOpKind::BitwiseOr,
    BitwiseXor => limits::BinaryOpKind::BitwiseXor,
    NotEqual => limits::BinaryOpKind::NotEqual,
    HeterogeneousEqual => limits::BinaryOpKind::HeterogeneousEqual,
    HeterogeneousNotEqual => limits::BinaryOpKind::HeterogeneousNotEqual,
    LazyAnd => limits::BinaryOpKind::LazyAnd,
    LazyOr => limits::BinaryOpKind::LazyOr,
    All => limits::BinaryOpKind::All,
    Any => limits::BinaryOpKind::Any,
    Get => limits::BinaryOpKind::Get,
    Ffi => limits::BinaryOpKind::Ffi,
    TryOr => limits::BinaryOpKind::TryOr,
});

py_enum!(
    /// Kind of trusted scope, as used in `BlockLimits.allowed_trusting_scopes`
    "ScopeKind", PyScopeKind, limits::ScopeKind, {
    Authority => limits::ScopeKind::Authority,
    Previous => limits::ScopeKind::Previous,
    Ed25519PublicKey => limits::ScopeKind::PublicKey(limits::Algorithm::Ed25519),
    Secp256r1PublicKey => limits::ScopeKind::PublicKey(limits::Algorithm::Secp256r1),
    Secp384r1PublicKey => limits::ScopeKind::PublicKey(limits::Algorithm::Secp384r1),
});

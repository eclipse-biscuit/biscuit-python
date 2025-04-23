/*
 * SPDX-FileCopyrightText: 2022 Josh Wright, Clément Delafargue
 *
 * SPDX-License-Identifier: Apache-2.0
 */
use ::biscuit_auth::{builder, error};
use pyo3::exceptions::{PyException, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::*;
use pyo3::IntoPyObjectExt;
use pyo3::PyClass;
use serde::Serialize;

/// Base class for the exceptions raised by biscuit_auth
///
/// Exceptions can only be raised by the library: they can't be instantiated from python
#[pyclass(extends = PyException, subclass, module = "biscuit_auth")]
pub struct BiscuitError {}

#[pymethods]
impl BiscuitError {
    fn __reduce__<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
        let py = slf.py();
        (
            py.get_type::<BiscuitError>().getattr("_restore")?,
            (
                slf.get_type(),
                slf.getattr("args")?,
                slf.getattr("__dict__")?,
            ),
        )
            .into_bound_py_any(py)
    }

    /// Recreates an unpickled exception
    #[staticmethod]
    fn _restore<'py>(
        cls: &Bound<'py, PyType>,
        args: &Bound<'py, PyAny>,
        state: &Bound<'py, PyDict>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let py = cls.py();
        let class = ErrorClass::ALL
            .iter()
            .find(|class| class.type_object(py).is(cls))
            .ok_or_else(|| PyTypeError::new_err(format!("not a biscuit_auth exception: {cls}")))?;
        let exception = class.instantiate(py)?;
        exception.setattr("args", args)?;
        exception
            .getattr("__dict__")?
            .call_method1("update", (state,))?;
        Ok(exception)
    }
}

/// Builds the initializer of an exception, along with the ones of its base classes
trait ErrorInit: PyClass + Sized {
    fn init() -> PyClassInitializer<Self>;
}

impl ErrorInit for BiscuitError {
    fn init() -> PyClassInitializer<Self> {
        PyClassInitializer::from(BiscuitError {})
    }
}

macro_rules! error_classes {
    ($($(#[$meta:meta])* $name:ident($base:ident);)*) => {
        $(
            $(#[$meta])*
            #[pyclass(extends = $base, subclass, module = "biscuit_auth")]
            pub struct $name {}

            impl ErrorInit for $name {
                fn init() -> PyClassInitializer<Self> {
                    $base::init().add_subclass($name {})
                }
            }
        )*

        /// The exceptions raised by biscuit_auth
        #[allow(clippy::enum_variant_names)]
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub enum ErrorClass {
            $($name),*
        }

        impl ErrorClass {
            const ALL: &[ErrorClass] = &[$(ErrorClass::$name),*];

            fn type_object(self, py: Python<'_>) -> Bound<'_, PyType> {
                match self {
                    $(ErrorClass::$name => py.get_type::<$name>()),*
                }
            }

            fn instantiate(self, py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
                match self {
                    $(ErrorClass::$name => Ok(Bound::new(py, $name::init())?.into_any())),*
                }
            }
        }

        pub fn add_error_classes(m: &Bound<PyModule>) -> PyResult<()> {
            m.add_class::<BiscuitError>()?;
            $(m.add_class::<$name>()?;)*
            m.add_class::<PyParseError>()?;
            m.add_class::<PyMatchedPolicy>()?;
            m.add_class::<PyFailedCheck>()?;
            Ok(())
        }
    };
}

error_classes! {
    /// Invalid datalog, or a value that can't be converted to or from a datalog term
    DataLogError(BiscuitError);
    /// Authorization or a query could not complete
    AuthorizationError(BiscuitError);
    /// The token was evaluated and rejected
    UnauthorizedError(AuthorizationError);
    /// The evaluation exceeded the authorizer's runtime limits
    RunLimitError(AuthorizationError);
    /// A query did not return the expected number of facts
    UnexpectedQueryResultError(AuthorizationError);
    BiscuitBuildError(BiscuitError);
    /// A token, a snapshot or a third-party request or block could not be deserialized or verified
    BiscuitValidationError(BiscuitError);
    BiscuitSerializationError(BiscuitError);
    BiscuitBlockError(BiscuitError);
}

/// A datalog parse error
#[pyclass(name = "ParseError", module = "biscuit_auth", frozen, eq, hash)]
#[derive(PartialEq, Eq, Hash)]
pub struct PyParseError {
    /// The input remaining where the error happened
    #[pyo3(get)]
    input: String,
    /// The error message, if any
    #[pyo3(get)]
    message: Option<String>,
}

#[pymethods]
impl PyParseError {
    #[new]
    #[pyo3(signature = (input, message=None))]
    fn new(input: String, message: Option<String>) -> Self {
        PyParseError { input, message }
    }

    fn __reduce__<'py>(slf: &Bound<'py, Self>) -> (Bound<'py, PyType>, (String, Option<String>)) {
        let error = slf.get();
        (slf.get_type(), (error.input.clone(), error.message.clone()))
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "ParseError(input={}, message={})",
            PyString::new(py, &self.input).repr()?,
            self.message.clone().into_pyobject(py)?.repr()?,
        ))
    }
}

/// The policy that matched during authorization
#[pyclass(name = "MatchedPolicy", module = "biscuit_auth", frozen, eq, hash)]
#[derive(PartialEq, Eq, Hash)]
pub struct PyMatchedPolicy {
    /// The kind of policy: `"allow"` or `"deny"`
    #[pyo3(get)]
    kind: String,
    /// The index of the policy in the authorizer
    #[pyo3(get)]
    policy_id: usize,
    /// The policy's datalog code (`None` if the policy could not be found in the authorizer)
    #[pyo3(get)]
    code: Option<String>,
}

#[pymethods]
impl PyMatchedPolicy {
    #[new]
    fn new(kind: String, policy_id: usize, code: Option<String>) -> PyResult<Self> {
        if kind != "allow" && kind != "deny" {
            return Err(PyValueError::new_err(format!(
                "invalid policy kind: {kind:?}, expected \"allow\" or \"deny\""
            )));
        }
        Ok(PyMatchedPolicy {
            kind,
            policy_id,
            code,
        })
    }

    fn __reduce__<'py>(
        slf: &Bound<'py, Self>,
    ) -> (Bound<'py, PyType>, (String, usize, Option<String>)) {
        let policy = slf.get();
        (
            slf.get_type(),
            (policy.kind.clone(), policy.policy_id, policy.code.clone()),
        )
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "MatchedPolicy(kind={}, policy_id={}, code={})",
            PyString::new(py, &self.kind).repr()?,
            self.policy_id,
            self.code.clone().into_pyobject(py)?.repr()?,
        ))
    }
}

/// A check that failed during authorization
#[pyclass(name = "FailedCheck", module = "biscuit_auth", frozen, eq, hash)]
#[derive(PartialEq, Eq, Hash)]
pub struct PyFailedCheck {
    /// The index of the block containing the check (`None` for checks from the authorizer)
    #[pyo3(get)]
    block_id: Option<u32>,
    /// The index of the check in its block (or in the authorizer)
    #[pyo3(get)]
    check_id: u32,
    /// The check's datalog code
    #[pyo3(get)]
    code: String,
}

#[pymethods]
impl PyFailedCheck {
    #[new]
    fn new(block_id: Option<u32>, check_id: u32, code: String) -> Self {
        PyFailedCheck {
            block_id,
            check_id,
            code,
        }
    }

    fn __reduce__<'py>(slf: &Bound<'py, Self>) -> (Bound<'py, PyType>, (Option<u32>, u32, String)) {
        let check = slf.get();
        (
            slf.get_type(),
            (check.block_id, check.check_id, check.code.clone()),
        )
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "FailedCheck(block_id={}, check_id={}, code={})",
            self.block_id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "None".to_string()),
            self.check_id,
            PyString::new(py, &self.code).repr()?,
        ))
    }
}

impl From<error::FailedCheck> for PyFailedCheck {
    fn from(check: error::FailedCheck) -> Self {
        match check {
            error::FailedCheck::Block(check) => PyFailedCheck {
                block_id: Some(check.block_id),
                check_id: check.check_id,
                code: check.rule,
            },
            error::FailedCheck::Authorizer(check) => PyFailedCheck {
                block_id: None,
                check_id: check.check_id,
                code: check.rule,
            },
        }
    }
}

/// snake_case name of an error variant, as defined by biscuit-auth's serde encoding
fn variant_name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        Ok(serde_json::Value::Object(object)) => object
            .get("type")
            .and_then(|name| name.as_str())
            .unwrap_or_default()
            .to_string(),
        _ => String::new(),
    }
}

impl ErrorClass {
    /// Builds an exception with the given message, `kind` attribute and additional attributes
    pub fn new_err(
        self,
        kind: &str,
        message: impl Into<String>,
        attributes: Vec<(&str, Py<PyAny>)>,
    ) -> PyErr {
        Python::attach(|py| {
            let build = || -> PyResult<PyErr> {
                let exception = self.instantiate(py)?;
                exception.setattr("args", (message.into(),))?;
                exception.setattr("kind", kind)?;
                for (name, value) in attributes {
                    exception.setattr(name, value)?;
                }
                Ok(PyErr::from_value(exception))
            };
            build().unwrap_or_else(|e| e)
        })
    }

    /// Converts a biscuit-auth error into an exception of this class
    ///
    /// Authorization errors are refined into `UnauthorizedError`, `RunLimitError` and
    /// `UnexpectedQueryResultError`
    pub fn token_error(self, error: impl Into<error::Token>) -> PyErr {
        self.token_error_with_policies(error.into(), Vec::new)
    }

    /// Converts a biscuit-auth error into an exception of this class
    ///
    /// `policies` is only called when the error refers to a matched policy
    pub fn token_error_with_policies(
        self,
        error: error::Token,
        policies: impl FnOnce() -> Vec<builder::Policy>,
    ) -> PyErr {
        use error::{Format, Logic, RunLimit, Token};

        let message = error.to_string();
        let kind = match &error {
            Token::Format(e) => variant_name(e),
            Token::FailedLogic(e) => variant_name(e),
            Token::Language(e) => variant_name(e),
            Token::RunLimit(e) => variant_name(e),
            Token::Execution(e) => variant_name(e),
            e => variant_name(e),
        };

        Python::attach(|py| {
            let build = || -> PyResult<PyErr> {
                let (class, attributes): (ErrorClass, Vec<(&str, Py<PyAny>)>) = match (self, error)
                {
                    (
                        ErrorClass::AuthorizationError,
                        Token::FailedLogic(Logic::Unauthorized { policy, checks }),
                    ) => {
                        let (policy_kind, policy_id) = match policy {
                            error::MatchedPolicy::Allow(id) => ("allow", id),
                            error::MatchedPolicy::Deny(id) => ("deny", id),
                        };
                        let matched_policy = PyMatchedPolicy {
                            kind: policy_kind.to_string(),
                            policy_id,
                            code: policies().get(policy_id).map(|policy| policy.to_string()),
                        };
                        (
                            ErrorClass::UnauthorizedError,
                            vec![
                                ("matched_policy", matched_policy.into_py_any(py)?),
                                ("failed_checks", failed_checks(py, checks)?),
                            ],
                        )
                    }
                    (
                        ErrorClass::AuthorizationError,
                        Token::FailedLogic(Logic::NoMatchingPolicy { checks }),
                    ) => (
                        ErrorClass::UnauthorizedError,
                        vec![
                            ("matched_policy", py.None()),
                            ("failed_checks", failed_checks(py, checks)?),
                        ],
                    ),
                    (
                        ErrorClass::AuthorizationError,
                        Token::RunLimit(RunLimit::UnexpectedQueryResult(expected, actual)),
                    ) => (
                        ErrorClass::UnexpectedQueryResultError,
                        vec![
                            ("expected", expected.into_py_any(py)?),
                            ("actual", actual.into_py_any(py)?),
                        ],
                    ),
                    (ErrorClass::AuthorizationError, Token::RunLimit(_)) => {
                        (ErrorClass::RunLimitError, vec![])
                    }
                    (ErrorClass::BiscuitValidationError, error) => {
                        let (block_id, limit) = match error {
                            Token::Format(Format::TokenLimit(limit)) => {
                                (None, Some(variant_name(&limit)))
                            }
                            Token::Format(Format::BlockLimit { block_id, limit }) => {
                                (Some(block_id), Some(variant_name(&limit)))
                            }
                            _ => (None, None),
                        };
                        (
                            ErrorClass::BiscuitValidationError,
                            vec![
                                ("block_id", block_id.into_py_any(py)?),
                                ("limit", limit.into_py_any(py)?),
                            ],
                        )
                    }
                    (ErrorClass::DataLogError, error) => {
                        let (parse_errors, missing_parameters, unused_parameters) = match error {
                            Token::Language(biscuit_parser::error::LanguageError::ParseError(
                                errors,
                            )) => (
                                errors
                                    .errors
                                    .into_iter()
                                    .map(|error| PyParseError {
                                        input: error.input,
                                        message: error.message,
                                    })
                                    .collect(),
                                vec![],
                                vec![],
                            ),
                            Token::Language(biscuit_parser::error::LanguageError::Parameters {
                                missing_parameters,
                                unused_parameters,
                            }) => (vec![], missing_parameters, unused_parameters),
                            _ => (vec![], vec![], vec![]),
                        };
                        (
                            ErrorClass::DataLogError,
                            datalog_attributes(
                                py,
                                parse_errors,
                                missing_parameters,
                                unused_parameters,
                            )?,
                        )
                    }
                    (class, _) => (class, vec![]),
                };
                Ok(class.new_err(&kind, message, attributes))
            };
            build().unwrap_or_else(|e| e)
        })
    }
}

/// Builds a `DataLogError` that does not come from biscuit-auth
pub fn datalog_error(kind: &str, message: impl Into<String>) -> PyErr {
    Python::attach(|py| match datalog_attributes(py, vec![], vec![], vec![]) {
        Ok(attributes) => ErrorClass::DataLogError.new_err(kind, message, attributes),
        Err(e) => e,
    })
}

fn datalog_attributes(
    py: Python<'_>,
    parse_errors: Vec<PyParseError>,
    missing_parameters: Vec<String>,
    unused_parameters: Vec<String>,
) -> PyResult<Vec<(&'static str, Py<PyAny>)>> {
    Ok(vec![
        ("parse_errors", parse_errors.into_py_any(py)?),
        ("missing_parameters", missing_parameters.into_py_any(py)?),
        ("unused_parameters", unused_parameters.into_py_any(py)?),
    ])
}

fn failed_checks(py: Python<'_>, checks: Vec<error::FailedCheck>) -> PyResult<Py<PyAny>> {
    checks
        .into_iter()
        .map(PyFailedCheck::from)
        .collect::<Vec<_>>()
        .into_py_any(py)
}

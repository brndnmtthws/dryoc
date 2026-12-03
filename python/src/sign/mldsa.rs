//! Pure ML-DSA-65 and ML-DSA-87 detached signatures (FIPS 204).

use dryoc::types::ByteArray;
use pyo3::PyResult;

use crate::util::InvalidInputError;

const fn byte_array_len<const N: usize>(_: Option<&impl ByteArray<N>>) -> usize {
    N
}

fn exact_array<'a, const N: usize>(data: &'a [u8], what: &str) -> PyResult<&'a [u8; N]> {
    data.try_into().map_err(|_| {
        InvalidInputError::new_err(format!(
            "{what} must be exactly {N} bytes long, got {}",
            data.len()
        ))
    })
}

macro_rules! mldsa_classes {
    ($rust:ident, $module:literal, $algo:literal, $signing:ident, $verify:ident) => {
        use dryoc::sign::$rust::{PublicKey, Seed, Signature, SigningKeyPair, verify_with_context};
        use pyo3::prelude::*;
        use pyo3::types::{PyBytes, PyType};

        use super::{byte_array_len, exact_array};
        use crate::util::{Buf, OrRaise, opt_slice, public_key_class};

        const PUBLIC_KEY_BYTES: usize = byte_array_len(None::<&PublicKey>);
        const SEED_BYTES: usize = byte_array_len(None::<&Seed>);
        const SIGNATURE_BYTES: usize = byte_array_len(None::<&Signature>);

        public_key_class! {
            #[doc = concat!("An ", $algo, " public key, used to verify signatures.")]
            $verify, "VerifyKey", $module, SIZE = PUBLIC_KEY_BYTES, "verify key"
            {
                /// Checks a detached signature over `message`.
                ///
                /// Use the same `context` as at signing, or omit it for an empty context.
                /// Raises `CryptoError` if the signature is invalid, or `InvalidInputError`
                /// if the signature has the wrong length or the context exceeds 255 bytes.
                #[pyo3(signature = (signature, message, *, context=None))]
                fn verify(
                    &self,
                    py: Python<'_>,
                    signature: Buf<'_>,
                    message: Buf<'_>,
                    context: Option<Buf<'_>>,
                ) -> PyResult<()> {
                    let signature = exact_array(signature.as_slice(), "signature")?;
                    let message = message.as_slice();
                    let context = opt_slice(&context).unwrap_or_default();
                    py.detach(|| verify_with_context(message, signature, &self.key, context))
                        .or_raise()
                }
            }
        }

        #[doc = concat!("An ", $algo, " signing key.")]
        ///
        /// Its raw form (`bytes(key)`) is only the 32-byte secret seed, not an
        /// expanded FIPS 204 secret key. The repr never shows the seed.
        #[pyclass(frozen, name = "SigningKey", module = $module)]
        pub struct $signing {
            pair: SigningKeyPair,
        }

        impl $signing {
            fn expand(py: Python<'_>, data: &[u8], what: &str) -> PyResult<Self> {
                let seed = exact_array(data, what)?;
                Ok(Self {
                    pair: py.detach(|| SigningKeyPair::from_seed(seed)),
                })
            }
        }

        #[pymethods]
        impl $signing {
            /// Length of a seed in bytes.
            #[classattr]
            const SEED_SIZE: usize = SEED_BYTES;
            /// Length of a signature in bytes.
            #[classattr]
            const SIGNATURE_SIZE: usize = SIGNATURE_BYTES;
            /// Length of the raw signing key (the seed) in bytes.
            #[classattr]
            const SIZE: usize = SEED_BYTES;
            /// Signing keys are secrets and are not hashable.
            #[classattr]
            const __hash__: Option<Py<PyAny>> = None;

            /// Loads a 32-byte secret seed and derives the signing key.
            #[new]
            fn py_new(py: Python<'_>, secret_key: Buf<'_>) -> PyResult<Self> {
                Self::expand(py, secret_key.as_slice(), "signing key")
            }

            /// Loads a 32-byte secret seed and derives the signing key.
            #[classmethod]
            fn from_bytes(
                _cls: &Bound<'_, PyType>,
                py: Python<'_>,
                secret_key: Buf<'_>,
            ) -> PyResult<Self> {
                Self::py_new(py, secret_key)
            }

            /// Deterministically derives a signing key from a 32-byte `seed`.
            ///
            /// Use a fresh, uniformly random seed dedicated to this parameter set.
            #[classmethod]
            fn from_seed(
                _cls: &Bound<'_, PyType>,
                py: Python<'_>,
                seed: Buf<'_>,
            ) -> PyResult<Self> {
                Self::expand(py, seed.as_slice(), "seed")
            }

            /// Generates a new random signing key.
            #[classmethod]
            fn generate(_cls: &Bound<'_, PyType>, py: Python<'_>) -> Self {
                Self {
                    pair: py.detach(SigningKeyPair::generate),
                }
            }

            /// The matching public key.
            #[getter]
            fn verify_key(&self) -> $verify {
                $verify {
                    key: self.pair.public_key().clone(),
                }
            }

            /// Exports the 32-byte seed. Handle the result as a secret.
            fn to_seed<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
                let seed = self.pair.to_seed();
                PyBytes::new(py, seed.as_ref())
            }

            /// Returns a detached signature of `message` using fresh randomness.
            ///
            /// The optional `context` defaults to empty and is not stored in the
            /// signature. Raises `InvalidInputError` if the context exceeds 255
            /// bytes.
            #[pyo3(signature = (message, *, context=None))]
            fn sign<'py>(
                &self,
                py: Python<'py>,
                message: Buf<'py>,
                context: Option<Buf<'py>>,
            ) -> PyResult<Bound<'py, PyBytes>> {
                let message = message.as_slice();
                let context = opt_slice(&context).unwrap_or_default();
                let signature = py
                    .detach(|| self.pair.sign_with_context(message, context))
                    .or_raise()?;
                Ok(PyBytes::new(py, signature.as_ref()))
            }

            /// Exports the 32-byte seed. Handle the result as a secret.
            fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
                self.to_seed(py)
            }

            /// Compares two signing keys in constant time.
            fn __eq__(&self, other: &Bound<'_, Self>) -> bool {
                self.pair.to_seed() == other.get().pair.to_seed()
            }

            fn __repr__(&self) -> String {
                format!(
                    "SigningKey(verify_key=VerifyKey('{}'), <redacted>)",
                    crate::util::short_hex(self.pair.public_key().as_ref())
                )
            }
        }
    };
}

pub mod mldsa65 {
    mldsa_classes!(
        mldsa65,
        "dryoc.sign.mldsa65",
        "ML-DSA-65",
        SigningKey,
        VerifyKey
    );
}

pub mod mldsa87 {
    mldsa_classes!(
        mldsa87,
        "dryoc.sign.mldsa87",
        "ML-DSA-87",
        SigningKey,
        VerifyKey
    );
}

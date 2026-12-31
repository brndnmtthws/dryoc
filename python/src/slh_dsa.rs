//! `dryoc.slh_dsa.shake_128s`: pure SLH-DSA-SHAKE-128s signatures (FIPS 205).

use dryoc::slh_dsa::shake_128s::{
    self, KeyPair, PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES,
};
use dryoc::types::StackByteArray;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyType};

use crate::util::{Buf, OrRaise, opt_slice, public_key_class, short_hex};

public_key_class! {
    /// An SLH-DSA-SHAKE-128s public key, used to verify signatures.
    VerifyKey, "VerifyKey", "dryoc.slh_dsa.shake_128s", SIZE = PUBLIC_KEY_BYTES, "verify key"
    {
        /// Checks a detached SLH-DSA-SHAKE-128s `signature` over `message`.
        ///
        /// Use the same `context` as the signer (at most 255 bytes). `None`
        /// means an empty context. Raises `CryptoError` if the signature
        /// does not verify.
        #[pyo3(signature = (signature, message, *, context = None))]
        fn verify(
            &self,
            py: Python<'_>,
            signature: Buf<'_>,
            message: Buf<'_>,
            context: Option<Buf<'_>>,
        ) -> PyResult<()> {
            let signature = signature.as_slice();
            let message = message.as_slice();
            let context = opt_slice(&context).unwrap_or_default();
            py.detach(|| shake_128s::verify(&self.key, message, context, signature))
                .or_raise()
        }
    }
}

/// An SLH-DSA-SHAKE-128s signing key.
///
/// Its raw form (`bytes(key)`) is the 64-byte FIPS 205 secret key. The
/// repr never shows it.
#[pyclass(frozen, name = "SigningKey", module = "dryoc.slh_dsa.shake_128s")]
pub struct SigningKey {
    pair: KeyPair,
}

#[pymethods]
impl SigningKey {
    /// Length of a signature in bytes.
    #[classattr]
    const SIGNATURE_SIZE: usize = SIGNATURE_BYTES;
    /// Length of the raw FIPS 205 secret key in bytes.
    #[classattr]
    const SIZE: usize = SECRET_KEY_BYTES;
    /// Signing keys are secrets and are not hashable.
    #[classattr]
    const __hash__: Option<Py<PyAny>> = None;

    /// Loads a 64-byte FIPS 205 secret key, checking its public root.
    #[new]
    fn py_new(py: Python<'_>, secret_key: Buf<'_>) -> PyResult<Self> {
        let secret_key = secret_key.as_slice();
        let pair = py
            .detach(|| KeyPair::from_secret_key_bytes(secret_key))
            .or_raise()?;
        Ok(Self { pair })
    }

    /// Loads a 64-byte FIPS 205 secret key, checking its public root.
    #[classmethod]
    fn from_bytes(_cls: &Bound<'_, PyType>, py: Python<'_>, secret_key: Buf<'_>) -> PyResult<Self> {
        Self::py_new(py, secret_key)
    }

    /// Generates a new random signing key.
    #[classmethod]
    fn generate(_cls: &Bound<'_, PyType>, py: Python<'_>) -> PyResult<Self> {
        let pair = py.detach(KeyPair::generate).or_raise()?;
        Ok(Self { pair })
    }

    /// The matching public key.
    #[getter]
    fn verify_key(&self) -> VerifyKey {
        VerifyKey {
            key: self.pair.public_key(),
        }
    }

    /// Returns a 7,856-byte detached signature of `message` using fresh
    /// randomness.
    ///
    /// `context` is an application-specific byte string of at most 255 bytes.
    /// `None` means an empty context.
    #[pyo3(signature = (message, *, context = None))]
    fn sign<'py>(
        &self,
        py: Python<'py>,
        message: Buf<'py>,
        context: Option<Buf<'py>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let message = message.as_slice();
        let context = opt_slice(&context).unwrap_or_default();
        PyBytes::new_with(py, SIGNATURE_BYTES, |output| {
            // The new bytes are private until the initializer returns.
            let output = output.try_into().unwrap();
            py.detach(|| self.pair.sign_into(output, message, context))
                .or_raise()
        })
    }

    /// Exports the 64-byte FIPS 205 secret key. Handle it as a secret.
    fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.pair.as_secret_key_bytes())
    }

    /// Compares two signing keys in constant time.
    fn __eq__(&self, other: &Bound<'_, Self>) -> bool {
        // `StackByteArray`'s `==` is constant time, and both copies are wiped.
        StackByteArray::from(self.pair.as_secret_key_bytes())
            == StackByteArray::from(other.get().pair.as_secret_key_bytes())
    }

    fn __repr__(&self) -> String {
        format!(
            "SigningKey(verify_key=VerifyKey('{}'), <redacted>)",
            short_hex(self.pair.public_key().as_ref())
        )
    }
}

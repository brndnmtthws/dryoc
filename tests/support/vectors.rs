//! Shared parser for ML-KEM, ML-DSA, and SLH-DSA known-answer files.
//! Included by unit, integration, and WebAssembly tests through `#[path]`.

use std::collections::BTreeMap;
use std::vec::Vec;

/// Parses a vector file: `#` comments, then blank-line-separated records of
/// `key = value` lines (`key =` for an empty value). A CRLF checkout parses
/// the same; a repeated key within a record is an error.
pub(crate) fn records(text: &str) -> Vec<BTreeMap<&str, &str>> {
    let mut records = vec![BTreeMap::new()];
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let record = records.last_mut().expect("at least one record");
        if line.is_empty() {
            if !record.is_empty() {
                records.push(BTreeMap::new());
            }
        } else {
            let (key, value) = line.split_once('=').expect("key = value");
            let (key, value) = (key.trim_end(), value.trim_start());
            assert!(record.insert(key, value).is_none(), "repeated key {key}");
        }
    }
    records.retain(|record| !record.is_empty());
    records
}

/// Decodes the hex field `key` of `record`.
pub(crate) fn bytes(record: &BTreeMap<&str, &str>, key: &str) -> Vec<u8> {
    hex::decode(record[key]).expect("hex field")
}

/// Decodes the hex field `key` of `record` into a fixed-size array.
pub(crate) fn field<const LEN: usize>(record: &BTreeMap<&str, &str>, key: &str) -> [u8; LEN] {
    let mut output = [0; LEN];
    hex::decode_to_slice(record[key], &mut output).expect("hex field of expected length");
    output
}

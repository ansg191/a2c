//! How values that are not plain scalars are stored in a column.

use a2c_api::BoxError;
use a2c_proto::Timestamp;

use super::{RowError, decode_error};

/// A [`Timestamp`], split in two so that it keeps its full range and
/// precision.
///
/// The native timestamp columns do not: PostgreSQL and MySQL round to the
/// microsecond. The two parts carry the same sign, so comparing `seconds`
/// and then `nanos` orders instants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, toasty::Embed)]
pub struct Instant {
    pub seconds: i64,
    pub nanos: i32,
}

impl From<Timestamp> for Instant {
    fn from(timestamp: Timestamp) -> Self {
        Self {
            seconds: timestamp.as_second(),
            nanos: timestamp.subsec_nanosecond(),
        }
    }
}

impl Instant {
    pub fn timestamp(self, column: &'static str) -> Result<Timestamp, RowError> {
        Timestamp::new(self.seconds, self.nanos).map_err(|e| decode_error(column, e))
    }
}

pub fn optional_timestamp(
    instant: Option<Instant>,
    column: &'static str,
) -> Result<Option<Timestamp>, RowError> {
    instant.map(|instant| instant.timestamp(column)).transpose()
}

/// Parses a column holding the `Display` form of a value.
pub fn parse<T>(column: &'static str, text: &str) -> Result<T, RowError>
where
    T: std::str::FromStr,
    T::Err: Into<BoxError>,
{
    text.parse().map_err(|e| decode_error(column, e))
}

/// The lowercase hex form of a certificate fingerprint.
pub fn fingerprint_to_hex(fingerprint: &[u8; 32]) -> String {
    use std::fmt::Write as _;

    let mut hex = String::with_capacity(64);
    for byte in fingerprint {
        write!(hex, "{byte:02x}").expect("writing to a string cannot fail");
    }
    hex
}

pub fn fingerprint_from_hex(hex: &str) -> Result<[u8; 32], RowError> {
    const COLUMN: &str = "fingerprint";

    if hex.len() != 64 || !hex.is_ascii() {
        return Err(decode_error(COLUMN, "not 64 hex digits"));
    }
    let mut fingerprint = [0; 32];
    for (byte, digits) in fingerprint
        .iter_mut()
        .zip(hex.as_bytes().as_chunks::<2>().0)
    {
        // The length and ASCII checks above make every chunk valid UTF-8.
        let digits = std::str::from_utf8(digits).map_err(|e| decode_error(COLUMN, e))?;
        *byte = u8::from_str_radix(digits, 16).map_err(|e| decode_error(COLUMN, e))?;
    }
    Ok(fingerprint)
}

/// Joins a certificate chain into one blob: each certificate preceded by its
/// length as a big-endian `u32`.
pub fn chain_to_blob(chain: &[Vec<u8>]) -> Result<Vec<u8>, RowError> {
    let mut blob = Vec::with_capacity(chain.iter().map(|der| 4 + der.len()).sum());
    for der in chain {
        let len = u32::try_from(der.len()).map_err(|e| RowError::Encode {
            column: "chain",
            source: e.into(),
        })?;
        blob.extend_from_slice(&len.to_be_bytes());
        blob.extend_from_slice(der);
    }
    Ok(blob)
}

pub fn chain_from_blob(mut blob: &[u8]) -> Result<Vec<Vec<u8>>, RowError> {
    let truncated = || decode_error("chain", "blob ends in the middle of a certificate");

    let mut chain = Vec::new();
    while !blob.is_empty() {
        let (len, rest) = blob.split_first_chunk::<4>().ok_or_else(truncated)?;
        let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| truncated())?;
        let (der, rest) = rest.split_at_checked(len).ok_or_else(truncated)?;
        chain.push(der.to_vec());
        blob = rest;
    }
    Ok(chain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instants_order_like_timestamps() {
        let timestamps = [
            Timestamp::MIN,
            Timestamp::new(-2, -1).unwrap(),
            Timestamp::new(-1, -999_999_999).unwrap(),
            Timestamp::new(-1, -1).unwrap(),
            Timestamp::UNIX_EPOCH,
            Timestamp::new(0, 1).unwrap(),
            Timestamp::new(1, 0).unwrap(),
            Timestamp::MAX,
        ];
        for pair in timestamps.windows(2) {
            let (a, b) = (Instant::from(pair[0]), Instant::from(pair[1]));
            assert!((a.seconds, a.nanos) < (b.seconds, b.nanos), "{pair:?}");
        }
        for timestamp in timestamps {
            assert_eq!(Instant::from(timestamp).timestamp("t").unwrap(), timestamp);
        }
    }

    #[test]
    fn fingerprint_round_trips_through_hex() {
        let fingerprint: [u8; 32] = std::array::from_fn(|i| (i * 9) as u8);
        let hex = fingerprint_to_hex(&fingerprint);
        assert_eq!(&hex[..8], "0009121b");
        assert_eq!(fingerprint_from_hex(&hex).unwrap(), fingerprint);

        assert!(fingerprint_from_hex("00").is_err());
        assert!(fingerprint_from_hex(&"zz".repeat(32)).is_err());
        assert!(fingerprint_from_hex(&"é".repeat(32)).is_err());
    }

    #[test]
    fn chain_round_trips_through_blob() {
        for chain in [
            vec![],
            vec![vec![]],
            vec![vec![1, 2, 3], vec![], vec![4; 300]],
        ] {
            let blob = chain_to_blob(&chain).unwrap();
            assert_eq!(chain_from_blob(&blob).unwrap(), chain);
        }

        assert!(chain_from_blob(&[0, 0]).is_err());
        assert!(chain_from_blob(&[0, 0, 0, 2, 1]).is_err());
    }
}

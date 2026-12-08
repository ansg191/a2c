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
}

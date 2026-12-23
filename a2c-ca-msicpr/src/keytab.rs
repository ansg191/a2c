//! Reads keytab files, as `ktpass` and `ktutil` write them.
//!
//! The format is that of MIT Kerberos, version 0x502: records of a
//! principal and one of its keys, all integers big-endian.

use picky_krb::crypto::CipherSuite;

/// Version 5.2 of the format; 5.1 is in native byte order, and long gone.
const VERSION: [u8; 2] = [5, 2];

/// The key of a principal.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    pub encryption: CipherSuite,
    pub value: Vec<u8>,
}

/// A keytab could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeytabError {
    #[error("not a keytab file of version 5.2")]
    Malformed,
    #[error("the keytab has no AES key for the user and domain")]
    NoKey,
}

/// The key to authenticate as `username` in `realm` with: that of the
/// highest version, and the strongest among those. The realm is compared
/// case-insensitively, as Active Directory does with both.
pub fn find_key(keytab: &[u8], username: &str, realm: &str) -> Result<Key, KeytabError> {
    let mut rest = keytab
        .strip_prefix(&VERSION)
        .ok_or(KeytabError::Malformed)?;
    let mut best: Option<((u32, usize), Key)> = None;
    while !rest.is_empty() {
        let (len, after) = split_array::<4>(rest)?;
        let len = i32::from_be_bytes(len);
        let size = usize::try_from(len.unsigned_abs()).map_err(|_| KeytabError::Malformed)?;
        let (record, after) = after.split_at_checked(size).ok_or(KeytabError::Malformed)?;
        rest = after;
        // A deleted record has a negative length; 0 marks the end.
        if len == 0 {
            break;
        }
        if len < 0 {
            continue;
        }
        let record = Record::parse(record)?;
        if !record.name.eq_ignore_ascii_case(username.as_bytes())
            || !record.realm.eq_ignore_ascii_case(realm.as_bytes())
        {
            continue;
        }
        let Some(encryption) = record.encryption else {
            continue;
        };
        let rank = (record.version, encryption.cipher().key_size());
        if best.as_ref().is_none_or(|(best, _)| rank > *best) {
            let value = record.key.to_vec();
            best = Some((rank, Key { encryption, value }));
        }
    }
    best.map(|(_, key)| key).ok_or(KeytabError::NoKey)
}

struct Record<'a> {
    realm: &'a [u8],
    /// The components of the principal, joined with `/`.
    name: Vec<u8>,
    version: u32,
    /// `None` for one that is not supported.
    encryption: Option<CipherSuite>,
    key: &'a [u8],
}

impl<'a> Record<'a> {
    fn parse(record: &'a [u8]) -> Result<Self, KeytabError> {
        let (components, rest) = split_u16(record)?;
        let (realm, mut rest) = split_counted(rest)?;
        let mut name = Vec::new();
        for index in 0..components {
            let (component, after) = split_counted(rest)?;
            rest = after;
            if index > 0 {
                name.push(b'/');
            }
            name.extend_from_slice(component);
        }
        let (_name_type, rest) = split_array::<4>(rest)?;
        let (_timestamp, rest) = split_array::<4>(rest)?;
        let ([version], rest) = split_array::<1>(rest)?;
        let (encryption, rest) = split_u16(rest)?;
        let (key, rest) = split_counted(rest)?;
        // The version again, in full, if there is room and it is not 0.
        let version = match rest.first_chunk::<4>() {
            Some(full) if *full != [0; 4] => u32::from_be_bytes(*full),
            _ => version.into(),
        };
        Ok(Self {
            realm,
            name,
            version,
            encryption: match encryption {
                17 => Some(CipherSuite::Aes128CtsHmacSha196),
                18 => Some(CipherSuite::Aes256CtsHmacSha196),
                _ => None,
            }
            .filter(|encryption| encryption.cipher().key_size() == key.len()),
            key,
        })
    }
}

fn split_array<const N: usize>(data: &[u8]) -> Result<([u8; N], &[u8]), KeytabError> {
    data.split_first_chunk::<N>()
        .map(|(array, rest)| (*array, rest))
        .ok_or(KeytabError::Malformed)
}

fn split_u16(data: &[u8]) -> Result<(u16, &[u8]), KeytabError> {
    split_array(data).map(|(value, rest)| (u16::from_be_bytes(value), rest))
}

/// Splits off a string that has its length in front.
fn split_counted(data: &[u8]) -> Result<(&[u8], &[u8]), KeytabError> {
    let (len, rest) = split_u16(data)?;
    rest.split_at_checked(len.into())
        .ok_or(KeytabError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(name: &[&str], realm: &str, version: u8, encryption: u16, key: &[u8]) -> Vec<u8> {
        let mut record = u16::try_from(name.len()).unwrap().to_be_bytes().to_vec();
        let mut counted = |bytes: &[u8]| {
            record.extend_from_slice(&u16::try_from(bytes.len()).unwrap().to_be_bytes());
            record.extend_from_slice(bytes);
        };
        counted(realm.as_bytes());
        name.iter()
            .for_each(|component| counted(component.as_bytes()));
        record.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, version]);
        record.extend_from_slice(&encryption.to_be_bytes());
        record.extend_from_slice(&u16::try_from(key.len()).unwrap().to_be_bytes());
        record.extend_from_slice(key);
        let mut framed = i32::try_from(record.len()).unwrap().to_be_bytes().to_vec();
        framed.append(&mut record);
        framed
    }

    fn keytab(records: &[Vec<u8>]) -> Vec<u8> {
        [VERSION.to_vec(), records.concat()].concat()
    }

    #[test]
    fn picks_the_newest_and_strongest_key() {
        let mut deleted = record(&["svc"], "CORP.TEST", 9, 18, &[9; 32]);
        let len = i32::from_be_bytes(deleted[..4].try_into().unwrap());
        deleted[..4].copy_from_slice(&(-len).to_be_bytes());
        let keytab = keytab(&[
            record(&["svc"], "CORP.TEST", 1, 18, &[1; 32]),
            deleted,
            record(&["svc"], "CORP.TEST", 2, 18, &[2; 32]),
            record(&["svc"], "CORP.TEST", 2, 17, &[3; 16]),
            record(&["svc"], "CORP.TEST", 3, 23, &[4; 16]), // RC4
            record(&["other"], "CORP.TEST", 5, 18, &[5; 32]),
            record(&["svc"], "OTHER.TEST", 5, 18, &[6; 32]),
            record(&["svc", "host"], "CORP.TEST", 5, 18, &[7; 32]),
        ]);
        let key = find_key(&keytab, "SVC", "corp.test").unwrap();
        assert_eq!(key.value, [2; 32]);
        assert_eq!(key.encryption, CipherSuite::Aes256CtsHmacSha196);
        assert_eq!(
            find_key(&keytab, "svc/host", "corp.test").unwrap().value,
            [7; 32]
        );
        assert_eq!(
            find_key(&keytab, "nobody", "corp.test").err(),
            Some(KeytabError::NoKey)
        );
    }

    #[test]
    fn refuses_malformed_files() {
        let whole = keytab(&[record(&["svc"], "CORP.TEST", 1, 18, &[1; 32])]);
        for len in (0..whole.len()).filter(|len| *len != VERSION.len()) {
            assert_eq!(
                find_key(&whole[..len], "svc", "CORP.TEST").err(),
                Some(KeytabError::Malformed),
                "{len}"
            );
        }
        assert_eq!(
            find_key(b"\x05\x01", "svc", "CORP.TEST").err(),
            Some(KeytabError::Malformed)
        );
    }
}

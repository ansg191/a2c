//! The parts of the NDR transfer syntax (C706 Chapter 14) that the calls of
//! this crate use, always little-endian.

use super::Error;

/// A referent identifier for a pointer that is not null. The value has no
/// meaning, and as no call of this crate has aliased pointers, neither does
/// using it more than once.
pub const REFERENT: u32 = 0x0002_0000;

/// Writes call arguments.
#[derive(Debug, Default)]
pub struct Writer(Vec<u8>);

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pads to a multiple of `alignment`.
    pub fn align(&mut self, alignment: usize) {
        self.0.resize(self.0.len().next_multiple_of(alignment), 0);
    }

    pub fn u32(&mut self, value: u32) {
        self.align(4);
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    /// The length of something, which the caller has made sure is small.
    pub fn len(&mut self, len: usize) {
        self.u32(u32::try_from(len).expect("call arguments are far smaller than 4 GiB"));
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// A unique pointer to a `[string] wchar_t *`, and the string.
    pub fn unique_wide_string(&mut self, text: &str) {
        let units: Vec<u16> = text.encode_utf16().chain([0]).collect();
        self.u32(REFERENT);
        self.len(units.len()); // maximum count
        self.u32(0); // offset
        self.len(units.len()); // actual count
        for unit in units {
            self.bytes(&unit.to_le_bytes());
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// Reads call results.
#[derive(Debug)]
pub struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    pub fn align(&mut self, alignment: usize) {
        self.position = self.position.next_multiple_of(alignment);
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        self.align(4);
        let bytes = self.bytes(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
    }

    pub fn len(&mut self) -> Result<usize, Error> {
        usize::try_from(self.u32()?).map_err(|_| Error::Malformed("a length is out of range"))
    }

    pub fn bytes(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let bytes = self
            .position
            .checked_add(len)
            .and_then(|end| self.data.get(self.position..end))
            .ok_or(Error::Malformed("the results are cut short"))?;
        self.position += len;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_are_conformant_and_varying() {
        let mut writer = Writer::new();
        writer.bytes(&[0xff]);
        writer.unique_wide_string("CA");
        assert_eq!(
            writer.into_bytes(),
            [
                0xff, 0, 0, 0, // padding up to the pointer
                0, 0, 2, 0, // referent
                3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, // maximum, offset, actual
                b'C', 0, b'A', 0, 0, 0,
            ]
        );
    }

    #[test]
    fn reader_stops_at_the_end() {
        let mut reader = Reader::new(&[1, 0, 0, 0, 2, 0]);
        assert_eq!(reader.u32().unwrap(), 1);
        assert!(reader.u32().is_err());
        assert!(reader.bytes(usize::MAX).is_err());
        assert_eq!(reader.bytes(2).unwrap(), [2, 0]);
        // Alignment may lead past the end.
        reader.align(4);
        assert!(reader.bytes(0).is_err());
    }
}

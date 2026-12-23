//! The ICertPassage interface (MS-ICPR): its one call, `CertServerRequest`.

use crate::rpc::{
    Error, Interface,
    ndr::{REFERENT, Reader, Writer},
    uuid,
};

pub const INTERFACE: Interface = Interface {
    uuid: uuid(0x91ae_6020, 0x9e3c, 0x11cf, 0x8d7c_00aa_00c0_91be),
    version: 0,
};
pub const OPNUM_REQUEST: u16 = 0;

/// The arguments that submit a DER-encoded PKCS#10 `csr` for a certificate
/// of `template`.
pub fn submit(ca_name: &str, template: &str, csr: &[u8]) -> Vec<u8> {
    let attributes: Vec<u8> = format!("CertificateTemplate:{template}\0")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    arguments(ca_name, 0, &attributes, csr)
}

/// The arguments that ask what became of an earlier request: its ID, and no
/// CSR (MS-WCCE, "Requesting Status Inspection").
pub fn inspect(ca_name: &str, request_id: u32) -> Vec<u8> {
    arguments(ca_name, request_id, &[], &[])
}

fn arguments(ca_name: &str, request_id: u32, attributes: &[u8], request: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    // dwFlags: the CA finds out the format of the request, and responds in
    // its default one.
    writer.u32(0);
    writer.unique_wide_string(ca_name);
    writer.u32(request_id);
    for blob in [attributes, request] {
        // CERTTRANSBLOB: a length and a pointer to that many bytes.
        writer.len(blob.len());
        if blob.is_empty() {
            writer.u32(0);
        } else {
            writer.u32(REFERENT);
            writer.len(blob.len());
            writer.bytes(blob);
        }
    }
    writer.into_bytes()
}

/// What the CA answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub request_id: u32,
    /// A `CR_DISP_*` value, or the `HRESULT` the request failed with.
    pub disposition: u32,
    /// A CMS structure with the certificate and its chain.
    pub chain: Vec<u8>,
    /// The DER-encoded certificate.
    pub certificate: Vec<u8>,
    /// What the CA has to say about the disposition.
    pub message: String,
    /// The `HRESULT` of the call itself.
    pub status: u32,
}

impl Response {
    pub fn parse(results: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(results);
        let request_id = reader.u32()?;
        let disposition = reader.u32()?;
        let chain = blob(&mut reader)?;
        let certificate = blob(&mut reader)?;
        let message = blob(&mut reader)?;
        let status = reader.u32()?;

        let message: Vec<u16> = message
            .as_chunks()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit))
            .collect();
        let message = String::from_utf16_lossy(&message);
        Ok(Self {
            request_id,
            disposition,
            chain,
            certificate,
            message: message.trim_end_matches('\0').trim().to_owned(),
            status,
        })
    }
}

fn blob(reader: &mut Reader<'_>) -> Result<Vec<u8>, Error> {
    let len = reader.len()?;
    if reader.u32()? == 0 {
        return Ok(Vec::new());
    }
    if reader.len()? != len {
        return Err(Error::Malformed("the length of a blob is inconsistent"));
    }
    Ok(reader.bytes(len)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    // Impacket, with the structures of acme2certifier, reads these arguments
    // as the values they were made from.

    #[test]
    fn submission() {
        assert_eq!(
            submit("Corp Issuing CA", "WebServer", b"\x30\x03\x02\x01\x05"),
            unhex(concat!(
                "00000000",                 // flags
                "00000200",                 // authority
                "100000000000000010000000", // 16 characters
                "43006f00720070002000490073007300750069006e006700200043004100",
                "0000",
                "00000000",                 // request ID: a new one
                "3c000000000002003c000000", // attributes
                "43006500720074006900660069006300610074006500540065006d00",
                "70006c006100740065003a00570065006200530065007200760065007200",
                "0000",
                "050000000000020005000000", // request
                "3003020105",
            ))
        );
    }

    #[test]
    fn inspection() {
        assert_eq!(
            inspect("CA1", 4242),
            unhex(concat!(
                "00000000",
                "00000200",
                "040000000000000004000000",
                "4300410031000000",
                "92100000",         // request ID
                "0000000000000000", // no attributes
                "0000000000000000", // no request
            ))
        );
    }

    /// Results as impacket marshals them, padded with `ab`, and the return
    /// value, which it leaves out.
    #[test]
    fn response() {
        let results = unhex(concat!(
            "0700000003000000",
            "0500000062cd000005000000636861696eababab",
            "0b00000087c300000b0000006365727469666963617465ab",
            "0e000000281000000e0000004900730073007500650064000000",
            "abab",
            "00000000",
        ));
        assert_eq!(
            Response::parse(&results).unwrap(),
            Response {
                request_id: 7,
                disposition: 3,
                chain: b"chain".to_vec(),
                certificate: b"certificate".to_vec(),
                message: "Issued".to_owned(),
                status: 0,
            }
        );
        for len in 0..results.len() {
            assert!(Response::parse(&results[..len]).is_err(), "{len}");
        }
    }

    #[test]
    fn response_with_inconsistent_length() {
        let mut results = unhex("0700000003000000050000000000020005000000636861696e");
        results[16] = 4;
        assert!(matches!(
            Response::parse(&results),
            Err(Error::Malformed(_))
        ));
    }
}

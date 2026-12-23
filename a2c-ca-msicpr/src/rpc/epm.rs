//! The endpoint mapper: finds the TCP port of an interface (C706
//! Appendix O).

use super::{
    Connection, Error,
    ndr::{REFERENT, Reader, Writer},
    pdu::{Interface, NDR, uuid},
};

/// The endpoint mapper's own interface.
pub const INTERFACE: Interface = Interface {
    uuid: uuid(0xe1af_8308, 0x5d1f, 0x11c9, 0x91a4_0800_2b14_a0fa),
    version: 3,
};
const OPNUM_MAP: u16 = 3;
/// `ept_s_not_registered`.
const NOT_REGISTERED: u32 = 0x16c9_a0d6;
/// How many endpoints to ask for.
const MAX_TOWERS: u32 = 4;

/// Protocol identifiers of tower floors (C706 Appendix I).
const FLOOR_UUID: u8 = 0x0d;
const FLOOR_CONNECTION_ORIENTED: u8 = 0x0b;
const FLOOR_TCP: u8 = 0x07;
const FLOOR_IP: u8 = 0x09;

/// Asks the endpoint mapper at `host` and `port` for the TCP port of
/// `interface`.
pub async fn map_tcp_port(host: &str, port: u16, interface: Interface) -> Result<u16, Error> {
    let mut connection = Connection::open(host, port).await?;
    connection.bind(INTERFACE, None).await?;
    let results = connection.call(OPNUM_MAP, &arguments(interface)).await?;
    parse_results(&results)
}

fn arguments(interface: Interface) -> Vec<u8> {
    let tower = tower(interface);
    let mut writer = Writer::new();
    writer.u32(0); // object: null
    writer.u32(REFERENT);
    writer.len(tower.len()); // the array's size, ahead of the structure
    writer.len(tower.len());
    writer.bytes(&tower);
    writer.align(4);
    writer.bytes(&[0; 20]); // entry handle: start of a search
    writer.u32(MAX_TOWERS);
    writer.into_bytes()
}

/// The tower that asks for `interface` over TCP at any port and address.
fn tower(interface: Interface) -> Vec<u8> {
    let mut tower = vec![5, 0]; // floors
    let mut floor = |left: &[u8], right: &[u8]| {
        for side in [left, right] {
            let len = u16::try_from(side.len()).expect("a floor is a few bytes");
            tower.extend_from_slice(&len.to_le_bytes());
            tower.extend_from_slice(side);
        }
    };
    for syntax in [interface, NDR] {
        let mut left = vec![FLOOR_UUID];
        left.extend_from_slice(&syntax.uuid);
        left.extend_from_slice(&syntax.version.to_le_bytes());
        floor(&left, &[0, 0]); // minor version
    }
    floor(&[FLOOR_CONNECTION_ORIENTED], &[0, 0]);
    floor(&[FLOOR_TCP], &[0, 0]);
    floor(&[FLOOR_IP], &[0; 4]);
    tower
}

/// The port of the first tower that has one.
fn parse_results(results: &[u8]) -> Result<u16, Error> {
    let mut reader = Reader::new(results);
    reader.bytes(20)?; // entry handle
    reader.u32()?; // number of towers, again below
    reader.u32()?; // maximum count
    reader.u32()?; // offset
    let count = reader.u32()?;
    if count > MAX_TOWERS {
        return Err(Error::Malformed("more endpoints than asked for"));
    }
    let mut present = Vec::new();
    for _ in 0..count {
        present.push(reader.u32()? != 0);
    }
    let mut port = None;
    for _ in present.into_iter().filter(|present| *present) {
        reader.u32()?; // the array's size
        let len = reader.len()?;
        let tower = reader.bytes(len)?;
        port = port.or_else(|| tcp_port(tower));
    }
    match (reader.u32()?, port) {
        (0, Some(port)) => Ok(port),
        (0 | NOT_REGISTERED, _) => Err(Error::NotRegistered),
        (status, _) => Err(Error::EndpointMapper(status)),
    }
}

/// The port of a tower's TCP floor. A service that registered without an
/// endpoint has port 0, which is none.
fn tcp_port(tower: &[u8]) -> Option<u16> {
    fn side<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
        let (len, after) = rest.split_first_chunk::<2>()?;
        let (side, after) = after.split_at_checked(u16::from_le_bytes(*len).into())?;
        *rest = after;
        Some(side)
    }

    let (floors, mut rest) = tower.split_first_chunk::<2>()?;
    for _ in 0..u16::from_le_bytes(*floors) {
        let left = side(&mut rest)?;
        let right = side(&mut rest)?;
        if left == [FLOOR_TCP] {
            // Unlike everything else, the port is big-endian.
            let port = u16::from_be_bytes(right.try_into().ok()?);
            return (port != 0).then_some(port);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Results with one tower, its TCP floor naming `port`.
    fn results(port: u16, status: u32) -> Vec<u8> {
        let mut tower = tower(INTERFACE);
        let at = tower.len() - 11; // the TCP floor's right side
        tower[at..at + 2].copy_from_slice(&port.to_be_bytes());
        let mut writer = Writer::new();
        writer.bytes(&[0; 20]);
        for value in [1, MAX_TOWERS, 0, 1, REFERENT] {
            writer.u32(value);
        }
        writer.len(tower.len());
        writer.len(tower.len());
        writer.bytes(&tower);
        writer.u32(status);
        writer.into_bytes()
    }

    #[test]
    fn finds_the_port() {
        assert_eq!(parse_results(&results(49_667, 0)).unwrap(), 49_667);
    }

    #[test]
    fn no_endpoint_is_not_registered() {
        let mut none = vec![0; 20];
        none.extend_from_slice(&[0; 4]);
        none.extend_from_slice(&MAX_TOWERS.to_le_bytes());
        none.extend_from_slice(&[0; 8]);
        none.extend_from_slice(&NOT_REGISTERED.to_le_bytes());
        assert!(matches!(parse_results(&none), Err(Error::NotRegistered)));
        assert!(matches!(
            parse_results(&results(0, 0)),
            Err(Error::NotRegistered)
        ));
        assert!(matches!(
            parse_results(&results(1, 5)),
            Err(Error::EndpointMapper(5))
        ));
    }

    #[test]
    fn survives_cut_results() {
        let results = results(49_667, 0);
        for len in 0..results.len() {
            assert!(parse_results(&results[..len]).is_err(), "{len}");
        }
    }
}

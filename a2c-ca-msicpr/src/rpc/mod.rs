//! A client for connection-oriented DCE/RPC over TCP (C706 with the
//! extensions of MS-RPCE), as far as MS-ICPR needs it.

mod auth;
mod connection;
mod epm;
mod error;
pub mod ndr;
mod pdu;

pub use self::{
    auth::Authenticator,
    connection::Connection,
    epm::map_tcp_port,
    error::Error,
    pdu::{Interface, uuid},
};
#[cfg(test)]
pub use self::{
    auth::{decrypt, encrypt},
    epm::INTERFACE as EPM_INTERFACE,
    pdu::{AuthTrailer, Pdu, PduType, REQUEST_HEADER_LEN, TRAILER_HEADER_LEN, flags},
};

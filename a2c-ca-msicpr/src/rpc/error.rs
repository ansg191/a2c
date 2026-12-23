//! Why a remote procedure call failed.

use std::io;

/// A remote procedure call failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("failed to connect to {address}")]
    Connect {
        address: String,
        #[source]
        source: io::Error,
    },
    #[error("the connection failed")]
    Io(#[from] io::Error),
    #[error("failed to authenticate")]
    Authentication(#[source] sspi::Error),
    #[error("failed to protect a message")]
    Protection(#[source] sspi::Error),
    #[error("the server sent a malformed message: {0}")]
    Malformed(&'static str),
    #[error("the server refused the connection (bind_nak reason {0})")]
    BindRefused(u16),
    #[error("the server does not offer the interface")]
    InterfaceRefused,
    #[error("the server sent an unprotected response")]
    Unprotected,
    #[error("the response is too large")]
    TooLarge,
    #[error("the call failed with fault {0:#010x}{hint}", hint = fault_hint(*.0))]
    Fault(u32),
    #[error("the service is not registered with the endpoint mapper of the server")]
    NotRegistered,
    #[error("the endpoint mapper failed with status {0:#010x}")]
    EndpointMapper(u32),
}

/// What the common faults mean (C706 Appendix E, MS-RPCE and MS-ERREF).
fn fault_hint(status: u32) -> &'static str {
    match status {
        0x0000_0005 => " (access denied)",
        0x0000_0721 => " (security package error)",
        0x1c01_0002 => " (operation out of range)",
        0x1c01_0003 => " (unknown interface)",
        _ => "",
    }
}

use std::fmt;

/// Errors returned while inspecting a buffer for a `TLS` `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloError {
    NotTlsHandshake,
    RecordTooLarge,
    MalformedHandshake,
    InvalidSni,
    MissingSni,
}

impl fmt::Display for HelloError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTlsHandshake => {
                write!(f, "incoming bytes do not start with a TLS Handshake record")
            }
            Self::RecordTooLarge => write!(f, "TLS record or ClientHello exceeds maximum size"),
            Self::MalformedHandshake => write!(f, "malformed TLS ClientHello handshake structure"),
            Self::InvalidSni => write!(f, "SNI extension contains an invalid DNS hostname"),
            Self::MissingSni => write!(f, "ClientHello is missing SNI extension"),
        }
    }
}

impl std::error::Error for HelloError {}

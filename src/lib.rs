//! lint evm transactions before you sign
//!
//! decodes calldata and flags the patterns that drain wallets. no rpc, no abi
//! files, no network. give it the bytes you are about to sign

mod calldata;
mod lint;

pub use calldata::{from_hex, hex, selector_of, to_checksum, Call};
pub use lint::{lint, Finding, Severity, Tx};

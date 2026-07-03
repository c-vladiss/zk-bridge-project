pub mod circuit;
pub mod codec;
pub mod prover;
pub mod relayer;
pub mod types;
pub mod verifier;

pub use codec::{EventDecoder, ProofEncoder};
pub use error::BridgeError;
pub use types::{BridgeEvent, RawProof, Witness};

mod error;
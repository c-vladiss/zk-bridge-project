use thiserror::Error;

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("Circuit error: {0}")]
    Circuit(String),

    #[error("proof generation failed: {0}")]
    Proving(String),

    #[error("verification failed: {0}")]
    Verification(String),

    #[error("source chain error: {0}")]
    SourceChain(String),

    #[error("destination chain error: {0}")]
    Destination(String),

    #[error("relay pipeline error: {0}")]
    Pipeline(String),

    #[error("codec error: {0}")]
    Codec(String),
}
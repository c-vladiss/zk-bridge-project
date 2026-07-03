use alloy_network::EthereumWallet;
use alloy_primitives::{Address, Bytes, FixedBytes, U256};
use alloy_provider::{Provider, ProviderBuilder, RootProvider};
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{sol, SolCall};
use alloy_transport_http::Http;
use framework::relayer::pipeline::RelayBundle;
use framework::verifier::DestinationChainSubmitter;
use framework::BridgeError;
use reqwest::Client;

use super::encoder::{EVM_PROOF_WORDS, PUBLIC_INPUTS_LEN, UNIFIED_STATE_LEN};

// ── Canonical BridgeDest ABI ──────────────────────────────────────────────────
//
// Single source of truth for the on-chain ABI on the Rust side, matching
// `BridgeDest.sol::submit`. The co-fold design submits ONE decider proof:
// `BridgeDest` forwards it to the single Sonobe Nova-CycleFold/Groth16 decider
// verifier (`NovaDecider.verifyOpaqueNovaProofWithInputs`) and reads the event
// public fields straight out of `zN` — there is no separate event proof or
// event verifier.
//
// The calldata split is now pinned (Phase 5) by the generated verifier's
// `verifyOpaqueNovaProofWithInputs(steps, uint256[z_len] z0, uint256[z_len] zN,
// uint256[25] proof)` shape: `steps ++ z0 ++ zN` are the `i ++ z_0 ++ z_N`
// public inputs, and `proof` is the 25-word Nova-CycleFold decider proof.
sol! {
    #[allow(missing_docs)]
    function submit(
        uint256       steps,
        uint256[10]   z0,
        uint256[10]   zN,
        uint256[25]   proof,
        bytes32       nullifier
    ) external;

    #[allow(missing_docs)]
    function isNullifierUsed(bytes32 nullifier) external view returns (bool);
}

// ── EthereumDestination ───────────────────────────────────────────────────────

/// [`DestinationChainSubmitter`] implementation for EVM-compatible destination
/// chains.
///
/// Submits proven [`RelayBundle`]s to `BridgeDest.sol::submit`, which forwards
/// the single decider proof to the on-chain HyperNova/Groth16 verifier.
///
/// The relayer operator pays the destination-chain gas, so the provider carries
/// a wallet derived from `PRIVATE_KEY` and signs transactions **locally** (the
/// default fillers supply nonce, gas, and chain id). This is required on public
/// testnets, where the RPC node has no unlocked accounts to sign on our behalf.
/// `P` is the concrete (unnameable) filler stack returned by [`new`](Self::new);
/// it defaults to the read-only `RootProvider` so the type can still be named.
pub struct EthereumDestination<P = RootProvider<Http<Client>>> {
    provider: P,
    bridge_address: Address,
    chain_id: u64,
}

impl EthereumDestination {
    /// Connect to the destination chain with a locally-signing wallet.
    ///
    /// `private_key` is a 32-byte hex secret (with or without `0x`); it never
    /// leaves the process. Returns a destination whose provider signs every
    /// `submit` transaction locally — the opaque provider type is erased behind
    /// `impl Provider` so callers never name the filler stack.
    pub async fn new(
        rpc_url: &str,
        private_key: &str,
        bridge_address: Address,
        chain_id: u64,
    ) -> Result<EthereumDestination<impl Provider<Http<Client>>>, BridgeError> {
        let url = rpc_url.parse().map_err(|e| {
            BridgeError::Destination(format!("invalid RPC URL: {e}"))
        })?;
        let signer: PrivateKeySigner = private_key.trim().parse().map_err(|e| {
            BridgeError::Destination(format!("invalid PRIVATE_KEY: {e}"))
        })?;
        let wallet = EthereumWallet::from(signer);
        let provider = ProviderBuilder::new()
            .with_recommended_fillers()
            .wallet(wallet)
            .on_http(url);
        Ok(EthereumDestination { provider, bridge_address, chain_id })
    }
}

// ── Calldata helpers (provider-independent) ───────────────────────────────────

/// Parse a 32-byte nullifier slice into `FixedBytes<32>`.
fn parse_nullifier(nullifier: &[u8]) -> Result<FixedBytes<32>, BridgeError> {
    if nullifier.len() != 32 {
        return Err(BridgeError::Destination(format!(
            "nullifier must be 32 bytes, got {}",
            nullifier.len()
        )));
    }
    Ok(FixedBytes::<32>::from_slice(nullifier))
}

/// Split a flat big-endian buffer of `N` 32-byte words into `[U256; N]`.
fn words<const N: usize>(bytes: &[u8], what: &str) -> Result<[U256; N], BridgeError> {
    if bytes.len() != N * 32 {
        return Err(BridgeError::Destination(format!(
            "{what} must be {} bytes ({N} words), got {}",
            N * 32,
            bytes.len()
        )));
    }
    let mut out = [U256::ZERO; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = U256::from_be_slice(&bytes[i * 32..(i + 1) * 32]);
    }
    Ok(out)
}

/// Reshape a proven [`RelayBundle`] into the structured `submit` calldata.
///
/// `bundle.public_inputs` is `i ++ z_0 ++ z_N` (big-endian words) and
/// `bundle.proof` is the 25-word Nova-CycleFold decider proof.
fn build_submit_call(bundle: &RelayBundle) -> Result<submitCall, BridgeError> {
    // Compile-time assertions that the wire constants match the ABI arities.
    const _: () = assert!(UNIFIED_STATE_LEN == 10);
    const _: () = assert!(EVM_PROOF_WORDS == 25);
    const _: () = assert!(PUBLIC_INPUTS_LEN == 1 + 2 * UNIFIED_STATE_LEN);

    let pub_inputs: [U256; PUBLIC_INPUTS_LEN] =
        words(&bundle.public_inputs, "public inputs")?;
    let proof: [U256; EVM_PROOF_WORDS] = words(&bundle.proof, "decider proof")?;

    let steps = pub_inputs[0];
    let mut z0 = [U256::ZERO; UNIFIED_STATE_LEN];
    let mut z_n = [U256::ZERO; UNIFIED_STATE_LEN];
    z0.copy_from_slice(&pub_inputs[1..1 + UNIFIED_STATE_LEN]);
    z_n.copy_from_slice(&pub_inputs[1 + UNIFIED_STATE_LEN..]);

    Ok(submitCall {
        steps,
        z0,
        zN: z_n,
        proof,
        nullifier: parse_nullifier(&bundle.nullifier)?,
    })
}

// ── DestinationChainSubmitter impl ────────────────────────────────────────────

#[async_trait::async_trait]
impl<P: Provider<Http<Client>> + Send + Sync> DestinationChainSubmitter for EthereumDestination<P> {
    /// Submit a proven [`RelayBundle`] to `BridgeDest.sol::submit`.
    async fn submit(&self, bundle: &RelayBundle) -> Result<Vec<u8>, BridgeError> {
        let calldata = build_submit_call(bundle)?.abi_encode();

        let tx = alloy_rpc_types::TransactionRequest::default()
            .to(self.bridge_address)
            .input(alloy_rpc_types::TransactionInput::new(Bytes::from(calldata)));

        let pending = self
            .provider
            .send_transaction(tx)
            .await
            .map_err(|e| BridgeError::Destination(format!("send_transaction failed: {e}")))?;

        let receipt = pending
            .get_receipt()
            .await
            .map_err(|e| BridgeError::Destination(format!("awaiting receipt failed: {e}")))?;

        if !receipt.status() {
            return Err(BridgeError::Destination(
                "BridgeDest.sol reverted — proof invalid, replay, or input mismatch".into(),
            ));
        }

        tracing::info!(
            tx_hash = %receipt.transaction_hash,
            chain_id = self.chain_id,
            "proof submitted successfully"
        );

        Ok(receipt.transaction_hash.as_slice().to_vec())
    }

    async fn is_nullifier_used(&self, nullifier: &[u8]) -> Result<bool, BridgeError> {
        let nullifier_bytes = parse_nullifier(nullifier)?;
        let calldata = isNullifierUsedCall { nullifier: nullifier_bytes }.abi_encode();

        let result = self
            .provider
            .call(
                &alloy_rpc_types::TransactionRequest::default()
                    .to(self.bridge_address)
                    .input(alloy_rpc_types::TransactionInput::new(
                        Bytes::from(calldata),
                    )),
            )
            .await
            .map_err(|e| BridgeError::Destination(format!("isNullifierUsed call failed: {e}")))?;

        Ok(result.last().copied().unwrap_or(0) == 1)
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_nullifier_length_check() {
        assert!(parse_nullifier(&[0u8; 32]).is_ok());
        assert!(parse_nullifier(&[0u8; 31]).is_err());
        assert!(parse_nullifier(&[0u8; 33]).is_err());
    }

    // `EthereumDestination::new` only parses the key and builds an HTTP provider
    // (alloy's `.on_http` does not dial), so these run offline with no node.

    #[tokio::test]
    async fn new_rejects_invalid_private_key() {
        let r = EthereumDestination::new(
            "http://localhost:8545",
            "not-a-valid-key",
            Address::ZERO,
            1,
        )
        .await;
        assert!(r.is_err(), "a malformed PRIVATE_KEY must fail fast");
    }

    #[tokio::test]
    async fn new_accepts_valid_private_key() {
        // Well-known anvil dev account #0 key — public, throwaway, never funded
        // on a real network. Exercises the signer/wallet construction path.
        let key = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
        let r = EthereumDestination::new("http://localhost:8545", key, Address::ZERO, 1).await;
        assert!(r.is_ok(), "a valid PRIVATE_KEY must construct a signing destination");
    }

    /// Build a bundle whose word `k` (in both public inputs and proof) has a
    /// recognisable last byte, so reshaping can be checked positionally.
    fn mock_bundle() -> RelayBundle {
        let public_inputs: Vec<u8> = (0..PUBLIC_INPUTS_LEN)
            .flat_map(|w| {
                let mut word = [0u8; 32];
                word[31] = 0x10 + w as u8;
                word
            })
            .collect();
        let proof: Vec<u8> = (0..EVM_PROOF_WORDS)
            .flat_map(|w| {
                let mut word = [0u8; 32];
                word[31] = 0xA0 + w as u8;
                word
            })
            .collect();
        RelayBundle {
            public_inputs,
            proof,
            nullifier: vec![0x7Eu8; 32],
        }
    }

    #[test]
    fn test_build_submit_call_reshapes_bundle() {
        let bundle = mock_bundle();
        let call = build_submit_call(&bundle).unwrap();

        // steps = word 0; z0 = words 1..11; zN = words 11..21.
        assert_eq!(call.steps, U256::from(0x10));
        assert_eq!(call.z0[0], U256::from(0x11));
        assert_eq!(call.z0[9], U256::from(0x1A));
        assert_eq!(call.zN[0], U256::from(0x1B));
        assert_eq!(call.zN[9], U256::from(0x24));
        // proof words pass through positionally.
        assert_eq!(call.proof[0], U256::from(0xA0));
        assert_eq!(call.proof[24], U256::from(0xB8));
        assert_eq!(call.nullifier, FixedBytes::<32>::from_slice(&[0x7Eu8; 32]));
    }

    #[test]
    fn test_submit_calldata_roundtrips() {
        let bundle = mock_bundle();
        let call = build_submit_call(&bundle).unwrap();
        let calldata = call.abi_encode();
        let decoded = submitCall::abi_decode(&calldata, true).unwrap();

        assert_eq!(decoded.steps, call.steps);
        assert_eq!(decoded.z0, call.z0);
        assert_eq!(decoded.zN, call.zN);
        assert_eq!(decoded.proof, call.proof);
        assert_eq!(decoded.nullifier, call.nullifier);
    }

    #[test]
    fn test_build_submit_call_rejects_wrong_proof_len() {
        let mut bundle = mock_bundle();
        bundle.proof.pop();
        assert!(build_submit_call(&bundle).is_err());
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./WrappedETH.sol";

/// @title IDeciderVerifier
/// @notice On-chain verifier for the SINGLE co-fold decider proof. Matches the
///         `OpaqueDecider` interface of Sonobe's generated `NovaDecider`
///         (`nova_cyclefold_decider.askama.sol`) for a state length of
///         `UNIFIED_STATE_LEN = 10` — the co-fold unified state vector
///         `[block_number, header_hash, chain_root, nullifier, dest_chain_id,
///           amount_lo, amount_hi, recipient, token, block_number_evt]`.
///
/// @dev    The 25-element `proof` array packs (in order):
///           U_i.cmW(2), U_i.cmE(2), u_i.cmW(2),
///           cmT(2), r(1),
///           pA(2), pB(4), pC(2),
///           challenge_W, challenge_E, eval_W, eval_E (4),
///           kzg_proof_W(2), kzg_proof_E(2).
///         The relayer's `EVMProofEncoder` + `EthereumDestination` produce
///         these in exactly the layout Sonobe's
///         `prepare_calldata_for_nova_cyclefold_verifier` emits, so this
///         contract is a thin pass-through to the generated verifier.
interface IDeciderVerifier {
    function verifyOpaqueNovaProofWithInputs(
        uint256 steps,
        uint256[10] calldata initial_state,
        uint256[10] calldata final_state,
        uint256[25] calldata proof
    ) external view returns (bool);
}

/// @title BridgeDest
/// @notice Destination-chain entry point for the co-fold bridge. Verifies the
///         single Nova-CycleFold/Groth16 decider proof, enforces the genesis
///         anchor and the destination/replay/range checks, and mints wETH to
///         the recipient. Non-upgradeable, no admin role.
///
/// @dev    There is ONE proof and ONE verifier. The unified IVC state surfaces
///         everything the contract needs:
///           - `initial_state` (z₀) — the configured IVC genesis; the proof
///             must attest to a chain rooted in the deployer-chosen anchor.
///           - `final_state` (z_N) — after `steps` foldings. Its chain portion
///             (`z_N[0..3]`) ends at the folded chain head, and its event slots
///             (`z_N[3..10]`) carry the relayed transfer's public fields. The
///             chain↔event binding (`chain_root == z_N[2]`) is enforced
///             in-circuit, so no Solidity cross-check is required.
contract BridgeDest {
    /// Indices into the unified state vector (both `initial_state` and
    /// `final_state` are `uint256[10]`). Named constants so a reorder on the
    /// circuit side cannot silently desync this file.
    uint256 internal constant Z_BLOCK_NUMBER     = 0;
    uint256 internal constant Z_HEADER_HASH      = 1;
    uint256 internal constant Z_CHAIN_ROOT       = 2;
    uint256 internal constant Z_NULLIFIER        = 3;
    uint256 internal constant Z_DEST_CHAIN_ID    = 4;
    uint256 internal constant Z_AMOUNT_LO        = 5;
    uint256 internal constant Z_AMOUNT_HI        = 6;
    uint256 internal constant Z_RECIPIENT        = 7;
    uint256 internal constant Z_TOKEN            = 8;
    uint256 internal constant Z_BLOCK_NUMBER_EVT = 9;

    /// 64-bit mask used to validate that amount limbs are in range.
    uint256 internal constant U64_MASK = (1 << 64) - 1;

    // --- State ---

    IDeciderVerifier public immutable decider;
    WrappedETH       public immutable wrappedETH;
    uint64           public immutable destChainId;

    /// Configured IVC genesis (z₀'s chain portion). Asserted equal to
    /// `initial_state[0..3]` on every submit so the proof must attest to a
    /// chain rooted in the deployer-chosen anchor.
    uint256 public immutable genesisBlockNumber;
    uint256 public immutable genesisHeaderHash;
    uint256 public immutable genesisChainRoot;

    /// Replay registry. True once the nullifier has been consumed.
    mapping(bytes32 => bool) public nullifiers;

    // --- Events ---

    event TransferCompleted(
        address indexed recipient,
        uint128 amount,
        bytes32 indexed nullifier
    );

    // --- Constructor ---

    constructor(
        address _decider,
        uint64  _destChainId,
        uint256 _genesisBlockNumber,
        uint256 _genesisHeaderHash,
        uint256 _genesisChainRoot
    ) {
        require(_decider != address(0), "BridgeDest: zero decider verifier");
        require(_destChainId != 0,      "BridgeDest: zero dest chain id");
        decider            = IDeciderVerifier(_decider);
        destChainId        = _destChainId;
        genesisBlockNumber = _genesisBlockNumber;
        genesisHeaderHash  = _genesisHeaderHash;
        genesisChainRoot   = _genesisChainRoot;
        wrappedETH         = new WrappedETH();
    }

    // --- Replay-check view (called by the relayer over eth_call) ---

    /// @notice True iff `nullifier` has already been consumed by a successful
    ///         `submit`. The relayer uses this to skip already-bridged events.
    function isNullifierUsed(bytes32 nullifier) external view returns (bool) {
        return nullifiers[nullifier];
    }

    // --- Core verification sequence ---

    /// @notice Submit a single co-fold decider proof, verify it against the
    ///         framework's bindings, register the nullifier, and mint wETH.
    /// @param  steps          Number of folded IVC steps (`i` in Nova).
    /// @param  z0             z₀ — must equal the configured genesis (chain part).
    /// @param  zN             z_N — final unified state (chain head + event slots).
    /// @param  proof          25-element Nova-CycleFold decider proof.
    /// @param  nullifier      `bytes32(zN[Z_NULLIFIER])`, redundant but
    ///                        cross-checked so the registry entry is unambiguous.
    function submit(
        uint256                 steps,
        uint256[10]  calldata   z0,
        uint256[10]  calldata   zN,
        uint256[25]  calldata   proof,
        bytes32                 nullifier
    ) external {
        // ── Cheap calldata checks first (revert before expensive verification) ──

        // Genesis anchor: the proof must attest to a chain rooted in the
        // deployer-configured z₀. Separate requires so the revert reason
        // pinpoints which field disagrees.
        require(
            z0[Z_BLOCK_NUMBER] == genesisBlockNumber,
            "BridgeDest: genesis block number mismatch"
        );
        require(
            z0[Z_HEADER_HASH] == genesisHeaderHash,
            "BridgeDest: genesis header hash mismatch"
        );
        require(
            z0[Z_CHAIN_ROOT] == genesisChainRoot,
            "BridgeDest: genesis chain root mismatch"
        );

        // Destination chain binding — event must be addressed to this chain.
        require(
            zN[Z_DEST_CHAIN_ID] == uint256(destChainId),
            "BridgeDest: wrong dest chain"
        );

        // Nullifier consistency: the bytes32 argument the relayer passes must
        // equal what the proof commits to in z_N.
        require(
            bytes32(zN[Z_NULLIFIER]) == nullifier,
            "BridgeDest: nullifier mismatch"
        );

        // Replay prevention.
        require(!nullifiers[nullifier], "BridgeDest: nullifier already used");

        // Amount limbs must each fit in u64.
        require(zN[Z_AMOUNT_LO] <= U64_MASK, "BridgeDest: amount_lo out of range");
        require(zN[Z_AMOUNT_HI] <= U64_MASK, "BridgeDest: amount_hi out of range");

        // ── Single proof verification ───────────────────────────────────────────

        require(
            decider.verifyOpaqueNovaProofWithInputs(steps, z0, zN, proof),
            "BridgeDest: invalid proof"
        );

        // ── Effects ───────────────────────────────────────────────────────────

        nullifiers[nullifier] = true;

        address recipient = address(uint160(zN[Z_RECIPIENT]));
        uint128 amount = uint128(
            (zN[Z_AMOUNT_HI] << 64) | zN[Z_AMOUNT_LO]
        );

        wrappedETH.mint(recipient, uint256(amount));
        emit TransferCompleted(recipient, amount, nullifier);
    }
}

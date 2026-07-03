// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/BridgeDest.sol";
import "../src/NovaDecider.sol";
import "../src/WrappedETH.sol";

/// @notice Phase-6 integration test: drives a REAL co-fold decider proof —
///         exported by `circuits::export_verifier_artifacts` to
///         `artifacts/sample_{proof,public_inputs}.hex` — through the genuine
///         Sonobe-generated `NovaDecider` and the production `BridgeDest`.
///
/// Unlike `BridgeDest.t.sol` (which mocks the verifier), this proves the whole
/// on-chain path end-to-end: the verifier accepts the real proof, and a valid
/// `submit` mints. If the wire layout pinned in Phase 5 (the 25-word proof,
/// the `i ++ z0 ++ zN` public inputs, the `zN` event-field positions) were
/// wrong, these tests would fail.
contract BridgeDestIntegrationTest is Test {
    NovaDecider decider;
    BridgeDest  bridge;
    WrappedETH  weth;

    // Parsed artifact values (filled in setUp).
    uint256       steps;
    uint256[10]   z0;
    uint256[10]   zN;
    uint256[25]   proof;
    bytes32       nullifier;

    function setUp() public {
        // Skip the whole suite cleanly when the exported artifacts are absent
        // (e.g. a fresh clone / CI without the prover bundle) instead of failing.
        bytes memory pub;
        bytes memory pf;
        try this.readHexExternal("../artifacts/sample_public_inputs.hex") returns (bytes memory b) {
            pub = b;
        } catch {
            vm.skip(true);
            return;
        }
        pf = _readHex("../artifacts/sample_proof.hex");

        // Public inputs are `i ++ z0(10) ++ zN(10)` = 21 big-endian words.
        require(pub.length == 21 * 32, "unexpected public-inputs length");
        require(pf.length  == 25 * 32, "unexpected proof length");

        steps = _word(pub, 0);
        for (uint256 i = 0; i < 10; i++) {
            z0[i] = _word(pub, 1 + i);
            zN[i] = _word(pub, 11 + i);
        }
        for (uint256 i = 0; i < 25; i++) {
            proof[i] = _word(pf, i);
        }
        nullifier = bytes32(zN[3]); // Z_NULLIFIER

        // Deploy the genuine verifier, and a BridgeDest anchored at the proof's
        // own genesis (z0[0..3]) and dest chain (zN[4]) so the cheap checks pass
        // and the only thing under test is the real proof.
        decider = new NovaDecider();
        bridge = new BridgeDest(
            address(decider),
            uint64(zN[4]),  // Z_DEST_CHAIN_ID
            z0[0],          // genesis block_number
            z0[1],          // genesis header_hash
            z0[2]           // genesis chain_root
        );
        weth = bridge.wrappedETH();
    }

    /// The generated verifier accepts the real proof on its own.
    function test_real_proof_verifies_on_decider() public view {
        assertTrue(
            decider.verifyOpaqueNovaProofWithInputs(steps, z0, zN, proof),
            "NovaDecider rejected a valid proof"
        );
    }

    /// Records the MEASURED on-chain verification cost of the deployed
    /// `z_len = 10` decider and guards against regressions.
    ///
    /// Two figures, both real and ~120k apart:
    ///   - `forge test --gas-report` attributes **~948k** to
    ///     `verifyOpaqueNovaProofWithInputs` (inner `verifyNovaProof` ~918k) —
    ///     the function-body cost, and the number quoted for the prototype.
    ///   - the `gasleft()` delta here measures the **full external call**
    ///     (~1.07M): function body + CALL opcode + copying the 46-word
    ///     calldata (steps ++ z0[10] ++ zN[10] ++ proof[25]).
    ///
    /// Sonobe's headline ~280k is for a `z_len = 1` verifier; the wide
    /// public-input vector (56 Groth16 pub signals → that many EC scalar-muls)
    /// is the entire difference. The gap is recoverable by hashing the event
    /// fields into fewer carried state slots (README §9.2). Bounds are generous:
    /// the point is to pin the measurement and catch regressions, not assert an
    /// exact constant. Run `forge test --gas-report` for the canonical ~948k.
    function test_decider_verification_gas() public {
        uint256 before = gasleft();
        bool ok = decider.verifyOpaqueNovaProofWithInputs(steps, z0, zN, proof);
        uint256 used = before - gasleft();

        assertTrue(ok, "proof must verify");
        emit log_named_uint("verifyOpaqueNovaProofWithInputs external-call gas", used);

        // Function body ~948k (gas-report); full external call ~1.07M here.
        assertGt(used, 800_000,   "verification far below measured ~948k - check verifier");
        assertLt(used, 1_200_000, "verification regressed above ~1.2M");
    }

    /// Full path: a real proof through `BridgeDest.submit` mints to the
    /// recipient carried in `zN` and records the nullifier.
    function test_submit_with_real_proof_mints() public {
        address recipient = address(uint160(zN[7])); // Z_RECIPIENT
        uint128 amount = uint128((zN[6] << 64) | zN[5]); // hi<<64 | lo

        assertEq(weth.balanceOf(recipient), 0);
        assertFalse(bridge.isNullifierUsed(nullifier));

        bridge.submit(steps, z0, zN, proof, nullifier);

        assertEq(weth.balanceOf(recipient), uint256(amount), "mint amount mismatch");
        assertTrue(bridge.isNullifierUsed(nullifier), "nullifier not recorded");
    }

    /// A real proof cannot be replayed.
    function test_real_proof_replay_reverts() public {
        bridge.submit(steps, z0, zN, proof, nullifier);
        vm.expectRevert("BridgeDest: nullifier already used");
        bridge.submit(steps, z0, zN, proof, nullifier);
    }

    /// Tampering a single proof word makes the SNARK verification fail. The
    /// generated verifier reverts internally (KZG/Groth16 `require`s), so the
    /// submit reverts rather than returning false — assert any revert.
    function test_tampered_proof_reverts() public {
        uint256[25] memory bad = proof;
        bad[24] = bad[24] ^ 1; // flip a bit in the last (E kzg) proof word

        vm.expectRevert();
        decider.verifyOpaqueNovaProofWithInputs(steps, z0, zN, bad);
    }

    /// Tampering the final state (z_N) breaks the Groth16 public-input binding.
    function test_tampered_state_reverts() public {
        uint256[10] memory badZ = zN;
        badZ[7] = badZ[7] ^ 1; // flip a bit in the recipient slot

        vm.expectRevert();
        decider.verifyOpaqueNovaProofWithInputs(steps, z0, badZ, proof);
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    /// Read a `0x`-less hex file (no trailing newline) into bytes.
    function _readHex(string memory path) internal view returns (bytes memory) {
        return vm.parseBytes(string.concat("0x", vm.readFile(path)));
    }

    /// External wrapper so `setUp` can `try/catch` a missing-file revert and
    /// skip the suite rather than failing it.
    function readHexExternal(string memory path) external view returns (bytes memory) {
        return _readHex(path);
    }

    /// Read the `i`-th 32-byte big-endian word of a `bytes` buffer as a uint256.
    function _word(bytes memory b, uint256 i) internal pure returns (uint256 v) {
        assembly {
            v := mload(add(add(b, 0x20), mul(i, 0x20)))
        }
    }
}

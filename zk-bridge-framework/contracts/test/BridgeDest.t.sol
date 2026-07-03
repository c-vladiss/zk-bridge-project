// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/BridgeDest.sol";
import "../src/WrappedETH.sol";

/// @notice Mock Sonobe-style co-fold decider verifier with a switchable result.
contract MockDeciderVerifier is IDeciderVerifier {
    bool public result = true;

    function setResult(bool _result) external { result = _result; }

    function verifyOpaqueNovaProofWithInputs(
        uint256,
        uint256[10] calldata,
        uint256[10] calldata,
        uint256[25] calldata
    ) external view returns (bool) {
        return result;
    }
}

contract BridgeDestTest is Test {
    MockDeciderVerifier decider;
    WrappedETH          weth;
    BridgeDest          bridge;

    address alice = makeAddr("alice");

    uint64  constant DEST_CHAIN = 560048; // Hoodi
    bytes32 constant NULLIFIER  = bytes32(uint256(0xDEADBEEF));
    uint256 constant CHAIN_ROOT = 999;
    uint256 constant STEPS      = 100;

    // Placeholder genesis triple.
    uint256 constant GENESIS_BLOCK_NUMBER = 6_000_000;
    uint256 constant GENESIS_HEADER_HASH  = uint256(keccak256("genesis-header"));
    uint256 constant GENESIS_CHAIN_ROOT   = uint256(keccak256("genesis-chain-root"));

    // Shared proof inputs (unified state vectors + opaque proof).
    uint256[10] z0;
    uint256[10] zN;
    uint256[25] proof;

    function setUp() public {
        decider = new MockDeciderVerifier();
        bridge = new BridgeDest(
            address(decider),
            DEST_CHAIN,
            GENESIS_BLOCK_NUMBER,
            GENESIS_HEADER_HASH,
            GENESIS_CHAIN_ROOT
        );
        weth = bridge.wrappedETH();

        _buildValidInputs();
    }

    function _buildValidInputs() internal {
        // z₀ chain portion — must match the contract's configured genesis;
        // event slots are zero at genesis.
        z0[0] = GENESIS_BLOCK_NUMBER;
        z0[1] = GENESIS_HEADER_HASH;
        z0[2] = GENESIS_CHAIN_ROOT;

        // z_N — folded final unified state: chain head + event slots.
        zN[0] = GENESIS_BLOCK_NUMBER + STEPS; // block_number
        zN[1] = 111;                          // header_hash
        zN[2] = CHAIN_ROOT;                   // chain_root
        zN[3] = uint256(NULLIFIER);           // nullifier
        zN[4] = uint256(DEST_CHAIN);          // dest_chain_id
        zN[5] = 1 ether;                      // amount_lo
        zN[6] = 0;                            // amount_hi
        zN[7] = uint256(uint160(alice));      // recipient
        zN[8] = 0;                            // token
        zN[9] = GENESIS_BLOCK_NUMBER + 10;    // block_number_evt

        // proof contents don't matter — the mock verifier ignores them.
    }

    function _submit() internal {
        bridge.submit(STEPS, z0, zN, proof, NULLIFIER);
    }

    function test_valid_submission_mints_tokens() public {
        _submit();
        assertEq(weth.balanceOf(alice), 1 ether);
        assertTrue(bridge.isNullifierUsed(NULLIFIER));
    }

    function test_genesis_block_number_mismatch_reverts() public {
        z0[0] = GENESIS_BLOCK_NUMBER + 1;
        vm.expectRevert("BridgeDest: genesis block number mismatch");
        _submit();
    }

    function test_genesis_header_hash_mismatch_reverts() public {
        z0[1] = GENESIS_HEADER_HASH + 1;
        vm.expectRevert("BridgeDest: genesis header hash mismatch");
        _submit();
    }

    function test_genesis_chain_root_mismatch_reverts() public {
        z0[2] = GENESIS_CHAIN_ROOT + 1;
        vm.expectRevert("BridgeDest: genesis chain root mismatch");
        _submit();
    }

    function test_wrong_dest_chain_reverts() public {
        zN[4] = 1;
        vm.expectRevert("BridgeDest: wrong dest chain");
        _submit();
    }

    function test_nullifier_arg_mismatch_reverts() public {
        bytes32 wrong = bytes32(uint256(0xCAFE));
        vm.expectRevert("BridgeDest: nullifier mismatch");
        bridge.submit(STEPS, z0, zN, proof, wrong);
    }

    function test_nullifier_replay_reverts() public {
        _submit();
        vm.expectRevert("BridgeDest: nullifier already used");
        _submit();
    }

    function test_amount_lo_out_of_range_reverts() public {
        zN[5] = uint256(type(uint64).max) + 1;
        vm.expectRevert("BridgeDest: amount_lo out of range");
        _submit();
    }

    function test_amount_hi_out_of_range_reverts() public {
        zN[6] = uint256(type(uint64).max) + 1;
        vm.expectRevert("BridgeDest: amount_hi out of range");
        _submit();
    }

    function test_invalid_proof_reverts() public {
        decider.setResult(false);
        vm.expectRevert("BridgeDest: invalid proof");
        _submit();
    }

    function test_amount_reconstruction_two_limbs() public {
        zN[5] = 1;
        zN[6] = 2;
        uint128 expected = uint128((uint256(2) << 64) | 1);
        _submit();
        assertEq(weth.balanceOf(alice), expected);
    }

    function test_constructor_rejects_zero_addresses() public {
        vm.expectRevert("BridgeDest: zero decider verifier");
        new BridgeDest(
            address(0), DEST_CHAIN,
            GENESIS_BLOCK_NUMBER, GENESIS_HEADER_HASH, GENESIS_CHAIN_ROOT
        );

        vm.expectRevert("BridgeDest: zero dest chain id");
        new BridgeDest(
            address(decider), 0,
            GENESIS_BLOCK_NUMBER, GENESIS_HEADER_HASH, GENESIS_CHAIN_ROOT
        );
    }

    function test_genesis_immutables_exposed() public view {
        assertEq(bridge.genesisBlockNumber(), GENESIS_BLOCK_NUMBER);
        assertEq(bridge.genesisHeaderHash(),  GENESIS_HEADER_HASH);
        assertEq(bridge.genesisChainRoot(),   GENESIS_CHAIN_ROOT);
    }
}

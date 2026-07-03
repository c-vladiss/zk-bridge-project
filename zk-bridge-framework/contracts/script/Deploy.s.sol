// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Script.sol";
import "../src/BridgeSource.sol";
import "../src/BridgeDest.sol";

contract DeploySource is Script {
    function run() external {
        vm.startBroadcast();
        BridgeSource source = new BridgeSource();
        console.log("BridgeSource deployed at:", address(source));
        vm.stopBroadcast();
    }
}

contract DeployDest is Script {
    function run() external {
        // The deployed Sonobe-generated `NovaDecider` co-fold verifier
        // (rendered by `SonobeChainProver::render_solidity_verifier`, see
        // contracts/src/NovaDecider.sol). Required — deploy it first and export
        // its address. `vm.envAddress` reverts if unset, so a misconfigured
        // deploy fails loudly rather than anchoring on a placeholder.
        address decider = vm.envAddress("DECIDER_VERIFIER_ADDRESS");

        // EIP-155 id of this (destination) chain; default Hoodi.
        uint64 destChain = uint64(vm.envOr("DEST_CHAIN_ID", uint256(560048)));

        // IVC genesis (z₀'s chain portion): the block number, Poseidon
        // header_hash, and Poseidon chain_root the circuit was anchored at when
        // its verifier was generated. Immutable on `BridgeDest` and MUST equal
        // the relayer's GENESIS_* env (`BlockHeaderCircuit::new(_, GenesisHeader
        // { ... })`) and the proof's z0[0..3]. Hex is read big-endian, matching
        // the integer the operator types into the relayer env. Defaults to the
        // all-zero local-dev genesis.
        uint256 genesisBlockNumber = vm.envOr("GENESIS_BLOCK_NUMBER", uint256(0));
        uint256 genesisHeaderHash  = vm.envOr("GENESIS_HEADER_HASH",  uint256(0));
        uint256 genesisChainRoot   = vm.envOr("GENESIS_CHAIN_ROOT",   uint256(0));

        vm.startBroadcast();
        BridgeDest dest = new BridgeDest(
            decider,
            destChain,
            genesisBlockNumber,
            genesisHeaderHash,
            genesisChainRoot
        );
        console.log("BridgeDest deployed at: ", address(dest));
        console.log("WrappedETH deployed at: ", address(dest.wrappedETH()));
        console.log("  decider verifier:     ", decider);
        console.log("  dest chain id:        ", destChain);
        vm.stopBroadcast();
    }
}

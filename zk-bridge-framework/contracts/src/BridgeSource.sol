// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title BridgeSource
/// @notice Locks native ETH on the source chain and emits the canonical
///         `TokenLocked` event the relayer's `EthereumEventDecoder`
///         parses. Non-upgradeable. No admin role post-deployment.
///
/// @dev    All event fields are non-indexed: the framework's decoder
///         reads them positionally out of `data`, which must be
///         exactly `EVM_LOG_DATA_LEN = 192` bytes (6 × 32-byte ABI words).
///         Adding `indexed` to any field would move it into a topic and
///         shrink `data`, breaking that contract.
contract BridgeSource {
    /// @notice Canonical bridge lock event. Layout matches the
    ///         `framework::BridgeEvent` / `Witness` field order.
    /// @param sender       Source-chain address that locked the funds.
    /// @param recipient    Destination-chain recipient as 32 bytes
    ///                     (EVM addresses are left-zero-padded; Cosmos
    ///                     bech32 hashes; Solana pubkeys fit natively).
    /// @param token        Source-chain token address. `address(0)` for
    ///                     native ETH; the canonical witness still
    ///                     carries this field for ERC-20 forward compat.
    /// @param amount       Locked amount in the token's smallest unit.
    ///                     `uint128` covers any practical ERC-20 supply
    ///                     and matches `BridgeEvent::amount`.
    /// @param destChainId  EIP-155 destination chain ID. Folded into
    ///                     the nullifier to prevent cross-chain replay.
    /// @param nonce        Per-sender monotonic counter.
    event TokenLocked(
        address sender,
        bytes32 recipient,
        address token,
        uint128 amount,
        uint64  destChainId,
        uint64  nonce
    );

    /// @notice Per-sender nonce counter. `uint64` matches the
    ///         framework witness; sender nonces never approach 2^64.
    mapping(address => uint64) public nonces;

    /// @notice Lock native ETH and emit `TokenLocked`.
    /// @param  recipient    Recipient on the destination chain (bytes32).
    /// @param  destChainId  EIP-155 chain ID of the destination.
    function lock(bytes32 recipient, uint64 destChainId) external payable {
        require(msg.value > 0,                       "BridgeSource: amount must be > 0");
        require(msg.value <= type(uint128).max,      "BridgeSource: amount exceeds uint128");
        require(recipient != bytes32(0),             "BridgeSource: zero recipient");
        require(destChainId != 0,                    "BridgeSource: zero dest chain");

        uint64 nonce = nonces[msg.sender]++;

        emit TokenLocked(
            msg.sender,
            recipient,
            address(0),            // native ETH
            uint128(msg.value),
            destChainId,
            nonce
        );
    }
}

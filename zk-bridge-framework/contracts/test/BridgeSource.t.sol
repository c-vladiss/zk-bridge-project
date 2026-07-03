// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/BridgeSource.sol";

contract BridgeSourceTest is Test {
    BridgeSource bridge;
    address alice = makeAddr("alice");
    bytes32 dest;
    uint64 constant DEST_CHAIN = 560048; // Hoodi

    function setUp() public {
        bridge = new BridgeSource();
        vm.deal(alice, 10 ether);
        // Mock destination recipient: a 32-byte value distinct from any EVM address.
        dest = bytes32(uint256(0xCAFEBABE));
    }

    function test_lock_emits_canonical_event() public {
        vm.prank(alice);
        vm.expectEmit(false, false, false, true);
        emit BridgeSource.TokenLocked(
            alice,
            dest,
            address(0),
            uint128(1 ether),
            DEST_CHAIN,
            0
        );
        bridge.lock{value: 1 ether}(dest, DEST_CHAIN);
    }

    function test_nonce_increments() public {
        vm.prank(alice);
        bridge.lock{value: 1 ether}(dest, DEST_CHAIN);
        vm.prank(alice);
        bridge.lock{value: 1 ether}(dest, DEST_CHAIN);
        assertEq(bridge.nonces(alice), 2);
    }

    function test_rejects_zero_value() public {
        vm.prank(alice);
        vm.expectRevert("BridgeSource: amount must be > 0");
        bridge.lock{value: 0}(dest, DEST_CHAIN);
    }

    function test_rejects_amount_above_uint128() public {
        // type(uint128).max + 1 wei would require >3.4e20 ETH — not
        // reachable on testnet. Force the failure by minting alice a
        // huge balance and locking it.
        uint256 tooBig = uint256(type(uint128).max) + 1;
        vm.deal(alice, tooBig);
        vm.prank(alice);
        vm.expectRevert("BridgeSource: amount exceeds uint128");
        bridge.lock{value: tooBig}(dest, DEST_CHAIN);
    }

    function test_rejects_zero_recipient() public {
        vm.prank(alice);
        vm.expectRevert("BridgeSource: zero recipient");
        bridge.lock{value: 1 ether}(bytes32(0), DEST_CHAIN);
    }

    function test_rejects_zero_dest_chain() public {
        vm.prank(alice);
        vm.expectRevert("BridgeSource: zero dest chain");
        bridge.lock{value: 1 ether}(dest, 0);
    }
}

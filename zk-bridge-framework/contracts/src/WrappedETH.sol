// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @title WrappedETH
/// @notice ERC-20 wrapped ETH minted by BridgeDest on successful proof verification.
///         Deployed by BridgeDest from within its constructor. The bridge address
///         is set immutably to msg.sender at construction time — no admin role,
///         no setter, no upgradeability.
contract WrappedETH is ERC20 {
    address public immutable bridge;

    modifier onlyBridge() {
        require(msg.sender == bridge, "WrappedETH: caller is not bridge");
        _;
    }

    /// @notice Constructor is called by BridgeDest. msg.sender is the bridge.
    constructor() ERC20("Wrapped ETH", "wETH") {
        bridge = msg.sender;
    }

    /// @notice Mints wETH to recipient. Called by BridgeDest after proof verification.
    function mint(address to, uint256 amount) external onlyBridge {
        _mint(to, amount);
    }

    /// @notice Burns wETH from holder. Entry point for the reverse bridge direction.
    function burn(address from, uint256 amount) external onlyBridge {
        _burn(from, amount);
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Shares {
    uint256 public price = 2e18;

    function sharesFor(uint256 amount) external view returns (uint256) {
        return amount * 1e18 / price;
    }
}
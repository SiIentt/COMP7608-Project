// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Fee {
    function fee(uint256 amount, uint256 bps) external pure returns (uint256) {
        return amount * bps / 10000;
    }
}
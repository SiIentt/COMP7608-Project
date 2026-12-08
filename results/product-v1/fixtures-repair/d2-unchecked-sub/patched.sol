// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Counter {
    uint256 public total;

    function spend(uint256 amount) external {
        require(amount <= total, "insufficient");
        total -= amount;
    }
}
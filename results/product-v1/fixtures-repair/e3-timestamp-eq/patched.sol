// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Timelock {
    uint256 public unlockAt;

    constructor() {
        unlockAt = block.timestamp + 1 days;
    }

    function released() external view returns (bool) {
        return block.timestamp >= unlockAt;
    }
}
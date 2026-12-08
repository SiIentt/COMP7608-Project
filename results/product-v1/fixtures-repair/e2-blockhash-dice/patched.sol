// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Dice {
    bytes32 public entropy;

    function roll() external view returns (uint256) {
        require(entropy != bytes32(0), "no entropy yet");
        return uint256(keccak256(abi.encodePacked(entropy, msg.sender))) % 6;
    }
}
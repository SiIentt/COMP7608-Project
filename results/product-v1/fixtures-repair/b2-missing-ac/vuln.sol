// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Registry {
    address public owner;
    constructor() { owner = msg.sender; }

    function setOwner(address next) external {
        owner = next;
    }
}
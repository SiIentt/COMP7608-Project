// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Pool {
    address public owner;
    bool public initialized;

    function initialize(address o) external {
        owner = o;
        initialized = true;
    }
}
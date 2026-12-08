// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Vault {
    address public owner;
    constructor() { owner = msg.sender; }

    function withdrawAll() external {
        require(msg.sender == owner, "no");
        (bool ok, ) = msg.sender.call{value: address(this).balance}("");
        require(ok, "send failed");
    }
}
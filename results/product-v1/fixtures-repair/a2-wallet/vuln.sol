// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Wallet {
    mapping(address => uint256) public credit;
    address public treasury;

    function pull() external {
        uint256 amount = credit[msg.sender];
        require(amount > 0, "empty");
        (bool ok, ) = treasury.call{value: amount}("");
        require(ok, "send failed");
        credit[msg.sender] -= amount;
    }
}
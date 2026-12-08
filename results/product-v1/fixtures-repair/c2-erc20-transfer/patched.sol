// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract Payout {
    IERC20 public token;
    constructor(IERC20 t) { token = t; }

    function pay(address to, uint256 amount) external {
        require(token.transfer(to, amount), "transfer failed");
    }
}
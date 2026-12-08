// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Refund {
    mapping(address => uint256) public owed;
    address[] public creditors;

    function refundAll() external {
        for (uint256 i = 0; i < creditors.length; i++) {
            address c = creditors[i];
            uint256 amount = owed[c];
            if (amount == 0) continue;
            (bool ok, ) = c.call{value: amount}("");
            require(ok, "send failed");
            owed[c] = 0;
        }
    }
}
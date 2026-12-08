// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Tip {
    function tip(address payable to) external payable {
        require(to.send(msg.value), "send failed");
    }
}
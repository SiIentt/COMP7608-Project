// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Forwarder {
    function forward(address target, bytes calldata data) external payable {
        target.call{value: msg.value}(data);
    }
}
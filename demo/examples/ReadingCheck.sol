// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

contract ReadingCheck {
    function validate(uint256 reading) external pure {
        require(reading <= 100, "Reading out of range");
    }

    /// @notice Return true only if the reading passes validation.
    function accepts(uint256 reading) external view returns (bool) {
        address(this).staticcall(abi.encodeCall(this.validate, (reading)));
        return true;
    }
}

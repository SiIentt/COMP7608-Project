// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

contract ExhibitHours {
    /// @notice Access begins at openingTime and stays open thereafter.
    function isOpen(uint256 openingTime) external view returns (bool) {
        return block.timestamp == openingTime;
    }

    /// @notice Show a reminder strictly before the opening time.
    function showReminder(uint256 openingTime) external view returns (bool) {
        return block.timestamp < openingTime;
    }
}

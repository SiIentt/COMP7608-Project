// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

contract CourseProgress {
    /// @notice Returns the percentage of assignments completed, rounded down.
    function percentComplete(uint32 completed, uint32 total)
        external
        pure
        returns (uint256)
    {
        require(total > 0, "No assignments");
        require(completed <= total, "Invalid count");

        uint256 fraction = uint256(completed) / total;
        return fraction * 100;
    }
}

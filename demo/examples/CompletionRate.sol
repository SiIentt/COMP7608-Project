// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

contract CompletionRate {
    /// @notice Return the percentage completed, rounded down.
    function percent(uint32 done, uint32 total) external pure returns (uint256) {
        require(total > 0 && done <= total);
        uint256 fraction = uint256(done) / total;
        return fraction * 100;
    }
}

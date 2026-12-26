// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {TS_N, TS_LOG_LIFETIME} from "src/libraries/TSParams.sol";

/// @title Recorded
/// @notice Base for tests that measure something the documents quote.
/// @dev `_record` logs a figure and writes it to a snapshot: one directory per set of gas rules
///      (`gas/old-rules`, `gas/amsterdam`), one file per parameter set (`l1.json`, `s160.json`, `ef.json`). Run with
///      `--gas-snapshot-check=true --gas-snapshot-emit=false`, as CI does, a figure that moved fails the
///      run instead of rewriting the file, and tools/check_figures.py then holds the documents to the
///      snapshot. Nobody copies a number by hand without something noticing.
abstract contract Recorded is Test {
    function _record(string memory name, uint256 value) internal {
        emit log_named_uint(name, value);
        vm.snapshotValue(_parameterSet(), name, value);
    }

    /// The name tools/profile.py gives the parameter set in force, or its sizes if it has no name.
    function _parameterSet() private pure returns (string memory) {
        if (TS_N == 16 && TS_LOG_LIFETIME == 20) return "l1";
        if (TS_N == 20 && TS_LOG_LIFETIME == 20) return "s160";
        if (TS_N == 26 && TS_LOG_LIFETIME == 20) return "ef";
        return string.concat("N", vm.toString(TS_N), "-L", vm.toString(TS_LOG_LIFETIME));
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {TSXMSS} from "ours/libraries/TSXMSS.sol";
import {LeanSphincsAsm} from "sphincs/LeanSphincsAsm.sol";
import {LeanSphincsSAsm} from "sphincs/LeanSphincs-SAsm.sol";
import {LeanSphincsFAsm} from "sphincs/LeanSphincs-FAsm.sol";
import {ForsVerifier} from "nicetry/Verifiers/ForsVerifier.sol";

/// Our verifier wrapped as a standalone contract, the shape the others ship in.
contract OursVerifier {
    function verify(bytes32 ps, bytes32 root, bytes32 m, bytes calldata sig) external pure returns (bool ok) {
        (ok,) = TSXMSS.verify(ps, 10, root, m, sig);
    }
}

/// The same with the tree the account uses: four keys. A contract of its own, so that each of the two has
/// one function and one tree height, as the other projects' verifiers do.
contract OursAccountTreeVerifier {
    function verify(bytes32 ps, bytes32 root, bytes32 m, bytes calldata sig) external pure returns (bool ok) {
        (ok,) = TSXMSS.verify(ps, 2, root, m, sig);
    }
}

/// Second way of measuring, for verifiers that are standalone contracts: gasleft() around a STATICCALL
/// to an already-warm verifier. It includes the call itself and copying the signature into calldata,
/// so it is a few thousand above the in-library figure of Bench.t.sol. Same procedure for everyone.
contract Caller {
    function measure(address verifier, bytes calldata cd) external view returns (uint256 g, bytes memory ret) {
        (bool w,) = verifier.staticcall(""); // warm the address; the result does not matter
        w;
        bool ok;
        g = gasleft();
        (ok, ret) = verifier.staticcall(cd);
        g -= gasleft();
        require(ok, "verifier reverted");
    }
}

contract ExternalTest is Test {
    Caller c;

    function setUp() public {
        c = new Caller();
    }

    function _line(string memory name, uint256 sigBytes, uint256 gasAvg) internal {
        emit log_string(name);
        emit log_named_uint("  signature bytes", sigBytes);
        emit log_named_uint("  verify gas (external call)", gasAvg);
        emit log_named_uint("  verify + signature calldata (16 gas/byte)", gasAvg + 16 * sigBytes);
    }

    /// Vector `i` of test/vectors/ts.json, checked by the verifier at `v`.
    function _ours(string memory name, uint256 i, uint256 height, address v) internal {
        string memory json = vm.readFile("../test/vectors/ts.json");
        string memory k = string.concat(".[", vm.toString(i), "].");
        assertEq(vm.parseJsonUint(json, string.concat(k, "height")), height);
        bytes memory sig = vm.parseJsonBytes(json, string.concat(k, "sigBytes"));
        (uint256 g, bytes memory ret) = c.measure(
            v,
            abi.encodeWithSelector(
                OursVerifier.verify.selector,
                bytes32(vm.parseJsonBytes(json, string.concat(k, "pubSeed"))),
                bytes32(vm.parseJsonBytes(json, string.concat(k, "root"))),
                vm.parseJsonBytes32(json, string.concat(k, "msg")),
                sig
            )
        );
        assertTrue(abi.decode(ret, (bool)));
        _line(name, sig.length, g);
    }

    /// A tree of 1,024 keys, the size every scheme with a tree is measured at on this page.
    function test_ours_external() public {
        _ours("ours TS-XMSS h=10", 7, 10, address(new OursVerifier()));
    }

    /// The tree the account uses: four keys, one transaction.
    function test_ours_external_account_tree() public {
        _ours("ours TS-XMSS h=2, the account's tree", 15, 2, address(new OursAccountTreeVerifier()));
    }

    function _leanSphincs(string memory name, address v, string memory file) internal {
        string memory json = vm.readFile(string.concat("vendor/SPHINCS-/test/fixtures/", file));
        uint256 sum;
        uint256 n;
        uint256 len;
        for (uint256 i = 0; i < 16; i++) {
            string memory k = string.concat(".vectors[", vm.toString(i), "]");
            if (!vm.keyExistsJson(json, string.concat(k, ".sig"))) break;
            bytes memory sig = vm.parseJsonBytes(json, string.concat(k, ".sig"));
            (uint256 g, bytes memory ret) = c.measure(
                v,
                abi.encodeWithSignature(
                    "verify(bytes32,bytes32,bytes32,bytes)",
                    vm.parseJsonBytes32(json, string.concat(k, ".pkSeed")),
                    vm.parseJsonBytes32(json, string.concat(k, ".pkRoot")),
                    vm.parseJsonBytes32(json, string.concat(k, ".message")),
                    sig
                )
            );
            assertTrue(abi.decode(ret, (bool)), "fixture must verify");
            sum += g;
            n++;
            len = sig.length;
        }
        assertGt(n, 0);
        _line(name, len, sum / n);
    }

    function test_leansphincs() public {
        _leanSphincs("SPHINCS- leanSphincs (stateless)", address(new LeanSphincsAsm()), "leansphincs-keccak-kat.json");
    }

    function test_leansphincs_s() public {
        _leanSphincs(
            "SPHINCS- leanSphincs-s (stateless)", address(new LeanSphincsSAsm()), "leansphincs-s-keccak-kat.json"
        );
    }

    function test_leansphincs_f() public {
        _leanSphincs(
            "SPHINCS- leanSphincs-f (stateless)", address(new LeanSphincsFAsm()), "leansphincs-f-keccak-kat.json"
        );
    }

    function test_rivalabs_fors() public {
        string memory json = vm.readFile("vendor/NiceTry/test/vectors/fors-reference-0.json");
        bytes memory sig = vm.parseJsonBytes(json, ".signature");
        address v = address(new ForsVerifier());
        (uint256 g, bytes memory ret) =
            c.measure(v, abi.encodeCall(ForsVerifier.recover, (sig, vm.parseJsonBytes32(json, ".digest"))));
        assertEq(abi.decode(ret, (address)), vm.parseJsonAddress(json, ".address"));
        _line("RivaLabs FORS+C (one key per transaction)", sig.length, g);
    }
}

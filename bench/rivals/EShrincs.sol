// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title EShrincsWotsC
/// @notice The everyday signature of E-SHRINCS (ethereum-magicians.org/t/30740), written here from
///         section 4.2 of its specification: Keccak-256 WOTS+C with w = 16, 32 chains of 16-byte values
///         and a digit sum of 240, the profile the proposal fixes for Ethereum L1. A 546-byte signature.
/// @dev Not the authors' code. They publish a client patch and two wallet patches and no contract, so this
///      is the pure-EVM form their section 4.5 estimates at about 40,000 gas. It has not been run against
///      their test vectors: the test next to it checks it against a signer written plainly from the same
///      text. The chains are walked the way this repository walks its own: unrolled, with no loop per step.
library EShrincsWotsC {
    uint256 internal constant SIG_LEN = 546;

    /// @notice The 32-byte key commitment a signature recovers.
    /// @param chainId first coordinate of the key
    /// @param addr second coordinate: the account
    /// @param keyNonce third coordinate: the account nonce at which the key is in force
    /// @param txHash the 32 bytes signed
    /// @param currPk the commitment in force; its leading 16 bytes enter the message hash
    /// @param sig pk_seed (16) || R (16) || ctr (2) || 32 chain values (16 each)
    /// @return pk the recovered commitment, or zero if the length or the digit sum is wrong
    function recover(uint256 chainId, address addr, uint64 keyNonce, bytes32 txHash, bytes32 currPk, bytes calldata sig)
        internal
        pure
        returns (bytes32 pk)
    {
        if (sig.length != SIG_LEN) return 0;
        assembly ("memory-safe") {
            /// Finish the 32 chains and write their tops at `out`. `a` holds one chain step:
            /// pk_seed (16) || leaf (60) || type || i || j || value, 95 bytes. A chain has r = 15 - d steps
            /// left; r is split into its bits and each bit runs a straight-line block of 8, 4, 2 or 1 steps,
            /// as this repository's own verifier does, so that no step pays for a comparison and two jumps.
            function walk(a, dg, src, out) {
                let jp := add(a, 78)
                let vp := add(a, 79)
                for { let i := 0 } lt(i, 32) { i := add(i, 1) } {
                    let d := shr(252, dg) // next digit: the top four bits of what is left of the digest
                    dg := shl(4, dg)
                    mstore8(add(a, 77), i)
                    let x := calldataload(src)
                    let r := sub(15, d)
                    if and(r, 8) {
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                    }
                    if and(r, 4) {
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                    }
                    if and(r, 2) {
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                    }
                    if and(r, 1) {
                        mstore8(jp, d)
                        mstore(vp, x)
                        x := keccak256(a, 95)
                        d := add(d, 1)
                    }
                    mstore(out, x)
                    out := add(out, 16)
                    src := add(src, 16)
                }
            }

            // Three buffers past the free memory pointer, used and dropped:
            //   a        pk_seed (16) || leaf (60) || type || i || j || value         one chain step, 95 bytes
            //   a + 160  the message hash, then the final commitment
            //   a + 320  pk_seed (16) || leaf (60) || type || 0 || 0 || 32 chain tops  591 bytes
            // leaf = chainId (32) || addr (20) || keyNonce (8)
            let a := mload(0x40)

            calldatacopy(a, sig.offset, 16)
            mstore(add(a, 16), chainId)
            mstore(add(a, 48), shl(96, addr))
            mstore(add(a, 68), shl(192, keyNonce))

            calldatacopy(add(a, 320), sig.offset, 16)
            mstore(add(a, 336), chainId)
            mstore(add(a, 368), shl(96, addr))
            mstore(add(a, 388), shl(192, keyNonce))
            mstore8(add(a, 396), 17) // SF_WOTS_C_PK

            // digest = keccak256(R || pk_seed || currPk[0:16] || leaf || 0x00 0x0b "ESHRINCS_V1" || txHash)
            calldatacopy(add(a, 160), add(sig.offset, 16), 16)
            calldatacopy(add(a, 176), sig.offset, 16)
            mstore(add(a, 192), currPk)
            mstore(add(a, 208), chainId)
            mstore(add(a, 240), shl(96, addr))
            mstore(add(a, 260), shl(192, keyNonce))
            mstore(add(a, 268), hex"000b45534852494e43535f5631")
            mstore(add(a, 281), txHash)

            // h = keccak256(pk_seed || ADRS_GRIND || digest || ctr)
            mstore8(add(a, 76), 22) // SF_WOTS_C_GRIND
            mstore(add(a, 79), keccak256(add(a, 160), 153))
            calldatacopy(add(a, 111), add(sig.offset, 32), 2)
            let h := keccak256(a, 113)

            // Sum of the 32 leading 4-bit digits of h.
            let t := shr(128, h)
            t := add(and(t, 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f), and(shr(4, t), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f))
            t := add(and(t, 0x00ff00ff00ff00ff00ff00ff00ff00ff), and(shr(8, t), 0x00ff00ff00ff00ff00ff00ff00ff00ff))
            t := and(shr(112, mul(t, 0x00010001000100010001000100010001)), 0xffff)

            if eq(t, 240) {
                mstore8(add(a, 76), 16) // SF_WOTS_C_HASH
                walk(a, h, add(sig.offset, 34), add(a, 399))

                // pk = keccak256("ESHRINCS_WOTS_PK_V1" || leaf || pk_seed || root[0:16])
                mstore(add(a, 160), "ESHRINCS_WOTS_PK_V1")
                mstore(add(a, 179), chainId)
                mstore(add(a, 211), shl(96, addr))
                mstore(add(a, 231), shl(192, keyNonce))
                calldatacopy(add(a, 239), sig.offset, 16)
                mstore(add(a, 255), keccak256(add(a, 320), 591))
                pk := keccak256(add(a, 160), 111)
            }
        }
    }
}

/// @notice The verifier as a standalone contract, the shape bench/test/External.t.sol measures.
contract EShrincsVerifier {
    function recover(uint256 chainId, address addr, uint64 keyNonce, bytes32 txHash, bytes32 currPk, bytes calldata sig)
        external
        pure
        returns (bytes32)
    {
        return EShrincsWotsC.recover(chainId, addr, keyNonce, txHash, currPk, sig);
    }
}

/// @title EShrincsAccount
/// @notice A contract account around that signature, for a whole-transaction figure next to
///         `RollingAccount.execute`: one WOTS+C key in force, every call signs with it and installs the next.
/// @dev The shell is this repository's, with the same arguments, the same event and no more than the
///      proposal asks of an account: the 32-byte commitment and the nonce the key is bound to. There is no
///      stateless fallback here, which the proposal has and a measurement of the everyday call does not
///      need. `EShrincsAccount` keeps the commitment whole, as the proposal specifies, in a slot of its
///      own. `EShrincsAccountPacked` keeps its leading 24 bytes beside the nonce in one slot: not the
///      proposal's layout, measured as the least such an account could pay.
abstract contract EShrincsAccountBase {
    event Executed(uint64 indexed nonce, address indexed to, uint256 value, bool success);

    error BadSignature();

    function _load() internal view virtual returns (bytes32 pk, uint64 nonce);

    function _store(bytes32 pk, uint64 nonce) internal virtual;

    function _same(bytes32 recovered, bytes32 stored) internal pure virtual returns (bool);

    function keyState() external view returns (bytes32 pk, uint64 nonce) {
        return _load();
    }

    function digest(address to, uint256 value, bytes calldata data, bytes32 nextPk) public view returns (bytes32) {
        (, uint64 nonce) = _load();
        return _digest(nonce, to, value, data, nextPk);
    }

    function _digest(uint64 nonce, address to, uint256 value, bytes calldata data, bytes32 nextPk)
        private
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(block.chainid, address(this), nonce, nextPk, to, value, keccak256(data)));
    }

    function execute(address to, uint256 value, bytes calldata data, bytes32 nextPk, bytes calldata sig)
        external
        payable
        returns (bool success, bytes memory ret)
    {
        (bytes32 pk, uint64 nonce) = _load();
        bytes32 h = _digest(nonce, to, value, data, nextPk);
        bytes32 got = EShrincsWotsC.recover(block.chainid, address(this), nonce, h, pk, sig);
        if (got == 0 || nextPk == 0 || !_same(got, pk)) revert BadSignature();
        _store(nextPk, nonce + 1);
        (success, ret) = to.call{value: value}(data);
        emit Executed(nonce, to, value, success);
    }

    receive() external payable {}
}

contract EShrincsAccount is EShrincsAccountBase {
    bytes32 private _pk;
    uint64 private _nonce;

    constructor(bytes32 pk0) {
        _pk = pk0;
    }

    function _load() internal view override returns (bytes32 pk, uint64 nonce) {
        return (_pk, _nonce);
    }

    function _store(bytes32 pk, uint64 nonce) internal override {
        _pk = pk;
        _nonce = nonce;
    }

    function _same(bytes32 recovered, bytes32 stored) internal pure override returns (bool) {
        return recovered == stored;
    }
}

contract EShrincsAccountPacked is EShrincsAccountBase {
    uint256 private constant NONCE_MASK = 0xffffffffffffffff;

    uint256 private _pkAndNonce;

    constructor(bytes32 pk0) {
        _pkAndNonce = uint256(pk0) & ~NONCE_MASK;
    }

    function _load() internal view override returns (bytes32 pk, uint64 nonce) {
        uint256 word = _pkAndNonce;
        return (bytes32(word & ~NONCE_MASK), uint64(word));
    }

    function _store(bytes32 pk, uint64 nonce) internal override {
        _pkAndNonce = (uint256(pk) & ~NONCE_MASK) | nonce;
    }

    function _same(bytes32 recovered, bytes32 stored) internal pure override returns (bool) {
        return uint256(recovered) & ~NONCE_MASK == uint256(stored);
    }
}

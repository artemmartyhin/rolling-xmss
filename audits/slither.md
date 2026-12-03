'forge clean' running (wd: F:\Work\pq-dojo)
'forge config --json' running
'forge build --build-info --deny never --skip ./test/** ./script/** --force' running (wd: F:\Work\pq-dojo)
**THIS CHECKLIST IS NOT COMPLETE**. Use `--show-ignored-findings` to show all the results.
Summary
 - [assembly](#assembly) (4 results) (Informational)
## assembly
Impact: Informational
Confidence: High
 - [ ] ID-0
[RollingAccount4337.validateUserOp(PackedUserOperation,bytes32,uint256)](src/accounts/RollingAccount4337.sol#L75-L94) uses assembly
	- [INLINE ASM](src/accounts/RollingAccount4337.sol#L89-L91)

src/accounts/RollingAccount4337.sol#L75-L94


 - [ ] ID-1
[TSXMSS.verify.asm_0.walk()](src/libraries/TSXMSS.sol#L88-L106) uses assembly
	- [INLINE ASM](src/libraries/TSXMSS.sol#L88-L106)

src/libraries/TSXMSS.sol#L88-L106


 - [ ] ID-2
[TSXMSS.verify.asm_0.climb()](src/libraries/TSXMSS.sol#L109-L129) uses assembly
	- [INLINE ASM](src/libraries/TSXMSS.sol#L109-L129)

src/libraries/TSXMSS.sol#L109-L129


 - [ ] ID-3
[TSXMSS.verify(bytes32,uint256,bytes32,bytes32,bytes)](src/libraries/TSXMSS.sol#L77-L159) uses assembly
	- [INLINE ASM](src/libraries/TSXMSS.sol#L82-L158)

src/libraries/TSXMSS.sol#L77-L159



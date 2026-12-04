'forge config --json' running
**THIS CHECKLIST IS NOT COMPLETE**. Use `--show-ignored-findings` to show all the results.
Summary
 - [assembly](#assembly) (10 results) (Informational)
## assembly
Impact: Informational
Confidence: High
 - [ ] ID-0
[RollingAccountFactory.createAccount(bytes32,bytes32,uint8,bytes32,address)](src/factory/RollingAccountFactory.sol#L41-L60) uses assembly
	- [INLINE ASM](src/factory/RollingAccountFactory.sol#L52-L54)

src/factory/RollingAccountFactory.sol#L41-L60


 - [ ] ID-1
[RollingAccount._epochSeed(bytes32,uint256)](src/accounts/RollingAccount.sol#L343-L350) uses assembly
	- [INLINE ASM](src/accounts/RollingAccount.sol#L345-L349)

src/accounts/RollingAccount.sol#L343-L350


 - [ ] ID-2
[RollingAccountClone.entryPoint()](src/accounts/RollingAccountClone.sol#L55-L60) uses assembly
	- [INLINE ASM](src/accounts/RollingAccountClone.sol#L56-L59)

src/accounts/RollingAccountClone.sol#L55-L60


 - [ ] ID-3
[TSXMSS.verify(bytes32,uint256,bytes32,bytes32,bytes)](src/libraries/TSXMSS.sol#L78-L229) uses assembly
	- [INLINE ASM](src/libraries/TSXMSS.sol#L83-L228)

src/libraries/TSXMSS.sol#L78-L229


 - [ ] ID-4
[TSFORS.verify.asm_0.treeRoot()](src/libraries/TSFORS.sol#L65-L87) uses assembly
	- [INLINE ASM](src/libraries/TSFORS.sol#L65-L87)

src/libraries/TSFORS.sol#L65-L87


 - [ ] ID-5
[RollingAccountClone._config()](src/accounts/RollingAccountClone.sol#L63-L71) uses assembly
	- [INLINE ASM](src/accounts/RollingAccountClone.sol#L64-L70)

src/accounts/RollingAccountClone.sol#L63-L71


 - [ ] ID-6
[TSXMSS.verify.asm_0.walk()](src/libraries/TSXMSS.sol#L92-L175) uses assembly
	- [INLINE ASM](src/libraries/TSXMSS.sol#L92-L175)

src/libraries/TSXMSS.sol#L92-L175


 - [ ] ID-7
[TSXMSS.verify.asm_0.climb()](src/libraries/TSXMSS.sol#L178-L198) uses assembly
	- [INLINE ASM](src/libraries/TSXMSS.sol#L178-L198)

src/libraries/TSXMSS.sol#L178-L198


 - [ ] ID-8
[TSFORS.verify(bytes32,bytes32,bytes32,bytes)](src/libraries/TSFORS.sol#L57-L115) uses assembly
	- [INLINE ASM](src/libraries/TSFORS.sol#L58-L114)

src/libraries/TSFORS.sol#L57-L115


 - [ ] ID-9
[RollingAccount4337.validateUserOp(PackedUserOperation,bytes32,uint256)](src/accounts/RollingAccount4337.sol#L69-L88) uses assembly
	- [INLINE ASM](src/accounts/RollingAccount4337.sol#L83-L85)

src/accounts/RollingAccount4337.sol#L69-L88



# Changelog

## [0.3.2](https://github.com/kash-talel/shush/compare/v0.3.1...v0.3.2) (2027-01-01)


### Bug Fixes

* **#290:** run the no-network clippy and tests in verify.ps1 ([#408](https://github.com/kash-talel/shush/issues/408)) ([37f2082](https://github.com/kash-talel/shush/commit/37f2082a5270502bcc10da4110cea977cd32b848))
* **#291:** lint workflow YAML in verify.ps1 ([#410](https://github.com/kash-talel/shush/issues/410)) ([cc62855](https://github.com/kash-talel/shush/commit/cc628552e4947d7dd537f614006096a79abd75c3))
* **#294:** keep the action's error when a browser card refresh fails ([#412](https://github.com/kash-talel/shush/issues/412)) ([8634564](https://github.com/kash-talel/shush/commit/863456403cc26bb050a91552648e23226acbb9e4))
* **#298:** share the LocalFree wrapper and SDDL conversion ([#413](https://github.com/kash-talel/shush/issues/413)) ([b9c72b6](https://github.com/kash-talel/shush/commit/b9c72b610d3ca49984d17c9c584f2dd344c9fde0))
* **#414:** keep the pipe name held when accepting a client fails ([#415](https://github.com/kash-talel/shush/issues/415)) ([adff578](https://github.com/kash-talel/shush/commit/adff5788a1d709b6c7a295cd38821aa1ccfd93d5))

## [0.3.1](https://github.com/kash-talel/shush/compare/v0.3.0...v0.3.1) (2027-01-01)


### Bug Fixes

* **#247:** Windows Hello follow-ups ([#344](https://github.com/kash-talel/shush/issues/344)) ([72c08d7](https://github.com/kash-talel/shush/commit/72c08d7afc84d350df9be7d8a3a216ac52f04562))
* **#252:** send recover, reload and backup passwords as wiped binary frames ([#385](https://github.com/kash-talel/shush/issues/385)) ([3dc497c](https://github.com/kash-talel/shush/commit/3dc497cbeb219ae28d756b7a7d6653070b527366))
* **#253:** wipe the IPC buffer without writing through a shared slice ([#390](https://github.com/kash-talel/shush/issues/390)) ([2ecf0a8](https://github.com/kash-talel/shush/commit/2ecf0a80be06f665f73fb60b2b4bd3089ee21ba8))
* **#254:** report unrun coverage, check contract changes, reliable E2E dialogs ([#393](https://github.com/kash-talel/shush/issues/393)) ([e5df314](https://github.com/kash-talel/shush/commit/e5df3145c20804a2b5bed33a799e00ee7c9df54d))
* **#256:** match deleted-login digests across vaults with their own identity keys ([#394](https://github.com/kash-talel/shush/issues/394)) ([bcdf418](https://github.com/kash-talel/shush/commit/bcdf4185967ee2ed32c918a47e8746dd539a953e))
* **#260:** verify browser signature, idle-release notice, ask-before-fill ([#396](https://github.com/kash-talel/shush/issues/396)) ([82c4245](https://github.com/kash-talel/shush/commit/82c4245df3fd9418b14e10f3eacbdb52cac2319e))
* **#263:** scan executable readable pages and partial reads in the memory scanner ([#398](https://github.com/kash-talel/shush/issues/398)) ([901fcce](https://github.com/kash-talel/shush/commit/901fccead1d03eca025b6ee14ec0d5ee5462a547))
* **#266:** relaunch shush when install-main fails after closing it ([#399](https://github.com/kash-talel/shush/issues/399)) ([56a7070](https://github.com/kash-talel/shush/commit/56a7070bba88973a88c8966da80fc7e8c29b928e))
* **#289:** report no-network update refusals as air-gapped ([#404](https://github.com/kash-talel/shush/issues/404)) ([268ced9](https://github.com/kash-talel/shush/commit/268ced9b162cbb7ca0cd6947bd54997ffd208dad))
* **#347:** model per role and agy usage-limit detection ([#369](https://github.com/kash-talel/shush/issues/369)) ([03fa6f7](https://github.com/kash-talel/shush/commit/03fa6f7ed8ec0b051d801c55531b6a181ce39cec))
* **#348:** refuse a rekey commit after the vault was locked and unlocked mid-rekey ([#375](https://github.com/kash-talel/shush/issues/375)) ([996e9d2](https://github.com/kash-talel/shush/commit/996e9d2c38cd4f75b913f597e61610065f6617a7))
* **#355:** show staged update warnings whatever the check mode ([#376](https://github.com/kash-talel/shush/issues/376)) ([cd10799](https://github.com/kash-talel/shush/commit/cd107993afcdf6d09a25712d55a427c99b63af1c))
* **#358:** evict Hello session on every password unlock ([#372](https://github.com/kash-talel/shush/issues/372)) ([a07fbdc](https://github.com/kash-talel/shush/commit/a07fbdcdf502a0746d8b03aa6c47fc68182a95e5))
* **#360:** refuse autotype_take for a paused pairing ([#378](https://github.com/kash-talel/shush/issues/378)) ([66ea572](https://github.com/kash-talel/shush/commit/66ea5728bbfc8115248bf1f7ba2102c148a58dd4))
* **#362:** damaged-vault lock screen recovery and messages ([#380](https://github.com/kash-talel/shush/issues/380)) ([efb113c](https://github.com/kash-talel/shush/commit/efb113cee29d35aeb1537289b1f1025c803a8f03))
* **#363:** put vault_format in release.json so the format-change warning can show ([#383](https://github.com/kash-talel/shush/issues/383)) ([0ee3dc8](https://github.com/kash-talel/shush/commit/0ee3dc888a7a238afd4fd7d792726f8c901e877e))
* **ci:** retry the Pages deploy once when the artifact lookup lags ([#371](https://github.com/kash-talel/shush/issues/371)) ([9824a3f](https://github.com/kash-talel/shush/commit/9824a3ff0f203d7cb89214c0602dae698601ada3))
* **pipeline:** /issue dispatcher hands the pre-brief to the worker ([#374](https://github.com/kash-talel/shush/issues/374)) ([ee6b570](https://github.com/kash-talel/shush/commit/ee6b570db2665c1beabec526369a565086fff79e))
* silence release-build dead_code and unused_mut warnings ([#342](https://github.com/kash-talel/shush/issues/342)) ([e8f8611](https://github.com/kash-talel/shush/commit/e8f861161ad70f101b77b83bec69699bc45adde6))
* **ui:** handle double-clicks and the busy state on the jewel case ([#382](https://github.com/kash-talel/shush/issues/382)) ([80a4f66](https://github.com/kash-talel/shush/commit/80a4f66c49214ef2a90b00852c7d314498982e56))

## [0.3.0](https://github.com/kash-talel/shush/compare/v0.2.0...v0.3.0) (2026-12-06)


### Features

* **issue:** Gemini Hydrogen first-pass review; AGY docs on Hydrogen ([#277](https://github.com/kash-talel/shush/issues/277)) ([67eb23f](https://github.com/kash-talel/shush/commit/67eb23fd3cd24889ef548623b50a1770e94592ff))
* **issue:** Hydrogen pre-briefs for workers and CI failure digests ([#301](https://github.com/kash-talel/shush/issues/301)) ([0ae6ea7](https://github.com/kash-talel/shush/commit/0ae6ea79fbb20f4da0ac4dadb5ddcaa012172f31))
* **issue:** scorecard to decide when /code-review can drop to medium ([#278](https://github.com/kash-talel/shush/issues/278)) ([b151bf3](https://github.com/kash-talel/shush/commit/b151bf32e91fe5da1daae28986bc7900c4eeadc1))
* **issue:** script-decided /code-review level; high-risk never lowered ([#279](https://github.com/kash-talel/shush/issues/279)) ([02f8e11](https://github.com/kash-talel/shush/commit/02f8e117a3a9c9a240a309725d27fb016ee212ef))


### Bug Fixes

* **#149:** rekey operations (password, keyfile, cipher, KDF) ([#324](https://github.com/kash-talel/shush/issues/324)) ([3727dd3](https://github.com/kash-talel/shush/commit/3727dd3157397e0d7ddde4d2b167ddb853c2f96a))
* **#184:** run tauri build/dev hooks in src/ via cwd ([#274](https://github.com/kash-talel/shush/issues/274)) ([c2834e3](https://github.com/kash-talel/shush/commit/c2834e312383e83a2f08c664abed6f0ddadea5a4))
* **#187:** actions/attest, client-id, no npm cache in key-holding jobs ([#275](https://github.com/kash-talel/shush/issues/275)) ([8c5bd67](https://github.com/kash-talel/shush/commit/8c5bd675ba771195a2601e144a645b5faefdb175))
* **#192:** build and test the no-network configuration in CI ([#288](https://github.com/kash-talel/shush/issues/288)) ([454af20](https://github.com/kash-talel/shush/commit/454af2067f93322d1fad21fde943879c818de117))
* **#193:** reset browser support toggle after failed save ([#293](https://github.com/kash-talel/shush/issues/293)) ([de9af2b](https://github.com/kash-talel/shush/commit/de9af2b020a2234a9e2576a918655d5542e2c33f))
* **#202:** offline Install update from file (.shushupdate) ([#295](https://github.com/kash-talel/shush/issues/295)) ([5748b19](https://github.com/kash-talel/shush/commit/5748b195ac5df40ff24f2cd36069a2da19097002))
* **#206:** update download path polish ([#300](https://github.com/kash-talel/shush/issues/300)) ([0130d75](https://github.com/kash-talel/shush/commit/0130d756020f85270449248760efb6a50507bee2))
* **#218:** run the AGY merge gate in the background ([#313](https://github.com/kash-talel/shush/issues/313)) ([9703dd2](https://github.com/kash-talel/shush/commit/9703dd20657261abdf8bb314c101440393ddc1c2))
* **#220:** verify keyfile backup action ([#315](https://github.com/kash-talel/shush/issues/315)) ([5fa92bd](https://github.com/kash-talel/shush/commit/5fa92bd944aa200c5c816e663c21492b87ef7c35))
* **#224:** clicking the open jewel case reseals it ([#317](https://github.com/kash-talel/shush/issues/317)) ([b739156](https://github.com/kash-talel/shush/commit/b7391563c4fc2b3a198a5a6a26eb805e0fb383c7))
* **#229:** warn and never advertise on a Public network ([#318](https://github.com/kash-talel/shush/issues/318)) ([65cb7c8](https://github.com/kash-talel/shush/commit/65cb7c8ef988e50a75ed066df6e13afd22443f1f))
* **#239:** memory-scan tests no longer see canaries left by source-reading tests ([#311](https://github.com/kash-talel/shush/issues/311)) ([198b49f](https://github.com/kash-talel/shush/commit/198b49fd16e58dc0f9337234bdd5cd41255a9755))
* **#243:** recovery envelope (format v4) ([#335](https://github.com/kash-talel/shush/issues/335)) ([b0852e6](https://github.com/kash-talel/shush/commit/b0852e6960b31b42b33dddf50f15aeddbc205cff))
* **#246:** turning Hello off keeps the key shared by other vaults ([#321](https://github.com/kash-talel/shush/issues/321)) ([b07b462](https://github.com/kash-talel/shush/commit/b07b462d606b9f7dd6f1ae806335545cff27e731))
* **#271:** whole-connection deadline on LAN streams ([#272](https://github.com/kash-talel/shush/issues/272)) ([e7e7801](https://github.com/kash-talel/shush/commit/e7e78015c42e9679ad511af9ec93df2bbd7c989f))
* **#276:** cancel / vault lock closes in-flight pairing connections ([#282](https://github.com/kash-talel/shush/issues/282)) ([c1f95c1](https://github.com/kash-talel/shush/commit/c1f95c1425258debb7768c5536fe6178c99ae45d))
* **#280:** confine the agy first pass, scan its answer ([#283](https://github.com/kash-talel/shush/issues/283)) ([7df7a49](https://github.com/kash-talel/shush/commit/7df7a49e89ed4da6edece251690a0554faeb6669))
* **#281:** add win_hello and totp to SensitivePrefixes ([#284](https://github.com/kash-talel/shush/issues/284)) ([d87e03e](https://github.com/kash-talel/shush/commit/d87e03e9be2a42edbbd7c8a501b7413086ad7754))
* **#285:** sensitive prefixes for ancestry/replace/recycle + policy self-check ([#286](https://github.com/kash-talel/shush/issues/286)) ([bcb4fe5](https://github.com/kash-talel/shush/commit/bcb4fe5b54c081393b181eea72c1d84e6dacd782))
* **#303:** move the /issue workflow onto the claude-setup kit ([#304](https://github.com/kash-talel/shush/issues/304)) ([146d9c7](https://github.com/kash-talel/shush/commit/146d9c7279e57f17a321b031812d6e82a54b292d))
* **#305:** unlink every worktree junction; wider kit floor ([#307](https://github.com/kash-talel/shush/issues/307)) ([4ea4217](https://github.com/kash-talel/shush/commit/4ea4217bd7803fa4cc8ec42422adaf99b4c7ad21))
* **#308:** kit scripts no longer crash on harmless git/gh stderr ([#309](https://github.com/kash-talel/shush/issues/309)) ([4287c5c](https://github.com/kash-talel/shush/commit/4287c5c27c3ff4ebbee37c1d3a21d8b42a02c5ba))
* **#325:** rekey keeps old blobs while .bak references them ([#327](https://github.com/kash-talel/shush/issues/327)) ([b8257d1](https://github.com/kash-talel/shush/commit/b8257d1a08e6585e266abf93af66d2801196f0b8))
* **#326:** rekey follow-ups ([#333](https://github.com/kash-talel/shush/issues/333)) ([6f999d9](https://github.com/kash-talel/shush/commit/6f999d99f657b8fa780efcfabdc31082dff34427))
* **#328:** rekey deletes v&lt;N&gt;.bak copies with the old backup ([#330](https://github.com/kash-talel/shush/issues/330)) ([f8d65cb](https://github.com/kash-talel/shush/commit/f8d65cb0eedcff9486ec3ce80503373228a4f70f))
* **#331:** rekey reports old backup copies it could not delete ([#332](https://github.com/kash-talel/shush/issues/332)) ([de0534c](https://github.com/kash-talel/shush/commit/de0534caa959f0ed20a67f1728ca13fffa04191e))
* **#336:** replace a lost keyfile after a recovery unlock ([#338](https://github.com/kash-talel/shush/issues/338)) ([c212748](https://github.com/kash-talel/shush/commit/c2127480e21dd185141641e8f1d4a5df34139fb2))
* **#339:** set the duress password with a recovery code ([#341](https://github.com/kash-talel/shush/issues/341)) ([0e1bf81](https://github.com/kash-talel/shush/commit/0e1bf81710c6334800ab7b0e8cc9c3b6e2d0a5d0))
* **issue:** stop leaking cargo slots; don't park issues on setup failures ([#267](https://github.com/kash-talel/shush/issues/267)) ([2307b81](https://github.com/kash-talel/shush/commit/2307b81a22319ce7914403e081d516aa5c17ee2b))

## [0.2.0](https://github.com/kash-talel/shush/compare/v0.1.2...v0.2.0) (2026-11-25)


### Features

* **#78:** notify-only update client behind the network gate ([#195](https://github.com/kash-talel/shush/issues/195)) ([2e116d8](https://github.com/kash-talel/shush/commit/2e116d85d0d7eba9b60be89d1a494c143c73b955))


### Bug Fixes

* **#106:** Restore default vault action when hidden ([#250](https://github.com/kash-talel/shush/issues/250)) ([6028794](https://github.com/kash-talel/shush/commit/6028794e28e6497888058f816e5fe0742bb54bf0))
* **#113:** reload or notify when the vault file changes on disk ([#210](https://github.com/kash-talel/shush/issues/210)) ([aecc616](https://github.com/kash-talel/shush/commit/aecc6166765e6d219c655bc980412b6165034a65))
* **#115:** raw wiped IPC bodies for create/delete/duress passwords ([#251](https://github.com/kash-talel/shush/issues/251)) ([bdb7120](https://github.com/kash-talel/shush/commit/bdb7120cceedaf2a3e570704cb12412ee0fe28de))
* **#137:** per-item hybrid logical clock and peer merge with tombstone exchange ([#214](https://github.com/kash-talel/shush/issues/214)) ([286cac2](https://github.com/kash-talel/shush/commit/286cac216d9c5381d32bab5a398de2df2c848e55))
* **#138:** skip CSV rows for logins the user deleted ([#255](https://github.com/kash-talel/shush/issues/255)) ([a8337c0](https://github.com/kash-talel/shush/commit/a8337c065c430eb300765946a172c657b11a45f5))
* **#143:** record keyfile recovery decision, warn to back up keyfile ([#222](https://github.com/kash-talel/shush/issues/222)) ([79ce238](https://github.com/kash-talel/shush/commit/79ce23869d7a050eef120185dfc11c25c5f37c2d))
* **#145:** add offline clock hint to the TOTP badge ([#257](https://github.com/kash-talel/shush/issues/257)) ([a31394f](https://github.com/kash-talel/shush/commit/a31394ffe4f4bbe192029e555003e31900625001))
* **#152:** per-item opt-in for subdomain matching ([#258](https://github.com/kash-talel/shush/issues/258)) ([a6385b3](https://github.com/kash-talel/shush/commit/a6385b3efc26986491e6ea3ff013cf2349a9c3eb))
* **#153:** e2e test for pipe image check, rate limit, connection cap, squat warning ([#225](https://github.com/kash-talel/shush/issues/225)) ([d586c6f](https://github.com/kash-talel/shush/commit/d586c6f05ff511cfda7d424388f7dc8c3f585f0d))
* **#155:** extension-verified auto-type from Quick search ([#226](https://github.com/kash-talel/shush/issues/226)) ([6bf9850](https://github.com/kash-talel/shush/commit/6bf985052616dec70c41fd3d46b110b5fd22ac2c))
* **#156:** LAN sync pairing (SPAKE2 + Noise XXpsk3), pinned peers, Noise XX sessions, windowed discovery ([#230](https://github.com/kash-talel/shush/issues/230)) ([e26e6d0](https://github.com/kash-talel/shush/commit/e26e6d0661e853a4206d5e8043587f1d57e82716))
* **#157:** air-gapped mode with a single network gate ([#190](https://github.com/kash-talel/shush/issues/190)) ([ae8c32a](https://github.com/kash-talel/shush/commit/ae8c32a659d49cd78fd0cb462f9b04d15ba156ba))
* **#159:** browser-ancestry check, bulk-fill throttle, last-used ([#261](https://github.com/kash-talel/shush/issues/261)) ([aed22ae](https://github.com/kash-talel/shush/commit/aed22ae7002efd0ca97ff79dcca4e6e98b9cbdb7))
* **#163:** serialize process-memory scans and zero the scan buffer ([#262](https://github.com/kash-talel/shush/issues/262)) ([05b0e18](https://github.com/kash-talel/shush/commit/05b0e187a3d3ca5bced7a3e266561b5ac3e8ab20))
* **#168:** install-main waits for app exit, retries exit 2 ([#265](https://github.com/kash-talel/shush/issues/265)) ([657a3fd](https://github.com/kash-talel/shush/commit/657a3fdbedb38e437aaec44919b57d4120ad046d))
* **#170:** recover a damaged vault from vault.shush.bak ([#231](https://github.com/kash-talel/shush/issues/231)) ([6ad6dd3](https://github.com/kash-talel/shush/commit/6ad6dd33efe313c0c4f4cbec1802200a6673f730))
* **#175:** beta installs also check the stable feed ([#233](https://github.com/kash-talel/shush/issues/233)) ([f2ac698](https://github.com/kash-talel/shush/commit/f2ac6985027f751a34db786a72ddccff04612712))
* **#191:** air-gapped mode closes every socket the gate opened ([#234](https://github.com/kash-talel/shush/issues/234)) ([a428093](https://github.com/kash-talel/shush/commit/a428093c289ab9e8fb6ba13a47cfd466db76b298))
* **#197:** verified update download and passive install with lock-before-install ([#205](https://github.com/kash-talel/shush/issues/205)) ([65fabb4](https://github.com/kash-talel/shush/commit/65fabb46f9e32f03c03b756c65d2c7ce82ce0e18))
* **#198:** install-type detection and download-then-ask update mode ([#236](https://github.com/kash-talel/shush/issues/236)) ([e4bda42](https://github.com/kash-talel/shush/commit/e4bda42adf7b97fa31049d6f998d332e65ad9b44))
* **#199:** pre-migration vault copy and format-change warning ([#237](https://github.com/kash-talel/shush/issues/237)) ([757e74c](https://github.com/kash-talel/shush/commit/757e74c39dce673af686d305bb9bec7ad7e0a901))
* **#200:** update scheduler clock and phase 2 regression tests ([#241](https://github.com/kash-talel/shush/issues/241)) ([30d1c61](https://github.com/kash-talel/shush/commit/30d1c61bdb2511c773c2580bbc1fbb561b00001a))
* **#221:** recovery key slot design ([#244](https://github.com/kash-talel/shush/issues/244)) ([c5f70d6](https://github.com/kash-talel/shush/commit/c5f70d61bbdd54d7d4dc75f1a5a8b09bad1170b0))
* **#66:** Windows Hello quick unlock ([#245](https://github.com/kash-talel/shush/issues/245)) ([2f5e23b](https://github.com/kash-talel/shush/commit/2f5e23b81bd05764989b0a6437df46179032b848))
* **#72:** document download verification and SmartScreen ([#248](https://github.com/kash-talel/shush/issues/248)) ([f297b4c](https://github.com/kash-talel/shush/commit/f297b4c2c29c8a79da10468552c4d8eb404af91a))
* **#91:** document rand 0.9 and windows crate upgrade path ([#249](https://github.com/kash-talel/shush/issues/249)) ([439d6a3](https://github.com/kash-talel/shush/commit/439d6a3d2c694b75960cbc599537ba7eee3a0006))
* **issue-finish:** don't label approved-but-unmerged PRs agent-failed ([#264](https://github.com/kash-talel/shush/issues/264)) ([102bddb](https://github.com/kash-talel/shush/commit/102bddb123df1249e8853c6d29e7271f4e819656))
* **issue:** finished agents no longer leave their worktree locked ([#217](https://github.com/kash-talel/shush/issues/217)) ([a7cc430](https://github.com/kash-talel/shush/commit/a7cc4305ba8c1278183235368be0a55c0276a015))
* **test:** memory scanner ignores its own read buffer (flaky CI) ([#203](https://github.com/kash-talel/shush/issues/203)) ([03eda58](https://github.com/kash-talel/shush/commit/03eda587e02f2e971a8104a3c3842cd3ef957352))
* **test:** private-dir ACL test accepts Windows' alias for the user's SID ([#207](https://github.com/kash-talel/shush/issues/207)) ([3a6d495](https://github.com/kash-talel/shush/commit/3a6d495d8022c8ac1fd38b5a5438788cee94f540))

## [0.1.2](https://github.com/kash-talel/shush/compare/v0.1.1...v0.1.2) (2026-11-14)


### Features

* **#103:** release-please pipeline, attested immutable releases, signed update feed ([#174](https://github.com/kash-talel/shush/issues/174)) ([dee410c](https://github.com/kash-talel/shush/commit/dee410c56b08b17cc49af031cce921399e5d7191))
* **#72:** attest build provenance for release installers ([#164](https://github.com/kash-talel/shush/issues/164)) ([064a4f7](https://github.com/kash-talel/shush/commit/064a4f77a62ee45c322667341cf44425f1f2c0b4))
* **#78:** offline verification core for the signed update feed ([#167](https://github.com/kash-talel/shush/issues/167)) ([079d12c](https://github.com/kash-talel/shush/commit/079d12ce5e6150e2a1047cae6556af0ab3c37647))
* **agy:** add /issue skill and workspace rules for Gemini 3.8 Flash runner ([#85](https://github.com/kash-talel/shush/issues/85)) ([29ec691](https://github.com/kash-talel/shush/commit/29ec6913592e8f4b391542f7e4604cd6ed095765))
* **artwork:** stage master 3-layer jewel case sources, pipeline script, and site update ([#126](https://github.com/kash-talel/shush/issues/126)) ([cdcb5ba](https://github.com/kash-talel/shush/commit/cdcb5bae4dce7a646e17d3868c7388d276f74fd4))


### Bug Fixes

* **release:** build frontend in src/, run tauri from the repo root ([#183](https://github.com/kash-talel/shush/issues/183)) ([49ebc28](https://github.com/kash-talel/shush/commit/49ebc28))
* **#100:** add reseal action to unlock screen via back button and Esc ([#105](https://github.com/kash-talel/shush/issues/105)) ([214bb28](https://github.com/kash-talel/shush/commit/214bb282066c639c0233415da41c1a8bb0275ffe))
* **#101:** remove tagline text and vertically center disc on installer sidebar ([#104](https://github.com/kash-talel/shush/issues/104)) ([ed97c52](https://github.com/kash-talel/shush/commit/ed97c52358f9f861b6b95d55bd30b42d98dd80f1))
* **#10:** assert live key is non-zero and test lock-vs-mutation ordering ([#79](https://github.com/kash-talel/shush/issues/79)) ([9fd9fe9](https://github.com/kash-talel/shush/commit/9fd9fe9b15489b1aea0350a77a4d2786f5e8b9c8))
* **#110:** normalize verbatim prefix in sibling_exe_junction test ([#111](https://github.com/kash-talel/shush/issues/111)) ([29ea318](https://github.com/kash-talel/shush/commit/29ea318bc7b36d408cea6ff8d7be3286e61858a3))
* **#114:** format pairing code with hyphens and auto-normalize input ([#122](https://github.com/kash-talel/shush/issues/122)) ([d074f00](https://github.com/kash-talel/shush/commit/d074f00695ca59db913078329f3af187a2993b7a))
* **#11:** flush vault replacement rename to disk with MOVEFILE_WRITE_THROUGH ([#81](https://github.com/kash-talel/shush/issues/81)) ([e0c1efc](https://github.com/kash-talel/shush/commit/e0c1efc87e20defed5b5d6b1dae49343f425071d))
* **#123:** fix cargo fmt check, clippy lints, and add them to runner verification ([#124](https://github.com/kash-talel/shush/issues/124)) ([bd113a1](https://github.com/kash-talel/shush/commit/bd113a150d2b23f9f10cedbee3b321b9428ab241))
* **#125:** update static logos, app icons, and installer graphics with jewel case artwork ([#128](https://github.com/kash-talel/shush/issues/128)) ([f7ac594](https://github.com/kash-talel/shush/commit/f7ac5944ce77d5205a1288509d7d056439426e5b))
* **#126:** remove 3D case rectangular box halo and decouple stationary CD hub ([#129](https://github.com/kash-talel/shush/issues/129)) ([aa461cd](https://github.com/kash-talel/shush/commit/aa461cd150ce1beaf18b7405017ae04f88759834))
* **#126:** stationary tray hub, drop rectangular shadows on app jewel case ([#133](https://github.com/kash-talel/shush/issues/133)) ([fb9f322](https://github.com/kash-talel/shush/commit/fb9f322da225fe3d64753a1b18eca640a8abb1a2))
* **#127:** theme the UI by vault colour, clean disc tinting, onboarding disc colour ([#135](https://github.com/kash-talel/shush/issues/135)) ([b9ce033](https://github.com/kash-talel/shush/commit/b9ce033a7a4c1404443da48b3de50633adcd07a4))
* **#12:** clear half-formatted clipboard secrets and clear on app exit ([#83](https://github.com/kash-talel/shush/issues/83)) ([38e0ad2](https://github.com/kash-talel/shush/commit/38e0ad2577941f9cc04865275e1fb2b24c035be8))
* **#13:** replace SendInput auto-type in spec with extension-verified fill ([#90](https://github.com/kash-talel/shush/issues/90)) ([04821de](https://github.com/kash-talel/shush/commit/04821de71040f7a5e1418ab653762699e4b48584))
* **#14:** spec uses Ctrl+Alt+Space, window title is a hint only, hotkey failure fallback ([#93](https://github.com/kash-talel/shush/issues/93)) ([0e00ca2](https://github.com/kash-talel/shush/commit/0e00ca26b173a9f92a06eef5dafcf48b06ebde32))
* **#17:** spec guided CSV export instead of browser profile decryption ([#136](https://github.com/kash-talel/shush/issues/136)) ([74a0171](https://github.com/kash-talel/shush/commit/74a0171b480d6acd9ccec6b0c75c97f457038fc5))
* **#18:** specify PAKE pairing, pinned peers and windowed discovery for LAN sync ([#94](https://github.com/kash-talel/shush/issues/94)) ([bc16538](https://github.com/kash-talel/shush/commit/bc16538050477be0717ec1920f7ab627f9e65477))
* **#19:** deletion tombstones, history purge, canonical import identity; no wall-clock merges ([#139](https://github.com/kash-talel/shush/issues/139)) ([de9fa2d](https://github.com/kash-talel/shush/commit/de9fa2d86b563ca001794eb2de281a0e63ff02a2))
* **#21:** document sequential Argon2 lanes, realistic timings, benchmark caps ([#141](https://github.com/kash-talel/shush/issues/141)) ([5128607](https://github.com/kash-talel/shush/commit/51286072f2dd04db2716ba9e7262b8aaf1b99c44))
* **#22:** self-describing checksummed keyfiles, corruption detected before KDF ([#142](https://github.com/kash-talel/shush/issues/142)) ([c56738c](https://github.com/kash-talel/shush/commit/c56738c9487f29e6b63bf565e4da2235a4d8b914))
* **#23:** reconcile inconsistencies across master spec, architecture plan, and security model ([#95](https://github.com/kash-talel/shush/issues/95)) ([8fd0067](https://github.com/kash-talel/shush/commit/8fd0067715ece8016dc04299f2094d5ecbf15075))
* **#24:** honour Steam Guard secrets; document URI-based OTP params ([#146](https://github.com/kash-talel/shush/issues/146)) ([e31c5a5](https://github.com/kash-talel/shush/commit/e31c5a5f609da29da2ba90593b7d95e19279751c))
* **#25:** air-gapped mode defaults on; define single network gate and HIBP padding ([#148](https://github.com/kash-talel/shush/issues/148)) ([2e02c50](https://github.com/kash-talel/shush/commit/2e02c50d586d5c9de951e2f9e70a3008918e2085))
* **#26:** specify vault lifecycle (rekey, migration, version policy, restore) ([#150](https://github.com/kash-talel/shush/issues/150)) ([a531c25](https://github.com/kash-talel/shush/commit/a531c250379453ec96ac41733cdb254584e0f525))
* **#27:** render recovery kit in-window with opt-in password handwriting box and zero disk residue ([#98](https://github.com/kash-talel/shush/issues/98)) ([90fc6e0](https://github.com/kash-talel/shush/commit/90fc6e05cd8afb6d38c857fcc1396843032f8caa))
* **#43:** persist delete throttle state and monotonic deadline across app restarts ([#102](https://github.com/kash-talel/shush/issues/102)) ([c537d57](https://github.com/kash-talel/shush/commit/c537d5719b2f816d3b29e41d7f516d08efd088ba))
* **#44:** document vaults.json security model and add lock screen privacy toggle ([#108](https://github.com/kash-talel/shush/issues/108)) ([83d14fe](https://github.com/kash-talel/shush/commit/83d14fed428f4c16bc49f95c867901eb3c036522))
* **#45:** provide safe UI actions and Explorer fallback for corrupt or missing vaults ([#109](https://github.com/kash-talel/shush/issues/109)) ([52345f3](https://github.com/kash-talel/shush/commit/52345f303b562c84d78dafa4828258478a5c6aae))
* **#46:** allow hiding default vault with safety net when other vaults exist ([#107](https://github.com/kash-talel/shush/issues/107)) ([9c72a54](https://github.com/kash-talel/shush/commit/9c72a5402762bfeaae009ac70614c327d5a8f74c))
* **#48:** unlock vaults on read-only media in read-only mode ([#112](https://github.com/kash-talel/shush/issues/112)) ([5438f7b](https://github.com/kash-talel/shush/commit/5438f7b570a5e10b26eec9ceaf3798d0872fda68))
* **#49:** recover from VAULT_CHANGED_ON_DISK without locking ([#118](https://github.com/kash-talel/shush/issues/118)) ([3794e8c](https://github.com/kash-talel/shush/commit/3794e8ccd74ef11222750f7b1adaef37f4bb827d))
* **#51:** shush-host.exe native-messaging relay ([#154](https://github.com/kash-talel/shush/issues/154)) ([073d084](https://github.com/kash-talel/shush/commit/073d084ace90be9da0edbc3145863ebd5a79a52f))
* **#52:** wire the browser bridge into the app ([#151](https://github.com/kash-talel/shush/issues/151)) ([647a7da](https://github.com/kash-talel/shush/commit/647a7dad82be8d7ebed028ba714369e60d8c2d98))
* **#53:** MV3 extension and per-user host registration ([#158](https://github.com/kash-talel/shush/issues/158)) ([0a6d8e6](https://github.com/kash-talel/shush/commit/0a6d8e645f64bb20e90455cba9c69c1bced16064))
* **#54:** use SPAKE2 PAKE for browser bridge pairing ([#116](https://github.com/kash-talel/shush/issues/116)) ([a6e4c3d](https://github.com/kash-talel/shush/commit/a6e4c3d19d10544915c5cebdbf8f7b1f85f376fa))
* **#56:** isolate debug build single-instance and WebView2 data folder ([#117](https://github.com/kash-talel/shush/issues/117)) ([e55ec39](https://github.com/kash-talel/shush/commit/e55ec39ec06b0eebfe7c1ace2ed8be20d4f973d4))
* **#59:** raw byte IPC unlock body and page-locked decrypted payload ([#119](https://github.com/kash-talel/shush/issues/119)) ([78770e3](https://github.com/kash-talel/shush/commit/78770e3611046b460b65857ca0d156f672135aa2))
* **#63:** make case toggle keyboard-operable and respect reduced-motion ([#120](https://github.com/kash-talel/shush/issues/120)) ([640c795](https://github.com/kash-talel/shush/commit/640c795ea28fb2baf80218006b50637340af1dc9))
* **#68:** require current password to set duress; warn about sync folders ([#161](https://github.com/kash-talel/shush/issues/161)) ([c5866cb](https://github.com/kash-talel/shush/commit/c5866cb4b905fe2c4900de6dcf4607df64f28188))
* **#68:** review fixes — timing test password, Confirm placeholder, e2e re-auth checks ([#162](https://github.com/kash-talel/shush/issues/162)) ([2b027d7](https://github.com/kash-talel/shush/commit/2b027d75d5109267442c3169265114017cfdf514))
* **#80:** detect cloud-sync conflicted copies and stale .tmp, surface on unlock screen ([#169](https://github.com/kash-talel/shush/issues/169)) ([061264d](https://github.com/kash-talel/shush/commit/061264df28d4ea80b20b745b5c23ee2c16a0148d))
* **#82:** clear clipboard secret on WM_ENDSESSION (logoff/shutdown) ([#172](https://github.com/kash-talel/shush/issues/172)) ([796a459](https://github.com/kash-talel/shush/commit/796a459e4108197d13e0812bf0e2a395761a2ee1))
* **#89:** canonicalize peer and own paths for junctioned installs in os::pipe ([#96](https://github.com/kash-talel/shush/issues/96)) ([427e87b](https://github.com/kash-talel/shush/commit/427e87b8ae8a3d22b1ce5be2b9752c5e01946652))
* **#97:** do not canonicalize peer path in is_sibling_exe (TOCTOU) ([#99](https://github.com/kash-talel/shush/issues/99)) ([12d140c](https://github.com/kash-talel/shush/commit/12d140c23a1eb64873adabd1ab3b1a84ff2ef6fb))
* **issue:** harden /issue dispatch after review ([#87](https://github.com/kash-talel/shush/issues/87)) ([1c92100](https://github.com/kash-talel/shush/commit/1c9210042d936269469ade4eec8ca7717a008a08))
* **issue:** run every /issue runner in an isolated worktree ([#88](https://github.com/kash-talel/shush/issues/88)) ([aabe38a](https://github.com/kash-talel/shush/commit/aabe38a9e953ba5cda00c11622f7e41913617635))
* **site:** remove tray hinge tab cutout artifact, enhance compact disc badge, and add cache-busters ([#130](https://github.com/kash-talel/shush/issues/130)) ([887e505](https://github.com/kash-talel/shush/commit/887e50566d62f82a47ae93cc837b81bd22c3b53e))


### Miscellaneous Chores

* release 0.1.2 ([#181](https://github.com/kash-talel/shush/issues/181)) ([bf3d4b6](https://github.com/kash-talel/shush/commit/bf3d4b665e100e2b473792743dea82bf595b8858))

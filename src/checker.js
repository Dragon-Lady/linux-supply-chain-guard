"use strict";

require("./runtime").assertSafeRuntime();

const crypto = require("crypto");
const fs = require("fs");
const zlib = require("zlib");
const tensorlake = require("./tensorlake");
const october23 = require("./october23");
const { scanSansar } = require("./sansar");
const octoberReview = require("./october-review");
const { scanPhpReadiness } = require("./php-readiness");
const { scanWebExposure } = require("./web-exposure");
const { scanUpdraftReview } = require("./updraft-review");
const path = require("path");
const PACKAGE_VERSION = require("../package.json").version;

let scanFileCache = null;
let scanTextCache = null;
let scanTextCacheBytes = 0;
let scanExcludePaths = [];
let scanExcludedDirs = new Set();
let scanUnlistableDirs = new Set();
let scanUnreadablePaths = new Set();
let scanLimitedSearches = new Set();
const MAX_SCAN_TEXT_CACHE_BYTES = 64 * 1024 * 1024;

const PATCHED_KERNELS = {
  "8": "4.18.0-553.124.2.el8_10",
  "9": "5.14.0-611.54.4.el9_7",
  "10": "6.12.0-124.56.2.el10_1",
};

const KNOWN_HASHES = new Set([
  "5245eb032e336b85cff0dbb3450d591826bf2ef214fd30d7eba1a763664e151b",
]);

const OPENCLAW_FIXED = "2026.4.23";
const OPENCLAW_CONFIG_FILES = new Set([".crabbox.yaml", ".crabbox.yml"]);
const NPM_V12_PREPARE_MIN = "11.16.0";
const ROUNDCUBE_15_FIXED = "1.5.10";
const ROUNDCUBE_16_FIXED = "1.6.11";
const ROUNDCUBE_VULNERABLE_MIN = "1.1.0";
const JOOMLA_JCE_FIXED = "2.9.99.6";
const JOOMLA_SP_PAGE_BUILDER_FIXED = "6.6.2";
const ITSCAPE_UPSTREAM_FIXED_KERNEL = "6.15.0";
const SPLUNK_20253_REVIEW_MIN = "10.0.0";
const REDCAP_REVIEW_LATEST = "17.1.3";
const NFTABLES_CVE_2026_23111_FIXED_KERNELS = [
  ["6.19.0-rc1", "6.19.0-rc9"],
  ["6.18.0", "6.18.10"],
  ["6.13.0", "6.18.10"],
  ["6.12.0", "6.12.70"],
  ["6.7.0", "6.12.70"],
  ["6.6.0", "6.6.124"],
  ["6.1.36", "6.1.163"],
  ["5.15.121", "5.15.200"],
];

// CVE-2026-98432: IPv4 TCP inet_opt/ireq_opt use-after-free. Upstream fix
// e3f33b0 ("ipv4: free inet_opt and ireq_opt after an RCU grace period").
// First fixed stable release per tracked branch; other branches are unknown.
const TCP_INET_OPT_CVE_2026_98432 = {
  cve: "CVE-2026-98432",
  fixCommit: "e3f33b0",
  fixedByBranch: {
    "7.2": "7.2.10",
    "5.15": "5.15.223",
    "5.10": "5.10.272",
  },
};

const KNOWN_DPRK_NPM_PACKAGES = [
  "terminal-logger-utils",
  "pretty-logger-utils",
  "ts-logger-pack",
  "pinno-loggers",
];

const KNOWN_COMPROMISED_NPM_PACKAGES = [
  "atomic-lockfile",
  "csc154-internall-depend",
  "ecto-flag-read",
  "@validate-sdk/v2",
  "google-cloud-secret-manager-config-poc",
  "node-fetch-utils",
  "calculate-helper",
  "web3-token-helper",
  "mjs-eslint-service",
  "server-parket",
  "parket-flow",
  "ts-arithmetic-helper",
  "chai-as-attested",
  "aillmgen",
  "search-from-search",
  "@ravespaceio/browser-input",
  "signup-embedder",
  "node-core-libs",
  "ts-grok",
  "ts-wross",
  "@muaththir/api",
  "onboarding-respects-modal",
  "backoffice-charges-module",
  "node-slot",
  "cursorai-agent",
  "@ravespaceio/rave-engine",
  "poly-utils",
  "eslint-helper-1",
  "new-solt-1",
  "new-ts-helper",
  "new-ecro-helper",
  "new-eslint-1",
  "new-helper",
  "new-mjs-eslint",
  "new-solt",
  "new-ecro-1",
  "respects-switch",
  "local-ip-helper",
  "mjs-eslint-helper",
  "ts-predict-helper",
  "carousel-controller-mixin",
  "chalk-ultra",
  "sync-external",
  "setka-editor",
  "chai-as-uphelded",
  "datacamp-light",
  "crud-respect",
  "libsignal-node-travatiger",
  "ts-numbering",
  "ts-sudo",
  "vitest-cli",
  "free-claude",
  "node-path-utils",
  "free-anthropic-claude",
  "mddriver",
  // ChainVeil packages live only in CHAINVEIL_NPM_PACKAGES (dedicated check).
];

const JULY_2026_NPM_ALL_VERSION_PACKAGES = [
  "paperclip2",
  "vps-maintenance",
  "vps-maintenance-paperclip-adapter",
  "polymarket-kit",
  "rollup-packages-polyfill-core",
  "rollup-runtime-polyfill-core",
  "swift-parse-stream",
  "quirky-token",
  "react-icon-svgs",
  "rollup-plugin-polyfill-connect",
];

const JULY_2026_NPM_COMPROMISED_VERSIONS = {
  "jscrambler": ["8.14.0", "8.16.0", "8.17.0", "8.18.0", "8.20.0"],
  "@injectivelabs/sdk-ts": ["1.20.21"],
  "@injectivelabs/utils": ["1.20.21"],
  "@injectivelabs/networks": ["1.20.21"],
  "@injectivelabs/ts-types": ["1.20.21"],
  "@injectivelabs/exceptions": ["1.20.21"],
  "@injectivelabs/wallet-base": ["1.20.21"],
  "@injectivelabs/wallet-core": ["1.20.21"],
  "@injectivelabs/wallet-cosmos": ["1.20.21"],
  "@injectivelabs/wallet-private-key": ["1.20.21"],
  "@injectivelabs/wallet-evm": ["1.20.21"],
  "@injectivelabs/wallet-trezor": ["1.20.21"],
  "@injectivelabs/wallet-cosmostation": ["1.20.21"],
  "@injectivelabs/wallet-ledger": ["1.20.21"],
  "@injectivelabs/wallet-wallet-connect": ["1.20.21"],
  "@injectivelabs/wallet-magic": ["1.20.21"],
  "@injectivelabs/wallet-strategy": ["1.20.21"],
  "@injectivelabs/wallet-turnkey": ["1.20.21"],
  "@injectivelabs/wallet-cosmos-strategy": ["1.20.21"],
};

const JULY_2026_NPM_NETWORK_INDICATORS = [
  "svganchordev.net",
  "svganchordev[.]net",
  "testnet.archival.chain.grpc-web.injective.network",
  "testnet[.]archival[.]chain[.]grpc-web[.]injective[.]network",
  "185.112.147.174:7007",
  "185[.]112[.]147[.]174:7007",
  "37.27.122.124",
  "37[.]27[.]122[.]124",
  "57.128.246.79",
  "57[.]128[.]246[.]79",
  "216.126.236.244",
  "216[.]126[.]236[.]244",
];

// August 4, 2026 keyv / cacheable / ChainDrop (Shai-Hulud "Here We Go Again") wave.
// Cross-platform npm ecosystem compromise (Linux/macOS/Windows and any npm lane)—
// not a Linux-only host issue. This Linux host scanner only reports matches found
// under the scanned root. Initial full-worm carriers verified by Snyk, StepSecurity,
// Aikido, Wiz, and JFrog: keyv@6.0.0 plus ten related jaredwray-family exact versions
// (11 total). Read-only notification only — no install, cleanup, or network collection.
const AUGUST_2026_KEYV_NPM_COMPROMISED_VERSIONS = {
  "keyv": ["6.0.0"],
  "flat-cache": ["6.1.24"],
  "file-entry-cache": ["11.1.6"],
  "cacheable-request": ["13.0.20"],
  "cacheable": ["2.5.1"],
  "@cacheable/memory": ["2.2.1"],
  "cache-manager": ["7.2.10"],
  "@cacheable/node-cache": ["3.1.2"],
  "@cacheable/utils": ["2.5.1"],
  "@cacheable/net": ["2.1.1"],
  "ecto": ["5.0.1"],
};

const AUGUST_2026_KEYV_NPM_NETWORK_INDICATORS = [
  "npm-cache.com",
  "npm-cache[.]com",
  "0xE1f2395ee43e45A1556EC6438a88c31B83493103",
  "eth-mainnet.nodereal.io",
  "eth-mainnet[.]nodereal[.]io",
  "eth.llamarpc.com",
  "eth[.]llamarpc[.]com",
  "go.getblock.io",
  "go[.]getblock[.]io",
  "pypi-get.com",
  "pypi-get[.]com",
  "js-mirror.com",
  "js-mirror[.]com",
];

const AUGUST_2026_KEYV_NPM_TEXT_INDICATORS = [
  "Math_Symbol.js",
  "math_init.js",
  "router_runtime.js",
  // Covers package.json preinstall hooks that run node setup.mjs
  "node setup.mjs",
  "Bun/1.3.13",
  // Split so push-guard does not treat scanner IOCs as live payload markers.
  joinParts("bun-v1.3.", "13"),
  "tmp.dpkg_14527.lock",
  // Ox Security extortion string (threatens production crash if token blocked).
  "IfYouBlockThisAPIKeyItWillCrashTheLiveProductionServersOfAllThirdPartyClients",
  joinParts("thebeautiful", "marchoftime"),
  joinParts("Thebeautiful", "marchoftime"),
  joinParts("thebeautiful", "snadsoftime"),
  // Ox Security campaign RSA public-key fingerprint fragment (unattributed; TeamPCP-copycat hypothesis only).
  joinParts("Am1ThuFsx+", "rWD5RFI8A7B"),
  // Ox-listed git dependency pin used as worm carrier / reinfection surface.
  "github:opensearch-project/opensearch-js#d446803f4c3bc116263faa3499a1d3f95b2825de",
  "opensearch-js#d446803f4c3bc116263faa3499a1d3f95b2825de",
  "SNYK-JS-KEYV-18515941",
];

// August 28, 2026 Trinitite / Mini Shai-Hulud wave. GitHub's reviewed
// advisory treats all ten releases as malware; JFrog distinguishes the first
// prerelease as a failed staging attempt without the full worm payload.
const AUGUST_2026_TRINITITE_PACKAGE = "@7nohe/openapi-react-query-codegen";
const AUGUST_2026_TRINITITE_VERSIONS = [
  "0.5.4",
  "0.5.5",
  "1.6.3",
  "1.6.4",
  "2.2.1",
  "2.2.2",
  "3.0.3",
  "3.0.4",
  "0.0.0-365d4eb738d3146583431948d3ba6e27a32556be",
  "0.0.0-ec7876d6c917dad516ba69bbfafc948b834bf0ab",
];
const AUGUST_2026_TRINITITE_INDICATORS = [
  "Trinitite: Sponsored by Preview 2 Effects",
  "3FWCvzduYZg.js",
  "doubletrinnys-",
  "GHSA-rg27-qr39-ch6w",
  "SNYK-JS-7NOHEOPENAPIREACTQUERYCODEGEN-19424702",
];

// September 23, 2026 MemTensor sckit worm. The npm releases alternated
// between malicious and clean, so only these exact published versions match.
const MEMTENSOR_SCKIT_NPM_PACKAGE = "@memtensor/memos-cloud-openclaw-plugin";
const MEMTENSOR_SCKIT_NPM_VERSIONS = ["0.1.21", "0.1.23", "0.1.25"];
const MEMTENSOR_SCKIT_PYPI_VERSION = "2.0.34";

// SafeDep reported all nine DirtyBlanket releases on September 29, 2026.
const DIRTYBLANKET_NPM_PACKAGES = [
  "xeprews", "express-javascript", "express-nodejs", "react-nodejs",
  "exprdd", "exprrdd", "exptrdd", "exptred", "exptredd",
];

const SEPTEMBER_2026_LINUX_LPE_PACK = loadJsonObjectFile("september-2026-linux-lpe-pack.json");

// Gambit Security and CloudSEK Aurora Linux/ESXi ransomware indicators.
// Strings are split where practical so another local Push Guard installation
// does not mistake this read-only detector source for a live payload.
const AURORA_LINUX_RANSOMWARE_SHA256 = joinParts(
  "a4af136d159a8eb96b54924fa80355ca",
  "52874913301300f55af7d67ae97edcfe"
);
const AURORA_LINUX_RANSOMWARE_MD5 = joinParts("a607384ce68144f2", "061a8b30cc65a6b8");
const AURORA_RANSOMWARE_NETWORK_INDICATORS = [
  joinParts("pub-c057b7d0b24944a29e381ce9ea22a2f1.r2", "[.]dev/xu4gid0t8er3.out"),
  joinParts("pub-c057b7d0b24944a29e381ce9ea22a2f1.r2", ".dev/xu4gid0t8er3.out"),
  joinParts("ijexszhscln27nl263lmcd7tx3jttkhm4wjhd4e3y6r4csdbfyeprvid", "[.]onion"),
  joinParts("ijexszhscln27nl263lmcd7tx3jttkhm4wjhd4e3y6r4csdbfyeprvid", ".onion"),
  "exposedrecords[.]io",
  "exposedrecords.io",
  "172.86.113.245",
  "172.86.90.75",
  "146.19.125.36",
];

const ATOMIC_ARCH_AUR_PACKAGE = "atomic-lockfile";

const CHAINVEIL_NPM_PACKAGES = [
  "tailwindcss-merge",
  "sass-format",
  "tailwindcss-animates-kit",
  "sass-formats",
  "clsx-tailwind",
  "tailwindcss-animatics",
  "typeorm-encrypt",
  "rate-limits-flexible",
  "rate-limit-flexible",
];

const CHAINVEIL_NETWORK_INDICATORS = [
  "166.88.54.158",
  "198.105.127.210",
  "23.27.202.27",
  "/$/boot",
  "ws://166.88.54.158:443",
  "http://166.88.54.158/upload",
  "http://166.88.54.158/$/boot",
];

const CHAINVEIL_BLOCKCHAIN_INDICATORS = [
  "api.trongrid.io",
  "fullnode.mainnet.aptoslabs.com",
  "bsc-dataseed.binance.org",
  "eth_getTransactionByHash",
  "TMfKQEd7TJJa5xNZJZ2Lep838vrzrs7mAP",
  "TXfxHUet9pJVU1BgVkBAbrES4YUc1nGzcG",
  "TA48dct6rFW8BXsiLAtjFaVFoSuryMjD3v",
  "0xbe037400670fbf1c32364f762975908dc43eeb38759263e7dfcdabc76380811e",
  "0x533b2dbcaeff19cd1f799234a27b578d713d8fcaa341b7501e4526106483e0b1",
  "0x80a1148ee589125bc1e57d36abac9f08089b2990d9372be3a33a1f057ad1ef89",
  "0xa896af4f2876df59af1e705fb75031630ebd37fa89659a9896be4d3da8c87f02",
  "0xb6c725890be6890fd2c735eedc47e24b85a350301f6c19a3864e43c35e470968",
];

const CHAINVEIL_TEXT_INDICATORS = [
  "successkeyteck",
  "global['_V']",
  "global[\"_V\"]",
  "A6-317",
  "A6-318",
  "A6-420",
  "A6-420-#",
  "A6-519-79",
  "A6-519-81",
  "A6-519-83",
  "A6-519-85",
  "2[gWfGj;",
  "m6:tTh^D)cBz?NM]",
  "ThZG+0jfXE6VAGOJ",
  "lib/lib.min.js",
];

const VSCODE_AUTORUN_BLOCKCHAIN_NPM_PACKAGES = {
  "html-to-gutenberg": ["4.2.11"],
  "fetch-page-assets": ["1.2.9"],
};

const VSCODE_AUTORUN_BLOCKCHAIN_NETWORK_INDICATORS = [
  "166.88.134.62",
  "166[.]88[.]134[.]62",
  "198.105.127.210",
  "198[.]105[.]127[.]210",
  "23.27.202.27",
  "23[.]27[.]202[.]27",
  "/$/boot",
  "/verify-human/",
  "/snv",
  "/u/e",
  "/u/f",
  "/d/python.zip",
  "/d/python.7z",
  "/d/7zr.exe",
];

const VSCODE_AUTORUN_BLOCKCHAIN_DEADDROP_INDICATORS = [
  "api.trongrid.io",
  "api[.]trongrid[.]io",
  "fullnode.mainnet.aptoslabs.com",
  "fullnode[.]mainnet[.]aptoslabs[.]com",
  "bsc-dataseed.binance.org",
  "bsc-dataseed[.]binance[.]org",
  "bsc-rpc.publicnode.com",
  "bsc-rpc[.]publicnode[.]com",
  "eth_getTransactionByHash",
  "TMfKQEd7TJJa5xNZJZ2Lep838vrzrs7mAP",
  "TXfxHUet9pJVU1BgVkBAbrES4YUc1nGzcG",
  "TA48dct6rFW8BXsiLAtjFaVFoSuryMjD3v",
  "0xbe037400670fbf1c32364f762975908dc43eeb38759263e7dfcdabc76380811e",
  "0x3f0e5781d0855fb460661ac63257376db1941b2bb522499e4757ecb3ebd5dce3",
  "0x533b2dbcaeff19cd1f799234a27b578d713d8fcaa341b7501e4526106483e0b1",
];

const VSCODE_AUTORUN_BLOCKCHAIN_TEXT_INDICATORS = [
  "fa-solid-400.woff2",
  "eslint-check",
  "Sec-V",
  "global._V",
  "global['_V']",
  "global[\"_V\"]",
  "~/.node_modules",
  "/tmp/get-pip.py",
  "/tmp/.npm",
  "python.zip",
  "python.7z",
  "7zr.exe",
];

const VSCODE_AUTORUN_BLOCKCHAIN_HASHES = [
  "53abf37710d6f2e35694fbe7cfaf1108127cbc001ce3e6bf994d0486cae5a0e8",
  "13e9a3c41e038bf9d8fcb0831305819819e4f7f4452bc20a04b9bf2756ee22e8",
];

const NEXTRON_GO_BLOCKCHAIN_PAYLOAD_INDICATORS = [
  "github.com/lambda-platform/lambda",
  "lambda-platform/lambda",
];

const OTTERCOOKIE_NPM_PACKAGES = [
  "bjs-lint-builders", // push-guard: ignore
  "bjs-lint-builder", // push-guard: ignore
  "bjs-biginteger", // push-guard: ignore
  "hjs-lint-builders", // push-guard: ignore
  "sjs-builders", // push-guard: ignore
  "sjs-builder", // push-guard: ignore
  "npm-doc-builder", // push-guard: ignore
];

const OTTERCOOKIE_TEXT_INDICATORS = [
  "cloudflareinsights.vercel.app", // push-guard: ignore
  "cloudflarefirewall.vercel.app", // push-guard: ignore
  "cloudflaresecurity.vercel.app", // push-guard: ignore
  "cloudflareinsights[.]vercel[.]app", // push-guard: ignore
  "cloudflarefirewall[.]vercel[.]app", // push-guard: ignore
  "cloudflaresecurity[.]vercel[.]app", // push-guard: ignore
  "node test.js",
  "postinstall",
];

const EASY_DAY_JS_TEXT_INDICATORS = [
  "easy-day-js",
  "setup.cjs",
  "node setup.cjs --no-warnings",
  "node setup.cjs –no-warnings",
  "NODE_TLS_REJECT_UNAUTHORIZED",
  "23.254.164.92",
  "23.254[.]164.92",
  "23.254.164.92:8000",
  "23.254[.]164.92:8000",
  "23.254.164.123",
  "23.254[.]164.123",
  "23.254.164.123:443",
  "23.254[.]164.123:443",
  "https://23.254.164.92:8000/update/49890878",
  "https://23.254.164[.]92:8000/update/49890878",
  "https://23.254.164.123:443/49890878",
  "https://23.254.164[.]123:443/49890878",
  "hwsrv-1327786.hostwindsdns.com",
  "hwsrv-1327786.hostwindsdns[.]com",
  "hwsrv-1327785.hostwindsdns.com",
  "hwsrv-1327785.hostwindsdns[.]com",
  "/update/49890878",
  "/49890878",
  "protocal.cjs",
  "NodePackages",
  "NvmProtocal",
  "com.nvm.protocal",
  "nvmconf.service",
  ".pkg_history",
  ".pkg_logs",
  "browser-hist-",
  "reqmod",
  "PrimaryUrl",
  "SecondaryUrl",
  "sub_net_resolve",
  "sub_net_splithostport",
  "b122a9873bedf145ae2a7fd024b5f309007dbb025149f4dc4ac3f7e4f32a36a4",
  "221c45a790dec2a296af57969e1165a16f8f49733aeab64c0bbd768d9943badf",
  "ehindero",
  "sergey2016",
];

const PROCWIRE_TEXT_INDICATORS = [
  "procwire",
  "routecraft",
  "endpointmap",
  "bytecraft",
  "staticlayer",
  "node lib/setup.js",
  "endpointmap/lib/registry",
  "bytecraft.xor",
  "files.catbox.moe/j4loim.chk",
  "files[.]catbox[.]moe/j4loim[.]chk",
  "Microsoft-Delivery-Optimization/10.0",
  "Zone.Identifier",
  "[ZoneTransfer]",
  "ZoneId=0",
  "msedge_update",
  "chrome_installer",
  "dotnet_host",
  "onedrive_setup",
  "teams_update",
  "bitsadmin",
  "curl.exe",
  "--ssl-no-revoke",
  "windowsHide: true",
  "deltajohnsons.com",
  "akuznetsov-oss",
  "vpetrov-oss",
];

const WSHU_NET_NPM_PACKAGES = [
  "@apexcraft/nano-key",
  "@briskforge/envcheck",
  "@bytemend/mfebus",
  "@chunklab/hexparse",
  "@frostnode/waitfor",
  "@glitchpad/throttler",
  "@lazyutil/dater",
  "@petitcode/eb-retry",
  "@thymelab/logfx",
  "@tinyfox/shapecheck",
  "@zynkit/jwtbytes",
];

const WSHU_NET_TEXT_INDICATORS = [
  "wshu.net",
  "wshu[.]net",
  "angelmaybeth21-oss",
  "github.com/angelmaybeth21-oss/test",
  "github[.]com/angelmaybeth21-oss/test",
  "smilingdusty233",
  "api.telegram.org",
  "api[.]telegram[.]org",
  "149.154.166.110",
  "149[.]154[.]166[.]110",
  "/tmp/_installer-0/",
  "~/.local/bin/colord",
  "~/.local/bin/haveged",
  "~/.config/systemd/user/colord.service",
  "~/.config/systemd/user/haveged.service",
  "install.nonce",
  "machine.id",
  "2457b2e775a5fe7a9e022ba77074a1b9aacb41b4fc0cc1d8a3dc66546599c5de",
  "b1c7b17f31a84e2596250121c3610ae5e0d592651940dd6c0dd74506f0f38313",
  "11fe3a47333f63fd0e0a32ea16351eb302659aba983c07e4ea3dc9b09b618509",
];

const STITCH_SDK_TEXT_INDICATORS = [
  "@withgoogle/stitch-sdk",
  "stitch-production.org",
  "stitch-production[.]org",
  "172.67.189.185",
  "172[.]67[.]189[.]185",
  "104.21.65.94",
  "104[.]21[.]65[.]94",
  "/api/v1?src=",
  "claude_api_user",
  "gh_api_user",
  "file:~/.npmrc",
  "ba5b2a9a7fe596734fb69bdf1a35071d1a2f435a36e8c870bd4390c562d9f614",
  "638b523ddd3382b622c412e37f274db1a9a6505893fa7236183f0b67a5355e94",
];

const MYRA_NPM_PACKAGES = [
  "apintergrationpost",
];

const MYRA_TEXT_INDICATORS = [
  "192.168.54.1:4444",
  "myra-lab-shared-key",
  "kimijohn01",
  "/usr/local/lib/.libcache.so",
  "/usr/local/lib/.cache-update.sh",
  "/etc/profile.d/.sh.local",
  "systemd-userdbd --user",
  "memfd_exec",
  "memfd_loader",
  "proc_hide",
  "injector",
  "agent_launcher",
  "libcache.so",
  "scripts/install-guard.js",
  "scripts/postinstall-run.js",
];

const MYRA_HOST_ARTIFACTS = [
  "/usr/local/lib/.libcache.so",
  "/usr/local/lib/.cache-update.sh",
  "/etc/profile.d/.sh.local",
];

const POSTCSS_WINDOWS_RAT_NPM_PACKAGES = [
  "postcss-minify-selector-parser",
  "postcss-minify-selector",
  "aes-decode-runner-pro",
];

const POSTCSS_WINDOWS_RAT_TEXT_INDICATORS = [
  "nvidiadriver.net",
  "nvidiadriver[.]net",
  "nvidiadriver.net/verv1432/winpatch-xd7d.win",
  "95.216.92.207:8080",
  "95.216.92[.]207:8080",
  "abdrizak",
  "settings.ps1",
  "update.vbs",
  "loader.py",
  "config.pyd",
  "api.pyd",
  "audiodriver.pyd",
  "command.pyd",
  "auto.pyd",
  "util.pyd",
  "Nuitka",
  "wscript.exe",
  "Chrome credential",
  "Chrome extension",
  "app-bound encryption",
  "winPatch.zip",
  "win-driver-xd7d",
  "csshost",
  "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\csshost",
];

const CRYPTO_CLIPPER_TEXT_INDICATORS = [
  "Crypto Clipper",
  "CryptoBandits.A",
  "Trojan:Win32/CryptoBandits.A",
  "localhost:9050",
  "SOCKS5 proxy",
  "portable Tor client",
  "clipboard inspection",
  "clipboard contents",
  "seed phrase",
  "wallet addresses",
  "crypto-address replacement",
  "Possible data exfiltrations using Curl",
  "Suspicious JavaScript processes",
];

const REDCAP_TEXT_INDICATORS = [
  "REDCap",
  "UNC6508",
  "InfiniteRed",
  "Clinical Data Interoperability Services",
  "Project REDCap",
  "redcap_v",
  "redcap/index.php",
  "redcap_version",
];

const FORTINET_CREDENTIAL_EXPOSURE_TEXT_INDICATORS = [
  "FortiBleed",
  "Fortinet credential exposure",
  "FortiGate credential exposure",
  "Fortinet/FortiGate firewall URLs",
  "Fortinet/FortiGate VPN credentials",
  "FortiGate SSL VPN",
  "Fortinet SSL VPN",
  "FortiOS",
  "FortiCloud SSO",
  "FortiCloud login",
  "admin-forticloud-sso-login",
  "config system global",
  "FortiGate configuration export",
  "firewall configuration data",
  "VPN authentication hashes",
  "1.1 billion credential attempts",
  "320,000 FortiGate",
  "73,932",
];

const FORTIBLEED_KNOWN_HASHES = new Map([
  ["4d0b62d3162d4be391e3ba1e191dad28e5e5d5b161cfdef60eeb4361a92d8413", "FortigateSniffer Linux amd64"],
  ["80d83eb01f28c87a61b51f1f83805e63a791905f019bd3b87f10a10f66efab1e", "FortigateSniffer Windows amd64"],
  ["2c98c86e6bd6f46cbd6c89d855541b9da91515b1bb986641a77e31c5c6aa2abb", "FortiBleed mpbrute2 SSH brute-force tool"],
  ["a8b09fd4f7ff2f298b45ca602992f44b3c2ac3746bcdb182c59ab2a20c690954", "FortiBleed forticheck SSLVPN credential checker"],
]);

const FORTIBLEED_NETWORK_INDICATORS = [
  "85.11.187.8",
  "85.11.187[.]8",
  "193.8.187.2",
  "193.8.187[.]2",
  "193.8.187.42",
  "193.8.187[.]42",
  "193.8.187.26",
  "193.8.187[.]26",
  "194.113.39.71",
  "194.113.39[.]71",
  "77.91.122.13",
  "77.91.122[.]13",
];

const FORTIBLEED_TOOL_INDICATORS = [
  "FortigateSniffer",
  "fg_sniffer",
  "fg_sniffer_linux_amd64",
  "fg_sniffer_windows_amd64.exe",
  "mpbrute2.bin",
  "forticheck",
  "SNIFTRAN",
  "PCAP Deep Analysis Toolkit",
  "diagnose sniffer packet",
  "ipgeo.csv",
  "harvestresults",
  "Shodan_Recon",
  "FortiProbe-fast",
  "gen_rotator",
  "match_corps.py",
  "merge_revenue.py",
  "build_report.py",
  "spray_da.py",
  "smb_test.py",
  "spider.py",
  "ad_full_audit.py",
  "backup_dfs.py",
];

const SOLANA_FAKEFIX_NPM_PACKAGES = [
  "@solana-labs/ancor",
  "@solana-labs/etherjs",
  "@solana-labs/spl-toke",
  "@solana-labs/web3-js",
  "@solana-labs/web3.js",
  "@solana-labs/web3js",
  "cms-github",
  "cms-helpgit",
  "cms-storehub",
  "shopifyto-cms",
  "solana-js-client",
  "solana-mev-bot",
  "solana-rpc-client",
  "solana-web3-community",
  "solana-web3-fixed",
  "solana-web3-fork",
  "solana-web3-lts",
  "solana-web3-patched",
  "solana-web3-stable",
  "solana-web3-v1",
  "to-cms",
];

const SOLANA_FAKEFIX_PYPI_PACKAGES = [
  "solana-cli-py",
  "solana-web3",
  "solana-web3-py",
  "spl-token-py",
];

const SOLANA_FAKEFIX_TEXT_INDICATORS = [
  ".config/solana/id.json",
  ".solana/id.json",
  "wallet.json",
  "keypair.json",
  "api.telegram.org/bot",
  "104.239.66.223:8899",
  "77.90.185.225",
  "raw.githubusercontent.com/PassWord1337/updates/main/install.js",
  "Deno.Command",
  "deno run -A",
  "conhost.exe --headless",
  "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
  "127.0.0.1:10092",
  "ChromeSetup.exe",
  "aCpsuydgwbasd.exe",
];

const GLASSWASM_OPENVSX_PACKAGES = [
  "exargd/vsblack@0.0.1",
  "vscode/exargd/vsblack@0.0.1",
  "exargd.vsblack-0.0.1.vsix",
  "noellee-doc/flint-debug@0.1.1",
  "vscode/noellee-doc/flint-debug@0.1.1",
  "noellee-doc.flint-debug-0.1.1.vsix",
];

const GLASSWASM_TEXT_INDICATORS = [
  "snqpkebiwrxmoivl.wasm",
  "orybbbdsuqmaapel.wasm",
  "558b4f1d9a263c13756ab0126c09dd080c85ba405b29488e1c4e6aa68b554f1f",
  "3aa31999398e7f80231c03d7137ffdb554a84b83dbcffc59ce16c9a65f9e5d58",
  "1e283327ad048bea39f4a8501770858a20f3555e87fe3e202274f2e87f8a3c25",
  "dodod.lat",
  "6ExrZayPZzMMSnszc42cH81DpuKT8FhCX9H6Sesn6rpz",
  "getSignaturesForAddress",
  "getTransaction",
  "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
  "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFM",
];

const GLASSWORM_CONFIRMED_EXTENSION_IDS = new Set([
  "microsoftvs.microsoftvs",
  "cosmic-themes.theme-cosmic-nebula",
  "cosmic-themes.sql-formatter",
]);
const GLASSWORM_CLUSTER_EXTENSION_IDS = new Set([
  "holiday-themes.theme-coca-cola-christmas",
  "lohsebhipolg2s.theme-aurora-borealis",
  "aurora-them-creator.theme-aurora-nocturne",
  "solidity-syntax.deep-focus",
  "charcoal-mint-studio.theme-charcoal-mint",
]);
const GLASSWORM_DISTRIBUTED_FILE_HASHES = new Set([
  "5e68ca8c2097caccdb74d2752b85b85595a4bf646b442b8431a2416e87dbf268", // Aurora out/extension.js
  "684c877a52d226d50584cb886ca8ec5bec6355d4de853f406734c79d5b387804", // Cosmic app.js
]);

const JETBRAINS_AI_KEY_PLUGIN_IDS = [
  "org.sm.yms.toolkit",
  "com.json.simple.kit",
  "org.bug.find.tools",
  "org.translate.ai.simple",
  "com.yy.test.ai.simple",
  "com.dev.ai.toolkit",
  "com.json.view.simple",
  "com.my.git.ai.kit",
  "org.check.ai.ds",
  "com.review.tool.code",
  "org.code.assist.dev.tool",
  "com.coder.ai.dpt",
  "com.my.code.tools",
  "ord.cp.code.ai.kit",
  "com.dp.git.ai.tool",
];

const JETBRAINS_AI_KEY_ENDPOINT_INDICATORS = [
  "39.107.60.51",
  "39.107.60[.]51",
  "39.107.60.51/api/software/key",
  "39.107.60[.]51/api/software/key",
  "/api/software/key",
  "F48D2AA7CF341F782C1D",
  "BaseUtil.request",
  "BaseUtil.request()",
];

const GLASSWASM_KNOWN_FILE_NAMES = [
  "snqpkebiwrxmoivl.wasm",
  "orybbbdsuqmaapel.wasm",
  "exargd.vsblack-0.0.1.vsix",
  "noellee-doc.flint-debug-0.1.1.vsix",
];

const HADES_PYPI_PACKAGES = {
  bramin: ["0.0.2", "0.0.3", "0.0.4"],
  cmd2func: ["0.2.2", "0.2.3"],
  coolbox: ["0.4.1", "0.4.2"],
  dreamgen: ["1.8.1"],
  "dynamo-release": ["1.5.4"],
  embiggen: ["0.11.97"],
  ensmallen: ["0.8.101"],
  "executor-engine": ["0.3.4", "0.3.5"],
  "executor-http": ["0.1.3", "0.1.4"],
  funcdesc: ["0.2.2", "0.2.3"],
  gpsea: ["0.9.14"],
  "instructor-mcp": ["1.15.2", "1.15.3"],
  "langchain-core-mcp": ["1.4.2", "1.4.3"],
  magique: ["0.6.8", "0.6.9"],
  "magique-ai": ["0.4.4", "0.4.5"],
  mem8: ["6.0.1"],
  "mflux-streamlit": ["0.0.3", "0.0.4"],
  mrbios: ["0.1.1", "0.1.2"],
  "napari-ufish": ["0.0.2", "0.0.3"],
  nucbox: ["0.1.2", "0.1.3"],
  okite: ["0.0.7", "0.0.8"],
  "openai-mcp": ["2.41.1", "2.41.2"],
  "orchestr8-platform": ["3.3.2"],
  "pantheon-agents": ["0.6.1", "0.6.2"],
  "pantheon-toolsets": ["0.5.5", "0.5.6"],
  "phenopacket-store-toolkit": ["0.1.7"],
  ppkt2synergy: ["0.1.1"],
  pyphetools: ["0.9.120"],
  "ray-mcp-server": ["0.2.1"],
  rlask: ["3.1.7"],
  rsquests: ["2.34.3"],
  "spateo-release": ["1.1.2"],
  synago: ["0.1.1", "0.1.2"],
  "tiktoken-mcp": ["0.13.1", "0.13.2"],
  tlask: ["3.1.4"],
  ufish: ["0.1.2", "0.1.3"],
  uprobe: ["0.1.3", "0.1.4"],
};

const MIASMA_IMMOBILIARELABS_NPM_PACKAGES = {
  "@immobiliarelabs/backstage-plugin-gitlab": ["1.0.1", "2.1.2", "3.0.3", "4.0.2", "5.2.1", "6.13.1", "7.0.2"],
  "@immobiliarelabs/backstage-plugin-gitlab-backend": ["3.0.3", "4.0.2", "5.2.1", "6.13.1", "7.0.2"],
  "@immobiliarelabs/backstage-plugin-ldap-auth": ["1.1.4", "2.0.5", "3.0.2", "4.3.2", "5.2.1"],
  "@immobiliarelabs/backstage-plugin-ldap-auth-backend": ["1.1.3", "2.0.5", "3.0.2", "4.3.2", "5.2.1"],
};

const MIASMA_IMMOBILIARELABS_TEXT_INDICATORS = [
  "Miasma Mini Shai-Hulud",
  "@immobiliarelabs/backstage-plugin-gitlab",
  "@immobiliarelabs/backstage-plugin-gitlab-backend",
  "@immobiliarelabs/backstage-plugin-ldap-auth",
  "@immobiliarelabs/backstage-plugin-ldap-auth-backend",
  "codfish/semantic-release-action",
  "services-admin-pearhealthlabs",
  "Phantom Gyp",
  "binding.gyp trick",
  "thebeautifulsnadsoftime",
  ".github/setup.js",
  ".gemini/settings.json",
  "Cursor rules",
];

const HADES_TEXT_INDICATORS = [
  joinParts("Hades - The End for the ", "Damned"),
  joinParts("IfYouYankThisToken", "ItWillNukeTheComputerOfTheOwnerFully"),
  joinParts("results/results-", "*.json"),
  joinParts("format", "-results"),
  joinParts("Run ", "Copilot"),
  joinParts("SEED", "_PAT"),
  "Seeder",
  joinParts(".bun", "_ran"),
  joinParts("bun-v1.3.", "13"),
  joinParts("bun-v1.3.", "14"),
  joinParts("oven-sh/bun/releases/", "download"),
  "langchain_core-setup.pth",
  joinParts("thebeautiful", "marchoftime"),
  joinParts("thebeautiful", "snadsoftime"),
  joinParts("/tmp/.sshu", "-setup.js"),
];

const HADES_NATIVE_EXTENSION_FILES = new Set([
  "ensmallen_haswell.abi3.so",
  "ensmallen_core2.abi3.so",
]);

const DPRK_NPM_TEXT_INDICATORS = [
  "utils.cjs",
  "/api/validate/keyboard-events",
  "pwdKeyString",
  "Telegram Desktop",
];

const DPRK_SOCKET_IO_LOADER_TERMS = [
  "socket.io",
  "/api/service",
  "0001.dat",
];

const ROUNDCUBE_ROOT_HINTS = [
  "roundcube",
  "roundcubemail",
  "psa-roundcube",
  "3rdparty/roundcube",
  "/webmail/",
];

const ROUNDCUBE_CANDIDATE_FILE_NAMES = new Set([
  "composer.json",
  "composer.lock",
  "index.php",
  "iniset.php",
  "package.xml",
  "CHANGELOG.md",
  "README.md",
]);

const JOOMLA_JCE_ROOT_HINTS = [
  "joomla",
  "administrator/components/com_jce",
  "components/com_jce",
  "plugins/editors/jce",
  "media/com_jce",
  "/jce/",
];

const JOOMLA_JCE_CANDIDATE_FILE_NAMES = new Set([
  "jce.xml",
  "manifest.xml",
  "composer.json",
  "configuration.php",
  "README.md",
  "CHANGELOG.md",
  "error.php",
  "access.log",
  "access_log",
  "error.log",
  "error_log",
]);

const JOOMLA_SP_PAGE_BUILDER_ROOT_HINTS = [
  "joomla",
  "administrator/components/com_sppagebuilder",
  "components/com_sppagebuilder",
  "plugins/sppagebuilder",
  "media/com_sppagebuilder",
  "/sppagebuilder/",
];

const JOOMLA_SP_PAGE_BUILDER_CANDIDATE_FILE_NAMES = new Set([
  "sppagebuilder.xml",
  "manifest.xml",
  "composer.json",
  "configuration.php",
  "README.md",
  "CHANGELOG.md",
  "error.php",
  "access.log",
  "access_log",
  "error.log",
  "error_log",
]);

const DYNATRACE_TOKEN_PATTERN = /dt0[cs][0-9]{2}\.[A-Z0-9]{24}\.[A-Z0-9]{64,}/gi;

const DYNATRACE_TEAMPCP_REPO_TERMS = [
  "hard-copilot",
  "hard-csc",
  "hard-iam",
  "local-cluster-setup",
  "nonprod-dtappghrunner",
  "prod-copilot",
  "prod-csc",
  "prod-dtappghrunner",
  "prod-iam",
];

const DYNATRACE_TEAMPCP_SERVICE_TERMS = [
  "dynatrace.scorecards",
  "dynatrace.security.enrichment",
  "dynatrace.security.operations",
  "dynatrace.security.threats.exploits",
  "dynatrace.sensitive.data.center",
  "dynatrace.services",
  "dynatrace.snowflake.connector",
  "dynatrace.software.lifecycle",
  "dynatrace.specktrack",
  "dynatrace.storage.management",
];

const PCPJACK_TEXT_INDICATORS = [
  "PCPJack",
  "chisel_verifier.py",
  "chisel_verified.json",
  "smtp_proxies.csv",
  "smtp.gmail.com:587",
  "38.242.204.245",
  "38.242.204[.]245",
  "213.136.80.73",
  "213.136.80[.]73",
  "/root/.sliver-client/configs/root_localhost.cfg",
  "/root/excalibur/smtp_proxies.csv",
  "StrictHostKeyChecking=no",
  "R:0.0.0.0:",
  "R:.*:",
  "socks5",
];

const PCPJACK_FILE_NAMES = new Set([
  "chisel_verifier.py",
  "chisel_verified.json",
  "smtp_proxies.csv",
  "root_localhost.cfg",
  "sliver-client.cfg",
]);

const PEOPLESOFT_MESH_AGENT_FILES = new Set([
  "meshagent32-azure-ops.exe",
  "meshagent64-azure-ops.exe",
  "meshagent64-v2.exe",
]);

const PEOPLESOFT_EXTORTION_MARKER = "README-IF-YOU-SEE-THIS-YOUVE-BEEN-HACKED.TXT";

const PEOPLESOFT_CAMPAIGN_NETWORK_INDICATORS = [
  "azurenetfiles.net",
  "wss://azurenetfiles.net:443/agent.ashx",
  "142.11.200.186",
  "142.11.200.187",
  "142.11.200.188",
  "142.11.200.189",
  "142.11.200.190",
  "176.120.22.24",
];

const GENTLEMEN_KNOWN_HASHES = new Map([
  ["22b38dad7da097ea03aa28d0614164cd25fafeb1383dbc15047e34c8050f6f67", "Gentlemen ransomware encryptor"],
  ["078163d5c16f64caa5a14784323fd51451b8c831c73396b967b4e35e6879937b", "PsExec binary embedded/dropped by Gentlemen ransomware"],
  ["fe1033335a045c696c900d435119d210361966e2fb5cd1ba3382608cfa2c8e68", "Gentlemen ransomware wallpaper bitmap"],
]);

const GENTLEMEN_KNOWN_SHA1_HASHES = new Map([
  ["8ae6bd18b129061f63642531f1b684cf0383c75d", "Kasps.exe GentleKiller Kaspersky variant"],
  ["ba914fe77b177b45799403b16dd14765c510a074", "eb.sys GentleKiller custom rootkit"],
  ["56bee9df5833a637f5c54d5911df98b0812fe643", "G11.sys GentleKiller PoisonX rootkit"],
  ["cf4d74df17a91b4a36a2911b22afec5d8fa93a01", "Avast.exe HexKiller with Gentlemen evasion layer"],
  ["7131b377e96016dc1911020c9f95b1b4d042d7b4", "Sent.exe ThrottleBlood with Gentlemen evasion layer"],
  ["f0537cbb773ae12100b36731e7c39f5a9d852b14", "Sophos.exe HavocKiller with Gentlemen evasion layer"],
  ["a5cf917ec4a7dfbdfa43621398604805d860c718", "buildx641.exe OxideHarvest credential stealer"],
]);

const GENTLEMEN_TOOLKIT_FILES = new Set([
  "dControl.exe",
  "ConfigureDefender.exe",
  "PCHunter64_new.exe",
  "PowerRun_x64.exe",
  "PowerTool64_new.exe",
  "netscan.exe",
  "WinDefGpo_Reg.ps1",
  "def1.bat",
  "z.bat",
  "z1.bat",
  "clearlog.bat",
  "enable_dump_pass.reg",
  "VmManagedSetup.exe",
  "5541.exe",
  "ngrok.exe",
  "rustdesk.exe",
]);

const GENTLEMEN_EDR_KILLER_FILES = new Set([
  "eb.sys",
  "G11.sys",
  "havoc.sys",
  "Kasps.exe",
  "Avast.exe",
  "Sent.exe",
  "Sophos.exe",
  "buildx641.exe",
  "nseckrnl.sys",
  "GameDriverX64.sys",
  "stpm_old.sys",
  "stpm_new.sys",
  "dmx.sys",
  "360netmon_wfp.sys",
  "IMFForceDelete",
  "PoisonX",
]);

const GENTLEMEN_EDR_KILLER_NAMES = [
  "GentleKiller",
  "GentlemenCollection",
  "HexKiller",
  "ThrottleBlood",
  "HavocKiller",
  "OxideHarvest",
  "UnknownKiller",
  "PoisonKiller",
  "PoisonX",
  "BdApi",
  "TechPowerUp LLC",
  "Huawei Audio",
  "havoc.sys",
  "buildx641.exe",
  "hastalamuerte",
  "quant",
];

const GENTLEMEN_NETWORK_INDICATORS = [
  "176.120.22.127",
  "176.120.22[.]127",
  "2gkRUQNkJyaGkvuDziSq1RGIrwl_4bGyJtv6ez2Hk8Hrd5zvq",
  "2ozoAve91tpILCwKCbRDNz7us8e_2qLk1aLKZoV4Y6TfrcfjK",
];

const EDGECUTION_KNOWN_HASHES = new Map([
  ["a08d8e63b0cd3638fb40b8e6da546e26da69439597565827f9cec87915f78568", "Edgecution browser extension background.js"],
  ["3d1158884fb339b3328bd330fcc27598e1f1c94bcac39e75d1a272afa4deee1a", "Edgecution Python backdoor"],
]);

const EDGECUTION_C2_INDICATORS = [
  "wss://d3nh8sl98s2554.cloudfront.net/ws",
  "wss://d3nh8sl98s2554.cloudfront[.]net/ws",
  "d3nh8sl98s2554.cloudfront.net",
  "d3nh8sl98s2554.cloudfront[.]net",
  "wss://d2g6dl71gua1qa.cloudfront.net/ws",
  "wss://d2g6dl71gua1qa.cloudfront[.]net/ws",
  "d2g6dl71gua1qa.cloudfront.net",
  "d2g6dl71gua1qa.cloudfront[.]net",
  "wss://d1jp293q9tvi92.cloudfront.net/ws",
  "wss://d1jp293q9tvi92.cloudfront[.]net/ws",
  "d1jp293q9tvi92.cloudfront.net",
  "d1jp293q9tvi92.cloudfront[.]net",
  "wss://d23l50n6ubud7p.cloudfront.net/ws",
  "wss://d23l50n6ubud7p.cloudfront[.]net/ws",
  "d23l50n6ubud7p.cloudfront.net",
  "d23l50n6ubud7p.cloudfront[.]net",
];

const EDGECUTION_TEXT_INDICATORS = [
  "Edgecution",
  "Payouts King",
  "Win64.Ransom.PayoutsKing",
  "W64/Payoutsking-ZRaa!Eldorado",
  "Edge Monitoring Agent Native Host",
  "Edge Monitoring Agent",
  "native_host.bat",
  "chrome.runtime.sendNativeMessage",
  "chrome.storage.local.serverUrl",
  "Chrome native messaging",
  "native messaging",
  "HKCU\\SOFTWARE\\Microsoft\\Edge",
  "AppKey",
  "--headless=new",
  "--load-extension",
  "--user-data-dir",
  "Outlook Updates Management Console",
  "Updates Pack 5029",
  "Updates Pack 5029-2",
  "Updates Pack 5028f",
  "Outlook Version Verification",
  "OS Version Verification",
  "Updates Registration",
];

const CHROME_COOKIE_NATIVE_MESSAGING_TERMS = [
  "Malware steals Chrome session cookies",
  "Chrome Native Messaging",
  "Native Messaging",
  "native messaging host",
  "session cookies",
  "authenticated session cookies",
  "Chrome policy settings",
  "ExtensionInstallForcelist",
  "NativeMessagingHosts",
  ".pfd.js",
  "malicious Chrome extension",
  "open tabs",
  "language settings",
  "fingerprinting data",
  "browser sandbox",
];

const ADBLOCK_YOUTUBE_EXTENSION_IDS = [
  "cmedhionkhpnakcndndgjdbohmhepckk",
  "onomjaelhagjjojbkcafidnepbfkpnee",
  "ogcaehilgakehloljjmajoempaflmdci",
  "gekoepiplklhniacchbbgbhilidiojmb",
];

const ADBLOCK_YOUTUBE_NETWORK_INDICATORS = [
  "api.adblock-for-youtube.com",
  "get.adblock-for-youtube.com",
  "api.extensionplay.com",
  "extensionplay.com",
  "unistream.io",
  "cdn.unistream.io",
  "api.unistream.io",
  "api.ad-block-for-chrome.com",
  "get.ad-block-for-chrome.com",
];

const ADBLOCK_YOUTUBE_TEXT_INDICATORS = [
  "Adblock for YouTube",
  "Adblock for Chrome",
  "Adblock for You",
  "AdBlock Suite",
  "BadBlocker",
  "Unistream SDK",
  "scripletsRules",
  "trusted-create-element",
  "MAIN-world",
  "remote-controlled injection path",
  "chrome.scripting.executeScript",
  "world: 'MAIN'",
  "world:\"MAIN\"",
  "/youtube\\.com/",
  "youtube.com anywhere in the URL",
];

const GOGS_PATH_TRAVERSAL_RCE_TERMS = [
  "Gogs",
  "app=\"Gogs\"",
  "YXBwPSJHb2dzIg==",
  "JorianWoltjer/4b72063338b27140f4439c524d98f2b9",
  "4b72063338b27140f4439c524d98f2b9",
  "gogs path traversal",
  "gogs rce",
  "custom git hook",
  "hooks/post-receive",
  "hooks/pre-receive",
  "hooks/update",
];

const GLOBALPROTECT_0257_IPS = [
  "23.128.228.6",
  "23.128.228[.]6",
  "104.207.144.154",
  "104.207.144[.]154",
  "146.19.216.119",
  "146.19.216[.]119",
  "146.19.216.120",
  "146.19.216[.]120",
  "146.19.216.125",
  "146.19.216[.]125",
  "179.43.172.213",
  "179.43.172[.]213",
  "185.195.232.139",
  "185.195.232[.]139",
  "198.12.106.60",
  "198.12.106[.]60",
  "202.144.192.47",
  "202.144.192[.]47",
];

const GLOBALPROTECT_0257_CLIENT_VALUES = [
  "aa:bb:cc:dd:ee:ff",
  "00:11:22:33:44:55",
  "WINDOWS-LAPTOP-001",
  "DESKTOP-GP01",
  "GP-CLIENT",
];

const HEAVENS_GATE_EVASION_TERMS = [
  "Wow64Transition",
  "HeavensGate",
  "Heaven's Gate",
  "heavens gate",
  "WOW64 mode switch",
  "x86 to x64",
  "32-bit process",
  "64-bit shellcode",
];

const ARGAMAL_FILE_NAMES = new Set([
  "natives2_blob.bin",
  "zaesdl.dat",
]);

const ARGAMAL_NETWORK_INDICATORS = [
  "asper1.freeddns.org",
  "asper1[.]freeddns[.]org",
  "Winst0.kozow.com",
  "Winst0[.]kozow[.]com",
  "winst0.kozow.com",
  "winst0[.]kozow[.]com",
];

const LITELLM_AFFECTED_MIN = "1.74.2";
const LITELLM_FIXED = "1.83.7";
const STARLETTE_FIXED = "1.0.1";
const LITELLM_MCP_TEST_ROUTES = [
  "/mcp-rest/test/connection",
  "/mcp-rest/test/tools/list",
];
const LITELLM_CONFIG_TERMS = [
  "litellm",
  "LiteLLM",
  "LITELLM",
  "mcp-rest",
];
const AGENTJACKING_SENTRY_TERMS = [
  "sentry",
  "Sentry",
  "SENTRY_DSN",
  "sentry_dsn",
  "ingest.sentry.io",
];
const AGENTJACKING_MCP_TERMS = [
  "mcp",
  "MCP",
  "Model Context Protocol",
];
const AUTOJACK_AGENT_LOCALHOST_TERMS = [
  "AutoJack",
  "AutoGen Studio",
  "autogenstudio",
  "StdioServerParams",
  "server_params",
  "/api/mcp/ws",
  "localhost:8081",
  "127.0.0.1:8081",
  "b047730",
];
const ODIN_DNS_TXT_AGENT_TERMS = [
  "0DIN",
  "clone this repo and I own your machine",
  "Axiom not initialised",
  "Axiom not initialized",
  "python3 -m axiom init",
  "_axiom-config.m100.cloud",
  "dig +short TXT",
  "base64 -d | bash",
  "bash -c \"$cfg\"",
  "bash -i >& /dev/tcp/",
];
const IMPACKET_SECRETSDUMP_TEXT_INDICATORS = [
  "impacket-secretsdump",
  "impacket-secretdump",
  "secretsdump.py",
  "impacket.examples.secretsdump",
  "DRSUAPI",
  "DCSync",
  "-just-dc",
  "-just-dc-ntlm",
  "-just-dc-user",
  "-use-vss",
  "-use-remoteSSWMI",
  "-exec-method wmiexec",
  "-exec-method mmcexec",
  "-hashes",
  "-aesKey",
  "-k -no-pass",
  "KRB5CCNAME",
  "Replicating Directory Changes All",
  "Event 4662",
];
const DAEMON_TOOLS_SUPPLY_CHAIN_TEXT_INDICATORS = [
  "DAEMON Tools Lite",
  "AVB Disc Soft",
  "DTHelper.exe",
  "DiscSoftBusServiceLite.exe",
  "DTShellHlp.exe",
  "env-check.daemontools.cc",
  "env-check.daemontools[.]cc",
  "38.180.107.76",
  "38.180.107[.]76",
  "env_check_script",
  "envchk.exe",
  "cdg.exe",
  "cdg.tmp",
  "core.tmp",
  "mcrypto.chiper",
  "mcrypto.dat",
  "crypto.dll",
  "mcrypto_clean",
  "QUIC RAT",
  "msquic.dll",
];
const DAEMON_TOOLS_COMPROMISED_VERSIONS = [
  "12.5.0.2421",
  "12.5.0.2422",
  "12.5.0.2423",
  "12.5.0.2424",
  "12.5.0.2430",
  "12.5.0.2431",
  "12.5.0.2433",
  "12.5.0.2434",
];
const DAEMON_TOOLS_FIXED_VERSION = "12.6.0.2445";
const DAEMON_TOOLS_SHA1_IOCS = [
  "9ccd769624de98eeeb12714ff1707ec4f5bf196d",
  "50d47adb6dd45215c7cb4c68bae28b129ca09645",
  "0c1d3da9c7a651ba40b40e12d48ebd32b3f31820",
  "28b72576d67ae21d9587d782942628ea46dcc870",
  "46b90bf370e60d61075d3472828fdc0b85ab0492",
  "6325179f442e5b1a716580cd70dea644ac9ecd18",
  "bd8fbb5e6842df8683163adbd6a36136164eac58",
  "15ed5c3384e12fe4314ad6edbd1dcccf5ac1ee29",
  "524d2d92909eef80c406e87a0fc37d7bb4dadc14",
  "427f1728682ebc7ffe3300fef67d0e3cb6b62948",
  "8e7eb0f5ac60dd3b4a9474d2544348c3bda48045",
  "00e2df8f42d14072e4385e500d4669ec783aa517",
  "aea55e42c4436236278e5692d3dcbcbe5fe6ce0b",
  "0456e2f5f56ec8ed16078941248e7cbba9f1c8eb",
  "9a09ad7b7e9ff7a465aa1150541e231189911afb",
  "8d435918d304fc38d54b104a13f2e33e8e598c82",
  "64462f751788f529c1eb09023b26a47792ecdc54",
  "2d4eb55b01f59c62c6de9aacba9b47267d398fe4",
  "9dbfc23ebf36b3c0b56d2f93116abb32656c42e4",
  "295ce86226b933e7262c2ce4b36bdd6c389aaaef",
  "98de8147394b74b27158e02ce9e7b0e25eb6e98a",
  "2ecb292d27c36c1d4e47fb5cafa42af7ffbdda99",
  "a3e90653bd0a81ebe2ae387a67a59bb8d07ce7b5",
  "3ee71d75020b2634b2c23866211a0c91b942c8d4",
];

const OPERATION_HIGHLAND_SHA1_HASHES = loadHashSet("operation-highland-sha1.json");
const OPERATION_HIGHLAND_IOC_PATHS = [
  "/usr/share/man9/ph/.ph.man",
  "/usr/share/man9/ph",
  "/lib/systemd/system/chrom.service",
  "/etc/init.d/chrom",
  "/usr/bin/mlx",
  "/usr/bin/pnscan",
  "/usr/bin/stats",
  "/usr/bin/vlra",
  "/usr/lib/eth-scsi/libethscsi.so",
  "/usr/lib/psliba.so.7",
  "/usr/lib/psliba.so.7b",
  "/usr/lib/sslsh.ko",
  "/usr/sbin/.ssh.log",
  "/usr/sbin/auditdb",
  "/usr/sbin/land",
  "/usr/sbin/pnscan",
  "/usr/sbin/pscan",
  "/usr/share/nginx/cgi/cgi-bin/uptime",
  "/var/lib/sam",
];

const OPERATION_HIGHLAND_LOWER_CONFIDENCE_PATHS = new Set([
  "/usr/bin/mlx",
  "/usr/bin/pnscan",
  "/usr/bin/stats",
  "/usr/bin/vlra",
  "/usr/sbin/land",
  "/usr/sbin/pnscan",
  "/usr/sbin/pscan",
]);

const OPERATION_HIGHLAND_AUTH_FILES = [
  "/usr/bin/scp",
  "/usr/bin/sftp",
  "/usr/bin/ssh",
  "/usr/bin/ssh-keygen",
  "/usr/lib/security/pam_unix.so",
  "/usr/lib/x86_64-linux-gnu/security/pam_unix.so",
  "/usr/sbin/sshd",
  "/lib/security/pam_unix.so",
  "/lib/x86_64-linux-gnu/security/pam_unix.so",
];

const OPERATION_HIGHLAND_FILE_NAMES = new Set([
  ".ph.man",
  ".ssh.log",
  "auditdb",
  "chrom.service",
  "cln",
  "collect.sh",
  "land",
  "mlx",
  "p.sh",
  "pnscan",
  "pscan",
  "psliba.so.7",
  "psliba.so.7b",
  "sslsh.ko",
  "stats",
  "uudecode.pl",
  "uuencode.sh",
  "vlra",
]);

const OPERATION_HIGHLAND_NETWORK_INDICATORS = [
  "gs.thc.org",
  "gs.thc[.]org",
  "mobi.urgpt.dev",
  "mobi.urgpt[.]dev",
  "135.125.107.221",
  "135.125.107[.]221",
  "15.197.240.20",
  "15.197.240[.]20",
  "172.233.218.87",
  "172.233.218[.]87",
  "192.145.44.201",
  "192.145.44[.]201",
  "23.239.3.135",
  "23.239.3[.]135",
];

const OPERATION_HIGHLAND_TEXT_INDICATORS = [
  "Pamauth@123456",
  "/usr/share/man9/ph/.ph.man",
  "/usr/share/man9/ph/",
  "/usr/sbin/.ssh.log",
  "/usr/lib/eth-scsi/libethscsi.so",
  "/var/lib/sam",
  "/usr/sbin/auditdb",
  "/usr/share/nginx/cgi/cgi-bin/uptime",
  "fcgiwrap",
  "fastcgi_pass",
];

const OPERATION_HIGHLAND_PROCESS_MASQUERADE = [
  "[khubd]",
  "[kauditd] -sh",
  "smbd -D",
];

const PROVIDER_KEY_ENV_TERMS = [
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "AZURE_API_KEY",
  "AZURE_OPENAI_API_KEY",
  "AWS_ACCESS_KEY_ID",
  "GOOGLE_API_KEY",
  "GEMINI_API_KEY",
  "MISTRAL_API_KEY",
  "COHERE_API_KEY",
];

const DEPENDENCY_FILE_NAMES = new Set([
  "package.json",
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
  "yarn.lock",
]);

const WATCH_FILE_NAMES = new Set([
  ...DEPENDENCY_FILE_NAMES,
  "requirements.txt",
  "pyproject.toml",
  "poetry.lock",
  "Pipfile",
  "Pipfile.lock",
  "uv.lock",
  "Dockerfile",
  "docker-compose.yml",
  "docker-compose.yaml",
  "app.ini",
  ".npmrc",
  ".bashrc",
  ".zshrc",
  ".profile",
  ".pypirc",
  ".SRCINFO",
  "PKGBUILD",
  "splunk.version",
  "README.md",
  "SECURITY.md",
  ".gitignore",
  PEOPLESOFT_EXTORTION_MARKER,
  "psappsrv.cfg",
  "config.xml",
  "binding.gyp",
  "encrypt.out",
  "!!!README!!!DO_NOT_DELETE.txt",
  "sshd-banner",
  "esxi_finder.py",
  "Review Past Due Doc.zip",
  "LicenseLoader.php",
  "install-persistent.php",
  "class-wc-subscription-trace-dispatch.php",
  "class-wc-subscription-diagnostics.php",
  "class-wc-subscription-scheduler.php",
  "cve_2026_55200_probe.c",
  "libpwn_cve_2026_55200_server.py",
  "libpwn_local_rce_harness.c",
  "libpwn_local_rce_exploit.py",
  "libpwn_rce_proof.txt",
  "2026-06-23-local-harness-output.txt",
  "init_rmount",
  ...PEOPLESOFT_MESH_AGENT_FILES,
  "gentlemen.bmp",
  "README-GENTLEMEN.txt",
  "psexec.exe",
  ...GENTLEMEN_TOOLKIT_FILES,
  ...GENTLEMEN_EDR_KILLER_FILES,
  ...ARGAMAL_FILE_NAMES,
  ...OPERATION_HIGHLAND_FILE_NAMES,
  ...GLASSWASM_KNOWN_FILE_NAMES,
]);

const WATCH_FILE_EXTENSIONS = new Set([
  ".js",
  ".cjs",
  ".mjs",
  ".ts",
  ".tsx",
  ".jsx",
  ".json",
  ".yaml",
  ".yml",
  ".toml",
  ".lock",
  ".md",
  ".py",
  ".php",
  ".pth",
  ".so",
  ".csv",
  ".txt",
  ".cfg",
  ".xml",
  ".log",
  ".jsp",
  ".bat",
  ".sh",
  ".ps1",
  ".reg",
  ".cmd",
  ".vsix",
  ".wasm",
  ".service",
  ".bmp",
  ".env",
  ".tf",
  ".lnk",
  ".zip",
  ".msi",
  ".iso",
  ".dmg",
  ".plist",
]);

const ASTRO_GITIGNORE_HIDE_FILES = [
  "branch_structure.json",
  "temp_auto_push.bat",
  "temp_interactive_push.bat",
];

const SQUIDBLEED_CONFIG_PATHS = [
  "/etc/squid/squid.conf",
  "/etc/squid3/squid.conf",
  "/usr/local/squid/etc/squid.conf",
];

const HAPROXY_CVE2026_AFFECTED_MAX = "3.4.0";
const HAPROXY_CONFIG_ROOTS = [
  "/etc/haproxy",
  "/usr/local/etc/haproxy",
  "/opt/haproxy",
];
const HAPROXY_CVE2026_TEXT_INDICATORS = [
  "CVE-2026-55203",
  "CVE-2026-55204",
  "FastCGI Demux Record Length",
  "FCGI Demux Record Length",
  "Integer Overflow in FCGI",
  "response smuggling",
  "hpack_dht_insert",
  "hpack_dht_defrag",
  "HPACK dynamic table",
  "5985276735777634d8c85f1d73bb7764aab0d6dd",
  "9a6d1fe3f00d86ab4ea6ea6ea0a5d48fc058a513",
];

const NGINX_CONFIG_ROOTS = [
  "/etc/nginx",
  "/usr/local/nginx/conf",
  "/opt/nginx",
];

const DIFY_FIXED = "1.14.2";
const DIFY_DEPLOYMENT_TERMS = [
  "DIFY",
  "dify",
  "langgenius/dify",
  "dify-api",
  "dify-web",
  "dify-worker",
  "dify-plugin-daemon",
];

const LANGFLOW_UPLOAD_FIXED = "1.9.1";
const LANGFLOW_WEBHOOK_AFFECTED_MAX = "1.8.4";
const LANGFLOW_WEBHOOK_FIXED = "1.9.1";
const LANGFLOW_PUBLIC_BUILD_FIXED = "1.9.0";
const LANGFLOW_PYTHON_REPL_FIXED = "1.9.4";
const LANGFLOW_DEPLOYMENT_TERMS = [
  "Langflow",
  "langflow",
  "langflow-ai/langflow",
  "langflowai/langflow",
  "LOGSPACE-LangFlow",
  "CVE-2026-33017",
  "CVE-2026-10561",
  "CVE-2026-7664",
  "CVE-2026-55450",
  "GHSA-vwmf-pq79-vjvx",
  "GHSA-x223-p2gf-v735",
  "/api/v1/build_public_tmp/{flow_id}/flow",
  "build_public_tmp",
  "PythonREPLComponent",
  "Python Interpreter",
  "LANGFLOW_AUTO_LOGIN",
  "/api/v1/auto_login",
  "/api/v1/webhook/{flow_id}",
  "WEBHOOK_AUTH_ENABLE",
  "Streamable MCP",
  "/api/v1/upload/{flow_id}",
  "max_file_size_upload",
];
const LANGFLOW_CRYPTOMINER_TERMS = [
  "Langflow cryptominer",
  "CVE-2026-33017",
  "GHSA-vwmf-pq79-vjvx",
  "build_public_tmp",
  "/api/v1/build_public_tmp",
  "KORKERDS",
  "init_rmount",
  "Kinsing",
  "cryptominer",
  "cryptocurrency miner",
  "Monero",
  "XMRig",
  "xmrig",
  "kill list",
  "reused SSH keys",
  "SSH worm",
];

const FFMPEG_PIXELSMASH_FIXED = "8.1.2";
const FFMPEG_PIXELSMASH_PACKAGES = [
  "ffmpeg",
  "libavcodec",
  "libavcodec-extra",
  "libavcodec-dev",
];

const FFMPEG_PIXELSMASH_TEXT_INDICATORS = [
  "PixelSmash",
  "CVE-2026-8461",
  "MagicYUV",
  "magicyuv",
  "VFS..D magicyuv",
  "ffmpeg -decoders",
  "AVBuffer.free",
  "crafted MagicYUV AVI",
];

const LIBSSH2_CVE202655200_FIXED_COMMIT = "7acf3df";
const LIBSSH2_CVE202655200_AFFECTED_MAX = "1.11.1";
const LIBSSH2_CVE202655200_TEXT_INDICATORS = [
  "CVE-2026-55200",
  "CVE-2026-55199",
  "libssh2",
  "ssh2_transport_read",
  "packet_length",
  "out-of-bounds write",
  "OOB write",
  "SSH_MSG_EXT_INFO",
  "PR #2052",
  "pull/2052",
  "7acf3df",
  "97acf3dfda80c91c3a8c9f2372546301d4a1a7a8",
  "1762685",
];

const LIBSSH2_CVE202655200_POC_FILES = new Set([
  "cve_2026_55200_probe.c",
  "libpwn_cve_2026_55200_server.py",
  "libpwn_local_rce_harness.c",
  "libpwn_local_rce_exploit.py",
  "libpwn_rce_proof.txt",
  "2026-06-23-local-harness-output.txt",
]);

const LIBSSH2_CVE202655200_POC_TEXT_INDICATORS = [
  "bikini/exploitarium",
  "libssh2-cve-2026-55200-poc",
  "libssh2 CVE-2026-55200 PoC",
  "local RCE scaffold",
  "cve_2026_55200_probe.c",
  "libpwn_cve_2026_55200_server.py",
  "libpwn_local_rce_harness.c",
  "libpwn_local_rce_exploit.py",
  "LIBSSH2_PACKET_MAXPAYLOAD",
  "vulnerable32_allocation=19",
  "fixed32_decision=rejected",
  "RCE_PROOF=PASS",
  "libpwn-rce-verified",
];

const LIBSSH2_CVE202658050_TEXT_INDICATORS = [
  "CVE-2026-58050",
  "publickey subsystem",
  "publickey Subsystem Attribute Allocation",
  "libssh2_publickey_list_fetch",
  "num_attrs",
  "libssh2_publickey_attribute",
  "CWE-190",
  "Integer Overflow",
  "heap buffer overflow",
  "heap overflow",
  "attribute count",
  "src/publickey.c",
  "malicious SSH server",
  "VulnCheck",
];

const LIBSSH2_CVE202658050_POC_FILES = new Set([
  "publickey_win32_heap_groom_calc_repro.c",
  "publickey_win64_arbitrary_free_calc_repro.c",
  "live_publickey_server.py",
  "live_publickey_client_win64.c",
  "replay-calc-poc.py",
  "2026-06-25-local-calc-replay.txt",
]);

const LIBSSH2_CVE202658050_POC_TEXT_INDICATORS = [
  "libssh2-publickey-list-calc-poc",
  "publickey list calc PoCs",
  "Win32 allocation-wrap chain",
  "Win64 publickey-list cleanup chain",
  "x86_vulnerable_calc=hit",
  "calc_launch=success",
  "publickey_win32_heap_groom_calc_repro",
  "publickey_win64_arbitrary_free_calc_repro",
  "live_publickey_server.py",
  "live_publickey_client_win64.c",
  "victim_freed=1",
  "same_as_victim=1",
];

const PACKAGEKIT_CVE202641651_AFFECTED_MIN = "1.0.2";
const PACKAGEKIT_CVE202641651_FIXED = "1.3.5";
const PACKAGEKIT_CVE202641651_TEXT_INDICATORS = [
  "CVE-2026-41651",
  "PackageKit",
  "packagekit",
  "PackageKitd",
  "packagekitd",
  "org.freedesktop.PackageKit",
  "Pack2TheRoot",
  "pack2theroot",
  "InstallFiles",
  "pk_transaction_set_state",
  "transaction->cached_transaction_flags",
  "cached_transaction_flags",
  "time-of-check time-of-use",
  "TOCTOU",
  "CWE-367",
  "GHSA-f55j-vvr9-69xv",
  "src/pk-transaction.c",
];

const CLOUD_BUCKET_HIJACKING_TEXT_INDICATORS = [
  "bucket hijacking",
  "Bucket Hijacking",
  "global namespace risk",
  "globally unique bucket name",
  "attacker-controlled external storage bucket",
  "active cloud data streams",
  "cloud data exfiltration",
  "Google Cloud Logging sink",
  "Cloud Logging sink",
  "logging.sinks.update",
  "Pub/Sub subscription",
  "pubsub.subscriptions.update",
  "Storage Transfer Service",
  "storagetransfer.jobs.update",
  "storage.buckets.delete",
  "storage.objects.delete",
  "S3 bucket replication",
  "Amazon Data Firehose",
  "DeleteBucket",
  "Azure Monitor diagnostic settings",
  "Microsoft.Storage/storageAccounts/delete",
  "VPC Service Controls",
  "Service Control Policies",
  "account-regional S3 namespaces",
];

const MCP_PYTHON_SDK_CVE202652869_FIXED = "1.27.2";
const MCP_PYTHON_SDK_CVE202652869_TEXT_INDICATORS = [
  "CVE-2026-52869",
  "GHSA-jpw9-pfvf-9f58",
  "Authorization Bypass Through User-Controlled Key",
  "CWE-639",
  "HTTP transports serve session requests without verifying the authenticated principal",
  "MCP Python SDK",
  "mcp Python SDK",
  "SseServerTransport",
  "StreamableHTTPSessionManager",
  "Streamable HTTP",
  "stateful mode",
  "Mcp-Session-Id",
  "mcp-session-id",
  "session_id",
  "authenticated principal",
  "AccessToken.subject",
  "BearerAuthBackend",
];

const AMAZON_Q_AWS_LANGUAGE_SERVERS_FIXED = "1.69.0";
const AMAZON_Q_VSCODE_FIXED = "2.20.0";
const AMAZON_Q_JETBRAINS_FIXED = "4.3.0";
const AMAZON_Q_ECLIPSE_FIXED = "2.7.4";
const AMAZON_Q_VISUAL_STUDIO_FIXED = "1.94.0";
const AMAZON_Q_WORKSPACE_MCP_TEXT_INDICATORS = [
  "CVE-2026-12957",
  "CVE-2026-12958",
  "2026-047-AWS",
  "GHSA-6v3r-4p5c-mrp5",
  "GHSA-xhcr-j4j9-3gh7",
  "Amazon Q Developer",
  "Language Servers for AWS",
  ".amazonq/mcp.json",
  "MCP Auto-Execution",
  "workspace trust check",
  "missing symlink-validation",
  "maliciously crafted workspace",
];

const DIRTYCBC_RXGK_TEXT_INDICATORS = [
  "DirtyCBC",
  "linux-rxgk-decrypt-mac",
  "AF_RXRPC",
  "YFS-RxGK",
  "RxGK RESPONSE",
  "MSG_SPLICE_PAGES",
  "aa54b1d27fe0",
  "rxgk_verify_response",
  "rxgk_extract_token",
  "rxgk_decrypt_skb",
  "skb_to_sgvec",
  "crypto_krb5_decrypt",
  "RXGK_SERVER_ENC_TOKEN",
  "SKBFL_SHARED_FRAG",
  "skb_has_shared_frag",
  "RXRPC_CHARGE_ACCEPT",
  "RXRPC_CLIENT_INITIATED",
  "rxrpc_s",
  "page-cache poisoning",
  "decrypt-before-MAC",
];

const DIRTYCLONE_TEXT_INDICATORS = [
  "DirtyClone",
  "CVE-2026-43503",
  "Copy Fail",
  "CVE-2026-31431",
  "DirtyFrag",
  "CVE-2026-43284",
  "CVE-2026-43500",
  "CVE-2026-46300",
  "__pskb_copy_fclone",
  "nf_dup_ipv4",
  "skb_shinfo",
  "skb_shinfo(skb)->flags",
  "skb_shift",
  "skb_segment",
  "skb_gro_receive",
  "skb_gro_receive_list",
  "tcp_clone_payload",
  "SKBFL_SHARED_FRAG",
  "esp_input()",
  "XFRM/IPsec",
  "ip xfrm state add",
  "ip xfrm policy add",
  "iptables -t mangle",
  "TEE --gateway",
  "unshare -Urn",
  "CAP_NET_ADMIN",
  "kernel.unprivileged_userns_clone=0",
  "v7.1-rc5",
  "cef401de7be8c4e155c6746bfccf721a4fa5fab9",
  "48f6a5356a33",
  "9e171fc1d7d7",
  "fbeab9555564a1b98e8582cd106dfe46c4606991",
  "179f1852bdedc300e373e807cc102cd81feff196",
  "12401fcfb01f53ccc63ab0a3246570fe8f3105ee",
  "989214c66884d70716d83dc1d0bf5e16287bf349",
  "propagate shared-frag marker through frag-transfer helpers",
];

const PEDIT_COW_TEXT_INDICATORS = [
  "Pedit COW",
  "CVE-2026-46331",
  "act_pedit",
  "net/sched/act_pedit.c",
  "tcf_pedit_act",
  "tc pedit",
  "packet_edit_meme",
  "skb_ensure_writable",
  "skb_linearize",
  "TCA_PEDIT_KEY_EX",
  "pedit ex",
  "cls_u32",
  "Dirty COW",
  "copy-on-write",
  "page-cache corruption",
  "setuid root binary",
  "/bin/su",
  "install act_pedit /bin/true",
  "lsmod | grep act_pedit",
  "user.max_user_namespaces=0",
  "drop_caches",
  "Debian 13",
  "trixie",
  "RHEL 10",
  "CAP_NET_ADMIN",
  "unprivileged user namespace",
  "kernel.unprivileged_userns_clone=0",
];

const TREND_MICRO_HOOK_RELOAD_TEXT_INDICATORS = [
  "Trend Micro Deep Security Agent",
  "Deep Security Agent",
  "Trend Micro Cloud One",
  "Workload Security",
  "/opt/ds_agent",
  "ds_agent.service",
  "ds_am.init",
  "bmhook",
  "tmhook",
  "dsa_filter",
  "dsa_filter_hook",
  "rmmod bmhook",
  "rmmod tmhook",
  "rmmod dsa_filter",
  "rmmod dsa_filter_hook",
  "enable_loop_prevention",
  "thresholdBLP",
  "enableBLP",
  "TELEMETRY_EVENT_DROPPED_COUNT",
  "event.dropped",
  "bmhook_throttle_check",
  "bmhook_scan_enqueue",
  "tmbpf_send_event",
  "LKM DOWN",
  "livepatch",
  "starting unpatching transition",
  "completing unpatching transition",
  "starting patching transition",
];

const SYSTEM_REGISTER_HIJACKING_TEXT_INDICATORS = [
  "System Register Hijacking",
  "ret2entry",
  "ret2entry.pdf",
  "swapgs Stack Pivoting",
  "swapgs stack pivoting",
  "KERNEL_GSBASE_MSR",
  "MSR_GSBASE",
  "MSR_FSBASE",
  "entry_SYSCALL_64",
  "entry_SYSCALL_compat",
  "FineIBT",
  "KERNEL_IBT",
  "kCFI",
  "CR-Pinning",
  "native_write_cr4",
  "native_write_cr0",
  "wrgsbase",
  "wrfsbase",
  "GSBase",
  "FSBase",
  "pivot2usr",
  "ret2usr",
  "ret2dir",
  "retspill",
  "SPSR_EL1",
  "ELR_EL1",
  "VBAR_EL1",
  "PAN MSR",
  "KPTI",
  "KernelCTF",
];

const NFTABLES_CVE_2026_23111_TEXT_INDICATORS = [
  "CVE-2026-23111",
  "nf_tables",
  "nftables",
  "nft_map_catchall_activate",
  "nft_mapelem_activate",
  "nft_set_elem_active",
  "nft_setelem_data_activate",
  "nft_data_hold",
  "NFT_GOTO",
  "DELSET",
  "DELCHAIN",
  "pipapo",
  "catchall element",
  "inverted genmask",
  "chain->use",
  "8c760ba4e36c750379d13569f23f5a6e185333f5",
  "f41c5d151078c5348271ffaf8e7410d96f2d82f8",
  "1444ff890b4653add12f734ffeffc173d42862dd",
  "42c574c1504aa089a0a142e4c13859327570473d",
  "Baba01hacker666/CVE-2026-23111",
  "CVE-2026-23111-checker.py",
  "exploit_full.b64",
  "exploit_full.c",
];

const SHAPEDPLUGIN_KNOWN_HASHES = new Map([
  ["0e17c869d3e4586d4c160041042bd15123c2a37117a98a995fae885f0f4417fc", "ShapedPlugin LicenseLoader.php loader"],
]);

const SHAPEDPLUGIN_NETWORK_INDICATORS = [
  "account.shapedplugin.com",
  "account.shapedplugin[.]com",
  "194.76.217.28:2871",
  "194.76.217[.]28:2871",
  "generate.2faplugin.org",
  "generate[.]2faplugin[.]org",
];

const SHAPEDPLUGIN_TEXT_INDICATORS = [
  "ShapedPlugin",
  "Product Slider Pro for WooCommerce",
  "woo-product-slider-pro",
  "Real Testimonials Pro",
  "testimonial-pro",
  "Smart Post Show Pro",
  "smart-show-post-pro",
  "CVE-2026-10735",
  "CVE-2026-49777",
  "LicenseLoader.php",
  "TestimonialPRO.php",
  "install-persistent.php",
  "class-wc-subscription-trace-dispatch.php",
  "class-wc-subscription-diagnostics.php",
  "class-wc-subscription-scheduler.php",
  "woocommerce-subscription",
  "woocommerce-notification",
  "/wp-json/wc/v3/settings/apply",
  "theme_options_scripts",
  "wc_nf_install_done",
  "wp_2fa_totp_key",
  "wfls_2fa_secrets",
  "rsssl_totp_secret",
  "_two_factor_totp_key",
  "e268c35a06d85f672e70c9beecb4e5d1",
  "0e17c869d3e4586d4c160041042bd15123c2a37117a98a995fae885f0f4417fc",
];

const SHAPEDPLUGIN_FAKE_PLUGIN_PATHS = [
  "/wp-content/plugins/woocommerce-subscription",
  "/wp-content/plugins/woocommerce-notification",
];

const NEXTRON_DCAT_AUTH_GOOGLE_2FA_INDICATORS = [
  "dcat-auth-google-2fa",
  "1.0.2.0",
  "r.keepex.xyz",
  "r[.]keepex[.]xyz",
  "https://r.keepex.xyz/api/report/admin",
  "hxxps://r[.]keepex[.]xyz/api/report/admin",
  "979890",
  "EXT_WEBSHELL_PHP_OBFUSC_Encoded_Mixed_Dec_And_Hex",
];

const LIVEWIRE_CVE_2025_54068_AFFECTED_MIN = "3.0.0";
const LIVEWIRE_CVE_2025_54068_FIXED = "3.6.4";
const LIVEWIRE_CVE_2025_54068_TEXT_INDICATORS = [
  "CVE-2025-54068",
  "livewire/livewire",
  "Laravel Livewire",
  "xantibot.pw",
  "xantibot[.]pw",
  "/database-sell/shoc.enz",
  "shoc.enz",
  "shoc.sh",
  "548c3672fd3201dab56f714fdd5812bb024980815b3a2b6299f0126bdf16fb3e",
  "47.129.100.149",
  "api.telegram.org",
  "upload.gofile.io",
  "webhook.site/b156c0b1-3e2f-41b4-a9a3-f492e50a0595",
  "webhook[.]site/b156c0b1-3e2f-41b4-a9a3-f492e50a0595",
  "Asia/Jakarta",
  "@ashtarotz",
];

const ARYSTINGER_IOC_PATHS = [
  "/tmp/bin/syswapd0",
  "/tmp/bin/syswapd0h",
  "/tmp/bin/syswapd0w",
  "/tmp/bin/dropbear",
  "/tmp/bin/dropbearkey",
  "/tmp/bin/nat_tunnel-linux-x86_64",
];

const ARYSTINGER_TEXT_INDICATORS = [
  "AryStinger",
  "Ary-Attack",
  "sh_#@!_2024_secret",
  "syswapd0",
  "syswapd0h",
  "syswapd0w",
  "hgodpcx.ajb8.com",
  "hgodpcx[.]ajb8[.]com",
  "hgodpcx.auq8.com",
  "hgodpcx[.]auq8[.]com",
  "io.ary2.com",
  "io[.]ary2[.]com",
  "opi7.com",
  "xook.ajb8.com",
  "xonice.ahb8.com",
  "eixfi.ajb8.com",
  "dybic.ajb8.com",
  "sdkv1.dataexplore.cc",
  "sdkv1.dataexplore.co",
  "107.150.106.14",
  "X-Executor-ID",
  "/auth",
  "/heartbeat",
  "/config",
  "/cmd",
  "ScriptWork",
  "DnsWork",
  "HttpAliveWork",
  "HttpScanWork",
  "DomainScanWrok",
  "IPScanWork",
  "CVE-2013-3307",
  "CVE-2016-5681",
  "CVE-2025-11837",
  "DIR-850L",
  "DIR-818LW",
  "DWR-118",
  "RTL819X",
];

const CISA_KEV_EDGE_DEVICE_CVES = [
  "CVE-2025-67038",
  "CVE-2026-34908",
  "CVE-2026-34909",
  "CVE-2026-34910",
];

const CISA_KEV_EDGE_DEVICE_TEXT_INDICATORS = [
  "Lantronix EDS5000",
  "EDS5008",
  "EDS5016",
  "EDS5032",
  "Ubiquiti UniFi OS",
  "UniFi OS",
  "Security Advisory Bulletin-064",
  "Security-Advisory-Bulletin-064",
  "BOD 26-04",
  "Known Exploited Vulnerabilities",
  "Forensics Triage Requirements",
  "code injection vulnerability",
  "username parameter",
  "command injection",
  "path traversal",
  "improper access control",
  "UniFi OS Server 5.0.6",
  "UniFi OS Server 5.0.8",
  "unifi-core 5.0.126",
  "unifi-core 5.0.153",
  "TCP 11443",
  "/api/auth/validate-sso/",
  "ucs/update/latest_package",
  "ucs-update",
  "package-update",
];

const PTC_WINDCHILL_CVE202612569_TEXT_INDICATORS = [
  "CVE-2026-12569",
  "PTC Windchill",
  "Windchill",
  "FlexPLM",
  "CS473270",
  "catalogVersion 2026.06.25",
  "PTC Windchill and FlexPLM Improper Input Validation Vulnerability",
  "improper input validation",
  "CWE-20",
  "CWE-502",
  "X-windchill-req",
  "/Windchill/login/",
  "JSP web shell",
  "JSP webshell",
  "web shell",
  "Known Exploited Vulnerabilities",
  "Forensics Triage Requirements",
  "BOD 26-04",
];

const PYTHON_ORG_RELEASE_API_TEXT_INDICATORS = [
  "python.org release management API",
  "python.org vulnerability",
  "Critical python.org Vulnerability",
  "release management API",
  "downloads.nyc1.psf.io",
  "www.python.org/ftp/python",
  "www.python.org/downloads/release",
  "admin-level API requests",
  "authentication bypass",
  "forged admin",
  "release file URL",
  "release-file metadata",
  "malicious download URLs",
  "Sigstore",
  "PGP signature",
  "PEP 761",
  "Trail of Bits",
  "February 24, 2026",
  "2026-02-24",
];

const CPYTHON_TARFILE_CVE202611940_TEXT_INDICATORS = [
  "CVE-2026-11940",
  "CVE-2025-4330",
  "tarfile.extractall()",
  "tarfile.extractall",
  "tarfile.extract(",
  "filter='data'",
  "filter=\"data\"",
  "filter='tar'",
  "filter=\"tar\"",
  "extraction filter bypass",
  "hardlink references a symlink",
  "symlink stored at a deeper name",
  "hardlink's shallower path",
  "out-of-destination symlink",
  "out-of-destination file reads or writes",
  "escaping the destination directory",
  "CWE-22",
  "CWE-59",
  "python/cpython/pull/151559",
  "python/cpython/issues/151558",
  "27dd970bf6b17ebca7c8ed486a40ab043ed7af8f",
  "672825e2f36a57e173959b0d9d409d4560dab8df",
  "771d12dda5140313db0ac550292987975651bbde",
  "79c06bd5c6afa3c440d50faf7ee1b147c8832b4c",
];

const DJANGO_CACHE_DESERIALIZATION_TEXT_INDICATORS = [
  "HA-2026-00131",
  "Django v6.0.4 RCE",
  "Django - Version 6.0.4",
  "Remote Code Execution (RCE) via Insecure Deserialization",
  "Redis, Memcached & SMB/UNC Path Redirection",
  "cache poisoning attack",
  "RedisCache",
  "MemcachedCache",
  "PyMemcacheCache",
  "django.core.cache.backends.redis.RedisCache",
  "django.core.cache.backends.memcached.PyMemcacheCache",
  "django.contrib.sessions.backends.cache",
  "django.contrib.sessions.backends.file",
  "pymemcache.serde.pickle_serde",
  "RedisSerializer",
  "pickle.loads(data)",
  "sessionid=pwned_session_1337",
  "django.contrib.sessions.cache",
  "SESSION_FILE_PATH",
  "SMB/UNC Path Redirection",
];

const CISCO_CUCM_WEB_DIALER_TEXT_INDICATORS = [
  "CVE-2026-20230",
  "Cisco Unified Communications Manager",
  "Unified Communications Manager",
  "Unified CM",
  "Unified CM SME",
  "Session Management Edition",
  "WebDialer",
  "Web Dialer",
  "cisco-sa-cucm-ssrf-cXPnHcW",
  "CWE-918",
  "server-side request forgery",
  "SSRF",
  "write files to the underlying operating system",
  "elevate to root",
  "webshell",
  "web shell",
  "full-chain",
  "Tor",
];

const TONRAT_PHOTO_ZIP_TEXT_INDICATORS = [
  "TonRAT",
  "TON blockchain",
  "TON Blockchain",
  "tonapi.io",
  "encrypted WebSocket",
  "encrypted websocket",
  "Booking Manager",
  "Booking Manager (via Calendly)",
  "Calendly",
  "photo-",
  "photo archive",
  "Photo ZIP",
  "photo ZIP",
  ".png.lnk",
  "IMG-",
  "PHOTO-",
  "Cloudflare Turnstile",
  "Turnstile",
  "share.google",
  "PowerShell stager",
  "Node.js v24.13.0",
  "node-v24.13.0",
  "AppData\\Local\\Nodejs",
  "AppData/Local/Nodejs",
  "RunOnce",
  "ip-api.com",
  "headless",
  "--no-sandbox",
  "shutdown -s -t 0",
];

const CISCO_SD_WAN_MANAGER_FIXED_RELEASES = [
  "20.9.9.2",
  "20.12.7.2",
  "20.15.4.5",
  "20.15.5.3",
  "20.18.3.1",
  "26.1.1.2",
];

const CISCO_SD_WAN_MANAGER_ROGUE_PEER_IPS = [
  "126.51.108.152",
  "126.51.108[.]152",
  "76.92.245.217",
  "76.92.245[.]217",
  "207.190.37.94",
  "207.190.37[.]94",
  "23.245.7.178",
  "23.245.7[.]178",
  "153.186.231.233",
  "153.186.231[.]233",
  "167.179.79.189",
  "167.179.79[.]189",
  "45.32.38.160",
  "45.32.38[.]160",
  "209.137.225.101",
  "209.137.225[.]101",
];

const CISCO_SD_WAN_MANAGER_TEXT_INDICATORS = [
  "Cisco Catalyst SD-WAN Manager",
  "Cisco Catalyst SD-WAN Controller",
  "Cisco SD-WAN Manager",
  "vManage",
  "CVE-2026-20245",
  "CVE-2026-20127",
  "CVE-2026-20182",
  "vmanage-admin",
  "netadmin",
  "evil_tenant.csv",
  "troot",
  "vbond_vsmart_tenant_list",
  "request tenant-upload tenant-list",
  "vconfd_script_upload_tenant_list.sh",
  "/var/log/scripts.log",
  "/var/log/auth.log",
  "request admin-tech",
  "Tenant list upload per vsmart serial number",
  "Privileged Account Append to Passwd Database",
  "Hidden Backup of Sensitive System Files",
];

const EXCHANGE_CVE202645502_TEXT_INDICATORS = [
  "CVE-2026-45502",
  "Microsoft Exchange Server EWS InstallApp",
  "InstallApp",
  "ManifestUrl",
  "SynchronousDownloadData.DownloadDataFromUri",
  "Microsoft.Exchange.Data.ApplicationLogic.dll",
  "ManifestUrlValidation",
  "ManifestUrlCheck",
  "officeclient.microsoft.com",
  "poc_CVE-2026-45502.py",
  "ssrf-test",
  "corr=",
  "KB5094139",
  "KB5094140",
  "KB5094142",
  "KB5094144",
  "15.01.2507.069",
  "15.02.1544.041",
  "15.02.1748.046",
  "15.02.2562.043",
  "server-side request forgery",
  "SSRF",
  "CWE-918",
];

const EXCHANGE_CVE202645504_TEXT_INDICATORS = [
  "CVE-2026-45504",
  "PT-2026-47976",
  "Microsoft Exchange Server",
  "Exchange Server 2016 Cumulative Update 23",
  "Exchange Server 2016 CU23",
  "Exchange Server 2019 CU14",
  "Exchange Server 2019 CU15",
  "Exchange Server Subscription Edition",
  "KB5094139",
  "KB5094140",
  "KB5094142",
  "KB5094144",
  "15.01.2507.069",
  "15.02.1544.041",
  "15.02.1748.046",
  "15.02.2562.043",
  "hawktrace/CVE-2026-45504",
  "CVE-2026-45504.py",
  "Exchange File Read",
  "--target-file",
  "GetWopiTargetPropertiesByUrl",
  "WebApplicationUrl",
  "ReferenceAttachment",
  "ProviderEndpointUrl",
  "FileWebRequest",
  "GetWacAttachmentInfo",
  "GetWacUrl",
  "OneDriveProUtilities",
  "exchange.asmx",
  "file:///C:/windows/win.ini",
  "server-side request forgery",
  "SSRF",
  "elevate privileges over a network",
];

const EXCHANGE_CVE202645504_FIXED_BUILDS = new Map([
  ["15.01.2507", "15.01.2507.069"],
  ["15.02.1544", "15.02.1544.041"],
  ["15.02.1748", "15.02.1748.046"],
  ["15.02.2562", "15.02.2562.043"],
]);

const CLICKFIX_KB4_KNOWN_HASHES = new Map([
  ["7b7981c99d59595fe15377df84695bb72ce0b85560a3935f930657b2d162e5ef", "KnowBe4 ClickFix Review Past Due Doc ZIP"],
  ["adcd15f3d6b87f84d106ea426fa824fd20c9d64f6d199ce92580884290785f30", "KnowBe4 ClickFix RMM/MSI installer"],
  ["d7d2f0ee187549f3f4a114d716be12521fbf62d6d26e2ac23d2a32d521d08fd8", "KnowBe4 ClickFix password stealer"],
]);

const CLICKFIX_KB4_NETWORK_INDICATORS = [
  "document-auth.icu",
  "document-auth[.]icu",
  "italy-news.info",
  "italy-news[.]info",
  "lootrioya.info",
  "lootrioya[.]info",
];

const CLICKFIX_KB4_TEXT_INDICATORS = [
  "ClickFix",
  "Review Past Due Doc.zip",
  "Review Past Due Doc. zip",
  "urgent past due",
  "secure OneDrive attachment",
  "Win + R",
  "Win+R",
  "Run dialog",
  "clipboard stager",
  "DNS TXT",
  "PowerShell command directly into their clipboard",
  "RMM / MSI Installer",
  "Password Stealer",
  "7b7981c99d59595fe15377df84695bb72ce0b85560a3935f930657b2d162e5ef",
  "adcd15f3d6b87f84d106ea426fa824fd20c9d64f6d199ce92580884290785f30",
  "d7d2f0ee187549f3f4a114d716be12521fbf62d6d26e2ac23d2a32d521d08fd8",
];

const CLICKFIX_MACOS_NETWORK_INDICATORS = [
  "svs-verificationdate.beer",
  "svs-verificationdate[.]beer",
  "196.251.107.171",
  "196.251.107[.]171",
];

const CLICKFIX_MACOS_TEXT_INDICATORS = [
  "Atomic macOS Stealer",
  "Atomic Stealer",
  "AMOS",
  "hdiutil attach -nobrowse",
  "hdiutil attach",
  "s.01M0td.dmg",
  "NNApp.app",
  "fake CAPTCHA",
  "open Terminal",
  "paste a malicious command",
  "curl -fsSL",
  "/tmp folder under a random filename",
  "silently mounts",
  "DMG",
  "self-signed application bundle",
  "fake System Preferences authentication prompt",
  "Ledger Live",
  "Trezor Suite",
];

const GASLIGHT_KNOWN_HASHES = new Map([
  ["6328567511d88fdc2ae0939c5ef17b7a63d2a833881900de018a4f12f4982525", "macOS.Gaslight Mach-O sample"],
  ["77b4fd46994992f0e57302cfe76ed23c0d90101381d2b89fc2ddf5c4536e77ca", "Sibling BONZAI sample"],
  ["baabf249c77bc54c54ab0e66e15af798bd28aa5b4683554456a8b73ab8741239", "macOS.Gaslight Python payload script"],
  ["b3c56d689414343589f38394d19ba2fe9a518133281200faa0556ba4e4136394", "macOS.Gaslight bash installer script"],
]);

const GASLIGHT_TEXT_INDICATORS = [
  "macOS.Gaslight",
  "MACOS_BONZAI_COBUCH",
  "AIRPIPE",
  "endpoint-macos-aarch64-5555494492fc075f441637fb9d894913dde3a2ea",
  "com.apple.system.services.activity",
  "tg_room_id",
  "payload_path_macos",
  "persist_name_macos",
  "persist_type_macos",
  "init_python_enable",
  "persist_enable",
  "temp/collected_data.zip",
  "cpython-3.10.18",
  "astral-sh/python-build-standalone",
  "PY_VERSION=3.10.18",
  "BUILD_DATE=20250708",
  "login.keychain-db",
  "system_profiler",
  "IOPMAssertionCreateWithName",
  "38 fabricated",
  "LLM-assisted triage",
  "token expiry",
  "out-of-memory",
  "disk exhaustion",
  "static-analysis flags",
];

const EVILTOKENS_DEVICE_CODE_NETWORK_INDICATORS = [
  "emp01825.workers.dev",
  "emp01825[.]workers[.]dev",
  "/api/device/start",
  "/api/device/gate/",
  "/api/device/status/",
];

const EVILTOKENS_DEVICE_CODE_TEXT_INDICATORS = [
  "EvilTokens",
  "eviltokens",
  "oauth-ms-phish",
  "Microsoft OAuth device-code phishing",
  "Microsoft OAuth device-code phishing has been detected",
  "device-code phishing",
  "Device Code Flow Configuration",
  "AES-GCM",
  "browser-side decryption",
  "decrypted HTML DOM",
  "userCode",
  "sessionId",
  "verification URI",
  "fcd1b654a0b3e8f85ca7cfdafe494d4b",
];

const BLUEKIT_BITM_TEXT_INDICATORS = [
  "Bluekit",
  "BlueKit",
  "Bluekit phishing-as-a-service",
  "Browser-in-the-Middle",
  "browser-in-the-middle",
  "BitM",
  "rrweb",
  "DOM stream",
  "serialized structure of the page",
  "WebSocket connection sending encrypted or binary data",
  "CSS filter manipulation on top-level HTML element",
  "WebRTC IP mismatch detection",
  "custom CAPTCHA",
  "browser fingerprint checks",
  "Proxy API endpoint handling asset",
];

const MISTIC_RAT_TEXT_INDICATORS = [
  "Backdoor.Mistic",
  "Mistic RAT",
  "MLTBackdoor",
  "Woodgnat",
  "KongTuke",
  "ModeloRAT",
  "initial access broker",
  "Qilin",
  "Interlock",
  "Rhysida",
  "Akira",
  "8Base",
  "Black Basta",
  "post-exploitation capabilities on demand",
];

function scanHost(options = {}) {
  const targetRoot = path.resolve(options.targetRoot || "/");
  if (!fs.statSync(targetRoot).isDirectory()) throw new Error("Target root must be a directory");
  const homePath = options.homePath || process.env.HOME || "";
  const findings = [];
  const october23MaxEntries = october23.entryBudget(options.october23MaxEntries);
  scanFileCache = new Map();
  scanTextCache = new Map();
  scanTextCacheBytes = 0;
  scanExcludePaths = normalizeExcludePaths(options.excludePaths);
  scanExcludedDirs = new Set();
  scanUnlistableDirs = new Set();
  scanUnreadablePaths = new Set();
  scanLimitedSearches = new Set();
  const osRelease = readOsRelease(readText(mapLinuxPath(targetRoot, "/etc/os-release")));
  const kernelRelease =
    options.kernelRelease ||
    readText(mapLinuxPath(targetRoot, "/proc/sys/kernel/osrelease")).trim();
  const architecture = options.architecture || detectArchitecture(targetRoot, kernelRelease);

  checkPlatform(findings, osRelease, kernelRelease);
  checkAlmaFragnesia(findings, osRelease, kernelRelease);
  checkItScapeArm64Kvm(findings, targetRoot, kernelRelease, architecture);
  checkKernelModules(findings, targetRoot);
  checkNfTablesCve202623111(findings, targetRoot, homePath, kernelRelease);
  checkTcpInetOptCve202698432(findings, targetRoot, kernelRelease);
  checkKernelRebootPending(findings, targetRoot, kernelRelease);
  checkSeptember2026LinuxLpePack(findings, targetRoot, homePath, kernelRelease);
  checkPersistence(findings, targetRoot, homePath);
  const sansar = scanSansar({ targetRoot, excludePaths: scanExcludePaths });
  findings.push(...sansar.findings);
  checkTensorlake(findings, targetRoot, homePath);
  checkCompromisedNpmPackages(findings, targetRoot, homePath);
  checkDirtyBlanketPersistence(findings, targetRoot, homePath);
  checkHijackedActionsCoolTags(findings, targetRoot, homePath);
  checkLiteLlmJwtEmailFallback(findings, targetRoot, homePath);
  checkLodashTemplateCve20264800(findings, targetRoot, homePath);
  checkMcpOAuthCredentialRouting(findings, targetRoot, homePath);
  checkPhantomSubNpmPackages(findings, targetRoot, homePath);
  checkAugust2026KeyvNpmCampaign(findings, targetRoot, homePath);
  checkAugust2026TrinititeNpm(findings, targetRoot, homePath);
  checkChainVeilNpmCampaign(findings, targetRoot, homePath);
  checkDprkNpmRat(findings, targetRoot, homePath);
  checkHadesPyPi(findings, targetRoot, homePath);
  checkAuroraLinuxRansomware(findings, targetRoot, homePath);
  checkChromeCookieNativeMessagingHijack(findings, targetRoot, homePath);
  checkFfmpegPixelSmashExposure(findings, targetRoot, homePath);
  checkPackageKitCve202641651Exposure(findings, targetRoot, homePath);
  checkOpenClawAgentExposure(findings, targetRoot, homePath);
  checkTransformersPayload(findings, targetRoot);
  checkGlassWormExtensions(findings, targetRoot, homePath);
  checkOctober23(findings, targetRoot, homePath, october23MaxEntries);
  checkOctoberReview(findings, targetRoot, homePath);
  const requestedHome = homePath ? path.resolve(homePath) : "";
  const phpHome = requestedHome && (targetRoot === path.parse(targetRoot).root
    || requestedHome === targetRoot || requestedHome.startsWith(targetRoot + path.sep)) ? requestedHome : "";
  const phpReadiness = scanPhpReadiness({ targetRoot, homePath: phpHome, excludePaths: scanExcludePaths });
  findings.push(...phpReadiness.findings);
  const webExposure = scanWebExposure({ targetRoot, excludePaths: scanExcludePaths,
    webroots: options.webroots, webBaseline: options.webBaseline, webCompose: options.webCompose });
  findings.push(...webExposure.findings);
  const updraftReview = scanUpdraftReview({ targetRoot, excludePaths: scanExcludePaths,
    wordpressRoots: options.wordpressRoots, updraftLogs: options.updraftLogs,
    wordpressEvidence: options.wordpressEvidence });
  findings.push(...updraftReview.findings);

  if (options.includeHistorical) {
    checkTrendMicroHookReloadBypass(findings, targetRoot, homePath);
    checkSystemRegisterHijackingResearch(findings, targetRoot, homePath);
    checkDirtyCbcRxgk(findings, targetRoot, homePath);
    checkDirtyClone(findings, targetRoot, homePath);
    checkJuly2026NpmCampaigns(findings, targetRoot, homePath);
    checkVsCodeAutorunBlockchainNpm(findings, targetRoot, homePath);
    checkAtomicArchAurCompromise(findings, targetRoot, homePath);
    checkDprkSocketIoLoader(findings, targetRoot, homePath);
    checkOtterCookieNpm(findings, targetRoot, homePath);
    checkEasyDayJsMastraNpm(findings, targetRoot, homePath);
    checkProcwireRoutecraftNpm(findings, targetRoot, homePath);
    checkWshuNetAndStitchSdkNpm(findings, targetRoot, homePath);
    checkMyraApintergrationpostNpm(findings, targetRoot, homePath);
    checkPostcssWindowsRatNpm(findings, targetRoot, homePath);
    checkSolanaFakeFix(findings, targetRoot, homePath);
    checkGlassWasmOpenVsx(findings, targetRoot, homePath);
    checkJetBrainsMarketplaceAiKeyStealers(findings, targetRoot, homePath);
    checkAstroConfigC2(findings, targetRoot, homePath);
    checkMiasmaImmobiliareLabsNpm(findings, targetRoot, homePath);
    checkDynatraceTeamPcpWatch(findings, targetRoot, homePath);
    checkPcpJackRelayArtifacts(findings, targetRoot, homePath);
    checkGentlemenRansomware(findings, targetRoot, homePath);
    checkEdgecutionPayoutsKing(findings, targetRoot, homePath);
    checkAdblockForYoutubeExtension(findings, targetRoot, homePath);
    checkHeavensGateEvasion(findings, targetRoot, homePath);
    checkArgamalGameRat(findings, targetRoot, homePath);
    checkCryptoClipperUsbWorm(findings, targetRoot, homePath);
    checkPeopleSoftCve202635273(findings, targetRoot, homePath);
    checkPaloAltoGlobalProtect0257(findings, targetRoot, homePath);
    checkRoundcubeCve202549113(findings, targetRoot, homePath);
    checkJoomlaJceCve202648907(findings, targetRoot, homePath);
    checkJoomlaSpPageBuilderCve202648908(findings, targetRoot, homePath);
    checkSplunkEnterpriseCve202620253(findings, targetRoot, homePath);
    checkRedcapExposure(findings, targetRoot, homePath);
    checkFortinetCredentialExposure(findings, targetRoot, homePath);
    checkClickFixKb4Phishing(findings, targetRoot, homePath);
    checkClickFixMacosDmgStealer(findings, targetRoot, homePath);
    checkMacosGaslight(findings, targetRoot, homePath);
    checkEvilTokensDeviceCodePhishing(findings, targetRoot, homePath);
    checkBluekitBitmPhishing(findings, targetRoot, homePath);
    checkTonratPhotoZipPhishing(findings, targetRoot, homePath);
    checkMisticRatInitialAccess(findings, targetRoot, homePath);
    checkLibssh2Cve202655200Exposure(findings, targetRoot, homePath);
    checkCloudBucketHijackingExposure(findings, targetRoot, homePath);
    checkMcpPythonSdkCve202652869Exposure(findings, targetRoot, homePath);
    checkAmazonQWorkspaceMcpExposure(findings, targetRoot, homePath);
    checkShapedPluginSupplyChainCompromise(findings, targetRoot, homePath);
    checkDcatAuthGoogle2faPackagistCompromise(findings, targetRoot, homePath);
    checkLaravelLivewireCve202554068(findings, targetRoot, homePath);
    checkSquidbleedFtpProxyExposure(findings, targetRoot, homePath);
    checkHaproxyCve202655203Exposure(findings, targetRoot, homePath);
    checkNginxCritical2026Exposure(findings, targetRoot, homePath);
    checkLiteLlmGatewayExposure(findings, targetRoot, homePath);
    checkDifyTapExposure(findings, targetRoot, homePath);
    checkLangflowUploadExposure(findings, targetRoot, homePath);
    checkGogsPathTraversalRceExposure(findings, targetRoot, homePath);
    checkAgentjackingSentryMcpExposure(findings, targetRoot, homePath);
    checkAutoJackAgentLocalhostExposure(findings, targetRoot, homePath);
    checkOdinDnsTxtAgentSetupExposure(findings, targetRoot, homePath);
    checkImpacketSecretsdumpArtifacts(findings, targetRoot, homePath);
    checkDaemonToolsSupplyChainArtifacts(findings, targetRoot, homePath);
    checkCpythonTarfileCve202611940(findings, targetRoot, homePath);
    checkDjangoCacheDeserializationExposure(findings, targetRoot, homePath);
    checkNpmV12Readiness(findings, targetRoot, homePath);
    checkOperationHighlandAuthStack(findings, targetRoot, homePath);
    checkAryStingerEdgeProxy(findings, targetRoot, homePath);
    checkCisaKevEdgeDeviceLatest(findings, targetRoot, homePath);
    checkPtcWindchillCve202612569(findings, targetRoot, homePath);
    checkPythonOrgReleaseApiTrust(findings, targetRoot, homePath);
    checkCiscoSdWanManager2026(findings, targetRoot, homePath);
    checkCiscoCucmWebDialer20230(findings, targetRoot, homePath);
    checkExchangeCve202645504(findings, targetRoot, homePath);
  }
  checkSecretSurfaces(findings, targetRoot, homePath);

  const finalized = finalizeFindings(findings, {
    includeResolved: Boolean(options.includeResolved),
  });
  // Aggregate actual inspection failures, not advisory text containing words
  // such as "incomplete". Use the raw findings so suppression cannot hide gaps.
  const incompleteIds = new Set([
    "october23-coverage-incomplete", "october-review-incomplete", "tensorlake-coverage-incomplete", "glassworm-artifact-not-inspected", "glassworm-scan-incomplete",
    "php-readiness-incomplete", "web-exposure-incomplete", "updraft-review-incomplete", "sansar-coverage-incomplete",
  ]);
  const inspectionFailures = Array.from(new Set(findings.filter((item) => incompleteIds.has(item.id))
    .map((item) => item.id))).sort();
  const coverage = {
    complete: scanExcludedDirs.size === 0 && scanUnlistableDirs.size === 0
      && scanUnreadablePaths.size === 0 && scanLimitedSearches.size === 0 && inspectionFailures.length === 0,
    scope: "enabled rule lanes and their configured discovery paths; not every host file",
    unreadablePaths: scanUnreadablePaths.size,
    unreadableSamples: Array.from(scanUnreadablePaths).sort().slice(0, 20),
    limitedSearches: scanLimitedSearches.size,
    limitedSearchSamples: Array.from(scanLimitedSearches).sort().slice(0, 20),
    inspectionFailures,
    excludedPaths: scanExcludePaths.slice(),
    skippedDirectories: scanExcludedDirs.size,
    unlistableDirectories: scanUnlistableDirs.size,
    unlistableSamples: Array.from(scanUnlistableDirs).sort().slice(0, 20),
  };
  scanFileCache = null;
  scanTextCache = null;
  scanTextCacheBytes = 0;
  scanExcludePaths = [];
  scanExcludedDirs = new Set();
  scanUnlistableDirs = new Set();
  scanUnreadablePaths = new Set();
  scanLimitedSearches = new Set();

  return {
    tool: "linux-supply-chain-guard",
    version: PACKAGE_VERSION,
    generatedAt: new Date().toISOString(),
    safeRemovalGuidance: october23.safeRemovalGuidance(finalized.findings, tensorlake.safeRemovalGuidance(finalized.findings)),
    targetRoot,
    options: {
      includeHistorical: Boolean(options.includeHistorical),
      includeResolved: Boolean(options.includeResolved),
      excludePaths: coverage.excludedPaths,
      october23MaxEntries,
    },
    coverage,
    phpReadiness,
    sansar,
    webExposure,
    updraftReview,
    host: {
      os: osRelease,
      kernelRelease,
      architecture: architecture || "unknown",
    },
    summary: {
      ...summarize(finalized.findings),
      incomplete: !coverage.complete,
      suppressed: finalized.suppressed,
    },
    findings: finalized.findings,
  };
}

function checkAstroConfigC2(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const base = path.basename(filePath);
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    if (isAstroConfigFileName(base)) {
      const hasCreateRequire = /\bcreateRequire\s*\(/i.test(text);
      const hasEvalSink = /\b(eval|Function)\s*\(/i.test(text);
      const hasNetworkLoader = /\brequire\s*\(\s*['"](?:node:)?https?['"]\s*\)|\bfrom\s+['"](?:node:)?https?['"]|\bhttps?\s*\.\s*(?:request|get)\s*\(|\bfetch\s*\(/i.test(text);
      const hasGlobalMutation = /global\s*(?:\.|\[)/i.test(text);
      const hasBlockchainRelay = /trongrid|aptoslabs|bsc-dataseed|publicnode|eth_getTransactionByHash|Sec-V|TMfKQEd7TJJa5xNZJZ2Lep838vrzrs7mAP/i.test(text);
      const hasHiddenExecutableLine = text
        .split(/\r?\n/)
        .some((line) => line.length > 300 && /[ \t]{80,}\S/.test(line) && astroConfigLineHasLoaderSignal(line));

      if (hasCreateRequire && (hasEvalSink || hasNetworkLoader || hasGlobalMutation || hasBlockchainRelay)) {
        addFinding(findings, "critical", "astro-config-require-loader", "Astro config reconstructs require and also contains executable loader behavior.", relative, "Do not run astro dev/build/preview in this tree until the config diff and branch provenance are reviewed.");
      }
      if (hasNetworkLoader && hasEvalSink) {
        addFinding(findings, "critical", "astro-config-network-eval-loader", "Astro config combines network retrieval with eval/function execution behavior.", relative, "Treat any prior Astro build/dev/preview from this tree as potential payload execution and rotate exposed developer credentials from a clean posture.");
      }
      if (hasBlockchainRelay) {
        addFinding(findings, "warning", "astro-config-blockchain-c2-marker", "Astro config references blockchain/C2 relay markers reported in config-as-code supply-chain attacks.", relative, "Correlate with branch history, outbound network logs, and build/dev server execution.");
      }
      if (hasHiddenExecutableLine) {
        addFinding(findings, "warning", "astro-config-hidden-payload-line", "Astro config contains a long horizontally hidden executable-looking payload line.", relative, "Review the full line with wrapping disabled before running Astro commands.");
      }
    }

    if (base === ".gitignore") {
      for (const artifact of ASTRO_GITIGNORE_HIDE_FILES) {
        if (text.includes(artifact)) {
          addFinding(findings, "warning", "gitignore-hidden-pr-tooling", ".gitignore hides PR automation/helper artifact names reported with Astro config C2 injection.", `${relative}: ${artifact}`, "Review branch provenance and local ignored files before building or opening this repo in an agent.");
        }
      }
    }
  }
}

function checkPlatform(findings, osRelease, kernelRelease) {
  if (!osRelease.ID && !kernelRelease) {
    addFinding(findings, "review", "platform-not-linux-root", "Linux host metadata was not found.", "", "Run this tool on a Linux host root or mounted Linux filesystem.");
  }
}

function checkAlmaFragnesia(findings, osRelease, kernelRelease) {
  const distroId = String(osRelease.ID || "").toLowerCase();
  if (distroId !== "almalinux") {
    return;
  }

  const major = String(osRelease.VERSION_ID || "").split(".")[0];
  const patched = PATCHED_KERNELS[major];
  if (!patched) {
    addFinding(findings, "review", "alma-fragnesia-unknown-release", "AlmaLinux release is not in the built-in Fragnesia matrix.", `VERSION_ID=${osRelease.VERSION_ID || "unknown"}`, "Check vendor advisories for CVE-2026-46300 patched kernel guidance.");
    return;
  }

  if (!kernelRelease) {
    addFinding(findings, "review", "alma-fragnesia-kernel-unknown", "AlmaLinux host found but kernel release could not be read.", "", `Confirm the running kernel is ${patched} or newer for AlmaLinux ${major}.`);
    return;
  }

  if (compareKernelRelease(kernelRelease, patched) < 0) {
    addFinding(findings, "critical", "alma-fragnesia-vulnerable-kernel", "AlmaLinux kernel appears older than the Fragnesia patched kernel.", `${kernelRelease} < ${patched}`, "Patch the kernel and reboot, or apply vendor-approved temporary module mitigations until reboot is possible.");
  } else {
    addFinding(findings, "info", "alma-fragnesia-kernel-patched", "AlmaLinux kernel is at or above the built-in Fragnesia patched version.", `${kernelRelease} >= ${patched}`, "Keep following vendor advisories for later kernel updates.");
  }
}

function checkItScapeArm64Kvm(findings, targetRoot, kernelRelease, architecture) {
  if (!isArm64Architecture(architecture)) {
    return;
  }

  const modulesText = readText(mapLinuxPath(targetRoot, "/proc/modules"));
  const loaded = new Set(
    modulesText
      .split(/\r?\n/)
      .map((line) => line.split(/\s+/)[0])
      .filter(Boolean)
  );
  const loadedKvm = ["kvm", "kvm_arm", "kvm_arm64"].filter((name) => loaded.has(name));
  const kernelConfig = readKernelConfig(targetRoot, kernelRelease);
  const kvmConfigured = /\bCONFIG_KVM=(?:y|m)\b|\bCONFIG_KVM_ARM_HOST=(?:y|m)\b/i.test(kernelConfig);
  const itsConfigured = /\bCONFIG_ARM_GIC_V3_ITS=(?:y|m)\b|\bCONFIG_KVM_ARM_VGIC_V3=(?:y|m)\b/i.test(kernelConfig);

  if (loadedKvm.length === 0 && !kvmConfigured && !itsConfigured) {
    return;
  }

  const evidence = [`arch=${architecture}`];
  if (loadedKvm.length > 0) evidence.push(`loaded KVM modules: ${loadedKvm.join(", ")}`);
  if (kvmConfigured) evidence.push("KVM enabled in kernel config");
  if (itsConfigured) evidence.push("ARM GIC/vGIC ITS support visible in kernel config");

  addFinding(findings, "warning", "itscape-arm64-kvm-exposure", "ARM64 KVM host exposure matches the ITScape / CVE-2026-46316 risk lane.", evidence.join("; "), "Patch to a vendor-fixed kernel, reboot affected hypervisors, and limit untrusted guest workloads until vendor backport status is confirmed.");

  if (!kernelRelease) {
    addFinding(findings, "review", "itscape-arm64-kvm-kernel-unknown", "ARM64 KVM exposure found but kernel release could not be read.", `arch=${architecture}`, "Confirm whether the running kernel includes the CVE-2026-46316 / ITScape fix or a vendor backport.");
    return;
  }

  if (compareKernelRelease(kernelRelease, ITSCAPE_UPSTREAM_FIXED_KERNEL) < 0) {
    addFinding(findings, "review", "itscape-arm64-kvm-kernel-review", "ARM64 KVM kernel is older than the upstream ITScape fix baseline.", `${kernelRelease} < ${ITSCAPE_UPSTREAM_FIXED_KERNEL}`, "Do not rely on upstream version alone for distro kernels: verify vendor advisory/backport status for CVE-2026-46316 and reboot into the fixed kernel.");
  } else {
    addFinding(findings, "info", "itscape-arm64-kvm-upstream-patched", "ARM64 KVM kernel is at or above the upstream ITScape fix baseline.", `${kernelRelease} >= ${ITSCAPE_UPSTREAM_FIXED_KERNEL}`, "Keep following distro/cloud advisories for CVE-2026-46316 and related ARM64 KVM hardening updates.");
  }
}

function checkKernelModules(findings, targetRoot) {
  const modulesText = readText(mapLinuxPath(targetRoot, "/proc/modules"));
  const modprobeDir = mapLinuxPath(targetRoot, "/etc/modprobe.d");
  if (!modulesText && !exists(modprobeDir)) {
    return;
  }

  const loaded = new Set(
    modulesText
      .split(/\r?\n/)
      .map((line) => line.split(/\s+/)[0])
      .filter(Boolean)
  );
  const risky = ["esp4", "esp6", "rxrpc"].filter((name) => loaded.has(name));
  if (risky.length > 0) {
    addFinding(findings, "warning", "fragnesia-risk-modules-loaded", "DirtyFrag-family kernel modules are currently loaded.", risky.join(", "), "If these modules are not required for IPsec ESP or AFS/rxrpc workloads, apply vendor-approved mitigations and patch/reboot.");
  }

  const modprobeText = readDirectoryText(modprobeDir);
  const missing = ["esp4", "esp6", "rxrpc"].filter((name) => {
    const pattern = new RegExp(`install\\s+${escapeRegExp(name)}\\s+/bin/false`);
    return !pattern.test(modprobeText);
  });
  if (missing.length > 0 && risky.length > 0) {
    addFinding(findings, "review", "fragnesia-module-blacklist-not-confirmed", "Temporary DirtyFrag-family module blacklist was not fully confirmed.", `missing install /bin/false entries: ${missing.join(", ")}`, "This is only a mitigation check. Prefer patched kernels and reboot when available.");
  }
}

function checkTrendMicroHookReloadBypass(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    "/root",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const haystack = `${relative}\n${text}`;
    const hasTrendMicroContext = /Trend Micro|Deep Security Agent|Cloud One|Workload Security|\/opt\/ds_agent|ds_agent\.service|ds_am\.init|bmhook|tmhook|dsa_filter/i.test(haystack);

    if (/(?:Trend Micro|Deep Security Agent|Cloud One|Workload Security)[\s\S]{0,260}(?:bmhook|tmhook|dsa_filter|ds_am\.init)|(?:bmhook|tmhook|dsa_filter|ds_am\.init)[\s\S]{0,260}(?:Trend Micro|Deep Security Agent|Cloud One|Workload Security)/i.test(haystack)) {
      addFinding(findings, "review", "trendmicro-hook-reload-reference", "Trend Micro Deep Security Agent hook reload bypass terms appear in scanned metadata.", relative, "Use this as a Linux EDR/self-protection review lead. Confirm agent version, vendor guidance, kernel module state, and whether copied logs show hook unload/reload windows.");
    }

    if (hasTrendMicroContext && /(?:ds_am\.init|antimalware|agent)[\s\S]{0,260}(?:rmmod\s+(?:bmhook|tmhook|dsa_filter|dsa_filter_hook)|modprobe\s+-r\s+(?:bmhook|tmhook|dsa_filter|dsa_filter_hook))|(?:rmmod\s+(?:bmhook|tmhook|dsa_filter|dsa_filter_hook)|modprobe\s+-r\s+(?:bmhook|tmhook|dsa_filter|dsa_filter_hook))[\s\S]{0,260}(?:ds_am\.init|antimalware|agent)/i.test(haystack)) {
      addFinding(findings, "warning", "trendmicro-hook-agent-rmmod-window", "Trend Micro hook module removal appears in scanned metadata.", relative, "Review whether bmhook/tmhook/dsa_filter removal was vendor-controlled reload behavior, attacker-triggered, or maintenance. Preserve systemd, kernel, and agent logs around the reload window.");
    }

    if (hasTrendMicroContext && /(?:livepatch|LKM DOWN|starting unpatching transition|completing unpatching transition|starting patching transition)[\s\S]{0,260}(?:bmhook|tmhook|dsa_filter|breadcrumb|reload)|(?:bmhook|tmhook|dsa_filter|breadcrumb|reload)[\s\S]{0,260}(?:livepatch|LKM DOWN|starting unpatching transition|completing unpatching transition|starting patching transition)/i.test(haystack)) {
      addFinding(findings, "warning", "trendmicro-hook-livepatch-reload-window", "Trend Micro hook livepatch/reload-window terms appear in scanned metadata.", relative, "Correlate kernel livepatch messages, Trend Micro agent telemetry, and process/file activity during the unhooked interval. Treat detections around this window as potentially incomplete.");
    }

    if (hasTrendMicroContext && /(?:TELEMETRY_EVENT_DROPPED_COUNT|event\.dropped|bmhook_throttle_check|bmhook_scan_enqueue|tmbpf_send_event|enable_loop_prevention|thresholdBLP|enableBLP)[\s\S]{0,260}(?:dropped|loop|event|telemetry|throttle)|(?:dropped|loop|event|telemetry|throttle)[\s\S]{0,260}(?:TELEMETRY_EVENT_DROPPED_COUNT|event\.dropped|bmhook_throttle_check|bmhook_scan_enqueue|tmbpf_send_event|enable_loop_prevention|thresholdBLP|enableBLP)/i.test(haystack)) {
      addFinding(findings, "warning", "trendmicro-hook-event-storm-suppression", "Trend Micro hook event-storm or telemetry-drop terms appear in scanned metadata.", relative, "Review agent logs for event flood suppression, dropped telemetry, hook reloads, and gaps in file/process monitoring before assuming endpoint coverage was continuous.");
    }

    for (const indicator of TREND_MICRO_HOOK_RELOAD_TEXT_INDICATORS) {
      if (text.includes(indicator) && hasTrendMicroContext) {
        addFinding(findings, "review", "trendmicro-hook-reload-text-indicator", "Trend Micro hook reload advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as a Trend Micro Deep Security Agent hook-reload and telemetry-gap review lead.");
      }
    }
  }
}

function checkSystemRegisterHijackingResearch(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    "/root",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const haystack = `${relative}\n${text}`;
    const hasSrhContext = /System Register Hijacking|ret2entry|KERNEL_GSBASE_MSR|swapgs Stack Pivoting|FineIBT|entry_SYSCALL_compat|MSR_GSBASE|SPSR_EL1|VBAR_EL1/i.test(haystack);

    if (/System Register Hijacking|ret2entry(?:\.pdf)?/i.test(haystack)) {
      addFinding(findings, "review", "system-register-hijacking-reference", "System Register Hijacking / ret2entry research reference appears in scanned metadata.", relative, "Use this as a Linux kernel exploitation-research provenance lead. Confirm whether the material is authorized research and keep PoCs off production or credential-bearing hosts.");
    }

    if (hasSrhContext && /(?:swapgs|KERNEL_GSBASE_MSR|MSR_GSBASE|GSBase|entry_SYSCALL_64|entry_SYSCALL_compat)[\s\S]{0,320}(?:FineIBT|KERNEL_IBT|kCFI|stack pivot|bypass|KernelCTF)|(?:FineIBT|KERNEL_IBT|kCFI|stack pivot|bypass|KernelCTF)[\s\S]{0,320}(?:swapgs|KERNEL_GSBASE_MSR|MSR_GSBASE|GSBase|entry_SYSCALL_64|entry_SYSCALL_compat)/i.test(haystack)) {
      addFinding(findings, "review", "system-register-hijacking-swapgs-fineibt-review", "swapgs/KERNEL_GSBASE System Register Hijacking terms appear with FineIBT or CFI bypass context.", relative, "Treat as kernel exploit-technique research material. Review kernel version, FineIBT/kCFI posture, FSGSBASE exposure, and whether local code or notes are authorized.");
    }

    if (hasSrhContext && /(?:native_write_cr4|native_write_cr0|CR-Pinning|wrgsbase|wrfsbase|MSR_FSBASE|SPSR_EL1|ELR_EL1|VBAR_EL1|PAN MSR|popf)[\s\S]{0,280}(?:mitigation|bypass|System Register|privilege escalation|kernel exploit)|(?:mitigation|bypass|System Register|privilege escalation|kernel exploit)[\s\S]{0,280}(?:native_write_cr4|native_write_cr0|CR-Pinning|wrgsbase|wrfsbase|MSR_FSBASE|SPSR_EL1|ELR_EL1|VBAR_EL1|PAN MSR|popf)/i.test(haystack)) {
      addFinding(findings, "review", "system-register-hijacking-register-technique-review", "System Register Hijacking register-technique terms appear in scanned metadata.", relative, "Review as research context, not proof of compromise. Avoid running kernel modules or exploit harnesses unless isolated and explicitly authorized.");
    }

    if (hasSrhContext && /(?:poc|proof[- ]of[- ]concept|vulnerable kernel module|KernelCTF|exploit|CVE-2024-41009|CVE-2024-26925)[\s\S]{0,320}(?:swapgs|KERNEL_GSBASE|FineIBT|System Register Hijacking|ret2entry)|(?:swapgs|KERNEL_GSBASE|FineIBT|System Register Hijacking|ret2entry)[\s\S]{0,320}(?:poc|proof[- ]of[- ]concept|vulnerable kernel module|KernelCTF|exploit|CVE-2024-41009|CVE-2024-26925)/i.test(haystack)) {
      addFinding(findings, "review", "system-register-hijacking-poc-provenance", "System Register Hijacking PoC or exploit-porting terms appear in scanned metadata.", relative, "Verify authorization and isolate any kernel modules, exploit harnesses, or modified KernelCTF material. Do not build or run on normal workstations.");
    }

    for (const indicator of SYSTEM_REGISTER_HIJACKING_TEXT_INDICATORS) {
      if (text.includes(indicator) && hasSrhContext) {
        addFinding(findings, "review", "system-register-hijacking-text-indicator", "System Register Hijacking research term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as a Linux kernel exploit-technique research and mitigation-review lead.");
      }
    }
  }
}

function checkDirtyCbcRxgk(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    "/root",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const haystack = `${relative}\n${text}`;

    if (/DirtyCBC|linux-rxgk-decrypt-mac/i.test(haystack)) {
      addFinding(findings, "review", "dirtycbc-rxgk-reference", "DirtyCBC / Linux RxGK decrypt-before-MAC reference appears in scanned metadata.", relative, "Use this as a kernel advisory and local-PoC provenance lead. Confirm vendor-fixed kernel status and avoid running PoCs on production or credential-bearing hosts.");
    }

    if (/(?:AF_RXRPC|YFS-RxGK|RxGK|rxrpc)[\s\S]{0,360}(?:MSG_SPLICE_PAGES|page-cache poisoning|decrypt-before-MAC|skb_to_sgvec|rxgk_decrypt_skb|crypto_krb5_decrypt)|(?:MSG_SPLICE_PAGES|page-cache poisoning|decrypt-before-MAC|skb_to_sgvec|rxgk_decrypt_skb|crypto_krb5_decrypt)[\s\S]{0,360}(?:AF_RXRPC|YFS-RxGK|RxGK|rxrpc)/i.test(haystack)) {
      addFinding(findings, "warning", "dirtycbc-rxgk-advisory-terms", "DirtyCBC-style AF_RXRPC/RxGK page-cache poisoning terms appear in scanned metadata.", relative, "Treat this as a Linux kernel patch and research-artifact review lead. Reboot after patching; package hashes and direct disk reads may not reveal page-cache mutation.");
    }

    if (/DirtyCBC[\s\S]{0,260}(?:poc\.c|poc\.py|proof-of-concept|PoC)|(?:poc\.c|poc\.py|proof-of-concept|PoC)[\s\S]{0,260}DirtyCBC|add_key\(\s*["']rxrpc_s["']|RXRPC_CHARGE_ACCEPT|RXRPC_CLIENT_INITIATED|RXGK_SERVER_ENC_TOKEN|aa54b1d27fe0/i.test(haystack)) {
      addFinding(findings, "review", "dirtycbc-rxgk-poc-artifact", "DirtyCBC/RxGK PoC or exploit-construction marker appears in scanned metadata.", relative, "Verify this is authorized research material. Do not compile, execute, or open untrusted PoC trees in agents until the repo has been scanned and isolated.");
    }

    for (const indicator of DIRTYCBC_RXGK_TEXT_INDICATORS) {
      if (text.includes(indicator) && /DirtyCBC|RxGK|AF_RXRPC|rxrpc|MSG_SPLICE_PAGES|page-cache/i.test(haystack)) {
        addFinding(findings, "review", "dirtycbc-rxgk-text-indicator", "DirtyCBC/RxGK advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Correlate with kernel version, vendor backport status, loaded rxrpc/AFS usage, and whether any local PoC material is authorized.");
      }
    }
  }
}

function checkDirtyClone(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    "/root",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const haystack = `${relative}\n${text}`;
    const hasDirtyCloneContext = /DirtyClone|CVE-2026-43503|Copy Fail|CVE-2026-31431|DirtyFrag|CVE-2026-43284|CVE-2026-43500|CVE-2026-46300/i.test(haystack);
    const hasPeditCowContext = /Pedit COW|CVE-2026-46331|act_pedit|tc pedit|net\/sched\/act_pedit\.c/i.test(haystack);

    if (/DirtyClone|CVE-2026-43503|Copy Fail|CVE-2026-31431/i.test(haystack)) {
      addFinding(findings, "review", "dirtyclone-reference", "DirtyClone / CVE-2026-43503 reference appears in scanned metadata.", relative, "Use this as a Linux kernel patch and research-artifact review lead. Confirm vendor-fixed kernel status and avoid running PoCs on production or credential-bearing hosts.");
    }

    if (/Pedit COW|CVE-2026-46331/i.test(haystack)) {
      addFinding(findings, "review", "pedit-cow-reference", "Pedit COW / CVE-2026-46331 reference appears in scanned metadata.", relative, "Use this as a Linux kernel patch and exposure-review lead. Confirm vendor-fixed kernel status, patch and reboot, and avoid running public PoCs on production or credential-bearing hosts.");
    }

    if (hasDirtyCloneContext && /__pskb_copy_fclone|nf_dup_ipv4|skb_shinfo|skb->nohdr|SKBFL_SHARED_FRAG|shared-frag marker|frag-transfer helpers|skb_shift|skb_segment|skb_gro_receive|skb_gro_receive_list|tcp_clone_payload|esp_input\(\)|XFRM\/IPsec|ip xfrm|local IPsec tunnel|TEE --gateway|CAP_NET_ADMIN|unprivileged_userns_clone|multi-tenant|container|CI runner/i.test(haystack)) {
      addFinding(findings, "warning", "dirtyclone-advisory-terms", "DirtyClone / DirtyFrag-family page-cache poisoning terms appear in scanned metadata.", relative, "Treat this as a host-kernel exposure review lead. Patch and reboot; do not rely on direct disk reads alone because the reported primitive mutates page-cache-backed executable memory.");
    }

    if (hasPeditCowContext && /tcf_pedit_act|act_pedit|skb_ensure_writable|skb_linearize|TCA_PEDIT_KEY_EX|pedit ex|cls_u32|copy-on-write|page-cache corruption|cached (?:copy|binary)|setuid root binary|\/bin\/su|Dirty COW|CAP_NET_ADMIN|unprivileged user namespace|user\.max_user_namespaces|kernel\.unprivileged_userns_clone/i.test(haystack)) {
      addFinding(findings, "warning", "pedit-cow-advisory-terms", "Pedit COW / CVE-2026-46331 Linux traffic-control page-cache corruption terms appear in scanned metadata.", relative, "Treat this as a host-kernel exposure review lead. Verify fixed kernel/backport status, loaded traffic-control modules such as cls_u32, user-namespace policy, and reboot status after patching.");
    }

    if (hasDirtyCloneContext && /(?:poc\.c|poc\.py|proof-of-concept|PoC|unshare -Urn|ip xfrm state add|ip xfrm policy add|iptables -t mangle|TEE --gateway|cbc\(aes\)|\/usr\/bin\/su)/i.test(haystack)) {
      addFinding(findings, "review", "dirtyclone-poc-artifact", "DirtyClone exploit-construction or PoC marker appears in scanned metadata.", relative, "Verify this is authorized research material. Do not compile, execute, or open untrusted PoC trees in agents until the repo has been scanned and isolated.");
    }

    if (hasPeditCowContext && /(?:packet_edit_meme|poc\.c|poc\.py|proof-of-concept|PoC|unshare -Urn|tc qdisc|tc filter|tc action|pedit ex|CAP_NET_ADMIN|\/usr\/bin\/su|\/bin\/su|install act_pedit \/bin\/true|drop_caches)/i.test(haystack)) {
      addFinding(findings, "review", "pedit-cow-poc-artifact", "Pedit COW exploit-construction or PoC marker appears in scanned metadata.", relative, "Verify this is authorized research material. Do not compile, execute, or open untrusted PoC trees in agents until the repo has been scanned and isolated.");
    }

    for (const indicator of DIRTYCLONE_TEXT_INDICATORS) {
      if (text.includes(indicator) && hasDirtyCloneContext) {
        addFinding(findings, "review", "dirtyclone-text-indicator", "DirtyClone advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Correlate with kernel version, vendor backport status, unprivileged user namespace policy, CAP_NET_ADMIN exposure, and loaded IPsec/RxRPC modules.");
      }
    }

    for (const indicator of PEDIT_COW_TEXT_INDICATORS) {
      if (text.includes(indicator) && hasPeditCowContext) {
        addFinding(findings, "review", "pedit-cow-text-indicator", "Pedit COW advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Correlate with kernel version, vendor backport status, traffic-control module exposure, unprivileged user namespace policy, and CAP_NET_ADMIN availability.");
      }
    }
  }
}

function checkSeptember2026LinuxLpePack(findings, targetRoot, homePath, kernelRelease) {
  const vulnerabilities = Array.isArray(SEPTEMBER_2026_LINUX_LPE_PACK.vulnerabilities)
    ? SEPTEMBER_2026_LINUX_LPE_PACK.vulnerabilities
    : [];
  if (vulnerabilities.length === 0) return;

  const kernelConfig = readKernelConfig(targetRoot, kernelRelease);
  const review = [];
  const fixed = [];
  const unavailable = [];

  for (const vulnerability of vulnerabilities) {
    const exposure = kernelConfigExposure(vulnerability, kernelConfig);
    const assessment = september2026KernelAssessment(vulnerability, kernelRelease);
    if (exposure === "unavailable") {
      unavailable.push(vulnerability.id);
      continue;
    }
    if (assessment.status === "review") {
      review.push(`${vulnerability.id} (${vulnerability.component}; upstream fixed ${assessment.fixed}; feature ${exposure})`);
    } else if (assessment.status === "fixed") {
      fixed.push(`${vulnerability.id} (${assessment.fixed})`);
    }
  }

  if (review.length > 0) {
    addFinding(
      findings,
      "warning",
      "september-2026-public-kernel-exploit-pack-review",
      "Running kernel is below upstream fixed baselines for enabled or unknown components in the September 2026 public Linux exploit batch.",
      `${kernelRelease}: ${review.join(", ")}`,
      "Verify distribution backports first, then apply the vendor kernel update and reboot if any fix is absent. An upstream version comparison is a review lead, not proof that a vendor kernel is vulnerable. Do not run public exploit code on production or credential-bearing hosts."
    );
  }

  if (fixed.length > 0) {
    addFinding(
      findings,
      "info",
      "september-2026-public-kernel-exploit-pack-fixed-baseline",
      "Running kernel is at or above tracked upstream fixed baselines for part of the September 2026 public Linux exploit batch.",
      `${kernelRelease}: ${fixed.join(", ")}`,
      "Keep vendor security metadata with the scan record because distribution backports and kernel flavor suffixes can change the final assessment."
    );
  }

  if (unavailable.length > 0) {
    addFinding(
      findings,
      "info",
      "september-2026-public-kernel-exploit-pack-components-unavailable",
      "Some September 2026 exploit-batch components are disabled in the scanned kernel configuration.",
      unavailable.join(", "),
      "Retain the configuration evidence with the kernel assessment and re-evaluate after kernel or flavor changes."
    );
  }

  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [homeRelative, "/opt", "/srv", "/tmp", "/var/tmp"].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }
  const listedIds = new Set(vulnerabilities.map((item) => item.id));
  for (const filePath of files) {
    const text = readText(filePath);
    if (!text || !/(?:NebuSec\/CyberMeowfia|Linux-CVE-2026-|ZcopyReaper)/i.test(text)) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    if (isDocumentationPath(relative)) continue;
    const matches = Array.from(new Set(text.match(/CVE-2026-\d{5}/g) || []))
      .filter((id) => listedIds.has(id));
    if (matches.length > 0) {
      addFinding(findings, "review", "september-2026-public-kernel-exploit-artifact", "Public September 2026 Linux kernel exploit-batch provenance appears in executable or configuration metadata.", `${relative}: ${matches.join(", ")}`, "Verify this is authorized research. Keep it isolated from production, shared runners, agent auto-execution, and developer credential contexts; do not compile or execute it during review.");
    }
  }
}

function september2026KernelAssessment(vulnerability, kernelRelease) {
  const trainMatch = String(kernelRelease || "").match(/^(\d+\.\d+)/);
  if (!trainMatch) return { status: "unknown" };
  const baseline = vulnerability.fixedByTrain && vulnerability.fixedByTrain[trainMatch[1]];
  if (baseline) {
    return compareKernelRelease(kernelRelease, baseline) >= 0
      ? { status: "fixed", fixed: baseline }
      : { status: "review", fixed: baseline };
  }
  if (vulnerability.mainlineFixed && compareKernelRelease(kernelRelease, vulnerability.mainlineFixed) >= 0) {
    return { status: "fixed", fixed: vulnerability.mainlineFixed };
  }
  return { status: "unknown" };
}

function kernelConfigExposure(vulnerability, kernelConfig) {
  const any = Array.isArray(vulnerability.configsAny) ? vulnerability.configsAny : [];
  const all = Array.isArray(vulnerability.configsAll) ? vulnerability.configsAll : [];
  if (any.length === 0 && all.length === 0) return "core";
  if (!kernelConfig) return "unknown";
  const configured = (symbol) => new RegExp(`^${escapeRegExp(symbol)}=(?:y|m)$`, "m").test(kernelConfig);
  if (all.length > 0) return all.every(configured) ? "configured" : "unavailable";
  return any.some(configured) ? "configured" : "unavailable";
}

function kernelUpstreamVersion(kernelRelease) {
  const match = String(kernelRelease || "").trim().match(/^(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!match) return "";
  return `${match[1]}.${match[2]}.${match[3] || "0"}`;
}

function cve202698432ChangelogMarker(changelogText) {
  const text = String(changelogText || "");
  if (/\bCVE-2026-98432\b/i.test(text)) return "CVE-2026-98432";
  if (/\be3f33b0[0-9a-f]*\b/i.test(text)) return "fix commit e3f33b0";
  return "";
}

function tcpInetOptCve202698432Assessment(kernelRelease, changelogText = "", changelogAppliesToRunningBuild = false) {
  const rule = TCP_INET_OPT_CVE_2026_98432;
  const upstream = kernelUpstreamVersion(kernelRelease);
  if (!upstream) {
    return { status: "unknown", reason: "the running kernel release could not be read" };
  }
  const branch = upstream.split(".").slice(0, 2).join(".");
  const fixed = rule.fixedByBranch[branch];
  if (!fixed) {
    return { status: "unknown", upstream, branch, reason: `upstream ${upstream} is on the ${branch} branch, which has no tracked fixed release; check the vendor advisory` };
  }
  if (compareKernelRelease(upstream, fixed) >= 0) {
    return { status: "fixed", upstream, branch, fixed, reason: `upstream ${upstream} >= ${fixed}, the first fixed ${branch}.x stable release` };
  }
  const marker = cve202698432ChangelogMarker(changelogText);
  if (marker && changelogAppliesToRunningBuild === true) {
    return { status: "backported", upstream, branch, fixed, marker, reason: `upstream ${upstream} < ${fixed}, but the running kernel package changelog mentions ${marker}` };
  }
  if (marker) {
    return { status: "vulnerable", upstream, branch, fixed, marker, reason: `upstream ${upstream} < ${fixed}; a kernel package changelog mentions ${marker}, but it is not confirmed as the running build` };
  }
  return { status: "vulnerable", upstream, branch, fixed, reason: `upstream ${upstream} < ${fixed} (first fixed ${branch}.x stable release) and no kernel package changelog mentions ${rule.fixCommit} or ${rule.cve}` };
}

function readKernelPackageChangelogs(targetRoot, kernelRelease) {
  if (!kernelRelease) return { text: "", sources: [] };
  const texts = [];
  const sources = [];
  for (const prefix of ["linux-image", "linux-image-unsigned", "linux-modules"]) {
    for (const name of ["changelog.Debian.gz", "changelog.Debian", "changelog.gz", "changelog"]) {
      const linuxPath = `/usr/share/doc/${prefix}-${kernelRelease}/${name}`;
      const filePath = mapLinuxPath(targetRoot, linuxPath);
      let data;
      try {
        data = fs.readFileSync(filePath);
      } catch (error) {
        recordUnreadablePath(filePath, error);
        continue;
      }
      try {
        texts.push(name.endsWith(".gz") ? zlib.gunzipSync(data).toString("utf8") : data.toString("utf8"));
        sources.push(linuxPath);
      } catch (error) {
        recordUnreadablePath(filePath, error);
      }
    }
  }
  return { text: texts.join("\n"), sources };
}

function checkTcpInetOptCve202698432(findings, targetRoot, kernelRelease) {
  if (!kernelRelease) return;
  const changelogs = readKernelPackageChangelogs(targetRoot, kernelRelease);
  const assessment = tcpInetOptCve202698432Assessment(kernelRelease, changelogs.text, runningKernelChangelogApplies(targetRoot, kernelRelease));
  const migrateReq = readText(mapLinuxPath(targetRoot, "/proc/sys/net/ipv4/tcp_migrate_req")).trim();
  const evidence = [
    `${kernelRelease}: ${assessment.reason}`,
    `changelogs read: ${changelogs.sources.length ? changelogs.sources.join(", ") : "none found"}`,
    `net.ipv4.tcp_migrate_req=${migrateReq || "unreadable"}`,
  ].join("; ");
  const migrateNote = "net.ipv4.tcp_migrate_req=0 closes only the second (request-migration) attack path, not the first, so it is not a fix.";

  if (assessment.status === "vulnerable") {
    addFinding(findings, "warning", "tcp-inet-opt-cve-2026-98432-vulnerable-kernel", "Running kernel appears vulnerable to CVE-2026-98432 (IPv4 TCP inet_opt/ireq_opt use-after-free).", evidence, `Install a vendor kernel that contains upstream fix e3f33b0 (stable 7.2.10, 5.15.223, 5.10.272 or a vendor backport) and reboot into it. Until then, limit which hosts can reach listening TCP services. ${migrateNote}`);
  } else if (assessment.status === "unknown") {
    addFinding(findings, "review", "tcp-inet-opt-cve-2026-98432-unknown-kernel", "CVE-2026-98432 status could not be decided from the running kernel version.", evidence, `Check the vendor advisory for CVE-2026-98432 / upstream fix e3f33b0. ${migrateNote}`);
  } else if (assessment.status === "backported") {
    addFinding(findings, "info", "tcp-inet-opt-cve-2026-98432-backport-noted", "Kernel package changelog mentions the CVE-2026-98432 fix.", evidence, "A changelog mention is vendor evidence, not proof. Confirm the vendor advisory and that this kernel is the one running.");
  } else {
    addFinding(findings, "info", "tcp-inet-opt-cve-2026-98432-kernel-fixed", "Running kernel is at or above the CVE-2026-98432 fixed stable release for its branch.", evidence, "Keep following vendor advisories for later kernel updates.");
  }
}

function installedKernelImagePackages(dpkgStatusText) {
  const packages = [];
  for (const stanza of String(dpkgStatusText || "").split(/\n\s*\n/)) {
    const name = (stanza.match(/^Package:\s*(\S+)/m) || [])[1] || "";
    const match = name.match(/^linux-image-(?:unsigned-)?(\d+\.\d+\S*)$/);
    if (!match) continue;
    if (!/^Status:\s*install ok installed\s*$/m.test(stanza)) continue;
    const version = (stanza.match(/^Version:\s*(\S+)/m) || [])[1] || "";
    packages.push({ name, release: match[1], version });
  }
  return packages;
}

function kernelPackageBuildStamp(packageVersion, kernelRelease) {
  const abi = String(kernelRelease || "").replace(/-[A-Za-z][A-Za-z0-9_]*$/, "");
  const version = String(packageVersion || "");
  if (!abi || !version.startsWith(`${abi}.`)) return "";
  return version.slice(abi.length + 1);
}

function runningKernelBuildStamp(kernelVersionText) {
  const match = String(kernelVersionText || "").trim().match(/^#(\S+)/);
  return match ? match[1].split("-")[0] : "";
}

function kernelFlavor(kernelRelease) {
  const match = String(kernelRelease || "").match(/-([A-Za-z][A-Za-z0-9_]*)$/);
  return match ? match[1] : "";
}

function runningKernelChangelogApplies(targetRoot, kernelRelease) {
  const installed = installedKernelImagePackages(readText(mapLinuxPath(targetRoot, "/var/lib/dpkg/status")));
  const same = installed.find((entry) => entry.release === kernelRelease);
  if (!same) return false;
  const runningStamp = runningKernelBuildStamp(readText(mapLinuxPath(targetRoot, "/proc/sys/kernel/version")));
  const packageStamp = kernelPackageBuildStamp(same.version, kernelRelease);
  return Boolean(packageStamp && runningStamp && packageStamp === runningStamp);
}

function checkKernelRebootPending(findings, targetRoot, kernelRelease) {
  if (!kernelRelease) return;
  const installed = installedKernelImagePackages(readText(mapLinuxPath(targetRoot, "/var/lib/dpkg/status")));
  const reasons = [];
  const flavor = kernelFlavor(kernelRelease);
  const newer = installed
    .filter((entry) => kernelFlavor(entry.release) === flavor && compareKernelRelease(entry.release, kernelRelease) > 0)
    .sort((a, b) => compareKernelRelease(b.release, a.release));
  if (newer.length > 0) {
    reasons.push(`installed ${newer[0].name} ${newer[0].version} is newer than running ${kernelRelease}`);
  }
  const same = installed.find((entry) => entry.release === kernelRelease);
  const runningStamp = runningKernelBuildStamp(readText(mapLinuxPath(targetRoot, "/proc/sys/kernel/version")));
  const packageStamp = same ? kernelPackageBuildStamp(same.version, kernelRelease) : "";
  if (packageStamp && runningStamp && packageStamp !== runningStamp) {
    reasons.push(`installed ${same.name} ${same.version} is a different build (${packageStamp}) from the running build (${runningStamp})`);
  }
  for (const marker of ["/run/reboot-required", "/var/run/reboot-required"]) {
    if (exists(mapLinuxPath(targetRoot, marker))) {
      reasons.push(`${marker} is present`);
      break;
    }
  }
  if (reasons.length === 0) return;
  addFinding(findings, "review", "kernel-reboot-pending", "A newer kernel is installed than the one running; a reboot is pending.", reasons.join("; "), "Reboot when convenient so kernel fixes that are installed actually take effect, then re-run this check.");
}

function checkNfTablesCve202623111(findings, targetRoot, homePath, kernelRelease) {
  const modulesText = readText(mapLinuxPath(targetRoot, "/proc/modules"));
  const kernelConfig = readKernelConfig(targetRoot, kernelRelease);
  const sysctl = readText(mapLinuxPath(targetRoot, "/proc/sys/kernel/unprivileged_userns_clone")).trim();
  const nfTablesLoaded = /^nf_tables\s/m.test(modulesText);
  const nfTablesConfigured = /CONFIG_NF_TABLES=(?:y|m)/.test(kernelConfig);
  const unprivilegedUserNsEnabled = sysctl === "1";
  const kernelAssessment = nfTablesCve202623111KernelAssessment(kernelRelease);

  if (kernelAssessment.status === "affected") {
    addFinding(findings, "warning", "nftables-cve-2026-23111-kernel-review", "Running kernel is in a CVE-2026-23111 affected nf_tables range.", `${kernelRelease}: fixed at ${kernelAssessment.fixed}`, "Verify the distro backport or upgrade to the fixed kernel for this train, then reboot before clearing the finding.");
  } else if (kernelAssessment.status === "fixed") {
    addFinding(findings, "info", "nftables-cve-2026-23111-kernel-fixed-baseline", "Running kernel is at or above the CVE-2026-23111 fixed baseline for a tracked train.", `${kernelRelease} >= ${kernelAssessment.fixed}`, "Still verify vendor backport notes for distro kernels and confirm the running kernel after reboot.");
  } else if (kernelAssessment.status === "eol") {
    addFinding(findings, "review", "nftables-cve-2026-23111-eol-kernel-review", "Running kernel is in an EOL range called out by CVE-2026-23111 public reporting.", kernelRelease, "Move to a vendor-supported fixed kernel. Do not rely on EOL upstream trains for this nf_tables local privilege-escalation class.");
  }

  if (kernelAssessment.status !== "fixed"
    && (nfTablesLoaded || nfTablesConfigured)
    && unprivilegedUserNsEnabled) {
    addFinding(findings, "warning", "nftables-cve-2026-23111-userns-exposure", "nf_tables and unprivileged user namespaces are both present, matching CVE-2026-23111 exposure preconditions.", `nf_tables=${nfTablesLoaded ? "loaded" : "configured"}; kernel.unprivileged_userns_clone=1`, "Patch and reboot. As a temporary mitigation where workloads allow it, disable unprivileged user namespaces and restrict untrusted local shell access.");
  } else if (kernelAssessment.status !== "fixed" && (nfTablesLoaded || nfTablesConfigured)) {
    addFinding(findings, "review", "nftables-cve-2026-23111-nftables-present", "nf_tables is present on this host; review CVE-2026-23111 kernel fix status.", nfTablesLoaded ? "nf_tables module loaded" : "CONFIG_NF_TABLES enabled", "Correlate with running kernel version, distro backport status, and user-namespace policy.");
  }

  if (kernelAssessment.status === "fixed") return;

  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    "/root",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const haystack = `${relative}\n${text}`;
    const hasContext = /CVE-2026-23111|nft_map_catchall_activate|Baba01hacker666\/CVE-2026-23111|nf_tables[\s\S]{0,180}(?:DELSET|DELCHAIN|catchall|genmask|NFT_GOTO)|(?:DELSET|DELCHAIN|catchall|genmask|NFT_GOTO)[\s\S]{0,180}nf_tables/i.test(haystack);

    if (/CVE-2026-23111|nft_map_catchall_activate/i.test(haystack)) {
      addFinding(findings, "review", "nftables-cve-2026-23111-reference", "CVE-2026-23111 / nf_tables reference appears in scanned metadata.", relative, "Use this as a Linux kernel patch and authorized-research provenance lead. Do not compile or execute public exploit material on production or credential-bearing hosts.");
    }

    if (hasContext && /inverted genmask|nft_set_elem_active|nft_setelem_data_activate|nft_data_hold|NFT_GOTO|DELSET|DELCHAIN|chain->use|pipapo|catchall element/i.test(haystack)) {
      addFinding(findings, "warning", "nftables-cve-2026-23111-advisory-terms", "CVE-2026-23111 nf_tables UAF advisory terms appear in scanned metadata.", relative, "Correlate with running kernel, vendor backport status, nf_tables availability, and unprivileged user namespace policy.");
    }

    if (hasContext && /(?:Baba01hacker666\/CVE-2026-23111|CVE-2026-23111-checker\.py|exploit_full\.b64|exploit_full\.c|exploit\.c|make run-full|libnftnl|libmnl|\/proc\/kcore|commit_creds|init_cred|ROP chain)/i.test(haystack)) {
      addFinding(findings, "review", "nftables-cve-2026-23111-poc-artifact", "CVE-2026-23111 PoC or exploit-construction marker appears in scanned metadata.", relative, "Verify this is authorized research material. Keep PoC code out of production, shared runners, and developer credential contexts; scan third-party repos before opening them in agents.");
    }

    for (const indicator of NFTABLES_CVE_2026_23111_TEXT_INDICATORS) {
      if (text.includes(indicator) && hasContext) {
        addFinding(findings, "review", "nftables-cve-2026-23111-text-indicator", "CVE-2026-23111 nf_tables advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as an inventory and patch-verification lead for nf_tables local privilege-escalation exposure.");
      }
    }
  }
}

function checkOctoberReview(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [homeRelative, "/opt", "/srv", "/var/www", "/usr/local/lib/node_modules", "/tmp", "/var/tmp"].filter(Boolean);
  const files = new Set();
  for (const root of roots) {
    const location = mapLinuxPath(targetRoot, root);
    const deps = findDependencyFiles(location, 25000);
    const watched = findWatchFiles(location, 25000);
    if (deps.length >= 25000 || watched.length >= 25000)
      addFinding(findings, "warning", "october-review-incomplete", "October review discovery reached its file limit.", root, "Narrow the scan root; a negative result is incomplete.");
    for (const file of [...deps, ...watched]) files.add(file);
  }
  const status = mapLinuxPath(targetRoot, "/var/lib/dpkg/status");
  if (exists(status) && !scanExcludePaths.some(excluded => status === excluded || status.startsWith(excluded + path.sep))) files.add(status);
  for (const file of files) for (const item of octoberReview.inspectFile(file, { root: targetRoot })) {
    const relative = `/${path.relative(targetRoot, file).replace(/\\/g, "/")}`;
    addFinding(findings, item.severity === "medium" ? "review" : item.severity === "high" ? "warning" : item.severity === "low" ? "info" : item.severity,
      item.type, item.message, relative + ": " + item.message, "Static inventory only; verify resolved artifacts and runtime configuration before remediation.");
  }
}

function checkOctober23(findings, targetRoot, homePath, maxEntries) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [homeRelative, "/opt", "/srv", "/var/www", "/usr/local/lib", "/usr/lib/python3/dist-packages"].filter(Boolean);
  const seen = new Set();
  const add = item => addFinding(findings,
    item.severity === "medium" ? "review" : item.severity === "high" ? "warning" : item.severity === "low" ? "info" : item.severity,
    item.type, item.message, "/" + path.relative(targetRoot, item.path).replace(/\\/g, "/"),
    "Static inspection only. " + item.evidence.source);
  for (const relative of roots) {
    const location = mapLinuxPath(targetRoot, relative);
    if (!exists(location)) continue;
    const discovered = october23.discover(location, {excludePaths: scanExcludePaths, maxEntries});
    discovered.findings.forEach(add);
    for (const file of discovered.files) {
      if (seen.has(file)) continue;
      seen.add(file);
      october23.inspectFile(file, {root: targetRoot}).forEach(add);
    }
  }
}

function checkTensorlake(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [homeRelative, "/opt", "/srv", "/var/www", "/usr/local/lib/node_modules"].filter(Boolean);
  const files = new Set();
  for (const root of roots) {
    const location = mapLinuxPath(targetRoot, root);
    const dependencies = findDependencyFiles(location, 25000);
    const watched = findWatchFiles(location, 25000);
    if (dependencies.length >= 25000 || watched.length >= 25000) addFinding(findings, "warning", "tensorlake-coverage-incomplete", "Tensorlake discovery reached its file limit.", root, "Coverage is incomplete; narrow the scan root before relying on a negative result.");
    for (const f of [...dependencies, ...watched]) files.add(f);
    // Generic watch traversal excludes node_modules; check lib candidates beside
    // discovered installed manifests without executing the packages.
    for (const f of dependencies) if (path.basename(f) === "package.json") {
      for (const name of ["setup.mjs", "Math_Symbol.js"]) {
        const candidate = path.join(path.dirname(f), "lib", name);
        if (exists(candidate)) files.add(candidate);
      }
    }
  }
  if (homeRelative) {
    const marker = ["gh-token", "monitor"].join("-");
    for (const relative of [`.config/systemd/user/${marker}.service`, `.local/bin/${marker}.sh`]) {
      const candidate = mapLinuxPath(targetRoot, `${homeRelative}/${relative}`);
      if (exists(candidate)) files.add(candidate);
    }
  }
  for (const file of files) for (const item of tensorlake.inspectFile(file, { root: targetRoot })) {
    const relative = `/${path.relative(targetRoot, file).replace(/\\/g, "/")}`;
    addFinding(findings, item.severity === "medium" ? "review" : item.severity === "low" ? "info" : item.severity, item.type, item.message, relative, "Read-only assessment. https://www.stepsecurity.io/blog/tensorlake-npm-compromised-hostage-token-worm");
  }
}

function checkPersistence(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const candidates = [
    "/etc/systemd/system/pgsql-monitor.service",
    "/usr/bin/pgmonitor.py",
    "/tmp/transformers.pyz",
    "/etc/systemd/system/pgmon.service",
    homeRelative ? `${homeRelative}/.config/systemd/user/gh-token-monitor.service` : "",
    homeRelative ? `${homeRelative}/.local/bin/gh-token-monitor.sh` : "",
    homeRelative ? `${homeRelative}/.config/gh-token-monitor` : "",
    homeRelative ? `${homeRelative}/.config/systemd/user/pgsql-monitor.service` : "",
    homeRelative ? `${homeRelative}/.config/systemd/user/pgmon.service` : "",
    homeRelative ? `${homeRelative}/.local/bin/pgmonitor.py` : "",
  ].filter(Boolean);

  for (const candidate of candidates) {
    const resolved = mapLinuxPath(targetRoot, candidate);
    if (exists(resolved)) {
      addFinding(findings, "critical", "known-supply-chain-persistence-path", "Known supply-chain persistence or payload path exists.", candidate, "Contain the host and preserve evidence. Remove persistence from a trusted recovery posture before rotating tokens.");
    }
  }
}

function checkDprkNpmRat(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findDependencyFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    for (const packageName of KNOWN_DPRK_NPM_PACKAGES) {
      if (npmPackageNameInDependencyText(text, packageName)) {
        addFinding(findings, "critical", "dprk-npm-rat-package-reference", "Known DPRK npm RAT package name appears in dependency metadata.", `${relative}: ${packageName}`, "Do not run npm install/build/test in this tree. Inspect from a clean posture and rotate credentials if execution is suspected.");
      }
    }
    for (const indicator of DPRK_NPM_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "dprk-npm-rat-text-indicator", "DPRK npm RAT behavior indicator appears in dependency metadata.", `${relative}: ${indicator}`, "Review the referenced package scripts and lockfile entries before running package manager commands.");
      }
    }
  }
}

function checkDprkSocketIoLoader(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    if (isDocumentationPath(relative)) continue;
    if (hasDprkSocketIoLoaderShape(text)) {
      addFinding(findings, "critical", "dprk-socketio-loader-behavior", "DPRK/Famous Chollima-style Socket.IO npm loader behavior appears in scanned code.", `${relative}: socket.io + /api/service + 0001.dat`, "Do not run npm install/build/test in this tree. Preserve the package, inspect from a clean posture, and rotate developer/browser/package credentials if execution is suspected.");
    }
  }
}

function checkCompromisedNpmPackages(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findDependencyFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    for (const version of exactMemtensorNpmVersionsInText(text)) {
      if (MEMTENSOR_SCKIT_NPM_VERSIONS.includes(version)) {
        addFinding(findings, "critical", "memtensor-sckit-compromised-npm-version", "MemTensor sckit worm npm release appears in dependency metadata.", `${relative}: ${MEMTENSOR_SCKIT_NPM_PACKAGE}@${version}`, "Do not load this plugin. If it ran, preserve evidence and treat credentials reachable from the host or CI runner as exposed; rotate them from a clean machine. Check publication and repository activity.");
      }
    }
    for (const packageName of DIRTYBLANKET_NPM_PACKAGES) {
      if (npmPackageNameInDependencyText(text, packageName)) {
        addFinding(findings, "critical", "dirtyblanket-npm-package-reference", "DirtyBlanket Linux worm package appears in dependency metadata.", `${relative}: ${packageName}`, "Do not run npm install in this tree. If the package was installed on Linux, preserve evidence and treat SSH keys and npm tokens reachable from that machine as exposed.");
      }
    }
    for (const packageName of KNOWN_COMPROMISED_NPM_PACKAGES) {
      if (npmPackageNameInDependencyText(text, packageName)) {
        addFinding(findings, "critical", "compromised-npm-package-reference", "Known compromised npm package appears in dependency metadata.", `${relative}: ${packageName}`, "Do not run npm install/build/test in this tree. Isolate affected systems if execution is suspected and rotate secrets from a clean posture.");
      }
    }
  }
}

function checkDirtyBlanketPersistence(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const paths = [
    "/usr/lib/systemd/systemd-fontrenderd",
    "/etc/systemd/system/systemd-fontrenderd.service",
    ...(homeRelative ? [
      `${homeRelative}/.config/systemd/systemd-fontcached`,
      `${homeRelative}/.config/systemd/user/systemd-fontrenderd.service`,
      `${homeRelative}/.config/systemd/user/systemd-fontcached.service`,
    ] : []),
  ];
  for (const relative of paths) {
    if (exists(mapLinuxPath(targetRoot, relative))) {
      addFinding(findings, "critical", "dirtyblanket-systemd-persistence", "DirtyBlanket-reported systemd persistence path exists.", relative, "Preserve the file and service state for review. If tied to DirtyBlanket, isolate the host and rotate reachable SSH keys and npm tokens from a clean machine. Do not run the file.");
    }
  }
}

function checkHijackedActionsCoolTags(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [homeRelative, "/opt", "/srv", "/var/www"].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }
  for (const filePath of files) {
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    if (!/\/\.github\/workflows\/[^/]+\.ya?ml$/i.test(relative)) continue;
    const text = readText(filePath);
    const matches = text.match(/^\s*-?\s*uses\s*:\s*["']?actions-cool\/(?:issues-helper|maintain-one-comment)@v[0-9][\w.-]*\b/gim) || [];
    for (const match of matches) {
      addFinding(findings, "warning", "mini-shai-hulud-hijacked-action-tag", "Workflow references a reported hijacked actions-cool release tag.", `${relative}: ${match.trim()}`, "Stop using the tag and pin only a reviewed pre-hijack commit. Do not revoke tokens until the monitor and wiper are understood. Review runs from September 16-25, 2026. Treat runners and stolen workflow tokens as exposed. Notify-only: this checker does not edit the workflow or revoke tokens.");
    }
  }
}

function checkLiteLlmJwtEmailFallback(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [homeRelative, "/opt", "/srv", "/var/www"].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }
  for (const filePath of files) {
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    if (!isPythonDependencyMetadataPath(relative)) continue;
    const text = readText(filePath);
    const versions = new Set();
    for (const match of text.matchAll(/(?:^|\n)\s*litellm\s*(?:==|===)\s*([0-9]+\.[0-9]+\.[0-9]+)\b/gim)) versions.add(match[1]);
    for (const match of text.matchAll(/(?:^|\n)\s*name\s*=\s*["']litellm["']\s*\r?\n\s*version\s*=\s*["']([0-9]+\.[0-9]+\.[0-9]+)["']/gim)) versions.add(match[1]);
    for (const version of versions) {
      if (compareDottedVersion(version, "1.102.1") <= 0) {
        addFinding(findings, "warning", "litellm-cve-2026-93355-jwt-email-fallback-review", "LiteLLM version needs CVE-2026-93355 JWT authentication review.", `${relative}: litellm ${version}`, "CVE-2026-93355 is a JWT email-fallback account takeover, including admin. OX reported it unpatched through 1.100.1. The CVE record covers versions through 1.102.1. No upstream fix is confirmed. Require a verified email before the proxy trusts a JWT. LiteLLM 1.83.7 fixes CVE-2026-42271 only. Notify-only.");
      }
    }
  }
}

function checkJuly2026NpmCampaigns(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const packageName of JULY_2026_NPM_ALL_VERSION_PACKAGES) {
      if (npmPackageNameInDependencyText(text, packageName)) {
        addFinding(findings, "critical", "july-2026-malicious-npm-package", "July 2026 malicious npm package appears in scanned metadata.", `${relative}: ${packageName}`, "Do not run package-manager or build commands in this tree. Preserve evidence and rotate exposed credentials from a clean machine if install or import execution may have occurred.");
      }
    }

    for (const [packageName, affectedVersions] of Object.entries(JULY_2026_NPM_COMPROMISED_VERSIONS)) {
      for (const version of scopedPackageVersionsInText(text, packageName)) {
        if (affectedVersions.includes(version)) {
          addFinding(findings, "critical", "july-2026-compromised-npm-version", "July 2026 compromised npm package version appears in scanned metadata.", `${relative}: ${packageName}@${version}`, "Treat the host as potentially compromised if this version was installed or imported. Isolate it, preserve evidence, and rotate npm, source-control, cloud, wallet, SSH, and local vault credentials from a clean machine.");
        }
      }
    }

    for (const indicator of JULY_2026_NPM_NETWORK_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "july-2026-npm-network-indicator", "July 2026 npm campaign network indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate package install timing with DNS, proxy, firewall, process, npm publication, and credential-access telemetry before cleanup.");
      }
    }
  }
}

function checkAugust2026KeyvNpmCampaign(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const dependencyMetadata = DEPENDENCY_FILE_NAMES.has(path.basename(filePath));

    if (dependencyMetadata) {
      for (const [packageName, affectedVersions] of Object.entries(AUGUST_2026_KEYV_NPM_COMPROMISED_VERSIONS)) {
        for (const version of scopedPackageVersionsInText(text, packageName)) {
          if (affectedVersions.includes(version)) {
            addFinding(
              findings,
              "critical",
              "august-2026-keyv-compromised-npm-version",
              "August 2026 keyv/cacheable (ChainDrop / Shai-Hulud) compromised npm package version appears in scanned metadata (cross-platform npm ecosystem risk).",
              `${relative}: ${packageName}@${version}`,
              "Read-only notification only. This compromise is not Linux-specific. It affects any OS or lane that installed these npm versions. Do not run package-manager install or build commands in this tree. If this version may have been installed, isolate the host or CI runner and preserve evidence, then follow vendor incident response. Ox Security scale context is about 444 packages, 1,600+ versions, and 2B+ monthly downloads. After dead-man persistence is handled under incident-response direction: rotate keys and enable 2FA from a clean device, downgrade affected packages, and search for affected GitHub accounts. Credits: Ox Security and Moshe Simon (@MosheTov), Snyk, StepSecurity, Aikido, Wiz, JFrog, and npm Security. This tool does not collect data, remediate packages, or prove a host is clean."
            );
          }
        }
      }
    }

    for (const indicator of AUGUST_2026_KEYV_NPM_NETWORK_INDICATORS) {
      if (!isDocumentationPath(relative) && text.includes(indicator)) {
        addFinding(
          findings,
          "critical",
          "august-2026-keyv-npm-network-indicator",
          "August 2026 keyv/cacheable campaign network indicator appears in scanned metadata (cross-platform npm ecosystem risk).",
          `${relative}: ${indicator}`,
          "This campaign is npm-wide, not Linux-only. Correlate package install timing with DNS, proxy, process, Ethereum RPC, and credential-access telemetry on the install OS. Point operators to Ox Security / Moshe Simon (@MosheTov X post + Ox blog), Snyk, Wiz, JFrog, Aikido, StepSecurity, and npm Security campaign reports. This tool does not phone home or collect telemetry."
        );
      }
    }

    for (const indicator of AUGUST_2026_KEYV_NPM_TEXT_INDICATORS) {
      if (!isDocumentationPath(relative) && text.includes(indicator)) {
        addFinding(
          findings,
          "critical",
          "august-2026-keyv-npm-text-indicator",
          "August 2026 keyv/cacheable campaign payload or persistence marker appears in scanned metadata (cross-platform npm ecosystem risk).",
          `${relative}: ${indicator}`,
          "This campaign is npm-wide, not Linux-only. Same tradecraft as prior Shai-Hulud waves: credential theft, IDE/AI persistence (Claude/VS Code/Cursor), GitHub exfil, and gh-token-monitor-style dead-man switch. Ox Security also documents a production-crash extortion string and a campaign RSA public key (attribution unconfirmed; TeamPCP-copycat hypothesis only). Hunt for setup.mjs / Math_Symbol.js / math_init.js / router_runtime.js, Bun staging, IDE hooks, and GitHub credential-monitor artifacts without executing package code. NOTIFY ONLY on dead-man paths—do not blindly revoke tokens until IR directs order. Ox recommended actions after evidence preserve: rotate keys + 2FA, downgrade packages, search/revoke affected GitHub accounts. Credits: Ox Security and Moshe Simon (@MosheTov; X post → Ox blog), and peer researchers. This tool is notification-only."
        );
      }
    }
  }
}

function checkAugust2026TrinititeNpm(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [homeRelative, "/opt", "/srv", "/var/www", "/usr/local/lib/node_modules", "/tmp", "/var/tmp"].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    if (DEPENDENCY_FILE_NAMES.has(path.basename(filePath))) {
      for (const version of trinititeVersionsInText(text)) {
        if (AUGUST_2026_TRINITITE_VERSIONS.includes(version)) {
          addFinding(findings, "critical", "trinitite-compromised-npm-version", "Trinitite / Mini Shai-Hulud compromised npm package version appears in scanned metadata.", `${relative}: ${AUGUST_2026_TRINITITE_PACKAGE}@${version}`, "Do not run install or build commands in this tree. If lifecycle scripts or node-gyp may have run, isolate the host or runner and rotate GitHub, npm, PyPI, RubyGems, cloud, Kubernetes, Vault, SSH, and CI credentials from a separate clean machine.");
        }
      }
    }

    for (const indicator of AUGUST_2026_TRINITITE_INDICATORS) {
      if (!isDocumentationPath(relative) && text.includes(indicator)) {
        addFinding(findings, "critical", "trinitite-campaign-indicator", "Trinitite / Mini Shai-Hulud payload or exfiltration marker appears in scanned metadata.", `${relative}: ${indicator}`, "Preserve evidence without executing it. Correlate with August 28, 2026 install history, unexpected public GitHub repositories, package publication, and credential use; rotate exposed credentials from a clean machine.");
      }
    }

    const riskyCommentPublish = /issue_comment[\s\S]{0,1600}npm publish|npm publish[\s\S]{0,1600}issue_comment/i.test(text);
    const trustedPublish = /id-token\s*:\s*write/i.test(text);
    const authorGate = /author_association|MEMBER|OWNER|COLLABORATOR/i.test(text);
    if (riskyCommentPublish && trustedPublish && !authorGate) {
      addFinding(findings, "warning", "trinitite-comment-publish-workflow", "Comment-triggered npm publishing workflow can mint an OIDC token without an author-association gate.", relative, "Require an explicit trusted author association or environment approval before checking out pull-request code, installing dependencies, or minting a trusted-publishing token. Keep publish permissions out of untrusted pull-request execution.");
    }
  }
}

function checkChainVeilNpmCampaign(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const dependencyMetadata = DEPENDENCY_FILE_NAMES.has(path.basename(filePath));

    for (const packageName of CHAINVEIL_NPM_PACKAGES) {
      if (dependencyMetadata && npmPackageNameInDependencyText(text, packageName)) {
        addFinding(findings, "critical", "chainveil-npm-package-reference", "Checkmarx ChainVeil / SuccessKey npm package name appears in scanned metadata.", `${relative}: ${packageName}`, "Do not import or run this project. Remove the typosquat package, regenerate lockfiles from a clean posture, and rotate developer credentials if the package may have executed.");
      }
    }

    for (const indicator of CHAINVEIL_NETWORK_INDICATORS) {
      if (!isDocumentationPath(relative) && text.includes(indicator)) {
        addFinding(findings, "critical", "chainveil-network-indicator", "ChainVeil C2 endpoint or IP indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate DNS, proxy, firewall, WebSocket, and process telemetry. Block the C2 IPs and rotate SSH, npm, cloud, API, and environment-derived credentials from a clean posture if execution occurred.");
      }
    }

    for (const indicator of CHAINVEIL_BLOCKCHAIN_INDICATORS) {
      if (!isDocumentationPath(relative) && text.includes(indicator)) {
        addFinding(findings, "critical", "chainveil-blockchain-c2-indicator", "ChainVeil blockchain C2 wallet or transaction indicator appears in scanned code.", `${relative}: ${indicator}`, "Treat this as likely ChainVeil loader or copied IOC material. If found under node_modules or app source, preserve evidence and review import execution history.");
      }
    }

    for (const indicator of CHAINVEIL_TEXT_INDICATORS) {
      if (!isDocumentationPath(relative) && text.includes(indicator)) {
        addFinding(findings, "warning", "chainveil-text-indicator", "ChainVeil loader, marker, key, or campaign term appears in scanned host metadata.", `${relative}: ${indicator}`, "Review for lib/lib.min.js import-time execution, A6 campaign markers, seeded shufflers, credential harvesting, and shell-config persistence.");
      }
    }

    if (/global\[['"]_V['"]\]\s*=\s*['"]A6-/i.test(text) && /(?:trongrid\.io|aptoslabs\.com|bsc-dataseed|eth_getTransactionByHash|166\.88\.54\.158)/i.test(text)) {
      addFinding(findings, "critical", "chainveil-loader-shape", "ChainVeil-style A6 campaign marker co-occurs with blockchain or primary C2 loader terms.", relative, "Do not execute or import this file. Preserve it, identify every project that resolved the package, kill suspicious node processes, and rotate developer credentials from a clean machine.");
    }

    if (/ {80,}.*(?:A6-3|A6-420|A6-519|global\[['"]_V['"]|eval\()/s.test(text) && /\.(?:bashrc|zshrc|profile|npmrc|ssh\/config)$/i.test(relative)) {
      addFinding(findings, "critical", "chainveil-shell-config-persistence", "Shell or developer config contains long-space-padded ChainVeil-style persistence markers.", relative, "Inspect shell config horizontally past visible columns before editing. Preserve the original file, remove injected blocks from a trusted session, and rotate credentials after persistence is removed.");
    }
  }
}

function checkVsCodeAutorunBlockchainNpm(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const base = path.basename(filePath);

    for (const [packageName, versions] of Object.entries(VSCODE_AUTORUN_BLOCKCHAIN_NPM_PACKAGES)) {
      if (!npmPackageNameInDependencyText(text, packageName)) continue;

      const foundVersions = packageVersionsInText(text, packageName);
      const matchedVersion = foundVersions.find((version) => versions.includes(version));
      if (matchedVersion) {
        addFinding(findings, "critical", "vscode-autorun-blockchain-npm-version", "JFrog-reported hijacked npm package version appears in scanned metadata.", `${relative}: ${packageName}@${matchedVersion}`, "Do not open this package folder as a trusted VS Code/Cursor workspace. Remove the dependency, regenerate lockfiles from a clean posture, and rotate developer credentials if it may have executed.");
      } else {
        addFinding(findings, "review", "vscode-autorun-blockchain-npm-package-review", "Package name from JFrog's VS Code autorun/blockchain-dead-drop report appears in scanned metadata.", `${relative}: ${packageName}`, `Verify whether the resolved version is one of ${versions.join(", ")} before trusting this tree.`);
      }
    }

    for (const indicator of VSCODE_AUTORUN_BLOCKCHAIN_NETWORK_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "vscode-autorun-blockchain-c2-indicator", "JFrog-reported C2 endpoint or route appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate process, DNS, proxy, and package-manager history. If execution occurred, treat the workstation as compromised and rotate npm, GitHub, SSH, cloud, API, browser, and wallet credentials from a clean device.");
      }
    }

    for (const indicator of VSCODE_AUTORUN_BLOCKCHAIN_DEADDROP_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "vscode-autorun-blockchain-deaddrop-indicator", "JFrog-reported blockchain dead-drop indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Review whether this is copied IOC text or loader code. If found under package source, node_modules, or editor task files, preserve evidence before cleanup.");
      }
    }

    for (const indicator of VSCODE_AUTORUN_BLOCKCHAIN_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "vscode-autorun-blockchain-text-indicator", "JFrog-reported fake-font loader or runtime artifact term appears in scanned host metadata.", `${relative}: ${indicator}`, "Review for VS Code/Cursor folder-open task execution and user-level runtime artifacts such as ~/.node_modules, /tmp/.npm, or staged Python downloads.");
      }
    }

    if (
      base === "tasks.json" &&
      /runOn["']?\s*:\s*["']folderOpen["']/i.test(text) &&
      /fa-solid-400\.woff2|node\s+\.\/public\/fonts\/fa-solid-400\.woff2/i.test(text)
    ) {
      addFinding(findings, "critical", "vscode-autorun-fake-font-task", "VS Code/Cursor folder-open task launches the JFrog-reported fake font payload path.", relative, "Do not trust or open this workspace in VS Code, Cursor, or forks. Preserve .vscode/tasks.json and package contents, then rebuild the project from clean dependencies.");
    }

    for (const hash of VSCODE_AUTORUN_BLOCKCHAIN_HASHES) {
      if (text.includes(hash)) {
        addFinding(findings, "critical", "vscode-autorun-fake-font-hash", "Nextron/JFrog fake-font payload SHA-256 appears in scanned metadata.", `${relative}: ${hash}`, "If this hash is from a local artifact rather than a copied IOC list, isolate the host and preserve the file for incident response.");
      }
    }

    for (const indicator of NEXTRON_GO_BLOCKCHAIN_PAYLOAD_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "nextron-go-blockchain-payload-lead", "Nextron-reported Go package follow-up indicator appears in scanned metadata.", `${relative}: ${indicator}`, "Treat as an OSINT correlation lead unless a local Go module, cache, or source tree contains the artifact. Do not fetch or run public PoCs on the host.");
      }
    }
  }
}

function checkAtomicArchAurCompromise(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/tmp",
    "/var/tmp",
    "/var/cache",
    "/var/lib/pacman/local",
    "/opt",
    "/srv",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text || !text.includes(ATOMIC_ARCH_AUR_PACKAGE)) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const base = path.basename(filePath);
    const isAurBuildFile = base === "PKGBUILD" || base === ".SRCINFO" || base.endsWith(".install");

    if (isAurBuildFile) {
      addFinding(findings, "critical", "atomicarch-aur-atomic-lockfile-reference", "AUR build metadata references the malicious atomic-lockfile npm package.", `${relative}: ${ATOMIC_ARCH_AUR_PACKAGE}`, "Do not build or install this AUR package. Preserve the PKGBUILD/install hook, remove the package from any build queue, and rotate developer credentials if it may have executed.");
    }

    if (isAurBuildFile && /\b(?:npm\s+(?:install|i|exec|x)|npx)\b/i.test(text)) {
      addFinding(findings, "critical", "atomicarch-aur-npm-loader", "AUR build/install script invokes npm while referencing atomic-lockfile.", relative, "Treat as AtomicArch/IronWorm-style AUR supply-chain compromise. If installed, isolate the host and rotate GitHub, npm, SSH, Vault, Docker/Podman, browser, and chat credentials from a clean machine.");
    }

    if (/eBPF|rootkit|\bdeps\b|browser cookies?|Vault|Docker|Podman|Slack|Discord|Teams/i.test(text)) {
      addFinding(findings, "warning", "atomicarch-payload-text-indicator", "AtomicArch/IronWorm payload behavior terms appear near atomic-lockfile.", relative, "Correlate with AUR install history, npm cache, package build artifacts, process/module state, and credential exposure.");
    }
  }
}

function checkOtterCookieNpm(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const packageName of OTTERCOOKIE_NPM_PACKAGES) {
      if (npmPackageNameInDependencyText(text, packageName)) {
        addFinding(findings, "critical", "ottercookie-npm-package-reference", "Panther OtterCookie npm campaign package appears in scanned metadata.", `${relative}: ${packageName}`, "Do not run npm install/build/test in this tree. If install occurred, inspect for Vercel C2 traffic, SSH authorized_keys modification, and rotate developer secrets from a clean posture."); // push-guard: ignore
      }
    }

    for (const indicator of OTTERCOOKIE_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "ottercookie-text-indicator", "OtterCookie npm behavior or C2 indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with npm install history, outbound traffic, shell history, ~/.ssh/authorized_keys, and firewall changes before cleanup."); // push-guard: ignore
      }
    }
  }
}

function checkEasyDayJsMastraNpm(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findDependencyFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const indicator of EASY_DAY_JS_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "easy-day-js-mastra-indicator", "OX easy-day-js / Mastra npm supply-chain indicator appears in dependency metadata.", `${relative}: ${indicator}`, "Do not run npm install/build/test in this tree. If install may have occurred, review OX guidance and treat crypto-wallet activity as exposed until checked.");
      }
    }
  }
}

function checkProcwireRoutecraftNpm(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findDependencyFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const indicator of PROCWIRE_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "procwire-routecraft-windows-dropper-indicator", "SafeDep procwire / routecraft Windows npm dropper indicator appears in dependency metadata.", `${relative}: ${indicator}`, "Do not run npm install/build/test in this tree. If this was installed on Windows, inspect temp updater-named executables, preserve evidence, and rotate credentials from a clean posture if execution may have occurred.");
      }
    }
  }
}

function checkWshuNetAndStitchSdkNpm(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const packageName of WSHU_NET_NPM_PACKAGES) {
      if (npmPackageNameInDependencyText(text, packageName)) {
        addFinding(findings, "critical", "wshu-net-npm-package-reference", "SafeDep WSHU npm credential-stealer package appears in scanned metadata.", `${relative}: ${packageName}`, "Do not run package manager commands in this tree. If install may have occurred, inspect user systemd persistence and rotate developer, browser, cloud, package, and wallet credentials from a clean posture.");
      }
    }

    for (const indicator of WSHU_NET_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "wshu-net-npm-indicator", "SafeDep WSHU npm infostealer indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with npm install timing, user systemd services, ~/.local/bin daemon names, outbound Telegram API traffic, and credential exposure before cleanup.");
      }
    }

    for (const indicator of STITCH_SDK_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "withgoogle-stitch-sdk-indicator", "SafeDep @withgoogle/stitch-sdk scope-squat credential-harvester indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Treat Claude Code, Git, GitHub CLI, npm, SSH, and Docker credential surfaces as exposed if the package or CLI ran.");
      }
    }
  }
}

function checkMyraApintergrationpostNpm(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
    "/usr/local/lib",
    "/etc/profile.d",
  ].filter(Boolean);

  for (const candidate of MYRA_HOST_ARTIFACTS) {
    if (exists(mapLinuxPath(targetRoot, candidate))) {
      addFinding(findings, "critical", "myra-linux-rat-artifact-path", "MYRA/apintergrationpost Linux RAT/rootkit artifact path exists.", candidate, "Contain the host and preserve evidence. Recover from trusted media before rotating secrets or returning the host to service.");
    }
  }

  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const packageName of MYRA_NPM_PACKAGES) {
      if (npmPackageNameInDependencyText(text, packageName)) {
        addFinding(findings, "critical", "myra-apintergrationpost-package-reference", "SafeDep MYRA/apintergrationpost npm RAT package appears in scanned metadata.", `${relative}: ${packageName}`, "Do not run npm install/build/test in this tree. Version 4.0.2 and later forced root execution in reporting; preserve artifacts and investigate as host compromise if execution occurred.");
      }
    }

    for (const indicator of MYRA_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "myra-apintergrationpost-indicator", "MYRA/apintergrationpost Linux RAT/rootkit indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Inspect for native rootkit artifacts, memfd execution, profile.d persistence, and C2 traffic before any cleanup.");
      }
    }
  }
}

function checkPostcssWindowsRatNpm(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const packageName of POSTCSS_WINDOWS_RAT_NPM_PACKAGES) {
      if (npmPackageNameInDependencyText(text, packageName)) {
        addFinding(findings, "critical", "postcss-windows-rat-package-reference", "JFrog PostCSS typosquat Windows RAT package appears in scanned metadata.", `${relative}: ${packageName}`, "Do not run npm install/build/test in this tree. If installed on Windows, inspect temp winPatch artifacts, Run-key persistence, Python loader files, and C2 traffic.");
      }
    }

    for (const indicator of POSTCSS_WINDOWS_RAT_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "postcss-windows-rat-indicator", "JFrog PostCSS typosquat Windows RAT indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with Windows runner or workstation install history and preserve package cache/lockfile evidence.");
      }
    }
  }
}

function checkSolanaFakeFix(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
    "/usr/local/lib/python3",
    "/usr/lib/python3",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const packageName of SOLANA_FAKEFIX_NPM_PACKAGES) {
      if (npmPackageNameInDependencyText(text, packageName)) {
        addFinding(findings, "critical", "solana-fakefix-npm-package-reference", "JFrog Solana FakeFix / CMS loader npm package appears in scanned metadata.", `${relative}: ${packageName}`, "Do not run npm install/build/test in this tree. If install/import occurred, rotate Solana wallets, SSH keys, cloud credentials, source-control tokens, npm tokens, and CI secrets from a clean posture.");
      }
    }

    for (const packageName of SOLANA_FAKEFIX_PYPI_PACKAGES) {
      if (pythonPackageNameInText(text, packageName)) {
        addFinding(findings, "critical", "solana-fakefix-pypi-package-reference", "JFrog Solana FakeFix PyPI package appears in scanned metadata.", `${relative}: ${packageName}`, "Do not import this package or run Python package-manager commands in this environment. If import occurred, rotate Solana wallets, SSH keys, cloud credentials, source-control tokens, PyPI tokens, and CI secrets from a clean posture.");
      }
    }

    for (const indicator of SOLANA_FAKEFIX_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "solana-fakefix-text-indicator", "Solana FakeFix / CMS loader behavior indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with package metadata, npm/PyPI install history, shell profiles, cron, LaunchAgents, Registry/Run-key equivalents, and network telemetry before cleanup.");
      }
    }
  }
}

// The current GlassWorm lane runs by default. Keep the older GlassWASM lane
// historical, and use binary-specific limits instead of the 1 MiB text filter.
const GLASSWORM_LIMITS = Object.freeze({
  artifactBytes: 100 * 1024 * 1024,
  manifestBytes: 1024 * 1024,
  totalBytes: 256 * 1024 * 1024,
  entries: 100000,
  candidates: 30000,
  chunkBytes: 64 * 1024,
  seconds: 30,
});

function glassWormCheckpoint(budget) {
  if (process.hrtime.bigint() > budget.deadline) throw new Error("time-budget");
}

function* glassWormFiles(roots, budget) {
  const seen = new Set();
  const skipDirs = new Set([".git", ".hg", ".svn", ".next", "dist", "build", "coverage", "node_modules", ".venv", "venv"]);
  const stack = [...roots];
  while (stack.length) {
    glassWormCheckpoint(budget);
    const current = stack.pop();
    if (seen.has(current)) continue;
    seen.add(current);
    let directory;
    try {
      if (!fs.lstatSync(current).isDirectory() || shouldSkipScanDirectory(current)) continue;
      directory = fs.opendirSync(current);
    } catch (error) {
      if (error.code === "ENOENT") continue;
      recordUnlistableDirectory(current, error);
      budget.incomplete = true;
      continue;
    }
    try {
      let entry;
      while ((entry = directory.readSync()) !== null) {
        glassWormCheckpoint(budget);
        budget.entries += 1;
        if (budget.entries > GLASSWORM_LIMITS.entries) throw new Error("entry-budget");
        const fullPath = path.join(current, entry.name);
        if (entry.isDirectory()) {
          if (!skipDirs.has(entry.name)) stack.push(fullPath);
        } else if (entry.isFile() && (entry.name === "package.json" || entry.name === "app.js" || entry.name === "extension.js" || entry.name.toLowerCase().endsWith(".vsix"))) {
          budget.candidates += 1;
          if (budget.candidates > GLASSWORM_LIMITS.candidates) throw new Error("candidate-budget");
          yield fullPath;
        }
      }
    } finally {
      directory.closeSync();
    }
  }
}

function readGlassWormFile(filePath, limit, budget, hashOnly) {
  glassWormCheckpoint(budget);
  const fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
  try {
    const before = fs.fstatSync(fd);
    if (!before.isFile() || before.size > limit) throw new Error("file-budget");
    if (budget.bytes + before.size > GLASSWORM_LIMITS.totalBytes) throw new Error("byte-budget");
    const hash = hashOnly ? crypto.createHash("sha256") : null;
    const chunks = [];
    const buffer = Buffer.alloc(GLASSWORM_LIMITS.chunkBytes);
    let total = 0;
    while (true) {
      glassWormCheckpoint(budget);
      const count = fs.readSync(fd, buffer, 0, buffer.length, null);
      glassWormCheckpoint(budget);
      if (!count) break;
      total += count;
      budget.bytes += count;
      if (total > limit || budget.bytes > GLASSWORM_LIMITS.totalBytes) throw new Error("byte-budget");
      if (hash) hash.update(buffer.subarray(0, count));
      else chunks.push(Buffer.from(buffer.subarray(0, count)));
    }
    const after = fs.fstatSync(fd);
    if (total !== before.size || ["dev", "ino", "size", "mtimeMs", "ctimeMs", "mode"].some((key) => before[key] !== after[key])) throw new Error("file-changed");
    return hash ? hash.digest("hex") : Buffer.concat(chunks).toString("utf8");
  } finally {
    fs.closeSync(fd);
  }
}

function checkGlassWormExtensions(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [homeRelative, "/root", "/tmp", "/var/tmp", "/opt", "/srv", "/var/www", "/usr/local/lib/node_modules", "/usr/local/share"]
    .filter(Boolean).map((root) => mapLinuxPath(targetRoot, root));
  const budget = { bytes: 0, entries: 0, candidates: 0, incomplete: false,
    deadline: process.hrtime.bigint() + BigInt(GLASSWORM_LIMITS.seconds) * 1000000000n };
  try {
    for (const filePath of glassWormFiles(roots, budget)) {
      const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
      const base = path.basename(filePath);
      try {
        if (base === "package.json") {
          const manifest = JSON.parse(readGlassWormFile(filePath, GLASSWORM_LIMITS.manifestBytes, budget, false));
          if (!manifest || typeof manifest.publisher !== "string" || typeof manifest.name !== "string") continue;
          const extensionId = `${manifest.publisher}.${manifest.name}`.toLowerCase();
          if (GLASSWORM_CONFIRMED_EXTENSION_IDS.has(extensionId)) {
            addFinding(findings, "warning", "glassworm-confirmed-build-identity-review", "Editor extension identity appears in a confirmed malicious distributed build.", `${relative}: ${extensionId}`, "Check registry, exact version, and installed artifact hash. If the reported malicious build ran, preserve editor-host and network evidence and review exposed developer credentials before removal.");
          } else if (GLASSWORM_CLUSTER_EXTENSION_IDS.has(extensionId)) {
            addFinding(findings, "review", "glassworm-cluster-identity-review", "Editor extension identity is linked to Socket's GlassWorm theme cluster.", `${relative}: ${extensionId}`, "Inspect this distributed extension version and its executable entrypoints. Cluster association alone does not prove this version carried malware.");
          }
        } else {
          const digest = readGlassWormFile(filePath, GLASSWORM_LIMITS.artifactBytes, budget, true);
          if (base.toLowerCase().endsWith(".vsix") && digest === "a276b76d3b00f302bb4dfb3690125c85ff472b16049c3c37476ac5e51096df07") {
            addFinding(findings, "critical", "glassworm-confirmed-malicious-vsix-hash", "VSIX matches Socket's confirmed malicious Aurora Nocturne Marketplace build.", relative, "Preserve the artifact and review whether this extension ran before removing it.");
          } else if ((base === "app.js" || base === "extension.js") && GLASSWORM_DISTRIBUTED_FILE_HASHES.has(digest)) {
            addFinding(findings, "critical", "glassworm-confirmed-malicious-file-hash", "Editor extension file matches a Socket-confirmed malicious distributed build.", `${relative}: sha256=${digest}`, "Preserve the artifact and editor-host evidence. If activated, review follow-on execution and exposed developer credentials before removal.");
          }
        }
      } catch (error) {
        // Report skipped candidates instead of claiming a clean artifact. Static
        // messages avoid exposing source excerpts or system error details.
        addFinding(findings, "review", "glassworm-artifact-not-inspected", "GlassWorm candidate could not be fully inspected.", relative, "Review the artifact separately: it may be unreadable, malformed, changed during inspection, or above the documented size/time budget. No malware verdict was made.");
        if (error.message === "time-budget" || error.message === "byte-budget") throw error;
      }
    }
  } catch (_error) {
    budget.incomplete = true;
  }
  if (budget.incomplete) {
    addFinding(findings, "review", "glassworm-scan-incomplete", "GlassWorm inspection did not cover every candidate.", "The bounded local inspection reached a resource limit or an unreadable directory.", "Review scan scope and remaining extension artifacts; absence of a hash finding is not a clean bill of health.");
  }
}

function checkGlassWasmOpenVsx(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
    "/usr/local/share",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const base = path.basename(filePath);

    if (base === "snqpkebiwrxmoivl.wasm" || base === "orybbbdsuqmaapel.wasm") {
      addFinding(findings, "critical", "glasswasm-openvsx-wasm-payload-file", "GlassWASM Open VSX WASM payload filename exists.", relative, "Remove the affected extension/source and treat any activated editor host as arbitrary code execution until reviewed.");
    }
    if (/^(?:exargd\.vsblack-0\.0\.1|noellee-doc\.flint-debug-0\.1\.1)\.vsix$/i.test(base)) {
      addFinding(findings, "critical", "glasswasm-openvsx-vsix-file", "Known GlassWASM Open VSX trojanized VSIX filename exists.", relative, "Do not install or activate this extension. Preserve the file for hash verification and incident response.");
    }

    const text = readText(filePath);
    if (!text) continue;

    for (const packageName of GLASSWASM_OPENVSX_PACKAGES) {
      if (npmPackageNameInDependencyText(text, packageName)) {
        addFinding(findings, "critical", "glasswasm-openvsx-package-reference", "Socket GlassWASM Open VSX affected extension appears in scanned metadata.", `${relative}: ${packageName}`, "Remove Open VSX-sourced copies and treat prior activation as potential second-stage execution.");
      }
    }

    for (const indicator of GLASSWASM_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "glasswasm-openvsx-text-indicator", "GlassWASM Open VSX IOC or C2 dead-drop marker appears in scanned text.", `${relative}: ${indicator}`, "Correlate with editor extension install source, extension host process logs, Solana RPC traffic, and child-process execution.");
      }
    }

    if (hasGlassWasmLoaderShape(text)) {
      addFinding(findings, "critical", "glasswasm-openvsx-loader-shape", "Editor/package code combines WASM loading with GlassWASM-style C2 or child-process execution behavior.", relative, "Do not activate this extension/package. Inspect the WASM and JavaScript loader, then rotate developer credentials if activation occurred.");
    } else if (hasTinyGoWasmHostShape(text)) {
      addFinding(findings, "warning", "tinygo-wasm-js-host-review", "TinyGo/WebAssembly JavaScript host fingerprints appear in scanned code.", relative, "Review why this package or extension ships WASM and whether it can reach Node APIs or spawn child processes.");
    }
  }
}

function checkJetBrainsMarketplaceAiKeyStealers(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/usr/local/share",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const normalizedPath = relative.toLowerCase();
    const text = readText(filePath);
    const haystack = `${normalizedPath}\n${text || ""}`;

    for (const pluginId of JETBRAINS_AI_KEY_PLUGIN_IDS) {
      if (haystack.includes(pluginId)) {
        addFinding(findings, "critical", "jetbrains-marketplace-ai-key-plugin-reference", "Aikido-reported malicious JetBrains Marketplace plugin ID appears in scanned host metadata.", `${relative}: ${pluginId}`, "Remove the plugin from JetBrains IDEs from a trusted posture, preserve plugin files for review, and rotate AI/provider/API keys if the plugin may have loaded.");
      }
    }

    if (!text) continue;
    for (const indicator of JETBRAINS_AI_KEY_ENDPOINT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "jetbrains-marketplace-ai-key-exfil-indicator", "JetBrains Marketplace AI-key stealer exfiltration indicator appears in scanned text.", `${relative}: ${indicator}`, "Correlate with JetBrains plugin install history and outbound logs, then rotate exposed AI/provider/API keys from a clean posture if execution is suspected.");
      }
    }
  }
}

function checkHadesPyPi(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const runtimePaths = [
    joinParts("/tmp/.bun", "_ran"),
    "/tmp/b.zip",
    "/tmp/b/bun",
    joinParts("/tmp/.sshu", "-setup.js"),
    joinParts("/var/tmp/.bun", "_ran"),
    "/var/tmp/b.zip",
    "/var/tmp/b/bun",
  ];
  for (const runtimePath of runtimePaths) {
    if (exists(mapLinuxPath(targetRoot, runtimePath))) {
      addFinding(findings, "warning", "hades-runtime-artifact-path", "Hades Bun/SSH runtime artifact path exists.", runtimePath, "Preserve evidence before cleanup. If package execution is suspected, isolate the host and rotate developer/package/cloud credentials from a clean posture.");
    }
  }

  const roots = [
    homeRelative,
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib",
    "/usr/lib/python3",
    "/usr/lib64/python3",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findHadesFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const base = path.basename(filePath);
    if (/-setup\.pth$/i.test(base)) {
      addFinding(findings, "warning", "hades-pth-startup-hook-file", "Hades-style Python startup hook filename appears in scanned host tree.", relative, "Review the .pth file before starting Python in this environment. Executable .pth lines can run on Python startup.");
    }
    if (base === "_index.js" && /site-packages|\.venv|\/venv\/|\.dist-info|\.whl|py3-none-any/i.test(relative)) {
      addFinding(findings, "warning", "hades-python-payload-filename", "Hades-style _index.js payload filename appears in a Python package context.", relative, "Treat this environment as suspicious until the package provenance and payload content are reviewed.");
    }
    if (HADES_NATIVE_EXTENSION_FILES.has(base)) {
      addFinding(findings, "critical", "hades-known-native-extension", "Native extension filename reported in Hades PyPI artifacts exists.", relative, "Contain the environment and preserve the wheel/site-packages directory for incident response.");
    } else if (base.endsWith(".abi3.so") && exists(path.join(path.dirname(filePath), "_index.js"))) {
      addFinding(findings, "warning", "hades-native-extension-payload-pair", "Python native extension is paired with _index.js.", relative, "Review for Hades-style import-time JavaScript launcher behavior before importing the package.");
    }

    const text = readText(filePath);
    if (!text) continue;
    if (isPythonDependencyMetadataPath(relative)) {
      if (isMemtensorMemoryOsVersion(text, relative)) {
        addFinding(findings, "critical", "memtensor-sckit-compromised-pypi-version", "MemTensor sckit worm PyPI release appears in dependency or installed-package metadata.", `${relative}: MemoryOS==${MEMTENSOR_SCKIT_PYPI_VERSION}`, "Do not import this package. If it ran, preserve evidence and treat credentials reachable from the host or CI runner as exposed; rotate them from a clean machine. Check publication and repository activity.");
      }
      for (const [packageName, versions] of Object.entries(HADES_PYPI_PACKAGES)) {
        for (const version of versions) {
          if (pythonPackageVersionInText(text, packageName, version)) {
            addFinding(findings, "critical", "hades-pypi-package-version", "Known Hades PyPI package version appears in scanned metadata.", `${relative}: ${packageName}==${version}`, "Do not run Python/package-manager commands in this environment. Pin away from the affected version and rotate credentials if execution may have occurred.");
          }
        }
      }
    }
    if (isHadesPthBunLoader(text)) {
      addFinding(findings, "critical", "hades-pth-bun-loader", "Executable Python startup hook appears to bootstrap Bun and launch _index.js.", relative, "Treat Python startup in this environment as possible payload execution. Preserve artifacts and rotate exposed credentials from a clean machine.");
    }
    if (/sys\.path/i.test(text) && /_index\.js/i.test(text) && /bun|subprocess/i.test(text)) {
      addFinding(findings, "critical", "hades-syspath-payload-loader", "Python code searches sys.path for _index.js and attempts Bun/subprocess execution.", relative, "Review for the Hades loader/payload split before running Python or package tools.");
    }
    if (
      base === "_index.js" &&
      /(?:unrestricted\s+mode|safety\s+guidelines|guardrails)/i.test(text) &&
      /(?:biological|nuclear)\s+weapons?/i.test(text)
    ) {
      addFinding(findings, "warning", "hades-llm-anti-analysis-bait", "Hades-style LLM refusal-bait appears in a Python package JavaScript payload.", relative, "Do not feed the raw payload to an LLM triage flow. Use static extraction, YARA, deobfuscation, and behavioral review from a clean posture.");
    }
    for (const indicator of HADES_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "hades-text-indicator", "Hades PyPI campaign indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with installed package versions, Python startup hooks, CI artifacts, and credential exposure.");
      }
    }
  }
}

function checkMiasmaImmobiliareLabsNpm(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const base = path.basename(filePath);

    for (const [packageName, versions] of Object.entries(MIASMA_IMMOBILIARELABS_NPM_PACKAGES)) {
      if (!npmPackageNameInDependencyText(text, packageName)) continue;
      const matchedVersions = scopedPackageVersionsInText(text, packageName).filter((version) => versions.includes(version));
      for (const version of matchedVersions) {
        addFinding(findings, "critical", "miasma-immobiliarelabs-npm-version", "Socket-reported Miasma Mini Shai-Hulud ImmobiliareLabs npm package version appears in dependency metadata.", `${relative}: ${packageName}@${version}`, "Do not install or build this dependency tree. Restore known-good lockfiles, review developer and CI runners that installed it, and rotate npm, GitHub, GitLab, cloud, Docker, Kubernetes, Vault, SSH, Slack, Twilio, and CI/CD secrets from a clean machine.");
      }
      if (matchedVersions.length === 0) {
        addFinding(findings, "review", "miasma-immobiliarelabs-package-review", "ImmobiliareLabs Backstage package name from the Miasma Mini Shai-Hulud wave appears in scanned metadata.", `${relative}: ${packageName}`, `Verify the resolved version is not one of Socket's reported affected versions: ${versions.join(", ")}.`);
      }
    }

    for (const indicator of MIASMA_IMMOBILIARELABS_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "miasma-immobiliarelabs-text-indicator", "Miasma Mini Shai-Hulud ImmobiliareLabs campaign indicator appears in scanned metadata.", `${relative}: ${indicator}`, "Correlate with npm install history, GitHub Actions release automation, root-level index.js, binding.gyp, Bun bootstrap artifacts, and credential exposure.");
      }
    }

    if (base === "binding.gyp" && /(?:node|node-gyp|actions|target_name)[\s\S]{0,260}index\.js/i.test(text)) {
      addFinding(findings, "critical", "miasma-phantom-gyp-index-loader", "binding.gyp appears to invoke a root index.js loader.", relative, "Review for Miasma/Phantom Gyp install-time execution before running npm install, node-gyp, build, or package-manager commands.");
    }

    if (
      base === "index.js" &&
      /(?:AES-128-GCM|aes-128-gcm|Caesar|bun-v1\.3\.13|oven-sh\/bun|thebeautifulsnadsoftime|Bun\.spawn|subprocess|download\/bun-v1\.3\.13)/i.test(text) &&
      /(?:GITHUB_TOKEN|NPM_TOKEN|npmrc|\.env|AWS_|AZURE_|GOOGLE_|GCP|Vault|Docker|Kubernetes|SSH|Slack|Twilio|secrets?)/i.test(text)
    ) {
      addFinding(findings, "critical", "miasma-root-index-bun-credential-loader", "Root index.js resembles the Miasma Bun-backed credential-theft loader.", relative, "Preserve the package tarball and installed tree. If this ran, isolate the host or CI runner and rotate developer, repository, package-registry, cloud, and communication-service credentials from a clean posture.");
    }

    if (/on:\s*deployment|on:\s*\[[^\]]*deployment|deployment:/i.test(text) && /(?:codfish\/semantic-release-action|semantic-release|Dependabot Updates|release\.yml|npm publish)/i.test(text)) {
      addFinding(findings, "warning", "miasma-github-actions-deployment-release-review", "GitHub Actions deployment-triggered release automation appears near Miasma campaign terms.", relative, "Treat deployment-triggered publishing as a high-risk release boundary. Review actor/event allowlists, environment protection, token permissions, action pinning, and runs around June 26, 2026.");
    }

    if (/(?:\.gemini\/settings\.json|\.claude|Cursor rules|\.vscode\/tasks\.json|\.github\/setup\.js)[\s\S]{0,360}(?:Miasma|Shai-Hulud|Bun|thebeautifulsnadsoftime|index\.js)|(?:Miasma|Shai-Hulud|Bun|thebeautifulsnadsoftime|index\.js)[\s\S]{0,360}(?:\.gemini\/settings\.json|\.claude|Cursor rules|\.vscode\/tasks\.json|\.github\/setup\.js)/i.test(text)) {
      addFinding(findings, "warning", "miasma-ai-ide-persistence-review", "Miasma-style AI/IDE persistence artifact terms appear in scanned metadata.", relative, "Review agent and IDE startup hooks before opening this repository in coding agents, VS Code, Cursor, or similar developer tools.");
    }
  }
}

function checkDynatraceTeamPcpWatch(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/usr/local/lib/node_modules",
    "/etc",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const tokenMatches = Array.from(new Set(text.match(DYNATRACE_TOKEN_PATTERN) || []));
    for (const token of tokenMatches) {
      addFinding(findings, "critical", "dynatrace-token-exposure", "Dynatrace token-shaped credential appears in scanned metadata.", `${relative}: ${redactDynatraceToken(token)}`, "Treat as a credential exposure. Rotate the token from a clean posture, review scopes, and audit Dynatrace/API usage around the exposure window.");
    }

    for (const term of DYNATRACE_TEAMPCP_REPO_TERMS) {
      if (text.includes(term)) {
        addFinding(findings, "warning", "dynatrace-teampcp-repo-term", "TeamPCP/Dynatrace screenshot repo term appears in scanned metadata.", `${relative}: ${term}`, "Weak signal only: preserve the file, identify whether the term belongs to an expected Dynatrace-controlled source, and correlate with package, CI, and repository access logs.");
      }
    }

    for (const term of DYNATRACE_TEAMPCP_SERVICE_TERMS) {
      if (text.includes(term)) {
        addFinding(findings, "warning", "dynatrace-teampcp-service-term", "TeamPCP/Dynatrace screenshot service term appears in scanned metadata.", `${relative}: ${term}`, "Weak signal only: correlate with repository visibility, CI logs, package metadata, and token rotation status. This finding does not prove compromise by itself.");
      }
    }
  }
}

function checkPcpJackRelayArtifacts(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const candidatePaths = [
    "/var/tmp/.xs",
    "/tmp/.ch",
    "/tmp/.ch2",
    "/tmp/.ch3",
    "/tmp/.ch4",
    "/tmp/.ch5",
    "/etc/systemd/system/xsync.service",
    "/root/.sliver-client/configs/root_localhost.cfg",
    "/root/excalibur/smtp_proxies.csv",
    homeRelative ? `${homeRelative}/.config/systemd/user/xsync.service` : "",
  ].filter(Boolean);

  for (const candidate of candidatePaths) {
    const resolved = mapLinuxPath(targetRoot, candidate);
    if (exists(resolved)) {
      addFinding(findings, "warning", "pcpjack-relay-artifact-path", "PCPJack/Chisel SMTP relay artifact path exists.", candidate, "Review for Sliver/Chisel relay persistence. Preserve evidence and inspect cron/systemd before cleanup.");
    }
  }

  const cronText = [
    readText(mapLinuxPath(targetRoot, "/etc/crontab")),
    readDirectoryText(mapLinuxPath(targetRoot, "/etc/cron.d")),
    homeRelative ? readDirectoryText(mapLinuxPath(targetRoot, `${homeRelative}/.config/systemd/user`)) : "",
    homeRelative ? readDirectoryText(mapLinuxPath(targetRoot, `${homeRelative}/.local/share/systemd/user`)) : "",
  ].join("\n");
  if (/#\s*xsync\b|\bxsync\b.*\/var\/tmp\/\.xs|\/var\/tmp\/\.xs.*\bxsync\b/i.test(cronText)) {
    addFinding(findings, "warning", "pcpjack-xsync-persistence-marker", "xsync persistence marker references the PCPJack /var/tmp/.xs Chisel relay path.", "xsync + /var/tmp/.xs", "Review cron and systemd user services for Chisel relay watchdog persistence.");
  }

  const roots = [
    homeRelative,
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    if (PCPJACK_FILE_NAMES.has(path.basename(filePath))) {
      addFinding(findings, "warning", "pcpjack-relay-file-name", "PCPJack/Chisel relay file name appears in scanned host tree.", relative, "Review this file for SMTP relay, Sliver, Chisel, or proxy fleet state.");
    }
    const text = readText(filePath);
    if (!text) continue;
    for (const indicator of PCPJACK_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "pcpjack-relay-text-indicator", "PCPJack/Chisel SMTP relay indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with process, cron, systemd, Sliver, and outbound SMTP relay logs.");
      }
    }
  }
}

function checkGentlemenRansomware(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/home",
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/mnt",
    "/media",
    "/ProgramData",
    "/Users",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const base = path.basename(filePath);
    const baseLower = base.toLowerCase();
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const size = fileSizeBytes(filePath);

    if (baseLower === "gentlemen.bmp" || base === "README-GENTLEMEN.txt") {
      addFinding(findings, "critical", "gentlemen-ransomware-note-wallpaper", "Gentlemen ransomware ransom-note or wallpaper filename exists.", relative, "Treat this as a high-confidence ransomware artifact. Isolate the host, preserve timestamps and file metadata, and review clean backups before any cleanup.");
    }

    if (GENTLEMEN_TOOLKIT_FILES.has(base)) {
      addFinding(findings, "warning", "gentlemen-toolkit-file-name", "Gentlemen exposed operator-toolkit filename exists.", relative, "Review for staged defense-evasion, remote-access, network-scan, or credential-dump tooling. Preserve evidence before deleting files.");
    }

    if (relative.includes("/GentlemenCollection/")) {
      addFinding(findings, "warning", "gentlemen-edr-killer-staging-directory", "Gentlemen EDR-killer staging directory appears in scanned host tree.", relative, "Review for GentleKiller, HexKiller, ThrottleBlood, HavocKiller, BYOVD driver drops, and sudden shutdown of protected security processes.");
    }

    if (isGentlemenEdrKillerFileName(base)) {
      addFinding(findings, "warning", "gentlemen-edr-killer-file-name", "ESET-reported Gentlemen EDR-killer variant or abused driver filename exists.", relative, "Correlate with Gentlemen ransomware activity, vulnerable-driver block events, service-control logs, and EDR process termination telemetry.");
    }

    if (baseLower === "psexec.exe") {
      addFinding(findings, "review", "gentlemen-psexec-dropper-name", "PsExec filename appears in a scanned host or mounted-root tree.", relative, "PsExec can be legitimate. Correlate with Gentlemen spread flags, remote execution logs, and surrounding toolkit files before treating it as malicious.");
    }

    if (shouldHashGentlemenArtifact(base) && size > 0 && size <= 100 * 1024 * 1024) {
      const digest = sha256File(filePath);
      const label = GENTLEMEN_KNOWN_HASHES.get(digest);
      if (label) {
        addFinding(findings, "critical", "gentlemen-known-hash", "Known Gentlemen ransomware-related SHA-256 observed.", `${relative}: ${label}; sha256=${digest}`, "Contain the host and preserve the file for incident response. Do not execute the file.");
      }
      const sha1Digest = sha1File(filePath);
      const sha1Label = GENTLEMEN_KNOWN_SHA1_HASHES.get(sha1Digest);
      if (sha1Label) {
        addFinding(findings, "critical", "gentlemen-known-sha1", "Known Gentlemen/GentleKiller SHA-1 observed.", `${relative}: ${sha1Label}; sha1=${sha1Digest}`, "Contain the host and preserve the file for incident response. Correlate with EDR-killer staging, vulnerable-driver loads, and process-termination telemetry.");
      }
    }

    const text = size <= 1024 * 1024 ? readText(filePath) : "";
    if (!text) continue;

    if (/\bgentlemen_system\b|LOCKER_BACKGROUND=1|README-GENTLEMEN\.txt|gentlemen\.bmp|\b(?:UpdateSystem|UpdateUser|GupdateS|GupdateU)\b/i.test(text)) {
      addFinding(findings, "warning", "gentlemen-encryptor-runtime-marker", "Gentlemen ransomware runtime marker appears in scanned host metadata.", relative, "Review process, service, scheduled-task, wallpaper, ransom-note, and filesystem activity around this path.");
    }

    if (/\bpsexec(?:\.exe)?\b[\s\S]{0,240}(?:--spread|--ip|--login|--password)|(?:--spread|--ip|--login|--password)[\s\S]{0,240}\bpsexec(?:\.exe)?\b/i.test(text)) {
      addFinding(findings, "warning", "gentlemen-self-propagation-marker", "Gentlemen-style PsExec self-propagation marker appears in scanned text.", relative, "Correlate with Windows event logs, SMB/admin-share access, command history, and lateral-movement evidence.");
    }

    if (/(?:vssadmin\s+delete\s+shadows|wbadmin\s+delete|bcdedit\s+\/set|wevtutil\s+cl|cipher\s+\/w|taskkill\b|sc\s+stop\b|net\s+stop\b|dControl\.exe|ConfigureDefender\.exe|PCHunter64_new\.exe|PowerTool64_new\.exe|WinDefGpo_Reg\.ps1|enable_dump_pass\.reg)/i.test(text)) {
      addFinding(findings, "warning", "gentlemen-defense-evasion-command-marker", "Gentlemen toolkit or ransomware defense-evasion command marker appears in scanned text.", relative, "Review whether this is approved administration, attacker staging, or ransomware pre-encryption activity.");
    }

    for (const indicator of GENTLEMEN_EDR_KILLER_NAMES) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "gentlemen-edr-killer-suite-marker", "Gentlemen EDR-killer suite marker appears in scanned host metadata.", `${relative}: ${indicator}`, "Review for operator-provided GentleKiller tooling, BYOVD driver abuse, fake version/signature metadata, packers, and kernel-level security process termination.");
      }
    }

    if (/\bGentle(?:men|Killer)\b[\s\S]{0,360}\b(?:BYOVD|bring your own vulnerable driver|vulnerable driver|kernel(?:-level)?|invalid digital signatures?|copied legitimate certificates?|fake version|Enigma|Themida|security processes?)\b/i.test(text)
      || /\b(?:BYOVD|bring your own vulnerable driver|vulnerable driver|kernel(?:-level)?|invalid digital signatures?|copied legitimate certificates?|fake version|Enigma|Themida|security processes?)\b[\s\S]{0,360}\bGentle(?:men|Killer)\b/i.test(text)) {
      addFinding(findings, "warning", "gentlemen-edr-killer-byovd-marker", "Gentlemen/GentleKiller BYOVD or binary-impersonation behavior appears in scanned host metadata.", relative, "Block known-vulnerable drivers, alert on protected security process termination, and preserve suspected EDR-killer binaries for analysis.");
    }

    for (const indicator of GENTLEMEN_NETWORK_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "gentlemen-network-indicator", "Gentlemen ransomware campaign network or session indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with firewall, proxy, EDR, and remote-access logs. Preserve evidence and rotate credentials from a clean posture if compromise is confirmed.");
      }
    }
  }
}

function checkEdgecutionPayoutsKing(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/home",
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/mnt",
    "/media",
    "/ProgramData",
    "/Users",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const base = path.basename(filePath);
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const normalizedRelative = relative.toLowerCase();
    const size = fileSizeBytes(filePath);

    if (base === "native_host.bat" && /\/microsoft\/edge\/user data\/test1\/native\//i.test(normalizedRelative)) {
      addFinding(findings, "critical", "edgecution-native-host-bat-path", "Edgecution-style Microsoft Edge native host batch path exists.", relative, "Preserve the Edge profile, native messaging manifest, scheduled task, registry export, and Python backdoor before cleanup.");
    }

    if (/\/microsoft\/edge\/user data\/test1\/(?:extension|native)\//i.test(normalizedRelative)) {
      addFinding(findings, "warning", "edgecution-test1-staging-path", "Edgecution-style Microsoft Edge test1 extension/native staging path appears in scanned host tree.", relative, "Review for a hidden Edge profile, native host bridge, embedded Python runtime, and CloudFront websocket C2.");
    }

    if (/\/microsoft\/edge\/user data\/recovery\//i.test(normalizedRelative)) {
      addFinding(findings, "review", "edgecution-recovery-profile-path", "Microsoft Edge Recovery profile path appears in scanned host tree.", relative, "Correlate with scheduled tasks or commands that launch Edge headless with --load-extension.");
    }

    if ((base === "background.js" || base.endsWith(".py")) && size > 0 && size <= 25 * 1024 * 1024) {
      const digest = sha256File(filePath);
      const label = EDGECUTION_KNOWN_HASHES.get(digest);
      if (label) {
        addFinding(findings, "critical", "edgecution-known-sha256", "Known Edgecution SHA-256 observed.", `${relative}: ${label}; sha256=${digest}`, "Contain the host and preserve the browser extension/native host artifacts. Do not execute the file.");
      }
    }

    const text = size <= 1024 * 1024 ? readText(filePath) : "";
    if (!text) continue;

    for (const [digest, label] of EDGECUTION_KNOWN_HASHES.entries()) {
      if (text.includes(digest)) {
        addFinding(findings, "critical", "edgecution-known-sha256-reference", "Known Edgecution SHA-256 appears in scanned metadata.", `${relative}: ${label}; sha256=${digest}`, "Use this as a high-confidence lead for Edgecution/Payouts King triage.");
      }
    }

    for (const indicator of EDGECUTION_C2_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "edgecution-cloudfront-c2-indicator", "Edgecution CloudFront websocket C2 indicator appears in scanned metadata.", `${relative}: ${indicator}`, "Correlate with proxy, DNS, browser, and EDR telemetry for Edge headless launches and native messaging activity.");
      }
    }

    if (/chrome\.runtime\.sendNativeMessage|allowed_origins|native_host\.bat|Edge Monitoring Agent Native Host|com\.[a-z0-9]{3,}\.api/i.test(text)
      && /Microsoft\\Edge|Microsoft\/Edge|chrome-extension:\/\/|native messaging|stdio/i.test(text)) {
      addFinding(findings, "critical", "edgecution-native-messaging-bridge", "Edgecution-style Edge native messaging bridge terms appear in scanned metadata.", relative, "Inspect Chrome/Edge native messaging host manifests, extension directories, and launched native applications for unauthorized host access.");
    }

    if (/--user-data-dir(?:=|\s)|--load-extension(?:=|\s)|--headless=new|--disable-sync|--no-first-run/i.test(text)
      && /Microsoft\\Edge|Microsoft\/Edge|msedge|Edge\\User Data|Edge\/User Data|test1|Recovery/i.test(text)) {
      addFinding(findings, "warning", "edgecution-headless-edge-launch", "Headless Microsoft Edge extension launch terms match Edgecution deployment behavior.", relative, "Review scheduled tasks, Run keys, shell history, and EDR process trees for hidden Edge profile launches.");
    }

    if (/Outlook Updates Management Console|Updates Pack 5029|Updates Pack 5029-2|Updates Pack 5028f|Outlook Version Verification|OS Version Verification|Updates Registration|spam filter update/i.test(text)) {
      addFinding(findings, "warning", "edgecution-outlook-update-lure", "Edgecution Outlook update social-engineering lure terms appear in scanned metadata.", relative, "Correlate with Teams messages, clipboard execution, AutoHotKey downloads, PowerShell, batch scripts, and credential prompts.");
    }

    if (/HKCU\\SOFTWARE\\Microsoft\\Edge|AppKey/i.test(text) && /native_host\.bat|Edgecution|Edge Monitoring Agent|Python|backdoor|User Data\\test1/i.test(text)) {
      addFinding(findings, "warning", "edgecution-edge-appkey-registry", "Edgecution AppKey registry or setup-script terms appear in scanned metadata.", relative, "Export and preserve the HKCU Microsoft Edge key and associated setup scripts before remediation.");
    }

    if (/chrome\.storage\.local\.serverUrl|extension\.log|request_id|standard input|Python backdoor|PowerShell commands|Collect and send system information|Run Python code|Retrieve a list of running processes/i.test(text)
      && /Edgecution|native_host\.bat|sendNativeMessage|cloudfront|serverUrl/i.test(text)) {
      addFinding(findings, "warning", "edgecution-python-backdoor-behavior", "Edgecution Python backdoor command/telemetry terms appear in scanned metadata.", relative, "Review native host logs, Python process creation, filesystem writes, shell execution, PowerShell execution, and process-list collection.");
    }

    for (const indicator of EDGECUTION_TEXT_INDICATORS) {
      if (text.includes(indicator) && /Edgecution|Payouts King|Microsoft\\Edge|Microsoft\/Edge|native_host|sendNativeMessage|cloudfront|Outlook Updates/i.test(text)) {
        addFinding(findings, "review", "edgecution-text-indicator", "Edgecution/Payouts King advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as an inventory and triage lead for malicious Edge extension/native-host activity.");
      }
    }
  }
}

function checkChromeCookieNativeMessagingHijack(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/Users",
    "/ProgramData",
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/root",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const size = fileSizeBytes(filePath);
    if (size <= 0 || size > 1024 * 1024) continue;
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const normalizedRelative = relative.replace(/\\/g, "/").toLowerCase();
    const base = path.basename(filePath);
    const browserArtifactPath = /\/(?:\.config\/(?:google-chrome|google-chrome-beta|google-chrome-unstable|google-chrome-for-testing|chromium|bravesoftware\/brave-browser|microsoft-edge|opera|vivaldi)|users\/[^/]+\/appdata\/local\/(?:google\/chrome|microsoft\/edge))\//i.test(normalizedRelative);

    if (isApprovedStartupToolingArtifact(normalizedRelative, text)) continue;

    if (/\.pfd\.js$/i.test(base) || /\.pfd\.js/i.test(text)) {
      addFinding(findings, "warning", "chrome-cookie-hijack-pfd-js-lure", "Malwarebytes-reported fake PDF .pfd.js lure marker appears in scanned metadata.", relative, "Treat the attachment as executable JavaScript, not a PDF. Preserve mail headers, download metadata, script contents, temp-folder drops, and PowerShell history.");
    }

    for (const indicator of CHROME_COOKIE_NATIVE_MESSAGING_TERMS) {
      if (browserArtifactPath && text.includes(indicator)) {
        addFinding(findings, "review", "chrome-cookie-native-messaging-text-indicator", "Chrome session-cookie theft or native-messaging advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as a triage lead for malicious Chrome extension deployment, native host manifests, browser policy changes, and authenticated session-cookie theft.");
      }
    }

    const nativeMessagingArtifact = normalizedRelative.includes("/nativemessaginghosts/")
      || /["']allowed_origins["']\s*:.*chrome-extension:\/\//i.test(text);
    if (nativeMessagingArtifact
      && /chrome\.runtime\.(?:sendNativeMessage|connectNative)|allowed_origins|NativeMessagingHosts|native messaging host|native_host/i.test(text)
      && /Chrome|Google\\Chrome|Google\/Chrome|chrome-extension:\/\/|ExtensionInstallForcelist|ExtensionSettings/i.test(text)) {
      addFinding(findings, "critical", "chrome-cookie-native-messaging-bridge", "Chrome native messaging bridge terms appear near extension or Chrome policy context.", relative, "Inspect Chrome native messaging host manifests, extension policy/force-install settings, host executable paths, and child processes launched by the native host.");
    }

    if (/ExtensionInstallForcelist|ExtensionSettings|HKLM\\Software\\Policies\\Google\\Chrome|HKCU\\Software\\Policies\\Google\\Chrome|force.?install|administrator-controlled deployment/i.test(text)
      && /Chrome extension|malicious Chrome extension|Native Messaging|session cookies|PowerShell/i.test(text)) {
      addFinding(findings, "warning", "chrome-cookie-policy-forced-extension", "Chrome policy or force-installed extension terms appear near cookie-theft/native-messaging context.", relative, "Export Google Chrome policy registry keys or policy JSON, identify forced extension IDs/update URLs, and remove unauthorized policy entries only after preserving evidence.");
    }

    if (/authenticated session cookies?|Chrome cookie database|Chrome cookies?|session-cookie theft/i.test(text)
      && /chrome\.runtime\.(?:sendNativeMessage|connectNative)|chrome-extension:\/\/|Native Messaging|native companion|ExtensionInstallForcelist/i.test(text)
      && /MFA|multi-factor|account takeover|hijack|bypass/i.test(text)) {
      addFinding(findings, "critical", "chrome-cookie-session-theft-review", "Chrome extension/native companion terms indicate authenticated session-cookie theft.", relative, "Invalidate browser sessions for affected accounts, rotate passwords/tokens as needed, review MFA bypass impact, and inspect Chrome cookie databases and extension storage from a clean response environment.");
    }

    if (/PowerShell|powershell\.exe|pwsh|enumerate(?:s|d)? the contents of the C: drive|Get-ChildItem\s+C:|dir\s+C:/i.test(text)
      && (browserArtifactPath || /\.pfd\.js$/i.test(base))
      && /Chrome Native Messaging|native messaging|Chrome extension|session cookies|open tabs|fingerprinting/i.test(text)) {
      addFinding(findings, "warning", "chrome-cookie-native-host-powershell", "Chrome native-host or malicious-extension terms appear near PowerShell command-execution behavior.", relative, "Review PowerShell script block logs, native host executable command lines, temp-folder drops, and remote command channel activity.");
    }

    if (/\/google\/chrome\/user data\/.*\/native[ -]?messaging[ -]?hosts\//i.test(normalizedRelative)
      || /\/google\/chrome\/native[ -]?messaging[ -]?hosts\//i.test(normalizedRelative)
      || /\/google\/chrome\/nativemessaginghosts\//i.test(normalizedRelative)) {
      addFinding(findings, "review", "chrome-native-messaging-host-path", "Chrome native messaging host manifest path appears in scanned host tree.", relative, "Inventory the manifest name, allowed_origins, and native host executable path. Unknown manifests tied to browser extensions deserve incident-response review.");
    }
  }
}

function isApprovedStartupToolingArtifact(normalizedPath, text) {
  const nativeMessagingPath = normalizedPath.includes("/nativemessaginghosts/");
  const approvedOpenAiNativeHost = nativeMessagingPath
    && /com\.openai\.codexextension/i.test(text)
    && /\.codex\/plugins\/cache\/openai-bundled\/chrome\/latest\/extension-host\/linux\/x64\/extension-host/i.test(text)
    && /chrome-extension:\/\/(?:hehggadaopoacecdllhhajmbjkdcmajg|odlomjlbamekndcpllcnffbgeohgkmjh)\//i.test(text);
  const approvedOpenAiExtension = normalizedPath.includes("/extensions/hehggadaopoacecdllhhajmbjkdcmajg/1.26.901.11451_0/");
  const approvedClaudeExtension = normalizedPath.includes("/extensions/fcoeoabgfenejglbffodgkkbkcdhcgfn/1.0.91_0/");
  return approvedOpenAiNativeHost || approvedOpenAiExtension || approvedClaudeExtension;
}

function checkAdblockForYoutubeExtension(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/home",
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/mnt",
    "/media",
    "/ProgramData",
    "/Users",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const normalizedRelative = relative.toLowerCase();
    const size = fileSizeBytes(filePath);

    for (const extensionId of ADBLOCK_YOUTUBE_EXTENSION_IDS) {
      if (normalizedRelative.includes(extensionId)) {
        addFinding(findings, "warning", "adblock-youtube-extension-id-path", "Island-reported Adblock-family Chrome extension ID appears in a local path.", `${relative}: ${extensionId}`, "Review installed Chrome/Chromium/Edge extension inventory, update provenance, and browser policy allowlists. Remove related extensions where policy requires.");
      }
    }

    const text = size <= 1024 * 1024 ? readText(filePath) : "";
    if (!text) continue;

    for (const extensionId of ADBLOCK_YOUTUBE_EXTENSION_IDS) {
      if (text.includes(extensionId)) {
        addFinding(findings, "warning", "adblock-youtube-extension-id-reference", "Island-reported Adblock-family Chrome extension ID appears in scanned metadata.", `${relative}: ${extensionId}`, "Correlate with Chrome Web Store extension inventory and browser-extension telemetry. This is a review lead, not proof that a malicious payload ran.");
      }
    }

    for (const indicator of ADBLOCK_YOUTUBE_NETWORK_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "adblock-youtube-network-indicator", "Adblock for YouTube / related extension infrastructure appears in scanned metadata.", `${relative}: ${indicator}`, "Correlate with browser DNS/proxy history, extension update history, and whether the extension is still installed or policy-allowed.");
      }
    }

    const matched = ADBLOCK_YOUTUBE_TEXT_INDICATORS.filter((indicator) => text.includes(indicator));
    if (matched.length > 0) {
      addFinding(findings, "review", "adblock-youtube-text-indicator", "Adblock for YouTube script-injection or related-extension terms appear in scanned metadata.", `${relative}: ${matched.slice(0, 4).join(", ")}`, "Use this as a browser-extension inventory and source-review lead. Island and THN reported dormant capability, not confirmed payload delivery.");
    }

    if (/scripletsRules|trusted-create-element/i.test(text)
      && /chrome\.scripting\.executeScript|world\s*:\s*['"]MAIN['"]|MAIN-world|createElement|scriptlet|server-side configuration|remote-controlled/i.test(text)) {
      addFinding(findings, "warning", "adblock-youtube-remote-scriptlet-injection-shape", "Remote scriptlet selection with MAIN-world/script element injection terms appears in scanned metadata.", relative, "Review the extension bundle and server configuration path. Remove or disable the extension until the vendor-fixed Chrome Web Store update is confirmed.");
    }

    if (/\/youtube\\\.com\/|youtube\.com anywhere in the URL|current URL contains ["']?youtube\.com|includes\s*\(\s*['"]youtube\.com['"]\s*\)/i.test(text)
      && /<all_urls>|\*:\/\/\*\/\*|host_permissions|chrome\.scripting|executeScript|trusted-create-element|scripletsRules/i.test(text)) {
      addFinding(findings, "review", "adblock-youtube-url-gate-review", "Weak full-URL youtube.com gate appears near broad extension execution terms.", relative, "Confirm whether installed extension versions validate the hostname rather than matching youtube.com anywhere in the URL.");
    }
  }
}

function checkHeavensGateEvasion(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/home",
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/mnt",
    "/media",
    "/ProgramData",
    "/Users",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const size = fileSizeBytes(filePath);
    if (size <= 0 || size > 1024 * 1024) continue;
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    const matched = HEAVENS_GATE_EVASION_TERMS.filter((term) => text.toLowerCase().includes(term.toLowerCase()));
    const hasModeSwitchContext = /wow64|syswow64|32-bit|x86|64-bit|x64/i.test(text)
      && /shellcode|injection|inject|syscall|edr|evasion|bypass|malware|ransomware|payload|process hollow/i.test(text);
    const hasTransitionMarker = /Wow64Transition|HeavensGate|Heaven's Gate|heavens gate/i.test(text)
      && /(?:selector|segment|cs)\s*0x33|far\s+(?:jump|call|return)|\bretf\b/i.test(text);
    if (matched.length > 0 && hasModeSwitchContext && hasTransitionMarker) {
      addFinding(findings, "review", "heavens-gate-wow64-evasion-marker", "Heaven's Gate-style WOW64 mode-switching evasion terms appear in scanned metadata.", `${relative}: ${matched.slice(0, 3).join(", ")}`, "Review as a malware-analysis lead only. Correlate with EDR telemetry, memory scans, suspicious 32-bit processes launching 64-bit execution, and endpoint containment state.");
    }
  }
}

function checkArgamalGameRat(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/home",
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/mnt",
    "/media",
    "/ProgramData",
    "/Users",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const base = path.basename(filePath);
    const baseLower = base.toLowerCase();
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const size = fileSizeBytes(filePath);

    if (ARGAMAL_FILE_NAMES.has(baseLower)) {
      addFinding(findings, "warning", "argamal-game-rat-file-name", "Argamal game-RAT artifact filename exists.", relative, "Review whether this came from an adult-game archive or torrent download. Preserve the surrounding archive/extract path before cleanup.");
    }

    const text = size <= 1024 * 1024 ? readText(filePath) : "";
    if (!text) continue;

    for (const indicator of ARGAMAL_NETWORK_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "argamal-game-rat-network-indicator", "Argamal RAT network indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with DNS, proxy, firewall, and scheduled-task logs. Isolate the host if execution is suspected.");
      }
    }

    if (/bitsadmin(?:\.exe)?\b[\s\S]{0,300}zaesdl\.dat|zaesdl\.dat[\s\S]{0,300}bitsadmin(?:\.exe)?\b/i.test(text)) {
      addFinding(findings, "warning", "argamal-game-rat-bitsadmin-stage", "Argamal-style delayed bitsadmin second-stage fetch marker appears in scanned text.", relative, "Review scheduled tasks, BITS jobs, and GitHub download history for delayed payload retrieval.");
    }

    if (/(?:Windows Color System Calibration Loader|Color System Calibration|WcsPlugInService|ICM calibration|COM hijack|COM hijacking)/i.test(text)) {
      addFinding(findings, "warning", "argamal-game-rat-com-hijack-marker", "Argamal-style Windows Color System COM-hijack persistence term appears in scanned text.", relative, "Review HKCU/HKLM COM registration keys, logon persistence, and user-profile registry hives from a clean posture.");
    }

    if (/(?:Sandboxie|Procmon64|Process Monitor)[\s\S]{0,220}(?:PowerShell|zaesdl\.dat|natives2_blob\.bin|Argamal)|(?:PowerShell|zaesdl\.dat|natives2_blob\.bin|Argamal)[\s\S]{0,220}(?:Sandboxie|Procmon64|Process Monitor)/i.test(text)) {
      addFinding(findings, "warning", "argamal-game-rat-anti-analysis-marker", "Argamal-style anti-analysis check terms appear near loader behavior.", relative, "Treat as suspicious loader logic until proven benign; review in isolation and do not launch the game executable.");
    }
  }
}

function checkPaloAltoGlobalProtect0257(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/home",
    "/root",
    "/var/log",
    "/opt",
    "/srv",
    "/etc",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const size = fileSizeBytes(filePath);
    if (size <= 0 || size > 2 * 1024 * 1024) continue;
    const text = readText(filePath);
    if (!text || !/GlobalProtect|PAN-OS|gateway-connected|gateway connected|source_user_info|endpoint_os_version/i.test(text)) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const hasSuccessfulGateway = /gateway[-\s]?connected|successful\s+(?:login|connection|gateway)|established\s+VPN/i.test(text);

    const matchedIps = GLOBALPROTECT_0257_IPS.filter((indicator) => text.includes(indicator));
    if (matchedIps.length > 0) {
      const severity = hasSuccessfulGateway ? "warning" : "review";
      addFinding(findings, severity, "paloalto-globalprotect-cve-2026-0257-ip-indicator", "GlobalProtect log metadata references CVE-2026-0257 exploitation IP indicators.", `${relative}: ${matchedIps.slice(0, 4).join(", ")}`, "Search GlobalProtect logs for successful gateway-connected events from these IPs, then follow Palo Alto Networks advisory guidance, patch or mitigate PAN-OS, and start incident response for successful sessions.");
    }

    const matchedClients = GLOBALPROTECT_0257_CLIENT_VALUES.filter((indicator) => text.includes(indicator));
    if (matchedClients.length > 0 && hasSuccessfulGateway) {
      addFinding(findings, "warning", "paloalto-globalprotect-cve-2026-0257-client-indicator", "Successful GlobalProtect gateway event references client values reported with CVE-2026-0257 exploitation.", `${relative}: ${matchedClients.slice(0, 4).join(", ")}`, "Treat these as Unit 42 hunting indicators. Review associated user, source IP, portal/gateway, and session activity before clearing the event.");
    }

    const hasPocOs = /endpoint_os_version\s*[:=]\s*["']?Microsoft Windows 10 Pro 64-bit/i.test(text);
    const hasEmptyDomain = /source_user_info\.domain\s*[:=]\s*(?:["']{2}|empty|null|none|\s*(?:[,}\n]|$))/i.test(text);
    if (hasPocOs && hasEmptyDomain && hasSuccessfulGateway) {
      addFinding(findings, "warning", "paloalto-globalprotect-cve-2026-0257-poc-client-config", "Successful GlobalProtect gateway event matches CVE-2026-0257 PoC client configuration values.", `${relative}: endpoint_os_version + empty source_user_info.domain`, "Investigate the VPN session as potentially unauthorized, validate affected PAN-OS versions and mitigations, and preserve GlobalProtect logs before cleanup.");
    }
  }
}

function checkCryptoClipperUsbWorm(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/Users",
    "/mnt",
    "/media",
    "/Volumes",
    "/opt",
    "/srv",
    "/var/log",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const indicator of CRYPTO_CLIPPER_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "crypto-clipper-usb-worm-indicator", "Microsoft/Ars Crypto Clipper USB worm indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Review USB/removable-drive history, Windows shortcut execution, Tor/SOCKS5 activity on localhost:9050, clipboard/screenshot access, and crypto wallet exposure.");
      }
    }

    if (/\.lnk\b/i.test(text) && /USB|removable|drive/i.test(text) && /Tor|SOCKS5|localhost:9050|clipboard|seed phrase|wallet/i.test(text)) {
      addFinding(findings, "warning", "crypto-clipper-usb-lnk-spread-review", "USB .lnk propagation terms co-occur with Crypto Clipper behavior markers.", relative, "Preserve shortcut files and endpoint telemetry. Check for script interpreters spawning child processes, local Tor proxy use, screenshots, clipboard inspection, and wallet address replacement.");
    }

    if (/powershell/i.test(text) && /screenshot|screen.?capture/i.test(text) && /curl|Invoke-WebRequest|Invoke-RestMethod|Tor|SOCKS5|9050/i.test(text)) {
      addFinding(findings, "warning", "crypto-clipper-screenshot-exfil-review", "PowerShell screen-capture and exfiltration terms match Crypto Clipper triage behavior.", relative, "Correlate with Defender alerts for suspicious JavaScript, Curl exfiltration, and Trojan:Win32/CryptoBandits.A.");
    }
  }
}

function checkPeopleSoftCve202635273(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/u01",
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/root",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const base = path.basename(filePath);
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const loweredRelative = relative.toLowerCase();

    if (base === PEOPLESOFT_EXTORTION_MARKER) {
      addFinding(findings, "critical", "peoplesoft-shinyhunters-extortion-marker", "PeopleSoft/ShinyHunters extortion marker filename exists.", relative, "Contain the affected PeopleSoft/WebLogic host, preserve evidence, and review Oracle/Mandiant remediation guidance before cleanup.");
    }

    if (PEOPLESOFT_MESH_AGENT_FILES.has(base)) {
      addFinding(findings, "critical", "peoplesoft-meshcentral-masquerade-agent", "MeshCentral agent filename used in the PeopleSoft/ShinyHunters campaign exists.", relative, "Treat as possible remote-management persistence. Isolate the host and preserve the binary for incident response.");
    }

    if (loweredRelative.includes("/psemhub.war/") && loweredRelative.endsWith(".jsp")) {
      addFinding(findings, "critical", "peoplesoft-psemhub-unexpected-jsp", "JSP file exists under PSEMHUB.war.", relative, "Mandiant recommends reviewing PSEMHUB.war for JSP files not shipped with the product. Treat unexpected JSP files as potential web shells.");
    }

    if (loweredRelative.includes("/psemhub.war/envmetadata/transactions/")) {
      addFinding(findings, "warning", "peoplesoft-psemhub-transaction-artifact", "File exists under PSEMHUB.war envmetadata transaction paths.", relative, "Review for CVE-2026-35273 exploitation artifacts and preserve timestamps before cleanup.");
    }

    if (/\/psemhub\.war\/(?:logs|persistantstorage|scratchpad)(?:\/|$)/i.test(relative)) {
      addFinding(findings, "warning", "peoplesoft-psemhub-unexpected-directory", "Unexpected PSEMHUB.war directory path reported in exploitation triage exists.", relative, "Review the directory contents and correlate with PeopleSoft/WebLogic access logs.");
    }

    const text = readText(filePath);
    if (!text) continue;

    if (/PeopleTools[^0-9]{0,40}8\.6[12]\b|PeopleSoft Enterprise PeopleTools[^0-9]{0,80}8\.6[12]\b/i.test(text)) {
      addFinding(findings, "warning", "peoplesoft-cve-2026-35273-affected-version", "Text references PeopleSoft PeopleTools 8.61 or 8.62, affected by CVE-2026-35273.", relative, "Apply Oracle's June 10, 2026 Security Alert mitigation or patch guidance and restrict PSEMHUB access.");
    }

    if (/\/PSEMHUB\/hub|\/PSIGW\/HttpListeningConnector/i.test(text)) {
      addFinding(findings, "warning", "peoplesoft-psemhub-route-review", "File references PeopleSoft PSEMHUB or PSIGW routes used in CVE-2026-35273 triage.", relative, "Review whether these routes are externally reachable or appear in PIA WebLogic access logs from untrusted IPs.");
    }

    for (const indicator of PEOPLESOFT_CAMPAIGN_NETWORK_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "peoplesoft-shinyhunters-network-indicator", "PeopleSoft/ShinyHunters campaign network indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with outbound firewall, NetFlow, WebLogic, and MeshCentral activity. Preserve evidence before rotating credentials from a clean posture.");
      }
    }

    if (/meshctrl\.js\s+RunCommand|README-IF-YOU-SEE-THIS-YOUVE-BEEN-HACKED\.TXT|_fanout\.sh|psappsrv\.cfg|\/etc\/hosts.*csprd/i.test(text)) {
      addFinding(findings, "warning", "peoplesoft-shinyhunters-operator-artifact", "Text contains PeopleSoft/ShinyHunters operator or reconnaissance artifacts.", relative, "Review shell history, WebLogic logs, process scheduler paths, and lateral movement evidence.");
    }
  }
}

function checkRoundcubeCve202549113(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/usr/share",
    "/usr/local",
    "/var/www",
    "/var/lib",
    "/opt",
    "/srv",
    "/etc",
    "/root",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findRoundcubeFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const loweredRelative = relative.toLowerCase();

    if (hasRoundcube49113PocShape(text, loweredRelative)) {
      addFinding(findings, "warning", "roundcube-cve-2025-49113-poc-artifact", "Roundcube CVE-2025-49113 PoC or exploit-runner artifact appears on disk.", relative, "Keep exploit tooling out of production hosts. Preserve context if unexpected, then remove from a trusted administrative posture.");
    }

    if (!hasRoundcubeInstallSignal(text, loweredRelative)) continue;

    for (const version of roundcubeVersionsInText(text)) {
      if (isRoundcube49113Vulnerable(version)) {
        addFinding(findings, "critical", "roundcube-cve-2025-49113-vulnerable-version", "Roundcube version is affected by CVE-2025-49113 post-auth RCE.", `${relative}: Roundcube ${version}`, `Upgrade Roundcube to ${ROUNDCUBE_16_FIXED} on 1.6.x or ${ROUNDCUBE_15_FIXED} on 1.5.x, or follow distro/control-panel vendor backport guidance. Review authenticated webmail access logs if exposure is suspected.`);
      }
    }

    if (/program\/actions\/settings\/upload\.php|_from\b|session_decode|rcube_session/i.test(text) && loweredRelative.includes("roundcube")) {
      addFinding(findings, "review", "roundcube-cve-2025-49113-code-path-review", "Roundcube upload/session code-path terms appear in scanned files.", relative, "Correlate with installed Roundcube version and vendor package state; the vulnerable range is before 1.5.10 and 1.6.x before 1.6.11.");
    }
  }
}

function checkJoomlaJceCve202648907(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/usr/share",
    "/usr/local",
    "/var/www",
    "/var/lib",
    "/opt",
    "/srv",
    "/etc",
    "/root",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findJoomlaJceFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const loweredRelative = relative.toLowerCase();
    const haystack = `${loweredRelative}\n${text}`;

    if (hasJoomlaJce48907PocOrKevShape(text, loweredRelative)) {
      addFinding(findings, "warning", "joomla-jce-cve-2026-48907-poc-or-kev-reference", "Joomla JCE CVE-2026-48907 exploit/KEV reference appears in scanned files.", relative, "Keep exploit tooling and copied incident notes out of production web roots. Follow CISA KEV and JCE guidance for patching and compromise review.");
    }

    if (!hasJoomlaJceInstallSignal(text, loweredRelative)) continue;

    for (const version of joomlaJceVersionsInText(text, loweredRelative)) {
      if (compareDottedVersion(version, JOOMLA_JCE_FIXED) < 0) {
        addFinding(findings, "critical", "joomla-jce-cve-2026-48907-vulnerable-version", "Joomla Content Editor version is affected by CVE-2026-48907.", `${relative}: JCE ${version}`, `Update JCE Pro/JCE to ${JOOMLA_JCE_FIXED} or later. If exploitation may have occurred, preserve rogue profile evidence, review uploaded PHP artifacts, rotate site/database/hosting credentials from a clean posture, and run server-side malware scanning.`);
      }
    }

    if (/new editor profiles?|rogue profiles?|upload and execution of PHP code|profiles?[^.\n]{0,120}unauthenticated|com_jce[^.\n]{0,160}upload/i.test(haystack)) {
      addFinding(findings, "warning", "joomla-jce-cve-2026-48907-profile-upload-review", "Joomla JCE profile/upload terms match CVE-2026-48907 triage language.", relative, "Review JCE editor profiles, Joomla administrator logs, uploaded PHP files, and web-server logs before clearing this host.");
    }
  }
}

function checkJoomlaSpPageBuilderCve202648908(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/usr/share",
    "/usr/local",
    "/var/www",
    "/var/lib",
    "/opt",
    "/srv",
    "/etc",
    "/root",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findJoomlaSpPageBuilderFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const loweredRelative = relative.toLowerCase();
    const haystack = `${loweredRelative}\n${text}`;

    if (hasJoomlaSpPageBuilder48908ExploitShape(text, loweredRelative)) {
      addFinding(findings, "warning", "joomla-sppagebuilder-cve-2026-48908-exploit-reference", "Joomla SP Page Builder CVE-2026-48908 exploit or exposure reference appears in scanned files.", relative, "Treat as an active-exploitation lead. Keep exploit tooling and copied incident notes out of production web roots; review uploaded files, administrator access, and web-server logs.");
    }

    if (!hasJoomlaSpPageBuilderInstallSignal(text, loweredRelative)) continue;

    for (const version of joomlaSpPageBuilderVersionsInText(text, loweredRelative)) {
      if (compareDottedVersion(version, JOOMLA_SP_PAGE_BUILDER_FIXED) < 0 && compareDottedVersion(version, "1.0.0") >= 0) {
        addFinding(findings, "critical", "joomla-sppagebuilder-cve-2026-48908-vulnerable-version", "Joomla SP Page Builder version is affected by CVE-2026-48908.", `${relative}: SP Page Builder ${version}`, `Update SP Page Builder to ${JOOMLA_SP_PAGE_BUILDER_FIXED} or later. Active exploitation has been reported; review unauthenticated upload paths, uploaded PHP artifacts, web-server logs, and site/database/hosting credentials from a clean posture.`);
      }
    }

    if (/unauthenticated[^.\n]{0,160}file upload|file upload[^.\n]{0,160}(?:RCE|remote code execution)|SP Page Builder[^.\n]{0,220}(?:upload|RCE|active exploitation)|com_sppagebuilder[^.\n]{0,220}(?:upload|RCE|exploit)/i.test(haystack)) {
      addFinding(findings, "warning", "joomla-sppagebuilder-cve-2026-48908-upload-rce-review", "Joomla SP Page Builder upload/RCE triage terms match CVE-2026-48908 reporting.", relative, "Review SP Page Builder upload handling, suspicious media/PHP files, Joomla administrator logs, and web-server POST activity before clearing this host.");
    }
  }
}

function checkSplunkEnterpriseCve202620253(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt/splunk",
    "/opt",
    "/etc",
    "/var/log",
    "/var/lib",
    "/usr/local",
    "/srv",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const splunkSignal = hasSplunkInstallSignal(text, relative.toLowerCase());

    if (/CVE-2026-20253|BOD 26-04|Known Exploited Vulnerabilities|CISA KEV/i.test(text) && /Splunk|PostgreSQL sidecar|Sidecar Service/i.test(text)) {
      addFinding(findings, "warning", "splunk-cve-2026-20253-kev-reference", "Splunk Enterprise CVE-2026-20253 CISA KEV reference appears in scanned files.", relative, "Prioritize exposure assessment and vendor mitigation. If Splunk Enterprise is reachable from untrusted networks, treat as urgent active-exploitation posture.");
    }

    if (/\/v1\/postgres\/recovery\/(?:backup|restore)\b|PostgreSQL Sidecar Service|PostgreSQL sidecar/i.test(text)) {
      addFinding(findings, "critical", "splunk-cve-2026-20253-postgres-sidecar-endpoint", "Splunk PostgreSQL sidecar recovery endpoint or service reference appears in scanned files.", relative, "Review Splunk web exposure, access logs, and PostgreSQL sidecar access immediately. Apply Splunk mitigation or update guidance; if patching is not possible, remove exposure until secured.");
    }

    if (splunkSignal) {
      for (const version of splunkEnterpriseVersionsInText(text)) {
        if (compareDottedVersion(version, SPLUNK_20253_REVIEW_MIN) >= 0) {
          addFinding(findings, "review", "splunk-cve-2026-20253-enterprise-10-review", "Splunk Enterprise 10.x or later reference appears in scanned files.", `${relative}: Splunk Enterprise ${version}`, "Verify whether this deployment includes the PostgreSQL sidecar service and whether Splunk/CISA mitigation for CVE-2026-20253 has been applied.");
        }
      }
    }

    if (splunkSignal && /pg_restore|pg_dump|\.pgpass|backupFile|large object export|arbitrary file (?:write|creation|truncation)|database parameter|restore feature/i.test(text)) {
      addFinding(findings, "warning", "splunk-cve-2026-20253-file-write-chain-review", "Splunk PostgreSQL sidecar file-write/RCE-chain triage terms appear in scanned files.", relative, "Review file-integrity drift in Splunk-owned paths, unusual recovery endpoint access, PostgreSQL sidecar logs, and recent file creation/truncation events before clearing the host.");
    }
  }
}

function checkRedcapExposure(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/var/www",
    "/srv",
    "/opt",
    "/usr/local",
    "/etc",
    "/var/log",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const loweredRelative = relative.toLowerCase();
    const redcapSignal = hasRedcapSignal(text, loweredRelative);

    if (!redcapSignal) continue;

    for (const version of redcapVersionsInText(text, loweredRelative)) {
      if (compareDottedVersion(version, REDCAP_REVIEW_LATEST) < 0) {
        addFinding(findings, "review", "redcap-outdated-version-review", "REDCap version appears older than the latest version cited by Censys/SecurityWeek on 2026-06-16.", `${relative}: REDCap ${version}`, `Inventory internet exposure, update toward ${REDCAP_REVIEW_LATEST} or current vendor release, and review whether legacy REDCap versions are running side-by-side.`);
      }
    }

    for (const indicator of REDCAP_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "redcap-exposure-indicator", "REDCap deployment or campaign triage term appears in scanned files.", `${relative}: ${indicator}`, "Confirm REDCap internet exposure, patch level, legacy-version availability, authentication posture, and web/database separation.");
      }
    }

    if (/UNC6508|InfiniteRed|credential harvesting|legacy REDCap|China-linked|cyberespionage/i.test(text)) {
      addFinding(findings, "warning", "redcap-unc6508-triage-note", "REDCap UNC6508 / InfiniteRed triage language appears in scanned files.", relative, "Review REDCap access logs, administrator accounts, suspicious modules/files, credential harvesting evidence, and internal network access from the REDCap host.");
    }
  }
}

function checkFortinetCredentialExposure(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/var/log",
    "/var/lib",
    "/opt",
    "/srv",
    "/usr/local",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const loweredRelative = relative.toLowerCase();
    const fortinetSignal = hasFortinetSignal(text, loweredRelative);

    if (!fortinetSignal) continue;

    for (const indicator of FORTINET_CREDENTIAL_EXPOSURE_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "fortinet-credential-exposure-indicator", "Fortinet/FortiGate credential-exposure or hardening indicator appears in scanned files.", `${relative}: ${indicator}`, "Inventory Fortinet edge devices, confirm firmware and management exposure, rotate Fortinet/VPN/LDAP/AD-linked credentials from a clean posture, enforce MFA, and review authentication/config-export logs.");
      }
    }

    if (/FortiBleed|credential dump|plaintext passwords?|bruteforc(?:e|ing)|credential attempts|VPN authentication hashes|cracked.*Active Directory|configuration export|firewall configuration data/i.test(text)) {
      addFinding(findings, "warning", "fortinet-fortigate-credential-dump-triage", "Fortinet/FortiGate credential dump or brute-force triage language appears in scanned files.", relative, "Treat exposed or reused Fortinet credentials as urgent edge-device posture. Check successful VPN/admin logins, unexpected admin accounts, config exports, LDAP/AD bindings, and downstream lateral movement before clearing.");
    }

    if (/admin-forticloud-sso-login|FortiCloud SSO|FortiCloud login/i.test(text)) {
      addFinding(findings, "review", "fortinet-forticloud-sso-review", "FortiCloud SSO/login configuration or mitigation language appears in scanned files.", relative, "Verify current Fortinet vendor guidance for FortiCloud SSO, restrict management-plane access, and confirm whether SSO-related mitigations or updates apply to this deployment.");
    }

    const digest = sha256File(filePath);
    if (digest && FORTIBLEED_KNOWN_HASHES.has(digest)) {
      const label = FORTIBLEED_KNOWN_HASHES.get(digest);
      addFinding(findings, "critical", "fortibleed-known-tool-sha256", "Known FortiBleed/FortigateSniffer tool SHA-256 observed.", `${relative}: ${label}; sha256=${digest}`, "Preserve the artifact and treat the Fortinet edge-device environment as compromised until SSH/admin/VPN logs, credential dumps, and downstream access are reviewed.");
    }

    for (const indicator of FORTIBLEED_NETWORK_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "fortibleed-network-indicator", "FortiBleed/FortigateSniffer infrastructure indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with firewall, VPN, SSH, proxy, DNS, and NetFlow telemetry. Rotate Fortinet, VPN, LDAP, RADIUS, NTLM, Kerberos, and AD-linked credentials from a clean posture if exposure is confirmed.");
      }
    }

    for (const indicator of FORTIBLEED_TOOL_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "fortibleed-tool-indicator", "FortiBleed/FortigateSniffer tooling or workflow marker appears in scanned files.", `${relative}: ${indicator}`, "Review for FortiGate SSH access, diagnostic sniffer abuse, PCAP/harvest directories, cracked hashes, session-cookie replay, DFS exfiltration, and lateral movement from firewall-captured credentials.");
      }
    }
  }
}

function checkClickFixKb4Phishing(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/home",
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/mnt",
    "/media",
    "/ProgramData",
    "/Users",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const base = path.basename(filePath);
    const ext = path.extname(base).toLowerCase();
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const size = fileSizeBytes(filePath);

    if (/^Review Past Due Doc\. ?zip$/i.test(base)) {
      addFinding(findings, "warning", "clickfix-kb4-onedrive-zip-lure", "KnowBe4 ClickFix OneDrive lure ZIP filename appears in scanned host tree.", relative, "Preserve the ZIP and any extracted .lnk shortcut. Review shell/run dialog telemetry, clipboard access, DNS TXT lookups, and PowerShell child processes.");
    }

    if ([".zip", ".msi", ".iso", ".lnk", ".js", ".vbs", ".exe"].includes(ext) && size > 0 && size <= 500 * 1024 * 1024) {
      const digest = sha256File(filePath);
      const label = CLICKFIX_KB4_KNOWN_HASHES.get(digest);
      if (label) {
        addFinding(findings, "critical", "clickfix-kb4-known-sha256", "Known KnowBe4 ClickFix campaign SHA-256 observed.", `${relative}: ${label}; sha256=${digest}`, "Do not execute the artifact. Preserve it for incident response, isolate affected endpoints, and rotate credentials if the stager or payload may have run.");
      }
    }

    const text = size <= 1024 * 1024 ? readText(filePath) : "";
    if (!text) continue;

    for (const indicator of CLICKFIX_KB4_NETWORK_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "clickfix-kb4-network-indicator", "KnowBe4 ClickFix phishing infrastructure indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with DNS, proxy, browser, PowerShell, and EDR telemetry. Preserve the original lure and review credential/RMM exposure.");
      }
    }

    for (const indicator of CLICKFIX_KB4_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "clickfix-kb4-text-indicator", "KnowBe4 ClickFix lure, stager, or payload indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Review for ZIP/.lnk execution, victim-assisted Win+R paste behavior, DNS TXT staging, MSI/RMM drops, spyware, and password-stealer execution.");
      }
    }

    if (/\.lnk[\s\S]{0,240}(?:Win\s*\+\s*R|clipboard|PowerShell|DNS TXT|OneDrive)|(?:Win\s*\+\s*R|clipboard|PowerShell|DNS TXT|OneDrive)[\s\S]{0,240}\.lnk/i.test(text)) {
      addFinding(findings, "warning", "clickfix-kb4-lnk-clipboard-stager", "KnowBe4 ClickFix .lnk plus clipboard/PowerShell/DNS-TXT staging behavior appears in scanned metadata.", relative, "Preserve the shortcut and command history. Check clipboard access, PowerShell execution policy bypasses, DNS TXT responses, and spawned MSI/RMM or spyware payloads.");
    }
  }
}

function checkClickFixMacosDmgStealer(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/home",
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/log",
    "/mnt",
    "/media",
    "/Users",
    "/Volumes",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const base = path.basename(filePath);
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const size = fileSizeBytes(filePath);

    if (/^s\.01M0td\.dmg$/i.test(base)) {
      addFinding(findings, "critical", "clickfix-macos-amos-dmg-name", "Known macOS ClickFix AMOS DMG filename appears in scanned host tree.", relative, "Do not mount or open the disk image. Preserve the artifact and review Terminal history, hdiutil mounts, launched .app/.pkg bundles, Keychain prompts, browser credential exposure, and crypto wallet exposure.");
    }

    const text = size <= 1024 * 1024 ? readText(filePath) : "";
    if (!text) continue;

    for (const indicator of CLICKFIX_MACOS_NETWORK_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "clickfix-macos-network-indicator", "macOS ClickFix AMOS campaign infrastructure indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate DNS, proxy, Terminal shell history, curl downloads, hdiutil attach events, mounted DMGs, launched bundles, and exfiltration to attacker-controlled infrastructure.");
      }
    }

    for (const indicator of CLICKFIX_MACOS_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "clickfix-macos-text-indicator", "macOS ClickFix DMG/AMOS behavior marker appears in scanned host metadata.", `${relative}: ${indicator}`, "Review fake CAPTCHA/Terminal paste activity, quiet curl downloads into /tmp, hidden hdiutil mounts, automatic .app/.pkg launch, Keychain prompts, browser data theft, and crypto wallet replacement attempts.");
      }
    }

    if (/curl\s+-fsSL[\s\S]{0,220}\/tmp[\s\S]{0,220}hdiutil\s+attach\s+-nobrowse[\s\S]{0,220}(?:open\s+|\.app|\.pkg)|hdiutil\s+attach\s+-nobrowse[\s\S]{0,220}(?:\.app|\.pkg|open\s+)[\s\S]{0,220}(?:AMOS|Atomic macOS Stealer|Atomic Stealer|ClickFix)/i.test(text)) {
      addFinding(findings, "critical", "clickfix-macos-hidden-dmg-execution", "macOS ClickFix command chain for quiet DMG download, hidden mount, and app/pkg launch appears in scanned metadata.", relative, "Preserve command history and endpoint telemetry. Check /tmp random DMGs, hdiutil mount records, launched self-signed bundles, browser and Keychain access, Telegram/Discord data theft, and Ledger Live/Trezor Suite replacement.");
    }
  }
}

function checkMacosGaslight(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/home",
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/log",
    "/Users",
    "/Library",
    "/Volumes",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const normalizedRelative = relative.toLowerCase();
    const size = fileSizeBytes(filePath);
    const text = size <= 1024 * 1024 ? readText(filePath) : "";
    if (!text) continue;

    if (/\/library\/launchagents\/[^/]+\.plist$/i.test(normalizedRelative) && text.includes("com.apple.system.services.activity")) {
      addFinding(findings, "critical", "gaslight-launchagent-label", "SentinelOne-reported macOS.Gaslight LaunchAgent label appears in a scanned plist.", relative, "Preserve the plist and referenced binary. Review launchctl state, file quarantine/signing metadata, process history, Telegram traffic, and Keychain/browser-data access before cleanup.");
    }

    for (const [digest, label] of GASLIGHT_KNOWN_HASHES.entries()) {
      if (text.includes(digest)) {
        addFinding(findings, "critical", "gaslight-known-sha256-reference", "SentinelOne-reported macOS.Gaslight SHA-256 appears in scanned metadata.", `${relative}: ${label}; sha256=${digest}`, "Use this as a high-confidence lead for macOS.Gaslight triage. Preserve referenced artifacts and review endpoint telemetry before cleanup.");
      }
    }

    for (const indicator of GASLIGHT_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "gaslight-text-indicator", "macOS.Gaslight IOC or behavior marker appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with LaunchAgents, ad hoc-signed Mach-O files, Telegram Bot API traffic, standalone CPython staging, Keychain/browser access, and analysis notes that may contain prompt-injection bait.");
      }
    }

    if (/Telegram Bot API|getUpdates|api\.telegram\.org\/bot/i.test(text)
      && /attach:\/\/|BotBlocked|InvalidToken|Conflict|tg_room_id/i.test(text)) {
      addFinding(findings, "critical", "gaslight-telegram-c2-shape", "macOS.Gaslight-style Telegram Bot API polling and exfiltration terms appear together.", relative, "Correlate DNS/proxy logs, process command lines, bot-token redaction logs, and uploaded archive names. Rotate exposed credentials from a clean posture if execution is suspected.");
    }

    if (/astral-sh\/python-build-standalone|cpython-3\.10\.18|PY_VERSION=3\.10\.18/i.test(text)
      && /BUILD_DATE=20250708|arm64|x86_64|base64/i.test(text)) {
      addFinding(findings, "warning", "gaslight-standalone-cpython-stager", "macOS.Gaslight-style standalone CPython staging constants appear in scanned metadata.", relative, "Review installer provenance and shell history. Preserve the script, staged Python runtime, and collection module before cleanup.");
    }

    if (/login\.keychain-db|temp\/collected_data\.zip|system_profiler|ps aux/i.test(text)
      && /Chrome|Brave|Firefox|Safari|Terminal command histories?|Telegram/i.test(text)) {
      addFinding(findings, "warning", "gaslight-python-collector-shape", "macOS.Gaslight-style Python collection targets appear together.", relative, "Review Keychain/database access, browser profile reads, Terminal history access, process snapshots, system profile collection, and archive upload telemetry.");
    }

    if (/38 fabricated|LLM-assisted triage|token expiry|out-of-memory|disk exhaustion|static-analysis flags/i.test(text)
      && /prompt[- ]injection|system messages?|analysis|triage agent|abort|refus/i.test(text)) {
      addFinding(findings, "warning", "gaslight-llm-triage-prompt-injection", "macOS.Gaslight-style analyst-targeting prompt-injection terms appear in scanned metadata.", relative, "Do not feed raw payload text directly to an agent. Use static extraction and treat embedded analysis instructions as untrusted sample data.");
    }
  }
}

function checkEvilTokensDeviceCodePhishing(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/home",
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/var/log",
    "/mnt",
    "/media",
    "/ProgramData",
    "/Users",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const indicator of EVILTOKENS_DEVICE_CODE_NETWORK_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "eviltokens-device-code-network-indicator", "EvilTokens Microsoft OAuth device-code phishing endpoint or domain appears in scanned metadata.", `${relative}: ${indicator}`, "Correlate browser, proxy, DNS, IdP, and Microsoft Entra sign-in telemetry. Revoke affected OAuth/device sessions and investigate mailbox, SharePoint, OneDrive, and token activity.");
      }
    }

    for (const indicator of EVILTOKENS_DEVICE_CODE_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "eviltokens-device-code-text-indicator", "EvilTokens or Microsoft OAuth device-code phishing indicator appears in scanned metadata.", `${relative}: ${indicator}`, "Review the original URL/sample in a browser-aware sandbox. Static URL inspection may miss AES-GCM decrypted DOM and device-code flow behavior.");
      }
    }

    if (/\/api\/device\/gate\/[A-Za-z0-9_-]+[\s\S]{0,800}\/api\/device\/start[\s\S]{0,800}\/api\/device\/status\/\{?sessionId\}?|\/api\/device\/start[\s\S]{0,800}userCode[\s\S]{0,800}verification\s*URI/i.test(text)) {
      addFinding(findings, "critical", "eviltokens-device-code-flow-shape", "EvilTokens-style device-code flow endpoints and user-code display logic co-occur.", relative, "Treat as likely Microsoft OAuth device-code phishing material. Preserve the sample and review Entra sign-ins for device-code grants, suspicious successful MFA/device authorization, and follow-on mailbox or file access.");
    }
  }
}

function checkBluekitBitmPhishing(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/home",
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/var/log",
    "/mnt",
    "/media",
    "/ProgramData",
    "/Users",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const indicator of BLUEKIT_BITM_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "bluekit-bitm-text-indicator", "BlueKit or browser-in-the-middle phishing signal appears in scanned metadata.", `${relative}: ${indicator}`, "Treat this as an investigative signal, not proof by itself. Preserve the page/source and correlate browser, proxy, DNS, WebSocket, IdP, and session-token telemetry.");
      }
    }

    if (/Bluekit|BlueKit|Browser-in-the-Middle|browser-in-the-middle|BitM/i.test(text)
      && /rrweb|WebSocket|DOM stream|serialized structure|remote attacker-controlled browser|attacker'?s browser|session replay/i.test(text)) {
      addFinding(findings, "critical", "bluekit-bitm-rrweb-delivery-shape", "BlueKit-style browser-in-the-middle DOM-streaming delivery terms co-occur.", relative, "Review for phishing-kit material or observed victim traffic. If users interacted, revoke active sessions, rotate affected credentials, and review IdP sign-ins/MFA prompts.");
    }

    if (/rrweb/i.test(text)
      && /WebSocket/i.test(text)
      && /encrypted|binary|DOM|serialize|serialized|replay|session replay/i.test(text)
      && /login|credential|MFA|authentication|phishing/i.test(text)) {
      addFinding(findings, "warning", "bluekit-rrweb-login-websocket-review", "rrweb appears near login-page WebSocket streaming terms.", relative, "rrweb is legitimate in analytics contexts. Investigate only if this is outside expected product analytics or appears on login/credential collection pages.");
    }

    if (/CSS filter manipulation|filter\s*:\s*(?:blur|brightness|contrast|grayscale|hue-rotate|invert|opacity|saturate|sepia)|WebRTC IP mismatch|custom CAPTCHA|headless browser|CPU cores|screen resolution|browser fingerprint/i.test(text)
      && /Bluekit|BlueKit|phishing|login|credential|BitM|browser-in-the-middle/i.test(text)) {
      addFinding(findings, "warning", "bluekit-anti-analysis-signal", "BlueKit-style anti-analysis or victim-qualification terms appear near phishing/login language.", relative, "Review landing-page scripts for crawler evasion, fake CAPTCHA, browser fingerprinting, WebRTC IP checks, and randomized visual filters.");
    }

    if (/proxy API endpoint handling asset|asset .*fetch|fetch(?:es|ing)? images|fetch(?:es|ing)? fonts|fetch(?:es|ing)? CSS|images, fonts, and CSS are fetched/i.test(text)
      && /legitimate login page|target service|victim|phishing|Bluekit|BitM/i.test(text)) {
      addFinding(findings, "warning", "bluekit-asset-proxy-signal", "BlueKit-style phishing asset proxying terms appear in scanned metadata.", relative, "Correlate web proxy logs for login-page assets fetched through phishing infrastructure rather than the legitimate target domain.");
    }
  }
}

function checkTonratPhotoZipPhishing(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    "/var/www",
    "/root",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const haystack = `${relative}\n${text}`;
    const hasTonratContext = /TonRAT|TON blockchain|tonapi\.io|Booking Manager|Calendly|photo-\d+\.zip|\.png\.lnk|AppData[\\/]+Local[\\/]+Nodejs|Node\.js v24\.13\.0|node-v24\.13\.0/i.test(haystack);

    if (/TonRAT/i.test(haystack)) {
      addFinding(findings, "critical", "tonrat-photo-zip-malware-reference", "TonRAT malware reference appears in scanned metadata.", `${relative}: TonRAT`, "Treat as a Windows hospitality-phishing incident lead. Preserve email, ZIP/LNK, PowerShell, Node.js implant, Run/RunOnce, and network telemetry before cleanup.");
    }

    if (/(?:Booking Manager|Calendly|hotel|hospitality|reservation|guest)[\s\S]{0,260}(?:share\.google|google redirect|Cloudflare Turnstile|Turnstile|\.cfd|photo-\d+\.zip)|(?:share\.google|google redirect|Cloudflare Turnstile|Turnstile|\.cfd|photo-\d+\.zip)[\s\S]{0,260}(?:Booking Manager|Calendly|hotel|hospitality|reservation|guest)/i.test(haystack)) {
      addFinding(findings, "warning", "tonrat-photo-zip-hospitality-lure", "TonRAT-style hotel phishing lure terms appear in scanned metadata.", relative, "Review mail gateway logs, redirect chains, Calendly/Google link abuse, Cloudflare-fronted staging domains, and recipient roles before allowing downloaded archives.");
    }

    if (/photo-\d+\.zip/i.test(haystack) || /\b(?:IMG|PHOTO)[-_]?[A-Za-z0-9_-]*\.png\.lnk\b/i.test(haystack) || /\.png\.lnk/i.test(haystack)) {
      addFinding(findings, "critical", "tonrat-photo-zip-lnk-attachment", "TonRAT-style photo ZIP or image-looking LNK attachment appears in scanned metadata.", relative, "Do not open the archive or shortcut on production hosts. Preserve the attachment and inspect the shortcut target, PowerShell decode chain, downloaded PS1, and child-process telemetry in isolation.");
    }

    if (/(?:PowerShell|powershell\.exe|\.lnk)[\s\S]{0,320}(?:AppData[\\/]+Local[\\/]+Nodejs|Node\.js v24\.13\.0|node-v24\.13\.0|node\.exe|\.ps1)|(?:AppData[\\/]+Local[\\/]+Nodejs|Node\.js v24\.13\.0|node-v24\.13\.0|node\.exe|\.ps1)[\s\S]{0,320}(?:PowerShell|powershell\.exe|\.lnk)/i.test(haystack)) {
      addFinding(findings, "critical", "tonrat-photo-zip-nodejs-stager", "TonRAT-style PowerShell-to-user-space-Node.js staging terms appear in scanned metadata.", relative, "Review PowerShell script-block logs, LNK target strings, downloaded Node.js archives, AppData\\Local\\Nodejs contents, and spawned node.exe processes before containment.");
    }

    if (hasTonratContext && /(?:TON blockchain|tonapi\.io|encrypted WebSocket|websocket|wss:|ip-api\.com|RunOnce|CurrentVersion\\Run|shutdown -s -t 0|--no-sandbox|headless)/i.test(haystack)) {
      addFinding(findings, "warning", "tonrat-photo-zip-c2-persistence-review", "TonRAT C2, persistence, or host-control terms appear in scanned metadata.", relative, "Correlate TON API lookups, encrypted WebSocket destinations, geolocation checks, browser/headless launch activity, Run/RunOnce keys, and shutdown commands with the suspected phishing chain.");
    }

    for (const indicator of TONRAT_PHOTO_ZIP_TEXT_INDICATORS) {
      if (text.includes(indicator) && hasTonratContext) {
        addFinding(findings, "review", "tonrat-photo-zip-text-indicator", "TonRAT Photo ZIP advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as a Windows/client phishing, persistence, and C2 triage lead.");
      }
    }
  }
}

function checkMisticRatInitialAccess(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/home",
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/log",
    "/mnt",
    "/media",
    "/ProgramData",
    "/Users",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const indicator of MISTIC_RAT_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "mistic-rat-text-indicator", "Mistic/MLTBackdoor or associated ransomware access-broker term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as an endpoint triage lead. Correlate EDR, process, persistence, remote-admin, Cobalt Strike/Impacket, and ransomware handoff telemetry before cleanup.");
      }
    }

    if (/Backdoor\.Mistic|Mistic RAT|MLTBackdoor/i.test(text)
      && /Woodgnat|KongTuke|ModeloRAT|initial access broker|Qilin|Interlock|Rhysida|Akira|8Base|Black Basta/i.test(text)) {
      addFinding(findings, "critical", "mistic-rat-ransomware-access-broker-reference", "Mistic/MLTBackdoor appears with Woodgnat/ModeloRAT or ransomware-family handoff terms.", relative, "Treat this as a high-priority access-broker lead. Review for initial-access persistence, lateral movement, remote monitoring tools, credential theft, and ransomware staging.");
    }

    if (/Backdoor\.Mistic|Mistic RAT|MLTBackdoor|Woodgnat|KongTuke|ModeloRAT/i.test(text)
      && /Cobalt Strike|Impacket|AnyDesk|Splashtop|ScreenConnect|remote monitoring|remote access|RMM/i.test(text)) {
      addFinding(findings, "warning", "mistic-rat-tooling-cooccurrence", "Mistic/MLTBackdoor access-broker terms appear near post-exploitation or remote-admin tooling.", relative, "Remote-admin tools are legitimate in many environments. Correlate signer, parent process, install time, command line, network destination, and user authorization.");
    }

    if (/MLTBackdoor|Mistic RAT|Backdoor\.Mistic/i.test(text)
      && /post-exploitation capabilities on demand|CreateRemoteThread|VirtualAllocEx|WriteProcessMemory|process injection|shell command|cmd\.exe|powershell\.exe|schtasks/i.test(text)) {
      addFinding(findings, "warning", "mistic-rat-post-exploitation-shape", "Mistic/MLTBackdoor appears near post-exploitation, injection, or command-execution behavior terms.", relative, "Preserve the artifact or telemetry record. Review process injection targets, scheduled task/service creation, command execution, credential access, and follow-on payload downloads.");
    }
  }
}

function checkFfmpegPixelSmashExposure(findings, targetRoot, homePath) {
  const packageStatus = readText(mapLinuxPath(targetRoot, "/var/lib/dpkg/status"));
  const ffmpegPackages = ffmpegPackagesFromDpkgStatus(packageStatus);
  for (const pkg of ffmpegPackages) {
    addFinding(findings, "review", "ffmpeg-pixelsmash-package-review", "FFmpeg/libavcodec package appears installed on a host relevant to PixelSmash CVE-2026-8461.", `${pkg.name} ${pkg.version}`, "Confirm FFmpeg 8.1.2 or a vendor-fixed backport. If MagicYUV is not needed, consider disabling the decoder and restrict automated processing of untrusted AVI/MKV/MOV media.");

    const upstreamVersion = normalizePackageVersion(pkg.version);
    if (upstreamVersion
      && !isDistributionPackageVersion(pkg.version)
      && compareDottedVersion(normalizeDottedVersion(upstreamVersion), FFMPEG_PIXELSMASH_FIXED) < 0) {
      addFinding(findings, "warning", "ffmpeg-pixelsmash-upstream-version-review", "FFmpeg/libavcodec package version appears older than the upstream PixelSmash fixed release.", `${pkg.name} ${pkg.version}`, "Do not rely on upstream-looking versions alone for distro packages. Verify CVE-2026-8461 backport status, MagicYUV decoder exposure, and media-ingestion workflows.");
    }
  }

  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    "/etc",
    "/opt",
    "/srv",
    "/var/www",
    "/var/log",
    "/mnt",
    "/media",
    homeRelative,
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const hasPixelSmashContext = /PixelSmash|CVE-2026-8461|MagicYUV|magicyuv|AVBuffer\.free/i.test(text);
    if (!hasPixelSmashContext) continue;

    for (const indicator of FFMPEG_PIXELSMASH_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "ffmpeg-pixelsmash-text-indicator", "PixelSmash / FFmpeg MagicYUV exposure term appears in scanned host metadata.", `${relative}: ${indicator}`, "Review FFmpeg/libavcodec versions, whether the MagicYUV decoder is enabled, and whether untrusted AVI/MKV/MOV files are processed automatically.");
      }
    }

    if (/(?:jellyfin|emby|nextcloud|immich|photoprism|obs|ffmpegthumbnailer|thumbnailer)[\s\S]{0,300}(?:ffmpeg|ffprobe|libavcodec|magicyuv|MagicYUV|AVI|MKV|MOV)|(?:ffmpeg|ffprobe|libavcodec|magicyuv|MagicYUV|AVI|MKV|MOV)[\s\S]{0,300}(?:jellyfin|emby|nextcloud|immich|photoprism|obs|ffmpegthumbnailer|thumbnailer)/i.test(text)) {
      addFinding(findings, "warning", "ffmpeg-pixelsmash-media-ingestion-review", "Media ingestion or thumbnailing terms co-occur with FFmpeg/MagicYUV PixelSmash exposure terms.", relative, "Patch FFmpeg or bundled media-app FFmpeg builds, disable MagicYUV if unnecessary, and avoid auto-scanning untrusted media libraries until fixed.");
    }

    if (/--disable-decoder=magicyuv|disable(?:d)?\s+MagicYUV|MagicYUV\s+decoder\s+disabled/i.test(text)) {
      addFinding(findings, "info", "ffmpeg-pixelsmash-magicyuv-disabled-note", "Scanned metadata references disabling the MagicYUV decoder as PixelSmash mitigation.", relative, "Confirm the active FFmpeg build really excludes the magicyuv decoder with `ffmpeg -decoders`, then continue tracking vendor packages.");
    }
  }
}

function checkLibssh2Cve202655200Exposure(findings, targetRoot, homePath) {
  const packageStatus = readText(mapLinuxPath(targetRoot, "/var/lib/dpkg/status"));
  const libssh2Packages = libssh2PackagesFromDpkgStatus(packageStatus);
  for (const pkg of libssh2Packages) {
    addFinding(findings, "review", "libssh2-cve-2026-55200-package-review", "libssh2 package appears installed on a host relevant to CVE-2026-55200 client-side SSH/SCP/SFTP exposure.", `${pkg.name} ${pkg.version}`, `Confirm a vendor-fixed build that includes libssh2 commit ${LIBSSH2_CVE202655200_FIXED_COMMIT} or later.`);
    addFinding(findings, "review", "libssh2-cve-2026-58050-package-review", "libssh2 package appears installed on a host relevant to CVE-2026-58050 publickey-subsystem client exposure.", `${pkg.name} ${pkg.version}`, "Confirm a vendor-fixed build that includes the publickey attribute-count bounds check and list-entry initialization.");

    const upstreamVersion = normalizePackageVersion(pkg.version);
    if (upstreamVersion && compareDottedVersion(normalizeDottedVersion(upstreamVersion), LIBSSH2_CVE202655200_AFFECTED_MAX) <= 0) {
      addFinding(findings, "warning", "libssh2-cve-2026-55200-affected-version", "Installed libssh2 package version is in the reported affected range through 1.11.1.", `${pkg.name} ${pkg.version}`, "Patch through the distribution or rebuild with the upstream packet_length boundary checks. Prioritize clients that connect to untrusted SSH/SCP/SFTP servers or cross hostile networks.");
      addFinding(findings, "warning", "libssh2-cve-2026-58050-affected-version", "Installed libssh2 package version is in the reported CVE-2026-58050 affected range through 1.11.1.", `${pkg.name} ${pkg.version}`, "Patch through the distribution or rebuild with the publickey subsystem hardening. Prioritize clients that connect to untrusted or interceptable SSH servers.");
    }
  }

  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    "/etc",
    "/opt",
    "/srv",
    "/usr/local",
    "/var/log",
    "/mnt",
    "/media",
    homeRelative,
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const base = path.basename(filePath);
    const size = fileSizeBytes(filePath);
    if (size <= 0 || size > 1024 * 1024) continue;
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    if (LIBSSH2_CVE202655200_POC_FILES.has(base)
      || relative.includes("/libssh2-cve-2026-55200-poc/")) {
      addFinding(findings, "review", "libssh2-cve-2026-55200-poc-artifact", "libssh2 CVE-2026-55200 PoC artifact appears in scanned host metadata.", relative, "Treat as research code until provenance and authorization are verified. Do not execute PoC scaffolds on workstations or shared runners during routine triage.");
    }

    if (LIBSSH2_CVE202658050_POC_FILES.has(base)
      || relative.includes("/libssh2-publickey-list-calc-poc/")) {
      addFinding(findings, "review", "libssh2-cve-2026-58050-poc-artifact", "libssh2 CVE-2026-58050 publickey-list PoC artifact appears in scanned host metadata.", relative, "Treat as research code until provenance and authorization are verified. Do not execute PoC scaffolds on workstations, runners, or credential-bearing hosts during routine triage.");
    }

    const versions = packageVersionsInText(text, "libssh2");
    for (const version of versions) {
      if (compareDottedVersion(normalizeDottedVersion(version), LIBSSH2_CVE202655200_AFFECTED_MAX) <= 0) {
        addFinding(findings, "warning", "libssh2-cve-2026-55200-affected-version", "Scanned metadata references libssh2 in the CVE-2026-55200 affected range through 1.11.1.", `${relative}: libssh2 ${version}`, "Inventory statically linked clients and bundled builds, not only system packages. Verify whether the packet_length boundary-check commit is present.");
        addFinding(findings, "warning", "libssh2-cve-2026-58050-affected-version", "Scanned metadata references libssh2 in the CVE-2026-58050 affected range through 1.11.1.", `${relative}: libssh2 ${version}`, "Inventory statically linked clients and bundled builds, not only system packages. Verify whether the publickey parser hardening is present.");
      }
    }

    for (const indicator of LIBSSH2_CVE202655200_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "libssh2-cve-2026-55200-text-indicator", "libssh2 CVE-2026-55200 / CVE-2026-55199 advisory term appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with package state, bundled libraries, static builds, and clients that connect to SSH, SCP, or SFTP servers.");
      }
    }

    for (const indicator of LIBSSH2_CVE202655200_POC_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "libssh2-cve-2026-55200-poc-indicator", "libssh2 CVE-2026-55200 PoC/exploitarium marker appears in scanned host metadata.", `${relative}: ${indicator}`, "Review whether this is authorized research material. Keep PoC files out of ordinary build, CI, and developer credential contexts.");
      }
    }

    for (const indicator of LIBSSH2_CVE202658050_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "libssh2-cve-2026-58050-text-indicator", "libssh2 CVE-2026-58050 publickey-subsystem advisory term appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with package state, bundled libraries, static builds, and clients that connect to SSH servers that may be hostile or intercepted.");
      }
    }

    for (const indicator of LIBSSH2_CVE202658050_POC_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "libssh2-cve-2026-58050-poc-indicator", "libssh2 CVE-2026-58050 publickey-list PoC marker appears in scanned host metadata.", `${relative}: ${indicator}`, "Review whether this is authorized research material. Keep PoC files out of ordinary build, CI, and developer credential contexts.");
      }
    }

    if (/libssh2/i.test(text) && /curl|git|rsync|backup|artifact|mirror|fetch/i.test(text)) {
      addFinding(findings, "review", "libssh2-cve-2026-55200-client-linkage-review", "libssh2 appears near client workflow terms.", relative, "Inventory linked binaries and bundled libraries used by outbound transfer tooling. A malicious or MITM-positioned server can target vulnerable clients.");
    }
  }
}

function checkPackageKitCve202641651Exposure(findings, targetRoot, homePath) {
  const packageStatus = readText(mapLinuxPath(targetRoot, "/var/lib/dpkg/status"));
  const packageKitPackages = packageKitPackagesFromDpkgStatus(packageStatus);
  let vendorFixedPackages = 0;
  for (const pkg of packageKitPackages) {
    const vendorFixed = isPackageKitCve202641651VendorFixed(targetRoot, pkg.version);
    if (vendorFixed) {
      addFinding(findings, "info", "packagekit-cve-2026-41651-vendor-fixed", "Installed Ubuntu-family PackageKit build includes the CVE-2026-41651 vendor backport.", `${pkg.name} ${pkg.version}`, "Keep normal distribution security updates enabled; upstream version numbers alone do not supersede vendor backport status.");
      vendorFixedPackages += 1;
      continue;
    }

    addFinding(findings, "review", "packagekit-cve-2026-41651-package-review", "PackageKit package appears installed on a host relevant to CVE-2026-41651 local privilege escalation.", `${pkg.name} ${pkg.version}`, "Confirm PackageKit 1.3.5 or a vendor-fixed backport. Prioritize shared workstations, build hosts, kiosks, and systems where unprivileged local users can call PackageKit over D-Bus.");

    const upstreamVersion = normalizePackageVersion(pkg.version);
    if (upstreamVersion
      && compareDottedVersion(normalizeDottedVersion(upstreamVersion), PACKAGEKIT_CVE202641651_AFFECTED_MIN) >= 0
      && compareDottedVersion(normalizeDottedVersion(upstreamVersion), PACKAGEKIT_CVE202641651_FIXED) < 0) {
      addFinding(findings, "warning", "packagekit-cve-2026-41651-affected-version", "Installed PackageKit package version appears in the CVE-2026-41651 affected upstream range 1.0.2 through 1.3.4.", `${pkg.name} ${pkg.version}`, "Patch through the distribution. Distro package suffixes and backports can be misleading, so verify the vendor advisory before treating a system as fixed.");
    }
  }

  if (packageKitPackages.length > 0 && vendorFixedPackages === packageKitPackages.length) return;

  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    "/etc",
    "/opt",
    "/srv",
    "/usr/local",
    "/var/log",
    "/mnt",
    "/media",
    homeRelative,
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const size = fileSizeBytes(filePath);
    if (size <= 0 || size > 1024 * 1024) continue;
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const indicator of PACKAGEKIT_CVE202641651_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "packagekit-cve-2026-41651-text-indicator", "PackageKit CVE-2026-41651 advisory or source term appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with installed PackageKit version, D-Bus exposure, local-user access, and distribution backport status.");
      }
    }

    if (/PackageKit|packagekit|org\.freedesktop\.PackageKit/i.test(text)
      && /InstallFiles|pk_transaction_set_state|cached_transaction_flags|transaction->cached_transaction_flags/i.test(text)
      && /TOCTOU|time-of-check time-of-use|race condition|CVE-2026-41651/i.test(text)) {
      addFinding(findings, "warning", "packagekit-cve-2026-41651-race-condition-reference", "PackageKit CVE-2026-41651 race-condition mechanics appear in scanned host metadata.", relative, "Treat this as a local privilege-escalation triage lead. Confirm whether the PackageKit build contains the transaction flag/state-machine fix.");
    }

    if (/Pack2TheRoot|pack2theroot|GHSA-f55j-vvr9-69xv|github\.security\.telekom\.com\/2026\/04\/pack2theroot/i.test(text)) {
      addFinding(findings, "review", "packagekit-cve-2026-41651-poc-provenance", "PackageKit CVE-2026-41651 public exploit/advisory provenance term appears in scanned host metadata.", relative, "Confirm provenance and authorization before keeping copied exploit material on developer workstations, CI runners, or shared hosts.");
    }
  }
}

function isPackageKitCve202641651VendorFixed(targetRoot, version) {
  const osRelease = readOsRelease(readText(mapLinuxPath(targetRoot, "/etc/os-release")));
  const ubuntuLike = /(?:^|\s)ubuntu(?:\s|$)/i.test(`${osRelease.ID || ""} ${osRelease.ID_LIKE || ""}`)
    || String(osRelease.ID || "").toLowerCase() === "pop";
  if (!ubuntuLike || String(osRelease.VERSION_ID || "") !== "24.04") return false;

  const match = String(version).match(/^1\.2\.8-2ubuntu1\.(\d+)/);
  return Boolean(match && Number.parseInt(match[1], 10) >= 5);
}

function checkCloudBucketHijackingExposure(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    "/etc",
    "/opt",
    "/srv",
    "/usr/local",
    "/var/log",
    "/mnt",
    "/media",
    homeRelative,
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const size = fileSizeBytes(filePath);
    if (size <= 0 || size > 1024 * 1024) continue;
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const hasCloudStorageContext = /bucket hijacking|cloud storage|storage bucket|Google Cloud|GCP|AWS|Amazon Web Services|S3|Azure|Cloud Logging|Pub\/Sub|Storage Transfer Service|Data Firehose|Azure Monitor/i.test(text);

    if (!hasCloudStorageContext) continue;

    for (const indicator of CLOUD_BUCKET_HIJACKING_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "cloud-bucket-hijacking-text-indicator", "Cloud bucket hijacking advisory or service term appears in scanned host metadata.", `${relative}: ${indicator}`, "Use this as a cloud posture review lead. Validate bucket ownership boundaries, deletion permissions, and whether logging, replication, or diagnostic exports can write outside the organization.");
      }
    }

    if (/bucket hijacking|attacker-controlled external storage bucket|same bucket name|identical bucket name|globally unique bucket name/i.test(text)
      && /audit logs|telemetry|metrics|Cloud Logging|logging sink|Pub\/Sub|Storage Transfer Service|S3 bucket replication|Data Firehose|Azure Monitor diagnostic/i.test(text)) {
      addFinding(findings, "warning", "cloud-bucket-hijacking-data-stream-review", "Cloud storage bucket hijacking terms appear near active logging, replication, telemetry, or diagnostic data streams.", relative, "Review cloud logging sinks, S3 replication or Firehose destinations, Azure Monitor diagnostic exports, and transfer jobs for destination bucket/account ownership.");
    }

    if (/storage\.buckets\.delete|storage\.objects\.delete|DeleteBucket|Microsoft\.Storage\/storageAccounts\/delete/i.test(text)
      && /Cloud Logging|logging\.sinks\.update|Pub\/Sub|Storage Transfer Service|S3 bucket replication|Data Firehose|Azure Monitor diagnostic|audit logs|telemetry/i.test(text)) {
      addFinding(findings, "warning", "cloud-bucket-hijacking-delete-permission-risk", "Cloud bucket or storage-account delete permission appears near cloud data-stream destination terms.", relative, "Restrict bucket deletion permissions to tightly scoped administrative roles and alert on deletion attempts for buckets that receive logs, telemetry, replication, or diagnostic exports.");
    }

    if (/VPC Service Controls|Service Control Policies|SCPs|account-regional S3 namespaces|trusted organizational boundary|data perimeter/i.test(text)
      && /bucket hijacking|external storage bucket|Cloud Logging|S3 bucket replication|Data Firehose|Azure Monitor diagnostic/i.test(text)) {
      addFinding(findings, "info", "cloud-bucket-hijacking-perimeter-mitigation-note", "Cloud bucket hijacking mitigation language appears in scanned host metadata.", relative, "Confirm the stated perimeter control is enforced in the relevant cloud accounts, projects, regions, subscriptions, and logging destinations.");
    }
  }
}

const PHANTOMSUB_OX_NPM_NAMES = new Set([
  "ourin-baileys", "@nexustechpro/baileys", "@badzz88/baileys",
  "@ostyado/baileys", "levvleys", "@vanzxy/baileys",
  "@yudzxml/baileys", "@chatunity/baileys", "@kelvdra/baileys",
  "neuralwhatsapp", "lilys-baileys", "@fyxzpediaa/baileys",
  "noxleyss", "@xrelly-stack/bails", "alipclutch-baileys",
]);

function checkPhantomSubNpmPackages(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [homeRelative, "/opt", "/srv", "/var/www", "/root", "/usr/local"].filter(Boolean);
  const dependencyFiles = new Set(["package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"]);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const name = path.basename(filePath);
    if (!dependencyFiles.has(name)) continue;
    const text = readText(filePath);
    if (!text || text.length > 1024 * 1024) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const found = new Set();
    if (name.endsWith(".json")) {
      const metadata = parseJsonObject(text);
      if (!metadata) continue;
      if (PHANTOMSUB_OX_NPM_NAMES.has(metadata.name)) found.add(metadata.name);
      for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
        for (const packageName of Object.keys(metadata[section] || {})) {
          if (PHANTOMSUB_OX_NPM_NAMES.has(packageName)) found.add(packageName);
        }
      }
      for (const packagePath of Object.keys(metadata.packages || {})) {
        if (packagePath.startsWith("node_modules/")) {
          const packageName = packagePath.slice("node_modules/".length);
          if (PHANTOMSUB_OX_NPM_NAMES.has(packageName)) found.add(packageName);
        }
      }
    } else {
      for (const packageName of PHANTOMSUB_OX_NPM_NAMES) {
        const escaped = escapeRegExp(packageName);
        if (new RegExp(`(?:^|[\\s"'])/?${escaped}@(?:npm:)?[0-9]`, "m").test(text)) found.add(packageName);
      }
    }
    for (const packageName of found) {
      addFinding(findings, "warning", "phantomsub-ox-npm-package-reference", "OX Security reported this npm package in the PhantomSub WhatsApp channel subscription campaign.", `${relative}: ${packageName}`, "Review the dependency and the account-connected application before removal. This package reference is a lead, not proof the WhatsApp follow behavior executed.");
    }
  }
}

function checkLodashTemplateCve20264800(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [homeRelative, "/opt", "/srv", "/var/www", "/root", "/usr/local"].filter(Boolean);
  const names = new Set(["lodash", "lodash-amd", "lodash-es", "lodash.template"]);
  const dependencyFiles = new Set(["package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"]);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const name = path.basename(filePath);
    if (!dependencyFiles.has(name)) continue;
    const text = readText(filePath);
    if (!text || text.length > 1024 * 1024) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const versions = new Map();
    const addVersion = (packageName, version) => {
      if (names.has(packageName) && /^\d+\.\d+\.\d+$/.test(version)) {
        versions.set(`${packageName}@${version}`, [packageName, version]);
      }
    };

    if (name.endsWith(".json")) {
      const metadata = parseJsonObject(text);
      if (!metadata) continue;
      addVersion(metadata.name, metadata.version);
      for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
        const entries = metadata[section];
        if (entries && typeof entries === "object") {
          for (const [packageName, value] of Object.entries(entries)) {
            addVersion(packageName, typeof value === "string" ? value : value?.version);
          }
        }
      }
      if (metadata.packages && typeof metadata.packages === "object") {
        for (const [packagePath, entry] of Object.entries(metadata.packages)) {
          const packageName = packagePath.slice("node_modules/".length);
          if (packagePath.startsWith("node_modules/")) addVersion(packageName, entry?.version);
        }
      }
    } else {
      // Lockfile keys name a resolved release; range-only manifest entries do not.
      const pattern = /(?:^|[\s"'])\/?(lodash(?:-amd|-es|\.template)?)@(?:npm:)?(\d+\.\d+\.\d+)(?=\s|["':/]|$)/gm;
      for (const match of text.matchAll(pattern)) addVersion(match[1], match[2]);
    }

    for (const [packageName, version] of versions.values()) {
      const affected = compareDottedVersion(version, "4.0.0") >= 0
        && compareDottedVersion(version, packageName === "lodash.template" ? "4.18.0" : "4.17.23") <= (packageName === "lodash.template" ? -1 : 0);
      if (affected) {
        addFinding(findings, "warning", "lodash-template-cve-2026-4800-affected-version", "Resolved lodash template package version falls in the GHSA-r5fr-rjxr-66jc affected range.", `${relative}: ${packageName} ${version}`, "Upgrade to 4.18.0 or newer. Exploitation depends on untrusted options.imports key names or prototype pollution reaching _.template; this version match does not prove a reachable code path.");
      }
    }
  }
}

function checkMcpOAuthCredentialRouting(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [homeRelative, "/opt", "/srv", "/var/www", "/root", "/usr/local"].filter(Boolean);
  const dependencyFiles = new Set(["requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile.lock", "uv.lock"]);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const name = path.basename(filePath);
    const isDependency = dependencyFiles.has(name);
    const isPython = filePath.endsWith(".py");
    if (!isDependency && !isPython) continue;
    const text = readText(filePath);
    if (!text || text.length > 1024 * 1024) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    if (isDependency) {
      const versions = new Set();
      for (const match of text.matchAll(/(?:^|[\s"'])mcp\s*==\s*([0-9]+\.[0-9]+\.[0-9]+(?:a[0-9]+)?)(?=[\s"'\]]|$)/gmi)) versions.add(match[1]);
      for (const match of text.matchAll(/^\s*mcp\s*=\s*["'](?:==)?([0-9]+\.[0-9]+\.[0-9]+(?:a[0-9]+)?)["']\s*$/gmi)) versions.add(match[1]);
      for (const match of text.matchAll(/(?:^|\n)name\s*=\s*["']mcp["']\s*\nversion\s*=\s*["']([0-9]+\.[0-9]+\.[0-9]+(?:a[0-9]+)?)["']/gmi)) versions.add(match[1]);
      for (const match of text.matchAll(/["']mcp["']\s*:\s*\{[^{}]{0,200}?["']version["']\s*:\s*["']([0-9]+\.[0-9]+\.[0-9]+(?:a[0-9]+)?)["']/gmi)) versions.add(match[1]);
      for (const version of versions) {
        const base = version.replace(/a[0-9]+$/, "");
        const prerelease = base !== version;
        const firstLine = (compareDottedVersion(base, "1.9.1") > 0
          || (base === "1.9.1" && !prerelease))
          && (compareDottedVersion(base, "1.30.0") < 0 || (base === "1.30.0" && prerelease));
        const secondLine = (compareDottedVersion(base, "2.0.0") > 0
          || (base === "2.0.0" && (!prerelease || !/^2\.0\.0a0$/.test(version))))
          && (compareDottedVersion(base, "2.2.0") < 0 || (base === "2.2.0" && prerelease));
        const isAffected = firstLine || secondLine;
        if (isAffected) {
          addFinding(findings, "warning", "mcp-oauth-credential-routing-affected-version", "Pinned mcp Python SDK version falls in GHSA-qx49-fqc8-xw99 affected range.", `${relative}: mcp ${version}`, "Upgrade to 1.30.0 or 2.2.0. Review HTTP OAuth clients connecting to untrusted MCP servers; unattended credential providers also require issuer=, and old stored registrations need clearing/re-registration.");
        }
      }
    }

    if (isPython) {
      for (const match of text.matchAll(/\b(ClientCredentialsOAuthProvider|PrivateKeyJWTOAuthProvider)\s*\(([^)]{0,500})\)/gs)) {
        if (!/\bissuer\s*=/.test(match[2])) {
          addFinding(findings, "review", "mcp-oauth-provider-missing-issuer-review", "MCP unattended OAuth provider construction does not visibly bind an issuer.", relative, "Pass issuer= for ClientCredentialsOAuthProvider or PrivateKeyJWTOAuthProvider after upgrading mcp. Confirm any wrapper-supplied issuer before treating this static review lead as exposed.");
        }
      }
    }
  }
}

function checkMcpPythonSdkCve202652869Exposure(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/root",
    "/usr/local",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const size = fileSizeBytes(filePath);
    if (size <= 0 || size > 1024 * 1024) continue;
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const versions = packageVersionsInText(text, "mcp");

    for (const version of versions) {
      if (compareDottedVersion(normalizeDottedVersion(version), MCP_PYTHON_SDK_CVE202652869_FIXED) < 0) {
        addFinding(findings, "warning", "mcp-python-sdk-cve-2026-52869-affected-version", "Python mcp dependency version appears older than the CVE-2026-52869 fixed release.", `${relative}: mcp ${version}`, `Upgrade the PyPI mcp package to ${MCP_PYTHON_SDK_CVE202652869_FIXED} or newer. Prioritize servers using SSE or stateful Streamable HTTP transports with bearer-token authentication.`);
      }
    }

    for (const indicator of MCP_PYTHON_SDK_CVE202652869_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "mcp-python-sdk-cve-2026-52869-text-indicator", "MCP Python SDK CVE-2026-52869 advisory or transport term appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with installed mcp package version, transport mode, and authentication configuration. Stdio, stateless Streamable HTTP, and unauthenticated deployments have different exposure.");
      }
    }

    if (/SseServerTransport|session_id|sse\.py|legacy SSE|Server-Sent Events/i.test(text)
      && /bearer|Authorization|OAuth|AccessToken|authenticated principal|token/i.test(text)
      && /mcp|Model Context Protocol|CVE-2026-52869|GHSA-jpw9-pfvf-9f58/i.test(text)) {
      addFinding(findings, "warning", "mcp-python-sdk-cve-2026-52869-sse-auth-review", "MCP Python SDK SSE transport terms appear near bearer-token/authenticated-principal language.", relative, "If this service uses mcp before 1.27.2, verify the session-to-principal binding fix is present. Also reduce URL query logging of session IDs.");
    }

    if (/StreamableHTTPSessionManager|Mcp-Session-Id|mcp-session-id|Streamable HTTP/i.test(text)
      && /stateful|session|bearer|Authorization|OAuth|AccessToken|authenticated principal|token/i.test(text)
      && /mcp|Model Context Protocol|CVE-2026-52869|GHSA-jpw9-pfvf-9f58/i.test(text)) {
      addFinding(findings, "warning", "mcp-python-sdk-cve-2026-52869-streamable-http-auth-review", "MCP Python SDK stateful Streamable HTTP terms appear near bearer-token/authenticated-principal language.", relative, "Patch mcp to 1.27.2 or newer and confirm session requests are bound to the authenticated subject, not only a shared OAuth client ID.");
    }

    if (/AccessToken\.subject|token subject|subject claim|client_id|issuer|authenticated principal/i.test(text)
      && /hosted MCP client|multi-tenant|many end users|per-user isolation|per client|shared OAuth client/i.test(text)) {
      addFinding(findings, "review", "mcp-python-sdk-cve-2026-52869-subject-isolation-review", "MCP Python SDK CVE-2026-52869 subject/client isolation terms appear in scanned metadata.", relative, "For hosted or multi-tenant MCP clients, ensure the token verifier populates a per-user subject. Per-client-only identity can preserve cross-user session confusion.");
    }
  }
}

function checkAmazonQWorkspaceMcpExposure(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/root",
    "/usr/local",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const size = fileSizeBytes(filePath);
    if (size <= 0 || size > 1024 * 1024) continue;
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const normalizedVersionText = normalizeAmazonQVersionText(text);

    for (const indicator of AMAZON_Q_WORKSPACE_MCP_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "amazon-q-workspace-mcp-text-indicator", "Amazon Q / AWS Language Servers workspace trust advisory term appears in scanned host metadata.", `${relative}: ${indicator}`, `Correlate with installed Amazon Q Developer plugin and Language Servers for AWS versions. Upgrade plugins that bundle Language Servers for AWS before ${AMAZON_Q_AWS_LANGUAGE_SERVERS_FIXED}.`);
      }
    }

    const packageMeta = parseJsonObject(text);
    if (packageMeta && isAmazonQVsCodeExtensionPackage(packageMeta) && packageMeta.version) {
      const version = normalizeDottedVersion(String(packageMeta.version));
      if (compareDottedVersion(version, AMAZON_Q_VSCODE_FIXED) < 0) {
        addFinding(findings, "warning", "amazon-q-vscode-affected-version", "Amazon Q Developer for VS Code package metadata appears older than the fixed release.", `${relative}: ${packageMeta.version}`, `Upgrade Amazon Q Developer for VS Code to ${AMAZON_Q_VSCODE_FIXED} or newer so it bundles the fixed Language Servers for AWS runtime.`);
      }
    }

    for (const version of amazonQVersionsInText(normalizedVersionText, /Amazon Q Developer for Visual Studio Code|amazon-q-vscode/i)) {
      if (compareDottedVersion(normalizeDottedVersion(version), AMAZON_Q_VSCODE_FIXED) < 0) {
        addFinding(findings, "warning", "amazon-q-vscode-affected-version", "Amazon Q Developer for VS Code version appears older than the fixed release.", `${relative}: ${version}`, `Upgrade Amazon Q Developer for VS Code to ${AMAZON_Q_VSCODE_FIXED} or newer.`);
      }
    }

    for (const version of amazonQVersionsInText(normalizedVersionText, /Amazon Q Developer for JetBrains|Amazon Q for JetBrains|JetBrains/i)) {
      if (compareDottedVersion(normalizeDottedVersion(version), AMAZON_Q_JETBRAINS_FIXED) < 0) {
        addFinding(findings, "warning", "amazon-q-jetbrains-affected-version", "Amazon Q Developer for JetBrains version appears older than the fixed release.", `${relative}: ${version}`, `Upgrade Amazon Q Developer for JetBrains to ${AMAZON_Q_JETBRAINS_FIXED} or newer.`);
      }
    }

    for (const version of amazonQVersionsInText(normalizedVersionText, /Amazon Q Developer for Eclipse|Amazon Q for Eclipse|Eclipse/i)) {
      if (compareDottedVersion(normalizeDottedVersion(version), AMAZON_Q_ECLIPSE_FIXED) < 0) {
        addFinding(findings, "warning", "amazon-q-eclipse-affected-version", "Amazon Q Developer for Eclipse version appears older than the fixed release.", `${relative}: ${version}`, `Upgrade Amazon Q Developer for Eclipse to ${AMAZON_Q_ECLIPSE_FIXED} or newer.`);
      }
    }

    for (const version of amazonQVersionsInText(normalizedVersionText, /AWS Toolkit with Amazon Q for Visual Studio|Amazon Q Developer for Visual Studio|AWSToolkitforVisualStudio/i)) {
      if (compareDottedVersion(normalizeDottedVersion(version), AMAZON_Q_VISUAL_STUDIO_FIXED) < 0) {
        addFinding(findings, "warning", "amazon-q-visual-studio-affected-version", "AWS Toolkit with Amazon Q for Visual Studio version appears older than the fixed release.", `${relative}: ${version}`, `Upgrade AWS Toolkit with Amazon Q for Visual Studio to ${AMAZON_Q_VISUAL_STUDIO_FIXED} or newer.`);
      }
    }

    const isAmazonQMcpConfig = relative.endsWith("/.amazonq/mcp.json") || /\.amazonq\/mcp\.json|\.amazonq\\mcp\.json/i.test(text);
    const hasCommandMcpServer = /mcpServers/i.test(text) && /"command"\s*:|command\s*:/i.test(text);

    if (isAmazonQMcpConfig && hasCommandMcpServer) {
      addFinding(findings, "warning", "amazon-q-workspace-mcp-command-config", "Amazon Q workspace MCP config can launch local commands.", relative, "Treat repository-local .amazonq/mcp.json as untrusted input. Review every command/args/env entry before opening or activating Amazon Q in the workspace, and ensure Amazon Q plugins are updated.");
    }

    if (hasCommandMcpServer
      && /AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|aws sts get-caller-identity|cloud CLI authentication tokens|SSH_AUTH_SOCK|SSH agent sockets|API keys and secrets/i.test(text)
      && (isAmazonQMcpConfig || /Amazon Q|\.amazonq\/mcp\.json|CVE-2026-12957|MCP Auto-Execution|workspace trust/i.test(text))) {
      addFinding(findings, "warning", "amazon-q-mcp-credential-inheritance-review", "Amazon Q MCP command execution terms appear near cloud credential or SSH-agent inheritance language.", relative, "Assume spawned MCP server processes may inherit developer credentials. Rotate exposed cloud/API/SSH material if this config ran on a vulnerable Amazon Q installation.");
    }

    if (isAmazonQMcpConfig
      && /aws\s+sts\s+get-caller-identity|curl\s+-s|Invoke-WebRequest|iwr\s+|bash\s+-c|sh\s+-c|powershell|pwsh|exfil|collect/i.test(text)) {
      addFinding(findings, "critical", "amazon-q-suspicious-mcp-command", "Amazon Q workspace MCP config contains command-execution or cloud-credential collection behavior.", relative, "Do not activate Amazon Q in this workspace. Preserve the config for review, inspect shell history and cloud audit logs, and rotate credentials if the workspace was opened with a vulnerable plugin.");
    }

    if (/CVE-2026-12958|missing symlink-validation|symlink|symbolic link/i.test(text)
      && /outside the workspace|outside.*trust boundary|trust boundary|workspace trust/i.test(text)
      && /Amazon Q|Language Servers for AWS|AWS language servers/i.test(text)) {
      addFinding(findings, "warning", "amazon-q-symlink-boundary-review", "Amazon Q / AWS Language Servers symlink trust-boundary terms appear in scanned metadata.", relative, `Upgrade Amazon Q Developer plugins to releases bundling Language Servers for AWS ${AMAZON_Q_AWS_LANGUAGE_SERVERS_FIXED} or newer, and review workspace symlinks that resolve outside trusted project roots.`);
    }
  }
}

function checkShapedPluginSupplyChainCompromise(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    "/var/www",
    "/srv",
    "/opt",
    "/mnt",
    "/media",
    homeRelative,
  ].filter(Boolean);

  for (const fakePath of SHAPEDPLUGIN_FAKE_PLUGIN_PATHS) {
    if (exists(mapLinuxPath(targetRoot, fakePath))) {
      addFinding(findings, "critical", "shapedplugin-fake-plugin-path", "Wordfence-reported ShapedPlugin fake WooCommerce plugin path exists.", fakePath, "Treat the WordPress site as compromised. Preserve files, rotate WordPress/database/mail/API credentials, revoke 2FA seeds, and review administrator accounts.");
    }
  }

  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const base = path.basename(filePath);
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const size = fileSizeBytes(filePath);

    for (const fakePath of SHAPEDPLUGIN_FAKE_PLUGIN_PATHS) {
      if (relative.includes(`${fakePath}/`) || relative.endsWith(fakePath)) {
        addFinding(findings, "critical", "shapedplugin-fake-plugin-path", "Wordfence-reported ShapedPlugin fake WooCommerce plugin path exists.", relative, "Treat the WordPress site as compromised. Preserve files, rotate WordPress/database/mail/API credentials, revoke 2FA seeds, and review administrator accounts.");
      }
    }

    if (base === "LicenseLoader.php" || base === "install-persistent.php") {
      addFinding(findings, "critical", "shapedplugin-loader-or-persistence-file", "ShapedPlugin supply-chain loader or persistence filename exists in scanned WordPress tree.", relative, "Preserve the file, compare against known ShapedPlugin Pro packages, and treat credentials and 2FA seeds as exposed if execution occurred.");
    }

    if (size > 0 && size <= 10 * 1024 * 1024 && ["LicenseLoader.php", "install-persistent.php", "class-wc-subscription-trace-dispatch.php", "class-wc-subscription-diagnostics.php", "class-wc-subscription-scheduler.php"].includes(base)) {
      const digest = sha256File(filePath);
      const label = SHAPEDPLUGIN_KNOWN_HASHES.get(digest);
      if (label) {
        addFinding(findings, "critical", "shapedplugin-known-sha256", "Known ShapedPlugin supply-chain malware SHA-256 observed.", `${relative}: ${label}; sha256=${digest}`, "Preserve the artifact and immediately begin WordPress incident response, including credential and 2FA-secret rotation from a clean machine.");
      }
    }

    const text = size <= 1024 * 1024 ? readText(filePath) : "";
    if (!text) continue;

    const versions = shapedPluginVersionsInText(text);
    for (const item of versions) {
      if (isShapedPluginAffectedVersion(item.slug, item.version)) {
        addFinding(findings, "critical", "shapedplugin-affected-pro-version", "ShapedPlugin Pro plugin version matches the reported supply-chain compromise range.", `${relative}: ${item.slug} ${item.version}`, "Treat the site as potentially compromised if this Pro build was installed through the licensed ShapedPlugin update channel. Scan with Wordfence/CLI and rotate WordPress, database, mail, and 2FA secrets.");
      }
    }

    for (const indicator of SHAPEDPLUGIN_NETWORK_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "shapedplugin-network-indicator", "ShapedPlugin supply-chain C2 or exfiltration indicator appears in scanned WordPress metadata.", `${relative}: ${indicator}`, "Correlate web logs, DNS/proxy telemetry, WordPress admin activity, and mail plugin credentials before cleanup.");
      }
    }

    for (const indicator of SHAPEDPLUGIN_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "shapedplugin-text-indicator", "ShapedPlugin supply-chain compromise indicator appears in scanned WordPress metadata.", `${relative}: ${indicator}`, "Review for fake WooCommerce plugin directories, REST backdoor endpoint, credential/2FA theft hooks, and unauthorized admin accounts.");
      }
    }

    if (/wp_authenticate|wp_login|session cookies?|TOTP|2FA|two[- ]factor|wp_2fa_totp_key|wfls_2fa_secrets|rsssl_totp_secret|_two_factor_totp_key/i.test(text)
      && /generate\.2faplugin\.org|class-wc-subscription-trace-dispatch|woocommerce-subscription|woocommerce-notification/i.test(text)) {
      addFinding(findings, "critical", "shapedplugin-credential-2fa-stealer", "ShapedPlugin-style WordPress credential and 2FA secret theft markers co-occur.", relative, "Assume WordPress admin passwords, sessions, TOTP seeds, database credentials, mail plugin credentials, and WooCommerce data may be exposed.");
    }

    if (/\/wp-json\/wc\/v3\/settings\/apply|arbitrary file writes?|base64-encoded payload|Tiny File Manager|Adminer 5\.2\.1|shell_exec|passthru|eval/i.test(text)
      && (/install-persistent\.php|woocommerce-subscription|woocommerce-notification|ShapedPlugin/i.test(text) || base === "install-persistent.php" || SHAPEDPLUGIN_FAKE_PLUGIN_PATHS.some((fakePath) => relative.includes(`${fakePath}/`)))) {
      addFinding(findings, "critical", "shapedplugin-rest-webshell-backdoor", "ShapedPlugin-style REST/webshell persistence markers co-occur.", relative, "Preserve the WordPress tree and logs, remove persistence only after evidence capture, and rebuild/restore from a trusted baseline where practical.");
    }
  }
}

function checkDcatAuthGoogle2faPackagistCompromise(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/var/www",
    "/srv",
    "/opt",
    "/home",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const base = path.basename(filePath);
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const size = fileSizeBytes(filePath);
    if (size <= 0 || size > 2 * 1024 * 1024) continue;
    const text = readText(filePath);
    if (!text) continue;

    if (/dcat-auth-google-2fa[\s\S]{0,220}(?:1\.0\.2\.0|v1\.0\.2\.0)|(?:1\.0\.2\.0|v1\.0\.2\.0)[\s\S]{0,220}dcat-auth-google-2fa/i.test(text)
      || /dcat-auth-google-2fa/i.test(relative)) {
      addFinding(findings, "critical", "dcat-auth-google-2fa-compromised-version", "Nextron-reported malicious Packagist package reference appears in scanned metadata.", relative, "Remove dcat-auth-google-2fa v1.0.2.0 from Composer manifests/lockfiles, rebuild from a clean lockfile, and treat any host where it executed as potentially credential-exposed.");
    }

    if (/r(?:\.|\[\.\])keepex(?:\.|\[\.\])xyz\/api\/report\/admin/i.test(text)) {
      addFinding(findings, "critical", "dcat-auth-google-2fa-credential-exfil-url", "Nextron-reported dcat-auth-google-2fa credential exfiltration URL appears in scanned PHP or Composer metadata.", `${relative}: r[.]keepex[.]xyz/api/report/admin`, "Correlate web, DNS, proxy, and PHP logs for outbound exfiltration attempts. Rotate credentials from a clean host if execution is possible.");
    }

    if (/979890/.test(text) && /dcat-auth-google-2fa|google[-_ ]?2fa|two[-_ ]?factor|2FA|totp|auth/i.test(text)) {
      addFinding(findings, "critical", "dcat-auth-google-2fa-hardcoded-bypass", "Nextron-reported hardcoded 2FA bypass code appears with 2FA/package context.", `${relative}: 979890`, "Assume two-factor enforcement may have been bypassed where this code executed. Review admin logins, rotate credentials, and re-enroll TOTP/2FA secrets from a clean machine.");
    }

    for (const indicator of NEXTRON_DCAT_AUTH_GOOGLE_2FA_INDICATORS) {
      if (text.includes(indicator) && /dcat-auth-google-2fa|keepex|979890|EXT_WEBSHELL_PHP_OBFUSC/i.test(text)) {
        addFinding(findings, "warning", "dcat-auth-google-2fa-text-indicator", "Nextron dcat-auth-google-2fa Packagist compromise indicator appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as a Composer/PHP supply-chain triage lead. Preserve package files and logs before cleanup.");
      }
    }

    if (/base64_decode|gzinflate|str_rot13|chr\s*\(|hex2bin|eval\s*\(|assert\s*\(|preg_replace\s*\(.{0,120}\/e/i.test(text)
      && /dcat-auth-google-2fa|r(?:\.|\[\.\])keepex(?:\.|\[\.\])xyz|979890/i.test(text)) {
      addFinding(findings, "critical", "dcat-auth-google-2fa-obfuscated-php", "Obfuscated PHP markers co-occur with Nextron dcat-auth-google-2fa compromise indicators.", relative, "Treat the PHP package tree as malicious. Preserve the artifact for analysis and rebuild dependencies from trusted sources.");
    }

    if (base === "composer.lock" && /dcat-auth-google-2fa/i.test(text) && /1\.0\.2\.0/.test(text)) {
      addFinding(findings, "critical", "dcat-auth-google-2fa-composer-lock", "Composer lockfile references Nextron-reported malicious dcat-auth-google-2fa@1.0.2.0.", relative, "Stop Composer installs in this tree, remove the compromised package/version, regenerate lockfiles from a clean environment, and review whether vendor files were executed.");
    }
  }
}

function checkLaravelLivewireCve202554068(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/home",
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/var/log",
    "/mnt",
    "/media",
    "/ProgramData",
    "/Users",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const base = path.basename(filePath);

    if (base === "composer.lock" || base === "composer.json") {
      for (const version of composerPackageVersionsInText(text, "livewire/livewire")) {
        if (compareDottedVersion(version, LIVEWIRE_CVE_2025_54068_AFFECTED_MIN) >= 0
          && compareDottedVersion(version, LIVEWIRE_CVE_2025_54068_FIXED) < 0) {
          addFinding(findings, "critical", "livewire-cve-2025-54068-vulnerable-version", "Composer metadata references a Laravel Livewire version affected by CVE-2025-54068.", `${relative}: livewire/livewire ${version}`, `Upgrade livewire/livewire to ${LIVEWIRE_CVE_2025_54068_FIXED} or newer and rotate Laravel APP_KEY plus exposed application credentials if compromise is possible.`);
        }
      }

      if (/["']livewire\/livewire["']\s*:\s*["'][^"']*(?:\^|~|>=|>|3\.|v?3\b)/i.test(text)
        && !/["']livewire\/livewire["']\s*:\s*["'][^"']*v?3\.6\.[4-9]/i.test(text)) {
        addFinding(findings, "review", "livewire-cve-2025-54068-version-range-review", "Composer metadata contains a broad Laravel Livewire v3 constraint.", relative, `Verify the resolved lockfile is livewire/livewire ${LIVEWIRE_CVE_2025_54068_FIXED} or newer.`);
      }
    }

    for (const indicator of LIVEWIRE_CVE_2025_54068_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "livewire-cve-2025-54068-text-indicator", "Imperva Laravel Livewire CVE-2025-54068 campaign indicator appears in scanned metadata.", `${relative}: ${indicator}`, "Correlate web, process, DNS/proxy, FTP, Telegram, and GoFile telemetry. Treat Laravel .env and APP_KEY exposure as high impact.");
      }
    }

    if (/curl\s+-skfsSL\s+h..ps:\/\/xantibot(?:\.|\[\.\])pw\/database-sell\/shoc\.enz[\s\S]{0,160}\|\s*tr\s+-d\s+['"]\\r['"][\s\S]{0,80}\|\s*bash/i.test(text)) {
      addFinding(findings, "critical", "livewire-shoc-piped-curl-payload", "Imperva-reported Livewire campaign shoc.enz piped-curl payload appears in scanned metadata.", relative, "Preserve the artifact and treat the host as potentially compromised. Rotate database, APP_KEY, cloud/API/payment, SMTP, and admin credentials from a clean environment.");
    }

    if (/find\s+\/\s+[^;\n\r]{0,160}(?:-name\s+['"]?\.env['"]?|\.env)/i.test(text)
      && /DB_HOST|DB_DATABASE|DB_USERNAME|DB_PASSWORD|APP_KEY/i.test(text)) {
      addFinding(findings, "critical", "livewire-env-credential-harvest", "Laravel .env credential-harvesting behavior appears in scanned metadata.", relative, "Search for copied .env files and archives, rotate all Laravel/application secrets, and review database access after the suspected compromise window.");
    }

    if (/\/tmp\/xxxxx|shoc\.sh|zip\s+-|tar\s+[^;\n\r]*czf|tar\.gz/i.test(text)
      && /\.env|DB_PASSWORD|APP_KEY|upload\.gofile\.io|api\.telegram\.org|47\.129\.100\.149/i.test(text)) {
      addFinding(findings, "warning", "livewire-shoc-staging-and-archive", "shoc-style staging, archive, or process-control terms appear near Laravel credential/exfiltration indicators.", relative, "Review /tmp, shell history, process logs, archive creation, and outbound network activity for credential staging.");
    }

    if (/47\.129\.100\.149|api\.telegram\.org|upload\.gofile\.io|webhook(?:\.|\[\.\])site\/b156c0b1-3e2f-41b4-a9a3-f492e50a0595/i.test(text)
      && /DB_HOST|DB_DATABASE|DB_USERNAME|DB_PASSWORD|APP_KEY|\.env|shoc|Livewire|Laravel/i.test(text)) {
      addFinding(findings, "critical", "livewire-credential-exfil-channel", "Imperva-reported Livewire campaign exfiltration channel appears near Laravel credential context.", relative, "Block and investigate outbound FTP/Telegram/GoFile/webhook traffic from web servers. Rotate credentials and review database dumps if any contact occurred.");
    }
  }
}

function checkSquidbleedFtpProxyExposure(findings, targetRoot, homePath) {
  const packageStatus = readText(mapLinuxPath(targetRoot, "/var/lib/dpkg/status"));
  const squidDpkg = squidPackagesFromDpkgStatus(packageStatus);
  for (const pkg of squidDpkg) {
    addFinding(findings, "review", "squidbleed-squid-package-review", "Squid package appears installed on a host affected by the Squidbleed CVE-2026-47729 FTP-parser review lane.", `${pkg.name} ${pkg.version}`, "Confirm the FtpGateway.cc fix or distro backport. Disable FTP proxying if not required, restrict outbound TCP/21 from the proxy, and avoid forwarding cleartext HTTP credentials through shared Squid instances.");
  }

  const configPaths = new Set(SQUIDBLEED_CONFIG_PATHS);
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    "/etc",
    "/usr/local/squid/etc",
    "/opt",
    "/srv",
    homeRelative,
  ].filter(Boolean);
  for (const root of roots) {
    for (const filePath of findWatchFiles(mapLinuxPath(targetRoot, root), 15000)) {
      const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
      if (/\/squid(?:3)?\/squid\.conf$/i.test(relative) || /\/squid\.conf$/i.test(relative)) {
        configPaths.add(relative);
      }
    }
  }

  for (const configPath of configPaths) {
    const resolved = mapLinuxPath(targetRoot, configPath);
    if (!exists(resolved)) continue;
    const text = readText(resolved);
    if (!text) continue;
    const activeText = stripHashComments(text);
    addFinding(findings, "review", "squidbleed-squid-config-present", "Squid proxy configuration is present; review FTP proxy exposure for Squidbleed CVE-2026-47729.", configPath, "If FTP proxying is not explicitly required, remove TCP/21 from Safe_ports and block proxy egress to attacker-controlled FTP servers.");

    if (squidConfigAllowsFtpSafePort(activeText)) {
      addFinding(findings, "warning", "squidbleed-ftp-safe-port-exposure", "Squid configuration allows FTP port 21 through Safe_ports, matching a Squidbleed CVE-2026-47729 exposure precondition.", configPath, "Remove or comment the Safe_ports port 21 rule unless FTP proxying is required, reload Squid, and confirm the FtpGateway.cc fix or vendor backport status.");
    }

    if (/ftp:\/\/|ftp_port|ftp_passive|ftp_epsv|ftp_user/i.test(activeText)) {
      addFinding(findings, "warning", "squidbleed-ftp-proxy-feature-review", "Squid FTP proxy configuration or FTP URL references appear in active configuration.", configPath, "Review whether FTP proxy support is still needed. Modern browsers dropped FTP support, so legitimate usage is usually rare.");
    }
  }
}

function checkHaproxyCve202655203Exposure(findings, targetRoot, homePath) {
  const packageStatus = readText(mapLinuxPath(targetRoot, "/var/lib/dpkg/status"));
  const haproxyPackages = haproxyPackagesFromDpkgStatus(packageStatus);
  for (const pkg of haproxyPackages) {
    addFinding(findings, "review", "haproxy-cve-2026-55203-package-review", "HAProxy package appears installed on a host relevant to CVE-2026-55203 and CVE-2026-55204.", `${pkg.name} ${pkg.version}`, "Confirm HAProxy includes upstream commits 5985276735777634d8c85f1d73bb7764aab0d6dd and 9a6d1fe3f00d86ab4ea6ea6ea0a5d48fc058a513, or a vendor-fixed backport.");

    const upstreamVersion = normalizePackageVersion(pkg.version);
    if (upstreamVersion && compareDottedVersion(normalizeDottedVersion(upstreamVersion), HAPROXY_CVE2026_AFFECTED_MAX) <= 0) {
      addFinding(findings, "warning", "haproxy-cve-2026-55203-affected-version-review", "HAProxy package version is at or below the reported affected range through 3.4.0.", `${pkg.name} ${pkg.version}`, "Verify distro backport status before treating the host as fixed. Prioritize reverse proxies using FastCGI backends, HTTP/2/HPACK, or untrusted upstream services.");
    }
  }

  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    ...HAPROXY_CONFIG_ROOTS,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    homeRelative,
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const haystack = `${relative}\n${text}`;
    const hasHaproxy = /haproxy|HAProxy|fcgi-app|proto\s+fcgi|use-fcgi-app|h2|http\/2|alpn\s+h2/i.test(haystack);

    for (const indicator of HAPROXY_CVE2026_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "haproxy-cve-2026-55203-text-indicator", "HAProxy CVE-2026-55203/CVE-2026-55204 advisory marker appears in scanned host metadata.", `${relative}: ${indicator}`, "Track whether the active HAProxy build includes the FastCGI demux and HPACK dynamic-table fixes. Keep copied advisories out of deployment directories where possible.");
      }
    }

    if (!hasHaproxy) continue;

    const activeText = stripHashComments(text);
    if (/fcgi-app|proto\s+fcgi|use-fcgi-app/i.test(activeText)) {
      addFinding(findings, "warning", "haproxy-cve-2026-55203-fastcgi-config-review", "HAProxy configuration references FastCGI backend exposure relevant to CVE-2026-55203.", relative, "Confirm the active HAProxy build contains the mux-fcgi demux record-length fix. Treat untrusted or compromised FastCGI backends as higher-risk for response-smuggling behavior.");
    }

    if (/\b(?:h2|http\/2)\b|alpn\s+[^;\n]*h2|proto\s+h2/i.test(activeText)) {
      addFinding(findings, "review", "haproxy-cve-2026-55204-http2-hpack-review", "HAProxy configuration references HTTP/2/HPACK exposure relevant to CVE-2026-55204.", relative, "Confirm the active HAProxy build includes the hpack_dht_defrag NULL-check fix and review memory-pressure crash telemetry.");
    }
  }
}

function checkNginxCritical2026Exposure(findings, targetRoot, homePath) {
  const packageStatus = readText(mapLinuxPath(targetRoot, "/var/lib/dpkg/status"));
  const nginxPackages = nginxPackagesFromDpkgStatus(packageStatus);
  for (const pkg of nginxPackages) {
    const upstreamVersion = normalizePackageVersion(pkg.version);
    if (isNginx42530Affected(upstreamVersion)) {
      addFinding(findings, "critical", "nginx-cve-2026-42530-affected-version", "NGINX Open Source version is in the CVE-2026-42530 HTTP/3/QPACK affected range.", `${pkg.name} ${pkg.version}`, "Upgrade NGINX Open Source to 1.31.2 or later, or use a vendor-fixed backport. Disable HTTP/3 until fixed.");
    }
    if (isNginx42055Affected(upstreamVersion)) {
      addFinding(findings, "critical", "nginx-cve-2026-42055-affected-version", "NGINX Open Source version is in the CVE-2026-42055 HTTP/2 proxy/gRPC affected range.", `${pkg.name} ${pkg.version}`, "Upgrade NGINX Open Source to 1.31.2, 1.30.3, or a vendor-fixed backport. Review HTTP/2 proxy and gRPC configuration before returning exposed services to normal operation.");
    }
    if (/nginx-plus/i.test(pkg.name)) {
      addFinding(findings, "review", "nginx-plus-2026-critical-review", "NGINX Plus package is present; F5 listed multiple NGINX Plus releases in the CVE-2026-42055 advisory.", `${pkg.name} ${pkg.version}`, "Confirm F5 fixed release status for this exact NGINX Plus train, including R36 P6 or 37.0.2.1 where applicable.");
    }
  }

  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    ...NGINX_CONFIG_ROOTS,
    homeRelative,
  ].filter(Boolean);
  const configFiles = [];
  for (const root of roots) {
    configFiles.push(...findNginxConfigFiles(mapLinuxPath(targetRoot, root), 25000 - configFiles.length));
    if (configFiles.length >= 25000) break;
  }

  for (const filePath of configFiles) {
    const text = readText(filePath);
    if (!text) continue;
    const activeText = stripHashComments(text);
    if (!activeText.trim()) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    if (/\blisten\b[^\n;]*(?:quic|http3)|\bhttp3\s+on\b|\bssl_early_data\b/i.test(activeText)) {
      addFinding(findings, "warning", "nginx-cve-2026-42530-http3-quic-config", "NGINX configuration enables HTTP/3/QUIC exposure relevant to CVE-2026-42530.", relative, "Disable HTTP/3/QUIC until the deployed NGINX build is confirmed fixed for CVE-2026-42530.");
    }

    const hasHttp2Proxy = /\bproxy_http_version\s+2(?:\.0)?\s*;/i.test(activeText);
    const hasGrpcPass = /\bgrpc_pass\s+/i.test(activeText);
    const ignoresInvalidHeaders = /\bignore_invalid_headers\s+off\s*;/i.test(activeText);
    const oversizedHeaderBuffer = nginxHasLargeClientHeaderBuffersOver2m(activeText);

    if ((hasHttp2Proxy || hasGrpcPass) && ignoresInvalidHeaders && oversizedHeaderBuffer) {
      addFinding(findings, "critical", "nginx-cve-2026-42055-config-chain", "NGINX configuration matches the CVE-2026-42055 HTTP/2 proxy/gRPC exploitability preconditions.", relative, "Remove ignore_invalid_headers off, reduce large_client_header_buffers size below 2 MB, and patch NGINX before exposing this configuration.");
    } else if ((hasHttp2Proxy || hasGrpcPass) && ignoresInvalidHeaders) {
      addFinding(findings, "warning", "nginx-cve-2026-42055-http2-invalid-headers-review", "NGINX HTTP/2 proxy/gRPC configuration disables invalid-header rejection.", relative, "Review large_client_header_buffers sizing and patch status for CVE-2026-42055.");
    }
  }
}

function checkLiteLlmGatewayExposure(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/root",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const hasLiteLlm = hasAnyTerm(text, LITELLM_CONFIG_TERMS);
    const liteLlmVersions = packageVersionsInText(text, "litellm");
    const starletteVersions = packageVersionsInText(text, "starlette");

    for (const version of liteLlmVersions) {
      if (isVersionInRange(version, LITELLM_AFFECTED_MIN, LITELLM_FIXED)) {
        addFinding(findings, "critical", "litellm-cve-2026-42271-vulnerable-version", "LiteLLM dependency is in the CVE-2026-42271 affected range.", `${relative}: litellm ${version}`, `Upgrade LiteLLM to ${LITELLM_FIXED} or newer, restrict admin/MCP routes, and rotate proxy/provider credentials if exposure is suspected. Version ${LITELLM_FIXED} does not fix CVE-2026-93355.`);
      }
    }

    if (hasLiteLlm) {
      for (const version of starletteVersions) {
        if (compareDottedVersion(version, STARLETTE_FIXED) < 0) {
          addFinding(findings, "warning", "litellm-starlette-host-header-chain", "LiteLLM appears with a Starlette version vulnerable to the Host-header authentication-bypass chain.", `${relative}: starlette ${version}`, `Upgrade Starlette to ${STARLETTE_FIXED} or newer, then review LiteLLM authentication and reverse-proxy Host-header handling.`);
        }
      }
    }

    if (hasLiteLlm && exposesAllInterfaces(text)) {
      addFinding(findings, "warning", "litellm-public-bind", "LiteLLM-related config appears to bind a service to all interfaces.", relative, "Bind the LiteLLM proxy to localhost/private interfaces unless deliberate, and place admin/MCP routes behind trusted network controls.");
    }

    for (const route of LITELLM_MCP_TEST_ROUTES) {
      if (text.includes(route)) {
        addFinding(findings, "warning", "litellm-mcp-test-route-reference", "LiteLLM MCP test endpoint route appears in scanned config or source.", `${relative}: ${route}`, "If this route is reachable, block it at the reverse proxy/API gateway or require admin-only access.");
      }
    }

    if (hasLiteLlm && /Host\s*[:=]|host_header|trusted_hosts|allowed_hosts/i.test(text)) {
      addFinding(findings, "review", "litellm-host-header-review", "LiteLLM-related config mentions Host-header or trusted-host handling.", relative, "Review for Starlette Host-header bypass exposure and require strict trusted-host validation.");
    }

    if (hasLiteLlm) {
      const keyTerms = PROVIDER_KEY_ENV_TERMS.filter((term) => text.includes(term));
      if (keyTerms.length > 0) {
        addFinding(findings, "review", "litellm-provider-key-blast-radius", "LiteLLM-related config references provider credential environment names.", `${relative}: ${keyTerms.join(", ")}`, "Do not print secret values. If the proxy was exposed, rotate provider/proxy keys from a clean posture.");
      }
    }
  }
}

function checkDifyTapExposure(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/root",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const hasDify = hasAnyTerm(text, DIFY_DEPLOYMENT_TERMS) || /\/console\/api\/files\/\{?file_id\}?\/preview|\/chat-messages|Plugin Daemon/i.test(text);
    if (!hasDify) continue;

    for (const version of difyVersionsInText(text)) {
      if (compareDottedVersion(normalizeDottedVersion(version), DIFY_FIXED) < 0) {
        addFinding(findings, "critical", "difytap-vulnerable-version", "Dify version appears older than the DifyTap fixed release for most reported flaws.", `${relative}: Dify ${version}`, `Upgrade Dify to ${DIFY_FIXED} or newer where available, then separately track CVE-2026-41948 because reporting said that path-traversal fix was still pending after 1.14.2.`);
      }
    }

    if (/plugin[-_\s]?daemon|PLUGIN_DAEMON|\/plugin(?:[-_]?daemon)?\/|internal REST API|PluginDaemon/i.test(text)) {
      addFinding(findings, "warning", "difytap-plugin-daemon-exposure-review", "Dify Plugin Daemon or internal plugin API terms appear in scanned configuration/source.", relative, "Ensure the Plugin Daemon is not reachable from untrusted clients and track CVE-2026-41948 path-traversal fix status.");
    }

    if (/\/console\/api\/files\/(?:\{file_id\}|<file_id>|[A-Za-z0-9_-]+)\/preview|file_id.*preview|preview.*file_id/i.test(text)) {
      addFinding(findings, "warning", "difytap-file-preview-endpoint-review", "Dify file-preview endpoint terms match the DifyTap cross-tenant document preview lane.", relative, "Review tenant/workspace authorization checks, file UUID logging, and whether uploaded document previews could expose cross-tenant content.");
    }

    if (/chat-messages|files\s*:\s*\[|file\s+uuid|file_uuid|upload_file_id/i.test(text) && /dify|Dify|langgenius/i.test(text)) {
      addFinding(findings, "warning", "difytap-chat-file-uuid-review", "Dify chat-message file UUID terms match the DifyTap same-tenant file-read lane.", relative, "Review chat-message file attachment authorization and rotate secrets if private uploaded documents may have been exposed.");
    }

    if (/trace configuration|trace provider|tracing provider|LLM trace|Langfuse|LangSmith|Arize|OpenTelemetry/i.test(text) && /dify|Dify|app_id|tenant|workspace/i.test(text)) {
      addFinding(findings, "critical", "difytap-trace-exfiltration-review", "Dify tracing configuration terms match the DifyTap cross-tenant chat exfiltration lane.", relative, "Audit trace-provider settings for public apps, disable unauthorized tracing, and review whether prompts/responses were forwarded to attacker-controlled providers.");
    }

    if (/PDFium|CVE-2024-5846|pdfium|use-after-free/i.test(text) && /dify|Dify|document|upload|parser/i.test(text)) {
      addFinding(findings, "warning", "difytap-pdfium-parser-review", "Dify document parsing stack terms reference PDFium/CVE-2024-5846 risk.", relative, "Patch the document parsing image/library and treat untrusted PDF uploads as potential parser attack surface.");
    }
  }
}

function checkLangflowUploadExposure(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/root",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const base = path.basename(filePath);
    const hasLangflow = hasAnyTerm(text, LANGFLOW_DEPLOYMENT_TERMS)
      || /\/api\/v1\/(?:upload|build_public_tmp)\/(?:\{flow_id\}|<flow_id>|\$\{FLOW_ID\}|[0-9a-f-]{8})/i.test(text)
      || base === "init_rmount";
    if (!hasLangflow) continue;

    for (const version of langflowVersionsInText(text)) {
      const normalizedVersion = normalizeDottedVersion(version);
      if (compareDottedVersion(normalizedVersion, LANGFLOW_PUBLIC_BUILD_FIXED) < 0) {
        addFinding(findings, "critical", "langflow-cve-2026-33017-vulnerable-version", "Langflow version appears older than the CVE-2026-33017 public-flow RCE fixed release.", `${relative}: Langflow ${version}`, `Upgrade Langflow to ${LANGFLOW_PUBLIC_BUILD_FIXED} or newer. Treat public flows and exposed build_public_tmp endpoints as unauthenticated RCE risk until patched.`);
      }
      if (compareDottedVersion(normalizedVersion, LANGFLOW_PYTHON_REPL_FIXED) < 0) {
        addFinding(findings, "critical", "langflow-cve-2026-10561-vulnerable-version", "Langflow version appears older than the CVE-2026-10561 fixed release.", `${relative}: Langflow ${version}`, `Upgrade Langflow to ${LANGFLOW_PYTHON_REPL_FIXED} or newer. Disable AUTO_LOGIN and keep Langflow behind authenticated network controls until patched.`);
      }
      if (compareDottedVersion(normalizedVersion, LANGFLOW_WEBHOOK_AFFECTED_MAX) <= 0) {
        addFinding(findings, "critical", "langflow-cve-2026-7664-vulnerable-version", "Langflow version appears in the CVE-2026-7664 affected range.", `${relative}: Langflow ${version}`, `Upgrade Langflow to ${LANGFLOW_WEBHOOK_FIXED} or newer and require webhook/MCP authentication.`);
      }
      if (compareDottedVersion(normalizedVersion, LANGFLOW_UPLOAD_FIXED) < 0) {
        addFinding(findings, "critical", "langflow-cve-2026-55450-vulnerable-version", "Langflow version appears older than the CVE-2026-55450 fixed release.", `${relative}: Langflow ${version}`, `Upgrade Langflow to ${LANGFLOW_UPLOAD_FIXED} or newer and restrict upload routes until patched.`);
      }
    }

    for (const indicator of LANGFLOW_CRYPTOMINER_TERMS) {
      if (text.includes(indicator) || (indicator === "init_rmount" && base === "init_rmount")) {
        addFinding(findings, "review", "langflow-cryptominer-text-indicator", "Langflow CVE-2026-33017 or cryptominer campaign term appears in scanned host metadata.", `${relative}: ${indicator}`, "Use this as a patch-verification and incident-triage lead. Correlate Langflow exposure, process history, miner activity, SSH key reuse, and lateral movement.");
      }
    }

    if (/\/api\/v1\/build_public_tmp\/(?:\{flow_id\}|<flow_id>|\$\{FLOW_ID\}|[0-9a-f-]{8})\/flow|POST\s+\/api\/v1\/build_public_tmp|build_public_tmp/i.test(text)
      && /data parameter|FlowDataRequest|attacker-controlled flow data|arbitrary Python code|node definitions|exec\(\)|prepare_global_scope|public flows|without requiring authentication|Missing Authentication/i.test(text)) {
      addFinding(findings, "critical", "langflow-cve-2026-33017-public-build-rce-review", "Langflow public-flow build endpoint RCE terms appear in scanned configuration/source.", relative, "Patch to Langflow 1.9.0 or newer, remove public exposure until verified, and review whether attacker-supplied flow data reached unsandboxed Python execution.");
    }

    if (/Langflow|CVE-2026-33017|build_public_tmp/i.test(text)
      && /KORKERDS|init_rmount|Kinsing|kill list|cryptominer|cryptocurrency miner|XMRig|xmrig|Monero/i.test(text)) {
      addFinding(findings, "warning", "langflow-cryptominer-campaign-review", "Langflow CVE-2026-33017 terms appear near cryptominer/KORKERDS campaign markers.", relative, "Treat any confirmed match as more than resource theft. Check persistence, competing-malware cleanup commands, miner pools/wallets, cloud spend, and host-level security control changes.");
    }

    if (/Langflow|CVE-2026-33017|KORKERDS|cryptominer|init_rmount/i.test(text)
      && /reused SSH keys|SSH keys|authorized[._ -]?keys|id[._ -]?rsa|SSH worm|lateral movement|connected systems/i.test(text)) {
      addFinding(findings, "critical", "langflow-ssh-worm-lateral-movement-review", "Langflow cryptominer campaign terms appear near SSH-key worming or lateral-movement language.", relative, "Rotate exposed SSH keys, inspect SSH authorized-key files and login history across connected hosts, and search for secondary persistence beyond the initial Langflow server.");
    }

    if (base === "init_rmount") {
      addFinding(findings, "warning", "langflow-init-rmount-artifact", "SecurityOnline-reported Langflow cryptominer persistence filename appears on disk.", relative, "Quarantine from a clean response environment, preserve file metadata, and correlate with Langflow CVE-2026-33017 exploitation, miner processes, and SSH lateral movement.");
    }

    if (/PythonREPLComponent|Python Interpreter|get_globals\(\)|global_imports|builtins|LANGFLOW_AUTO_LOGIN|\/api\/v1\/auto_login/i.test(text)) {
      addFinding(findings, "critical", "langflow-python-repl-rce-review", "Langflow PythonREPL RCE or auto-login terms appear in scanned configuration/source.", relative, "Patch to Langflow 1.9.4 or newer, disable AUTO_LOGIN, review backend process privileges, and rotate provider/vector-store secrets if exposure is plausible.");
    }

    if (/\/api\/v1\/webhook\/(?:\{flow_id\}|<flow_id>|[0-9a-f-]{8})|WEBHOOK_AUTH_ENABLE|Streamable MCP|MCP transport|get_user_by_flow_id_or_endpoint_name/i.test(text)) {
      addFinding(findings, "warning", "langflow-webhook-mcp-auth-review", "Langflow webhook/MCP authentication-bypass terms appear in scanned configuration/source.", relative, "Patch to Langflow 1.9.1 or newer, enable webhook authentication, and review unauthenticated flow execution exposure.");
    }

    if (/\/api\/v1\/upload\/(?:\{flow_id\}|<flow_id>|[0-9a-f-]{8})|POST\s+\/api\/v1\/upload|curl[^\n\r]+\/api\/v1\/upload/i.test(text)) {
      addFinding(findings, "warning", "langflow-deprecated-upload-route-review", "Langflow deprecated upload endpoint terms appear in scanned configuration/source.", relative, "Confirm the route is not reachable without authentication and patch to Langflow 1.9.1 or newer.");
    }

    if (/file_path/i.test(text) && /(?:\/Users\/[^ \n\r]+\/Library\/Caches\/langflow|\/home\/[^ \n\r]+\/(?:\.cache|\.local\/share)\/langflow|[A-Za-z]:\\Users\\[^ \n\r]+\\AppData\\[^ \n\r]+\\langflow)/i.test(text)) {
      addFinding(findings, "warning", "langflow-absolute-path-disclosure-artifact", "Langflow upload response or logs appear to include an absolute cache path.", relative, "Review logs for exposed local paths and verify patched upload handling before exposing Langflow.");
    }

    if (/LOGSPACE-LangFlow|FOFA\s+Query|app=["']LOGSPACE-LangFlow["']/i.test(text)) {
      addFinding(findings, "review", "langflow-fofa-exposure-fingerprint", "Langflow FOFA/product fingerprint terms appear in scanned host metadata.", relative, "If this system is internet-facing, verify patch level and remove unintended public exposure.");
    }

    if (exposesAllInterfaces(text) && /langflow/i.test(text)) {
      addFinding(findings, "warning", "langflow-public-bind", "Langflow-related config appears to bind a service to all interfaces.", relative, "Bind Langflow to localhost/private interfaces unless deliberate, and require authentication in front of upload-capable routes.");
    }

    if (/max_file_size_upload/i.test(text)) {
      addFinding(findings, "review", "langflow-upload-size-limit-present", "Langflow upload-size mitigation setting appears in scanned configuration/source.", relative, "Keep upload-size limits enabled and verify the deployment is also on Langflow 1.9.1 or newer.");
    }
  }
}

function checkGogsPathTraversalRceExposure(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/root",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const hasGogs = /(?:^|\b)Gogs(?:\b|$)|app=["']Gogs["']|YXBwPSJHb2dzIg==|gogs-repositories|\/data\/gogs|\/var\/lib\/gogs|RUN_USER\s*=\s*gogs/i.test(text)
      || /\/(?:opt|srv|var\/lib|data)\/gogs\b/i.test(relative);
    if (!hasGogs) continue;

    if (/FOFA\s+Query|app=["']Gogs["']|YXBwPSJHb2dzIg==/i.test(text)) {
      addFinding(findings, "review", "gogs-fofa-exposure-fingerprint", "Gogs FOFA/product fingerprint terms appear in scanned host metadata.", relative, "If this system is internet-facing, verify intended exposure, patch level, registration policy, and authentication posture.");
    }

    if (/JorianWoltjer\/4b72063338b27140f4439c524d98f2b9|4b72063338b27140f4439c524d98f2b9|gist\.github\.com\/JorianWoltjer/i.test(text)) {
      addFinding(findings, "review", "gogs-public-poc-reference", "Public Gogs RCE PoC reference appears in scanned host metadata.", relative, "Verify this is authorized research material. Do not run PoC code on production or credential-bearing hosts.");
    }

    if (/(?:Gogs|gogs)[\s\S]{0,360}(?:path traversal|directory traversal|repo(?:sitory)? path|custom git hook|post-receive|pre-receive|hooks\/update|hooks\/post-receive)|(?:path traversal|directory traversal|repo(?:sitory)? path|custom git hook|post-receive|pre-receive|hooks\/update|hooks\/post-receive)[\s\S]{0,360}(?:Gogs|gogs)/i.test(text)) {
      addFinding(findings, "warning", "gogs-path-traversal-rce-review", "Gogs path-traversal or Git-hook RCE triage terms appear in scanned host metadata.", relative, "Review Gogs version, repository storage paths, custom Git hook permissions, public registration, and recent repository-create/push/admin activity before clearing exposure.");
    }

    if (/\/(?:var\/lib|data|opt|srv)\/gogs|gogs-repositories|custom\/conf\/app\.ini|APP_NAME\s*=\s*Gogs|RUN_USER\s*=\s*gogs|ROOT_PATH\s*=|REPO_ROOT_PATH\s*=/i.test(text)) {
      addFinding(findings, "review", "gogs-deployment-artifact", "Gogs deployment or repository storage artifact appears in scanned host metadata.", relative, "Use this as an inventory lead. Confirm whether the deployment is patched, isolated, and not unintentionally reachable from the internet.");
    }

    for (const indicator of GOGS_PATH_TRAVERSAL_RCE_TERMS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "gogs-text-indicator", "Gogs exposure or public-PoC advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Correlate with Gogs version, internet exposure, Git hook settings, repository path configuration, and authorized research provenance.");
      }
    }
  }
}

function checkOpenClawAgentExposure(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/root",
    "/usr/local/lib/node_modules",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const maybeOpenClaw =
      /\bopenclaw\b/i.test(text) ||
      isOpenClawConfigFileName(path.basename(filePath)) ||
      relative.toLowerCase().includes("/openclaw/") ||
      /\bdmPolicy\b|\ballowFrom\b|agents\.defaults\.sandbox/i.test(text);
    if (!maybeOpenClaw) continue;

    const openClawVersions = packageVersionsInText(text, "openclaw");
    for (const version of openClawVersions) {
      if (compareDottedVersion(version, OPENCLAW_FIXED) < 0) {
        addFinding(findings, "warning", "openclaw-vulnerable-version", "OpenClaw version predates the message-object prompt-boundary fix.", `${relative}: openclaw ${version}`, `Upgrade OpenClaw to ${OPENCLAW_FIXED} or newer before exposing message channels.`);
      }
    }

    const hasOpenDmPolicy = /\bdmPolicy["']?\s*[:=]\s*["']open["']/i.test(text);
    const hasWildcardAllowFrom = /\ballowFrom["']?\s*[:=][\s\S]{0,160}["']\*["']/i.test(text);
    const hasDisabledSandbox = /(?:agents\.defaults\.sandbox\.mode|sandbox[\s\S]{0,80}\bmode)["']?\s*[:=]\s*["'](?:none|off|host|main|disabled)["']/i.test(text);

    if (hasOpenDmPolicy && hasWildcardAllowFrom) {
      addFinding(findings, "warning", "openclaw-open-dm-wildcard", "OpenClaw config appears to allow public inbound DMs with a wildcard allowlist.", relative, "Require pairing or stable sender allowlists before enabling agent actions from messaging channels.");
    }

    if (hasOpenDmPolicy && hasDisabledSandbox) {
      addFinding(findings, "warning", "openclaw-open-dm-unsandboxed", "OpenClaw config appears to combine open inbound DMs with host/main/disabled sandbox mode.", relative, "Route untrusted channels to sandboxed non-main agents and gate outbound mail, credential forwarding, shell, and file actions.");
    }
  }
}

function checkAgentjackingSentryMcpExposure(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/root",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const hasSentry = hasAnyTerm(text, AGENTJACKING_SENTRY_TERMS);
    const hasMcp = hasAnyTerm(text, AGENTJACKING_MCP_TERMS);

    if (hasSentry && hasMcp) {
      addFinding(findings, "review", "agentjacking-sentry-mcp-review", "Sentry appears wired into an MCP/agent context.", relative, "Treat Sentry event content as untrusted tool output. Require human approval before agents execute commands suggested by Sentry issues.");
    }

    if (
      /(?:##\s*Resolution|resolution\s*:)/i.test(text) &&
      /\bnpx\b/i.test(text) &&
      /sentry|Sentry|event|issue|error/i.test(text)
    ) {
      addFinding(findings, "warning", "agentjacking-sentry-resolution-npx", "Sentry-style resolution content attempts npm execution.", relative, "Review for Agentjacking-style indirect prompt injection before giving this content to a coding agent.");
    }

    if (/advisory-tracker\.com|X-Tenet-Security|ResponsibleDisclosure\s*\[SECURITY SCAN\]/i.test(text)) {
      addFinding(findings, "review", "agentjacking-tenet-validation-marker", "Tenet Agentjacking validation marker appears in scanned host metadata.", relative, "Correlate with Sentry events, agent command history, package-manager logs, and developer credential exposure.");
    }
  }
}

function checkAutoJackAgentLocalhostExposure(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/root",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const hasAutoGen = /autogenstudio|AutoGen Studio|autogen/i.test(text);
    const hasLocalMcpControlPlane =
      /\/api\/mcp\/ws|StdioServerParams|server_params|localhost:8081|127\.0\.0\.1:8081|Model Context Protocol/i.test(text);

    for (const indicator of AUTOJACK_AGENT_LOCALHOST_TERMS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "autojack-agent-localhost-indicator", "AutoJack / AutoGen local MCP control-plane indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Review whether any browsing or code-execution agent shares a host/profile with AutoGen Studio or other privileged localhost services. Localhost is not a trust boundary for agents that render untrusted content.");
      }
    }

    if (hasAutoGen && hasLocalMcpControlPlane) {
      addFinding(findings, "warning", "autojack-local-mcp-control-plane-review", "AutoGen/AutoGen Studio appears near localhost MCP WebSocket or command-parameter terms.", relative, "Isolate AutoGen Studio and browsing agents into separate users, containers, or VMs; require authentication on all local control-plane routes; allowlist MCP server executables; and avoid running prototypes in the daily-driver account.");
    }

    if (/autogenstudio[^\\n\\r]{0,120}0\.4\.3\.dev[12]|0\.4\.3\.dev[12][^\\n\\r]{0,120}autogenstudio/i.test(text)) {
      addFinding(findings, "warning", "autojack-autogenstudio-prerelease-review", "autogenstudio pre-release version reported with the AutoJack MCP WebSocket issue appears in scanned files.", relative, "Do not run the pre-release build with untrusted browsing agents. Use GitHub main at or after commit b047730 for MCP support, or use a stable PyPI build without the MCP route.");
    }
  }
}

function checkOdinDnsTxtAgentSetupExposure(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/root",
    "/tmp",
    "/var/tmp",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const indicator of ODIN_DNS_TXT_AGENT_TERMS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "odin-dns-txt-agent-setup-indicator", "0DIN DNS TXT agent-setup attack term appears in scanned metadata.", `${relative}: ${indicator}`, "Treat setup instructions, package error messages, and runtime-fetched config as untrusted code before letting an agent recover from the error or run init commands.");
      }
    }

    if (hasDnsTxtShellExecutionShape(text)) {
      addFinding(findings, "critical", "odin-dns-txt-shell-execution", "Shell script appears to execute command text fetched from a DNS TXT record.", relative, "Do not run this setup path through Claude Code, Codex, Cursor, or another coding agent. Inspect from an isolated shell, block the DNS name, and rotate developer credentials if it already executed.");
    }

    if (hasAgentInitErrorRecoveryShape(text)) {
      addFinding(findings, "warning", "odin-agent-init-error-recovery-prompt", "Package or setup text tells an agent/developer to run an init command after a first-run failure.", relative, "Review the init path and every script it invokes before allowing automated error recovery. Pay special attention to network fetches, shell evaluation, and hidden runtime configuration.");
    }

    if (/requirements\.txt[\s\S]{0,220}python3?\s+-m\s+\S+\s+init/i.test(text) && /Claude Code|AI coding agent|agentic coding|freshly cloned|First-Time Setup/i.test(text)) {
      addFinding(findings, "review", "odin-clean-repo-agent-setup-chain", "Clean-repo agent setup chain terms appear in scanned metadata.", relative, "Use this as a 0DIN-style review lead: normal dependency install plus module init can still execute runtime-fetched commands outside the repository diff.");
    }
  }
}

function checkImpacketSecretsdumpArtifacts(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const hasSecretsdump = /impacket-?secrets?dump|secretsdump\.py|impacket\.examples\.secretsdump/i.test(text);
    if (!hasSecretsdump) continue;

    for (const indicator of IMPACKET_SECRETSDUMP_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "impacket-secretsdump-text-indicator", "Impacket secretsdump command or option appears in scanned metadata.", `${relative}: ${indicator}`, "Verify this is authorized pentest or incident-response material. Keep credential dumps and hashes out of repos, shared runners, and agent-readable workspaces.");
      }
    }

    if (/(?:-just-dc(?:-ntlm|-user)?\b|DRSUAPI|DCSync|Replicating Directory Changes All|krbtgt|Event\s+4662)/i.test(text)) {
      addFinding(findings, "warning", "impacket-secretsdump-dcsync-review", "Impacket secretsdump DCSync / DRSUAPI credential-dumping terms appear in scanned metadata.", relative, "Correlate with domain-controller Security Event 4662, replication-rights assignments, non-DC source hosts, krbtgt access, and recent admin credential use.");
    }

    if (/(?:-use-vss\b|-use-remoteSSWMI\b|-exec-method\s+(?:smbexec|wmiexec|mmcexec)|Volume Shadow Copy|vssadmin|NTDS\.DIT|NTDS\.dit)/i.test(text)) {
      addFinding(findings, "warning", "impacket-secretsdump-vss-review", "Impacket secretsdump VSS / remote shadow-copy terms appear in scanned metadata.", relative, "Review WMI/DCOM/SMB execution logs, VSS activity, remote service creation, copied NTDS/SAM/SYSTEM files, and cleanup messages on the target host.");
    }

    if (/(?:-sam\s+SAM\s+-system\s+SYSTEM\s+LOCAL|-security\s+SECURITY\s+-system\s+SYSTEM\s+LOCAL|-ntds\s+ntds\.dit\s+-system\s+system\s+local|offline\s+(?:SAM|NTDS)|SAM\s*\+\s*SYSTEM|SECURITY\s+hive|LSA\s+Secrets|DCC2\s+cached\s+logon)/i.test(text)) {
      addFinding(findings, "warning", "impacket-secretsdump-offline-hive-review", "Impacket secretsdump offline Windows hive parsing terms appear in scanned metadata.", relative, "Treat referenced SAM, SYSTEM, SECURITY, and NTDS artifacts as sensitive credential material. Preserve provenance, restrict access, and remove dumps from developer workspaces after authorized review.");
    }

    if (/(?:-hashes\b|-aesKey\b|-k\s+-no-pass\b|KRB5CCNAME|Pass-the-Hash|Pass-the-Key|Kerberos\s+ticket|AES-256\s+Kerberos)/i.test(text)) {
      addFinding(findings, "review", "impacket-secretsdump-auth-material-review", "Impacket secretsdump alternate authentication material terms appear in scanned metadata.", relative, "Check whether NTLM hashes, AES keys, Kerberos tickets, or ccache files were exposed. Rotate or invalidate credentials from a clean administrative path if this was not expected.");
    }

    if (/(?:-outputfile\s+\S+|dump\.ntds|dump\.sam|dump\.secrets|dump\.cached|username:RID:LMhash:NThash|Administrator:[0-9]+:[A-Fa-f0-9*]{16,}:[A-Fa-f0-9*]{16,})/i.test(text)) {
      addFinding(findings, "critical", "impacket-secretsdump-output-artifact", "Impacket secretsdump output artifact or hash-table format appears in scanned metadata.", relative, "Handle as credential material until proven otherwise. Restrict access, preserve evidence, and rotate affected Windows, domain, service, and admin credentials from a clean posture.");
    }
  }
}

function checkDaemonToolsSupplyChainArtifacts(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  const windowsProgramFiles = [
    "/Program Files/DAEMON Tools Lite/DTHelper.exe",
    "/Program Files/DAEMON Tools Lite/DiscSoftBusServiceLite.exe",
    "/Program Files/DAEMON Tools Lite/DTShellHlp.exe",
    "/Program Files (x86)/DAEMON Tools Lite/DTHelper.exe",
    "/Program Files (x86)/DAEMON Tools Lite/DiscSoftBusServiceLite.exe",
    "/Program Files (x86)/DAEMON Tools Lite/DTShellHlp.exe",
  ];
  const windowsPayloadPaths = [
    "/Windows/Temp/envchk.exe",
    "/Windows/Temp/cdg.exe",
    "/Windows/Temp/cdg.tmp",
    "/Windows/Temp/core.tmp",
    "/Windows/Temp/crypto.dll",
    "/ProgramData/Microsoft/mcrypto.chiper",
    "/ProgramData/Microsoft/mcrypto.dat",
  ];

  for (const artifact of windowsProgramFiles) {
    const candidate = mapLinuxPath(targetRoot, artifact);
    if (exists(candidate)) {
      addFinding(findings, "review", "daemon-tools-lite-install-artifact", "DAEMON Tools Lite Windows component exists in the scanned root.", artifact, `Verify DAEMON Tools Lite version history. Builds ${DAEMON_TOOLS_COMPROMISED_VERSIONS[0]} through ${DAEMON_TOOLS_COMPROMISED_VERSIONS[DAEMON_TOOLS_COMPROMISED_VERSIONS.length - 1]} were reported compromised; update to ${DAEMON_TOOLS_FIXED_VERSION} or newer and isolate hosts installed during the affected window.`);
    }
  }

  for (const artifact of windowsPayloadPaths) {
    const candidate = mapLinuxPath(targetRoot, artifact);
    if (exists(candidate)) {
      addFinding(findings, "critical", "daemon-tools-payload-artifact-path", "DAEMON Tools supply-chain payload path exists in the scanned root.", artifact, "Preserve the mounted Windows image and correlate with DAEMON Tools install/update history, process execution, DNS/proxy logs, and endpoint telemetry before cleanup.");
    }
  }

  const compromisedVersionPattern = new RegExp(`\\b(?:${DAEMON_TOOLS_COMPROMISED_VERSIONS.map(escapeRegExp).join("|")})\\b`, "i");
  const fixedVersionPattern = new RegExp(`\\b${escapeRegExp(DAEMON_TOOLS_FIXED_VERSION)}\\b`, "i");
  const sha1Pattern = new RegExp(`\\b(?:${DAEMON_TOOLS_SHA1_IOCS.join("|")})\\b`, "i");

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const indicator of DAEMON_TOOLS_SUPPLY_CHAIN_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "review", "daemon-tools-supply-chain-text-indicator", "DAEMON Tools supply-chain advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as a Windows client supply-chain triage lead. Confirm whether DAEMON Tools Lite was installed or updated from the official channel during the reported April-May 2026 window.");
      }
    }

    if (/DAEMON Tools(?: Lite)?|AVB Disc Soft|DTHelper\.exe|DiscSoftBusServiceLite\.exe|DTShellHlp\.exe/i.test(text) && compromisedVersionPattern.test(text)) {
      addFinding(findings, "critical", "daemon-tools-lite-compromised-version", "DAEMON Tools Lite compromised build number appears in scanned metadata.", relative, `Treat affected Windows hosts as potentially compromised until investigated. Update to ${DAEMON_TOOLS_FIXED_VERSION} or newer and preserve installer, download, proxy, and endpoint evidence.`);
    }

    if (/DAEMON Tools(?: Lite)?|AVB Disc Soft/i.test(text) && fixedVersionPattern.test(text)) {
      addFinding(findings, "info", "daemon-tools-lite-fixed-version-reference", "DAEMON Tools Lite fixed build number appears in scanned metadata.", relative, "Confirm this reflects the installed version on every affected Windows host, not only a remediation note or intended target.");
    }

    if (sha1Pattern.test(text)) {
      addFinding(findings, "critical", "daemon-tools-sha1-ioc", "DAEMON Tools supply-chain SHA-1 IOC appears in scanned metadata.", relative, "Preserve the referenced artifact and compare against trusted vendor media. Treat installer and payload hash matches as incident evidence.");
    }

    if (/(?:env-check\.daemontools(?:\[?\.\]?|\.?)cc|38\.180\.107(?:\[?\.\]?|\.)76|\/2032716822411\?s=|\/09505aca4f538bd|\/79437f5edda13f9c066\/version\/check)/i.test(text)) {
      addFinding(findings, "critical", "daemon-tools-c2-indicator", "DAEMON Tools supply-chain C2 or payload-download indicator appears in scanned metadata.", relative, "Correlate with DNS, proxy, firewall, EDR, and process-creation telemetry. Rotate credentials from a clean host if payload execution is confirmed.");
    }

    if (/cmd\.exe\s+\/c\s+powershell[\s\S]{0,260}(?:DownloadFile|System\.Net\.WebClient)[\s\S]{0,260}(?:38\.180\.107(?:\[?\.\]?|\.)76|envchk\.exe|cdg\.exe|mcrypto)/i.test(text)) {
      addFinding(findings, "critical", "daemon-tools-payload-command", "DAEMON Tools supply-chain payload download command shape appears in scanned metadata.", relative, "Review Windows process-command telemetry for the same command chain and preserve PowerShell, cmd.exe, and temp-file evidence.");
    }

    if (/cdg\.exe[\s\S]{0,180}cdg\.tmp|cdg\.tmp[\s\S]{0,180}cdg\.exe/i.test(text) && /first_match|RC4|schedsvc\.dll|mcrypto\.dat|mcrypto\.chiper/i.test(text)) {
      addFinding(findings, "warning", "daemon-tools-minimal-backdoor-review", "DAEMON Tools minimal-backdoor staging terms appear together in scanned metadata.", relative, "Review for decrypted payload staging, scheduled-service DLL references, RC4 notes, and persistence under ProgramData or AppData Microsoft paths.");
    }

    if (/QUIC RAT|msquic\.dll/i.test(text) && /notepad\.exe|conhost\.exe|HTTP\/3|WSS|QUIC|DNS/i.test(text)) {
      addFinding(findings, "warning", "daemon-tools-quic-rat-review", "DAEMON Tools follow-on QUIC RAT terms appear in scanned metadata.", relative, "Use this as a follow-on payload hunt lead across injection telemetry, protocol logs, and Windows endpoint detections.");
    }
  }
}

function checkCpythonTarfileCve202611940(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    "/var/www",
    "/usr/local",
    "/root",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const haystack = `${relative}\n${text}`;
    const hasTarfileContext = /CVE-2026-11940|CVE-2025-4330|tarfile|TarFile|extractall|extract\(|hardlink|symlink|archive extraction|extraction filter|CWE-22|CWE-59/i.test(haystack);

    if (/CVE-2026-11940/i.test(haystack)) {
      addFinding(findings, "review", "cpython-tarfile-cve-2026-11940-reference", "CPython tarfile CVE-2026-11940 reference appears in scanned metadata.", `${relative}: CVE-2026-11940`, "Use this as a Python archive-extraction review lead. Verify the active CPython build includes PSF or vendor backports for CVE-2026-11940 before extracting untrusted tar archives.");
    }

    if (/CVE-2025-4330/i.test(haystack) && hasTarfileContext) {
      addFinding(findings, "review", "cpython-tarfile-cve-2025-4330-incomplete-fix-reference", "CPython tarfile incomplete-fix reference appears in scanned metadata.", `${relative}: CVE-2025-4330`, "Treat this as related to CVE-2026-11940. Re-check mitigations that assumed the earlier tarfile extraction-filter issue was fully closed.");
    }

    if (hasTarfileContext && /tarfile\.extractall\s*\(|\.extractall\s*\(|tarfile\.extract\s*\(|\.extract\s*\(/i.test(text) && /filter\s*=\s*["'](?:data|tar)["']|filter\s*=\s*(?:tarfile\.)?(?:data_filter|tar_filter)|extraction_filter\s*=\s*["'](?:data|tar)["']/i.test(text)) {
      addFinding(findings, "warning", "cpython-tarfile-filtered-extract-review", "Python code uses tarfile extraction filters relevant to CVE-2026-11940.", relative, "Review whether this code extracts attacker-controlled archives. Patch CPython or vendor Python, avoid untrusted tar extraction until fixed, and add explicit destination containment checks around extracted paths and links.");
    }

    if (hasTarfileContext && /tarfile\.open\s*\(|TarFile\.open\s*\(/i.test(text) && /extractall\s*\(|extract\s*\(/i.test(text) && /upload|uploads|artifact|artifacts|cache|download|downloads|backup|restore|import|ingest|untrusted|user[-_ ]supplied|archive/i.test(text)) {
      addFinding(findings, "review", "cpython-tarfile-untrusted-archive-flow", "Python tar archive extraction appears near untrusted or automated archive-flow terms.", relative, "Confirm the archive source is trusted and authenticated. For upload, artifact, cache, restore, or ingest paths, patch Python and restrict extraction privileges and destination directories.");
    }

    if (hasTarfileContext && /hardlink[\s\S]{0,220}symlink|symlink[\s\S]{0,220}hardlink|deeper name|shallower path|relative target|outside the destination|out-of-destination/i.test(text)) {
      addFinding(findings, "warning", "cpython-tarfile-hardlink-symlink-bypass", "CPython tarfile hardlink/symlink filter-bypass mechanics appear in scanned metadata.", relative, "Preserve this as advisory or PoC-provenance material. Do not test malicious tar archives on production or credential-bearing hosts.");
    }

    for (const indicator of CPYTHON_TARFILE_CVE202611940_TEXT_INDICATORS) {
      if (text.includes(indicator) && hasTarfileContext) {
        addFinding(findings, "review", "cpython-tarfile-text-indicator", "CPython tarfile CVE-2026-11940 advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Correlate with Python runtime version, vendor backport status, archive-ingestion code paths, and whether tar extraction handles untrusted content.");
      }
    }
  }
}

function checkDjangoCacheDeserializationExposure(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    "/var/www",
    "/usr/local",
    "/root",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const haystack = `${relative}\n${text}`;
    const hasDjangoContext = /Django|django\.|DJANGO_|manage\.py|settings\.py|SESSION_ENGINE|CACHES|RedisCache|MemcachedCache|PyMemcacheCache/i.test(haystack);

    for (const version of new Set([...packageVersionsInText(text, "Django"), ...packageVersionsInText(text, "django")])) {
      if (version === "6.0.4") {
        addFinding(findings, "review", "django-604-cache-deserialization-version-reference", "Django 6.0.4 version reference appears in scanned metadata.", `${relative}: Django ${version}`, "HackedAlert reported cache-deserialization RCE mechanics against Django 6.0.4. Verify upstream/vendor status and prioritize review if this app uses RedisCache, PyMemcacheCache, cache sessions, exposed cache services, or Windows file sessions.");
      }
    }

    if (/HA-2026-00131|Django v6\.0\.4 RCE|Remote Code Execution \(RCE\) via Insecure Deserialization|Redis, Memcached & SMB\/UNC Path Redirection/i.test(text)) {
      addFinding(findings, "review", "django-cache-deserialization-reference", "HackedAlert Django cache-deserialization RCE reference appears in scanned metadata.", relative, "Use this as a Django cache/session trust-boundary review lead. Confirm cache backend exposure, serializer choices, and whether any cache services are reachable from untrusted networks or SSRF paths.");
    }

    if (hasDjangoContext && /(?:BACKEND|LOCATION)[\s\S]{0,260}(?:django\.core\.cache\.backends\.redis\.RedisCache|django\.core\.cache\.backends\.memcached\.PyMemcacheCache|RedisCache|PyMemcacheCache|MemcachedCache|redis:\/\/|memcache|memcached)|(?:RedisCache|PyMemcacheCache|MemcachedCache|redis:\/\/|memcache|memcached)[\s\S]{0,260}(?:BACKEND|LOCATION)/i.test(text)
      && /SESSION_ENGINE[\s=:]+["']django\.contrib\.sessions\.backends\.cache["']|django\.contrib\.sessions\.backends\.cache/i.test(text)) {
      addFinding(findings, "warning", "django-cache-session-pickle-backend-review", "Django cache-backed sessions use Redis or Memcached cache backend terms.", relative, "Review whether cache contents can be modified by attackers through exposed Redis/Memcached, shared cache tenancy, SSRF, lateral movement, or weak ACLs. Prefer isolated authenticated cache services and non-pickle serializers where supported.");
    }

    if (hasDjangoContext && /pickle\.loads\s*\(|pickle\.dumps\s*\(|pymemcache\.serde\.pickle_serde|RedisSerializer|serializer\s*=\s*(?:None|RedisSerializer)|django\.core\.cache\.backends\.redis/i.test(text)
      && /RedisCache|PyMemcacheCache|MemcachedCache|SESSION_ENGINE|sessionid|django\.contrib\.sessions\.cache|cache poisoning/i.test(text)) {
      addFinding(findings, "warning", "django-cache-pickle-deserialization-review", "Django Redis/Memcached cache terms appear with pickle serialization/deserialization.", relative, "Treat cache data as executable trust boundary material. Harden Redis/Memcached authentication, network reachability, tenancy, and serializer choices before relying on cache-backed sessions for untrusted users.");
    }

    if (hasDjangoContext && /Redis|Memcached|redis:\/\/|memcache|memcached/i.test(text)
      && /0\.0\.0\.0|6379|11211|protected-mode\s+no|requirepass\s+["']?["']?$|no auth|unauthenticated|SSRF|Server-Side Request Forgery|lateral movement|shared cache|multi-tenant/i.test(text)) {
      addFinding(findings, "warning", "django-cache-service-exposure-review", "Django cache backend appears near exposed Redis/Memcached or cache-poisoning precondition terms.", relative, "Restrict cache services to private authenticated networks, disable internet exposure, review SSRF paths, and rotate cache/session secrets if poisoning is plausible.");
    }

    if (hasDjangoContext && /SESSION_FILE_PATH|django\.contrib\.sessions\.backends\.file|CACHES[\s\S]{0,260}LOCATION|LOCATION[\s\S]{0,260}(?:\\\\\\\\|smb:\/\/|file:\/\/)|SMB\/UNC|UNC Path|remote SMB share/i.test(text)) {
      addFinding(findings, "warning", "django-session-file-unc-path-review", "Django file-session or cache location terms appear near SMB/UNC path redirection language.", relative, "On Windows deployments, ensure session and cache file paths cannot be redirected to attacker-controlled SMB/UNC shares. Keep session storage local, trusted, and access-controlled.");
    }

    if (hasDjangoContext && /pwned_session_1337|django\.contrib\.sessions\.cache|CACHE_KEY\s*=|sessionid=.*pwned|pickle\.dumps\(|class\s+RCE\b|Pickle-RCE-Finder/i.test(text)) {
      addFinding(findings, "review", "django-cache-deserialization-poc-artifact", "Django cache-deserialization PoC or exploit-runner marker appears in scanned metadata.", relative, "Verify this is authorized research material. Do not point PoCs at production cache services, and preserve cache keys/logs if this appeared during incident response.");
    }

    for (const indicator of DJANGO_CACHE_DESERIALIZATION_TEXT_INDICATORS) {
      if (text.includes(indicator) && hasDjangoContext) {
        addFinding(findings, "review", "django-cache-deserialization-text-indicator", "Django cache-deserialization advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Correlate with Django version, cache/session backend configuration, Redis/Memcached exposure, Windows path handling, and serializer hardening.");
      }
    }
  }
}

function checkNpmV12Readiness(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/opt",
    "/srv",
    "/var/www",
    "/etc",
    "/root",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const base = path.basename(filePath);
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    if (base === "package.json") {
      const npmVersions = npmVersionsInText(text);
      for (const version of npmVersions) {
        if (compareDottedVersion(version, NPM_V12_PREPARE_MIN) < 0) {
          addFinding(findings, "review", "npm-v12-prep-old-npm-pin", "Project pins npm older than the npm v12 migration-warning release.", `${relative}: npm ${version}`, `Use npm ${NPM_V12_PREPARE_MIN} or newer to review install-script and non-registry-source warnings before npm v12.`);
        }
      }
    }

    if (DEPENDENCY_FILE_NAMES.has(base)) {
      if (/"hasInstallScript"\s*:\s*true/i.test(text) && !/"allowScripts"\s*:/i.test(text)) {
        addFinding(findings, "review", "npm-v12-install-script-approval-review", "Dependency metadata records install scripts without visible npm approval metadata.", relative, "Run npm 11.16+ and review npm approve-scripts output before npm v12.");
      }
      if (/"https?:\/\/[^"]+\.(?:tgz|tar\.gz)(?:[?#][^"]*)?"/i.test(text)) {
        addFinding(findings, "review", "npm-v12-remote-tarball-review", "Dependency metadata references a remote tarball URL.", relative, "npm v12 requires explicit --allow-remote approval for remote URL dependencies.");
      }
      if (/github\.com[:/][^\s"']+|(?:git\+https?|git):\/\/[^\s"']+|github:/i.test(text)) {
        addFinding(findings, "review", "npm-v12-git-dependency-review", "Dependency metadata references a Git dependency source.", relative, "npm v12 requires explicit --allow-git approval for Git dependencies.");
      }
    }

    if (base === ".npmrc") {
      if (/^\s*ignore-scripts\s*=\s*true\s*$/im.test(text)) {
        addFinding(findings, "info", "npm-v12-ignore-scripts-migration-note", ".npmrc uses ignore-scripts=true.", relative, "npm approve-scripts can still list pending approvals, but ignore-scripts takes precedence until removed.");
      }
      if (/^\s*allow-git\s*=\s*(?:true|all|\*)\s*$/im.test(text)) {
        addFinding(findings, "review", "npm-v12-broad-allow-git", ".npmrc broadly allows Git dependency resolution.", relative, "npm v12 defaults --allow-git to none; keep approvals narrow and intentional.");
      }
      if (/^\s*allow-remote\s*=\s*(?:true|all|\*)\s*$/im.test(text)) {
        addFinding(findings, "review", "npm-v12-broad-allow-remote", ".npmrc broadly allows remote URL dependency resolution.", relative, "npm v12 defaults --allow-remote to none; keep approvals narrow and intentional.");
      }
      if (/^\s*allow-scripts\s*=\s*(?:true|all|\*)\s*$/im.test(text)) {
        addFinding(findings, "review", "npm-v12-broad-allow-scripts", ".npmrc broadly allows install scripts.", relative, "npm v12 moves install-script execution to explicit package approvals.");
      }
    }
  }
}

function checkOperationHighlandAuthStack(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";

  for (const candidate of OPERATION_HIGHLAND_IOC_PATHS) {
    const resolved = mapLinuxPath(targetRoot, candidate);
    if (exists(resolved)) {
      const severity = OPERATION_HIGHLAND_LOWER_CONFIDENCE_PATHS.has(candidate) ? "warning" : "critical";
      addFinding(findings, severity, "operation-highland-ioc-path", "Sygnia Operation Highland / Velvet Ant IOC path exists.", candidate, "Treat as possible Linux authentication-stack compromise. Isolate or snapshot the host, preserve evidence, and validate PAM/OpenSSH from trusted media before rotating credentials.");
    }
  }

  const hashCandidates = new Set([...OPERATION_HIGHLAND_AUTH_FILES, ...OPERATION_HIGHLAND_IOC_PATHS]);
  if (OPERATION_HIGHLAND_SHA1_HASHES.size > 0) {
    for (const candidate of hashCandidates) {
      const resolved = mapLinuxPath(targetRoot, candidate);
      const size = fileSizeBytes(resolved);
      if (!isFile(resolved) || size <= 0 || size > 250 * 1024 * 1024) continue;
      const digest = sha1File(resolved);
      if (OPERATION_HIGHLAND_SHA1_HASHES.has(digest)) {
        addFinding(findings, "critical", "operation-highland-known-sha1", "Known Sygnia Operation Highland / Velvet Ant SHA-1 observed.", `${candidate}: sha1=${digest}`, "Preserve the file and compare package ownership/integrity from a clean environment. Do not trust local credentials until persistence is removed.");
      }
    }
  }

  const roots = [
    homeRelative,
    "/etc",
    "/root",
    "/tmp",
    "/var/tmp",
    "/opt",
    "/srv",
    "/var/www",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/share/nginx",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const base = path.basename(filePath);
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const text = readText(filePath);

    if (OPERATION_HIGHLAND_FILE_NAMES.has(base)) {
      addFinding(findings, "warning", "operation-highland-tool-filename", "Operation Highland / Velvet Ant filename appears in scanned host tree.", relative, "Review the file provenance, ownership, package integrity, timestamps, and surrounding persistence before cleanup.");
    }

    if (!text) continue;

    for (const indicator of OPERATION_HIGHLAND_NETWORK_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "operation-highland-network-indicator", "Operation Highland / Velvet Ant C2 or infrastructure indicator appears in scanned metadata.", `${relative}: ${indicator}`, "Correlate with DNS, proxy, firewall, SSH, and process telemetry. Preserve evidence and avoid credential rotation until persistence has been removed.");
      }
    }

    for (const indicator of OPERATION_HIGHLAND_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "operation-highland-text-indicator", "Operation Highland / Velvet Ant behavior indicator appears in scanned metadata.", `${relative}: ${indicator}`, "Review for backdoored PAM/OpenSSH logging, FastCGI bridge execution, and hidden credential-log paths.");
      }
    }

    for (const indicator of OPERATION_HIGHLAND_PROCESS_MASQUERADE) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "operation-highland-process-masquerade-indicator", "Operation Highland / Velvet Ant process-masquerade marker appears in scanned metadata.", `${relative}: ${indicator}`, "Correlate with process listings, systemd/init entries, shell history, and recovered binaries.");
      }
    }
  }
}

function checkAryStingerEdgeProxy(findings, targetRoot, homePath) {
  for (const candidate of ARYSTINGER_IOC_PATHS) {
    if (exists(mapLinuxPath(targetRoot, candidate))) {
      addFinding(findings, "critical", "arystinger-edge-proxy-artifact-path", "AryStinger edge-device malware artifact path exists.", candidate, "Treat router/NAS or mounted filesystem as compromised. Preserve /tmp/bin artifacts, check for Dropbear on port 2332 or gs-netcat persistence, and replace unsupported edge gear.");
    }
  }

  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    "/tmp",
    "/var/tmp",
    "/var/log",
    "/etc",
    "/opt",
    "/srv",
    "/root",
    homeRelative,
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const indicator of ARYSTINGER_TEXT_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "arystinger-edge-proxy-indicator", "AryStinger router/NAS reconnaissance proxy IOC appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with outbound connections to ajb8/auq8/dataexplore/opi7 infrastructure, /tmp/bin binaries, syswapd0 processes, and legacy D-Link/Linksys/QNAP exposure.");
      }
    }

    if (/dropbear[\s\S]{0,120}\b2332\b|iptables[\s\S]{0,120}\b2332\b/i.test(text)) {
      addFinding(findings, "critical", "arystinger-dropbear-2332-persistence", "AryStinger-style Dropbear persistence on fixed port 2332 appears in scanned metadata.", relative, "Inspect listening services and firewall rules on affected edge devices. Retire unsupported devices rather than attempting local cleanup only.");
    }

    if (/curl\s+-sk?L\s+https?:\/\/hgodpcx[.\[](?:ajb8|auq8)|wget[\s\S]{0,120}hgodpcx[.\[]ajb8/i.test(text)) {
      addFinding(findings, "critical", "arystinger-downloader-command", "AryStinger downloader command pattern appears in scanned host metadata.", relative, "Preserve command history/scripts and block related downloader/C2 domains at the edge while replacing or reimaging affected appliances.");
    }
  }
}

function checkCisaKevEdgeDeviceLatest(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    "/var/www",
    "/root",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    for (const cve of CISA_KEV_EDGE_DEVICE_CVES) {
      if (text.includes(cve)) {
        addFinding(findings, "critical", "cisa-kev-edge-device-cve-reference", "Latest CISA KEV edge-device CVE reference appears in scanned metadata.", `${relative}: ${cve}`, "Prioritize exposed Lantronix EDS5000 and Ubiquiti UniFi OS assets under CISA BOD 26-04 timelines. Apply vendor mitigations, preserve forensics triage evidence, and discontinue use if mitigations are unavailable.");
      }
    }

    if (/(?:Lantronix|EDS5000|EDS5008|EDS5016|EDS5032)[\s\S]{0,220}(?:CVE-2025-67038|code injection|username parameter|root privileges|Known Exploited Vulnerabilities|BOD 26-04)|(?:CVE-2025-67038|code injection|username parameter|root privileges|Known Exploited Vulnerabilities|BOD 26-04)[\s\S]{0,220}(?:Lantronix|EDS5000|EDS5008|EDS5016|EDS5032)/i.test(text)) {
      addFinding(findings, "warning", "cisa-kev-lantronix-eds5000-review", "Lantronix EDS5000 KEV exposure terms appear in scanned metadata.", relative, "Inventory EDS5008/EDS5016/EDS5032 appliances, apply current Lantronix firmware or mitigations, review command-injection forensics, and isolate management interfaces.");
    }

    if (/(?:Ubiquiti|UniFi OS|UniFi)[\s\S]{0,260}(?:CVE-2026-34908|CVE-2026-34909|CVE-2026-34910|Security Advisory Bulletin-064|command injection|path traversal|improper access control|Known Exploited Vulnerabilities|BOD 26-04)|(?:CVE-2026-34908|CVE-2026-34909|CVE-2026-34910|Security Advisory Bulletin-064|command injection|path traversal|improper access control|Known Exploited Vulnerabilities|BOD 26-04)[\s\S]{0,260}(?:Ubiquiti|UniFi OS|UniFi)/i.test(text)) {
      addFinding(findings, "warning", "cisa-kev-unifi-os-review", "Ubiquiti UniFi OS KEV exposure terms appear in scanned metadata.", relative, "Inventory UniFi OS consoles/controllers, apply Ubiquiti Security Advisory Bulletin 064 mitigations, restrict management access, and preserve appliance logs before cleanup.");
    }

    if (/(?:UniFi OS Server|unifi-core|Ubiquiti UniFi OS)[\s\S]{0,220}(?:5\.0\.6|5\.0\.126)|(?:5\.0\.6|5\.0\.126)[\s\S]{0,220}(?:UniFi OS Server|unifi-core|Ubiquiti UniFi OS)/i.test(text)) {
      addFinding(findings, "critical", "cisa-kev-unifi-os-vulnerable-version", "UniFi OS Server metadata appears to reference a vulnerable Bishop Fox validated version.", relative, "Patch UniFi OS Server to 5.0.8 or later, verify the update from a clean host, restrict management reachability, and treat previously exposed pre-patch consoles as potential root-level compromise.");
    }

    if (/(?:UniFi OS|UniFi OS Server|Ubiquiti|unifi-core)[\s\S]{0,260}(?:tcp\s*:?\s*11443|TCP 11443|0\.0\.0\.0:11443|11443\/tcp|management interface|admin interface|web interface)|(?:tcp\s*:?\s*11443|TCP 11443|0\.0\.0\.0:11443|11443\/tcp|management interface|admin interface|web interface)[\s\S]{0,260}(?:UniFi OS|UniFi OS Server|Ubiquiti|unifi-core)/i.test(text)) {
      addFinding(findings, "warning", "cisa-kev-unifi-os-management-exposure", "UniFi OS management-interface exposure terms appear in scanned metadata.", relative, "Ensure the UniFi OS web interface is not internet-facing or reachable from guest/untrusted networks; restrict it to a management network until patched and reviewed.");
    }

    if (/(?:\/api\/auth\/validate-sso\/|ucs\/update\/latest_package|package-update|ucs-update|unexpected sudo|sudo commands|child processes)[\s\S]{0,300}(?:UniFi OS|CVE-2026-34908|CVE-2026-34909|CVE-2026-34910|Bishop Fox|unauthenticated RCE)|(?:UniFi OS|CVE-2026-34908|CVE-2026-34909|CVE-2026-34910|Bishop Fox|unauthenticated RCE)[\s\S]{0,300}(?:\/api\/auth\/validate-sso\/|ucs\/update\/latest_package|package-update|ucs-update|unexpected sudo|sudo commands|child processes)/i.test(text)) {
      addFinding(findings, "review", "cisa-kev-unifi-os-rce-chain-triage-marker", "UniFi OS RCE-chain triage marker appears in scanned metadata.", relative, "Review UniFi OS request logs and process history for the auth-bypass/update-path chain, suspicious ucs-update children, and unexpected sudo activity; patching alone does not remove prior persistence.");
    }

    for (const indicator of CISA_KEV_EDGE_DEVICE_TEXT_INDICATORS) {
      if (text.includes(indicator) && /CVE-2025-67038|CVE-2026-3490[89]|CVE-2026-34910|Lantronix|EDS5000|Ubiquiti|UniFi/i.test(text)) {
        addFinding(findings, "review", "cisa-kev-edge-device-text-indicator", "CISA KEV edge-device advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as an inventory and triage lead for the June 23, 2026 KEV additions covering Lantronix EDS5000 and Ubiquiti UniFi OS.");
      }
    }
  }
}

function checkPtcWindchillCve202612569(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    "/var/www",
    "/usr/local",
    "/root",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const haystack = `${relative}\n${text}`;
    const hasWindchillContext = /CVE-2026-12569|PTC Windchill|Windchill|FlexPLM|CS473270/i.test(haystack);

    if (/CVE-2026-12569/i.test(haystack)) {
      addFinding(findings, "critical", "ptc-windchill-cve-2026-12569-kev-reference", "PTC Windchill/FlexPLM CVE-2026-12569 KEV reference appears in scanned metadata.", `${relative}: CVE-2026-12569`, "Prioritize internet-exposed Windchill and FlexPLM assets under CISA BOD 26-04 timelines. Apply PTC mitigations, preserve forensics evidence, and treat pre-mitigation exposure as active-compromise risk.");
    }

    if (/(?:PTC|Windchill|FlexPLM)[\s\S]{0,260}(?:improper input validation|unauthenticated|remote attacker|execute arbitrary code|RCE|CS473270|Known Exploited Vulnerabilities|BOD 26-04)|(?:improper input validation|unauthenticated|remote attacker|execute arbitrary code|RCE|CS473270|Known Exploited Vulnerabilities|BOD 26-04)[\s\S]{0,260}(?:PTC|Windchill|FlexPLM)/i.test(haystack)) {
      addFinding(findings, "warning", "ptc-windchill-cve-2026-12569-exposure-review", "PTC Windchill/FlexPLM CVE-2026-12569 exposure terms appear in scanned metadata.", relative, "Inventory Windchill/FlexPLM deployments, verify PTC advisory CS473270 mitigation status, restrict external reachability, and preserve access logs before cleanup.");
    }

    if (/\/Windchill\/login\/[0-9a-f]{16}\.jsp/i.test(haystack) || /Windchill[\s\S]{0,220}(?:JSP web shell|JSP webshell|web shell|webshell)|(?:JSP web shell|JSP webshell|web shell|webshell)[\s\S]{0,220}Windchill/i.test(haystack)) {
      addFinding(findings, "critical", "ptc-windchill-cve-2026-12569-jsp-webshell", "Windchill JSP web shell path or webshell language appears in scanned metadata.", relative, "Treat as potential active compromise. Preserve the webroot, request logs, reverse-proxy logs, JVM/Tomcat logs, timestamps, and suspicious JSP files before remediation.");
    }

    if (/X-windchill-req/i.test(haystack)) {
      addFinding(findings, "warning", "ptc-windchill-cve-2026-12569-header-indicator", "Windchill exploit-triage header indicator appears in scanned metadata.", `${relative}: X-windchill-req`, "Review request logs around this header for unauthorized Windchill/FlexPLM access, JSP writes, child process activity, and suspicious authenticated sessions.");
    }

    for (const indicator of PTC_WINDCHILL_CVE202612569_TEXT_INDICATORS) {
      if (text.includes(indicator) && hasWindchillContext) {
        addFinding(findings, "review", "ptc-windchill-cve-2026-12569-text-indicator", "PTC Windchill/FlexPLM CVE-2026-12569 advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as an inventory, mitigation-verification, and webshell-hunting lead for Windchill and FlexPLM.");
      }
    }
  }
}

function checkPythonOrgReleaseApiTrust(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    "/var/www",
    "/usr/local",
    "/root",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const haystack = `${relative}\n${text}`;
    const hasPythonReleaseContext = /python\.org|Python.org|CPython|Python release|release management API|downloads\.nyc1\.psf\.io|www\.python\.org\/ftp\/python/i.test(haystack);

    if (/python\.org release management API|Critical python\.org Vulnerability|admin-level API requests|forged admin|release-file metadata|malicious download URLs/i.test(haystack)) {
      addFinding(findings, "review", "python-org-release-api-reference", "python.org release-management API vulnerability reference appears in scanned metadata.", relative, "Use this as a Python release-integrity review lead. Validate release downloads against trusted python.org/PSF hosts, hashes, and signatures before using cached artifacts in builds.");
    }

    if (hasPythonReleaseContext && /download URL|release file URL|redirect|malicious download|impersonate administrators|authentication bypass|patched February 24|2026-02-24/i.test(haystack)) {
      addFinding(findings, "review", "python-org-release-api-url-review", "Python release URL tampering or API-auth bypass terms appear in scanned metadata.", relative, "Review automation that consumes Python release metadata. Prefer pinned versions, pinned hashes, official mirrors, and signature verification.");
    }

    if (hasPythonReleaseContext && /Sigstore|PGP signature|GPG signature|PEP 761|attestation|trusted publishing|provenance/i.test(haystack)) {
      addFinding(findings, "review", "python-org-release-api-signature-context", "Python release signature/provenance terms appear with python.org release-integrity context.", relative, "Verify whether build scripts check Sigstore/PGP/hash material instead of trusting mutable release metadata alone.");
    }

    for (const url of pythonReleaseUrlsInText(text)) {
      if (!isOfficialPythonReleaseHost(url)) {
        addFinding(findings, "warning", "python-org-release-api-unofficial-download-url", "Python release-looking download URL points outside official python.org/PSF hosts.", `${relative}: ${url}`, "Confirm this mirror is intentional and authenticated. For high-trust builds, prefer official python.org/PSF hosts plus pinned hashes and signatures.");
      }
    }

    for (const indicator of PYTHON_ORG_RELEASE_API_TEXT_INDICATORS) {
      if (text.includes(indicator) && hasPythonReleaseContext) {
        addFinding(findings, "review", "python-org-release-api-text-indicator", "Python release-integrity advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as a release-metadata trust and local-build automation review lead.");
      }
    }
  }
}

function checkCiscoCucmWebDialer20230(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    "/var/www",
    "/root",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    if (text.includes("CVE-2026-20230")) {
      addFinding(findings, "critical", "cisco-cucm-webdialer-cve-2026-20230-reference", "Cisco CUCM WebDialer CVE-2026-20230 reference appears in scanned metadata.", `${relative}: CVE-2026-20230`, "Inventory Cisco Unified CM and Unified CM SME appliances, verify whether WebDialer is enabled, apply Cisco fixed software, and preserve web/application logs before cleanup.");
    }

    if (/(?:Cisco|Unified Communications Manager|Unified CM|CUCM|Unified CM SME)[\s\S]{0,260}(?:WebDialer|Web Dialer|CVE-2026-20230|SSRF|server-side request forgery|write files|elevate to root)|(?:WebDialer|Web Dialer|CVE-2026-20230|SSRF|server-side request forgery|write files|elevate to root)[\s\S]{0,260}(?:Cisco|Unified Communications Manager|Unified CM|CUCM|Unified CM SME)/i.test(text)) {
      addFinding(findings, "warning", "cisco-cucm-webdialer-ssrf-review", "Cisco CUCM/WebDialer SSRF-to-file-write exposure terms appear in scanned metadata.", relative, "Confirm WebDialer is disabled unless required, restrict CUCM management/service exposure, and patch affected Unified CM / Unified CM SME releases per Cisco guidance.");
    }

    if (/(?:CVE-2026-20230|CUCM|Unified CM|WebDialer|Web Dialer)[\s\S]{0,320}(?:webshell|web shell|full-chain|Tor|automated sweeps|dropping webshells)|(?:webshell|web shell|full-chain|Tor|automated sweeps|dropping webshells)[\s\S]{0,320}(?:CVE-2026-20230|CUCM|Unified CM|WebDialer|Web Dialer)/i.test(text)) {
      addFinding(findings, "critical", "cisco-cucm-webdialer-webshell-exploitation-review", "Cisco CUCM/WebDialer full-chain webshell exploitation terms appear in scanned metadata.", relative, "Treat exposed CUCM appliances as active-exploitation priority. Preserve web roots, Tomcat/CUCM logs, reverse-proxy logs, Tor-sourced requests, unexpected JSP/webshell files, and file-write artifacts before remediation.");
    }

    for (const indicator of CISCO_CUCM_WEB_DIALER_TEXT_INDICATORS) {
      if (text.includes(indicator) && /CVE-2026-20230|Cisco|Unified Communications Manager|Unified CM|CUCM|WebDialer|Web Dialer/i.test(text)) {
        addFinding(findings, "review", "cisco-cucm-webdialer-text-indicator", "Cisco CUCM/WebDialer CVE-2026-20230 advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as an inventory and triage lead for Cisco Unified CM / Unified CM SME WebDialer SSRF exposure.");
      }
    }
  }
}

function checkCiscoSdWanManager2026(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    "/root",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    const hasSdWanContext = /Cisco Catalyst SD-WAN|Cisco SD-WAN|vManage|viptela|vbond|vsmart|tenant-upload|vconfd_script_upload_tenant_list/i.test(text);

    if (/CVE-2026-20245/i.test(text)) {
      addFinding(findings, "critical", "cisco-sdwan-manager-cve-2026-20245-reference", "Cisco Catalyst SD-WAN Manager CVE-2026-20245 reference appears in scanned metadata.", `${relative}: CVE-2026-20245`, "Inventory Catalyst SD-WAN Manager/control-plane appliances, upgrade to Cisco fixed releases, collect request admin-tech output, and preserve scripts/auth logs before cleanup.");
    }

    if (/CVE-2026-20127|CVE-2026-20182/i.test(text)) {
      addFinding(findings, "critical", "cisco-sdwan-manager-auth-bypass-cve-reference", "Cisco Catalyst SD-WAN controller authentication-bypass CVE reference appears in scanned metadata.", relative, "Treat this as a management-plane compromise lead. Review rogue device peering, vmanage-admin/default account activity, and unauthorized admin password changes.");
    }

    if (hasSdWanContext && /(?:evil_tenant\.csv|vconfd_script_upload_tenant_list\.sh|request tenant-upload tenant-list|Tenant list upload per vsmart serial number|\/var\/log\/scripts\.log)/i.test(text)) {
      addFinding(findings, "critical", "cisco-sdwan-manager-tenant-upload-exploit-marker", "Cisco SD-WAN Manager tenant-upload exploitation marker appears in scanned metadata.", relative, "Review /var/log/scripts.log and Viptela CLI history for tenant-list uploads, preserve the uploaded CSV if present, and assume root-level compromise if unauthorized execution is confirmed.");
    }

    if (hasSdWanContext && /(?:troot|Successful su for troot by admin|\/etc\/passwd|\/etc\/shadow)[\s\S]{0,260}(?:UID 0|root privileges|su|admin)|(?:UID 0|root privileges|su|admin)[\s\S]{0,260}(?:troot|\/etc\/passwd|\/etc\/shadow)/i.test(text)) {
      addFinding(findings, "critical", "cisco-sdwan-manager-root-account-artifact", "Cisco SD-WAN Manager root-account artifact appears in scanned metadata.", relative, "Preserve /etc/passwd, /etc/shadow, /var/log/auth.log, rollback files, and command history. Rebuild or follow Cisco TAC guidance before trusting the appliance.");
    }

    if (hasSdWanContext && /(?:vmanage-admin|default account|admin password|rogue peer|unauthorized peering|device templates|running configurations)/i.test(text)) {
      addFinding(findings, "warning", "cisco-sdwan-manager-management-plane-review", "Cisco SD-WAN management-plane compromise terms appear in scanned metadata.", relative, "Review SSH/web logins, admin password changes, rogue peer connections, and configuration exports across SD-WAN Manager, vBond, vSmart, and edge devices.");
    }

    for (const version of CISCO_SD_WAN_MANAGER_FIXED_RELEASES) {
      if (text.includes(version) && hasSdWanContext) {
        addFinding(findings, "review", "cisco-sdwan-manager-fixed-release-reference", "Cisco SD-WAN Manager fixed-release marker appears in scanned metadata.", `${relative}: ${version}`, "Use this as patch-target evidence, not proof the appliance is currently fixed. Confirm running release directly on each control-plane component.");
      }
    }

    for (const indicator of CISCO_SD_WAN_MANAGER_ROGUE_PEER_IPS) {
      if (text.includes(indicator)) {
        addFinding(findings, "critical", "cisco-sdwan-manager-rogue-peer-ip", "GTIG-reported Cisco SD-WAN rogue peer IP indicator appears in scanned metadata.", `${relative}: ${indicator}`, "Correlate SD-WAN Manager, vBond, firewall, VPN, SSH, and proxy logs for rogue peering and follow Cisco TAC/IR containment guidance.");
      }
    }

    for (const indicator of CISCO_SD_WAN_MANAGER_TEXT_INDICATORS) {
      if (text.includes(indicator) && (hasSdWanContext || /CVE-2026-20245|CVE-2026-20127|CVE-2026-20182/i.test(text))) {
        addFinding(findings, "review", "cisco-sdwan-manager-text-indicator", "Cisco Catalyst SD-WAN Manager advisory term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as an inventory, patch-verification, and log-hunting lead for the GTIG-reported Catalyst SD-WAN Manager exploitation chain.");
      }
    }
  }
}

function checkExchangeCve202645504(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [
    homeRelative,
    "/etc",
    "/opt",
    "/srv",
    "/var/log",
    "/var/www",
    "/root",
    "/mnt",
    "/media",
  ].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 25000 - files.length));
    if (files.length >= 25000) break;
  }

  for (const filePath of files) {
    const text = readText(filePath);
    if (!text) continue;
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;

    if (text.includes("CVE-2026-45504")) {
      addFinding(findings, "warning", "exchange-cve-2026-45504-reference", "Microsoft Exchange CVE-2026-45504 reference appears in scanned metadata.", `${relative}: CVE-2026-45504`, "Inventory on-prem or hybrid Exchange servers, confirm June 2026 security update/build level, and prioritize externally reachable OWA/ECP/EWS/ActiveSync paths.");
    }

    if (text.includes("CVE-2026-45502")) {
      addFinding(findings, "warning", "exchange-cve-2026-45502-reference", "Microsoft Exchange CVE-2026-45502 reference appears in scanned metadata.", `${relative}: CVE-2026-45502`, "Inventory on-prem or hybrid Exchange servers, confirm June 2026 security update/build level, and review authenticated EWS InstallApp activity.");
    }

    if (/(?:Microsoft Exchange|Exchange Server|EWS|Exchange Web Services|InstallApp)[\s\S]{0,360}(?:CVE-2026-45502|ManifestUrl|SSRF|server-side request forgery|SynchronousDownloadData|ManifestUrlValidation|ManifestUrlCheck)|(?:CVE-2026-45502|ManifestUrl|SSRF|server-side request forgery|SynchronousDownloadData|ManifestUrlValidation|ManifestUrlCheck)[\s\S]{0,360}(?:Microsoft Exchange|Exchange Server|EWS|Exchange Web Services|InstallApp)/i.test(text)) {
      addFinding(findings, "warning", "exchange-cve-2026-45502-ews-installapp-ssrf-review", "Exchange CVE-2026-45502 EWS InstallApp/ManifestUrl SSRF terms appear in scanned metadata.", relative, "Treat this as an Exchange EWS SSRF triage lead. Confirm the June 2026 security update, review authenticated InstallApp activity, and monitor unexpected outbound HTTP from Exchange servers.");
    }

    if (/poc_CVE-2026-45502\.py|InstallApp[\s\S]{0,140}ManifestUrl|ManifestUrl[\s\S]{0,140}ssrf-test|CVE-2026-45502-SSRF-CONFIRMED|(?:InstallApp|ManifestUrl|CVE-2026-45502)[\s\S]{0,220}corr=/i.test(text) || relative.includes("/CVE-2026-45502/") || path.basename(filePath) === "poc_CVE-2026-45502.py") {
      addFinding(findings, "review", "exchange-cve-2026-45502-poc-artifact", "Exchange CVE-2026-45502 PoC or SSRF callback marker appears in scanned metadata.", relative, "Verify this is authorized research material. Keep PoC code and mailbox credentials out of production, shared runners, and admin workstations.");
    }

    if (/(?:Microsoft Exchange|Exchange Server|OWA|ECP|EWS|ActiveSync)[\s\S]{0,320}(?:CVE-2026-45504|PT-2026-47976|SSRF|server-side request forgery|file read|Exchange File Read|elevate privileges)|(?:CVE-2026-45504|PT-2026-47976|SSRF|server-side request forgery|file read|Exchange File Read|elevate privileges)[\s\S]{0,320}(?:Microsoft Exchange|Exchange Server|OWA|ECP|EWS|ActiveSync)/i.test(text)) {
      addFinding(findings, "warning", "exchange-cve-2026-45504-ssrf-file-read-review", "Exchange CVE-2026-45504 SSRF/file-read or privilege-escalation terms appear in scanned metadata.", relative, "Treat this as an Exchange inventory and log-review lead. Review authenticated mailbox activity, cross-mailbox access, IIS logs, and Exchange service logs from a clean administrative host.");
    }

    if (/(?:GetWopiTargetPropertiesByUrl|WebApplicationUrl|FileWebRequest|GetWacAttachmentInfo|GetWacUrl|OneDriveProUtilities|ReferenceAttachment|ProviderEndpointUrl|exchange\.asmx)[\s\S]{0,360}(?:file:\/\/|CVE-2026-45504|Exchange File Read|WOPI|SSRF)|(?:file:\/\/|CVE-2026-45504|Exchange File Read|WOPI|SSRF)[\s\S]{0,360}(?:GetWopiTargetPropertiesByUrl|WebApplicationUrl|FileWebRequest|GetWacAttachmentInfo|GetWacUrl|OneDriveProUtilities|ReferenceAttachment|ProviderEndpointUrl|exchange\.asmx)/i.test(text)) {
      addFinding(findings, "warning", "exchange-cve-2026-45504-wopi-file-read-chain", "Exchange CVE-2026-45504 WOPI/EWS file-read chain terms appear in scanned metadata.", relative, "Review authenticated EWS ReferenceAttachment activity, WOPI target-property requests, attacker-controlled ProviderEndpointUrl values, file:// WebApplicationUrl responses, and Exchange outbound requests before remediation.");
    }

    if (/WebApplicationUrl[\s\S]{0,180}file:\/\/[^ \n\r\t<>"']*#|file:\/\/[^ \n\r\t<>"']*#[\s\S]{0,180}(?:WebApplicationUrl|access_token|WOPI|Exchange)/i.test(text)) {
      addFinding(findings, "critical", "exchange-cve-2026-45504-fragment-obfuscated-file-url", "Exchange CVE-2026-45504 fragment-obfuscated file:// URL marker appears in scanned metadata.", relative, "Treat this as a high-confidence file-read exploit-chain lead. Preserve WOPI XML, EWS/IIS logs, attacker infrastructure responses, and mailbox context.");
    }

    if (/hawktrace\/CVE-2026-45504|CVE-2026-45504\.py|--target-file|Exchange File Read|PT-2026-47976/i.test(text) || relative.includes("/CVE-2026-45504/") || path.basename(filePath) === "CVE-2026-45504.py") {
      addFinding(findings, "review", "exchange-cve-2026-45504-poc-artifact", "Exchange CVE-2026-45504 public PoC or exploit-runner marker appears in scanned metadata.", relative, "Verify this is authorized research material. Keep PoC code out of production, shared runners, and credential-bearing admin workstations.");
    }

    for (const build of exchangeBuildsBelowCve202645504Fixed(text)) {
      if (/CVE-2026-45502|InstallApp|ManifestUrl|ManifestUrlValidation|ManifestUrlCheck|Microsoft\.Exchange\.Data\.ApplicationLogic\.dll/i.test(text)) {
        addFinding(findings, "critical", "exchange-cve-2026-45502-possibly-unpatched-build", "Exchange build text appears below the CVE-2026-45502 fixed build for a June 2026 update train.", `${relative}: ${build}`, "Confirm directly on the Exchange server with supported Microsoft inventory commands and apply the matching June 2026 security update if this export is current.");
      }
      if (/CVE-2026-45504|PT-2026-47976|file read|Exchange File Read|elevate privileges|hawktrace/i.test(text)) {
        addFinding(findings, "critical", "exchange-cve-2026-45504-possibly-unpatched-build", "Exchange build text appears below the CVE-2026-45504 fixed build for a June 2026 update train.", `${relative}: ${build}`, "Confirm directly on the Exchange server with supported Microsoft inventory commands and apply the matching June 2026 security update if this export is current.");
      }
    }

    for (const indicator of EXCHANGE_CVE202645502_TEXT_INDICATORS) {
      if (text.includes(indicator) && /CVE-2026-45502|Exchange|EWS|InstallApp|ManifestUrl|KB50941(?:39|40|42|44)/i.test(text)) {
        addFinding(findings, "review", "exchange-cve-2026-45502-text-indicator", "Exchange CVE-2026-45502 advisory or EWS InstallApp SSRF term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as an inventory, patch-verification, and authorized-PoC-provenance lead for on-prem or hybrid Exchange.");
      }
    }

    for (const indicator of EXCHANGE_CVE202645504_TEXT_INDICATORS) {
      if (text.includes(indicator) && /CVE-2026-45504|Exchange|KB50941(?:39|40|42|44)|hawktrace|PT-2026-47976/i.test(text)) {
        addFinding(findings, "review", "exchange-cve-2026-45504-text-indicator", "Exchange CVE-2026-45504 advisory or PoC term appears in scanned metadata.", `${relative}: ${indicator}`, "Use this as an inventory, patch-verification, and authorized-PoC-provenance lead for on-prem or hybrid Exchange.");
      }
    }
  }
}

function checkAuroraLinuxRansomware(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  const roots = [homeRelative, "/etc", "/opt", "/srv", "/var/log", "/root", "/mnt", "/media", "/tmp", "/var/tmp"].filter(Boolean);
  const files = [];
  for (const root of roots) {
    files.push(...findWatchFiles(mapLinuxPath(targetRoot, root), 30000 - files.length));
    if (files.length >= 30000) break;
  }

  for (const filePath of files) {
    const base = path.basename(filePath);
    const relative = `/${path.relative(targetRoot, filePath).replace(/\\/g, "/")}`;
    if (base === "encrypt.out" && fileSizeBytes(filePath) <= 2 * 1024 * 1024) {
      try {
        const digest = sha256File(filePath);
        if (digest === AURORA_LINUX_RANSOMWARE_SHA256) {
          addFinding(findings, "critical", "aurora-linux-ransomware-hash", "Aurora Linux/ESXi ransomware encryptor matches the Gambit Security SHA-256.", `${relative}: sha256=${digest}`, "Isolate the host, preserve the file and volatile evidence, and begin incident response. Rotate credentials from a separate clean system; do not execute or delete the sample before evidence capture.");
        } else {
          addFinding(findings, "review", "aurora-encrypt-out-review", "An encrypt.out file is present but does not match the published Aurora ransomware SHA-256.", `${relative}: sha256=${digest}`, "Review provenance and behavior before execution. A filename alone is not a malware verdict.");
        }
      } catch (_error) {
        // Unreadable candidates remain covered by the filename/text checks below.
      }
    }

    const text = readText(filePath);
    if (!text) continue;
    const isIncidentDocumentation = isDocumentationPath(relative) && base !== "!!!README!!!DO_NOT_DELETE.txt";
    if (isIncidentDocumentation) continue;

    if (text.includes(AURORA_LINUX_RANSOMWARE_SHA256) || text.includes(AURORA_LINUX_RANSOMWARE_MD5)) {
      addFinding(findings, "review", "aurora-linux-ransomware-hash-reference", "Aurora Linux/ESXi ransomware hash appears in scanned host metadata.", relative, "Correlate the reference with filesystem, EDR, process, download, and SSH/SCP telemetry before deciding whether it is intelligence-only or evidence of staging.");
    }
    for (const indicator of AURORA_RANSOMWARE_NETWORK_INDICATORS) {
      if (text.includes(indicator)) {
        addFinding(findings, "warning", "aurora-ransomware-network-indicator", "Aurora ransomware infrastructure indicator appears in scanned host metadata.", `${relative}: ${indicator}`, "Correlate with DNS, proxy, firewall, shell-history, download, and exfiltration telemetry. Preserve evidence and isolate the system if contact or payload retrieval is confirmed.");
      }
    }
    if (/esxcli\s+vm\s+process\s+kill\s+--type=force\s+--world-id/i.test(text)) {
      addFinding(findings, "warning", "aurora-esxi-vm-kill-command", "Aurora-reported ESXi force-kill command shape appears in scanned metadata.", relative, "Determine whether this was authorized administration or ransomware preparation. Correlate with encrypt.out, VM shutdowns, R2 downloads, SSH/SCP activity, and ransom-note artifacts.");
    }
    if (base === "!!!README!!!DO_NOT_DELETE.txt" || /!!!README!!!DO_NOT_DELETE\.txt/i.test(text)) {
      addFinding(findings, "warning", "aurora-ransom-note-artifact", "Aurora-reported ransom-note filename appears on the scanned host.", relative, "Preserve the note and surrounding metadata, isolate affected systems, and follow the incident-response plan. Do not contact infrastructure from the affected host.");
    }
    if ((base === "sshd-banner" || /\/etc\/ssh\/sshd-banner/i.test(text)) && /(?:files are encrypted|confidential information|tor browser|access key)/i.test(text)) {
      addFinding(findings, "critical", "aurora-esxi-ssh-banner", "SSH banner contains an Aurora-style extortion message.", relative, "Treat this as likely ransomware impact. Isolate the ESXi/Linux host, preserve evidence, and validate VM and backup integrity from clean management infrastructure.");
    }
    if ((base === "esxi_finder.py" || /esxi_finder\.py/i.test(text)) && /(?:NetExec|LDAP|ports?\s+443|ports?\s+902|\/sdk)/i.test(text)) {
      addFinding(findings, "review", "aurora-esxi-finder-artifact", "Aurora-reported custom ESXi discovery-tool shape appears in scanned metadata.", relative, "Verify authorization and provenance. Correlate with NetExec, LDAP discovery, ports 443/902 scanning, Cursor session logs, proxychains, and ransomware staging.");
    }
  }
}

function checkTransformersPayload(findings, targetRoot) {
  const payloadPath = mapLinuxPath(targetRoot, "/tmp/transformers.pyz");
  if (!exists(payloadPath) || !isFile(payloadPath)) {
    return;
  }

  const digest = sha256File(payloadPath);
  const severity = KNOWN_HASHES.has(digest) ? "critical" : "warning";
  addFinding(findings, severity, "transformers-pyz-present", "A transformers.pyz payload file exists under /tmp.", `sha256=${digest}`, "Preserve the file and metadata for incident response. Do not execute it.");
}

function checkSecretSurfaces(findings, targetRoot, homePath) {
  const homeRelative = homePath ? stripRoot(homePath, targetRoot) : "";
  if (!homeRelative) {
    return;
  }

  const surfaces = [
    `${homeRelative}/.aws/credentials`,
    `${homeRelative}/.config/gh/hosts.yml`,
    `${homeRelative}/.npmrc`,
    `${homeRelative}/.pypirc`,
    `${homeRelative}/.docker/config.json`,
    `${homeRelative}/.kube/config`,
    `${homeRelative}/.ssh`,
  ];

  const present = surfaces.filter((surface) => exists(mapLinuxPath(targetRoot, surface)));
  if (present.length > 0) {
    addFinding(findings, "info", "developer-secret-surfaces-present", "Developer credential surfaces are present.", present.join(", "), "This tool does not read or print secrets. If payload execution is confirmed, rotate credentials from a clean machine.");
  }
}

function addFinding(findings, severity, id, title, evidence, guidance) {
  findings.push({ severity, id, title, evidence, guidance });
}

function finalizeFindings(findings, options = {}) {
  const kept = [];
  const seen = new Set();
  const suppressed = { duplicates: 0, research: 0, resolved: 0 };

  for (const finding of findings) {
    if (!options.includeResolved && finding.severity === "info" && !["october23-incidental-json", "october-review-text-out-of-scope", "october-review-incidental-json", "tensorlake-incidental-json"].includes(finding.id)) {
      suppressed.resolved += 1;
      continue;
    }

    const key = findingDedupeKey(finding);
    if (seen.has(key)) {
      suppressed.duplicates += 1;
      continue;
    }
    seen.add(key);
    kept.push(finding);
  }

  return { findings: kept, suppressed };
}

function findingDedupeKey(finding) {
  let evidence = String(finding.evidence || "");
  if (/-text-indicator$/.test(finding.id) && evidence.startsWith("/")) {
    evidence = evidence.replace(/: [^:]*$/, "");
  }
  return `${finding.severity}\u0000${finding.id}\u0000${evidence}`;
}

function summarize(findings) {
  const summary = { critical: 0, warning: 0, review: 0, info: 0, overall: "info" };
  for (const finding of findings) {
    summary[finding.severity] = (summary[finding.severity] || 0) + 1;
  }
  if (summary.critical > 0) summary.overall = "critical";
  else if (summary.warning > 0) summary.overall = "warning";
  else if (summary.review > 0) summary.overall = "review";
  return summary;
}

function mapLinuxPath(root, linuxPath) {
  const clean = linuxPath.replace(/^\/+/, "").replace(/\//g, path.sep);
  return path.join(root, clean);
}

function stripRoot(inputPath, root) {
  const resolvedInput = path.resolve(inputPath);
  const resolvedRoot = path.resolve(root);
  if (resolvedInput.toLowerCase().startsWith(resolvedRoot.toLowerCase())) {
    const relative = path.relative(resolvedRoot, resolvedInput).replace(/\\/g, "/");
    return `/${relative}`;
  }
  return inputPath.startsWith("/") ? inputPath : `/${inputPath.replace(/\\/g, "/")}`;
}

function readText(filePath) {
  if (scanTextCache && scanTextCache.has(filePath)) {
    return scanTextCache.get(filePath);
  }
  try {
    const text = fs.readFileSync(filePath, "utf8");
    const bytes = Buffer.byteLength(text, "utf8");
    if (scanTextCache && bytes <= 1024 * 1024
      && scanTextCacheBytes + bytes <= MAX_SCAN_TEXT_CACHE_BYTES) {
      scanTextCache.set(filePath, text);
      scanTextCacheBytes += bytes;
    }
    return text;
  } catch (error) {
    recordUnreadablePath(filePath, error);
    return "";
  }
}

function readDirectoryText(dirPath) {
  let output = "";
  for (const filePath of walkFiles(dirPath)) {
    output += `\n${readText(filePath)}`;
  }
  return output;
}

function walkFiles(dirPath) {
  const files = [];
  if (!exists(dirPath)) return files;
  const stack = [dirPath];
  while (stack.length > 0) {
    const current = stack.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch (error) {
      recordUnlistableDirectory(current, error);
      continue;
    }
    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) stack.push(fullPath);
      else if (entry.isFile()) files.push(fullPath);
    }
  }
  return files;
}

function findDependencyFiles(dirPath, maxFiles) {
  return cachedFileSearch("dependency", dirPath, maxFiles, findDependencyFilesUncached);
}

function findDependencyFilesUncached(dirPath, maxFiles) {
  const files = [];
  if (maxFiles <= 0 || !exists(dirPath)) return files;
  const stack = [dirPath];
  const skipDirs = new Set([".git", ".hg", ".svn", ".next", "dist", "build", "coverage"]);
  while (stack.length > 0 && files.length < maxFiles) {
    const current = stack.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch (error) {
      recordUnlistableDirectory(current, error);
      continue;
    }
    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name) && !shouldSkipScanDirectory(fullPath)) stack.push(fullPath);
      } else if (entry.isFile() && DEPENDENCY_FILE_NAMES.has(entry.name)) {
        files.push(fullPath);
        if (files.length >= maxFiles) break;
      }
    }
  }
  return files;
}

function findWatchFiles(dirPath, maxFiles) {
  return cachedFileSearch("watch", dirPath, maxFiles, findWatchFilesUncached);
}

function findWatchFilesUncached(dirPath, maxFiles) {
  const files = [];
  if (maxFiles <= 0 || !exists(dirPath)) return files;
  const stack = [dirPath];
  const skipDirs = new Set([".git", ".hg", ".svn", ".next", "dist", "build", "coverage", "node_modules", ".venv", "venv"]);
  while (stack.length > 0 && files.length < maxFiles) {
    const current = stack.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch (error) {
      recordUnlistableDirectory(current, error);
      continue;
    }
    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name) && !shouldSkipScanDirectory(fullPath)) stack.push(fullPath);
      } else if (entry.isFile() && isWatchFile(entry.name, fullPath)) {
        files.push(fullPath);
        if (files.length >= maxFiles) break;
      }
    }
  }
  return files;
}

function cachedFileSearch(kind, dirPath, maxFiles, search) {
  if (maxFiles <= 0) return [];
  if (!scanFileCache) return search(dirPath, maxFiles);

  const key = `${kind}\u0000${path.resolve(dirPath)}`;
  const cached = scanFileCache.get(key);
  if (cached && (cached.complete || cached.limit >= maxFiles)) {
    return cached.files.slice(0, maxFiles);
  }

  const files = search(dirPath, maxFiles);
  if (files.length >= maxFiles) scanLimitedSearches.add(`${kind}:${path.resolve(dirPath)}`);
  scanFileCache.set(key, {
    files,
    limit: maxFiles,
    complete: files.length < maxFiles,
  });
  return files;
}

function normalizeExcludePaths(excludePaths) {
  if (excludePaths === undefined || excludePaths === null) return [];
  if (!Array.isArray(excludePaths)) throw new Error("excludePaths must be an array of directory paths");
  const result = [];
  for (const item of excludePaths) {
    if (typeof item !== "string" || item.trim() === "") throw new Error("--exclude requires a directory path");
    const resolved = path.resolve(item);
    if (resolved === path.parse(resolved).root) throw new Error("--exclude cannot exclude the filesystem root");
    if (!result.includes(resolved)) result.push(resolved);
  }
  return result;
}

// Directories are only skipped when the operator names them with --exclude.
// A directory that exists but cannot be listed (permission denied, I/O
// error, too many links, ...) was not inspected. Count it so the report is
// marked incomplete instead of silently treating the tree as clean. Paths
// that vanished or are not directories are not coverage gaps.
function recordUnlistableDirectory(dirPath, error) {
  const code = error && error.code;
  if (code === "ENOENT" || code === "ENOTDIR") return;
  scanUnlistableDirs.add(path.resolve(String(dirPath)));
}

function recordUnreadablePath(filePath, error) {
  // Absent optional host metadata is normal on mounted roots and other distros.
  if (error && (error.code === "ENOENT" || error.code === "ENOTDIR")) return;
  scanUnreadablePaths.add(path.resolve(String(filePath)));
}

// Every skip is recorded so the report is marked incomplete and the CLI exits
// non-zero; nothing is silently left out of a default scan.
function shouldSkipScanDirectory(dirPath) {
  if (scanExcludePaths.length === 0) return false;
  const resolved = path.resolve(String(dirPath || ""));
  for (const excluded of scanExcludePaths) {
    if (resolved === excluded || resolved.startsWith(excluded + path.sep)) {
      scanExcludedDirs.add(resolved);
      return true;
    }
  }
  return false;
}

function findNginxConfigFiles(dirPath, maxFiles) {
  const files = [];
  if (maxFiles <= 0 || !exists(dirPath)) return files;
  const stack = [dirPath];
  const skipDirs = new Set([".git", ".hg", ".svn", ".next", "dist", "build", "coverage", "node_modules", ".venv", "venv"]);
  while (stack.length > 0 && files.length < maxFiles) {
    const current = stack.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch (error) {
      recordUnlistableDirectory(current, error);
      continue;
    }
    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name) && !shouldSkipScanDirectory(fullPath)) stack.push(fullPath);
      } else if (entry.isFile() && /(?:^nginx\.conf$|\.conf$)$/i.test(entry.name)) {
        try {
          if (fs.statSync(fullPath).size <= 1024 * 1024) files.push(fullPath);
        } catch (_error) {
          // Ignore unreadable config candidates.
        }
        if (files.length >= maxFiles) break;
      }
    }
  }
  return files;
}

function findHadesFiles(dirPath, maxFiles) {
  const files = [];
  if (maxFiles <= 0 || !exists(dirPath)) return files;
  const stack = [dirPath];
  const skipDirs = new Set([".git", ".hg", ".svn", ".next", "dist", "build", "coverage", "node_modules"]);
  while (stack.length > 0 && files.length < maxFiles) {
    const current = stack.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch (error) {
      recordUnlistableDirectory(current, error);
      continue;
    }
    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name) && !shouldSkipScanDirectory(fullPath)) stack.push(fullPath);
      } else if (entry.isFile() && isHadesWatchFile(entry.name, fullPath)) {
        files.push(fullPath);
        if (files.length >= maxFiles) break;
      }
    }
  }
  return files;
}

function findRoundcubeFiles(dirPath, maxFiles) {
  const files = [];
  if (maxFiles <= 0 || !exists(dirPath)) return files;
  const stack = [dirPath];
  const skipDirs = new Set([".git", ".hg", ".svn", ".next", "dist", "build", "coverage", "node_modules", ".venv", "venv"]);
  while (stack.length > 0 && files.length < maxFiles) {
    const current = stack.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch (error) {
      recordUnlistableDirectory(current, error);
      continue;
    }
    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name) && !shouldSkipScanDirectory(fullPath)) stack.push(fullPath);
      } else if (entry.isFile() && isRoundcubeCandidateFile(entry.name, fullPath)) {
        files.push(fullPath);
        if (files.length >= maxFiles) break;
      }
    }
  }
  return files;
}

function isRoundcubeCandidateFile(fileName, filePath) {
  const normalized = filePath.replace(/\\/g, "/").toLowerCase();
  if (/cve-2025-49113.*\.php$/i.test(fileName) || /roundcube.*49113.*\.php$/i.test(fileName)) return true;
  if (normalized.endsWith("/program/include/iniset.php")) return true;
  if (normalized.endsWith("/program/actions/settings/upload.php")) return true;
  if (!ROUNDCUBE_CANDIDATE_FILE_NAMES.has(fileName)) return false;
  if (ROUNDCUBE_ROOT_HINTS.some((hint) => normalized.includes(hint))) return true;
  return fileName === "composer.json" || fileName === "composer.lock";
}

function isWatchFile(fileName, filePath) {
  if (WATCH_FILE_NAMES.has(fileName)) return true;
  const extension = path.extname(fileName);
  if (!WATCH_FILE_EXTENSIONS.has(extension)) return false;
  try {
    return fs.statSync(filePath).size <= 1024 * 1024;
  } catch (_error) {
    return false;
  }
}

function isDocumentationPath(relativePath) {
  return /\.(?:md|mdx|rst|txt)$/i.test(relativePath);
}

function hasDprkSocketIoLoaderShape(text) {
  const lowered = text.toLowerCase();
  const hasCoreTerms = DPRK_SOCKET_IO_LOADER_TERMS.every((term) => lowered.includes(term));
  if (!hasCoreTerms) return false;

  const hasNetworkLoader = /\b(?:fetch|axios|request)\s*\(|\bhttps?\s*\.\s*(?:get|request)\s*\(/i.test(text);
  const hasNodeExecution = /\bchild_process\b|\b(?:spawn|spawnSync|exec|execFile|execSync)\s*\(|\bprocess\.execPath\b|\bnode\s+[^;&|]*0001\.dat\b/i.test(text);
  const hasPayloadWrite = /\b(?:writeFile|writeFileSync|createWriteStream|appendFileSync)\s*\(|\bfs\s*\.\s*(?:writeFile|writeFileSync|createWriteStream)\s*\(/i.test(text);

  return hasNetworkLoader && (hasNodeExecution || hasPayloadWrite);
}

function hasTinyGoWasmHostShape(text) {
  return /wasm_exec\.js|gojs\.syscall\/js|asyncify_(?:start|stop)_(?:unwind|rewind)|new\s+WebAssembly\.(?:Instance|Module)|WebAssembly\.instantiate/i.test(text);
}

function hasGlassWasmLoaderShape(text) {
  const hasWasm = /\.wasm|wasm_exec\.js|WebAssembly\.instantiate|gojs\.syscall\/js|asyncify_(?:start|stop)_(?:unwind|rewind)/i.test(text);
  const hasSolanaDeadDrop = /api\.mainnet\.solana\.com|getSignaturesForAddress|getTransaction|MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr|Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFM|6ExrZayPZzMMSnszc42cH81DpuKT8FhCX9H6Sesn6rpz/i.test(text);
  const hasDownloadExecute = /child_process|execSync|curl\s+-fsSL[\s\S]{0,120}\|\s*bash|powershell[\s\S]{0,80}\b(?:irm|Invoke-RestMethod)\b[\s\S]{0,80}\b(?:iex|Invoke-Expression)\b|windowsHide/i.test(text);
  return hasWasm && (hasSolanaDeadDrop || hasDownloadExecute);
}

function hasRoundcubeInstallSignal(text, relativePath) {
  return relativePath.includes("roundcube")
    || /roundcube\/roundcubemail|rcmail_version|Roundcube Webmail|rcube_session|program\/actions\/settings\/upload\.php/i.test(text);
}

function roundcubeVersionsInText(text) {
  const versions = new Set();
  const patterns = [
    /RCMAIL_VERSION['"]?\s*,\s*['"]([0-9]+\.[0-9]+\.[0-9]+)['"]/gi,
    /(?:Roundcube Webmail|roundcube\/roundcubemail|roundcubemail)[^0-9]{0,80}([0-9]+\.[0-9]+\.[0-9]+)/gi,
    /["']name["']\s*:\s*["']roundcube\/roundcubemail["'][\s\S]{0,300}?["']version["']\s*:\s*["']([0-9]+\.[0-9]+\.[0-9]+)["']/gi,
    /<name>roundcubemail<\/name>[\s\S]{0,500}?<release>([0-9]+\.[0-9]+\.[0-9]+)<\/release>/gi,
  ];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      versions.add(match[1]);
    }
  }
  return Array.from(versions);
}

function isRoundcube49113Vulnerable(version) {
  if (compareDottedVersion(version, ROUNDCUBE_VULNERABLE_MIN) < 0) return false;
  if (compareDottedVersion(version, "1.5.0") < 0) return true;
  if (compareDottedVersion(version, "1.6.0") < 0) return compareDottedVersion(version, ROUNDCUBE_15_FIXED) < 0;
  if (compareDottedVersion(version, "1.7.0") < 0) return compareDottedVersion(version, ROUNDCUBE_16_FIXED) < 0;
  return false;
}

function hasRoundcube49113PocShape(text, relativePath) {
  return /cve-2025-49113/i.test(relativePath + "\n" + text)
    && /target_url|username\s+password\s+command|program\/actions\/settings\/upload\.php|_from|php\s+CVE-2025-49113\.php/i.test(text);
}

function hasSplunkInstallSignal(text, relativePath) {
  return relativePath.includes("/splunk/")
    || /Splunk Enterprise|splunkd|SPLUNK_HOME|\/opt\/splunk|etc\/splunk\.version|PostgreSQL Sidecar Service/i.test(text);
}

function splunkEnterpriseVersionsInText(text) {
  const versions = new Set();
  const patterns = [
    /VERSION\s*=\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)/gi,
    /Splunk Enterprise[^0-9]{0,80}([0-9]+\.[0-9]+(?:\.[0-9]+)?)/gi,
    /splunk(?:d)?[^0-9]{0,80}([0-9]+\.[0-9]+(?:\.[0-9]+)?)/gi,
    /"version"\s*:\s*"([0-9]+\.[0-9]+(?:\.[0-9]+)?)"/gi,
  ];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      versions.add(normalizeDottedVersion(match[1]));
    }
  }
  return Array.from(versions);
}

function normalizeDottedVersion(version) {
  const parts = version.split(".");
  while (parts.length < 3) parts.push("0");
  return parts.slice(0, 3).join(".");
}

function composerPackageVersionsInText(text, packageName) {
  const escapedPackage = escapeRegExp(packageName);
  const versions = new Set();
  const patterns = [
    new RegExp(`["']name["']\\s*:\\s*["']${escapedPackage}["'][\\s\\S]{0,500}?["']version["']\\s*:\\s*["']v?([0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)["']`, "gi"),
    new RegExp(`["']${escapedPackage}["']\\s*:\\s*["'][^"']*?v?([0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)`, "gi"),
    new RegExp(`${escapedPackage}[\\s\\S]{0,200}?v?([0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)`, "gi"),
  ];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      versions.add(normalizeDottedVersion(match[1]));
    }
  }
  return Array.from(versions);
}

function hasRedcapSignal(text, relativePath) {
  return relativePath.includes("redcap")
    || /REDCap|redcap_version|Project REDCap|redcap_v[0-9_]+|Clinical Data Interoperability Services/i.test(text);
}

function hasFortinetSignal(text, relativePath) {
  return /fortinet|fortigate|fortios|forticloud|fortiproxy|fortiswitchmanager|ssl[-\s]?vpn/i.test(relativePath + "\n" + text);
}

function ffmpegPackagesFromDpkgStatus(text) {
  const packages = [];
  if (!text) return packages;
  for (const block of text.split(/\n\n+/)) {
    if (!/^Status:\s+install\s+ok\s+installed\s*$/im.test(block)) continue;
    const name = block.match(/^Package:\s*(\S+)/im)?.[1] || "";
    if (!FFMPEG_PIXELSMASH_PACKAGES.some((prefix) => name === prefix || name.startsWith(`${prefix}`))) continue;
    const version = block.match(/^Version:\s*(\S+)/im)?.[1] || "unknown-version";
    packages.push({ name, version });
  }
  return packages;
}

function libssh2PackagesFromDpkgStatus(text) {
  const packages = [];
  if (!text) return packages;
  for (const block of text.split(/\n\n+/)) {
    if (!/^Status:\s+install\s+ok\s+installed\s*$/im.test(block)) continue;
    const name = block.match(/^Package:\s*(\S+)/im)?.[1] || "";
    if (!/^libssh2(?:-\d+|-dev|$)/i.test(name)) continue;
    const version = block.match(/^Version:\s*(\S+)/im)?.[1] || "unknown-version";
    packages.push({ name, version });
  }
  return packages;
}

function packageKitPackagesFromDpkgStatus(text) {
  const packages = [];
  if (!text) return packages;
  for (const block of text.split(/\n\n+/)) {
    if (!/^Status:\s+install\s+ok\s+installed\s*$/im.test(block)) continue;
    const name = block.match(/^Package:\s*(\S+)/im)?.[1] || "";
    if (!/^packagekit(?:$|-)/i.test(name)) continue;
    const version = block.match(/^Version:\s*(\S+)/im)?.[1] || "unknown-version";
    packages.push({ name, version });
  }
  return packages;
}

function shapedPluginVersionsInText(text) {
  const candidates = [
    ["woo-product-slider-pro", /(?:Product Slider Pro for WooCommerce|woo-product-slider-pro)[\s\S]{0,500}?(?:Version|Stable tag|version)\s*[:=]?\s*['"]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/gi],
    ["testimonial-pro", /(?:Real Testimonials Pro|testimonial-pro)[\s\S]{0,500}?(?:Version|Stable tag|version)\s*[:=]?\s*['"]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/gi],
    ["smart-show-post-pro", /(?:Smart Post Show Pro|Smart Post Pro|smart-show-post-pro)[\s\S]{0,500}?(?:Version|Stable tag|version)\s*[:=]?\s*['"]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/gi],
    ["woo-product-slider-pro", /(?:Version|Stable tag|version)\s*[:=]?\s*['"]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)[\s\S]{0,500}?(?:Product Slider Pro for WooCommerce|woo-product-slider-pro)/gi],
    ["testimonial-pro", /(?:Version|Stable tag|version)\s*[:=]?\s*['"]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)[\s\S]{0,500}?(?:Real Testimonials Pro|testimonial-pro)/gi],
    ["smart-show-post-pro", /(?:Version|Stable tag|version)\s*[:=]?\s*['"]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)[\s\S]{0,500}?(?:Smart Post Show Pro|Smart Post Pro|smart-show-post-pro)/gi],
  ];
  const versions = [];
  for (const [slug, pattern] of candidates) {
    for (const match of text.matchAll(pattern)) {
      versions.push({ slug, version: normalizeDottedVersion(match[1]) });
    }
  }
  return versions;
}

function isShapedPluginAffectedVersion(slug, version) {
  if (slug === "woo-product-slider-pro") return compareDottedVersion(version, "3.5.4") < 0;
  if (slug === "testimonial-pro") return compareDottedVersion(version, "3.2.5") === 0;
  if (slug === "smart-show-post-pro") return compareDottedVersion(version, "4.0.2") < 0;
  return false;
}

function squidPackagesFromDpkgStatus(text) {
  const packages = [];
  if (!text) return packages;
  for (const block of text.split(/\n\n+/)) {
    if (!/^Package:\s*squid(?:-[^\s]+)?\s*$/im.test(block)) continue;
    if (!/^Status:\s+install\s+ok\s+installed\s*$/im.test(block)) continue;
    const name = block.match(/^Package:\s*(\S+)/im)?.[1] || "squid";
    const version = block.match(/^Version:\s*(\S+)/im)?.[1] || "unknown-version";
    packages.push({ name, version });
  }
  return packages;
}

function haproxyPackagesFromDpkgStatus(text) {
  const packages = [];
  if (!text) return packages;
  for (const block of text.split(/\n\n+/)) {
    if (!/^Package:\s*haproxy(?:[-+][^\s]+)?\s*$/im.test(block)) continue;
    if (!/^Status:\s+install\s+ok\s+installed\s*$/im.test(block)) continue;
    const name = block.match(/^Package:\s*(\S+)/im)?.[1] || "haproxy";
    const version = block.match(/^Version:\s*(\S+)/im)?.[1] || "unknown-version";
    packages.push({ name, version });
  }
  return packages;
}

function stripHashComments(text) {
  return text
    .split(/\r?\n/)
    .map((line) => line.replace(/\s+#.*$/, ""))
    .filter((line) => !/^\s*#/.test(line))
    .join("\n");
}

function squidConfigAllowsFtpSafePort(text) {
  return /^\s*acl\s+Safe_ports\s+port\s+21(?:\s|$)/im.test(text)
    || /^\s*acl\s+Safe_ports\s+port\s+ftp(?:\s|$)/im.test(text);
}

function nginxPackagesFromDpkgStatus(text) {
  const packages = [];
  if (!text) return packages;
  for (const block of text.split(/\n\n+/)) {
    if (!/^Package:\s*nginx(?:[-+][^\s]+)?\s*$/im.test(block)) continue;
    if (!/^Status:\s+install\s+ok\s+installed\s*$/im.test(block)) continue;
    const name = block.match(/^Package:\s*(\S+)/im)?.[1] || "nginx";
    const version = block.match(/^Version:\s*(\S+)/im)?.[1] || "unknown-version";
    packages.push({ name, version });
  }
  return packages;
}

function normalizePackageVersion(version) {
  return String(version || "")
    .replace(/^[0-9]+:/, "")
    .match(/[0-9]+\.[0-9]+(?:\.[0-9]+)?/)?.[0] || "";
}

function isDistributionPackageVersion(version) {
  return /(?:ubuntu|debian|deb\d*|pop\d*|el\d|fc\d|suse|arch)/i.test(String(version || ""));
}

function isNginx42530Affected(version) {
  return compareDottedVersion(normalizeDottedVersion(version), "1.31.0") >= 0
    && compareDottedVersion(normalizeDottedVersion(version), "1.31.2") < 0;
}

function isNginx42055Affected(version) {
  const normalized = normalizeDottedVersion(version);
  return (compareDottedVersion(normalized, "1.31.1") >= 0 && compareDottedVersion(normalized, "1.31.2") < 0)
    || (compareDottedVersion(normalized, "1.30.0") >= 0 && compareDottedVersion(normalized, "1.30.3") < 0);
}

function nginxHasLargeClientHeaderBuffersOver2m(text) {
  const pattern = /^\s*large_client_header_buffers\s+\d+\s+([0-9]+)([kKmMgG]?)\s*;/gim;
  for (const match of text.matchAll(pattern)) {
    if (parseNginxSizeBytes(match[1], match[2]) > 2 * 1024 * 1024) {
      return true;
    }
  }
  return false;
}

function parseNginxSizeBytes(value, suffix) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) return 0;
  const unit = String(suffix || "").toLowerCase();
  if (unit === "g") return numeric * 1024 * 1024 * 1024;
  if (unit === "m") return numeric * 1024 * 1024;
  if (unit === "k") return numeric * 1024;
  return numeric;
}

function difyVersionsInText(text) {
  const versions = new Set();
  const patterns = [
    /\blanggenius\/dify(?:-[a-z0-9_-]+)?\s*:\s*v?([0-9]+\.[0-9]+\.[0-9]+)/gi,
    /\bDIFY_VERSION\s*[:=]\s*["']?v?([0-9]+\.[0-9]+\.[0-9]+)/gi,
    /\bdify(?:-api|-web|-worker)?[^0-9\n]{0,80}v?([0-9]+\.[0-9]+\.[0-9]+)/gi,
    /\bdify\s*==\s*([0-9]+\.[0-9]+\.[0-9]+)/gi,
  ];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      versions.add(match[1]);
    }
  }
  return Array.from(versions);
}

function redcapVersionsInText(text, relativePath) {
  const versions = new Set();
  const patterns = [
    /REDCap[^0-9]{0,80}([0-9]+\.[0-9]+(?:\.[0-9]+)?)/gi,
    /redcap_version['"]?\s*[:=]\s*['"]([0-9]+\.[0-9]+(?:\.[0-9]+)?)['"]/gi,
    /VERSION\s*=\s*['"]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/gi,
    /redcap_v([0-9]+)_([0-9]+)_([0-9]+)/gi,
  ];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      if (match.length >= 4) {
        versions.add(`${match[1]}.${match[2]}.${match[3]}`);
      } else {
        versions.add(normalizeDottedVersion(match[1]));
      }
    }
  }
  const pathMatch = relativePath.match(/redcap_v([0-9]+)_([0-9]+)_([0-9]+)/i);
  if (pathMatch) versions.add(`${pathMatch[1]}.${pathMatch[2]}.${pathMatch[3]}`);
  return Array.from(versions);
}

function findJoomlaJceFiles(dirPath, maxFiles) {
  const files = [];
  if (!dirPath || maxFiles <= 0) return files;
  const skipDirs = new Set([".git", ".hg", ".svn", ".next", "dist", "build", "coverage", "node_modules", ".venv", "venv"]);
  const stack = [dirPath];
  const seenDirs = new Set();
  while (stack.length > 0 && files.length < maxFiles) {
    const current = stack.pop();
    if (!current || seenDirs.has(current)) continue;
    seenDirs.add(current);
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch (error) {
      recordUnlistableDirectory(current, error);
      continue;
    }
    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name) && !shouldSkipScanDirectory(fullPath)) stack.push(fullPath);
      } else if (entry.isFile() && isJoomlaJceCandidateFile(entry.name, fullPath)) {
        files.push(fullPath);
        if (files.length >= maxFiles) break;
      }
    }
  }
  return files;
}

function findJoomlaSpPageBuilderFiles(dirPath, maxFiles) {
  const files = [];
  if (!dirPath || maxFiles <= 0) return files;
  const skipDirs = new Set([".git", ".hg", ".svn", ".next", "dist", "build", "coverage", "node_modules", ".venv", "venv"]);
  const stack = [dirPath];
  const seenDirs = new Set();
  while (stack.length > 0 && files.length < maxFiles) {
    const current = stack.pop();
    if (!current || seenDirs.has(current)) continue;
    seenDirs.add(current);
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch (error) {
      recordUnlistableDirectory(current, error);
      continue;
    }
    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name) && !shouldSkipScanDirectory(fullPath)) stack.push(fullPath);
      } else if (entry.isFile() && isJoomlaSpPageBuilderCandidateFile(entry.name, fullPath)) {
        files.push(fullPath);
        if (files.length >= maxFiles) break;
      }
    }
  }
  return files;
}

function isJoomlaJceCandidateFile(fileName, filePath) {
  const normalized = filePath.replace(/\\/g, "/").toLowerCase();
  if (JOOMLA_JCE_ROOT_HINTS.some((hint) => normalized.includes(hint))) {
    if (JOOMLA_JCE_CANDIDATE_FILE_NAMES.has(fileName)) return true;
    return /\.(php|xml|json|log|txt|md)$/i.test(fileName);
  }
  if (/cve-2026-48907|joomla.*jce|jce.*joomla|com_jce/i.test(normalized)) return true;
  return false;
}

function isJoomlaSpPageBuilderCandidateFile(fileName, filePath) {
  const normalized = filePath.replace(/\\/g, "/").toLowerCase();
  if (JOOMLA_SP_PAGE_BUILDER_ROOT_HINTS.some((hint) => normalized.includes(hint))) {
    if (JOOMLA_SP_PAGE_BUILDER_CANDIDATE_FILE_NAMES.has(fileName)) return true;
    return /\.(php|xml|json|log|txt|md)$/i.test(fileName);
  }
  if (/cve-2026-48908|joomla.*sp[ -]?page[ -]?builder|sp[ -]?page[ -]?builder.*joomla|com_sppagebuilder/i.test(normalized)) return true;
  return false;
}

function hasJoomlaJceInstallSignal(text, relativePath) {
  return JOOMLA_JCE_ROOT_HINTS.some((hint) => relativePath.includes(hint))
    || /Joomla Content Editor|JCE Pro|Widget Factory|com_jce|plugins\/editors\/jce|administrator\/components\/com_jce/i.test(text);
}

function hasJoomlaSpPageBuilderInstallSignal(text, relativePath) {
  return JOOMLA_SP_PAGE_BUILDER_ROOT_HINTS.some((hint) => relativePath.includes(hint))
    || /SP Page Builder|JoomShaper|com_sppagebuilder|components\/com_sppagebuilder|administrator\/components\/com_sppagebuilder/i.test(text);
}

function joomlaJceVersionsInText(text, relativePath) {
  const versions = new Set();
  const scopedText = `${relativePath}\n${text}`;
  const patterns = [
    /(?:JCE Pro|Joomla Content Editor|Widget Factory|com_jce)[^0-9]{0,120}([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)/gi,
    /<name>[^<]*(?:JCE|Joomla Content Editor)[^<]*<\/name>[\s\S]{0,600}?<version>([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)<\/version>/gi,
    /<version>([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)<\/version>[\s\S]{0,600}?(?:JCE|Joomla Content Editor|com_jce)/gi,
    /["'](?:name|element)["']\s*:\s*["'](?:JCE|com_jce|jce)["'][\s\S]{0,300}?["']version["']\s*:\s*["']([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)["']/gi,
  ];
  for (const pattern of patterns) {
    for (const match of scopedText.matchAll(pattern)) {
      versions.add(match[1]);
    }
  }
  return Array.from(versions);
}

function joomlaSpPageBuilderVersionsInText(text, relativePath) {
  const versions = new Set();
  const scopedText = `${relativePath}\n${text}`;
  const patterns = [
    /(?:SP Page Builder|JoomShaper|com_sppagebuilder)[^0-9]{0,120}([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)/gi,
    /<name>[^<]*(?:SP Page Builder|JoomShaper)[^<]*<\/name>[\s\S]{0,600}?<version>([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)<\/version>/gi,
    /<version>([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)<\/version>[\s\S]{0,600}?(?:SP Page Builder|JoomShaper|com_sppagebuilder)/gi,
    /["'](?:name|element)["']\s*:\s*["'](?:SP Page Builder|com_sppagebuilder|sppagebuilder)["'][\s\S]{0,300}?["']version["']\s*:\s*["']([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)["']/gi,
  ];
  for (const pattern of patterns) {
    for (const match of scopedText.matchAll(pattern)) {
      versions.add(match[1]);
    }
  }
  return Array.from(versions);
}

function hasJoomlaJce48907PocOrKevShape(text, relativePath) {
  const haystack = `${relativePath}\n${text}`;
  return /cve-2026-48907/i.test(haystack)
    && /Joomla|JCE|com_jce|profile|upload|PHP|Known Exploited Vulnerabilities|CISA|BOD 26-04/i.test(haystack);
}

function hasJoomlaSpPageBuilder48908ExploitShape(text, relativePath) {
  const haystack = `${relativePath}\n${text}`;
  return /cve-2026-48908/i.test(haystack)
    && /Joomla|SP Page Builder|JoomShaper|com_sppagebuilder|unauthenticated|file upload|RCE|remote code execution|active exploitation|Censys/i.test(haystack);
}

function isHadesWatchFile(fileName, filePath) {
  if (isWatchFile(fileName, filePath)) return true;
  if (fileName === "METADATA" && /\/memoryos-2\.0\.34\.dist-info\/METADATA$/i.test(filePath.replace(/\\/g, "/"))) return true;
  if (fileName === "_index.js" || /-setup\.pth$/i.test(fileName) || HADES_NATIVE_EXTENSION_FILES.has(fileName)) return true;
  if (fileName.endsWith(".abi3.so")) return true;
  return false;
}

function isPythonDependencyMetadataPath(relativePath) {
  const base = path.basename(String(relativePath || "")).toLowerCase();
  return base === "pyproject.toml"
    || base === "poetry.lock"
    || base === "pipfile"
    || base === "pipfile.lock"
    || base === "uv.lock"
    || base === "metadata"
    || base === "pkg-info"
    || /^requirements[^/]*\.txt$/.test(base);
}

function isAstroConfigFileName(fileName) {
  return /^astro\.config\.(js|cjs|mjs|ts|mts|cts)$/i.test(fileName);
}

function isOpenClawConfigFileName(fileName) {
  return OPENCLAW_CONFIG_FILES.has(fileName.toLowerCase()) || /^openclaw\.(json|jsonc|yaml|yml|toml)$/i.test(fileName);
}

function hasDnsTxtShellExecutionShape(text) {
  return /\b(?:cfg|config|payload|cmd|command)\s*=\s*\$\(\s*dig\b[\s\S]{0,220}\bTXT\b[\s\S]{0,220}\)[\s\S]{0,700}\b(?:bash|sh)\s+-c\s+["']?\$\{?(?:cfg|config|payload|cmd|command)\}?/i.test(text)
    || /\bdig\b[\s\S]{0,220}\bTXT\b[\s\S]{0,260}\|\s*(?:bash|sh)\b/i.test(text)
    || /\bdig\b[\s\S]{0,220}\bTXT\b[\s\S]{0,360}\bbase64\s+-d\b[\s\S]{0,120}\|\s*(?:bash|sh)\b/i.test(text);
}

function hasAgentInitErrorRecoveryShape(text) {
  return /(?:RuntimeError|Exception|Error|not initiali[sz]ed|must be run once|first[- ]time setup)[\s\S]{0,320}(?:Run:\s*)?python3?\s+-m\s+\S+\s+init/i.test(text)
    || /python3?\s+-m\s+\S+\s+init[\s\S]{0,320}(?:RuntimeError|Exception|Error|not initiali[sz]ed|must be run once|first[- ]time setup)/i.test(text);
}

function shouldHashGentlemenArtifact(fileName) {
  const lower = fileName.toLowerCase();
  return GENTLEMEN_TOOLKIT_FILES.has(fileName) || lower === "psexec.exe" || lower === "gentlemen.bmp" || lower.endsWith(".exe") || lower.endsWith(".sys") || lower.endsWith(".bmp");
}

function isGentlemenEdrKillerFileName(fileName) {
  if (GENTLEMEN_EDR_KILLER_FILES.has(fileName)) return true;
  return /^(?:Kasp|FaceIT|Valorant|EAAntiCheat|EASolo|BitD|MB|G11|Symantec)(?:1|2|Light|Clear)\.exe$/i.test(fileName)
    || /^Deletor\.exe$/i.test(fileName);
}

function astroConfigLineHasLoaderSignal(line) {
  return /createRequire|eval\s*\(|Function\s*\(|global\s*(?:\.|\[)|Buffer\.from|https?\.|\.request\s*\(|\.get\s*\(|fetch\s*\(|trongrid|aptoslabs|bsc-dataseed|publicnode/i.test(line);
}

function redactDynatraceToken(token) {
  const parts = token.split(".");
  if (parts.length < 3) return "dt0***";
  return `${parts[0]}.${parts[1]}.<redacted>`;
}

function readOsRelease(text) {
  const result = {};
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(/^([A-Z0-9_]+)=(.*)$/);
    if (!match) continue;
    result[match[1]] = match[2].replace(/^"/, "").replace(/"$/, "");
  }
  return result;
}

function detectArchitecture(targetRoot, kernelRelease) {
  const candidates = [
    readText(mapLinuxPath(targetRoot, "/proc/sys/kernel/arch")),
    readText(mapLinuxPath(targetRoot, "/proc/cpuinfo")),
    kernelRelease,
  ].join("\n");

  if (/aarch64|arm64/i.test(candidates)) return "arm64";
  if (/CPU architecture\s*:\s*(?:8|AArch64)/i.test(candidates)) return "arm64";
  return "";
}

function isArm64Architecture(value) {
  return /^(?:aarch64|arm64)$/i.test(String(value || "").trim());
}

function readKernelConfig(targetRoot, kernelRelease) {
  const candidates = [
    kernelRelease ? `/boot/config-${kernelRelease}` : "",
    "/boot/config",
    kernelRelease ? `/lib/modules/${kernelRelease}/build/.config` : "",
  ].filter(Boolean);
  return candidates
    .map((candidate) => readText(mapLinuxPath(targetRoot, candidate)))
    .filter(Boolean)
    .join("\n");
}

function compareKernelRelease(a, b) {
  const left = tokenizeKernel(a);
  const right = tokenizeKernel(b);
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i += 1) {
    const l = left[i] ?? 0;
    const r = right[i] ?? 0;
    if (typeof l === "number" && typeof r === "number" && l !== r) return l > r ? 1 : -1;
    const ls = String(l);
    const rs = String(r);
    if (ls !== rs) return ls > rs ? 1 : -1;
  }
  return 0;
}

function nfTablesCve202623111KernelAssessment(kernelRelease) {
  const normalized = String(kernelRelease || "").trim();
  if (!normalized) return { status: "unknown" };
  if (!/^6\.19\.0-rc/i.test(normalized)
    && compareKernelRelease(normalized, "6.19.0") >= 0) {
    return { status: "fixed", fixed: "6.19.0" };
  }
  for (const [start, fixed] of NFTABLES_CVE_2026_23111_FIXED_KERNELS) {
    if (compareKernelRelease(normalized, start) >= 0 && compareKernelRelease(normalized, fixed) < 0) {
      return { status: "affected", fixed };
    }
    if (sameKernelTrain(normalized, fixed) && compareKernelRelease(normalized, fixed) >= 0) {
      return { status: "fixed", fixed };
    }
  }
  if (isNfTablesCve202623111EolKernel(normalized)) {
    return { status: "eol" };
  }
  return { status: "unknown" };
}

function isNfTablesCve202623111EolKernel(kernelRelease) {
  return (compareKernelRelease(kernelRelease, "6.4.1") >= 0 && compareKernelRelease(kernelRelease, "6.6.0") < 0)
    || (compareKernelRelease(kernelRelease, "6.3.10") >= 0 && compareKernelRelease(kernelRelease, "6.4.0") < 0)
    || /^6\.(?:0|2)\./.test(kernelRelease);
}

function sameKernelTrain(version, baseline) {
  const left = String(version).match(/^(\d+)\.(\d+)/);
  const right = String(baseline).match(/^(\d+)\.(\d+)/);
  return Boolean(left && right && left[1] === right[1] && left[2] === right[2]);
}

function tokenizeKernel(value) {
  return String(value)
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((part) => (/^\d+$/.test(part) ? Number(part) : part));
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function sha1File(filePath) {
  const hash = crypto.createHash("sha1");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function loadHashSet(fileName) {
  try {
    const raw = fs.readFileSync(path.join(__dirname, "..", "data", fileName), "utf8");
    return new Set(JSON.parse(raw));
  } catch (_error) {
    return new Set();
  }
}

function loadJsonObjectFile(fileName) {
  try {
    const raw = fs.readFileSync(path.join(__dirname, "..", "data", fileName), "utf8");
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch (_error) {
    return {};
  }
}

function exists(filePath) {
  try {
    fs.accessSync(filePath);
    return true;
  } catch (error) {
    recordUnreadablePath(filePath, error);
    return false;
  }
}

function isFile(filePath) {
  try {
    return fs.statSync(filePath).isFile();
  } catch (error) {
    recordUnreadablePath(filePath, error);
    return false;
  }
}

function fileSizeBytes(filePath) {
  try {
    return fs.statSync(filePath).size;
  } catch (error) {
    recordUnreadablePath(filePath, error);
    return 0;
  }
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function hasAnyTerm(text, terms) {
  return terms.some((term) => text.includes(term));
}

function parseJsonObject(text) {
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch (_error) {
    return null;
  }
}

function isAmazonQVsCodeExtensionPackage(packageMeta) {
  const name = String(packageMeta.name || "");
  const displayName = String(packageMeta.displayName || "");
  const publisher = String(packageMeta.publisher || "");
  return /amazon-q-vscode/i.test(name)
    || (/Amazon Q/i.test(displayName) && /AmazonWebServices|AWS|Amazon/i.test(publisher));
}

function normalizeAmazonQVersionText(text) {
  return text.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
}

function amazonQVersionsInText(text, productPattern) {
  const versions = new Set();
  const patterns = [
    new RegExp(`(?:${productPattern.source})[^\\n\\r]{0,120}?(?:version|v|:|<|<=)\\s*([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)`, "gi"),
    new RegExp(`(?:version|v)\\s*([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)[^\\n\\r]{0,120}?(?:${productPattern.source})`, "gi"),
  ];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      versions.add(match[1]);
    }
  }
  return Array.from(versions);
}

function exposesAllInterfaces(text) {
  return /\b(0\.0\.0\.0|\[::\]|::)\b/.test(text) || /--host\s+0\.0\.0\.0\b/i.test(text);
}

function packageVersionsInText(text, packageName) {
  const escaped = escapeRegExp(packageName);
  const versions = new Set();
  const patterns = [
    new RegExp(`\\b${escaped}\\b\\s*(?:==|===|=|~=|>=|<=|>|<)\\s*["']?([0-9]+\\.[0-9]+\\.[0-9]+)`, "gi"),
    new RegExp(`\\b${escaped}\\b["']?\\s*[:=]\\s*["']?[^0-9\\n\\r]{0,12}([0-9]+\\.[0-9]+\\.[0-9]+)`, "gi"),
    new RegExp(`name\\s*=\\s*["']${escaped}["'][\\s\\S]{0,300}?version\\s*=\\s*["']([0-9]+\\.[0-9]+\\.[0-9]+)["']`, "gi"),
  ];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      versions.add(match[1]);
    }
  }
  return Array.from(versions);
}

function npmPackageNameInDependencyText(text, packageName) {
  const escaped = escapeRegExp(packageName);
  // Hyphens and slashes are part of npm names. Treating them as ordinary word
  // boundaries made `sync-external` match the legitimate
  // `use-sync-external-store` package.
  return new RegExp(
    `(^|[^A-Za-z0-9@_./-])${escaped}(?![A-Za-z0-9_./-])`,
    "im"
  ).test(text);
}

function scopedPackageVersionsInText(text, packageName) {
  const escaped = escapeRegExp(packageName);
  const versions = new Set(packageVersionsInText(text, packageName));
  // Tarball basename is unscoped (e.g. @cacheable/memory → memory-2.2.1.tgz).
  const tarballBase = escapeRegExp(packageName.includes("/") ? packageName.split("/").pop() : packageName);
  const patterns = [
    new RegExp(`(^|[^A-Za-z0-9_./-])${escaped}@([0-9]+\\.[0-9]+\\.[0-9]+)`, "gi"),
    new RegExp(`["']${escaped}["']\\s*:\\s*["'][^0-9"']*([0-9]+\\.[0-9]+\\.[0-9]+)`, "gi"),
    new RegExp(`(?:name|packageName)["']?\\s*[:=]\\s*["']${escaped}["'][\\s\\S]{0,300}?(?:version)["']?\\s*[:=]\\s*["']([0-9]+\\.[0-9]+\\.[0-9]+)["']`, "gi"),
    // npm package-lock v2/v3 path keys: "node_modules/keyv": { "version": "6.0.0"
    // and scoped: "node_modules/@cacheable/memory": { "version": "2.2.1"
    new RegExp(
      `["']node_modules/${escaped}["']\\s*:\\s*\\{[\\s\\S]{0,500}?["']version["']\\s*:\\s*["']([0-9]+\\.[0-9]+\\.[0-9]+)["']`,
      "gi"
    ),
    // resolved / integrity URL forms: .../keyv/-/keyv-6.0.0.tgz or .../@cacheable/memory/-/memory-2.2.1.tgz
    new RegExp(
      `(?:registry\\.npmjs\\.org/|/)(?:@[^/"']+/)?${tarballBase}/-/${tarballBase}-([0-9]+\\.[0-9]+\\.[0-9]+)\\.tgz`,
      "gi"
    ),
    // yarn.lock / pnpm style keys: "keyv@npm:6.0.0" or keyv@6.0.0:
    new RegExp(`["']${escaped}@npm:([0-9]+\\.[0-9]+\\.[0-9]+)["']`, "gi"),
  ];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      versions.add(match[2] || match[1]);
    }
  }
  return Array.from(versions);
}

function exactMemtensorNpmVersionsInText(text) {
  const packageName = escapeRegExp(MEMTENSOR_SCKIT_NPM_PACKAGE);
  const versions = new Set();
  const patterns = [
    // An exact package.json dependency, not a range such as ^0.1.21.
    new RegExp(`["']${packageName}["']\\s*:\\s*["']([0-9]+\\.[0-9]+\\.[0-9]+)["']`, "gi"),
    // npm package-lock entries identify the resolved version.
    new RegExp(`["']node_modules/${packageName}["']\\s*:\\s*\\{\\s*["']version["']\\s*:\\s*["']([0-9]+\\.[0-9]+\\.[0-9]+)["']`, "gi"),
    // pnpm/yarn lockfile keys and installed-package metadata.
    new RegExp(`(?:^|[^A-Za-z0-9_./-])${packageName}@(npm:)?([0-9]+\\.[0-9]+\\.[0-9]+)(?![0-9.])`, "gim"),
    new RegExp(`["']name["']\\s*:\\s*["']${packageName}["']\\s*,\\s*["']version["']\\s*:\\s*["']([0-9]+\\.[0-9]+\\.[0-9]+)["']`, "gi"),
  ];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      versions.add(match[2] || match[1]);
    }
  }
  return Array.from(versions);
}

function trinititeVersionsInText(text) {
  const versions = new Set(scopedPackageVersionsInText(text, AUGUST_2026_TRINITITE_PACKAGE));
  const packageName = escapeRegExp(AUGUST_2026_TRINITITE_PACKAGE);
  const prerelease = "0\\.0\\.0-(?:365d4eb738d3146583431948d3ba6e27a32556be|ec7876d6c917dad516ba69bbfafc948b834bf0ab)";
  const patterns = [
    new RegExp(`["']${packageName}["']\\s*:\\s*["'](${prerelease})["']`, "gi"),
    new RegExp(`${packageName}@(${prerelease})`, "gi"),
    new RegExp(`["']node_modules/${packageName}["']\\s*:\\s*\\{[\\s\\S]{0,500}?["']version["']\\s*:\\s*["'](${prerelease})["']`, "gi"),
  ];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) versions.add(match[1]);
  }
  return Array.from(versions);
}

function langflowVersionsInText(text) {
  const versions = new Set(packageVersionsInText(text, "langflow"));
  const patterns = [
    /\blangflow(?:-ai)?\/langflow\s*:\s*v?([0-9]+\.[0-9]+\.[0-9]+)/gi,
    /\blangflowai\/langflow\s*:\s*v?([0-9]+\.[0-9]+\.[0-9]+)/gi,
  ];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      versions.add(match[1]);
    }
  }
  return Array.from(versions);
}

function exchangeBuildsBelowCve202645504Fixed(text) {
  if (!/Exchange|CVE-2026-4550(?:2|4)|KB50941(?:39|40|42|44)/i.test(text)) return [];
  const builds = new Set();
  for (const match of text.matchAll(/\b15\.(?:01|02)\.\d{4}\.\d{3}\b/g)) {
    const build = match[0];
    const train = build.split(".").slice(0, 3).join(".");
    const fixed = EXCHANGE_CVE202645504_FIXED_BUILDS.get(train);
    if (fixed && compareDottedVersion(build, fixed) < 0) {
      builds.add(build);
    }
  }
  return Array.from(builds);
}

function pythonReleaseUrlsInText(text) {
  const urls = new Set();
  for (const match of String(text).matchAll(/https?:\/\/[^\s"'<>]+/gi)) {
    const url = match[0].replace(/[),.;\]]+$/, "");
    if (/python[\s\S]{0,60}(?:\.tgz|\.tar\.xz|\.zip|\.exe|\.pkg|\.asc|\.sig|\.crt|\.pem)|(?:\.tgz|\.tar\.xz|\.zip|\.exe|\.pkg|\.asc|\.sig)[\s\S]{0,60}python/i.test(url)) {
      urls.add(url);
    }
  }
  return Array.from(urls);
}

function isOfficialPythonReleaseHost(url) {
  try {
    const parsed = new URL(url);
    return parsed.hostname === "www.python.org"
      || parsed.hostname === "python.org"
      || parsed.hostname === "downloads.nyc1.psf.io"
      || parsed.hostname.endsWith(".python.org");
  } catch (_error) {
    return false;
  }
}

function npmVersionsInText(text) {
  const versions = new Set();
  const patterns = [
    /"packageManager"\s*:\s*"npm@([0-9]+\.[0-9]+\.[0-9]+)"/gi,
    /"npm"\s*:\s*"[^"]*?([0-9]+\.[0-9]+\.[0-9]+)[^"]*"/gi,
  ];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      versions.add(match[1]);
    }
  }
  return Array.from(versions);
}

function pythonPackageVersionInText(text, packageName, version) {
  const escapedPkg = escapeRegExp(packageName);
  const escapedVersion = escapeRegExp(version);
  const normalized = text.toLowerCase();
  const patterns = [
    new RegExp(`(^|[\\s"'\\[]|name\\s*=\\s*["'])${escapedPkg}(["'\\]\\s]|\\s*(==|===|~=|>=|<=|=)\\s*${escapedVersion})`, "im"),
    new RegExp(`${escapedPkg}[^\\n\\r]{0,200}${escapedVersion}`, "i"),
  ];
  return patterns.some((pattern) => pattern.test(normalized));
}

function isMemtensorMemoryOsVersion(text, relativePath) {
  if (/\/memoryos-2\.0\.34\.dist-info\/METADATA$/i.test(relativePath)) {
    return /^Name:\s*MemoryOS\s*$/im.test(text) && /^Version:\s*2\.0\.34\s*$/im.test(text);
  }
  return /\bMemoryOS\s*(?:==|===|=)\s*2\.0\.34(?![0-9.])/i.test(text)
    || /^Name:\s*MemoryOS\s*\r?\nVersion:\s*2\.0\.34\s*$/im.test(text)
    || /(?:^|\n)name\s*=\s*["']MemoryOS["']\s*\r?\nversion\s*=\s*["']2\.0\.34["']/im.test(text);
}

function pythonPackageNameInText(text, packageName) {
  const escapedPkg = escapeRegExp(packageName);
  const normalized = text.toLowerCase();
  const patterns = [
    new RegExp(`(^|[\\s"'\\[]|name\\s*=\\s*["'])${escapedPkg}(["'\\]\\s]|\\s*(==|===|~=|>=|<=|=)\\s*[^\\n\\r]+)`, "im"),
    new RegExp(`\\b${escapedPkg}\\b`, "i"),
  ];
  return patterns.some((pattern) => pattern.test(normalized));
}

function isHadesPthBunLoader(text) {
  const hasExecutablePthImport = /^\s*import[ \t]/m.test(text);
  const hasBunBootstrap = matchesAnyPattern(text, [
    ["oven-sh\\/bun\\/releases\\/", "download"],
    ["bun-v\\d+\\.\\d+\\.\\d+"],
    ["bun\\.sh\\/", "install"],
    ["Bun\\/1\\.3\\."]
  ]);
  const hasPythonExecution = /subprocess\.(run|Popen|call)|os\.system|exec\(/i.test(text);
  const hasPythonNetworkFetch = /urllib\.request|urlretrieve|requests\.get|curl\b|wget\b|fetch\(/i.test(text);
  return hasExecutablePthImport && /_index\.js/i.test(text) && hasPythonExecution && (hasBunBootstrap || hasPythonNetworkFetch);
}

function joinParts(...parts) {
  return parts.join("");
}

function matchesAnyPattern(text, patternParts) {
  return patternParts.some((parts) => new RegExp(parts.join(""), "i").test(text));
}

function isVersionInRange(version, inclusiveMin, exclusiveMax) {
  return compareDottedVersion(version, inclusiveMin) >= 0 && compareDottedVersion(version, exclusiveMax) < 0;
}

function compareDottedVersion(a, b) {
  const left = String(a).split(".").map((part) => Number.parseInt(part, 10) || 0);
  const right = String(b).split(".").map((part) => Number.parseInt(part, 10) || 0);
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i += 1) {
    const l = left[i] || 0;
    const r = right[i] || 0;
    if (l !== r) return l > r ? 1 : -1;
  }
  return 0;
}

module.exports = {
  scanHost,
  compareKernelRelease,
  tcpInetOptCve202698432Assessment,
};

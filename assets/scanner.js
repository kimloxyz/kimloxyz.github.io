"use strict";
/* invariant-scan detector, browser build.
   A line-for-line port of invariant_scan.py (v0.1.0): same 11 rules,
   severities, invariants and test sketches. It runs entirely in your
   browser; nothing you paste is uploaded anywhere.
   Tested against the Python version on examples/Vulnerable.sol and
   examples/Safe.sol: identical rule/line findings (13 and 0). */

const RULES = {
  IS001: ["high", "unchecked low-level call",
    "a failed call returns false instead of reverting, so accounting continues as if value moved when it did not",
    "every external value transfer either succeeds or the whole transaction reverts",
    "function invariant_callsSettle() public { assertEq(vault.totalPaid(), paidGhost); }"],
  IS002: ["critical", "external call before state write (reentrancy shape)",
    "the callee gets control while balances still show the old value, so a second entry spends the same balance again",
    "sum of user balances never exceeds assets held, even mid-call",
    "function invariant_solvency() public { assertGe(token.balanceOf(address(vault)), vault.totalBalances()); }"],
  IS003: ["high", "tx.origin authorization",
    "tx.origin is the externally owned account that started the transaction, so any contract it touches can act as it",
    "only msg.sender, never tx.origin, can satisfy an auth check",
    "function test_txOriginCannotAuth() public { vm.prank(attacker, owner); vm.expectRevert(); vault.admin(); }"],
  IS004: ["critical", "delegatecall to a non-constant target",
    "delegatecall runs foreign code against your storage; a movable target is a movable owner of every slot",
    "the delegatecall target is immutable or behind timelocked governance",
    "function invariant_implPinned() public { assertEq(proxy.implementation(), EXPECTED_IMPL); }"],
  IS005: ["medium", "unchecked arithmetic block",
    "unchecked removes overflow checks; safe only where bounds are proven, and bounds rot as code changes",
    "values inside unchecked blocks stay inside their proven bounds",
    "function invariant_noWrap() public { assertLe(vault.totalShares(), vault.MAX_SHARES()); }"],
  IS006: ["high", "spot price from pool reserves/slot0",
    "reserves and slot0 are movable inside one transaction with a flash loan, so the price is whatever the attacker needs",
    "valuation price cannot move more than x% inside one block",
    "function invariant_priceBounded() public { assertApproxEqRel(oracle.price(), twap, 0.02e18); }"],
  IS007: ["medium", "address setter without zero-address check",
    "one fat-fingered setter bricks withdrawals or hands control to address(0) with no recovery path",
    "critical addresses are never address(0) after initialization",
    "function invariant_addressesSet() public { assertTrue(vault.owner() != address(0)); }"],
  IS008: ["medium", "unbounded loop over a growable array",
    "gas cost grows with array length until the function exceeds the block limit and funds freeze in place",
    "every state-changing loop has a hard iteration cap",
    "function test_loopGasBounded() public { seed(10_000); vault.distribute(0, 100); }"],
  IS009: ["high", "erc-4626 share math without virtual offset",
    "the first depositor can donate assets, inflate share price, and round the next depositor down to zero shares",
    "a deposit of assets always mints shares worth ~those assets",
    "function invariant_noFreeShares() public { assertGe(vault.convertToAssets(vault.totalSupply()), vault.totalAssets() - 1); }"],
  IS010: ["high", "ecrecover without nonce or deadline",
    "a signature with no nonce or expiry is valid forever, on every replay, until the balance behind it is gone",
    "each signature authorizes exactly one execution before its deadline",
    "function test_sigReplayReverts() public { vault.execute(sig); vm.expectRevert(); vault.execute(sig); }"],
  IS011: ["critical", "sensitive function without access control",
    "mint, pause, upgrade, sweep or setter logic reachable by anyone is ownership by whoever calls first",
    "only the designated role can change supply, code, or critical config",
    "function test_strangerCannotAdmin() public { vm.prank(stranger); vm.expectRevert(); vault.mint(stranger, 1e18); }"],
};

function stripCommentsAndStrings(src) {
  const out = []; let i = 0; const n = src.length;
  while (i < n) {
    const two = src.slice(i, i + 2);
    if (two === "//") {
      let j = src.indexOf("\n", i); if (j < 0) j = n;
      out.push(" ".repeat(j - i)); i = j;
    } else if (two === "/*") {
      let j = src.indexOf("*/", i + 2); j = j < 0 ? n : j + 2;
      out.push(src.slice(i, j).replace(/[^\n]/g, " ")); i = j;
    } else if (src[i] === '"' || src[i] === "'") {
      const q = src[i]; let j = i + 1;
      while (j < n && src[j] !== q) j += src[j] === "\\" ? 2 : 1;
      j = Math.min(n, j + 1);
      out.push(src.slice(i, j).replace(/[^\n]/g, " ")); i = j;
    } else { out.push(src[i]); i += 1; }
  }
  return out.join("");
}

const countNL = (s, end) => (s.slice(0, end).match(/\n/g) || []).length;

function extractFunctions(code) {
  const funcs = [];
  const re = /\bfunction\s+(\w+)\s*\(/g; let m;
  while ((m = re.exec(code))) {
    const brace = code.indexOf("{", re.lastIndex);
    const semi = code.indexOf(";", re.lastIndex);
    if (brace < 0 || (semi >= 0 && semi < brace)) continue;
    let depth = 0, j = brace;
    while (j < code.length) {
      depth += (code[j] === "{") - (code[j] === "}");
      if (depth === 0) break;
      j += 1;
    }
    funcs.push({
      name: m[1],
      header: code.slice(m.index, brace).split(/\s+/).filter(Boolean).join(" "),
      start: countNL(code, m.index) + 1,
      bodyStart: countNL(code, brace) + 1,
      body: code.slice(brace + 1, j),
    });
  }
  return funcs;
}

const EXT_CALL = /\.(call|send|transfer|transferFrom|safeTransfer|safeTransferFrom|delegatecall)\s*[({]/;
const STATE_WRITE_SRC = "^\\s*(\\w+)\\s*(\\[[^\\]\\n]*\\])?\\s*(\\+\\+|--|[-+*/]?=(?!=))";
const LOCAL_DECL = /\b(uint\d*|int\d*|address|bool|bytes\d*|string)\s+(?:memory\s+|calldata\s+)?(\w+)/g;
const SENSITIVE = /^(mint|burn|pause|unpause|upgrade\w*|sweep\w*|rescue\w*|set[A-Z]\w*|withdrawFees|initialize|grantRole|revokeRole)$/;
const AUTH_HINT = /onlyOwner|onlyRole|onlyAdmin|onlyGovernance|onlyGuardian|requiresAuth|auth\b|_checkOwner|_checkRole|msg\.sender\s*==|==\s*msg\.sender|initializer/;

function scanSolidity(src) {
  const code = stripCommentsAndStrings(src);
  const lines = src.split("\n");
  const findings = [];
  const add = (rule, line) => {
    const [severity, title, why, invariant, foundry] = RULES[rule];
    findings.push({ rule, severity, title, line, why, invariant, foundry,
      snippet: (lines[line - 1] || "").trim() });
  };

  // line rules
  code.split("\n").forEach((line, idx) => {
    const i = idx + 1;
    if (/\btx\.origin\b/.test(line)) add("IS003", i);
    if (/\bunchecked\s*\{/.test(line)) add("IS005", i);
    if (/\.(getReserves|slot0)\s*\(/.test(line)) add("IS006", i);
    const m = line.match(/(\w+)\.delegatecall\s*[({]/);
    if (m) {
      const t = m[1];
      const pinned = new RegExp(
        "\\b(immutable|constant)\\b[^;]*\\b" + t + "\\b|\\b" + t + "\\b[^;]*\\b(immutable|constant)\\b");
      if (!pinned.test(code)) add("IS004", i);
    }
    if (/\.(call|send)\s*[({]/.test(line) &&
        !/\(?\s*bool\s+\w+|=\s*[^=]*\.(call|send)\s*[({]|require\s*\(|if\s*\(|return\b|assert\s*\(/.test(line))
      add("IS001", i);
    if (/\bfor\s*\([^)]*\.length/.test(line) && !/min\s*\(|MAX|cap|limit|batch|end\b/i.test(line))
      add("IS008", i);
  });

  // function rules
  for (const fn of extractFunctions(code)) {
    const body = fn.body;
    const locals = new Set();
    for (const g of body.matchAll(LOCAL_DECL)) locals.add(g[2]);
    for (const g of body.matchAll(/\(\s*bool\s+(\w+)/g)) locals.add(g[1]);
    const call = EXT_CALL.exec(body);
    if (call && !fn.header.includes("nonReentrant")) {
      const re = new RegExp(STATE_WRITE_SRC, "gm");
      re.lastIndex = call.index + call[0].length;
      let w;
      while ((w = re.exec(body))) {
        if (!locals.has(w[1]) && w[1] !== "return") {
          add("IS002", fn.bodyStart + countNL(body, call.index));
          break;
        }
      }
    }
    if (/^set[A-Z]/.test(fn.name) && /\(\s*address\s+\w+/.test(fn.header) &&
        !body.includes("address(0)")) add("IS007", fn.start);
    if (body.includes("ecrecover") &&
        !/nonce|deadline|expiry|validUntil/i.test(fn.header + body))
      add("IS010", fn.bodyStart + countNL(body, body.indexOf("ecrecover")));
    if (SENSITIVE.test(fn.name) && /\b(external|public)\b/.test(fn.header) &&
        !/\b(view|pure)\b/.test(fn.header) && !AUTH_HINT.test(fn.header + body))
      add("IS011", fn.start);
  }

  // vault rule
  if (/\bconvertToShares\b/.test(code) &&
      !/virtual|_decimalsOffset|DECIMALS_OFFSET|totalSupply(\(\))?\s*\+(?!=)|totalAssets(\(\))?\s*\+(?!=)/i.test(code)) {
    const m = code.match(/\bfunction\s+convertToShares\b/) || code.match(/\bconvertToShares\b/);
    add("IS009", countNL(code, m.index) + 1);
  }

  const seen = new Set(), out = [];
  for (const f of findings.sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule))) {
    const k = f.rule + ":" + f.line;
    if (!seen.has(k)) { seen.add(k); out.push(f); }
  }
  return out;
}

if (typeof module !== "undefined" && module.exports)
  module.exports = { scanSolidity, RULES };

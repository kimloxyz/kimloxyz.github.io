"use strict";
/* invariant-scan landing helpers: the fix-it challenge and result sharing.
   Pure functions only (no DOM), so node can test them directly:
   node site/tests/test_landing.js
   Sharing encodes counts and rule ids ONLY. Pasted code, snippets and
   line numbers never go into a URL or a share text. */

const CHALLENGE = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// The challenge: a rewards pool with real bugs in it.
/// Edit it until the scan is clean. The modifiers and the batch
/// cap you need are already here — they are just not used yet.
/// Deleting a function does not count as fixing it.
contract RewardPool {
    mapping(address => uint256) public balances;
    address[] public members;
    address public owner;
    address public treasury;
    uint256 public totalSupply;
    uint256 public totalRewards;
    uint256 public constant MAX_BATCH = 100;
    bool private entered;

    constructor() {
        owner = msg.sender;
        treasury = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier nonReentrant() {
        require(!entered, "reentered");
        entered = true;
        _;
        entered = false;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount);
        msg.sender.call{value: amount}("");
        balances[msg.sender] -= amount;
    }

    function sweepTreasury() external {
        require(tx.origin == owner);
        (bool ok, ) = treasury.call{value: address(this).balance}("");
        require(ok, "sweep failed");
    }

    function setTreasury(address next) external {
        treasury = next;
    }

    function distribute() external {
        for (uint256 i = 0; i < members.length; i++) {
            balances[members[i]] += 1;
        }
    }

    function accrue(uint256 x) external {
        unchecked {
            totalRewards += x;
        }
    }

    function mint(address to, uint256 amount) external {
        balances[to] += amount;
        totalSupply += amount;
    }
}
`;

/* A clean scan only counts if the contract still does its job. */
const CHALLENGE_REQUIRED = ["withdraw", "sweepTreasury", "setTreasury",
                            "distribute", "accrue", "mint"];

function challengeStatus(src, findings) {
  const present = new Set();
  for (const m of String(src).matchAll(/\bfunction\s+(\w+)\s*\(/g)) present.add(m[1]);
  const missing = CHALLENGE_REQUIRED.filter(n => !present.has(n));
  return {
    remaining: findings.length,
    missing,
    solved: findings.length === 0 && missing.length === 0,
  };
}

/* ---- share summary: counts and rule ids, nothing else ---- */
const RULE_ID = /^IS0(0[1-9]|1[01])$/;

function summarize(findings, lines) {
  const counts = {};
  for (const f of findings) if (RULE_ID.test(f.rule)) counts[f.rule] = (counts[f.rule] || 0) + 1;
  const rules = {};
  for (const r of Object.keys(counts).sort()) rules[r] = counts[r];
  const n = s => findings.filter(f => f.severity === s).length;
  return { lines: Math.max(0, lines | 0), total: findings.length,
           critical: n("critical"), high: n("high"), medium: n("medium"), rules };
}

/* #scan=v1.<lines>.<critical>-<high>-<medium>.<IS001:2,IS002:1 | ->
   e.g. #scan=v1.76.3-6-4.IS001:2,IS002:1   ·   clean: #scan=v1.72.0-0-0.- */
function encodeShare(s) {
  const rules = Object.keys(s.rules).sort()
    .map(r => r + ":" + s.rules[r]).join(",") || "-";
  return "#scan=v1." + s.lines + "." +
         s.critical + "-" + s.high + "-" + s.medium + "." + rules;
}

function decodeShare(hash) {
  const m = /^#scan=v1\.(\d{1,7})\.(\d{1,5})-(\d{1,5})-(\d{1,5})\.(-|IS0\d{2}:\d{1,5}(?:,IS0\d{2}:\d{1,5})*)$/
    .exec(String(hash || ""));
  if (!m) return null;
  const rules = {};
  if (m[5] !== "-") {
    for (const part of m[5].split(",")) {
      const [rule, count] = part.split(":");
      if (!RULE_ID.test(rule) || rules[rule]) return null;  // unknown or dup: reject
      rules[rule] = Number(count);
    }
  }
  const s = { lines: Number(m[1]), critical: Number(m[2]), high: Number(m[3]),
              medium: Number(m[4]), rules };
  s.total = s.critical + s.high + s.medium;
  /* Rule counts must add up to the severity counts, or the link was
     hand-edited into nonsense. (It is still not proof of anything:
     the code is not in the link, by design.) */
  const ruleTotal = Object.values(rules).reduce((a, b) => a + b, 0);
  return ruleTotal === s.total ? s : null;
}

function shareText(s, url) {
  const rules = Object.keys(s.rules).sort()
    .map(r => s.rules[r] > 1 ? r + " x" + s.rules[r] : r).join(" ");
  const head = s.total === 0
    ? "invariant-scan: 0 findings on " + s.lines + " lines (11 shapes checked, not an audit)"
    : "invariant-scan: " + s.total + " finding" + (s.total === 1 ? "" : "s") +
      " on " + s.lines + " lines — " +
      [s.critical && s.critical + " critical", s.high && s.high + " high",
       s.medium && s.medium + " medium"].filter(Boolean).join(", ") +
      (rules ? " (" + rules + ")" : "");
  return head + "\n" + url;
}

/* What the per-finding copy button puts on the clipboard. */
function sketchText(f) {
  return "// " + f.rule + " " + f.title + " (line " + f.line + ")\n" +
         "// invariant: " + f.invariant + "\n" +
         "// sketch from invariant-scan — wire setUp/handlers to your contract\n" +
         f.foundry + "\n";
}

const Landing = { CHALLENGE, CHALLENGE_REQUIRED, challengeStatus,
                  summarize, encodeShare, decodeShare, shareText, sketchText };
if (typeof module !== "undefined" && module.exports) module.exports = Landing;
if (typeof window !== "undefined") window.Landing = Landing;

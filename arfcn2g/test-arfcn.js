// Usage: node test-arfcn.js Nokia-2G-ARFCN.html  (loads the pure logic out of the page)
const fs = require("fs"), assert = require("assert");
const html = fs.readFileSync(process.argv[2] || "Nokia-2G-ARFCN.html", "utf8");
const code = html.slice(html.indexOf("const DEFAULT_ZEEI_NAME"), html.indexOf("function downloadTextFile"));
const L = new Function(code + "\nreturn {arfcnToFreq,parseZEEI,suggestDefaultPool,solveBcfAutoFix,generateMmlForBcf,SAMPLE_BL_TEXT};")();

const trx = (n, f, ad = "U") => ({ uid: "u" + n, bcfKey: "B", bsc: "B", bcfId: "9", btsId: "1", btsName: "S1", hop: "BB/-", trxNum: n,
  trxLabel: "TRX-00" + n, adSt: ad, opSt: "WO", origFreq: f, freq: f, role: n === 1 ? "MBCCH" : "-", isBcch: n === 1,
  bandGroup: L.arfcnToFreq(f).group, band: L.arfcnToFreq(f).band });
const bcf = (btsAd, trxs) => ({ bcfId: "9", key: "B", bsc: "B", hwType: "F", bandGroup: "GSM",
  btsList: [{ btsId: "1", btsName: "S1", hop: "BB/-", adSt: btsAd, opSt: "WO", trxList: trxs }] });
const opts = { minIntra: 2, minCoSite: 2, lockBcch: true, mode: "minimal", parity: "auto" };

// dual-band BCF: the pool must cover both bands and the DCS conflict (600/601) must get fixed
const dual = bcf("U", [trx(1, 78), trx(2, 80), trx(3, 600), trx(4, 601)]);
const pool = L.suggestDefaultPool(dual);
assert(/74-87/.test(pool) && /5\d\d-/.test(pool), "dual pool: " + pool);
const r = L.solveBcfAutoFix(dual, { ...opts, poolStr: pool });
assert(r.fixes.some((f) => f.newFreq >= 512) && r.finalAudit.conflicts.length === 0, "DCS conflict not fixed");

// a TRX/BTS that was Locked before must not be unlocked by the generated MML
const locked = bcf("L", [trx(1, 78), trx(2, 79, "L")]);
const fx = [{ ...trx(2, 79, "L"), origFreq: 79, newFreq: 84, trxLabel: "TRX-002" }];
const mml = L.generateMmlForBcf(locked, fx, { includePrePost: false });
assert(/ZERM:BTS=1,TRX=2:FREQ=84;/.test(mml) && !/:U;/.test(mml), mml);

// an ARFCN outside the original band is skipped, not written as MML
const bad = L.generateMmlForBcf(dual, [{ ...trx(3, 600), origFreq: 600, newFreq: 80, trxLabel: "TRX-003" }], { includePrePost: false });
assert(!/ZERM/.test(bad) && /DILEWATI/.test(bad), bad);

// regression: unlocked TRX still gets the full lock / change / unlock sequence
const ok = L.generateMmlForBcf(dual, [{ ...trx(4, 601), origFreq: 601, newFreq: 610, trxLabel: "TRX-004" }], { includePrePost: false });
assert(/ZEQS:BTS=1:L;[\s\S]*ZERM[\s\S]*ZERS:BTS=1,TRX=4:U;\nZEQS:BTS=1:U;/.test(ok), ok);
console.log("all tests passed");

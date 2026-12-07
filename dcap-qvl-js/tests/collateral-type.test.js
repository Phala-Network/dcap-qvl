const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { verify } = require('../src');

const SAMPLE = path.join(__dirname, '..', '..', 'sample');
const QUOTE = fs.readFileSync(path.join(SAMPLE, 'tdx_quote'));
const COLLATERAL = JSON.parse(
    fs.readFileSync(path.join(SAMPLE, 'tdx_quote_collateral.json'), 'utf8')
);
const NOW_SECS = 1751000000; // 2025-06-27T03:06:40Z

// `Buffer.from({type: 'Buffer', data})` yields `data`, so this object carries
// the signed bytes while its other fields hold a forged policy.
function smuggle(signedJson, forge) {
    const forged = forge(JSON.parse(signedJson));
    return { ...forged, type: 'Buffer', data: [...Buffer.from(signedJson, 'utf-8')] };
}

test('collateral JSON smuggled in a Buffer-like object is rejected', () => {
    const tcbInfo = smuggle(COLLATERAL.tcb_info, (t) => {
        for (const level of t.tcbLevels) {
            level.tcbStatus = 'UpToDate';
            level.advisoryIDs = [];
        }
        return t;
    });
    const qeIdentity = smuggle(COLLATERAL.qe_identity, (q) => ({ ...q, mrsigner: 'AA'.repeat(32) }));

    for (const [field, value] of [['tcb_info', tcbInfo], ['qe_identity', qeIdentity]]) {
        const forged = JSON.parse(JSON.stringify({ ...COLLATERAL, [field]: value }));
        assert.throws(() => verify(QUOTE, forged, NOW_SECS), new RegExp(`${field} must be a string`));
    }
});

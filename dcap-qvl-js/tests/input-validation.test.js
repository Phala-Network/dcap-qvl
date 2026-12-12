const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { verify } = require('../src');
const { TcbInfo } = require('../src/tcb_info');

const SAMPLE = path.join(__dirname, '..', '..', 'sample');
const QUOTE = fs.readFileSync(path.join(SAMPLE, 'sgx_quote'));
const COLLATERAL = JSON.parse(fs.readFileSync(path.join(SAMPLE, 'sgx_quote_collateral.json'), 'utf8'));
const NOW_SECS = Date.parse('2025-07-01T00:00:00Z') / 1000;

test('byte collateral fields must be strings or byte arrays', () => {
    for (const field of ['root_ca_crl', 'pck_crl', 'tcb_info_issuer_chain', 'tcb_info_signature']) {
        assert.throws(
            () => verify(QUOTE, { ...COLLATERAL, [field]: { length: 1e9 } }, NOW_SECS),
            new RegExp(`${field} must be a string or byte array`),
        );
    }
});

test('QE vendor ID must be Intel', () => {
    const quote = Buffer.from(QUOTE);
    quote[12] ^= 1;
    assert.throws(() => verify(quote, COLLATERAL, NOW_SECS), /Unknown QE vendor ID/);
});

test('QE auth data must be 32 bytes', () => {
    // SGX v3: header (48) + report (384) + auth data size (4) + signature,
    // attestation key, QE report and its signature (576) precede qe_auth_data.
    const authSizeOff = 48 + 384;
    const qeAuthSizeOff = authSizeOff + 4 + 576;
    const extra = Buffer.alloc(8);
    const end = qeAuthSizeOff + 2 + QUOTE.readUInt16LE(qeAuthSizeOff);
    const quote = Buffer.concat([QUOTE.subarray(0, end), extra, QUOTE.subarray(end)]);
    quote.writeUInt16LE(QUOTE.readUInt16LE(qeAuthSizeOff) + extra.length, qeAuthSizeOff);
    quote.writeUInt32LE(QUOTE.readUInt32LE(authSizeOff) + extra.length, authSizeOff);

    assert.ok(verify(QUOTE, COLLATERAL, NOW_SECS));
    assert.throws(() => verify(quote, COLLATERAL, NOW_SECS), /Invalid QE auth data length/);
});

test('TCB levels are ordered highest first', () => {
    const level = (sgx, pcesvn, tdx = []) => ({
        tcb: {
            sgxtcbcomponents: sgx.map(svn => ({ svn })),
            tdxtcbcomponents: tdx.map(svn => ({ svn })),
            pcesvn,
        },
        tcbStatus: 'UpToDate',
    });
    const info = TcbInfo.fromJSON({
        id: 'TDX',
        version: 3,
        tcbLevels: [level([3], 10, [1]), level([5], 9), level([5], 12), level([3], 10, [2])],
    });
    info.canonicalizeTcbLevels();
    assert.deepEqual(
        info.tcbLevels.map(l => [l.tcb.sgxtcbcomponents[0].svn, l.tcb.pcesvn, l.tcb.tdxtcbcomponents[0]?.svn]),
        [[5, 12, undefined], [5, 9, undefined], [3, 10, 2], [3, 10, 1]],
    );
});

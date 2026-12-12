const test = require('node:test');
const assert = require('node:assert/strict');

const utils = require('../src/utils');

test('rejects a chain with too many intermediates', () => {
    assert.throws(
        () => utils.verifyCertificateChain(Buffer.alloc(0), Array(5).fill(Buffer.alloc(0)), 0, [], Buffer.alloc(0)),
        /Too many intermediate certificates: 5/,
    );
});

test('PEM extraction is linear in the number of blocks', () => {
    const block = '-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n';
    const start = Date.now();
    assert.equal(utils.extractCerts(Buffer.from(block.repeat(40000))).length, 40000);
    assert.ok(Date.now() - start < 1000);
});

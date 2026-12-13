// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
// FIPS build verification: run with KNISHIO_KCORE_TEST_FIPS=1 and KNISHIO_KCORE_ADDON=<kcore-fips.node>.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import kcore from '@wishknish/knishio-kcore'

const utf8 = (s) => new TextEncoder().encode(s)

test('FIPS build reports mode 1 and approved indicators across all operations', (t) => {
  if (process.env.KNISHIO_KCORE_TEST_FIPS !== '1') {
    t.skip('set KNISHIO_KCORE_TEST_FIPS=1 with KNISHIO_KCORE_ADDON pointing at a libkcore-fips addon')
    return
  }
  assert.equal(kcore.backend, 'napi')
  assert.equal(kcore.abiVersion(), 1)
  assert.equal(kcore.fipsMode(), 1)
  assert.match(kcore.moduleInfo(), /OpenSSL FIPS Provider/)

  const key = kcore.random(32)
  assert.equal(kcore.lastIndicator(), 1)
  kcore.shake256(utf8('fips-check'), 32)
  assert.equal(kcore.lastIndicator(), 1)

  const aesBox = kcore.aes256gcm.seal(key, utf8('secret-at-rest'), utf8('aad'))
  assert.equal(kcore.lastIndicator(), 1)
  const aesOpen = kcore.aes256gcm.open(key, aesBox, utf8('aad'))
  assert.equal(kcore.lastIndicator(), 1)
  assert.deepEqual(aesOpen, utf8('secret-at-rest'))

  for (const ns of [kcore.mlkem1024, kcore.mlkem768]) {
    const kp = ns.generate()
    assert.equal(kcore.lastIndicator(), 1)
    const sealed = ns.seal(kp.publicKey, utf8('pq-payload'), utf8('ctx'))
    assert.equal(kcore.lastIndicator(), 1)
    const opened = ns.open(kp.secretKey, sealed, utf8('ctx'))
    assert.equal(kcore.lastIndicator(), 1)
    assert.deepEqual(opened, utf8('pq-payload'))
  }

  const dsa = kcore.mldsa87.generate()
  assert.equal(kcore.lastIndicator(), 1)
  const sig = kcore.mldsa87.sign(dsa.secretKey, utf8('record'), utf8('doc-v1'))
  assert.equal(kcore.lastIndicator(), 1)
  assert.equal(kcore.mldsa87.verify(dsa.publicKey, utf8('record'), sig, utf8('doc-v1')), true)
  assert.equal(kcore.lastIndicator(), 1)
})

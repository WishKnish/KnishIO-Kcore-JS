// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
// Quick start: seal a message to an ML-KEM-1024 public key and open it, then sign it with ML-DSA-87
// and verify the signature. Prints "ok".
import { mlkem1024, mldsa87 } from '@wishknish/knishio-kcore'

const message = new TextEncoder().encode('hello, post-quantum world')

// Encryption: the recipient publishes publicKey and keeps secretKey.
const recipient = mlkem1024.generate()
const sealed = mlkem1024.seal(recipient.publicKey, message)
const opened = mlkem1024.open(recipient.secretKey, sealed)
if (Buffer.compare(opened, message) !== 0) throw new Error('open returned other bytes')

// Signatures: the signer publishes publicKey and keeps secretKey.
const signer = mldsa87.generate()
const signature = mldsa87.sign(signer.secretKey, message)
if (!mldsa87.verify(signer.publicKey, message, signature)) throw new Error('signature did not verify')

console.log('ok')

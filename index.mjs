// ESM entry: the CommonJS loader (index.cjs) does the work; native addons load through require.
import { createRequire } from 'node:module'

const kcore = createRequire(import.meta.url)('./index.cjs')

export const {
  backend,
  libraryPath,
  kcoreVersion,
  abiVersion,
  fipsMode,
  lastIndicator,
  moduleInfo,
  random,
  shake256,
  mlkem1024,
  mlkem768,
  mldsa87,
  aes256gcm,
  advanced
} = kcore
export default kcore

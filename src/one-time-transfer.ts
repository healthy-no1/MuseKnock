import type { TransferGrant } from './one-time-grant.ts'

export const transferPath = '/v1/setup/one-time-sdk'
export type GrantTransaction = {
  get<T>(key: string): Promise<T | undefined>
  put(key: string, value: unknown): Promise<unknown>
}
export type GrantStorage = { transaction<T>(callback: (transaction: GrantTransaction) => Promise<T>): Promise<T> }

export async function sealOnce(
  storage: GrantStorage, grant: TransferGrant | null, sdkToken: string | undefined,
  id: string, publicKey: string, now = () => Date.now(),
): Promise<{ ciphertext: string } | null> {
  if (!grant || grant.id !== id || now() >= grant.expiresAt ||
      !sdkToken || !/^mgst_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(sdkToken)) return null
  let bytes: Uint8Array<ArrayBuffer>
  try {
    if (publicKey.length > 1024) return null
    bytes = Uint8Array.from(atob(publicKey), character => character.charCodeAt(0))
  } catch { return null }
  const digest = await crypto.subtle.digest('SHA-256', bytes)
  const fingerprint = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('')
  if (fingerprint !== grant.fingerprint) return null
  let ciphertext: string
  try {
    const key = await crypto.subtle.importKey('spki', bytes, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt'])
    const sealed = await crypto.subtle.encrypt({ name: 'RSA-OAEP', label: new TextEncoder().encode(grant.id) }, key, new TextEncoder().encode(sdkToken))
    ciphertext = btoa(String.fromCharCode(...new Uint8Array(sealed)))
  } catch { return null }
  // Persist consumption before returning. A lost response still consumes the grant.
  return storage.transaction(async transaction => {
    const key = 'one-time-sdk:' + grant.id
    if (now() >= grant.expiresAt || await transaction.get(key)) return null
    await transaction.put(key, true)
    return { ciphertext }
  })
}

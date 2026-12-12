import type { Handler } from 'hono'
import { z } from 'zod'

export function transferHandler(
  enabled: boolean,
  take: (id: string, publicKey: string) => Promise<{ ciphertext: string } | null>,
): Handler {
  return async c => {
    c.header('Cache-Control', 'no-store')
    c.header('Referrer-Policy', 'no-referrer')
    if (!enabled) return c.body(null, 404)
    if (c.req.header('Origin') || c.req.header('Content-Type') !== 'application/json') return c.body(null, 403)
    const input = z.object({ id: z.uuid(), publicKey: z.string().max(1024) }).strict()
      .safeParse(await c.req.json().catch(() => null))
    if (!input.success) return c.body(null, 400)
    const sealed = await take(input.data.id, input.data.publicKey)
    return sealed ? c.json(sealed) : c.body(null, 410)
  }
}

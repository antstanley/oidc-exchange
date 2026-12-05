import path from 'path'
import type { Handle } from '@sveltejs/kit/hooks'
import { OidcExchange } from '@oidc-exchange/node'
import { BodyTooLargeError, payloadTooLargeResponse, readBoundedRequestBody } from './body-limit'

const configString = process.env.OIDC_EXCHANGE_CONFIG_STRING
const oidc = new OidcExchange({
  ...(configString ? { configString } : { config: path.resolve(process.cwd(), '..', 'config.toml') }),
  // Must match the path checked below.
  basePath: '/auth',
})

const SAFE_METHODS = ['GET', 'HEAD', 'OPTIONS']

export const handle: Handle = async ({ event, resolve }) => {
  const request = event.request

  if (!event.url.pathname.startsWith('/auth/')) {
    // vite.config.ts turns off SvelteKit's cross-site check for every path, so check here instead.
    // This is stricter than SvelteKit: it refuses every request that can change data unless its
    // Origin is this site, so JSON from a webhook or a mobile app is refused too. Let the paths
    // that such clients call through before this check.
    if (!SAFE_METHODS.includes(request.method) && request.headers.get('origin') !== event.url.origin) {
      return new Response('Cross-site requests are forbidden', { status: 403 })
    }
    return resolve(event)
  }

  const targetStart = request.url.indexOf('/', request.url.indexOf('://') + 3)
  const rawTarget = targetStart < 0 ? '/' : request.url.slice(targetStart)
  const queryIndex = rawTarget.indexOf('?')
  const rawPath = rawTarget.slice(0, queryIndex < 0 ? undefined : queryIndex)
  const query = queryIndex < 0 ? undefined : rawTarget.slice(queryIndex + 1)

  const headers: { name: string; value: string }[] = []
  request.headers.forEach((value, name) => {
    headers.push({ name, value })
  })

  let body: Buffer | undefined
  try {
    body = await readBoundedRequestBody(request, oidc.limits().maxBodyBytes)
  } catch (error) {
    if (error instanceof BodyTooLargeError) return payloadTooLargeResponse()
    throw error
  }

  const response = await oidc.handleRequest({
    method: request.method,
    rawPath: Buffer.from(rawPath),
    query: query === undefined ? undefined : Buffer.from(query),
    headers,
    body,
    pathIsRaw: true,
    // The address that connected, for the per-address rate limits. Leave adapter-node's
    // ADDRESS_HEADER unset, so this is the socket's address: list your proxies in
    // `server.trusted_proxies` instead, and the service reads X-Forwarded-For itself.
    peerAddress: event.getClientAddress(),
  })

  const responseHeaders = new Headers()
  for (const { name, value } of response.headers) {
    responseHeaders.append(name, value)
  }

  // `Response` refuses any body, even an empty one, with a status such as 204.
  const responseBody = response.body.length > 0 ? new Uint8Array(response.body) : null
  return new Response(responseBody, {
    status: response.status,
    headers: responseHeaders,
  })
}

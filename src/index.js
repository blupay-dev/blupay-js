import { createHmac, timingSafeEqual } from 'node:crypto';

const API = 'https://blupay.me/api';
const MAX_RESPONSE = 4 * 1024 * 1024;
const WEBHOOK_WINDOW = 300_000;

export class BluPayError extends Error {
  constructor(message, { status, requestId, cause } = {}) {
    super(message, { cause });
    this.name = 'BluPayError';
    this.status = status;
    this.requestId = requestId;
  }
}

function header(value) {
  if (typeof value !== 'string' || !/^[\x21-\x7e]{1,255}$/.test(value)) {
    throw new TypeError('Expected a non-empty ASCII header value');
  }
  return value;
}

function baseURL(value) {
  const url = new URL(value);
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if ((url.protocol !== 'https:' && !(loopback && url.protocol === 'http:')) ||
      url.username || url.password || url.search || url.hash) {
    throw new TypeError('API base URL must use HTTPS (HTTP is allowed on loopback)');
  }
  return url.href.replace(/\/+$/, '');
}

async function responseText(response) {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_RESPONSE) {
        await reader.cancel();
        throw new BluPayError('BluPay response exceeds the size limit', { status: response.status });
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, size).toString('utf8');
}

export class BluPay {
  #key;
  #base;
  #timeout;

  constructor({ apiKey, baseUrl = API, timeoutMs = 10_000 }) {
    this.#key = header(apiKey);
    this.#base = baseURL(baseUrl);
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000) {
      throw new RangeError('Timeout must be between 1 and 120000 ms');
    }
    this.#timeout = timeoutMs;
  }

  createInvoice(invoice, idempotencyKey) {
    if (typeof invoice?.currencyAmount !== 'string') throw new TypeError('currencyAmount must be a decimal string');
    return this.#request('POST', '/v1/invoices/', invoice, header(idempotencyKey));
  }

  getInvoice(link) { return this.#request('GET', invoicePath(link)); }
  getReceipt(link) { return this.#request('GET', invoicePath(link) + 'received/'); }
  getCheckout(link) { return this.#request('GET', invoicePath(link) + 'checkout/'); }
  selectCurrency(link, currencyNetworkId) {
    if (!Number.isInteger(currencyNetworkId) || currencyNetworkId < 1 || currencyNetworkId > 2_147_483_647) {
      throw new RangeError('Invalid currencyNetworkId');
    }
    return this.#request('POST', invoicePath(link) + 'checkout/select-currency/', { currencyNetworkId });
  }

  async #request(method, path, body, key) {
    const headers = { Accept: 'application/json', 'X-API-Key': this.#key };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (key) headers['Idempotency-Key'] = key;
    let response, raw;
    try {
      response = await fetch(this.#base + path, {
        method, headers, redirect: 'manual', signal: AbortSignal.timeout(this.#timeout),
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      raw = await responseText(response);
    } catch (cause) {
      if (cause instanceof BluPayError) throw cause;
      throw new BluPayError('BluPay request failed or timed out', { cause });
    }
    const metadata = { status: response.status, requestId: response.headers.get('x-request-id') ?? undefined };
    if (!response.ok) throw new BluPayError('BluPay returned HTTP ' + response.status, metadata);
    let result;
    try { result = JSON.parse(raw); }
    catch (cause) { throw new BluPayError('Invalid BluPay JSON response', { ...metadata, cause }); }
    if (result?.error !== false || result.number !== 0 || !Object.hasOwn(result, 'message')) {
      throw new BluPayError('Invalid BluPay response envelope', metadata);
    }
    return result.message;
  }
}

function invoicePath(link) {
  if (typeof link !== 'string' || !/^[A-Za-z0-9_-]{12}$/.test(link)) throw new TypeError('Invalid invoice link');
  return '/v1/invoices/' + link + '/';
}

/** Pass the exact request bytes and the three X-BluPay headers. Returns the authenticated event. */
export function verifyWebhook(rawBody, { timestamp, signature, eventId }, secret, now = Date.now()) {
  if (!(rawBody instanceof Uint8Array) || typeof secret !== 'string' || !secret ||
      typeof timestamp !== 'string' || !/^[0-9]{10,16}$/.test(timestamp) ||
      !Number.isSafeInteger(now) || Math.abs(now - Number(timestamp)) > WEBHOOK_WINDOW ||
      typeof signature !== 'string' || !/^[a-f0-9]{64}$/.test(signature) ||
      typeof eventId !== 'string' || !eventId || eventId.length > 255) {
    throw new BluPayError('Invalid or stale BluPay webhook');
  }
  const expected = createHmac('sha256', secret).update(timestamp).update(rawBody).digest();
  if (!timingSafeEqual(expected, Buffer.from(signature, 'hex'))) throw new BluPayError('Invalid BluPay webhook signature');
  let event;
  try { event = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(rawBody)); }
  catch { throw new BluPayError('Invalid BluPay webhook JSON'); }
  if (event?.event_id !== eventId || typeof event.event_type !== 'string') {
    throw new BluPayError('Invalid BluPay webhook event');
  }
  return event;
}

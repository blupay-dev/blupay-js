import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHmac } from 'node:crypto';
import { BluPay, BluPayError, verifyWebhook } from '../src/index.js';

const link = 'AbCd1234_-xy';
const root = '/api/v1/invoices/';
const amount = '0.01000001';

test('HTTP invoice lifecycle, replay, and selection reconciliation', async () => {
  const requests = [];
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    requests.push([req.method, req.url, req.headers, Buffer.concat(chunks).toString()]);
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('X-Request-Id', 'contract-test');
    if (req.url.endsWith('/checkout/select-currency/')) {
      res.writeHead(409);
      res.end(JSON.stringify({ error: true, number: 409, message: 'Refresh checkout.' }));
      return;
    }
    res.end(JSON.stringify({ error: false, number: 0, message: {
      link, paymentUrl: 'https://blupay.me/pay/' + link, currencyAmount: amount, status: 'Paid',
      receivedCurrencyAmount: '0.02', paymentInstructions: null,
    } }));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const client = new BluPay({ apiKey: 'sandbox-fixture', baseUrl: 'http://127.0.0.1:' + server.address().port + '/api' });
    const invoice = { currencyAmount: amount, currencySymbol: 'USD' };
    assert.equal((await client.createInvoice(invoice, 'persisted-key')).link, link);
    await client.createInvoice(invoice, 'persisted-key');
    assert.equal((await client.getInvoice(link)).status, 'Paid');
    await assert.rejects(client.selectCurrency(link, 3), { status: 409, requestId: 'contract-test' });
    assert.equal((await client.getCheckout(link)).paymentInstructions, null);
    assert.equal((await client.getReceipt(link)).receivedCurrencyAmount, '0.02');
    assert.deepEqual(requests.map(row => row.slice(0, 2)), [
      ['POST', root], ['POST', root], ['GET', root + link + '/'],
      ['POST', root + link + '/checkout/select-currency/'],
      ['GET', root + link + '/checkout/'], ['GET', root + link + '/received/'],
    ]);
    assert.ok(requests.every(row => row[2]['x-api-key'] === 'sandbox-fixture'));
    assert.equal(requests[0][2]['idempotency-key'], 'persisted-key');
    assert.equal(requests[1][3], requests[0][3]);
    assert.equal(requests[3][2]['idempotency-key'], undefined);
    assert.deepEqual(JSON.parse(requests[3][3]), { currencyNetworkId: 3 });
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
});

test('validates signed raw body, replay window, event ID and input', () => {
  const raw = Buffer.from('{"event_id":"evt_fixture","event_type":"invoice.paid","data":{"status":"Paid"}}');
  const timestamp = '1795770000000';
  const signature = createHmac('sha256', 'fixture').update(timestamp).update(raw).digest('hex');
  const h = { timestamp, signature, eventId: 'evt_fixture' };
  assert.equal(verifyWebhook(raw, h, 'fixture', +timestamp).data.status, 'Paid');
  assert.throws(() => verifyWebhook(Buffer.concat([raw, Buffer.from(' ')]), h, 'fixture', +timestamp), BluPayError);
  assert.throws(() => verifyWebhook(raw, h, 'fixture', +timestamp + 300001), BluPayError);
  assert.throws(() => verifyWebhook(raw, { ...h, eventId: 'evt_other' }, 'fixture', +timestamp), BluPayError);
  assert.throws(() => new BluPay({ apiKey: 'a\nb' }), TypeError);
  assert.throws(() => new BluPay({ apiKey: 'fixture', baseUrl: 'http://example.com' }), TypeError);
});

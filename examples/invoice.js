import { BluPay } from '../src/index.js';

const sdk = new BluPay({ apiKey: process.env.BLUPAY_API_KEY });
const [amount, currency, orderId, attemptKey] = process.argv.slice(2);
if (!amount || !currency || !orderId || !attemptKey) {
  throw new Error('Usage: node examples/invoice.js AMOUNT CURRENCY ORDER_ID SAVED_ATTEMPT_KEY');
}
const invoice = await sdk.createInvoice({ currencyAmount: amount, currencySymbol: currency, orderId }, attemptKey);
console.log(JSON.stringify({ link: invoice.link, paymentUrl: invoice.paymentUrl }));

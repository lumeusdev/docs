// Credits the deposits of many customers who all pay to one Stellar account. Each customer has
// a number of their own, sent as a muxed address or as an ID memo.
//
// Node 24+, no dependencies. Save it next to verify-webhook.mjs. https://docs.lumeus.dev/guides/webhooks/credit-deposits
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { verifyWebhook } from './verify-webhook.mjs';

const { ACCOUNT, TOKENS, API_URL, LUMEUS_API_KEY, SUBSCRIPTION_ID, NETWORK = 'testnet', PORT = '3000', CHECK_SECONDS = '600' } = process.env;
const tokens = TOKENS.split(','); // such as native,USDC:G...: always with the issuer
const secrets = [process.env.WEBHOOK_SECRET, process.env.WEBHOOK_NEXT_SECRET].filter(Boolean);

const db = new DatabaseSync('deposits.db');
db.exec(`PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS customer (id TEXT PRIMARY KEY);
  CREATE TABLE IF NOT EXISTS event (
    network TEXT, id TEXT, result TEXT, customer TEXT, token TEXT, amount_raw TEXT, tx_hash TEXT, body TEXT,
    PRIMARY KEY (network, id));
  CREATE TABLE IF NOT EXISTS checkpoint (one INTEGER PRIMARY KEY CHECK (one = 1), ledger INTEGER)`);
for (const id of (process.env.CUSTOMERS ?? '').split(',').filter(Boolean)) db.prepare('INSERT OR IGNORE INTO customer VALUES (?)').run(id);

/** What to do with an event: 'credit', 'ignore', or the reason why a person has to look at it. */
function decide(e) {
  if (e.kind !== 'token_transfer') return 'ignore';
  if (e.type === 'clawback' && e.from === ACCOUNT) return 'clawback'; // the issuer took money back
  if (!['transfer', 'mint'].includes(e.type) || e.to !== ACCOUNT) return 'ignore'; // a payout or a fee
  if (!tokens.includes(e.asset)) return 'wrong_token'; // anyone can issue a token called USDC
  if (e.from === ACCOUNT) return 'from_own_account';
  // Not e.memo: every event of a transaction carries it, trades too.
  if (!e.to_muxed_id) return e.to_muxed_text ? 'text_memo' : 'no_reference';
  return db.prepare('SELECT 1 FROM customer WHERE id = ?').get(e.to_muxed_id) ? 'credit' : 'unknown_customer';
}

/** Stores an event once, whichever way it came. The credit is the stored row, so both happen or neither. */
function record(e, source) {
  const result = decide(e);
  if (result === 'ignore') return;
  const network = e.network === 'pubnet' ? 'mainnet' : e.network;
  if (network !== NETWORK) throw new Error('an event of another network');
  const { changes } = db.prepare('INSERT OR IGNORE INTO event VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
    .run(network, e.id, result, e.to_muxed_id ?? null, e.asset ?? e.contract_address, e.amount_raw, e.tx_hash, JSON.stringify(e));
  if (changes) console.log(`${result} ${e.amount} ${e.asset ?? e.contract_address} customer ${e.to_muxed_id ?? '-'} ${e.id} (${source})`);
}

/** Reads the ledgers since the last check from the History API and stores what no webhook brought. */
async function check() {
  const saved = db.prepare('SELECT ledger FROM checkpoint').get()?.ledger ?? Number(process.env.START_LEDGER) - 1;
  let path = `/v1/history/accounts/${ACCOUNT}?order=asc&limit=200&since_ledger=${saved + 1}`;
  while (path) {
    const response = await fetch(new URL(path, API_URL), { headers: { Authorization: `Bearer ${LUMEUS_API_KEY}` }, signal: AbortSignal.timeout(60_000) });
    if (!response.ok) throw new Error(`History API: ${response.status}`); // the next check begins at the same ledger
    const page = await response.json();
    for (const e of page._embedded.records) record(e, 'history');
    if (page.range_complete) db.prepare('INSERT OR REPLACE INTO checkpoint VALUES (1, ?)').run(page.scanned_through_ledger);
    path = page.range_complete ? null : page._links.next.href;
  }
}
async function checkAgain() {
  await check().catch(error => console.error('check failed:', error.message));
  setTimeout(checkAgain, CHECK_SECONDS * 1000);
}

createServer((req, res) => {
  const chunks = [];
  req.on('data', c => chunks.push(c)).on('end', () => {
    const rawBody = Buffer.concat(chunks);
    let context;
    try {
      ({ context } = verifyWebhook({ rawBody, headers: req.headers, secrets }));
      if (context.network !== NETWORK || context.subscription_id !== SUBSCRIPTION_ID) throw new Error('another_endpoint');
    } catch (error) {
      console.warn('rejected:', error.message);
      return res.writeHead(400).end();
    }
    try {
      if (context.lane !== 'test') record(JSON.parse(rawBody), 'webhook');
      res.writeHead(204).end(); // only now: the event is stored
    } catch (error) {
      console.error('not stored:', error.message);
      res.writeHead(500).end(); // Lumeus sends it again
    }
  });
}).listen(Number(PORT), () => { console.log(`listening on :${PORT}`); checkAgain(); });

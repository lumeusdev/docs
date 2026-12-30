// Checks signed reports and corrections of the Lumeus RWA API without a network.
// Node 18+, no packages.
//
//   curl -fsS https://api.lumeus.dev/v1/rwa/methods > keys.json        # once; keep it
//   node verify-report.mjs keys.json report.json [report.csv]
//   node verify-report.mjs --corrections keys.json corrections.json   # a page of GET /v1/rwa/corrections
//
// What the file must be is yours to say. The program never guesses it from the file, and it
// fails when there was nothing to check.
// Every error is an Error whose message is a short code, for example wrong_signature.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export const REPORT = 'application/vnd.lumeus.rwa.report.v1+json';
export const CORRECTION = 'application/vnd.lumeus.rwa.correction.v1+json';

const fail = code => { throw new Error(code); };
const sha256 = data => createHash('sha256').update(data).digest('hex');

// The public key for a key ID, from the "keys" of GET /v1/rwa/methods.
function publicKey(keys, keyID) {
  const key = keys.find(k => k.key_id === keyID) ?? fail('unknown_key');
  if (key.algorithm !== 'Ed25519') fail('unknown_algorithm');
  if (key.status !== 'current' && key.status !== 'retired') fail('revoked_key');
  const raw = Buffer.from(key.public_key, 'base64');
  if (raw.length !== 32 || keyID !== `ed25519-${sha256(raw).slice(0, 16)}`) fail('wrong_key_id');
  return createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') } });
}

// Signed is: DSSEv1, length of the type, type, length of the statement, statement.
// The statement must be the bytes as they were received, never decoded and written again.
export function verifyStatement({ statement, payloadType, keyID, signature }, keys, expectedType) {
  if (payloadType !== expectedType) fail('wrong_payload_type');
  const message = Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(payloadType)} ${payloadType} ${statement.length} `), statement]);
  if (!verify(null, message, publicKey(keys, keyID), Buffer.from(signature, 'base64'))) fail('wrong_signature');
  return JSON.parse(statement);
}

// A report file: one row per line, then the statement, then the signature.
export function verifyReport(json, keys, csv) {
  // latin1 keeps every byte as one character, so what is hashed is what was received.
  const lines = json.toString('latin1').split('\n');
  if (lines.at(-1) === '') lines.pop();
  const [close, statementLine, signatureLine] = lines.slice(-3);
  if (lines.length < 4 || lines[0] !== '{"rows":[' || close !== '],' || !statementLine.startsWith('"statement":') || !statementLine.endsWith(',')
    || !signatureLine.startsWith('"signature":') || !signatureLine.endsWith('}')) fail('not_a_report_file');
  const signed = JSON.parse(signatureLine.slice('"signature":'.length, -1)) ?? fail('not_signed'); // exports have no signature
  const statement = verifyStatement({ statement: Buffer.from(statementLine.slice('"statement":'.length, -1), 'latin1'), payloadType: signed.payload_type, keyID: signed.key_id, signature: signed.signature }, keys, REPORT);
  const rows = lines.slice(1, -3);
  const hash = createHash('sha256');
  rows.forEach((row, i) => {
    const last = i === rows.length - 1;
    if (!last && !row.endsWith(',')) fail('not_a_report_file');
    hash.update(last ? row : row.slice(0, -1), 'latin1').update('\n');
  });
  if (rows.length !== statement.rows || hash.digest('hex') !== statement.rows_sha256) fail('rows_do_not_match');
  if (csv !== undefined && sha256(csv) !== statement.csv_sha256) fail('csv_does_not_match');
  return statement;
}

// A record of GET /v1/rwa/corrections. Use what it returns: the fields around the
// statement are not signed.
export function verifyCorrection(record, keys) {
  return verifyStatement({ statement: Buffer.from(record.statement), payloadType: record.payload_type, keyID: record.key_id, signature: record.signature }, keys, CORRECTION);
}

// A page of GET /v1/rwa/corrections with at least one record. Returns the signed statements.
export function verifyCorrections(json, keys) {
  let records;
  try { records = JSON.parse(json)._embedded.records; } catch { /* no JSON, or something else */ }
  if (!Array.isArray(records)) fail('not_a_corrections_file');
  if (!records.length) fail('nothing_to_check');
  return records.map(record => verifyCorrection(record, keys));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const corrections = process.argv[2] === '--corrections';
    const names = process.argv.slice(corrections ? 3 : 2);
    if (names.length < 2 || names.length > (corrections ? 2 : 3) || names.some(n => n.startsWith('--')))
      fail('usage: node verify-report.mjs keys.json report.json [report.csv] | --corrections keys.json corrections.json');
    const [keysFile, file, csvFile] = names;
    const { keys } = JSON.parse(readFileSync(keysFile, 'utf8'));
    const data = readFileSync(file);
    if (corrections) {
      const checked = verifyCorrections(data, keys);
      for (const s of checked) console.log(`valid correction: ${s.reason}`);
      console.log(`${checked.length} corrections checked`);
    } else {
      const s = verifyReport(data, keys, csvFile && readFileSync(csvFile));
      console.log(`valid report: ${s.asset.id}, ledger ${s.ledger}, ${s.rows} rows, data version ${s.data_version}`);
    }
  } catch (error) {
    console.error(`not valid: ${error.message}`);
    process.exitCode = 1;
  }
}

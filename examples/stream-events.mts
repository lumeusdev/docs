// Follows Stellar live and misses nothing. Node 22.18+, no packages.
//
//   LUMEUS_API_KEY=lum_test_... node stream-events.mts "asset=native&event_type=transfer"
//
// Stop it, cut the network, start it again: it goes on after the last event it handled,
// up to 7 days back. The filters are the query parameters of GET /v1/stream.
import { readFile, rename, writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';

type Event = { id: string; type: string; ledger: number; from?: string; to?: string; asset?: string; amount?: string };
export type Frame = { cursor: string; event?: Event; ledger?: number }; // an event, or the end of a ledger
class Refused extends Error {}

export async function* follow(url: string, apiKey: string, query: string, cursor = ''): AsyncGenerator<Frame> {
  for (let wait = 1; ; wait = Math.min(wait * 2, 30)) {
    let atLeast = 0; // seconds that the server asks for
    const connection = new AbortController();
    const silence = setTimeout(() => connection.abort(), 45_000); // Lumeus sends something every 15 s
    try {
      const target = new URL(`${url}?${query}`);
      if (cursor) target.searchParams.set('cursor', cursor);
      const response = await fetch(target, { headers: { Authorization: `Bearer ${apiKey}` }, signal: connection.signal });
      if (!response.ok || !response.body) {
        if (response.status < 500 && response.status !== 429) throw new Refused(await response.text());
        atLeast = Number(response.headers.get('Retry-After')) || 0;
      } else {
        let text = '';
        for await (const chunk of response.body.pipeThrough(new TextDecoderStream())) {
          silence.refresh();
          text += chunk;
          for (let end = text.indexOf('\n\n'); end >= 0; end = text.indexOf('\n\n')) { // only whole frames
            const data = text.slice(0, end).split('\n').find((line) => line.startsWith('data: '));
            text = text.slice(end + 2);
            const frame = data && JSON.parse(data.slice(6));
            if (frame?.code === 'stream_replaced') throw new Refused(frame.message); // a newer client has our place
            if (!frame || frame.code) continue; // a sign of life, or a goodbye: connect again
            yield frame;
            cursor = frame.cursor;
            wait = 1;
          }
        }
      }
    } catch (error) {
      if (error instanceof Refused) throw error; // also a wrong key or filter, no credits, a cursor over 7 days old
    } finally {
      clearTimeout(silence);
      connection.abort();
    }
    await new Promise((resolve) => setTimeout(resolve, 1000 * Math.max(atLeast, wait * (0.5 + Math.random() / 2))));
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const url = process.env.LUMEUS_STREAM_URL ?? 'https://api-testnet.lumeus.dev/v1/stream';
  const file = process.env.CURSOR_FILE ?? 'stream-cursor.txt';
  const saved = await readFile(file, 'utf8').catch(() => '');
  for await (const { event, cursor } of follow(url, process.env.LUMEUS_API_KEY ?? '', process.argv[2] ?? 'asset=native', saved)) {
    if (event) console.log(event.id, event.type, event.amount ?? '', event.asset ?? '', event.from ?? '', '->', event.to ?? '');
    // Save the cursor after your work. In one database transaction with it, every event counts exactly once.
    await writeFile(`${file}.new`, cursor);
    await rename(`${file}.new`, file);
  }
}

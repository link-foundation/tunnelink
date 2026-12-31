// Compare the case study with the pinned README, without contacting providers.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const read = (name) => readFileSync(`dev/log/issues/7/pulls/8/${name}`, 'utf8');
const audit = read('audit.md');
const labels = new Set(
  [...audit.matchAll(/^\| ([a-z, ]+) \| /gm)].flatMap((m) => m[1].split(', '))
);
function inventory(name, width) {
  const rows = read(name)
    .trimEnd()
    .split(/\r?\n/)
    .slice(1)
    .map((line) => line.split('\t'));
  for (const row of rows) {
    assert.equal(row.length, width);
    assert.ok(row.every((field) => field.trim()));
    const overlap = row.at(-2).split(' ');
    for (const label of overlap) {
      assert.ok(labels.has(label), `Missing audit evidence key ${label}`);
    }
    assert.ok(!overlap.includes('none') || overlap.length === 1);
  }
  return rows;
}
const entries = inventory('competitors.tsv', 5);
assert.equal(entries.length, 157);
assert.equal(new Set(entries.map((row) => row[0])).size, entries.length);
const topics = inventory('topics.tsv', 4);
assert.equal(topics.length, 82);
for (const [topic, count] of [
  ['reverse-proxy', 40],
  ['vpn', 40],
  ['additional', 2],
]) {
  const names = topics.filter((row) => row[0] === topic).map((row) => row[1]);
  assert.equal(new Set(names).size, count);
}
if (process.argv[2]) {
  const source = readFileSync(process.argv[2]);
  const hash = createHash('sha1')
    .update(`blob ${source.length}\0`)
    .update(source)
    .digest('hex');
  assert.equal(hash, '8593731046f1bac18cb0a82dcf1846256271126a');
  const products = [];
  for (const [i, line] of source.toString().split('\n').entries()) {
    if (i < 40 || i >= 205 || !line.startsWith('* [')) {
      continue;
    }
    const category =
      i < 115 ? 'open source' : i < 157 ? 'commercial' : 'overlay or advanced';
    products.push([String(i + 1), category, line.slice(3, line.indexOf(']'))]);
  }
  assert.deepEqual(
    entries.map((row) => row.slice(0, 3)),
    products
  );
  console.log(
    'Matched all product names, categories and line numbers in the pinned catalog'
  );
}
console.log(
  'Checked evidence keys and coverage for 157 catalog entries and 82 supplementary rows'
);

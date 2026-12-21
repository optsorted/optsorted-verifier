import { crc32, inflateRawSync } from 'node:zlib';

/** The most uncompressed bytes readZip inflates in all (1 GiB): a zip bomb fails before inflating. */
export const MAX_UNCOMPRESSED = 2 ** 30;

/**
 * Reads the ZIP files the platform writes (an evidence bundle, SPEC.md): stored or deflated
 * entries, no ZIP64, no encryption, one disk. Every entry's CRC32 and size are checked. Not a
 * general ZIP reader, and it never writes an entry to disk (entry names are only map keys).
 * Throws an Error naming the entry (or `zip`) on anything else.
 * ponytail: the whole archive in memory, capped at `maxBytes` uncompressed; fine for an offline
 * check of one bundle (a JSON file past ~512 MB cannot be parsed anyway).
 */
export function readZip(zip: Buffer, maxBytes = MAX_UNCOMPRESSED): Map<string, Buffer> {
  const EOCD = 0x06054b50;
  let end = -1;
  for (let i = zip.length - 22; i >= Math.max(0, zip.length - 22 - 0xffff); i--) {
    if (zip.readUInt32LE(i) === EOCD) {
      end = i;
      break;
    }
  }
  if (end < 0) throw new Error('zip (no end of central directory)');
  const count = zip.readUInt16LE(end + 10);
  let p = zip.readUInt32LE(end + 16);
  const files = new Map<string, Buffer>();
  let total = 0;
  for (let n = 0; n < count; n++) {
    if (p + 46 > zip.length || zip.readUInt32LE(p) !== 0x02014b50) {
      throw new Error('zip (central directory)');
    }
    const flags = zip.readUInt16LE(p + 8);
    const method = zip.readUInt16LE(p + 10);
    const crc = zip.readUInt32LE(p + 16);
    const csize = zip.readUInt32LE(p + 20);
    const size = zip.readUInt32LE(p + 24);
    const nameLen = zip.readUInt16LE(p + 28);
    const skip = nameLen + zip.readUInt16LE(p + 30) + zip.readUInt16LE(p + 32);
    const offset = zip.readUInt32LE(p + 42);
    const name = zip.subarray(p + 46, p + 46 + nameLen).toString('utf8');
    p += 46 + skip;
    if (files.has(name)) throw new Error(`${name} (duplicate)`);
    total += size;
    if (total > maxBytes) throw new Error('zip (too large)');
    if (flags & 0x1) throw new Error(`${name} (encrypted)`);
    if (offset + 30 > zip.length || zip.readUInt32LE(offset) !== 0x04034b50) {
      throw new Error(`${name} (local header)`);
    }
    const start = offset + 30 + zip.readUInt16LE(offset + 26) + zip.readUInt16LE(offset + 28);
    const raw = zip.subarray(start, start + csize);
    if (raw.length !== csize) throw new Error(`${name} (truncated)`);
    let data: Buffer;
    try {
      if (method === 0) data = Buffer.from(raw);
      // Bounded by the declared size, so a crafted entry cannot inflate without limit.
      else if (method === 8) data = inflateRawSync(raw, { maxOutputLength: Math.max(size, 1) });
      else throw new Error('method');
    } catch {
      throw new Error(`${name} (data)`);
    }
    if (data.length !== size || crc32(data) !== crc) throw new Error(`${name} (crc)`);
    files.set(name, data);
  }
  return files;
}

import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const MAX_FILE_BYTES = 1048576;
const MAX_DIMENSION = 1024;
const EXPECTED_SHA256 = '513af96b20175d629058f7232cc11a35359b2b4bb04bdc23cb550a9e4343d94a';
const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

interface Dimensions {
  format: 'png' | 'jpeg';
  width: number;
  height: number;
}

function parseImageHeader(buf: Buffer): Dimensions {
  if (buf.length >= 24 && PNG_MAGIC.every((byte, idx) => buf[idx] === byte)) {
    const chunkType = buf.subarray(12, 16).toString('ascii');
    if (chunkType !== 'IHDR') {
      throw new Error(`Invalid PNG header chunk: ${chunkType}`);
    }
    return {
      format: 'png',
      width: buf.readUInt32BE(16),
      height: buf.readUInt32BE(20),
    };
  }

  if (buf.length >= 4 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    let offset = 2;
    while (offset + 9 <= buf.length && buf[offset] === 0xff) {
      const marker = buf[offset + 1];
      if (marker === 0xff) {
        offset += 1;
      } else if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
        offset += 2;
      } else if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
        return {
          format: 'jpeg',
          height: buf.readUInt16BE(offset + 5),
          width: buf.readUInt16BE(offset + 7),
        };
      } else if (marker === 0xd9 || marker === 0xda) {
        break;
      } else {
        offset += 2 + buf.readUInt16BE(offset + 2);
      }
    }
  }

  throw new Error('Asset entry.png is neither a valid PNG nor a valid JPEG image.');
}

function main(): void {
  const here = dirname(fileURLToPath(import.meta.url));
  const sourcePath = join(here, 'entry.png');
  const outputDir = process.env.MAKEFUN_OUTPUT_DIR ?? '/output';
  const targetPath = join(outputDir, 'entry.png');

  const payload = readFileSync(sourcePath);
  if (payload.length === 0 || payload.length > MAX_FILE_BYTES) {
    throw new Error(`Image size ${payload.length} exceeds allowed 1..${MAX_FILE_BYTES} bytes.`);
  }

  const dims = parseImageHeader(payload);
  if (dims.width < 1 || dims.height < 1 || dims.width > MAX_DIMENSION || dims.height > MAX_DIMENSION) {
    throw new Error(`Image dimensions ${dims.width}x${dims.height} exceed ${MAX_DIMENSION}x${MAX_DIMENSION}.`);
  }

  const sourceDigest = createHash('sha256').update(payload).digest('hex');
  if (sourceDigest !== EXPECTED_SHA256) {
    throw new Error(`Unexpected entry.png SHA-256 ${sourceDigest}; expected ${EXPECTED_SHA256}.`);
  }

  mkdirSync(outputDir, { recursive: true });
  writeFileSync(targetPath, payload);

  const writtenDigest = createHash('sha256').update(readFileSync(targetPath)).digest('hex');
  if (writtenDigest !== EXPECTED_SHA256) {
    throw new Error(`Output verification failed: got ${writtenDigest}.`);
  }
}

main();

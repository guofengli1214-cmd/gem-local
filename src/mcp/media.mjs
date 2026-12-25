import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import zlib from 'node:zlib';
import { formatMissingToolHint } from '../platform-hints.mjs';

const execFileAsync = promisify(execFile);

export const MAX_IMAGE_BYTES = 10 * 1024 * 1024;
export const MAX_PDF_BYTES = 20 * 1024 * 1024;

const IMAGE_EXT_MIME = {
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.bmp': 'image/bmp',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

export function detectMediaType(filePath, headBuf = Buffer.alloc(0)) {
  const ext = path.extname(String(filePath || '')).toLowerCase();
  if (ext === '.pdf' || headBuf.subarray(0, 5).toString('latin1') === '%PDF-') {
    return { kind: 'pdf', mimeType: 'application/pdf' };
  }
  if (IMAGE_EXT_MIME[ext]) {
    return { kind: 'image', mimeType: IMAGE_EXT_MIME[ext] };
  }
  if (headBuf.length >= 8 && headBuf[0] === 0x89 && headBuf[1] === 0x50 && headBuf[2] === 0x4e && headBuf[3] === 0x47) {
    return { kind: 'image', mimeType: 'image/png' };
  }
  if (headBuf.length >= 3 && headBuf[0] === 0xff && headBuf[1] === 0xd8 && headBuf[2] === 0xff) {
    return { kind: 'image', mimeType: 'image/jpeg' };
  }
  if (headBuf.length >= 6 && (headBuf.subarray(0, 6).toString('ascii') === 'GIF87a' || headBuf.subarray(0, 6).toString('ascii') === 'GIF89a')) {
    return { kind: 'image', mimeType: 'image/gif' };
  }
  if (headBuf.length >= 12 && headBuf.subarray(0, 4).toString('ascii') === 'RIFF' && headBuf.subarray(8, 12).toString('ascii') === 'WEBP') {
    return { kind: 'image', mimeType: 'image/webp' };
  }
  return { kind: 'text', mimeType: 'text/plain' };
}

export async function readImageFile(targetReal, stat, mimeType) {
  if (stat.size > MAX_IMAGE_BYTES) {
    throw new Error(`image exceeds read limit (${stat.size} > ${MAX_IMAGE_BYTES} bytes)`);
  }
  const buf = await fs.readFile(targetReal);
  return {
    mimeType,
    bytes: buf.length,
    base64: buf.toString('base64'),
  };
}

function decodePdfLiteralString(raw) {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '\\' && i + 1 < raw.length) {
      const next = raw[i + 1];
      if (next === 'n') { out += '\n'; i += 1; }
      else if (next === 'r') { out += '\r'; i += 1; }
      else if (next === 't') { out += '\t'; i += 1; }
      else if (next === 'b') { out += '\b'; i += 1; }
      else if (next === 'f') { out += '\f'; i += 1; }
      else if (next === '(' || next === ')' || next === '\\') { out += next; i += 1; }
      else if (/[0-7]/.test(next)) {
        const oct = raw.slice(i + 1, i + 4).match(/^[0-7]{1,3}/)[0];
        out += String.fromCharCode(parseInt(oct, 8));
        i += oct.length;
      } else {
        out += next;
        i += 1;
      }
    } else {
      out += ch;
    }
  }
  return out;
}

function decodePdfHexString(hex) {
  const clean = hex.replace(/\s+/g, '');
  const padded = clean.length % 2 === 1 ? `${clean}0` : clean;
  if (!padded) return '';
  const buf = Buffer.from(padded, 'hex');
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    let s = '';
    for (let i = 2; i + 1 < buf.length; i += 2) {
      s += String.fromCharCode((buf[i] << 8) | buf[i + 1]);
    }
    return s;
  }
  return buf.toString('latin1');
}

function extractTextFromPdfContentStream(contentStr) {
  const chunks = [];
  const btBlocks = contentStr.match(/BT[\s\S]*?ET/g) || [];
  for (const block of btBlocks) {
    // Literal strings followed by Tj or '
    const litRe = /\((?:\\.|[^\\()])*\)\s*(?:Tj|'|")/g;
    let m;
    while ((m = litRe.exec(block)) !== null) {
      const inner = m[0].replace(/^\(/, '').replace(/\)\s*(?:Tj|'|")$/, '');
      chunks.push(decodePdfLiteralString(inner));
    }
    // Hex strings followed by Tj
    const hexRe = /<([0-9A-Fa-f\s]+)>\s*Tj/g;
    while ((m = hexRe.exec(block)) !== null) {
      chunks.push(decodePdfHexString(m[1]));
    }
    // Arrays followed by TJ
    const arrRe = /\[([\s\S]*?)\]\s*TJ/g;
    while ((m = arrRe.exec(block)) !== null) {
      const body = m[1];
      const tokRe = /\((?:\\.|[^\\()])*\)|<([0-9A-Fa-f\s]+)>/g;
      let t;
      const parts = [];
      while ((t = tokRe.exec(body)) !== null) {
        if (t[1] !== undefined) {
          parts.push(decodePdfHexString(t[1]));
        } else {
          parts.push(decodePdfLiteralString(t[0].slice(1, -1)));
        }
      }
      if (parts.length) chunks.push(parts.join(''));
    }
    chunks.push('\n');
  }
  return chunks.join(' ').replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
}

/**
 * Zero-dependency pure-JS PDF text extraction fallback.
 * Handles uncompressed and /FlateDecode streams with BT..ET Tj/TJ operators.
 */
export function extractPdfTextPureJs(pdfBuffer) {
  const raw = pdfBuffer.toString('latin1');
  const streamRe = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
  const parts = [];
  let m;
  while ((m = streamRe.exec(raw)) !== null) {
    const startIdx = m.index;
    const dictSlice = raw.slice(Math.max(0, startIdx - 512), startIdx);
    const streamBytes = Buffer.from(m[1], 'latin1');
    let decoded;
    if (/\/FlateDecode\b/.test(dictSlice)) {
      try {
        decoded = zlib.inflateSync(streamBytes).toString('latin1');
      } catch {
        continue;
      }
    } else {
      decoded = streamBytes.toString('latin1');
    }
    if (decoded.includes('BT') && decoded.includes('ET')) {
      const text = extractTextFromPdfContentStream(decoded);
      if (text) parts.push(text);
    }
  }
  return parts.join('\n\n').trim();
}

/**
 * Extracts text from a PDF file. Uses `pdftotext` when available, else pure-JS fallback.
 */
export async function extractPdfText(targetReal, stat, { forcePureJs = false } = {}) {
  if (stat.size > MAX_PDF_BYTES) {
    throw new Error(`pdf exceeds read limit (${stat.size} > ${MAX_PDF_BYTES} bytes)`);
  }

  let pdftotextMissing = false;
  if (!forcePureJs) {
    try {
      const { stdout } = await execFileAsync('pdftotext', ['-enc', 'UTF-8', targetReal, '-'], {
        timeout: 15_000,
        maxBuffer: 10 * 1024 * 1024,
      });
      return { text: stdout, extractor: 'pdftotext', hint: null };
    } catch (err) {
      if (err.code === 'ENOENT') pdftotextMissing = true;
      // Fallback to pure-JS extraction when pdftotext is missing or fails
    }
  } else {
    pdftotextMissing = true;
  }

  const buf = await fs.readFile(targetReal);
  const text = extractPdfTextPureJs(buf);
  return {
    text,
    extractor: 'pure-js',
    hint: pdftotextMissing ? formatMissingToolHint('pdftotext') : null,
  };
}

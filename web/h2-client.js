// HTTP/2 client (RFC 9113 + RFC 7541) for one TLS connection.
// Many requests share a single tunnel and a single handshake.

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

const PREFACE = textEncoder.encode("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

const FRAME_DATA = 0;
const FRAME_HEADERS = 1;
const FRAME_RST = 3;
const FRAME_SETTINGS = 4;
const FRAME_PING = 6;
const FRAME_GOAWAY = 7;
const FRAME_WINDOW = 8;
const FRAME_CONTINUATION = 9;

const FLAG_ACK = 0x1;
const FLAG_END_STREAM = 0x1;
const FLAG_END_HEADERS = 0x4;
const FLAG_PADDED = 0x8;
const FLAG_PRIORITY = 0x20;

const SETTINGS_HEADER_TABLE = 1;
const SETTINGS_ENABLE_PUSH = 2;
const SETTINGS_MAX_STREAMS = 3;
const SETTINGS_INITIAL_WINDOW = 4;
const SETTINGS_MAX_FRAME = 5;
const SETTINGS_MAX_HEADER_LIST = 6;

const CONN_WINDOW_INCREMENT = 15663105;
const STREAM_INITIAL_WINDOW = 6291456;
const MAX_FRAME_WE_ACCEPT = 65536;

const STATIC_TABLE = [
  ["", ""],
  [":authority", ""],
  [":method", "GET"],
  [":method", "POST"],
  [":path", "/"],
  [":path", "/index.html"],
  [":scheme", "http"],
  [":scheme", "https"],
  [":status", "200"],
  [":status", "204"],
  [":status", "206"],
  [":status", "304"],
  [":status", "400"],
  [":status", "404"],
  [":status", "500"],
  ["accept-charset", ""],
  ["accept-encoding", "gzip, deflate"],
  ["accept-language", ""],
  ["accept-ranges", ""],
  ["accept", ""],
  ["access-control-allow-origin", ""],
  ["age", ""],
  ["allow", ""],
  ["authorization", ""],
  ["cache-control", ""],
  ["content-disposition", ""],
  ["content-encoding", ""],
  ["content-language", ""],
  ["content-length", ""],
  ["content-location", ""],
  ["content-range", ""],
  ["content-type", ""],
  ["cookie", ""],
  ["date", ""],
  ["etag", ""],
  ["expect", ""],
  ["expires", ""],
  ["from", ""],
  ["host", ""],
  ["if-match", ""],
  ["if-modified-since", ""],
  ["if-none-match", ""],
  ["if-range", ""],
  ["if-unmodified-since", ""],
  ["last-modified", ""],
  ["link", ""],
  ["location", ""],
  ["max-forwards", ""],
  ["proxy-authenticate", ""],
  ["proxy-authorization", ""],
  ["range", ""],
  ["referer", ""],
  ["refresh", ""],
  ["retry-after", ""],
  ["server", ""],
  ["set-cookie", ""],
  ["strict-transport-security", ""],
  ["transfer-encoding", ""],
  ["user-agent", ""],
  ["vary", ""],
  ["via", ""],
  ["www-authenticate", ""],
];

const HUFFMAN_LENGTHS = [
  13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
  28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
  6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
  5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
  13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
  7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
  15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
  6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
  20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
  24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
  22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
  21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
  26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
  19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
  20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
  26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
  30,
];

const HUFF_LUT_BITS = 10;
const HUFF_LUT_SIZE = 1 << HUFF_LUT_BITS;
const huffCount = new Uint16Array(31);
const huffFirstCode = new Uint32Array(31);
const huffFirstIndex = new Uint16Array(31);
const huffSymbol = new Uint16Array(257);
const huffLut = new Uint16Array(HUFF_LUT_SIZE);

(function buildHuffman() {
  for (let sym = 0; sym < 257; sym += 1) huffCount[HUFFMAN_LENGTHS[sym]] += 1;
  const offs = new Uint16Array(31);
  for (let len = 1; len < 30; len += 1) offs[len + 1] = offs[len] + huffCount[len];
  huffFirstIndex.set(offs);
  for (let sym = 0; sym < 257; sym += 1) {
    const len = HUFFMAN_LENGTHS[sym];
    huffSymbol[offs[len]] = sym;
    offs[len] += 1;
  }
  let code = 0;
  let idx = 0;
  for (let len = 1; len <= 30; len += 1) {
    huffFirstCode[len] = code;
    const cnt = huffCount[len];
    for (let i = 0; i < cnt; i += 1) {
      const sym = huffSymbol[idx];
      idx += 1;
      if (len <= HUFF_LUT_BITS) {
        const shift = HUFF_LUT_BITS - len;
        const start = code << shift;
        const span = 1 << shift;
        const entry = (len << 9) | sym;
        for (let j = 0; j < span; j += 1) huffLut[start + j] = entry;
      }
      code += 1;
    }
    code <<= 1;
  }
})();

function decodeHuffman(bytes) {
  if (bytes.byteLength === 0) return "";
  let bitbuf = 0n;
  let bitcount = 0;
  let pos = 0;
  const out = [];
  const end = bytes.byteLength;
  while (true) {
    while (bitcount <= 56 && pos < end) {
      bitbuf |= BigInt(bytes[pos]) << BigInt(56 - bitcount);
      bitcount += 8;
      pos += 1;
    }
    if (bitcount === 0) break;
    const top = Number(bitbuf >> BigInt(64 - HUFF_LUT_BITS));
    const entry = huffLut[top];
    if (entry !== 0) {
      const len = entry >> 9;
      if (len <= bitcount) {
        const sym = entry & 0x1ff;
        if (sym === 256) throw new Error("HPACK huffman EOS");
        out.push(sym);
        bitbuf = (bitbuf << BigInt(len)) & ((1n << 64n) - 1n);
        bitcount -= len;
        continue;
      }
      break;
    }
    if (bitcount <= HUFF_LUT_BITS) break;
    let matched = false;
    const maxLen = Math.min(30, bitcount);
    for (let len = HUFF_LUT_BITS + 1; len <= maxLen; len += 1) {
      const code = Number(bitbuf >> BigInt(64 - len));
      const first = huffFirstCode[len];
      const cnt = huffCount[len];
      if (code >= first && code - first < cnt) {
        const sym = huffSymbol[huffFirstIndex[len] + (code - first)];
        if (sym === 256) throw new Error("HPACK huffman EOS");
        out.push(sym);
        bitbuf = (bitbuf << BigInt(len)) & ((1n << 64n) - 1n);
        bitcount -= len;
        matched = true;
        break;
      }
    }
    if (!matched) break;
  }
  if (bitcount > 7) throw new Error("HPACK huffman padding");
  if (bitcount > 0) {
    const mask = ((1n << BigInt(bitcount)) - 1n) << BigInt(64 - bitcount);
    if (bitbuf !== mask) throw new Error("HPACK huffman padding bits");
  }
  return textDecoder.decode(Uint8Array.from(out));
}

function readInt(bytes, pos, prefixBits) {
  if (pos >= bytes.length) throw new Error("truncated HPACK integer");
  const max = (1 << prefixBits) - 1;
  let value = bytes[pos] & max;
  pos += 1;
  if (value < max) return { value, pos };
  let shift = 0;
  while (pos < bytes.length) {
    const b = bytes[pos];
    pos += 1;
    value += (b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value, pos };
    shift += 7;
    if (shift > 28) throw new Error("HPACK integer overflow");
  }
  throw new Error("truncated HPACK integer");
}

function writeInt(out, prefix, prefixBits, value) {
  const max = (1 << prefixBits) - 1;
  if (value < max) {
    out.push(prefix | value);
    return;
  }
  out.push(prefix | max);
  let rest = value - max;
  while (rest >= 128) {
    out.push((rest & 0x7f) | 0x80);
    rest >>>= 7;
  }
  out.push(rest);
}

function writeString(out, str) {
  const bytes = textEncoder.encode(str);
  writeInt(out, 0, 7, bytes.length);
  for (let i = 0; i < bytes.length; i += 1) out.push(bytes[i]);
}

function readString(bytes, pos) {
  if (pos >= bytes.length) throw new Error("truncated HPACK string");
  const huffman = (bytes[pos] & 0x80) !== 0;
  const lenInfo = readInt(bytes, pos, 7);
  const start = lenInfo.pos;
  const end = start + lenInfo.value;
  if (end > bytes.length) throw new Error("truncated HPACK string");
  const slice = bytes.subarray(start, end);
  const value = huffman ? decodeHuffman(slice) : textDecoder.decode(slice);
  return { value, pos: end };
}

class HpackEncoder {
  constructor() {
    this.dyn = [];
    this.size = 0;
    this.maxSize = 4096;
  }

  setMaxSize(size) {
    this.maxSize = size;
    this._evictTo(size);
  }

  _evictTo(limit) {
    while (this.dyn.length > 0 && this.size > limit) {
      const old = this.dyn.pop();
      this.size -= old.size;
    }
  }

  _entrySize(name, value) {
    return textEncoder.encode(name).length + textEncoder.encode(value).length + 32;
  }

  _find(name, value) {
    for (let i = 1; i < STATIC_TABLE.length; i += 1) {
      if (STATIC_TABLE[i][0] === name && STATIC_TABLE[i][1] === value) return { index: i, nameOnly: false };
    }
    for (let i = 0; i < this.dyn.length; i += 1) {
      if (this.dyn[i].name === name && this.dyn[i].value === value) return { index: 62 + i, nameOnly: false };
    }
    for (let i = 1; i < STATIC_TABLE.length; i += 1) {
      if (STATIC_TABLE[i][0] === name) return { index: i, nameOnly: true };
    }
    for (let i = 0; i < this.dyn.length; i += 1) {
      if (this.dyn[i].name === name) return { index: 62 + i, nameOnly: true };
    }
    return null;
  }

  _insert(name, value) {
    const size = this._entrySize(name, value);
    if (size > this.maxSize) {
      this.dyn = [];
      this.size = 0;
      return;
    }
    this._evictTo(this.maxSize - size);
    this.dyn.unshift({ name, value, size });
    this.size += size;
  }

  encode(headers) {
    const out = [];
    for (const [rawName, rawValue] of headers) {
      const name = String(rawName).toLowerCase();
      const value = String(rawValue);
      const sensitive = name === "cookie" || name === "authorization" || name === "proxy-authorization";
      const found = this._find(name, value);
      if (found && !found.nameOnly && !sensitive) {
        writeInt(out, 0x80, 7, found.index);
        continue;
      }
      if (sensitive) {
        if (found) writeInt(out, 0x10, 4, found.index);
        else {
          out.push(0x10);
          writeString(out, name);
        }
        writeString(out, value);
        continue;
      }
      if (found) writeInt(out, 0x40, 6, found.index);
      else {
        out.push(0x40);
        writeString(out, name);
      }
      writeString(out, value);
      this._insert(name, value);
    }
    return Uint8Array.from(out);
  }
}

class HpackDecoder {
  constructor(maxSize) {
    this.dyn = [];
    this.size = 0;
    this.allowed = maxSize;
    this.maxSize = Math.min(4096, maxSize);
  }

  _evictTo(limit) {
    while (this.dyn.length > 0 && this.size > limit) {
      const old = this.dyn.pop();
      this.size -= old.size;
    }
  }

  _insert(name, value) {
    const size = textEncoder.encode(name).length + textEncoder.encode(value).length + 32;
    if (size > this.maxSize) {
      this.dyn = [];
      this.size = 0;
      return;
    }
    this._evictTo(this.maxSize - size);
    this.dyn.unshift({ name, value, size });
    this.size += size;
  }

  _lookup(index) {
    if (index <= 0) throw new Error("invalid HPACK index");
    if (index < STATIC_TABLE.length) return STATIC_TABLE[index];
    const dynIndex = index - STATIC_TABLE.length;
    if (dynIndex >= this.dyn.length) throw new Error("HPACK index out of range");
    const entry = this.dyn[dynIndex];
    return [entry.name, entry.value];
  }

  decode(block) {
    const headers = [];
    let pos = 0;
    let allowSize = true;
    while (pos < block.length) {
      const b = block[pos];
      if ((b & 0xe0) === 0x20) {
        if (!allowSize) throw new Error("HPACK table size update");
        const info = readInt(block, pos, 5);
        pos = info.pos;
        if (info.value > this.allowed) throw new Error("HPACK table larger than allowed");
        this.maxSize = info.value;
        this._evictTo(this.maxSize);
        continue;
      }
      allowSize = false;
      if ((b & 0x80) === 0x80) {
        const info = readInt(block, pos, 7);
        pos = info.pos;
        const pair = this._lookup(info.value);
        headers.push([pair[0], pair[1]]);
        continue;
      }
      const incremental = (b & 0xc0) === 0x40;
      const never = (b & 0xf0) === 0x10;
      const prefixBits = incremental ? 6 : never ? 4 : 4;
      const info = readInt(block, pos, prefixBits);
      pos = info.pos;
      let name;
      if (info.value === 0) {
        const nameInfo = readString(block, pos);
        name = nameInfo.value.toLowerCase();
        pos = nameInfo.pos;
      } else {
        name = this._lookup(info.value)[0];
      }
      const valueInfo = readString(block, pos);
      pos = valueInfo.pos;
      headers.push([name, valueInfo.value]);
      if (incremental) this._insert(name, valueInfo.value);
    }
    return headers;
  }
}

function concatBytes(list) {
  let n = 0;
  for (const part of list) n += part.byteLength;
  const out = new Uint8Array(n);
  let off = 0;
  for (const part of list) {
    out.set(part, off);
    off += part.byteLength;
  }
  return out;
}

export class WormholeH2Error extends Error {
  constructor(message) {
    super(message);
    this.name = "WormholeH2Error";
    this.code = "HTTP2_ERROR";
  }
}

export class WormholeH2Session {
  constructor(io, options = {}) {
    this.io = io;
    this.authority = options.authority || "";
    this.open = true;
    this.accepting = true;
    this._nextId = 1;
    this._streams = new Map();
    this._encoder = new HpackEncoder();
    this._decoder = new HpackDecoder(65536);
    this._peerMaxFrame = 16384;
    this._sendConn = 65535;
    this._recvConn = 65535 + CONN_WINDOW_INCREMENT;
    this._peerInitWindow = 65535;
    this._headerBlocks = new Map();
    this._buf = null;
    this._off = 0;
    this._out = [];
    this._flushScheduled = false;
    this._windowWaiters = [];
    this._active = 0;
    this._idleTimer = null;
    this._bytesIn = 0;
    this._bytesOut = 0;
    this._queue(PREFACE);
    const pairs = [
      [SETTINGS_HEADER_TABLE, 65536],
      [SETTINGS_ENABLE_PUSH, 0],
      [SETTINGS_INITIAL_WINDOW, STREAM_INITIAL_WINDOW],
      [SETTINGS_MAX_HEADER_LIST, 262144],
    ];
    const settings = new Uint8Array(pairs.length * 6);
    const view = new DataView(settings.buffer);
    for (let i = 0; i < pairs.length; i += 1) {
      view.setUint16(i * 6, pairs[i][0]);
      view.setUint32(i * 6 + 2, pairs[i][1]);
    }
    this._queueFrame(FRAME_SETTINGS, 0, 0, settings);
    const win = new Uint8Array(4);
    new DataView(win.buffer).setUint32(0, CONN_WINDOW_INCREMENT);
    this._queueFrame(FRAME_WINDOW, 0, 0, win);
    this._armIdle();
    this._readLoop();
  }

  request({ method, scheme, authority, path, headers, body, maxBodyBytes, stream = false }) {
    if (!this.open || !this.accepting) {
      return Promise.reject(new WormholeH2Error("HTTP/2 session is closed."));
    }
    const id = this._nextId;
    this._nextId += 2;
    if (this._nextId > 0x7fffffff) {
      return Promise.reject(new WormholeH2Error("HTTP/2 stream ids exhausted."));
    }
    let resolve;
    let reject;
    const promise = new Promise((res, rej) => {
      resolve = res;
      reject = rej;
    });
    const payload = body && body.byteLength ? body : null;
    const h2stream = {
      id,
      resolve,
      reject,
      headers: [],
      bodyParts: [],
      bodyLen: 0,
      headersDone: false,
      headersResolved: false,
      bodyDone: false,
      mode: stream ? "stream" : "buffer",
      pending: [],
      controller: null,
      sendWindow: this._peerInitWindow,
      recvWindow: STREAM_INITIAL_WINDOW,
      maxBodyBytes: maxBodyBytes > 0 ? maxBodyBytes : 16 * 1024 * 1024,
      settled: false,
    };
    if (stream) {
      h2stream.readable = new ReadableStream({
        start: (controller) => {
          h2stream.controller = controller;
          for (const chunk of h2stream.pending) controller.enqueue(chunk);
          h2stream.pending = [];
          if (h2stream.bodyDone) {
            try {
              controller.close();
            } catch {
              // Already closed.
            }
          }
        },
      });
    }
    this._streams.set(id, h2stream);
    this._active += 1;
    this._clearIdle();
    const list = [
      [":method", method || "GET"],
      [":authority", authority || this.authority],
      [":scheme", scheme || "https"],
      [":path", path || "/"],
    ];
    if (headers) {
      for (const [name, value] of headers) {
        const lower = String(name).toLowerCase();
        if (
          lower === "host" ||
          lower === "connection" ||
          lower === "keep-alive" ||
          lower === "transfer-encoding" ||
          lower === "upgrade" ||
          lower === "proxy-connection" ||
          lower.startsWith(":")
        ) {
          continue;
        }
        list.push([lower, String(value)]);
      }
    }
    if (payload && !list.some(([name]) => name === "content-length")) {
      list.push(["content-length", String(payload.byteLength)]);
    }
    const block = this._encoder.encode(list);
    this._sendHeaderBlock(id, block, !payload);
    if (payload) {
      this._writeBody(h2stream, payload).catch((err) => this._reject(h2stream, err));
    }
    return promise;
  }

  close() {
    if (!this.open) return;
    this.accepting = false;
    this._clearIdle();
    try {
      const payload = new Uint8Array(8);
      this._queueFrame(FRAME_GOAWAY, 0, 0, payload);
      this._flushNow();
    } catch {
      // Ignore teardown failures.
    }
    this._failAll(new WormholeH2Error("HTTP/2 session closed."));
    try {
      this.io.close(1000, "h2-done");
    } catch {
      // Ignore.
    }
  }

  _armIdle() {
    this._clearIdle();
    if (this._active > 0 || !this.open) return;
    const timer = setTimeout(() => {
      if (this._active === 0) this.close();
    }, 20000);
    if (typeof timer.unref === "function") timer.unref();
    this._idleTimer = timer;
  }

  _clearIdle() {
    if (this._idleTimer) {
      clearTimeout(this._idleTimer);
      this._idleTimer = null;
    }
  }

  _queue(bytes) {
    this._out.push(bytes);
    if (!this._flushScheduled) {
      this._flushScheduled = true;
      queueMicrotask(() => {
        this._flushScheduled = false;
        this._flushNow();
      });
    }
  }

  _flushNow() {
    if (this._out.length === 0) return;
    const bytes = this._out.length === 1 ? this._out[0] : concatBytes(this._out);
    this._out = [];
    this._bytesOut += bytes.byteLength;
    this.io.send(bytes);
  }

  _queueFrame(type, flags, streamId, payload) {
    const len = payload ? payload.byteLength : 0;
    const frame = new Uint8Array(9 + len);
    frame[0] = (len >> 16) & 0xff;
    frame[1] = (len >> 8) & 0xff;
    frame[2] = len & 0xff;
    frame[3] = type;
    frame[4] = flags;
    const view = new DataView(frame.buffer);
    view.setUint32(5, streamId & 0x7fffffff);
    if (len > 0) frame.set(payload, 9);
    this._queue(frame);
  }

  _sendHeaderBlock(streamId, block, endStream) {
    const max = this._peerMaxFrame;
    let off = 0;
    let first = true;
    if (block.byteLength === 0) {
      this._queueFrame(FRAME_HEADERS, FLAG_END_HEADERS | (endStream ? FLAG_END_STREAM : 0), streamId, block);
      return;
    }
    while (off < block.byteLength) {
      const n = Math.min(max, block.byteLength - off);
      const slice = block.subarray(off, off + n);
      off += n;
      const last = off >= block.byteLength;
      if (first) {
        let flags = last ? FLAG_END_HEADERS : 0;
        if (last && endStream) flags |= FLAG_END_STREAM;
        this._queueFrame(FRAME_HEADERS, flags, streamId, slice);
        first = false;
      } else {
        this._queueFrame(FRAME_CONTINUATION, last ? FLAG_END_HEADERS : 0, streamId, slice);
      }
    }
  }

  async _writeBody(stream, body) {
    let off = 0;
    while (off < body.byteLength) {
      while (this.open && (this._sendConn <= 0 || stream.sendWindow <= 0)) {
        await new Promise((resolve) => this._windowWaiters.push(resolve));
      }
      if (!this.open) throw new WormholeH2Error("HTTP/2 session closed while writing.");
      const n = Math.min(body.byteLength - off, this._sendConn, stream.sendWindow, this._peerMaxFrame);
      if (n <= 0) continue;
      this._sendConn -= n;
      stream.sendWindow -= n;
      off += n;
      const last = off >= body.byteLength;
      this._queueFrame(FRAME_DATA, last ? FLAG_END_STREAM : 0, stream.id, body.subarray(off - n, off));
    }
  }

  _wakeWriters() {
    const waiters = this._windowWaiters;
    this._windowWaiters = [];
    for (const waiter of waiters) waiter();
  }

  _reject(stream, err) {
    if (!stream || stream.settled) return;
    stream.settled = true;
    this._streams.delete(stream.id);
    this._active = Math.max(0, this._active - 1);
    const error = err instanceof Error ? err : new WormholeH2Error(String(err));
    if (stream.headersResolved) {
      if (stream.controller && !stream.bodyDone) {
        try {
          stream.controller.error(error);
        } catch {
          // The reader is already gone.
        }
      }
    } else {
      stream.reject(error);
    }
    this._armIdle();
  }

  _resolveStreamHeaders(stream) {
    if (!stream || stream.headersResolved) return;
    stream.headersResolved = true;
    stream.resolve({
      status: streamStatus(stream.headers),
      headers: stream.headers,
      body: stream.readable,
      streamed: true,
    });
  }

  _finishStreamBody(stream) {
    if (!stream || stream.bodyDone) return;
    stream.bodyDone = true;
    if (stream.controller) {
      try {
        stream.controller.close();
      } catch {
        // Already closed.
      }
    }
    if (!stream.settled) {
      stream.settled = true;
      this._streams.delete(stream.id);
      this._active = Math.max(0, this._active - 1);
      this._armIdle();
    }
  }

  _resolve(stream, status, headers) {
    if (!stream || stream.settled) return;
    stream.settled = true;
    this._streams.delete(stream.id);
    this._active = Math.max(0, this._active - 1);
    const body = stream.bodyParts.length === 0 ? new Uint8Array(0) : concatBytes(stream.bodyParts);
    stream.resolve({ status, headers, body });
    this._armIdle();
  }

  _failAll(err) {
    this.open = false;
    this.accepting = false;
    this._wakeWriters();
    for (const stream of this._streams.values()) this._reject(stream, err);
  }

  _append(chunk) {
    if (!chunk || chunk.byteLength === 0) return;
    this._bytesIn += chunk.byteLength;
    if (!this._buf || this._off >= this._buf.length) {
      this._buf = chunk;
      this._off = 0;
      return;
    }
    const rest = this._buf.subarray(this._off);
    const merged = new Uint8Array(rest.length + chunk.length);
    merged.set(rest, 0);
    merged.set(chunk, rest.length);
    this._buf = merged;
    this._off = 0;
  }

  _parse() {
    while (this._buf && this._buf.length - this._off >= 9) {
      const view = new DataView(this._buf.buffer, this._buf.byteOffset + this._off, this._buf.length - this._off);
      const len = (this._buf[this._off] << 16) | (this._buf[this._off + 1] << 8) | this._buf[this._off + 2];
      if (len > MAX_FRAME_WE_ACCEPT) {
        throw new WormholeH2Error(`HTTP/2 frame of ${len} bytes exceeds the local maximum.`);
      }
      if (this._buf.length - this._off < 9 + len) return;
      const type = this._buf[this._off + 3];
      const flags = this._buf[this._off + 4];
      const streamId = view.getUint32(5) & 0x7fffffff;
      const payload = this._buf.subarray(this._off + 9, this._off + 9 + len);
      this._off += 9 + len;
      this._onFrame(type, flags, streamId, payload);
    }
  }

  _onFrame(type, flags, streamId, payload) {
    if (type === FRAME_SETTINGS) {
      if ((flags & FLAG_ACK) === 0) {
        this._applySettings(payload);
        this._queueFrame(FRAME_SETTINGS, FLAG_ACK, 0, new Uint8Array(0));
      }
      return;
    }
    if (type === FRAME_WINDOW) {
      if (payload.byteLength < 4) throw new WormholeH2Error("Bad WINDOW_UPDATE.");
      const inc = new DataView(payload.buffer, payload.byteOffset, 4).getUint32(0) & 0x7fffffff;
      if (inc === 0) throw new WormholeH2Error("Zero WINDOW_UPDATE.");
      if (streamId === 0) this._sendConn += inc;
      else {
        const stream = this._streams.get(streamId);
        if (stream) stream.sendWindow += inc;
      }
      this._wakeWriters();
      return;
    }
    if (type === FRAME_PING) {
      if ((flags & FLAG_ACK) === 0) this._queueFrame(FRAME_PING, FLAG_ACK, 0, payload);
      return;
    }
    if (type === FRAME_GOAWAY) {
      this.accepting = false;
      const last = payload.byteLength >= 4
        ? new DataView(payload.buffer, payload.byteOffset, 4).getUint32(0) & 0x7fffffff
        : 0;
      for (const stream of this._streams.values()) {
        if (!stream.headersDone && stream.id > last) {
          this._reject(stream, new WormholeH2Error("HTTP/2 server sent GOAWAY."));
        }
      }
      return;
    }
    if (type === FRAME_RST) {
      const stream = this._streams.get(streamId);
      if (stream) this._reject(stream, new WormholeH2Error("HTTP/2 stream reset."));
      return;
    }
    if (type === FRAME_DATA) {
      this._onData(streamId, flags, payload);
      return;
    }
    if (type === FRAME_HEADERS || type === FRAME_CONTINUATION) {
      this._onHeaders(type, flags, streamId, payload);
    }
  }

  _applySettings(payload) {
    const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    for (let off = 0; off + 6 <= payload.byteLength; off += 6) {
      const id = view.getUint16(off);
      const value = view.getUint32(off + 2);
      if (id === SETTINGS_INITIAL_WINDOW) {
        const delta = value - this._peerInitWindow;
        this._peerInitWindow = value;
        for (const stream of this._streams.values()) stream.sendWindow += delta;
        this._wakeWriters();
      } else if (id === SETTINGS_MAX_FRAME && value >= 16384) {
        this._peerMaxFrame = Math.min(value, 16777215);
      } else if (id === SETTINGS_HEADER_TABLE) {
        this._encoder.setMaxSize(value);
      }
    }
  }

  _onData(streamId, flags, payload) {
    let data = payload;
    if ((flags & FLAG_PADDED) !== 0) {
      if (payload.byteLength < 1) throw new WormholeH2Error("Padded DATA frame is empty.");
      const pad = payload[0];
      if (1 + pad > payload.byteLength) throw new WormholeH2Error("DATA padding exceeds the frame.");
      data = payload.subarray(1, payload.byteLength - pad);
    }
    const n = data.byteLength;
    this._recvConn -= n;
    if (this._recvConn < 8 * 1024 * 1024) {
      const bump = new Uint8Array(4);
      new DataView(bump.buffer).setUint32(0, CONN_WINDOW_INCREMENT);
      this._queueFrame(FRAME_WINDOW, 0, 0, bump);
      this._recvConn += CONN_WINDOW_INCREMENT;
    }
    const stream = this._streams.get(streamId);
    if (!stream) return;
    if (n > 0) {
      stream.bodyLen += n;
      if (stream.bodyLen > stream.maxBodyBytes) {
        this._reject(stream, new WormholeH2Error("HTTP/2 response body exceeds the cap."));
        return;
      }
      stream.recvWindow -= n;
      if ((flags & FLAG_END_STREAM) === 0 && stream.recvWindow < STREAM_INITIAL_WINDOW / 2) {
        const inc = STREAM_INITIAL_WINDOW - stream.recvWindow;
        const sbump = new Uint8Array(4);
        new DataView(sbump.buffer).setUint32(0, inc);
        this._queueFrame(FRAME_WINDOW, 0, stream.id, sbump);
        stream.recvWindow += inc;
      }
      const copy = data.slice();
      if (stream.mode === "stream") {
        if (stream.controller) stream.controller.enqueue(copy);
        else stream.pending.push(copy);
      } else {
        stream.bodyParts.push(copy);
      }
    }
    if ((flags & FLAG_END_STREAM) !== 0) {
      if (stream.mode === "stream") {
        this._finishStreamBody(stream);
        this._resolveStreamHeaders(stream);
        return;
      }
      const status = streamStatus(stream.headers);
      this._resolve(stream, status, stream.headers);
    }
  }

  _onHeaders(type, flags, streamId, payload) {
    let block = payload;
    if (type === FRAME_HEADERS && (flags & FLAG_PADDED) !== 0) {
      if (payload.byteLength < 1) throw new WormholeH2Error("Padded HEADERS frame is empty.");
      const pad = payload[0];
      let start = 1;
      if ((flags & FLAG_PRIORITY) !== 0) start += 5;
      if (start + pad > payload.byteLength) throw new WormholeH2Error("HEADERS padding exceeds the frame.");
      block = payload.subarray(start, payload.byteLength - pad);
    } else if (type === FRAME_HEADERS && (flags & FLAG_PRIORITY) !== 0) {
      if (payload.byteLength < 5) throw new WormholeH2Error("HEADERS priority block is truncated.");
      block = payload.subarray(5);
    }
    const prev = this._headerBlocks.get(streamId);
    const full = prev ? concatBytes([prev, block]) : block;
    if ((flags & FLAG_END_HEADERS) === 0) {
      this._headerBlocks.set(streamId, full);
      return;
    }
    this._headerBlocks.delete(streamId);
    const stream = this._streams.get(streamId);
    if (!stream) return;
    const decoded = this._decoder.decode(full);
    if (!stream.headersDone) {
      let interimStatus = 0;
      for (const [name, value] of decoded) {
        if (name === ":status") {
          interimStatus = Number(value) || 0;
          break;
        }
      }
      if (interimStatus >= 100 && interimStatus < 200 && (flags & FLAG_END_STREAM) === 0) {
        return;
      }
      stream.headers = decoded;
      stream.headersDone = true;
      if (stream.mode === "stream" && (flags & FLAG_END_STREAM) === 0) {
        this._resolveStreamHeaders(stream);
      }
    }
    if ((flags & FLAG_END_STREAM) !== 0) {
      if (stream.mode === "stream") {
        this._finishStreamBody(stream);
        this._resolveStreamHeaders(stream);
        return;
      }
      this._resolve(stream, streamStatus(stream.headers), stream.headers);
    }
  }

  async _readLoop() {
    try {
      while (this.open) {
        const chunk = await this.io.read();
        if (chunk === null) {
          this._failAll(new WormholeH2Error("HTTP/2 connection closed."));
          return;
        }
        this._append(chunk);
        this._parse();
      }
    } catch (err) {
      this._failAll(err instanceof WormholeH2Error ? err : new WormholeH2Error(err && err.message ? err.message : "HTTP/2 error."));
    }
  }
}

function streamStatus(headers) {
  for (const [name, value] of headers) {
    if (name === ":status") {
      const status = Number(value);
      if (!Number.isInteger(status)) throw new WormholeH2Error("Missing HTTP/2 :status.");
      return status;
    }
  }
  throw new WormholeH2Error("Missing HTTP/2 :status.");
}

#!/usr/bin/env node
import dgram from "node:dgram";
import fs from "node:fs";
import net from "node:net";

function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith("--")) continue;
    const key = arg.slice(2);
    const next = argv[i + 1];
    if (next !== undefined && !next.startsWith("--")) {
      flags[key] = next;
      i++;
    } else {
      flags[key] = "true";
    }
  }
  return flags;
}

function getFreeUdpAndTcpPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function encodeName(domain) {
  const clean = domain.replace(/\.$/, "");
  if (!clean) return Buffer.from([0]);
  const labels = clean.split(".").map((label) => {
    const buf = Buffer.from(label, "ascii");
    if (buf.length === 0 || buf.length > 63) {
      throw new Error(`Invalid DNS label: ${label}`);
    }
    return Buffer.concat([Buffer.from([buf.length]), buf]);
  });
  return Buffer.concat([...labels, Buffer.from([0])]);
}

function decodeName(buf, offset) {
  const labels = [];
  let pos = offset;
  let jumped = false;
  let nextOffset = offset;
  let hops = 0;
  while (pos < buf.length) {
    const len = buf[pos];
    if (len === 0) {
      if (!jumped) nextOffset = pos + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= buf.length) throw new Error("Truncated DNS name pointer");
      const ptr = ((len & 0x3f) << 8) | buf[pos + 1];
      if (!jumped) nextOffset = pos + 2;
      pos = ptr;
      jumped = true;
      hops++;
      if (hops > 16) throw new Error("DNS pointer loop");
      continue;
    }
    pos++;
    if (pos + len > buf.length) throw new Error("Truncated DNS label");
    labels.push(buf.subarray(pos, pos + len).toString("ascii"));
    pos += len;
    if (!jumped) nextOffset = pos;
  }
  return { name: labels.join(".") + ".", nextOffset };
}

function encodeIpv4(ip) {
  const parts = ip.split(".").map((x) => Number(x));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    throw new Error(`Invalid IPv4 address: ${ip}`);
  }
  return Buffer.from(parts);
}

function buildQuery(id, domain, qtypeCode) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2); // standard query, RD=1
  header.writeUInt16BE(1, 4); // QDCOUNT=1
  const qname = encodeName(domain);
  const tail = Buffer.alloc(4);
  tail.writeUInt16BE(qtypeCode, 0);
  tail.writeUInt16BE(1, 2); // QCLASS=IN
  return Buffer.concat([header, qname, tail]);
}

function parseDnsMessage(buf) {
  if (buf.length < 12) throw new Error("DNS packet shorter than 12 bytes");
  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const rcode = flags & 0x0f;
  const qd = buf.readUInt16BE(4);
  const an = buf.readUInt16BE(6);
  let pos = 12;
  const questions = [];
  for (let i = 0; i < qd; i++) {
    const q = decodeName(buf, pos);
    pos = q.nextOffset;
    const qtype = buf.readUInt16BE(pos);
    const qclass = buf.readUInt16BE(pos + 2);
    pos += 4;
    questions.push({ name: q.name, qtype, qclass });
  }
  const answers = [];
  for (let i = 0; i < an; i++) {
    const a = decodeName(buf, pos);
    pos = a.nextOffset;
    const rtype = buf.readUInt16BE(pos);
    const rclass = buf.readUInt16BE(pos + 2);
    const ttl = buf.readUInt32BE(pos + 4);
    const rdlen = buf.readUInt16BE(pos + 8);
    pos += 10;
    const rdata = buf.subarray(pos, pos + rdlen);
    pos += rdlen;
    let value = rdata.toString("hex");
    if (rtype === 1 && rdata.length === 4) {
      value = `${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`;
    }
    answers.push({ name: a.name, type: rtype, class: rclass, ttl, data: value });
  }
  return { id, flags, rcode, questions, answers };
}

function buildAResponse(reqBuf, parsed, ip, ttl) {
  const q = parsed.questions[0];
  const qnameWire = encodeName(q.name);
  const questionSection = Buffer.alloc(qnameWire.length + 4);
  qnameWire.copy(questionSection, 0);
  questionSection.writeUInt16BE(q.qtype, qnameWire.length);
  questionSection.writeUInt16BE(q.qclass, qnameWire.length + 2);

  const reqFlags = reqBuf.readUInt16BE(2);
  const rd = reqFlags & 0x0100;
  const respFlags = 0x8000 | rd | 0x0080; // QR=1, RA=1, NOERROR
  const header = Buffer.alloc(12);
  header.writeUInt16BE(parsed.id, 0);
  header.writeUInt16BE(respFlags, 2);
  header.writeUInt16BE(1, 4); // QDCOUNT=1

  if (q.qtype === 1 && q.qclass === 1) {
    header.writeUInt16BE(1, 6); // ANCOUNT=1
    const rrHeader = Buffer.alloc(12);
    rrHeader.writeUInt16BE(0xc00c, 0); // pointer to question name at offset 12
    rrHeader.writeUInt16BE(1, 2); // TYPE=A
    rrHeader.writeUInt16BE(1, 4); // CLASS=IN
    rrHeader.writeUInt32BE(ttl, 6);
    rrHeader.writeUInt16BE(4, 10);
    return Buffer.concat([header, questionSection, rrHeader, encodeIpv4(ip)]);
  }

  header.writeUInt16BE(0, 6);
  return Buffer.concat([header, questionSection]);
}

async function cmdFreePorts(flags) {
  const count = Number(flags.count ?? 3);
  const ports = [];
  for (let i = 0; i < count; i++) {
    ports.push(await getFreeUdpAndTcpPort());
  }
  if (count === 3) {
    console.log(JSON.stringify({ webPort: ports[0], dnsPort: ports[1], upstreamPort: ports[2] }));
  } else {
    console.log(JSON.stringify({ ports }));
  }
}

function cmdMockUpstream(flags) {
  const port = Number(flags.port);
  const ip = flags.ip || "192.0.2.42";
  const ttl = Number(flags.ttl ?? 60);
  const pidFile = flags["pid-file"];
  const logFile = flags["log-file"];
  if (!Number.isInteger(port) || port <= 0) {
    throw new Error("--port is required");
  }
  const server = dgram.createSocket("udp4");
  server.on("message", (msg, rinfo) => {
    try {
      const parsed = parseDnsMessage(msg);
      if (logFile) {
        fs.appendFileSync(
          logFile,
          JSON.stringify({
            ts: new Date().toISOString(),
            id: parsed.id,
            question: parsed.questions[0] ?? null,
          }) + "\n",
        );
      }
      if (parsed.questions.length > 0) {
        const reply = buildAResponse(msg, parsed, ip, ttl);
        server.send(reply, rinfo.port, rinfo.address);
      }
    } catch {
      // Ignore malformed packets in synthetic mock upstream
    }
  });
  server.bind(port, "127.0.0.1", () => {
    if (pidFile) {
      fs.writeFileSync(pidFile, String(process.pid) + "\n");
    }
    console.log(JSON.stringify({ listening: `127.0.0.1:${port}`, pid: process.pid, ip, ttl }));
  });
  const shutdown = () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 300).unref();
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

function cmdQuery(flags) {
  const port = Number(flags.port);
  const name = flags.name;
  const typeName = (flags.type || "A").toUpperCase();
  const timeoutMs = Number(flags["timeout-ms"] ?? 2000);
  if (!Number.isInteger(port) || port <= 0 || !name) {
    throw new Error("--port and --name are required");
  }
  const qtypeMap = { A: 1, AAAA: 28, TXT: 16 };
  const qtype = qtypeMap[typeName];
  if (!qtype) throw new Error(`Unsupported query type: ${typeName}`);

  const id = Math.floor(Math.random() * 65535) + 1;
  const packet = buildQuery(id, name, qtype);
  const client = dgram.createSocket("udp4");

  const timer = setTimeout(() => {
    client.close();
    console.error(JSON.stringify({ error: "dns_query_timeout", port, name, type: typeName }));
    process.exit(1);
  }, timeoutMs);

  client.on("message", (msg) => {
    clearTimeout(timer);
    client.close();
    const parsed = parseDnsMessage(msg);
    if (parsed.id !== id) {
      console.error(JSON.stringify({ error: "dns_id_mismatch", expected: id, got: parsed.id }));
      process.exit(1);
    }
    console.log(JSON.stringify(parsed));
  });

  client.send(packet, port, "127.0.0.1");
}

const [subcmd, ...rest] = process.argv.slice(2);
const flags = parseFlags(rest);
if (subcmd === "free-ports") {
  await cmdFreePorts(flags);
} else if (subcmd === "mock-upstream") {
  cmdMockUpstream(flags);
} else if (subcmd === "query") {
  cmdQuery(flags);
} else {
  console.error("Usage: dns-harness.mjs <free-ports|mock-upstream|query> [options]");
  process.exit(2);
}

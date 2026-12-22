/**
 * downloadFile with the real S3 client (no mocks) against a local store: what
 * is stored, how many connections the uploads use, and what happens when the
 * store fails. These catch connections made per file, which stay open after
 * it, and a retry limit shared by all files.
 */
import { after, before, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { createDecipheriv, randomBytes } from "node:crypto";
import http from "node:http";
import FileStorage from "../dist/src/index.js";

const GUILD = "300000000000000001";
const CHANNEL = "400000000000000001";
const SMALL = randomBytes(200_000);
// Over the 5 MiB part size, so it goes up in parts.
const LARGE = randomBytes(12_000_000);

let cdn, store, files;
let uploads, sockets, dropNext, failing;

const listen = (server) =>
  new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));

before(async () => {
  cdn = http.createServer((req, res) => {
    const body = req.url.startsWith("/large") ? LARGE : SMALL;
    res.writeHead(200, { "content-type": "image/png", "content-length": body.length });
    res.end(body);
  });
  store = http.createServer({ keepAliveTimeout: 60_000 }, (req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      const url = new URL(req.url, "http://x");
      // The constructor also sets the bucket's expiry rules, with another client.
      if (url.searchParams.has("lifecycle")) return res.end();
      sockets.add(req.socket);
      if (dropNext) {
        dropNext = false;
        return req.socket.destroy();
      }
      if (failing()) {
        res.writeHead(503);
        return res.end();
      }
      uploads.push({
        method: req.method,
        key: url.pathname.split("/").pop(),
        part: Number(url.searchParams.get("partNumber")),
        headers: req.headers,
        body: Buffer.concat(chunks),
      });
      if (url.searchParams.has("uploads"))
        return res.end("<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>");
      if (req.method === "POST")
        return res.end('<CompleteMultipartUploadResult><ETag>"e"</ETag></CompleteMultipartUploadResult>');
      res.writeHead(200, { etag: '"e"' });
      res.end();
    });
  });
  const [cdnPort, storePort] = [await listen(cdn), await listen(store)];
  files = new FileStorage({
    s3Url: `http://127.0.0.1:${storePort}/`,
    s3FileBucket: "files",
    s3AccessKeyId: "k",
    s3SecretAccessKey: "s",
    s3Region: "us-east-1",
    fileExpirationDaysStandard: 7,
    fileExpirationDaysExtended: 30,
    fileExpirationDaysUltraExtended: 90,
    scanner: null,
  });
  files.from = `http://127.0.0.1:${cdnPort}`;
});

after(() => {
  for (const server of [cdn, store]) {
    server.closeAllConnections();
    server.close();
  }
  files.uploadConnections.destroy();
});

beforeEach(() => {
  uploads = [];
  sockets = new Set();
  dropNext = false;
  failing = () => false;
});

const copy = (id, name = "small", size = SMALL.length) =>
  files.downloadFile(`${files.from}/${name}`, GUILD, CHANNEL, id, 0, size, false);

/** The stored bytes, decrypted. The first byte says how it was compressed. */
function decrypt(id, body, size) {
  const { key, iv } = files.getEncryptionKeys(GUILD, CHANNEL, id, size);
  const cipher = createDecipheriv("aes-256-cbc", key, iv);
  return Buffer.concat([cipher.update(body), cipher.final()]).subarray(1);
}

test("files copied one after another go up on one connection", async () => {
  for (let i = 0; i < 20; i++) await copy(`6000000000000000${10 + i}`);
  assert.equal(uploads.length, 20);
  assert.equal(new Set(uploads.map((u) => u.key)).size, 20);
  assert.equal(sockets.size, 1);
});

test("files copied together use no more connections than there are files at a time", async () => {
  for (let round = 0; round < 5; round++)
    await Promise.all(
      Array.from({ length: 6 }, (_, i) => copy(`7000000000000000${round}${i}`)),
    );
  assert.equal(uploads.length, 30);
  assert.ok(sockets.size <= 6, `${sockets.size} connections for 30 files, 6 at a time`);
});

test("what is stored is the file, with its size and key version", async () => {
  await copy("800000000000000001");
  const [upload] = uploads;
  assert.equal(upload.method, "PUT");
  assert.equal(upload.headers["x-amz-meta-sz"], String(SMALL.length));
  assert.deepEqual(decrypt("800000000000000001", upload.body, SMALL.length), SMALL);
});

test("a large file goes up in parts on the same client", async () => {
  await copy("800000000000000002", "large", LARGE.length);
  const parts = uploads.filter((u) => u.part).sort((a, b) => a.part - b.part);
  assert.equal(parts.length, 3);
  const body = Buffer.concat(parts.map((p) => p.body));
  assert.deepEqual(decrypt("800000000000000002", body, LARGE.length), LARGE);
});

test("an upload whose connection breaks is sent again", async () => {
  await copy("800000000000000003");
  dropNext = true;
  await copy("800000000000000004");
  assert.equal(uploads.length, 2);
  assert.deepEqual(decrypt("800000000000000004", uploads[1].body, SMALL.length), SMALL);
});

test("a file is tried again after an outage in which many files failed", async () => {
  failing = () => true;
  const lost = await Promise.allSettled(
    Array.from({ length: 40 }, (_, i) => copy(`9000000000000000${10 + i}`)),
  );
  assert.ok(lost.every((r) => r.status === "rejected"));
  let errors = 1;
  failing = () => errors-- > 0;
  await copy("800000000000000005");
  assert.equal(uploads.length, 1);
  assert.deepEqual(decrypt("800000000000000005", uploads[0].body, SMALL.length), SMALL);
});

test("a connection that stops moving is closed, and many files can go up at once", async () => {
  const { socketTimeout, httpsAgent } = files.uploadConnections.httpHandlerConfigs();
  assert.equal(socketTimeout, 60_000);
  assert.equal(httpsAgent.maxSockets, 512);
  assert.equal(httpsAgent.keepAlive, true);
});

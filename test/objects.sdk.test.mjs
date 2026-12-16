/**
 * Every ObjectStore method with the real @aws-sdk/client-s3 (no mocks), built
 * by createObjectS3Client, against a local http server that answers the way
 * S3 does. These catch a client whose middleware stack cannot be built for
 * some command (e.g. a middleware placed relative to one that only some
 * commands have) and wrong requests on the wire.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import http from "node:http";
import {
  CreateBucketCommand,
  DeleteObjectCommand,
  DeleteObjectsCommand,
  GetObjectCommand,
  HeadBucketCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
} from "@aws-sdk/client-s3";

const { ObjectStore, createObjectS3Client } = await import("../dist/src/objects/index.js");

const XML = { "content-type": "application/xml" };
const s3Error = (status, code) => ({
  status,
  headers: XML,
  body: `<?xml version="1.0" encoding="UTF-8"?><Error><Code>${code}</Code><Message>${code}</Message></Error>`,
});
const listXml = (keys, truncated) =>
  `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>b</Name><IsTruncated>${truncated}</IsTruncated>` +
  keys
    .map((k) => `<Contents><Key>${k}</Key><LastModified>2026-01-02T03:04:05.000Z</LastModified><Size>${k.length}</Size></Contents>`)
    .join("") +
  `</ListBucketResult>`;

/** Local server; `answer(request)` returns { status, headers, body } and every request is recorded. */
async function server(answer) {
  const requests = [];
  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const url = new URL(req.url, "http://x");
      const request = { method: req.method, path: url.pathname, query: url.searchParams, headers: req.headers, body: Buffer.concat(chunks) };
      requests.push(request);
      const { status = 200, headers = {}, body = "" } = answer(request, requests.length) ?? {};
      res.writeHead(status, headers);
      res.end(req.method === "HEAD" ? undefined : body);
    });
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const client = createObjectS3Client({
    endpoint: `http://127.0.0.1:${srv.address().port}`,
    region: "us-east-1",
    accessKeyId: "k",
    secretAccessKey: "s",
  });
  return {
    requests,
    client,
    store: new ObjectStore(client, "b"),
    close: () => {
      client.destroy();
      srv.closeAllConnections?.();
      return new Promise((r) => srv.close(r));
    },
  };
}

async function withServer(answer, run) {
  const s = await server(answer);
  try {
    await run(s);
  } finally {
    await s.close();
  }
}

const checksumHeaders = (headers) =>
  Object.keys(headers).filter((h) => h.startsWith("x-amz-checksum-") || h.startsWith("x-amz-sdk-checksum-"));

test("sdk put: PUT /b/key with the body and content type, no checksum headers, not aws-chunked", () =>
  withServer(() => ({}), async ({ store, requests }) => {
    await store.put("g/1/a", Buffer.from("hello world"), "text/plain");
    assert.equal(requests.length, 1);
    const r = requests[0];
    assert.equal(r.method, "PUT");
    assert.equal(r.path, "/b/g/1/a");
    assert.equal(r.headers["content-type"], "text/plain");
    assert.equal(r.body.toString(), "hello world");
    assert.deepEqual(checksumHeaders(r.headers), []);
    assert.equal(r.headers["content-encoding"]?.includes("aws-chunked") ?? false, false);
    assert.equal(r.headers["x-amz-content-sha256"]?.startsWith("STREAMING") ?? false, false);
  }));

test("sdk get: returns the bytes of a found object", () =>
  withServer(() => ({ body: "payload" }), async ({ store, requests }) => {
    assert.deepEqual(await store.get("g/1/a"), Buffer.from("payload"));
    assert.equal(requests[0].method, "GET");
    assert.equal(requests[0].path, "/b/g/1/a");
  }));

test("sdk get: 404 NoSuchKey is null", () =>
  withServer(() => s3Error(404, "NoSuchKey"), async ({ store }) => {
    assert.equal(await store.get("missing"), null);
  }));

test("sdk get: another error (403) is thrown", () =>
  withServer(() => s3Error(403, "AccessDenied"), async ({ store }) => {
    await assert.rejects(store.get("k"), (e) => e.name === "AccessDenied");
  }));

test("sdk has: HEAD 200 is true, HEAD 404 is false", async () => {
  await withServer(() => ({ status: 200 }), async ({ store, requests }) => {
    assert.equal(await store.has("k"), true);
    assert.equal(requests[0].method, "HEAD");
    assert.equal(requests[0].path, "/b/k");
  });
  await withServer(() => ({ status: 404 }), async ({ store }) => {
    assert.equal(await store.has("k"), false);
  });
});

test("sdk has: a 403 is thrown", () =>
  withServer(() => ({ status: 403 }), async ({ store }) => {
    await assert.rejects(store.has("k"));
  }));

test("sdk list: one page has the keys, lastModified in ms, size, prefix and max-keys sent, and no next", () =>
  withServer(() => ({ headers: XML, body: listXml(["g/1/a", "g/1/bb"], false) }), async ({ store, requests }) => {
    const page = await store.list("g/1/", { limit: 50 });
    assert.deepEqual(page, {
      keys: [
        { key: "g/1/a", lastModified: Date.parse("2026-01-02T03:04:05.000Z"), size: 5 },
        { key: "g/1/bb", lastModified: Date.parse("2026-01-02T03:04:05.000Z"), size: 6 },
      ],
    });
    const q = requests[0].query;
    assert.equal(requests[0].method, "GET");
    assert.equal(q.get("list-type"), "2");
    assert.equal(q.get("prefix"), "g/1/");
    assert.equal(q.get("max-keys"), "50");
    assert.equal(q.get("start-after"), null);
  }));

test("sdk list: two pages, the second asked with start-after = next, the last without next", () =>
  withServer(
    (req) =>
      req.query.get("start-after") === "g/1/b"
        ? { headers: XML, body: listXml(["g/1/c"], false) }
        : { headers: XML, body: listXml(["g/1/a", "g/1/b"], true) },
    async ({ store, requests }) => {
      const first = await store.list("g/1/", { limit: 2 });
      assert.deepEqual(first.keys.map((k) => k.key), ["g/1/a", "g/1/b"]);
      assert.equal(first.next, "g/1/b");
      const second = await store.list("g/1/", { limit: 2, after: first.next });
      assert.deepEqual(second.keys.map((k) => k.key), ["g/1/c"]);
      assert.equal(second.next, undefined);
      assert.equal(requests.length, 2);
      assert.equal(requests[1].query.get("start-after"), "g/1/b");
    },
  ));

test("sdk deleteMany: Content-MD5 is present and equals the body's MD5, no checksum headers, keys escaped", () =>
  withServer(
    () => ({ headers: XML, body: '<?xml version="1.0"?><DeleteResult></DeleteResult>' }),
    async ({ store, requests }) => {
      await store.deleteMany(["g/1/a", "g/1/b&c"]);
      assert.equal(requests.length, 1);
      const r = requests[0];
      assert.equal(r.method, "POST");
      assert.equal(r.query.has("delete"), true);
      assert.ok(r.headers["content-md5"], "Content-MD5 present");
      assert.equal(r.headers["content-md5"], createHash("md5").update(r.body).digest("base64"));
      assert.deepEqual(checksumHeaders(r.headers), []);
      assert.equal(r.headers["content-encoding"]?.includes("aws-chunked") ?? false, false);
      const xml = r.body.toString("utf8");
      assert.deepEqual([...xml.matchAll(/<Key>([^<]*)<\/Key>/g)].map((m) => m[1]), ["g/1/a", "g/1/b&amp;c"]);
      assert.match(xml, /<Quiet>true<\/Quiet>/);
    },
  ));

test("sdk deleteMany: a per-key Error in the answer is thrown", () =>
  withServer(
    () => ({
      headers: XML,
      body: '<?xml version="1.0"?><DeleteResult><Error><Key>g/1/a</Key><Code>AccessDenied</Code><Message>no</Message></Error></DeleteResult>',
    }),
    async ({ store }) => {
      await assert.rejects(store.deleteMany(["g/1/a"]), /g\/1\/a \(AccessDenied: no\)/);
    },
  ));

test("sdk ensureBucket: an existing bucket (HEAD 200) is left alone", () =>
  withServer(() => ({}), async ({ store, requests }) => {
    await store.ensureBucket();
    assert.deepEqual(requests.map((r) => `${r.method} ${r.path}`), ["HEAD /b/"]);
  }));

test("sdk ensureBucket: a missing bucket (HEAD 404) is created with PUT", () =>
  withServer((req) => (req.method === "HEAD" ? { status: 404 } : {}), async ({ store, requests }) => {
    await store.ensureBucket();
    assert.deepEqual(requests.map((r) => `${r.method} ${r.path}`), ["HEAD /b/", "PUT /b/"]);
  }));

test("sdk ensureBucket: BucketAlreadyOwnedByYou on create is success", () =>
  withServer((req) => (req.method === "HEAD" ? { status: 404 } : s3Error(409, "BucketAlreadyOwnedByYou")), async ({ store }) => {
    await store.ensureBucket();
  }));

test("sdk ensureBucket: BucketAlreadyExists on create is thrown", () =>
  withServer((req) => (req.method === "HEAD" ? { status: 404 } : s3Error(409, "BucketAlreadyExists")), async ({ store }) => {
    await assert.rejects(store.ensureBucket(), (e) => e.name === "BucketAlreadyExists");
  }));

test("a client from createObjectS3Client builds the stack of every command type (no 'not found when adding' error)", () =>
  withServer(
    () => ({ headers: XML, body: listXml([], false) }),
    async ({ client, requests }) => {
      const commands = [
        new PutObjectCommand({ Bucket: "b", Key: "k", Body: Buffer.from("x") }),
        new GetObjectCommand({ Bucket: "b", Key: "k" }),
        new HeadObjectCommand({ Bucket: "b", Key: "k" }),
        new ListObjectsV2Command({ Bucket: "b" }),
        new DeleteObjectCommand({ Bucket: "b", Key: "k" }),
        new DeleteObjectsCommand({ Bucket: "b", Delete: { Objects: [{ Key: "k" }] } }),
        new HeadBucketCommand({ Bucket: "b" }),
        new CreateBucketCommand({ Bucket: "b" }),
      ];
      for (const command of commands) {
        const name = command.constructor.name;
        try {
          await client.send(command);
        } catch (error) {
          assert.doesNotMatch(String(error?.message), /not found when adding/, `${name} stack`);
          assert.doesNotMatch(String(error?.message), /middleware/i, `${name} stack`);
        }
      }
      assert.equal(requests.length, commands.length, "every command reached the server");
      // The MD5 fallback is only on DeleteObjects.
      const withMd5 = requests.filter((r) => r.headers["content-md5"]);
      assert.deepEqual(withMd5.map((r) => r.method), ["POST"]);
    },
  ));

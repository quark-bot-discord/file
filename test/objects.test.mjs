/**
 * ObjectStore has, list, deleteMany and ensureBucket. S3 is an in-memory map
 * that answers the commands the store sends the way S3 does (paging by
 * StartAfter and MaxKeys, 1000 keys per DeleteObjects, 404 for a missing
 * object or bucket).
 */
import { test } from "node:test";
import assert from "node:assert/strict";

const { ObjectStore } = await import("../dist/src/objects/index.js");

function s3Error(name, status) {
  const error = new Error(name);
  error.name = name;
  error.$metadata = { httpStatusCode: status };
  return error;
}

/** Map-backed bucket. `fail` makes a command throw; `deleteErrors` fills the Errors of an answer. */
function fakeS3({ buckets = ["b"], fail = {}, deleteErrors = () => undefined } = {}) {
  const objects = new Map();
  const sent = [];
  const client = {
    objects,
    sent,
    buckets: new Set(buckets),
    async send(command) {
      const name = command.constructor.name;
      const input = command.input;
      sent.push({ name, input });
      if (fail[name]) throw fail[name];
      if (name === "HeadObjectCommand") {
        if (!objects.has(input.Key)) throw s3Error("NotFound", 404);
        return {};
      }
      if (name === "ListObjectsV2Command") {
        const keys = [...objects.keys()]
          .filter((k) => k.startsWith(input.Prefix) && (!input.StartAfter || k > input.StartAfter))
          .sort();
        const page = keys.slice(0, input.MaxKeys);
        return {
          Contents: page.map((Key) => ({ Key, ...objects.get(Key) })),
          IsTruncated: keys.length > page.length,
        };
      }
      if (name === "DeleteObjectsCommand") {
        for (const { Key } of input.Delete.Objects) objects.delete(Key);
        const Errors = deleteErrors(input);
        return Errors ? { Errors } : {};
      }
      if (name === "HeadBucketCommand") {
        if (!client.buckets.has(input.Bucket)) throw s3Error("NotFound", 404);
        return {};
      }
      if (name === "CreateBucketCommand") {
        client.buckets.add(input.Bucket);
        return {};
      }
      throw new Error(`unexpected ${name}`);
    },
  };
  return client;
}

const put = (client, key, size = 1, at = 1_700_000_000_000) =>
  client.objects.set(key, { Size: size, LastModified: new Date(at) });

// ------------------------------------------------------------------- has

test("has: true when the object is there, false on 404", async () => {
  const client = fakeS3();
  put(client, "g/1/m/a");
  const store = new ObjectStore(client, "b");
  assert.equal(await store.has("g/1/m/a"), true);
  assert.equal(await store.has("g/1/m/none"), false);
  assert.deepEqual(client.sent[0], { name: "HeadObjectCommand", input: { Bucket: "b", Key: "g/1/m/a" } });
});

test("has: false on NoSuchKey and on a bare 404 status", async () => {
  for (const error of [s3Error("NoSuchKey", 404), { $metadata: { httpStatusCode: 404 } }]) {
    const store = new ObjectStore(fakeS3({ fail: { HeadObjectCommand: error } }), "b");
    assert.equal(await store.has("k"), false);
  }
});

test("has: any other error is thrown", async () => {
  for (const error of [s3Error("AccessDenied", 403), s3Error("InternalError", 500), new Error("socket hang up")]) {
    const store = new ObjectStore(fakeS3({ fail: { HeadObjectCommand: error } }), "b");
    await assert.rejects(store.has("k"), (thrown) => thrown === error);
  }
});

// ------------------------------------------------------------------ list

test("list: empty prefix result is an empty page without next", async () => {
  const store = new ObjectStore(fakeS3(), "b");
  assert.deepEqual(await store.list("g/1/"), { keys: [] });
});

test("list: a response without Contents is an empty page", async () => {
  const client = fakeS3();
  client.send = async () => ({ IsTruncated: false });
  assert.deepEqual(await new ObjectStore(client, "b").list("x"), { keys: [] });
});

test("list: keys of the prefix only, with lastModified in ms and size, default limit 1000", async () => {
  const client = fakeS3();
  put(client, "g/1/m/b", 20, 1_700_000_002_000);
  put(client, "g/1/m/a", 10, 1_700_000_001_000);
  put(client, "g/2/m/c", 30);
  const store = new ObjectStore(client, "b");
  assert.deepEqual(await store.list("g/1/"), {
    keys: [
      { key: "g/1/m/a", lastModified: 1_700_000_001_000, size: 10 },
      { key: "g/1/m/b", lastModified: 1_700_000_002_000, size: 20 },
    ],
  });
  assert.deepEqual(client.sent[0].input, { Bucket: "b", Prefix: "g/1/", MaxKeys: 1000 });
});

test("list: pages with next and after until the last page has no next", async () => {
  const client = fakeS3();
  for (let i = 0; i < 5; i++) put(client, `p/${i}`);
  const store = new ObjectStore(client, "b");
  const seen = [];
  const pageSizes = [];
  let after;
  do {
    const page = await store.list("p/", { after, limit: 2 });
    pageSizes.push(page.keys.length);
    seen.push(...page.keys.map((k) => k.key));
    after = page.next;
  } while (after);
  assert.deepEqual(seen, ["p/0", "p/1", "p/2", "p/3", "p/4"]);
  assert.deepEqual(pageSizes, [2, 2, 1]);
  assert.equal(client.sent[1].input.StartAfter, "p/1");
});

test("list: a page that ends exactly at the last key has no next", async () => {
  const client = fakeS3();
  put(client, "p/0");
  put(client, "p/1");
  const page = await new ObjectStore(client, "b").list("p/", { limit: 2 });
  assert.equal(page.keys.length, 2);
  assert.equal("next" in page, false);
});

test("list: StartAfter is not sent without after", async () => {
  const client = fakeS3();
  await new ObjectStore(client, "b").list("p/", { limit: 5 });
  assert.equal("StartAfter" in client.sent[0].input, false);
  assert.equal(client.sent[0].input.MaxKeys, 5);
});

test("list: a missing LastModified or Size becomes 0, a key-less entry is skipped, a truncated empty page has no next", async () => {
  const client = fakeS3();
  client.send = async () => ({ Contents: [{ Key: "a" }, {}], IsTruncated: false });
  assert.deepEqual(await new ObjectStore(client, "b").list("a"), { keys: [{ key: "a", lastModified: 0, size: 0 }] });
  client.send = async () => ({ Contents: [], IsTruncated: true });
  assert.deepEqual(await new ObjectStore(client, "b").list("a"), { keys: [] });
});

test("list: limit must be an integer from 1 to 1000 (no request is sent otherwise)", async () => {
  const client = fakeS3();
  const store = new ObjectStore(client, "b");
  for (const limit of [0, -1, 1001, 1.5, NaN, Infinity]) {
    await assert.rejects(store.list("p/", { limit }), RangeError);
  }
  await store.list("p/", { limit: 1 });
  await store.list("p/", { limit: 1000 });
  assert.equal(client.sent.length, 2);
});

test("list: S3 errors are thrown", async () => {
  const error = s3Error("AccessDenied", 403);
  const store = new ObjectStore(fakeS3({ fail: { ListObjectsV2Command: error } }), "b");
  await assert.rejects(store.list("p/"), (thrown) => thrown === error);
});

// ------------------------------------------------------------ deleteMany

const keysOf = (n) => Array.from({ length: n }, (_, i) => `k/${String(i).padStart(5, "0")}`);
const deleteCalls = (client) => client.sent.filter((c) => c.name === "DeleteObjectsCommand");

test("deleteMany: an empty list sends nothing", async () => {
  const client = fakeS3();
  await new ObjectStore(client, "b").deleteMany([]);
  assert.equal(client.sent.length, 0);
});

test("deleteMany: a few keys are one call, quiet, and are gone; missing keys are fine", async () => {
  const client = fakeS3();
  put(client, "a");
  put(client, "b");
  put(client, "keep");
  await new ObjectStore(client, "b").deleteMany(["a", "b", "never-there"]);
  assert.deepEqual([...client.objects.keys()], ["keep"]);
  const calls = deleteCalls(client);
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].input, {
    Bucket: "b",
    Delete: { Objects: [{ Key: "a" }, { Key: "b" }, { Key: "never-there" }], Quiet: true },
  });
});

test("deleteMany: exactly 1000 keys is one call", async () => {
  const client = fakeS3();
  keysOf(1000).forEach((k) => put(client, k));
  await new ObjectStore(client, "b").deleteMany(keysOf(1000));
  assert.deepEqual(deleteCalls(client).map((c) => c.input.Delete.Objects.length), [1000]);
  assert.equal(client.objects.size, 0);
});

test("deleteMany: 1001 keys is two calls (1000 then 1), 2000 is two, 2001 is three", async () => {
  for (const [n, sizes] of [[1001, [1000, 1]], [2000, [1000, 1000]], [2001, [1000, 1000, 1]]]) {
    const client = fakeS3();
    keysOf(n).forEach((k) => put(client, k));
    await new ObjectStore(client, "b").deleteMany(keysOf(n));
    assert.deepEqual(deleteCalls(client).map((c) => c.input.Delete.Objects.length), sizes);
    assert.equal(client.objects.size, 0);
  }
});

test("deleteMany: a per-key error in the answer throws and later batches are not sent", async () => {
  const client = fakeS3({
    deleteErrors: (input) =>
      input.Delete.Objects.some((o) => o.Key === "k/00003")
        ? [{ Key: "k/00003", Code: "AccessDenied", Message: "no" }, { Key: "k/00004", Code: "InternalError" }]
        : undefined,
  });
  const keys = keysOf(1001);
  keys.forEach((k) => put(client, k));
  await assert.rejects(
    new ObjectStore(client, "b").deleteMany(keys),
    /Could not delete 2 object\(s\); first: k\/00003 \(AccessDenied: no\)/,
  );
  assert.equal(deleteCalls(client).length, 1);
});

test("deleteMany: an error without code or message still throws", async () => {
  const client = fakeS3({ deleteErrors: () => [{ Key: "x" }] });
  await assert.rejects(new ObjectStore(client, "b").deleteMany(["x"]), /first: x \(unknown\)/);
});

test("deleteMany: a failing call is thrown", async () => {
  const error = s3Error("InternalError", 500);
  const store = new ObjectStore(fakeS3({ fail: { DeleteObjectsCommand: error } }), "b");
  await assert.rejects(store.deleteMany(["a"]), (thrown) => thrown === error);
});

// ---------------------------------------------------------- ensureBucket

test("ensureBucket: an existing bucket is left alone", async () => {
  const client = fakeS3();
  await new ObjectStore(client, "b").ensureBucket();
  assert.deepEqual(client.sent.map((c) => c.name), ["HeadBucketCommand"]);
});

test("ensureBucket: a missing bucket is created (NotFound, NoSuchBucket and bare 404)", async () => {
  for (const error of [s3Error("NotFound", 404), s3Error("NoSuchBucket", 404), { $metadata: { httpStatusCode: 404 } }]) {
    const client = fakeS3({ fail: { HeadBucketCommand: error } });
    await new ObjectStore(client, "new-bucket").ensureBucket();
    assert.deepEqual(client.sent.map((c) => c.name), ["HeadBucketCommand", "CreateBucketCommand"]);
    assert.deepEqual(client.sent[1].input, { Bucket: "new-bucket" });
  }
});

test("ensureBucket: with a real missing bucket the fake ends with the bucket there", async () => {
  const client = fakeS3({ buckets: [] });
  await new ObjectStore(client, "fresh").ensureBucket();
  assert.equal(client.buckets.has("fresh"), true);
});

test("ensureBucket: any other error is thrown and nothing is created", async () => {
  for (const error of [s3Error("AccessDenied", 403), s3Error("InternalError", 500), new Error("ECONNREFUSED")]) {
    const client = fakeS3({ fail: { HeadBucketCommand: error } });
    await assert.rejects(new ObjectStore(client, "b").ensureBucket(), (thrown) => thrown === error);
    assert.equal(client.sent.some((c) => c.name === "CreateBucketCommand"), false);
  }
});

test("ensureBucket: a failing CreateBucket is thrown", async () => {
  const error = s3Error("InternalError", 500);
  const client = fakeS3({ buckets: [], fail: { CreateBucketCommand: error } });
  await assert.rejects(new ObjectStore(client, "b").ensureBucket(), (thrown) => thrown === error);
});

test("ensureBucket: BucketAlreadyOwnedByYou (lost a race with another pod) is success", async () => {
  const client = fakeS3({ buckets: [], fail: { CreateBucketCommand: s3Error("BucketAlreadyOwnedByYou", 409) } });
  await new ObjectStore(client, "b").ensureBucket();
  assert.deepEqual(client.sent.map((c) => c.name), ["HeadBucketCommand", "CreateBucketCommand"]);
});

test("ensureBucket: BucketAlreadyExists (owned by someone else) is thrown", async () => {
  const error = s3Error("BucketAlreadyExists", 409);
  const client = fakeS3({ buckets: [], fail: { CreateBucketCommand: error } });
  await assert.rejects(new ObjectStore(client, "b").ensureBucket(), (thrown) => thrown === error);
});

// ------------------------------------------- real SDK against a local server

const { createHash } = await import("node:crypto");
const http = await import("node:http");
const { createObjectS3Client } = await import("../dist/src/objects/index.js");

/** Local HTTP server that records raw requests and answers like S3 would. */
async function recordingServer() {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      requests.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks) });
      res.setHeader("content-type", "application/xml");
      if (req.method === "POST") res.end('<?xml version="1.0"?><DeleteResult><Deleted><Key>x</Key></Deleted></DeleteResult>');
      else res.end();
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const endpoint = `http://127.0.0.1:${server.address().port}`;
  const client = createObjectS3Client({ endpoint, region: "us-east-1", accessKeyId: "k", secretAccessKey: "s" });
  return { requests, client, close: () => { client.destroy(); server.closeAllConnections?.(); return new Promise((r) => server.close(r)); } };
}

const checksumHeaders = (headers) =>
  Object.keys(headers).filter((h) => h.startsWith("x-amz-checksum-") || h === "x-amz-sdk-checksum-algorithm");

test("real SDK: deleteMany sends Content-MD5 of the body, no checksum headers, valid XML keys", async () => {
  const s = await recordingServer();
  try {
    await new ObjectStore(s.client, "b").deleteMany(["g/1/a", "g/1/b&c"]);
    assert.equal(s.requests.length, 1);
    const r = s.requests[0];
    assert.equal(r.method, "POST");
    assert.match(r.url, /\?delete/);
    assert.equal(r.headers["content-md5"], createHash("md5").update(r.body).digest("base64"));
    assert.deepEqual(checksumHeaders(r.headers), []);
    assert.equal(r.headers["content-encoding"]?.includes("aws-chunked") ?? false, false);
    const xml = r.body.toString("utf8");
    assert.match(xml, /^<\?xml[^>]*\?>\s*<Delete[ >]/);
    assert.deepEqual([...xml.matchAll(/<Key>([^<]*)<\/Key>/g)].map((m) => m[1]), ["g/1/a", "g/1/b&amp;c"]);
    assert.match(xml, /<Quiet>true<\/Quiet>/);
  } finally {
    await s.close();
  }
});

test("real SDK: put sends no checksum header and the body is not aws-chunked", async () => {
  const s = await recordingServer();
  try {
    await new ObjectStore(s.client, "b").put("g/1/a", Buffer.from("hello world"), "text/plain");
    const r = s.requests[0];
    assert.equal(r.method, "PUT");
    assert.deepEqual(checksumHeaders(r.headers), []);
    assert.equal(r.headers["content-encoding"]?.includes("aws-chunked") ?? false, false);
    assert.equal(r.headers["x-amz-content-sha256"]?.startsWith("STREAMING"), false);
    assert.equal(r.headers["x-amz-decoded-content-length"], undefined);
    assert.equal(r.body.toString(), "hello world");
  } finally {
    await s.close();
  }
});

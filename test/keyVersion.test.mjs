/**
 * Round trip through downloadFile -> stored bytes -> fetchFile, for both key
 * derivations. S3 is replaced by an in-memory map; the download, compression
 * and encryption are the real code.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { randomBytes } from "node:crypto";
import { Readable, Writable } from "node:stream";
import { S3Client } from "@aws-sdk/client-s3";

/** Metadata without the size every stored copy now records (`sz`). */
const meta = (m) => {
  if (!m) return undefined;
  const { sz, ...rest } = m;
  return Object.keys(rest).length ? rest : undefined;
};


// The constructor sends a lifecycle rule to the bucket; there is no bucket here.
S3Client.prototype.send = async () => ({});

const { default: FileStorage } = await import("../dist/src/index.js");

const original = randomBytes(300_000);
let server;
let url;

before(async () => {
  server = http.createServer((_req, res) => {
    res.setHeader("content-type", "application/octet-stream");
    res.end(original);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  url = `http://127.0.0.1:${server.address().port}/attachments/2/3/file.bin`;
});

after(() => server.close());

/** A FileStorage whose uploads and reads go to `store` instead of S3. */
function storage(store, encryptionSecret) {
  const fs = new FileStorage({
    s3Url: "http://s3.invalid/",
    s3FileBucket: "files",
    s3AccessKeyId: "x",
    s3SecretAccessKey: "y",
    s3Region: "r",
    encryptionSecret,
  });
  fs.uploadStream = ({ Key, Metadata }) => {
    const chunks = [];
    let done;
    const promise = new Promise((resolve) => (done = resolve));
    const writeStream = new Writable({
      write(chunk, _enc, cb) {
        chunks.push(chunk);
        cb();
      },
      final(cb) {
        store.set(Key, { body: Buffer.concat(chunks), Metadata });
        cb();
        done();
      },
    });
    return { writeStream, promise };
  };
  fs.fetchFileRaw = async (_bucket, Key) => {
    const object = store.get(Key);
    if (!object) throw new Error("NoSuchKey");
    const Body = Readable.from([object.body]);
    fs.lastBody = Body;
    return {
      Body,
      ContentLength: object.body.length,
      Metadata: object.Metadata,
    };
  };
  return fs;
}

async function read(stream) {
  const chunks = [];
  for await (const chunk of stream) chunks.push(chunk);
  return Buffer.concat(chunks);
}

const ids = ["1", "2", "3", original.length];
const save = (fs, key = null, extended = false) =>
  fs.downloadFile(url, ids[0], ids[1], ids[2], 0, ids[3], false, key, extended);
const load = (fs, key = null, extended = false) =>
  fs.fetchFile(ids[0], ids[1], ids[2], ids[3], false, key, extended);

test("no secret: version 1, no metadata, round trips", async () => {
  delete process.env.FILE_ENCRYPTION_SECRET;
  const store = new Map();
  const fs = storage(store);
  await save(fs);
  const [object] = [...store.values()];
  assert.deepEqual(object.Metadata, { sz: String(original.length) });
  assert.deepEqual(await read((await load(fs)).stream), original);
});

test("secret: version 2 is marked, round trips, and differs from version 1", async () => {
  const v1 = new Map();
  await save(storage(v1));
  const v2 = new Map();
  const fs = storage(v2, "secret-a");
  await save(fs);
  const [name] = [...v2.keys()];
  assert.deepEqual(v2.get(name).Metadata, { kv: "2", sz: String(original.length) });
  assert.equal([...v1.keys()][0], name, "object name must not change");
  assert.notDeepEqual(v2.get(name).body, v1.get(name).body);
  assert.deepEqual(await read((await load(fs)).stream), original);
});

test("secret holder still reads a version 1 object", async () => {
  const store = new Map();
  await save(storage(store));
  const fs = storage(store, "secret-a");
  assert.deepEqual(await read((await load(fs)).stream), original);
});

test("version 2 object without the secret is refused, not garbled", async () => {
  const store = new Map();
  await save(storage(store, "secret-a"));
  const reader = storage(store);
  await assert.rejects(load(reader), /FILE_ENCRYPTION_SECRET/);
  assert.equal(
    reader.lastBody.destroyed,
    true,
    "response body must be released",
  );
});

test("version 2 object with the wrong secret does not yield the file", async () => {
  const store = new Map();
  await save(storage(store, "secret-a"));
  let result;
  try {
    result = await read((await load(storage(store, "secret-b"))).stream);
  } catch {
    return; // decrypt or decompress failed, as expected
  }
  assert.notDeepEqual(result, original);
});

test("env var is the fallback for the option", async () => {
  process.env.FILE_ENCRYPTION_SECRET = "from-env";
  const store = new Map();
  await save(storage(store));
  assert.deepEqual(meta([...store.values()][0].Metadata), { kv: "2" });
  delete process.env.FILE_ENCRYPTION_SECRET;
});

test("keyed objects (assets) stay on version 1 even with a secret", async () => {
  const store = new Map();
  const fs = storage(store, "secret-a");
  await save(fs, "mavatar", true);
  // No version, only the note that it is no image.
  assert.deepEqual(meta([...store.values()][0].Metadata), { scan: "not_image" });
  // asset-storage-node hands out keys with the 4-argument call:
  const legacy = fs.getEncryptionKeys(ids[0], ids[1], ids[2], ids[3]);
  const plain = storage(new Map()).getEncryptionKeys(
    ids[0],
    ids[1],
    ids[2],
    ids[3],
  );
  assert.deepEqual(legacy, plain);
  assert.deepEqual(
    await read((await load(fs, "mavatar", true)).stream),
    original,
  );
});

test("file/attachments: finds, reads back (with and without the recorded size) and deletes a stored copy", async () => {
  const { AttachmentStore, storedNames, attachmentFromUrl } = await import("../dist/src/attachments/index.js");
  const store = new Map();
  await save(storage(store, undefined));
  const client = {
    async send(command) {
      const { Key } = command.input;
      const object = store.get(Key);
      const kind = command.constructor.name;
      if (kind === "DeleteObjectCommand") { store.delete(Key); return {}; }
      if (!object) throw Object.assign(new Error("NotFound"), { name: "NotFound" });
      if (kind === "HeadObjectCommand") return { Metadata: object.Metadata };
      return { Body: Readable.from([object.body]), Metadata: object.Metadata };
    },
  };
  const ref = { guildId: ids[0], channelId: ids[1], attachmentId: ids[2] };
  assert.equal(storedNames(ref).length, 4);
  assert.deepEqual(attachmentFromUrl("https://cdn.discordapp.com/attachments/123456789012345678/223456789012345678/a.png?x=1"), {
    channelId: "123456789012345678", attachmentId: "223456789012345678",
  });
  const files = new AttachmentStore(client, "b");
  const [found] = await files.find(ref);
  assert.equal(found.size, original.length);
  assert.equal(found.keyVersion, 1);
  const read1 = await files.read(ref);
  assert.deepEqual(read1.bytes, original);
  // An older copy, without the size: the wrong one is tried first, then the right one.
  const name = [...store.keys()][0];
  store.get(name).Metadata = {};
  assert.equal((await files.read(ref)).bytes, null);
  assert.deepEqual((await files.read(ref, [12345, original.length])).bytes, original);
  assert.deepEqual(await files.delete(ref), [name]);
  assert.deepEqual(await files.find(ref), []);
});

test("file/attachments: a withheld copy that still has its bytes can be read for the quarantine, a marker cannot", async () => {
  const { AttachmentStore } = await import("../dist/src/attachments/index.js");
  const store = new Map();
  await save(storage(store, undefined));
  const [object] = store.values();
  object.Metadata = { ...object.Metadata, withheld: "csam" };
  const client = {
    async send(command) {
      const stored = store.get(command.input.Key);
      if (!stored) throw Object.assign(new Error("NotFound"), { name: "NotFound" });
      return {
        Metadata: stored.Metadata,
        ContentLength: stored.body.length,
        Body: Readable.from([stored.body]),
      };
    },
  };
  const ref = { guildId: ids[0], channelId: ids[1], attachmentId: ids[2] };
  const files = new AttachmentStore(client, "b");
  const [found] = await files.find(ref);
  assert.equal(found.withheld, "csam");
  assert.equal(found.hasFile, true);
  assert.deepEqual((await files.read(ref)).bytes, original);
  object.body = Buffer.alloc(0);
  assert.equal((await files.find(ref))[0].hasFile, undefined);
  assert.deepEqual(await files.read(ref), { bytes: null, tried: [], copies: 0 });
});

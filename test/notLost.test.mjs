/**
 * The ways a message's file could be lost between the post and the delete,
 * with the real S3 client against a local store and a local CDN. Waits go
 * through `files.wait`, which only records them here.
 */
import { after, afterEach, before, beforeEach, mock, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import http from "node:http";
import { setImmediate as turn } from "node:timers/promises";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import FileStorage, { FileWithheld, Scanner } from "../dist/src/index.js";
import { downloadFile } from "../dist/src/core/downloadFile.js";

const GUILD = "300000000000000001";
const CHANNEL = "400000000000000001";
const OLD = "600000000000000001";
const snowflake = (age = 0) =>
  String((BigInt(Date.now() - age) - 1420070400000n) << 22n);

setFlagsFromString("--expose-gc");
const gc = runInNewContext("gc");

const PNG = Buffer.concat([
  Buffer.from("89504e470d0a1a0a", "hex"),
  randomBytes(300_000),
]);
const BIG = randomBytes(12_000_000);

let cdn, store, files, cdnUrl;
let objects, reads, hits, plan, waits, uncaught, onWait;
let refuse, parts, started, aborted;

const listen = (server) =>
  new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve(server.address().port)),
  );
const onUncaught = (error) => uncaught.push(error);

/** What the CDN does for one request. */
const whole =
  (body, type = "image/png") =>
  (res) => {
    res.writeHead(200, { "content-type": type, "content-length": body.length });
    res.end(body);
  };
const status = (code, headers) => (res) => {
  res.writeHead(code, headers);
  res.end();
};
/** Half of the body, then the connection is reset, or closed cleanly. */
const cut =
  (body, how = "destroy", type = "image/png") =>
  (res) => {
    res.writeHead(200, {
      "content-type": type,
      "content-length": body.length,
      connection: "close",
    });
    res.write(body.subarray(0, body.length / 2), () => res.socket[how]());
  };

before(async () => {
  process.on("uncaughtException", onUncaught);
  cdn = http.createServer((req, res) => {
    hits++;
    (plan.length > 1 ? plan.shift() : plan[0])(res);
  });
  store = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      const url = new URL(req.url, "http://x");
      if (url.searchParams.has("lifecycle")) return res.end();
      const name = url.pathname.split("/").pop();
      const body = Buffer.concat(chunks);
      const metadata = Object.fromEntries(
        Object.entries(req.headers).filter(([h]) =>
          h.startsWith("x-amz-meta-"),
        ),
      );
      const fail = (code, error) => {
        res.writeHead(code, { "content-type": "application/xml" });
        res.end(`<Error><Code>${error}</Code></Error>`);
      };
      if (req.method === "HEAD") {
        const object = objects.get(name);
        res.writeHead(object ? 200 : 404, object?.metadata);
        return res.end();
      }
      if (req.method === "GET") {
        reads.push(name);
        const object = objects.get(name);
        if (!object) return fail(404, "NoSuchKey");
        res.writeHead(200, {
          ...object.metadata,
          "content-length": object.body.length,
        });
        return res.end(object.body);
      }
      const operation =
        req.method === "DELETE"
          ? "abort"
          : url.searchParams.has("uploads")
            ? "create"
            : url.searchParams.has("partNumber")
              ? "part"
              : req.method === "POST"
                ? "complete"
                : "put";
      if (refuse[operation] > 0) {
        refuse[operation]--;
        return fail(503, "SlowDown");
      }
      if (operation === "abort") {
        aborted++;
        res.writeHead(204);
        return res.end();
      }
      if (operation === "create") {
        started++;
        parts = { metadata, list: [] };
        return res.end(
          "<InitiateMultipartUploadResult><UploadId>u</UploadId></InitiateMultipartUploadResult>",
        );
      }
      if (operation === "part") {
        parts.list[url.searchParams.get("partNumber") - 1] = body;
        res.writeHead(200, { etag: '"e"' });
        return res.end();
      }
      if (operation === "complete") {
        objects.set(name, {
          metadata: parts.metadata,
          body: Buffer.concat(parts.list),
        });
        return res.end(
          '<CompleteMultipartUploadResult><ETag>"e"</ETag></CompleteMultipartUploadResult>',
        );
      }
      objects.set(name, { metadata, body });
      res.writeHead(200, { etag: '"e"' });
      res.end();
    });
  });
  cdnUrl = `http://127.0.0.1:${await listen(cdn)}/file.png`;
  files = new FileStorage({
    s3Url: `http://127.0.0.1:${await listen(store)}/`,
    s3FileBucket: "files",
    s3AccessKeyId: "k",
    s3SecretAccessKey: "s",
    s3Region: "us-east-1",
    fileExpirationDaysStandard: 7,
    fileExpirationDaysExtended: 30,
    fileExpirationDaysUltraExtended: 90,
    scanner: null,
  });
});

after(() => {
  process.removeListener("uncaughtException", onUncaught);
  for (const server of [cdn, store]) {
    server.closeAllConnections();
    server.close();
  }
  files.uploadConnections.destroy();
});

beforeEach(() => {
  objects = new Map();
  reads = [];
  hits = 0;
  plan = [whole(PNG)];
  waits = [];
  uncaught = [];
  refuse = {};
  started = aborted = 0;
  onWait = () => {};
  files.scanner = undefined;
  files.wait = async (ms) => {
    waits.push(ms);
    onWait();
  };
});

afterEach(() => assert.deepEqual(uncaught, []));

const it = (name, run) => test(name, { timeout: 20_000 }, run);

const copy = (id = OLD, body = PNG, { url = cdnUrl, premium = false } = {}) =>
  files.downloadFile(url, GUILD, CHANNEL, id, 0, body.length, premium);

const read = async (id, size, premium = false, key = null) => {
  const file = await files.fetchFile(GUILD, CHANNEL, id, size, premium, key);
  const chunks = [];
  for await (const chunk of file.stream) chunks.push(chunk);
  return { name: file.name, bytes: Buffer.concat(chunks) };
};

const isStored = async (id = OLD, body = PNG) =>
  assert.ok((await read(id, body.length)).bytes.equals(body));

it("a file that arrives 1 s after the first read is found", async () => {
  const id = snowflake();
  await copy(id);
  const [[name, object]] = objects;
  objects.clear();
  let waited = 0;
  onWait = () => {
    waited += waits.at(-1);
    if (waited >= 1000) objects.set(name, object);
  };
  await isStored(id);
  assert.deepEqual(waits, [500, 1000]);
});

it("a recent file that never arrives is given 10 s", async () => {
  await assert.rejects(read(snowflake(), 10), { name: "NoSuchKey" });
  assert.deepEqual(waits, [500, 1000, 2000, 3000, 3500]);
  assert.equal(reads.length, 12);
});

it("an old file, or an id that is no snowflake, fails at once", async () => {
  for (const id of [snowflake(121_000), "1234", "not-an-id"]) {
    reads = [];
    await assert.rejects(read(id, 10), { name: "NoSuchKey" });
    assert.equal(reads.length, 2);
    assert.equal(new Set(reads).size, 2);
  }
  assert.deepEqual(waits, []);
});

it("an asset is asked for once, under its own name only", async () => {
  await assert.rejects(read(snowflake(), 10, false, "icon"), {
    name: "NoSuchKey",
  });
  assert.equal(reads.length, 1);
  assert.match(reads[0], /^icon_0_/);
  assert.deepEqual(waits, []);
});

for (const before of [false, true])
  it(`a file saved with premium ${before} is found after the plan changes`, async () => {
    const id = snowflake();
    await copy(id, PNG, { premium: before });
    const [name] = objects.keys();
    const found = await read(id, PNG.length, !before);
    assert.equal(found.name, name);
    assert.ok(found.bytes.equals(PNG));
    assert.deepEqual(waits, []);
  });

it("a connection reset in the middle of the download is tried again", async () => {
  plan = [cut(PNG), whole(PNG)];
  await copy();
  assert.deepEqual(waits, [1000]);
  await isStored();
});

for (const type of ["image/png", "text/plain"])
  it(`a body that ends before its content-length is not stored (${type})`, async () => {
    plan = [cut(PNG, "end", type), whole(PNG, type)];
    await copy();
    assert.equal(hits, 2);
    await isStored();
  });

it("a 5xx from the CDN is tried again", async () => {
  plan = [status(503), whole(PNG)];
  await copy();
  assert.deepEqual(waits, [1000]);
  await isStored();
});

it("retry-after of a 429 is respected, up to 10 s", async () => {
  plan = [
    status(429, { "retry-after": "5" }),
    status(429, { "retry-after": "600" }),
    whole(PNG),
  ];
  await copy();
  assert.deepEqual(waits, [5000, 10000]);
  await isStored();
});

it("a refused, expired or too large file is not tried again", async () => {
  for (const code of [403, 404]) {
    hits = 0;
    plan = [status(code)];
    await assert.rejects(copy(), new RegExp(`status ${code}`));
    assert.equal(hits, 1);
  }
  hits = 0;
  plan = [status(503)];
  const expired = `${cdnUrl}?ex=${(1_600_000_000).toString(16)}&is=0&hm=0`;
  await assert.rejects(copy(OLD, PNG, { url: expired }), /status 503/);
  assert.equal(hits, 1);
  // The same link, still valid, is tried three times.
  hits = 0;
  const valid = `${cdnUrl}?ex=${(4_000_000_000).toString(16)}&is=0&hm=0`;
  await assert.rejects(copy(OLD, PNG, { url: valid }), /status 503/);
  assert.equal(hits, 3);
  waits = [];
  hits = 0;
  await assert.rejects(
    files.downloadFile(cdnUrl, GUILD, CHANNEL, OLD, 0, 30_000_000, false),
    /File too big/,
  );
  assert.equal(hits, 0);
  assert.deepEqual(waits, []);
});

it("three failures reject, with nothing stored", async () => {
  plan = [cut(PNG)];
  await assert.rejects(copy());
  assert.equal(hits, 3);
  assert.deepEqual(waits, [1000, 3000]);
  assert.equal(objects.size, 0);
});

it("a failed upload is tried again", async () => {
  // The client itself sends a request three times.
  refuse = { put: 3 };
  await copy();
  assert.equal(hits, 2);
  assert.deepEqual(waits, [1000]);
  await isStored();
});

for (const operation of ["part", "complete"])
  it(`a multipart upload whose ${operation} fails is aborted and sent again`, async () => {
    plan = [whole(BIG)];
    refuse = { [operation]: Infinity };
    // The store recovers before the second try.
    onWait = () => (refuse = {});
    await copy(OLD, BIG);
    assert.equal(started, 2);
    assert.equal(aborted, 1);
    await isStored(OLD, BIG);
  });

it("a download cut during a multipart upload leaves nothing unfinished", async () => {
  plan = [cut(BIG)];
  await assert.rejects(copy(OLD, BIG));
  assert.equal(started, 3);
  assert.equal(aborted, 3);
  assert.equal(objects.size, 0);
});

it("a download that stops sending is given up after 30 s", async () => {
  let sent;
  plan = [
    (res) => {
      res.writeHead(200, {
        "content-type": "image/png",
        "content-length": PNG.length,
      });
      res.write(PNG.subarray(0, 1000), () => sent?.());
    },
  ];
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    let next = new Promise((resolve) => (sent = resolve));
    const result = assert.rejects(copy(), /No data for 30 s/);
    for (let attempt = 0; attempt < 3; attempt++) {
      await next;
      next = new Promise((resolve) => (sent = resolve));
      for (let i = 0; i < 50; i++) await turn();
      mock.timers.tick(30_000);
    }
    await result;
    assert.equal(hits, 3);
  } finally {
    mock.timers.reset();
  }
});

for (const body of [PNG.subarray(0, 4000), BIG])
  it(`a slow reader of ${body.length} bytes is not taken for a stopped download`, async () => {
    plan = [whole(body)];
    mock.timers.enable({ apis: ["setTimeout"] });
    try {
      const stream = await downloadFile(cdnUrl, "k".repeat(32), "i".repeat(16));
      for (let i = 0; i < 3; i++) {
        for (let j = 0; j < 200; j++) await turn();
        mock.timers.tick(30_000);
      }
      let length = 0;
      for await (const chunk of stream) length += chunk.length;
      // The indicator byte, then the cipher's padding.
      assert.equal(length, (Math.floor((body.length + 1) / 16) + 1) * 16);
    } finally {
      mock.timers.reset();
    }
  });

/** A scanner whose matcher is a function; the hashing is replaced. */
function scannerThat(matches) {
  const seen = { lookups: 0, reports: 0 };
  files.scanner = new Scanner({
    matcher: {
      name: "test",
      lookup: async () => {
        seen.lookups++;
        return matches ? { category: "csam", matchType: "exact" } : null;
      },
    },
    frameHasher: async () => ({
      frames: [{ hash: Buffer.alloc(32, 1), quality: 100, frame: 0 }],
      total: 1,
    }),
    onDetection: () => seen.reports++,
  });
  mock.method(console, "warn", () => {});
  mock.method(console, "error", () => {});
  return seen;
}

it("a withheld file is reported once and never stored", async () => {
  const seen = scannerThat(true);
  plan = [cut(PNG), status(503), whole(PNG)];
  await assert.rejects(copy(), FileWithheld);
  await turn();
  mock.restoreAll();
  assert.equal(hits, 3);
  assert.equal(seen.reports, 1);
  const [marker] = objects.values();
  assert.equal(objects.size, 1);
  assert.equal(marker.body.length, 0);
  assert.equal(marker.metadata["x-amz-meta-withheld"], "csam");
});

it("a file that matched before the plan changed is not stored when it cannot be checked", async () => {
  scannerThat(true);
  await assert.rejects(copy(OLD, PNG, { premium: true }), FileWithheld);
  const names = [...objects.keys()];
  files.scanner.frameHasher = async () => {
    throw new Error("hasher down");
  };
  files.scanner.cache.clear();
  await assert.rejects(copy(OLD, PNG, { premium: false }), FileWithheld);
  mock.restoreAll();
  assert.deepEqual([...objects.keys()], names);
});

it("a checked image is not kept in memory while the next try waits", async () => {
  scannerThat(false);
  refuse = { put: 3 };
  let held;
  const { uploadFrom } = files;
  files.uploadFrom = function (stream, params) {
    held ??= new WeakRef(stream);
    return uploadFrom.call(this, stream, params);
  };
  let kept;
  files.wait = async () => {
    for (let i = 0; i < 5; i++) await turn();
    gc();
    kept = held.deref();
  };
  try {
    await copy();
  } finally {
    delete files.uploadFrom;
    mock.restoreAll();
  }
  assert.equal(kept, undefined);
});

it("a file checked on a second try is stored as checked", async () => {
  const seen = scannerThat(false);
  plan = [cut(PNG), whole(PNG)];
  await copy();
  mock.restoreAll();
  assert.equal(seen.lookups, 1);
  const [object] = objects.values();
  assert.equal(object.metadata["x-amz-meta-scan"], "clear");
});

it("with the check on, a file that is no image survives a cut download", async () => {
  scannerThat(false);
  plan = [cut(BIG, "destroy", "video/mp4"), whole(BIG, "video/mp4")];
  await copy(OLD, BIG);
  files.scanner = undefined;
  mock.restoreAll();
  await isStored(OLD, BIG);
});

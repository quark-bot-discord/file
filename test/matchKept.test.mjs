/**
 * A match is known, its file reaches the quarantine and no copy of it is
 * handed out again, whatever fails in between. The real S3 client works
 * against a local store; the quarantine's bucket is a map. The "images" are
 * random bytes behind a PNG header, and the hashing is replaced.
 */
import { after, afterEach, before, beforeEach, mock, test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import http from "node:http";
import FileStorage, {
  FileWithheld,
  onScanCount,
  Quarantine,
  Scanner,
  scanCounts,
  scannerFromEnv,
} from "../dist/src/index.js";
import { ArachnidShieldMatcher } from "../dist/src/scan/index.js";

const [GUILD, CHANNEL, FILE, USER, MESSAGE] = [
  "300000000000000001",
  "400000000000000001",
  "600000000000000001",
  "254307281023172608",
  "700000000000000001",
];
const CONTEXT = { message_id: MESSAGE, user_id: USER };
const ANSWER = { classification: "csam", entry: "the-service-says" };
const image = (bytes = 50_000) =>
  Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), randomBytes(bytes)]);
const PICTURE = image();
const hashOf = (file) => createHash("sha256").update(file).digest();

let cdn, store, hook, urls;
/** What the store holds, what it was asked, and what it does before a PUT. */
let objects, puts, beforePut, served;
let alerts, hookAnswer, hookPauses, onAlert;
let lines, counted, stopCounting;
let known, away;
let cdnAsked = 0;
let refusesDeletes = false;
/** Whether the store stops in the middle of this read. */
let stalls;

const listen = (server) =>
  new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () =>
      resolve(`http://127.0.0.1:${server.address().port}/`),
    ),
  );
const bodyOf = async (req) => {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return Buffer.concat(chunks);
};

before(async () => {
  cdn = http.createServer((req, res) => {
    cdnAsked++;
    res.writeHead(200, {
      "content-type": "image/png",
      "content-length": served.length,
    });
    res.end(served);
  });
  store = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://x");
    const body = await bodyOf(req);
    if (url.searchParams.has("lifecycle")) return res.end();
    const name = url.pathname.split("/").pop();
    const object = objects.get(name);
    if (req.method === "GET" || req.method === "HEAD") {
      if (!object) {
        res.writeHead(404, { "content-type": "application/xml" });
        return res.end(
          req.method === "GET" ? "<Error><Code>NoSuchKey</Code></Error>" : "",
        );
      }
      res.writeHead(200, {
        ...object.metadata,
        etag: `"${object.etag}"`,
        "content-length": object.body.length,
      });
      if (req.method === "GET" && stalls(name))
        return res.write(object.body.subarray(0, object.body.length / 2));
      return res.end(req.method === "GET" ? object.body : "");
    }
    if (req.method === "DELETE") {
      const isRefused = refusesDeletes;
      if (!isRefused) objects.delete(name);
      res.writeHead(isRefused ? 403 : 204);
      return res.end();
    }
    const metadata = Object.fromEntries(
      Object.entries(req.headers).filter(([h]) => h.startsWith("x-amz-meta-")),
    );
    const refused = await beforePut(name, body, metadata);
    if (refused) {
      res.writeHead(503, { "content-type": "application/xml" });
      return res.end("<Error><Code>SlowDown</Code></Error>");
    }
    puts.push(name);
    const etag = createHash("md5").update(body).digest("hex");
    objects.set(name, { body, metadata, etag });
    res.writeHead(200, { etag: `"${etag}"` });
    res.end();
  });
  hook = http.createServer(async (req, res) => {
    const { content } = JSON.parse(await bodyOf(req));
    if (hookPauses.length > 0) {
      res.writeHead(429, { "retry-after": hookPauses.shift() });
      return res.end();
    }
    alerts.push(content);
    onAlert(alerts.length);
    res.writeHead(hookAnswer);
    res.end();
  });
  urls = {
    cdn: `${await listen(cdn)}file.png`,
    store: await listen(store),
    hook: await listen(hook),
  };
});

after(() => {
  for (const server of [cdn, store, hook]) {
    server.closeAllConnections();
    server.close();
  }
});

beforeEach(() => {
  objects = new Map();
  puts = [];
  beforePut = () => false;
  refusesDeletes = false;
  stalls = () => false;
  served = PICTURE;
  alerts = [];
  hookAnswer = 204;
  hookPauses = [];
  onAlert = () => {};
  known = new Set();
  away = false;
  lines = [];
  for (const level of ["warn", "error", "log"])
    mock.method(console, level, (...parts) => lines.push(parts.join(" ")));
  counted = [];
  let replay = true;
  stopCounting = onScanCount((name, labels) => {
    if (!replay) counted.push({ name, ...labels });
  });
  replay = false;
});
afterEach(() => {
  stopCounting();
  mock.timers.reset();
  mock.restoreAll();
});

/** The quarantine over a map. `refuse(name)` makes the write of it fail. */
function quarantineBucket() {
  const bucket = {
    objects: new Map(),
    refuse: () => false,
    now: () => new Date(),
  };
  bucket.quarantine = new Quarantine({
    bucket: "quarantine",
    key: Buffer.alloc(32, 7),
    now: () => bucket.now(),
    client: {
      async send(command) {
        const { Key, Body, Prefix } = command.input;
        switch (command.constructor.name) {
          case "PutObjectCommand":
            if (bucket.refuse(Key)) throw new Error("the bucket is away");
            bucket.objects.set(Key, Buffer.from(Body));
            return {};
          case "GetObjectCommand":
            if (!bucket.objects.has(Key))
              throw Object.assign(new Error("missing"), { name: "NoSuchKey" });
            return { Body: bucket.objects.get(Key) };
          case "DeleteObjectCommand":
            bucket.objects.delete(Key);
            return {};
          default:
            return {
              Contents: [...bucket.objects.keys()]
                .filter((name) => name.startsWith(Prefix))
                .map((name) => ({ Key: name })),
            };
        }
      },
    },
  });
  bucket.items = () =>
    [...bucket.objects.keys()]
      .filter((name) => name.endsWith("/record"))
      .map((name) => name.split("/")[1]);
  return bucket;
}

const scannerWith = (options) =>
  new Scanner({
    matcher: {
      name: "test-matcher",
      async lookup(hash) {
        if (away) throw new Error("the service is away");
        return known.has(hash.toString("hex"))
          ? { category: "csam", matchType: "near", details: ANSWER }
          : null;
      },
    },
    frameHasher: async (file) => ({
      frames: [{ hash: hashOf(file), quality: 100, frame: 0 }],
      total: 1,
    }),
    alertWebhook: urls.hook,
    ...options,
  });

const CREDENTIALS = [
  "ARACHNID_SHIELD_USERNAME",
  "ARACHNID_SHIELD_PASSWORD",
  "FILE_SCAN_FAIL_MODE",
];

/** Runs `work` with only these settings of the image check. */
async function withSettings(env, work) {
  const was = CREDENTIALS.map((name) => [name, process.env[name]]);
  for (const name of CREDENTIALS) delete process.env[name];
  Object.assign(process.env, env);
  try {
    return await work();
  } finally {
    for (const [name, value] of was)
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
  }
}

/** A bot process that nobody gave the credentials of the image check. */
const withoutCredentials = (env = {}) =>
  withSettings(env, () => process_({ scanner: undefined }));

/** A bot process: its own storage and scanner over the same store. */
function process_(options) {
  const files = new FileStorage({
    s3Url: urls.store,
    s3FileBucket: "files",
    s3AccessKeyId: "k",
    s3SecretAccessKey: "s",
    s3Region: "us-east-1",
    encryptionSecret: "secret",
    scanner:
      options === null
        ? null
        : options && "scanner" in options
          ? options.scanner
          : scannerWith(options),
  });
  files.wait = async () => {};
  return files;
}
const copy = (files, { premium = false, key = null } = {}) =>
  files.downloadFile(
    urls.cdn,
    GUILD,
    CHANNEL,
    FILE,
    0,
    served.length,
    premium,
    key,
    false,
    CONTEXT,
  );
async function read(files, premium = false, key = null) {
  const { stream } = await files.fetchFile(
    GUILD,
    CHANNEL,
    FILE,
    served.length,
    premium,
    key,
    false,
    CONTEXT,
  );
  const chunks = [];
  for await (const chunk of stream) chunks.push(chunk);
  return Buffer.concat(chunks);
}
const withheld =
  (reason = "csam") =>
  (error) =>
    error instanceof FileWithheld && error.reason === reason;
const learn = (file = PICTURE) => known.add(hashOf(file).toString("hex"));
const seen = (name, labels = {}) =>
  counted.filter(
    (c) =>
      c.name === name && Object.entries(labels).every(([k, v]) => c[k] === v),
  ).length;
const contentOf = (bucket, id) =>
  bucket.quarantine["getSealed"](`items/${id}/content`);
const detectionOf = (attachment_id) => ({
  time: new Date().toISOString(),
  stage: "store",
  source: "bot",
  provider: "test-matcher",
  category: "csam",
  match_type: "near",
  pdq: "",
  guild_id: GUILD,
  channel_id: CHANNEL,
  attachment_id,
});
const it = (name, run) => test(name, { timeout: 30_000 }, run);

// ------------------------------------------------- the stored copy (1)

it("a file stored as clear that matches later is replaced under both plan names, and never handed out again", async () => {
  await copy(process_());
  learn();
  const bucket = quarantineBucket();
  const files = process_({ quarantine: bucket.quarantine });
  await assert.rejects(read(files), withheld());
  assert.equal(await files.settled(), 0);

  assert.equal(objects.size, 2);
  for (const { body, metadata } of objects.values()) {
    assert.equal(body.length, 0);
    assert.deepEqual(metadata, { "x-amz-meta-withheld": "csam" });
  }
  const [id] = bucket.items();
  assert.deepEqual(await contentOf(bucket, id), PICTURE);

  // The service is away, or there is no scanner at all, in another process.
  away = true;
  for (const premium of [false, true]) {
    await assert.rejects(read(process_(), premium), withheld());
    await assert.rejects(read(process_(null), premium), withheld());
  }
});

it("while the quarantine is away the stored copy keeps its bytes and is withheld; it is emptied when the file is safe", async () => {
  await copy(process_());
  learn();
  const bucket = quarantineBucket();
  bucket.refuse = () => true;
  const files = process_({ quarantine: bucket.quarantine });
  await assert.rejects(read(files), withheld());
  assert.equal(await files.settled(), 1);
  const stored = () =>
    objects.get(
      [...objects.keys()].find((name) => objects.get(name).body.length),
    );
  assert.ok(stored(), "the only copy is still there");
  assert.equal(stored().metadata["x-amz-meta-withheld"], "csam");
  assert.equal(stored().metadata["x-amz-meta-scan"], undefined);

  // This process ended. Another one, with the service away, then back.
  away = true;
  const next = process_({ quarantine: bucket.quarantine });
  await assert.rejects(read(next), withheld());
  await assert.rejects(read(process_({ failClosed: false })), withheld());
  assert.ok(stored());
  away = false;
  bucket.refuse = () => false;
  await assert.rejects(read(next), withheld());
  assert.equal(await next.settled(), 0);
  assert.equal(stored(), undefined);
  const [id] = bucket.items();
  assert.deepEqual(await contentOf(bucket, id), PICTURE);
});

it("a store that refuses the mark: this process still withholds the file", async () => {
  await copy(process_());
  learn();
  beforePut = () => true;
  const files = process_();
  await assert.rejects(read(files), withheld());
  away = true;
  files.scanner["cache"].clear();
  await assert.rejects(read(files), withheld());
  assert.ok(lines.some((line) => line.includes("could not mark")));
});

it("a copy stored before the file matched at a second download is withheld, then emptied", async () => {
  away = true;
  await copy(process_(), { premium: true });
  away = false;
  learn();
  const bucket = quarantineBucket();
  const files = process_({ quarantine: bucket.quarantine });
  await assert.rejects(copy(files), withheld());
  await files.settled();
  assert.equal(objects.size, 2);
  assert.ok([...objects.values()].every(({ body }) => body.length === 0));
  await assert.rejects(read(process_(null), true), withheld());
});

it("an asset that matches: its stored copy goes once the file is in quarantine, and no marker is left", async () => {
  await copy(process_(), { key: "mavatar" });
  assert.equal(objects.size, 1);
  learn();
  const bucket = quarantineBucket();
  bucket.refuse = () => true;
  const files = process_({ quarantine: bucket.quarantine });
  await assert.rejects(copy(files, { key: "mavatar" }), withheld());
  await files.settled();
  assert.equal(objects.size, 1);
  bucket.refuse = () => false;
  assert.equal(await files.settled(), 0);
  assert.equal(objects.size, 0);
});

// ------------------------------------------------- the evidence (3)

it("a file the quarantine did not take is tried again, as the same item, and reported once", async () => {
  learn();
  const bucket = quarantineBucket();
  bucket.refuse = (name) => name.endsWith("/record");
  const quarantined = [];
  const files = process_({
    quarantine: bucket.quarantine,
    onQuarantined: (id) => quarantined.push(id),
  });
  await assert.rejects(copy(files), withheld());
  assert.equal(await files.settled(), 1);
  assert.deepEqual(quarantined, []);
  // A repeat in the meantime starts nothing of its own.
  await assert.rejects(copy(files), withheld());
  assert.equal(seen("matches", { repeat: "true" }), 1);

  bucket.refuse = () => false;
  assert.equal(await files.settled(), 0);
  const contents = [...bucket.objects.keys()].filter((name) =>
    name.endsWith("/content"),
  );
  assert.deepEqual(contents, [`items/${quarantined[0]}/content`]);
  assert.deepEqual(bucket.items(), quarantined);
  assert.deepEqual(await contentOf(bucket, quarantined[0]), PICTURE);
  assert.equal(seen("evidence", { result: "waiting" }), 1);
  assert.equal(seen("evidence", { result: "kept" }), 1);

  assert.equal(alerts.length, 3);
  assert.ok(alerts[0].includes(quarantined[0]));
  assert.match(alerts[1], /NOT QUARANTINED\*\* yet/);
  assert.match(
    alerts[2],
    new RegExp(`Quarantined after \\d tries as \`${quarantined[0]}\``),
  );

  // Nothing is left to do for a later copy.
  await assert.rejects(copy(files), withheld());
  await files.settled();
  assert.equal(bucket.items().length, 1);
  assert.equal(alerts.length, 3);
});

it("tries follow by themselves, and end after 12 hours; then a later copy is taken in", async () => {
  learn();
  const bucket = quarantineBucket();
  bucket.refuse = () => true;
  let tries = 0;
  const put = bucket.quarantine.put;
  bucket.quarantine.put = function (input) {
    tries++;
    return put.call(this, input);
  };
  const scanner = scannerWith({
    quarantine: bucket.quarantine,
    alertWebhook: undefined,
  });
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() });
  const detection = {
    time: new Date().toISOString(),
    stage: "store",
    source: "bot",
    provider: "test-matcher",
    category: "csam",
    match_type: "near",
    pdq: "",
    guild_id: GUILD,
    channel_id: CHANNEL,
    attachment_id: FILE,
  };
  assert.equal(
    await scanner.report(detection, { content: PICTURE }),
    undefined,
  );
  assert.equal(tries, 1);
  const idle = () => Promise.allSettled([...scanner["work"]]);
  for (const [i, wait] of [10, 30, 60, 120, 300, 300].entries()) {
    mock.timers.tick(wait * 1000 - 1);
    assert.equal(tries, i + 1);
    mock.timers.tick(1);
    await idle();
    assert.equal(tries, i + 2);
  }
  for (let hour = 0; hour < 13 * 12; hour++) {
    mock.timers.tick(300_000);
    await idle();
  }
  assert.equal(scanner["open"].size, 0);
  assert.equal(seen("evidence", { result: "lost" }), 1);
  assert.ok(lines.some((line) => /given up \(tried for 12 hours\)/.test(line)));

  bucket.refuse = () => false;
  assert.ok(await scanner.report(detection, { content: PICTURE }));
  assert.equal(bucket.items().length, 1);
});

it("what waits for the quarantine is limited, and what is given up can come again", async () => {
  const bucket = quarantineBucket();
  bucket.refuse = () => true;
  const scanner = scannerWith({ quarantine: bucket.quarantine });
  const detection = (attachment_id) => ({
    time: new Date().toISOString(),
    stage: "store",
    source: "bot",
    provider: "test-matcher",
    category: "csam",
    match_type: "near",
    pdq: "",
    guild_id: GUILD,
    channel_id: CHANNEL,
    attachment_id,
  });
  const large = Buffer.alloc(40 * 1024 * 1024);
  await scanner.report(detection("1"), { content: large });
  await scanner.report(detection("2"), { content: large });
  assert.deepEqual(
    [...scanner["open"].values()].map((m) => m.detection.attachment_id),
    ["1"],
  );
  await scanner["posting"];
  assert.match(
    alerts.at(-1),
    /given up \(too many files are waiting already\)/,
  );
  // A file that can be read again from the store is not held.
  const reload = async () => large;
  await scanner.report(detection("3"), { content: large, reload });
  assert.equal(scanner["open"].size, 2);
  assert.equal(
    [...scanner["open"].values()].filter((m) => m.content).length,
    1,
  );
  for (let i = 4; i < 60; i++)
    await scanner.report(detection(String(i)), { content: PICTURE });
  assert.equal(scanner["open"].size, 50);

  bucket.refuse = () => false;
  assert.equal(await scanner.settled(), 0);
  assert.equal(bucket.items().length, 50);
  assert.ok(await scanner.report(detection("2"), { content: large }));
});

it("a stored copy that is gone before the quarantine took it ends the tries, and says so", async () => {
  await copy(process_());
  learn();
  const bucket = quarantineBucket();
  bucket.refuse = () => true;
  const files = process_({ quarantine: bucket.quarantine });
  await assert.rejects(read(files), withheld());
  assert.equal(await files.settled(), 1);
  objects.clear();
  assert.equal(await files.settled(), 0);
  assert.equal(seen("evidence", { result: "lost" }), 1);
  assert.match(alerts.at(-1), /given up .*the stored copy is gone/);
  assert.ok(!alerts.at(-1).includes("is withheld and stays"));
});

it("the files that wait are tried one after the other, never two in memory", async () => {
  const bucket = quarantineBucket();
  bucket.refuse = () => true;
  const scanner = scannerWith({ quarantine: bucket.quarantine });
  let [inMemory, most] = [0, 0];
  const put = bucket.quarantine.put;
  bucket.quarantine.put = async function (input) {
    try {
      for (let i = 0; i < 5; i++) await new Promise(setImmediate);
      return await put.call(this, input);
    } finally {
      inMemory--;
    }
  };
  const reload = async () => {
    most = Math.max(most, ++inMemory);
    return PICTURE;
  };
  for (let i = 0; i < 10; i++)
    await scanner.report(detectionOf(String(i)), { content: PICTURE, reload });
  bucket.refuse = () => false;
  inMemory = 0;
  assert.equal(await scanner.settled(), 0);
  assert.equal(bucket.items().length, 10);
  assert.equal(most, 1);
});

it("the file does not wait for the relevant data, which is added when it comes", async () => {
  const bucket = quarantineBucket();
  const scanner = scannerWith({ quarantine: bucket.quarantine });
  let come;
  const data = new Promise((resolve) => (come = resolve));
  const id = await scanner.report(detectionOf("1"), {
    content: PICTURE,
    relevantData: () => data,
  });
  assert.ok(id, "kept while the data is still read");
  come({ guild: { name: "A server" }, posted_as: "by a bot account" });
  assert.equal(await scanner.settled(), 0);
  const fields = await bucket.quarantine.reportFields(id, "admin:1");
  assert.equal(
    fields["7_relevant_data_two_weeks"].at_match.posted_as,
    "by a bot account",
  );
});

it("relevant data that takes longer than a report waits is still added when it comes", async () => {
  const bucket = quarantineBucket();
  const scanner = scannerWith({
    quarantine: bucket.quarantine,
    alertWebhook: undefined,
  });
  mock.timers.enable({ apis: ["setTimeout"] });
  let come;
  const data = new Promise((resolve) => (come = resolve));
  const id = await scanner.report(detectionOf("1"), {
    content: PICTURE,
    relevantData: () => data,
  });
  const atMatch = async () =>
    (await bucket.quarantine.reportFields(id, "admin:1"))[
      "7_relevant_data_two_weeks"
    ];
  mock.timers.tick(5 * 60 * 1000);
  await scanner.settled();
  assert.equal((await atMatch()).at_match_error, "not ready after 5 minutes");
  come({ late: true });
  await new Promise(setImmediate);
  await scanner.settled();
  assert.deepEqual((await atMatch()).at_match, { late: true });
  assert.equal((await atMatch()).at_match_error, null);
});

it("relevant data that could not be read is read again, with the next try and after the file is kept", async () => {
  for (const [refusals, atOnce] of [
    [0, true],
    [0, false],
    [1, true],
    [1, false],
  ]) {
    const bucket = quarantineBucket();
    let puts = 0;
    bucket.refuse = (name) => name.endsWith("/content") && puts++ < refusals;
    const scanner = scannerWith({ quarantine: bucket.quarantine });
    let reads = 0;
    await scanner.report(detectionOf("1"), {
      content: PICTURE,
      relevantData: () => {
        const error = new Error("the cache is away");
        if (++reads > 1) return { reads };
        if (atOnce) throw error;
        return Promise.reject(error);
      },
    });
    await scanner.settled();
    assert.equal(await scanner.settled(), 0);
    const [id] = bucket.items();
    const { at_match, at_match_error } = (
      await bucket.quarantine.reportFields(id, "admin:1")
    )["7_relevant_data_two_weeks"];
    assert.deepEqual(at_match, { reads: 2 });
    assert.equal(at_match_error, null);
  }
});

it("a store that stops in the middle of the file: the reader gets its answer, and the marking is tried again", async () => {
  await copy(process_());
  learn();
  const bucket = quarantineBucket();
  const files = process_({ quarantine: bucket.quarantine });
  files.storeTimeoutMs = 100;
  let reads = 0;
  stalls = () => ++reads === 2;
  await assert.rejects(read(files), withheld());
  assert.equal(await files.settled(), 0);
  assert.equal(reads, 3);
  assert.ok([...objects.values()].every(({ body }) => body.length === 0));
  assert.equal(bucket.items().length, 1);
});

it("a stored copy that stops when it is read again: the tries go on, and end after 12 hours", async () => {
  await copy(process_());
  learn();
  const bucket = quarantineBucket();
  bucket.refuse = () => true;
  const files = process_({ quarantine: bucket.quarantine });
  files.storeTimeoutMs = 100;
  await assert.rejects(read(files), withheld());
  await files.settled();
  bucket.refuse = () => false;
  stalls = () => true;
  const [match] = files.scanner["open"].values();
  const { tries } = match;
  assert.equal(await files.settled(), 1);
  assert.equal(match.tries, tries + 1);
  match.since -= 13 * 60 * 60 * 1000;
  assert.equal(await files.settled(), 0);
  assert.match(alerts.at(-1), /given up \(tried for 12 hours\)/);
});

it("an asset stored under the other plan's name goes too", async () => {
  await copy(process_(), { key: "mavatar", premium: true });
  assert.equal(objects.size, 1);
  learn();
  const files = process_({ quarantine: quarantineBucket().quarantine });
  await assert.rejects(copy(files, { key: "mavatar" }), withheld());
  assert.equal(await files.settled(), 0);
  assert.equal(objects.size, 0);
});

it("a first write whose answer is lost: the item gets the relevant data all the same", async () => {
  const bucket = quarantineBucket();
  const put = bucket.quarantine.put;
  let puts = 0;
  bucket.quarantine.put = async function (input) {
    const id = await put.call(this, input);
    if (++puts === 1) throw new Error("socket hang up");
    return id;
  };
  const scanner = scannerWith({ quarantine: bucket.quarantine });
  let come;
  const data = new Promise((resolve) => (come = resolve));
  await scanner.report(detectionOf("1"), {
    content: PICTURE,
    relevantData: () => data,
  });
  come({ posted_as: "by a bot account" });
  assert.equal(await scanner.settled(), 0);
  assert.equal(puts, 2);
  const [id] = bucket.items();
  const { at_match, at_match_error } = (
    await bucket.quarantine.reportFields(id, "admin:1")
  )["7_relevant_data_two_weeks"];
  assert.deepEqual(at_match, { posted_as: "by a bot account" });
  assert.equal(at_match_error, null);
});

// ------------------------------------------------- two categories

it("the stored copy stays while the file waits in the other category too", async () => {
  await copy(process_());
  learn();
  const bucket = quarantineBucket();
  bucket.refuse = () => true;
  let category = "harmful-abusive-material";
  const files = process_({
    quarantine: bucket.quarantine,
    matcher: {
      name: "test-matcher",
      lookup: async () => ({ category, matchType: "near" }),
    },
  });
  await assert.rejects(read(files), withheld(category));
  category = "csam";
  files.scanner["cache"].clear();
  await assert.rejects(read(files), withheld(category));
  assert.equal(await files.settled(), 2);
  const whole = () =>
    [...objects.values()].filter(({ body }) => body.length > 0).length;
  // The first one is kept, the second not yet.
  let contents = 0;
  bucket.refuse = (name) => name.endsWith("/content") && ++contents > 1;
  assert.equal(await files.settled(), 1);
  assert.equal(whole(), 1);
  bucket.refuse = () => false;
  assert.equal(await files.settled(), 0);
  assert.equal(whole(), 0);
  assert.equal(bucket.items().length, 2);
});

it("csam names the file whatever the order of its pictures, and every match is in the record", async () => {
  const [harmful, csam] = [Buffer.alloc(32, 1), Buffer.alloc(32, 2)];
  const categories = new Map([
    [harmful.toString("hex"), "harmful-abusive-material"],
    [csam.toString("hex"), "csam"],
  ]);
  const matcher = {
    name: "test-matcher",
    lookup: async (hash) => ({
      category: categories.get(hash.toString("hex")),
      matchType: "near",
      details: { of: hash.toString("hex") },
    }),
  };
  for (const order of [
    [harmful, csam],
    [csam, harmful],
  ]) {
    const bucket = quarantineBucket();
    objects.clear();
    alerts = [];
    const files = process_({
      matcher,
      quarantine: bucket.quarantine,
      frameHasher: async () => ({
        frames: order.map((hash, frame) => ({ hash, quality: 100, frame })),
        total: 2,
      }),
    });
    await assert.rejects(copy(files), withheld("csam"));
    assert.equal(await files.settled(), 0);
    const [id] = bucket.items();
    const { detection } = await bucket.quarantine.get(id, "admin:1");
    assert.equal(detection.category, "csam");
    assert.equal(detection.pdq, csam.toString("base64"));
    assert.equal(detection.frame, order.indexOf(csam));
    assert.deepEqual(
      detection.matches.map((m) => [
        m.frame,
        m.pdq,
        m.category,
        m.match_details,
      ]),
      order.map((hash, frame) => [
        frame,
        hash.toString("base64"),
        categories.get(hash.toString("hex")),
        { of: hash.toString("hex") },
      ]),
    );
    assert.match(alerts[0], /Pictures that matched: .*`csam` \(\d\)/);
  }
});

it("a file kept in another category is kept again when it is csam, and not the other way round", async () => {
  const bucket = quarantineBucket();
  const scanner = scannerWith({ quarantine: bucket.quarantine });
  const report = (category) =>
    scanner.report({ ...detectionOf("1"), category }, { content: PICTURE });
  assert.ok(await report("harmful-abusive-material"));
  assert.equal(await report("harmful-abusive-material"), undefined);
  assert.ok(await report("csam"));
  assert.equal(await report("harmful-abusive-material"), undefined);
  assert.equal(await report("csam"), undefined);
  assert.equal(bucket.items().length, 2);
});

// ------------------------------------------------- known first (4)

it("a match is logged, counted and alerted before the marker is written, even if it never is", async () => {
  learn();
  const bucket = quarantineBucket();
  let atPut;
  let release;
  const stuck = new Promise((resolve) => (release = resolve));
  const asked = new Promise((resolve) => {
    beforePut = async () => {
      atPut ??= {
        logged: lines.some((l) => l.includes("] MATCH ")),
        counted: seen("matches"),
      };
      resolve();
      await stuck;
      return false;
    };
  });
  const alerted = new Promise((resolve) => (onAlert = resolve));
  const files = process_({ quarantine: bucket.quarantine });
  const result = copy(files);
  result.catch(() => {});
  await asked;
  await alerted;
  assert.deepEqual(atPut, { logged: true, counted: 1 });
  assert.equal(await files.settled(200), 0);
  assert.equal(bucket.items().length, 1);
  release();
  await assert.rejects(result, withheld());
});

it("settled waits for the alert, the quarantine and the stored copy", async () => {
  await copy(process_());
  learn();
  const bucket = quarantineBucket();
  const put = bucket.quarantine.put;
  bucket.quarantine.put = async function (input) {
    for (let i = 0; i < 20; i++) await new Promise(setImmediate);
    return put.call(this, input);
  };
  const files = process_({ quarantine: bucket.quarantine });
  await assert.rejects(read(files), withheld());
  assert.equal(bucket.items().length, 0);
  assert.equal(await files.settled(), 0);
  assert.equal(bucket.items().length, 1);
  assert.equal(alerts.length, 1);
  assert.ok([...objects.values()].every(({ body }) => body.length === 0));
  assert.equal(await process_(null).settled(), 0);
});

it("an alert that was not delivered is sent again with a later copy, and the item stays one", async () => {
  learn();
  const bucket = quarantineBucket();
  const scanner = scannerWith({ quarantine: bucket.quarantine });
  scanner["post"] = async () => {
    throw new Error("webhook answered 500");
  };
  const files = process_();
  files.scanner = scanner;
  await assert.rejects(copy(files), withheld());
  await files.settled();
  assert.equal(seen("alerts", { result: "failed" }), 1);
  delete scanner["post"];
  await assert.rejects(copy(files), withheld());
  await files.settled();
  assert.equal(alerts.length, 1);
  assert.ok(alerts[0].includes(bucket.items()[0]));
  assert.equal(bucket.items().length, 1);
});

it("the alerts wait as long as the webhook asks, all of them, and none is lost", async () => {
  const scanner = scannerWith();
  hookPauses = ["0.01", "0.01", "0.01", "0.01"];
  await Promise.all(
    ["1", "2", "3"].map((id) =>
      scanner.report(detectionOf(id), { content: PICTURE }),
    ),
  );
  assert.deepEqual(
    alerts.map((alert) => /attachment `(\d)`/.exec(alert)[1]),
    ["1", "2", "3"],
  );
  assert.equal(seen("alerts", { result: "delivered" }), 3);
});

it("an alert that still waits when the shutdown gives up is named in the log", async () => {
  const bucket = quarantineBucket();
  const scanner = scannerWith({ quarantine: bucket.quarantine });
  scanner["postNow"] = () => new Promise(() => {});
  void scanner.report(detectionOf("1"), { content: PICTURE });
  assert.equal(await scanner.settled(100), 0);
  const [id] = bucket.items();
  assert.ok(
    lines.some(
      (l) => l.includes("ALERT NOT DELIVERED so far") && l.includes(id),
    ),
  );
});

// ------------------------------------------------- nothing silent (5, 6)

it("a long animation of which some frames were checked is clear, and counted", async () => {
  const frames = [{ hash: Buffer.alloc(32), quality: 100, frame: 0 }];
  const scanner = scannerWith({
    frameHasher: async () => ({ frames, total: 40 }),
  });
  assert.equal((await scanner.check(PICTURE, "store")).status, "clear");
  assert.equal(seen("partly", { stage: "store" }), 1);
  await scannerWith().check(PICTURE, "store");
  assert.equal(seen("partly"), 1);
});

it("every file that goes on unchecked is counted by its reason, and logged at most once a minute", async () => {
  away = true;
  const open = process_({ failClosed: false });
  await copy(open);
  assert.equal(
    seen("unchecked", {
      stage: "store",
      outcome: "stored",
      reason: "matcher_unavailable",
    }),
    1,
  );
  await read(open);
  await read(open);
  assert.equal(seen("unchecked", { outcome: "returned" }), 2);
  assert.equal(
    lines.filter((l) => l.includes("HANDED OUT UNCHECKED")).length,
    1,
  );
  await assert.rejects(read(process_()), withheld("unchecked"));
  assert.equal(
    seen("unchecked", { stage: "reupload", outcome: "withheld" }),
    1,
  );

  // Checked when it was stored: handed out as before, and counted.
  away = false;
  await copy(process_());
  away = true;
  assert.deepEqual(await read(process_()), PICTURE);
  assert.equal(seen("unchecked", { outcome: "returned_checked_before" }), 1);
});

it("each reason for no check is counted and logged for itself", async () => {
  const featureless = async () => ({
    frames: [{ hash: Buffer.alloc(32), quality: 0, frame: 0 }],
    total: 1,
  });
  const broken = async () => {
    throw new Error("bad data");
  };
  for (const [frameHasher, result, reason] of [
    [featureless, "skipped", "featureless"],
    [broken, "error", "undecodable"],
  ]) {
    const scanner = scannerWith({ frameHasher });
    for (let i = 0; i < 3; i++) await scanner.check(PICTURE);
    assert.equal(seen("checks", { stage: "upload", result, reason }), 3);
    assert.equal(lines.filter((l) => l.includes(reason)).length, 1);
  }
  const small = process_({ maxBytes: 1000 });
  await copy(small);
  assert.equal(
    seen("checks", { stage: "store", result: "error", reason: "too_large" }),
    1,
  );
  await copy(process_({ concurrency: 0, maxWaiting: 0 }));
  assert.equal(seen("checks", { result: "error", reason: "busy" }), 1);
  await copy(process_());
  assert.equal(seen("checks", { stage: "store", result: "clear" }), 1);
});

/** The lines and counts of a start with exactly these settings. */
async function startWith(env) {
  const names = [
    "ARACHNID_SHIELD_USERNAME",
    "ARACHNID_SHIELD_PASSWORD",
    "ARACHNID_SHIELD_URL",
    "FILE_SCAN_ALERT_WEBHOOK",
    "FILE_SCAN_FAIL_MODE",
  ];
  const was = names.map((name) => [name, process.env[name]]);
  for (const name of names) delete process.env[name];
  Object.assign(process.env, env);
  let tested;
  mock.method(Scanner.prototype, "selfTest", async () => (tested = true));
  try {
    return { scanner: scannerFromEnv(), tested };
  } finally {
    for (const [name, value] of was)
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
  }
}
const LOGIN = { ARACHNID_SHIELD_USERNAME: "u", ARACHNID_SHIELD_PASSWORD: "p" };

it("an open fail mode and a missing alert webhook are errors at the start", async () => {
  await startWith({ ...LOGIN, FILE_SCAN_ALERT_WEBHOOK: urls.hook });
  assert.deepEqual(lines, []);
  await startWith({ ...LOGIN, FILE_SCAN_FAIL_MODE: "open" });
  assert.equal(lines.length, 2);
  assert.match(lines[0], /NO ALERT WEBHOOK/);
  assert.match(lines[1], /FAIL MODE OPEN/);
});

it("without credentials no image is handed out, and the start says so", async () => {
  const started = await startWith({});
  assert.equal(started.scanner, undefined);
  assert.match(
    lines[0],
    /NOT WORKING: no credentials .*All images are withheld/,
  );
  assert.equal(seen("off", { reason: "no_credentials" }), 1);
  await copy(process_());
  const checked = [...objects.values()][0];
  assert.equal(checked.metadata["x-amz-meta-scan"], "clear");

  const files = await withoutCredentials();
  await assert.rejects(read(files), withheld("unchecked"));
  await copy(files);
  assert.equal([...objects.values()][0].metadata["x-amz-meta-scan"], undefined);
  await assert.rejects(read(files), withheld("unchecked"));
  assert.deepEqual(await files.scanner.check(PICTURE), {
    status: "error",
    reason: "no_credentials",
  });
  const unchecked = { reason: "no_credentials" };
  assert.equal(seen("unchecked", { ...unchecked, outcome: "stored" }), 1);
  assert.equal(seen("unchecked", { ...unchecked, outcome: "withheld" }), 2);

  served = randomBytes(5000);
  await copy(files);
  assert.deepEqual(await read(files), served);
});

it("without credentials an image of an asset is not stored at all, because it is read without a check", async () => {
  const asset = { key: "mavatar" };
  const files = await withoutCredentials();
  await assert.rejects(copy(files, asset), (error) => {
    assert.deepEqual([error.reason, error.stage], ["unchecked", "store"]);
    return withheld("unchecked")(error);
  });
  assert.equal(objects.size, 0);
  assert.equal(
    seen("unchecked", {
      stage: "store",
      outcome: "withheld",
      reason: "no_credentials",
    }),
    1,
  );

  await copy(await withoutCredentials({ FILE_SCAN_FAIL_MODE: "open" }), asset);
  assert.equal(objects.size, 1);
  served = randomBytes(5000);
  objects.clear();
  await copy(files, asset);
  assert.equal(objects.size, 1, "other files are as before");
});

/** The hash service. `mode`: a status to answer with, "hang", or null for an answer. */
async function hashService(t, { timeoutMs = 2000 } = {}) {
  const service = { mode: null, asked: 0, onAsked: () => {} };
  const open = new Set();
  const server = http.createServer(async (req, res) => {
    const { hashes } = JSON.parse(await bodyOf(req));
    service.asked++;
    service.onAsked();
    if (service.mode === "hang") return open.add(res);
    if (service.mode) return res.writeHead(service.mode).end("{}");
    return res.end(
      JSON.stringify({
        scanned_hashes: Object.fromEntries(
          hashes.map((hash) => [hash, { classification: "no-known-match" }]),
        ),
      }),
    );
  });
  const baseUrl = await listen(server);
  const stop = () => {
    server.closeAllConnections();
    return new Promise((resolve) => server.close(resolve));
  };
  t.after(stop);
  /** A FileStorage like each of a host's: with a scanner of its own. */
  const files = (options) =>
    process_({
      matcher: new ArachnidShieldMatcher({
        username: "u",
        password: "p",
        baseUrl,
        timeoutMs,
      }),
      ...options,
    });
  return Object.assign(service, {
    files,
    stop,
    start: () =>
      new Promise((resolve) =>
        server.listen(Number(new URL(baseUrl).port), "127.0.0.1", resolve),
      ),
    failAll: () => {
      service.mode = null;
      for (const res of open) res.writeHead(503).end("{}");
      open.clear();
    },
  });
}
const asset = { key: "mavatar" };
const uncheckedAsset = (reason) =>
  seen("unchecked", { stage: "store", outcome: "withheld", reason });

for (const mode of [401, 403, 429, 500, 503, "hang", "refused"])
  it(`an image of an asset is not stored when the service fails (${mode}), nobody waits for that twice, and it recovers`, async (t) => {
    const service = await hashService(t, mode === "hang" && { timeoutMs: 100 });
    mock.timers.enable({ apis: ["Date"], now: Date.now() });
    if (mode === "refused") await service.stop();
    else service.mode = mode;
    const files = service.files();
    await assert.rejects(copy(files, asset), (error) => {
      assert.equal(error.stage, "store");
      return withheld("unchecked")(error);
    });
    assert.equal(objects.size, 0);
    assert.equal(uncheckedAsset("matcher_unavailable"), 1);
    assert.ok(lines.some((line) => line.includes("WITHHELD UNCHECKED")));

    // The pause holds for the other buckets of the process, too.
    const { asked } = service;
    const loads = cdnAsked;
    for (const other of [files, service.files()])
      await assert.rejects(copy(other, asset), withheld("unchecked"));
    assert.deepEqual([service.asked, cdnAsked], [asked, loads]);
    assert.equal(uncheckedAsset("matcher_unavailable"), 3);

    // An attachment is checked again when it is read: it goes on as before.
    await copy(files);
    const [attachment] = objects.values();
    assert.equal(attachment.metadata["x-amz-meta-scan"], undefined);
    if (mode !== "refused") assert.equal(service.asked, asked + 1);
    objects.clear();

    if (mode === "refused") await service.start();
    service.mode = null;
    mock.timers.tick(60_000);
    await copy(files, asset);
    const [stored] = objects.values();
    assert.equal(stored.metadata["x-amz-meta-scan"], "clear");
    await copy(service.files(), asset);
  });

it("an image of an asset is not stored whatever the reason that it was not checked, unless the fail mode is open", async () => {
  const undecodable = async () => {
    throw new Error("not a picture");
  };
  for (const [reason, options] of [
    ["undecodable", { frameHasher: undecodable }],
    ["too_large", { maxBytes: 100 }],
    ["busy", { concurrency: 0, maxWaiting: 0 }],
  ]) {
    await assert.rejects(
      copy(process_(options), asset),
      withheld("unchecked"),
      reason,
    );
    assert.equal(objects.size, 0);
    assert.equal(uncheckedAsset(reason), 1);
    await copy(process_({ ...options, failClosed: false }), asset);
    assert.equal(objects.size, 1);
    objects.clear();
  }
});

it("after the pause one image asks the service, and the others do not wait for it", async (t) => {
  const service = await hashService(t);
  mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const files = service.files({ concurrency: 10 });
  service.mode = 503;
  await assert.rejects(copy(files, asset), withheld("unchecked"));
  mock.timers.tick(10_000);
  service.mode = "hang";
  const isAsked = new Promise((resolve) => (service.onAsked = resolve));
  const probe = copy(files, asset);
  probe.catch(() => {});
  await isAsked;
  for (const other of [files, files, service.files()])
    await assert.rejects(copy(other, asset), withheld("unchecked"));
  assert.equal(service.asked, 2);
  service.failAll();
  await assert.rejects(probe, withheld("unchecked"));

  // It failed again, so the pause is twice as long.
  mock.timers.tick(19_999);
  await assert.rejects(copy(files, asset), withheld("unchecked"));
  assert.equal(service.asked, 2);
  mock.timers.tick(1);
  await copy(files, asset);
  assert.equal(service.asked, 3);
});

it("images of assets that wait for their turn when the service fails do not ask it again", async (t) => {
  const service = await hashService(t);
  const files = service.files({ concurrency: 1 });
  service.mode = 503;
  const results = await Promise.allSettled(
    Array.from({ length: 5 }, () => copy(files, asset)),
  );
  for (const { reason } of results) assert.ok(withheld("unchecked")(reason));
  assert.equal(service.asked, 1);
});

it("the pause grows to one minute and no further, and a picture that never asks does not keep it", async () => {
  mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const fetches = mock.method(globalThis, "fetch", async () => {
    throw new Error("nobody there");
  });
  const matcher = new ArachnidShieldMatcher({
    username: "u",
    password: "p",
    baseUrl: "https://pause.test/",
    batchWindowMs: 0,
  });
  assert.ok(matcher.mayAsk());
  for (const seconds of [10, 20, 40, 60, 60]) {
    await assert.rejects(matcher.lookup(Buffer.alloc(32)), /nobody there/);
    mock.timers.tick(seconds * 1000 - 1);
    assert.deepEqual([matcher.isPaused, matcher.mayAsk()], [true, false]);
    mock.timers.tick(1);
    assert.deepEqual([matcher.isPaused, matcher.mayAsk()], [false, true]);
    assert.equal(matcher.mayAsk(), false, "one asks");
  }
  mock.timers.tick(10_000);
  assert.ok(matcher.mayAsk(), "it did not ask: the next one does");
  fetches.mock.mockImplementation(async () =>
    Response.json({ scanned_hashes: {} }),
  );
  // Answered, though not for this hash.
  await assert.rejects(matcher.lookup(Buffer.alloc(32)), /no result/);
  assert.ok(matcher.mayAsk() && matcher.mayAsk());
});

/** The notes that all processes of a host share. */
function sharedNotes() {
  const kept = new Map();
  const notes = { kept, isAway: false, beforeSet: async () => {} };
  notes.get = async (key) => {
    if (notes.isAway) throw new Error("the notes are away");
    return kept.get(key) ?? null;
  };
  notes.set = async (key, note) => {
    await notes.beforeSet(key, note);
    if (notes.isAway) throw new Error("the notes are away");
    kept.set(key, note);
  };
  return notes;
}
const notesOf = ({ kept }) => [...kept.values()];
/** One process of the host. */
function pod(checkNotes, options) {
  const files = process_(options);
  files.checkNotes = checkNotes;
  return files;
}
const mayHandOut = (files, { key } = asset) =>
  files.mayHandOut(GUILD, CHANNEL, FILE, served.length, false, key);
const uploadMark = () =>
  [...objects.values()].map(({ metadata }) => metadata["x-amz-meta-scan"])[0];
/** An asset from the time before the check: nothing says that it was made. */
const storeUnchecked = async (file = PICTURE) => {
  served = file;
  await copy(process_(null), asset);
  assert.equal(uploadMark(), undefined);
};
/** Counts the files that are hashed. */
function hashing(options) {
  const seenFiles = [];
  const { frameHasher } = scannerWith(options);
  return {
    seenFiles,
    frameHasher: async (file, max) => {
      seenFiles.push(file.length);
      return frameHasher(file, max);
    },
  };
}
const HOUR = 60 * 60 * 1000;

it("a stored asset is checked at its next use, once for all who ask, and other processes know the result", async () => {
  await storeUnchecked();
  const [before] = objects.values();
  const notes = sharedNotes();
  const { seenFiles, frameHasher } = hashing();
  const files = pod(notes, { frameHasher });
  assert.deepEqual(await Promise.all([1, 2, 3].map(() => mayHandOut(files))), [
    true,
    true,
    true,
  ]);
  await files.settled();
  const [name] = objects.keys();
  assert.deepEqual([...notes.kept], [[`${name}:${before.etag}`, "clear"]]);
  assert.equal([...objects.values()][0], before, "the object is not touched");
  assert.equal(await mayHandOut(files), true);
  assert.equal(await mayHandOut(pod(notes, { frameHasher })), true);
  assert.equal(seenFiles.length, 1);
  assert.equal(await mayHandOut(files, { key: "gicon" }), false, "not stored");

  // Other bytes under the same name are not what was checked.
  await storeUnchecked(image());
  assert.equal(await mayHandOut(files), true);
  assert.equal(seenFiles.length, 2);
});

it("without a place for notes an asset without a mark is checked at each use, and one with a mark is not", async () => {
  await storeUnchecked();
  const { seenFiles, frameHasher } = hashing();
  const files = process_({ frameHasher });
  for (let use = 0; use < 2; use++) assert.equal(await mayHandOut(files), true);
  assert.equal(seenFiles.length, 2);
  await copy(files, asset);
  assert.equal(uploadMark(), "clear");
  assert.equal(await mayHandOut(files), true);
  assert.equal(seenFiles.length, 3);
});

for (const [mark, file, quality] of [
  ["featureless", PICTURE, 0],
  ["not_image", randomBytes(5000), 100],
])
  it(`an asset with nothing to compare (${mark}) is marked as such, when stored or at its next use`, async () => {
    const { seenFiles, frameHasher } = hashing({
      frameHasher: async (image) => ({
        frames: [{ hash: hashOf(image), quality, frame: 0 }],
        total: 1,
      }),
    });
    const notes = sharedNotes();
    const files = pod(notes, { frameHasher });
    await storeUnchecked(file);
    assert.equal(await mayHandOut(files), true);
    await files.settled();
    assert.deepEqual(notesOf(notes), [mark]);
    const checks = seenFiles.length;
    assert.equal(await mayHandOut(files), true);
    assert.equal(seenFiles.length, checks);

    objects.clear();
    await copy(files, asset);
    assert.equal(uploadMark(), mark);
    objects.clear();
    await copy(files);
    assert.equal(uploadMark(), undefined, "an attachment is as before");
    assert.deepEqual(await read(files), file);
  });

it("a match at the next use of a stored asset is withheld, reported once and taken from the store", async () => {
  await storeUnchecked();
  learn();
  const bucket = quarantineBucket();
  const files = pod(sharedNotes(), { quarantine: bucket.quarantine });
  const all = await Promise.allSettled([1, 2].map(() => mayHandOut(files)));
  for (const { reason } of all) assert.ok(withheld()(reason));
  await files.settled();
  assert.equal(alerts.length, 1);
  assert.equal(bucket.items().length, 1);
  assert.equal(seen("matches", { stage: "reupload", source: "assets" }), 1);
  const { detection } = await bucket.quarantine.get(bucket.items()[0], USER);
  assert.deepEqual([detection.source, detection.user_id], ["assets", CHANNEL]);
  assert.equal(objects.size, 0);
  assert.equal(await mayHandOut(files), false);
});

it("while the quarantine is down no process hands out an asset that matched, though it passed at its upload", async () => {
  const notes = sharedNotes();
  await copy(pod(notes), asset);
  assert.equal(uploadMark(), "clear");
  learn();
  const bucket = quarantineBucket();
  bucket.refuse = () => true;
  const { quarantine } = bucket;
  // Found when the same picture is stored again.
  const finder = pod(notes, { quarantine });
  await assert.rejects(copy(finder, asset), withheld());
  assert.equal(objects.size, 1, "the only evidence stays");
  const { seenFiles, frameHasher } = hashing();
  const others = [finder, pod(notes, { quarantine, frameHasher })];
  for (const files of others)
    await assert.rejects(mayHandOut(files), withheld());
  await assert.rejects(mayHandOut(pod(notes, null)), withheld());
  assert.equal(seenFiles.length, 0, "the note is enough");
  assert.equal(seen("matches"), 1);

  bucket.refuse = () => false;
  assert.equal(await finder.settled(), 0);
  assert.equal(objects.size, 0);
  assert.equal(bucket.items().length, 1);
});

it("a match found while the notes are away is noted when they are back, for the processes that did not see it", async () => {
  const notes = sharedNotes();
  await copy(pod(notes), asset);
  learn();
  const bucket = quarantineBucket();
  bucket.refuse = () => true;
  const { quarantine } = bucket;
  const finder = pod(notes, { quarantine });
  notes.isAway = true;
  mock.timers.enable({ apis: ["setTimeout"] });
  await assert.rejects(copy(finder, asset), withheld());
  await assert.rejects(mayHandOut(finder), withheld());
  notes.isAway = false;
  const noted = new Promise((resolve) => {
    notes.set = async (key, note) => resolve(notes.kept.set(key, note));
  });
  mock.timers.tick(60_000);
  await noted;
  mock.timers.reset();
  await assert.rejects(mayHandOut(pod(notes, { quarantine })), withheld());
  assert.equal(seen("matches"), 1);
});

it("that an asset matched is noted before it is reported, and notes that do not answer hold the report up for 2 seconds at most", async () => {
  await storeUnchecked();
  learn();
  const notes = sharedNotes();
  const order = [];
  let release;
  notes.beforeSet = async (_key, note) => {
    order.push(note.split(":").slice(0, 2).join(":"));
    if (order.length === 1) await new Promise((resolve) => (release = resolve));
  };
  const files = pod(notes, { onDetection: () => order.push("reported") });
  const asked = mayHandOut(files);
  asked.catch(() => {});
  while (!release) await new Promise(setImmediate);
  assert.deepEqual(order, ["withheld:csam"]);
  release();
  await assert.rejects(asked, withheld());
  await files.settled();
  assert.deepEqual(order, ["withheld:csam", "reported"]);

  objects.clear();
  await storeUnchecked(image());
  learn(served);
  order.length = 0;
  notes.beforeSet = () => new Promise(() => {});
  const late = pod(notes, { onDetection: () => order.push("reported") });
  await assert.rejects(mayHandOut(late), withheld());
  await assert.rejects(mayHandOut(late), withheld());
  await late.settled(0);
  assert.deepEqual(order, ["reported"]);
});

it("an asset that is still there half a day after it matched is looked at and reported once more, and stays withheld", async () => {
  await storeUnchecked();
  const notes = sharedNotes();
  const [[name, { etag }]] = objects;
  const at = (ms) => notes.kept.set(`${name}:${etag}`, `withheld:csam:${ms}`);
  const bucket = quarantineBucket();
  const { quarantine } = bucket;
  at(Date.now() - 11 * HOUR);
  await assert.rejects(mayHandOut(pod(notes, { quarantine })), withheld());
  assert.equal(alerts.length, 0);

  at(Date.now() - 13 * HOUR);
  const clear = pod(notes, { quarantine });
  await assert.rejects(mayHandOut(clear), withheld(), "clear today");
  await clear.settled();
  assert.match(notesOf(notes)[0], /^withheld:/);
  learn();
  const files = pod(notes, { quarantine });
  await assert.rejects(mayHandOut(files), withheld());
  await files.settled();
  assert.equal(alerts.length, 1);
  assert.equal(bucket.items().length, 1);
});

it("of an asset that the quarantine has, only the delete is repeated, however late and by whatever process", async () => {
  await storeUnchecked();
  learn();
  const notes = sharedNotes();
  const bucket = quarantineBucket();
  const { quarantine } = bucket;
  refusesDeletes = true;
  const finder = pod(notes, { quarantine });
  await assert.rejects(mayHandOut(finder), withheld());
  await finder.settled();
  assert.equal(bucket.items().length, 1);
  assert.equal(objects.size, 1, "the store refused the delete");
  const [[key, note]] = notes.kept;
  assert.match(note, /^withheld:csam:\d+:kept$/);

  notes.kept.set(key, `withheld:csam:${Date.now() - 13 * HOUR}:kept`);
  const { seenFiles, frameHasher } = hashing();
  const later = pod(notes, { quarantine, frameHasher });
  await assert.rejects(mayHandOut(later), withheld());
  await later.settled();
  assert.equal(objects.size, 1);
  assert.ok(lines.some((line) => line.includes("could not be deleted")));
  refusesDeletes = false;
  const last = pod(notes, { quarantine, frameHasher });
  await assert.rejects(mayHandOut(last), withheld());
  await last.settled();
  assert.equal(objects.size, 0);
  assert.equal(await mayHandOut(last), false);
  assert.deepEqual(
    [seenFiles.length, alerts.length, bucket.items().length],
    [0, 1, 1],
  );
});

it("while the notes are away a stored asset is checked at each use, and nothing is handed out without a verdict", async () => {
  const notes = sharedNotes();
  await copy(pod(notes), asset);
  const { seenFiles, frameHasher } = hashing();
  const files = pod(notes, { frameHasher });
  assert.equal(await mayHandOut(files), true);
  assert.equal(seenFiles.length, 0, "it has the mark of its upload");
  notes.isAway = true;
  for (let use = 0; use < 2; use++) assert.equal(await mayHandOut(files), true);
  await files.settled();
  assert.equal(seenFiles.length, 2);
  assert.ok(seen("notes", { result: "failed" }) >= 2);
  assert.equal(
    lines.filter((line) => line.includes("a note of the checks")).length,
    1,
  );
  away = true;
  const other = pod(notes);
  await assert.rejects(mayHandOut(other), withheld("unchecked"));
  notes.isAway = false;
  assert.equal(await mayHandOut(other), true);
});

it("while the check fails a stored asset that was never checked is withheld, one that passed is not", async (t) => {
  const service = await hashService(t);
  mock.timers.enable({ apis: ["Date"], now: Date.now() });
  await storeUnchecked();
  service.mode = 503;
  const notes = sharedNotes();
  const onService = (options) =>
    Object.assign(service.files(options), { checkNotes: notes });
  const files = onService();
  for (let use = 0; use < 3; use++)
    await assert.rejects(mayHandOut(files), withheld("unchecked"));
  assert.equal(service.asked, 1);
  assert.equal(notes.kept.size, 0);
  assert.equal(
    seen("unchecked", {
      stage: "reupload",
      outcome: "withheld",
      reason: "matcher_unavailable",
    }),
    3,
  );
  assert.equal(await mayHandOut(onService({ failClosed: false })), true);
  assert.equal(notes.kept.size, 0);

  mock.timers.tick(60_000);
  service.mode = null;
  assert.equal(await mayHandOut(files), true);
  await files.settled();
  assert.deepEqual(notesOf(notes), ["clear"]);
  service.mode = 503;
  assert.equal(await mayHandOut(onService()), true);
});

it("without credentials no stored asset is handed out, unless the fail mode is open or the check is switched off", async () => {
  await copy(process_(), asset);
  assert.equal(uploadMark(), "clear");
  await assert.rejects(
    mayHandOut(await withoutCredentials()),
    withheld("unchecked"),
  );
  const open = await withoutCredentials({ FILE_SCAN_FAIL_MODE: "open" });
  await storeUnchecked();
  assert.equal(await mayHandOut(open), true);
  assert.equal(await mayHandOut(process_(null)), true);
});

it("a stored asset that the store stops sending does not block the next use", async () => {
  for (const file of [PICTURE, randomBytes(50_000)]) {
    await storeUnchecked(file);
    const scanner = scannerWith({ readTimeoutMs: 100 });
    const files = process_({ scanner });
    stalls = () => true;
    // A picture is read whole for its check; of anything else, only the start.
    if (file === PICTURE) await assert.rejects(mayHandOut(files), /Timed out/);
    else assert.equal(await mayHandOut(files), true);
    await files.settled();
    stalls = () => false;
    assert.equal(await mayHandOut(files), true);
    objects.clear();
  }
});

it("an asset that matches in two processes at one time is reported once", async () => {
  await storeUnchecked();
  learn();
  const { quarantine } = quarantineBucket();
  let reading = 0;
  let bothRead;
  const both = new Promise((resolve) => (bothRead = resolve));
  const frameHasher = async (file) => {
    if (++reading === 2) bothRead();
    await both;
    return {
      frames: [{ hash: hashOf(file), quality: 100, frame: 0 }],
      total: 1,
    };
  };
  const notes = sharedNotes();
  const pods = [1, 2].map(() => pod(notes, { quarantine, frameHasher }));
  await Promise.allSettled(pods.map((files) => mayHandOut(files)));
  await Promise.all(pods.map((files) => files.settled()));
  const actor = "system:auto-report";
  const items = await quarantine.list(actor);
  assert.equal(items.length, 2);
  const first = items.find((i) => !quarantine.autoReportBlocker(i, items));
  const second = items.find((i) => i !== first);
  assert.equal(
    quarantine.autoReportBlocker(second, items),
    `same file as ${first.id}`,
  );
  await quarantine.recordReport(
    first.id,
    { reference: "NCA-1", reportedAt: new Date(0).toISOString() },
    "admin:1",
  );
  await quarantine.list(actor);
  const after = await quarantine.list(actor);
  const covered = after.find((i) => i.id === second.id);
  assert.equal(covered.nca.covered_by, first.id);
});

it("a picture that never asks the service leaves the next question after a pause to another", async (t) => {
  const service = await hashService(t);
  mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const seenBefore = image();
  let quality = 100;
  const frameHasher = async (file) => {
    if (quality < 0) throw new Error("not a picture");
    return { frames: [{ hash: hashOf(file), quality, frame: 0 }], total: 1 };
  };
  const files = service.files({ frameHasher });
  served = seenBefore;
  await copy(files, asset);
  served = PICTURE;
  service.mode = 503;
  await assert.rejects(copy(files, asset), withheld("unchecked"));
  service.mode = null;
  mock.timers.tick(10_000);
  const { asked } = service;
  quality = -1;
  await assert.rejects(copy(files, asset), withheld("unchecked"));
  quality = 0;
  await copy(files, asset);
  quality = 100;
  served = seenBefore;
  await copy(files, asset);
  assert.equal(service.asked, asked);
  served = PICTURE;
  await copy(files, asset);
  assert.equal(service.asked, asked + 1);
});

it("all pictures of one file count as one question after a pause", async (t) => {
  const service = await hashService(t);
  mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const files = service.files({
    frameHasher: async () => ({
      frames: [1, 2, 3].map((n) => ({
        hash: Buffer.alloc(32, n),
        quality: 100,
        frame: n - 1,
      })),
      total: 3,
    }),
  });
  service.mode = 503;
  await assert.rejects(copy(files, asset), withheld("unchecked"));
  service.mode = null;
  mock.timers.tick(10_000);
  await copy(files, asset);
  assert.equal(uploadMark(), "clear");
});

it("a failure of hours ago does not make the next pictures wait for one of them", async (t) => {
  const service = await hashService(t);
  mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const files = service.files({ concurrency: 10 });
  service.mode = 503;
  await assert.rejects(copy(files, asset), withheld("unchecked"));
  service.mode = null;
  mock.timers.tick(6 * HOUR);
  const results = await Promise.allSettled(
    Array.from({ length: 10 }, () => copy(files, asset)),
  );
  assert.deepEqual(
    results.filter(({ status }) => status === "rejected"),
    [],
  );
});

it("without credentials only an explicit open fail mode hands images out", async () => {
  for (const [mode, open] of [
    ["closed", false],
    ["yes", false],
    ["open", true],
  ]) {
    objects.clear();
    const files = await withoutCredentials({ FILE_SCAN_FAIL_MODE: mode });
    await copy(files);
    if (!open) await assert.rejects(read(files), withheld("unchecked"), mode);
    else assert.deepEqual(await read(files), PICTURE);
  }
  assert.equal(
    seen("unchecked", { outcome: "returned", reason: "no_credentials" }),
    1,
  );
});

it("counts made before the host listens are given to it, and one that throws harms nothing", async () => {
  await scannerWith().check(PICTURE);
  const totals = new Map();
  const stop = onScanCount((name, labels, value) => {
    totals.set(JSON.stringify([name, labels]), value);
  });
  stop();
  const all = scanCounts();
  assert.equal(totals.size, all.length);
  for (const { name, labels, value } of all)
    assert.equal(totals.get(JSON.stringify([name, labels])), value);
  const stopThrowing = onScanCount(() => {
    throw new Error("no metrics");
  });
  assert.equal((await scannerWith().check(PICTURE)).status, "clear");
  stopThrowing();
});

it("the service is asked over https, or over http on this machine only", async () => {
  const asked = [];
  mock.method(globalThis, "fetch", async (url) => {
    asked.push(new URL(url).host);
    throw new Error("nobody there");
  });
  const lookUp = (baseUrl) =>
    new ArachnidShieldMatcher({
      username: "u",
      password: "p",
      baseUrl,
      batchWindowMs: 0,
    }).lookup(Buffer.alloc(32));
  for (const refused of [
    "http://shield.test/",
    "http://10.0.0.1/",
    "http://127.0.0.1.shield.test/",
    "ftp://localhost/",
  ])
    await assert.rejects(lookUp(refused), /must be https/);
  assert.deepEqual(asked, []);
  for (const fine of [
    "https://shield.test/",
    "http://127.0.0.1:81/",
    "http://localhost:81/",
    "http://[::1]:81/",
  ])
    await assert.rejects(lookUp(fine), /nobody there/);
  assert.equal(asked.length, 4);
});

// ------------------------------------------------- the ordinary log (7)

it("the ordinary log has the item and where it was, not who, the hashes or the service's answer", async () => {
  learn();
  const bucket = quarantineBucket();
  bucket.refuse = () => true;
  hookAnswer = 404;
  const scanner = scannerWith({ quarantine: bucket.quarantine });
  scanner["post"] = async () => {
    throw new Error("webhook answered 404");
  };
  const files = process_();
  files.scanner = scanner;
  await assert.rejects(copy(files), withheld());
  await assert.rejects(copy(files), withheld());
  await files.settled();
  bucket.refuse = () => false;
  await files.settled();
  const log = lines.join("\n");
  const [id] = bucket.items();
  for (const line of [
    "] MATCH {",
    "MATCH (repeat)",
    "NOT QUARANTINED yet",
    "ALERT NOT DELIVERED",
    "QUARANTINED after",
  ])
    assert.ok(
      lines.some((l) => l.includes(line) && l.includes(id)),
      line,
    );
  for (const place of [GUILD, CHANNEL, MESSAGE, FILE])
    assert.ok(log.includes(place));
  for (const detail of [USER, hashOf(PICTURE).toString("base64"), ANSWER.entry])
    assert.ok(!log.includes(detail), detail);
  // They are in the sealed record.
  const { detection } = await bucket.quarantine.get(id, "admin:1");
  assert.equal(detection.user_id, USER);
  assert.deepEqual(detection.match_details, ANSWER);

  // An asset's ids are its owner's and its picture's.
  lines = [];
  await assert.rejects(copy(process_(), { key: "mavatar" }), withheld());
  const [line] = lines.filter((l) => l.includes("] MATCH "));
  assert.ok(!line.includes(CHANNEL) && !line.includes(FILE));
  assert.match(line, /"object":"mavatar_0_/);
});

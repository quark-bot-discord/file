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
let alerts, hookAnswer, onAlert;
let lines, counted, stopCounting;
let known, away;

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
        "content-length": object.body.length,
      });
      return res.end(req.method === "GET" ? object.body : "");
    }
    if (req.method === "DELETE") {
      objects.delete(name);
      res.writeHead(204);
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
    objects.set(name, { body, metadata });
    res.writeHead(200, { etag: '"e"' });
    res.end();
  });
  hook = http.createServer(async (req, res) => {
    alerts.push(JSON.parse(await bodyOf(req)).content);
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
  served = PICTURE;
  alerts = [];
  hookAnswer = 204;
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

/** A bot process: its own storage and scanner over the same store. */
function process_(options) {
  const files = new FileStorage({
    s3Url: urls.store,
    s3FileBucket: "files",
    s3AccessKeyId: "k",
    s3SecretAccessKey: "s",
    s3Region: "us-east-1",
    encryptionSecret: "secret",
    scanner: options === null ? null : scannerWith(options),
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

it("the relevant data that never comes does not hold up the file", async () => {
  const bucket = quarantineBucket();
  const scanner = scannerWith({
    quarantine: bucket.quarantine,
    alertWebhook: undefined,
  });
  mock.timers.enable({ apis: ["setTimeout"] });
  const reported = scanner.report(
    {
      time: "",
      stage: "upload",
      source: "dashboard",
      provider: "p",
      category: "csam",
      match_type: null,
      pdq: "",
      guild_id: GUILD,
    },
    { content: PICTURE, relevantData: () => new Promise(() => {}) },
  );
  mock.timers.tick(30_000);
  const item = await bucket.quarantine.get(await reported, "admin:1");
  assert.equal(item.relevant_data_error, "not ready after 30 s");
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

// ------------------------------------------------- nothing silent (5, 6)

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

it("without credentials the start is an error, and each file that goes by is counted", async () => {
  assert.equal((await startWith({})).scanner, undefined);
  assert.match(lines[0], /NOT WORKING: no credentials/);
  assert.equal(seen("off", { reason: "no_credentials" }), 1);
  const files = process_(null);
  await copy(files);
  assert.equal(seen("unchecked"), 0, "switched off on purpose");
  files["noCredentials"] = true;
  await copy(files);
  assert.deepEqual(await read(files), PICTURE);
  assert.equal(
    seen("unchecked", {
      stage: "store",
      outcome: "stored",
      reason: "no_credentials",
    }),
    1,
  );
  assert.equal(
    seen("unchecked", {
      stage: "reupload",
      outcome: "returned",
      reason: "no_credentials",
    }),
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

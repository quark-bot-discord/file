/**
 * The quarantine store and what a match does with it: frames of animations,
 * the sealed write, the access log, expiry, the report reference, and the
 * export. S3 is an in-memory map; the matcher is a stand-in that answers
 * "match" for one chosen hash. No real abuse material is used anywhere: the
 * "matching" image is a generated pattern.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import sharp from "sharp";

const {
  Quarantine,
  QuarantineNotFound,
  quarantineFromEnv,
  reportFieldsOf,
  seal,
  unseal,
  parseKey,
} = await import("../dist/src/quarantine/index.js");
const { Scanner, framesToHash, pdqHashFrames, scanCredentialsSet, scannerFromEnv } =
  await import("../dist/src/scan/index.js");

const KEY = Buffer.alloc(32, 7);
const DAY = 24 * 60 * 60 * 1000;

/** An S3 bucket in a Map, answering the four commands the store sends. */
function memoryBucket() {
  const objects = new Map();
  const client = {
    objects,
    async send(command) {
      const name = command.constructor.name;
      const input = command.input;
      if (name === "PutObjectCommand") {
        objects.set(input.Key, Buffer.from(input.Body));
        return {};
      }
      if (name === "GetObjectCommand") {
        if (!objects.has(input.Key)) {
          const error = new Error("missing");
          error.name = "NoSuchKey";
          throw error;
        }
        return { Body: objects.get(input.Key) };
      }
      if (name === "DeleteObjectCommand") {
        objects.delete(input.Key);
        return {};
      }
      if (name === "ListObjectsV2Command") {
        return {
          Contents: [...objects.keys()]
            .filter((key) => key.startsWith(input.Prefix))
            .map((Key) => ({ Key, Size: objects.get(Key).length })),
          IsTruncated: false,
        };
      }
      throw new Error(`unexpected ${name}`);
    },
  };
  return client;
}

function storeAt(clock) {
  const client = memoryBucket();
  const quarantine = new Quarantine({
    client,
    bucket: "quarantine",
    key: KEY,
    now: () => new Date(clock.t),
  });
  return { client, quarantine };
}

const detection = (extra = {}) => ({
  time: "2026-11-05T10:00:00.000Z",
  stage: "upload",
  source: "dashboard",
  provider: "test-matcher",
  category: "csam",
  match_type: "exact",
  pdq: Buffer.alloc(32, 1).toString("base64"),
  guild_id: "706552170241064981",
  user_id: "254307281023172608",
  route: "/api/servers/[guild_id]/bot-profile/image",
  ...extra,
});

const accessActions = (client) =>
  [...client.objects.keys()]
    .filter((key) => key.startsWith("access/"))
    .map((key) => JSON.parse(client.objects.get(key).toString()).action);

/** A pattern with plenty of detail, so its PDQ quality is high. */
function pattern(w, h, k) {
  const data = Buffer.alloc(w * h * 3);
  for (let y = 0; y < h; y++)
    for (let x = 0; x < w; x++) {
      const i = (y * w + x) * 3;
      data[i] = (x * 7 * k + y * 3) % 256;
      data[i + 1] = ((x ^ y) * k * 5) % 256;
      data[i + 2] = (y * 11 + k * 40) % 256;
    }
  return data;
}

/** An animated GIF (or WebP) of `n` different frames. */
async function animation(n, format = "gif", w = 96, h = 64) {
  const frames = [];
  for (let k = 1; k <= n; k++) frames.push(pattern(w, h, k));
  return sharp(Buffer.concat(frames), {
    raw: { width: w, height: h * n, channels: 3, pageHeight: h },
  })
    .toFormat(format)
    .toBuffer();
}

/** Answers "match" for the hashes in `known`, "clear" for the rest. */
function stubMatcher(known = new Set(), { fail = false } = {}) {
  const asked = [];
  return {
    asked,
    name: "test-matcher",
    async lookup(hash) {
      asked.push(hash.toString("base64"));
      if (fail) throw new Error("unreachable");
      return known.has(hash.toString("base64"))
        ? { category: "csam", matchType: "exact", reference: "entry-1" }
        : null;
    },
  };
}

// ---------------------------------------------------------------- sealing

test("sealed objects open only with the key and under their own name", () => {
  const sealed = seal(KEY, "items/a/content", Buffer.from("bytes"));
  assert.equal(unseal(KEY, "items/a/content", sealed).toString(), "bytes");
  assert.throws(() => unseal(KEY, "items/b/content", sealed));
  assert.throws(() => unseal(Buffer.alloc(32, 8), "items/a/content", sealed));
  const flipped = Buffer.from(sealed);
  flipped[flipped.length - 1] ^= 1;
  assert.throws(() => unseal(KEY, "items/a/content", flipped));
});

test("the key is 32 bytes as hex or base64, and nothing else", () => {
  assert.equal(parseKey("07".repeat(32)).length, 32);
  assert.equal(parseKey(KEY.toString("base64")).length, 32);
  assert.throws(() => parseKey("short"));
});

test("not configured: no store", () => {
  assert.equal(quarantineFromEnv({}), undefined);
  assert.equal(
    quarantineFromEnv({ QUARANTINE_BUCKET: "q", S3_URI: "https://s3", S3_ACCESS_KEY_ID: "a", S3_ACCESS_KEY_SECRET: "b" }),
    undefined,
  );
  assert.ok(
    quarantineFromEnv({
      QUARANTINE_BUCKET: "q",
      QUARANTINE_KEY: KEY.toString("hex"),
      QUARANTINE_S3_URL: "https://garage.internal",
      QUARANTINE_S3_ACCESS_KEY_ID: "a",
      QUARANTINE_S3_SECRET_ACCESS_KEY: "b",
    }) instanceof Quarantine,
  );
});

// ---------------------------------------------------------------- the store

test("a write keeps the file and its data sealed, and logs it", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { client, quarantine } = storeAt(clock);
  const content = Buffer.from("not really an image, only test bytes");
  const id = await quarantine.put({
    detection: detection(),
    content,
    contentType: "image/png",
    fileName: "a.png",
    subject: { user_id: "254307281023172608", guild_id: "706552170241064981", ip: "203.0.113.9" },
    relevantData: { session: { username: "someone" } },
  });
  assert.match(id, /^[a-z0-9]+-[0-9a-f]{12}$/);

  // Nothing in the bucket is readable without the key.
  for (const [name, body] of client.objects) {
    if (name.startsWith("access/")) {
      assert.ok(!body.toString().includes("203.0.113.9"), "no IP in the access log");
      continue;
    }
    assert.ok(!body.includes(content), `${name} holds the file in the clear`);
    assert.ok(!body.toString().includes("203.0.113.9"), `${name} holds the IP in the clear`);
  }
  assert.deepEqual(accessActions(client), ["write"]);

  const [summary] = await quarantine.list("admin:1");
  assert.equal(summary.id, id);
  assert.equal(summary.relevant_data, undefined, "the list leaves out the relevant data");
  assert.equal(summary.subject.ip, "203.0.113.9");
  assert.equal(summary.content.bytes, content.length);
  assert.equal(summary.expires_at, new Date(clock.t + 365 * DAY).toISOString());

  const full = await quarantine.get(id, "admin:1");
  assert.deepEqual(full.relevant_data, { session: { username: "someone" } });
  assert.deepEqual(accessActions(client).sort(), ["list", "read", "write"]);
});

test("unknown or malformed ids are not found", async () => {
  const { quarantine } = storeAt({ t: Date.now() });
  await assert.rejects(quarantine.get("../../etc", "admin:1"), QuarantineNotFound);
  await assert.rejects(quarantine.get("abc-000000000000", "admin:1"), QuarantineNotFound);
});

test("an unreported item is deleted after a year, and not before", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { client, quarantine } = storeAt(clock);
  const id = await quarantine.put({ detection: detection(), content: Buffer.from("x"), subject: {} });

  clock.t += 364 * DAY;
  assert.equal((await quarantine.sweep()).items, 0);
  assert.ok(client.objects.has(`items/${id}/content`));

  clock.t += 2 * DAY;
  assert.equal((await quarantine.sweep()).items, 1);
  assert.ok(!client.objects.has(`items/${id}/content`));
  assert.ok(!client.objects.has(`items/${id}/record`));
  assert.ok(accessActions(client).includes("expire"));
});

test("an item not to be reported can be deleted, with a reason, unless reported or on hold", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { client, quarantine } = storeAt(clock);
  const id = await quarantine.put({ detection: detection(), content: Buffer.from("x"), subject: {} });
  await assert.rejects(quarantine.deleteUnreported(id, "  ", "admin:1"));
  await quarantine.setHold(id, "Police request", "admin:1");
  await assert.rejects(quarantine.deleteUnreported(id, "not CSEA", "admin:1"), /legal hold/);
  await quarantine.setHold(id, null, "admin:1");
  await quarantine.deleteUnreported(id, "harmful-abusive-material: not reportable", "admin:1");
  assert.ok(![...client.objects.keys()].some((n) => n.startsWith(`items/${id}/`)));
  await assert.rejects(quarantine.get(id, "admin:1"), QuarantineNotFound);
  assert.ok(accessActions(client).includes("delete_unreported"));

  const reported = await quarantine.put({ detection: detection(), content: Buffer.from("y"), subject: {} });
  await quarantine.recordReport(reported, { reference: "NCA-REF-1", reportedAt: new Date(clock.t - 1000).toISOString() }, "admin:1");
  await assert.rejects(quarantine.deleteUnreported(reported, "mistake", "admin:1"), /one year/);
});

test("a reported item is kept a year from the report, its reference five years", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { client, quarantine } = storeAt(clock);
  const id = await quarantine.put({ detection: detection(), content: Buffer.from("x"), subject: {} });

  clock.t += 200 * DAY;
  const reportedAt = new Date(clock.t - DAY).toISOString();
  const record = await quarantine.recordReport(id, { reference: "NCA-123", reportedAt }, "admin:1");
  assert.equal(record.report.reference, "NCA-123");
  assert.equal(record.expires_at, new Date(Date.parse(reportedAt) + 365 * DAY).toISOString());

  // Past a year from detection, inside a year from the report: kept.
  clock.t = Date.parse("2026-11-05T10:00:00Z") + 400 * DAY;
  assert.equal((await quarantine.sweep()).items, 0);
  assert.ok(client.objects.has(`items/${id}/content`));

  // Past a year from the report: the item goes, the reference stays.
  clock.t = Date.parse(reportedAt) + 366 * DAY;
  const swept = await quarantine.sweep();
  assert.equal(swept.items, 1);
  assert.equal(swept.references, 0);
  const [kept] = await quarantine.references("admin:1");
  assert.equal(kept.reference, "NCA-123");

  // Five years from the report: the reference goes too.
  clock.t = Date.parse(reportedAt) + 5 * 365 * DAY + DAY;
  assert.equal((await quarantine.sweep()).references, 1);
  assert.deepEqual(await quarantine.references("admin:1"), []);
});

test("a report reference must be given, and dated in the past", async () => {
  const clock = { t: Date.now() };
  const { quarantine } = storeAt(clock);
  const id = await quarantine.put({ detection: detection(), content: Buffer.from("x"), subject: {} });
  await assert.rejects(quarantine.recordReport(id, { reference: " ", reportedAt: new Date().toISOString() }, "admin:1"));
  await assert.rejects(
    quarantine.recordReport(id, { reference: "R", reportedAt: new Date(clock.t + DAY).toISOString() }, "admin:1"),
  );
});

test("there is no way to export the file: it only ever goes to the NCA through the API", async () => {
  const { quarantine } = storeAt({ t: Date.now() });
  assert.equal(quarantine.exportContent, undefined);
});

test("the report fields carry Schedule 1's items in order, and say what is not held", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:00:00Z") });
  const id = await quarantine.put({
    detection: detection({
      stage: "store",
      source: "bot",
      channel_id: "1",
      attachment_id: "2",
      match_details: { classification: "csam", match_type: "exact" },
    }),
    content: Buffer.from("x"),
    contentType: "image/png",
    subject: {
      user_id: "254307281023172608",
      username: "someone",
      guild_id: "706552170241064981",
      guild_name: "Test server",
      message_id: "3",
    },
  });
  const fields = await quarantine.reportFields(id, "admin:1");
  assert.deepEqual(Object.keys(fields).slice(0, 7), [
    "1_reporting_service",
    "2_priority",
    "3_user",
    "4_content",
    "5_how_detected",
    "6_when_and_where",
    "7_relevant_data_two_weeks",
  ]);
  assert.equal(fields["5_how_detected"].classification, "csam");
  assert.deepEqual(fields["5_how_detected"].match_response, { classification: "csam", match_type: "exact" });
  assert.equal(fields["5_how_detected"].pdq_hash_hex, "01".repeat(32));
  assert.equal(fields["3_user"].discord_user_id, "254307281023172608");
  assert.equal(fields["3_user"].account_created_at, "2016-12-02T18:06:20.596Z");
  assert.equal(fields["3_user"].ip_address, null);
  assert.equal(fields["6_when_and_where"].discord_server_name, "Test server");
  assert.equal(fields["6_when_and_where"].discord_message_id, "3");
  assert.ok(fields.not_available.some((line) => line.startsWith("IP address: not available")));
  assert.equal(typeof reportFieldsOf, "function");
});

test("the report links the message and the profile, and the upload page for a dashboard upload", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:00:00Z") });
  const bot = await quarantine.put({
    detection: detection({ stage: "store", source: "bot", channel_id: "706552170241064982", attachment_id: "2" }),
    content: Buffer.from("x"),
    subject: { user_id: "254307281023172608", guild_id: "706552170241064981", message_id: "706552170241064983" },
  });
  const fields = await quarantine.reportFields(bot, "admin:1");
  assert.equal(
    fields["6_when_and_where"].url,
    "https://discord.com/channels/706552170241064981/706552170241064982/706552170241064983",
  );
  assert.equal(fields["3_user"].profile_url, "https://discord.com/users/254307281023172608");

  const upload = await quarantine.put({
    detection: detection(),
    content: Buffer.from("x"),
    subject: { user_id: "254307281023172608", route: "/dashboard/706552170241064981/bot-profile" },
  });
  assert.equal(
    (await quarantine.reportFields(upload, "admin:1"))["6_when_and_where"].url,
    "https://quark.bot/dashboard/706552170241064981/bot-profile",
  );

  const noMessage = await quarantine.put({
    detection: detection({ stage: "store", source: "bot", user_id: undefined }),
    content: Buffer.from("x"),
    subject: {},
  });
  const bare = await quarantine.reportFields(noMessage, "admin:1");
  assert.equal(bare["6_when_and_where"].url, null);
  assert.equal(bare["3_user"].profile_url, null);
});

test("a stored picture is reported as what it is, not as an attachment in a channel", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-12-22T10:00:00Z") });
  const picture = (object, owner) =>
    quarantine.put({
      detection: detection({ category: "csam", stage: "reupload", source: "assets", user_id: undefined, guild_id: "706552170241064981", channel_id: owner, attachment_id: "a_hash", object }),
      content: GIF,
      subject: { guild_id: "706552170241064981", channel_id: owner, attachment_id: "a_hash" },
    });

  const avatar = await picture("2_mavatar_1_00ff.enc", "254307281023172608");
  const fields = await quarantine.reportFields(avatar, "admin:1");
  assert.equal(fields["3_user"].discord_user_id, "254307281023172608");
  const where = fields["6_when_and_where"];
  assert.equal(where.where, "A member's server avatar in a Discord server, stored by Quark for its logs");
  assert.deepEqual([where.discord_channel_id, where.discord_attachment_id, where.url], [null, null, null]);
  assert.deepEqual(where.asset, { belongs_to: "Discord user ID 254307281023172608", image_hash: "a_hash" });

  const { calls, fetchImpl } = typedFetch(okN);
  await quarantine.submitToNca(avatar, "admin:1", { ...NCA, fetchImpl });
  const lines = calls[0].submission.reportedInformation.additionalInformation.map((l) => l.value).join("\n");
  assert.match(lines, /Where: A member's server avatar/);
  assert.match(lines, /Belongs to: Discord user ID 254307281023172608/);
  assert.doesNotMatch(lines, /channel ID|Attachment/i);

  const icon = await quarantine.reportFields(await picture("2_gicon_0_00ff.enc", "706552170241064981"), "admin:1");
  assert.equal(icon["3_user"].discord_user_id, null);
  assert.equal(icon["6_when_and_where"].asset.belongs_to, "Discord server ID 706552170241064981");
});

test("a report says it relates to an earlier one about the same user or the same image", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { quarantine } = storeAt(clock);
  const first = await quarantine.put({
    detection: detection({ pdq: Buffer.alloc(32, 7).toString("base64"), guild_id: "500000000000000001" }),
    content: Buffer.from("a"),
    subject: { user_id: "254307281023172608" },
  });
  clock.t += 3600_000;
  await quarantine.recordReport(first, { reference: "NCA-1", reportedAt: new Date(clock.t).toISOString() }, "admin:1");
  const sameImage = await quarantine.put({
    detection: detection({ pdq: Buffer.alloc(32, 9).toString("base64"), user_id: "300000000000000001", guild_id: "500000000000000002" }),
    content: Buffer.from("b"),
    subject: { user_id: "300000000000000001" },
  });
  clock.t += 3600_000;
  await quarantine.recordReport(sameImage, { reference: "NCA-2", reportedAt: new Date(clock.t).toISOString() }, "admin:1");
  const unrelated = await quarantine.put({
    detection: detection({ pdq: Buffer.alloc(32, 3).toString("base64"), user_id: "300000000000000002", guild_id: "500000000000000003" }),
    content: Buffer.from("c"),
    subject: { user_id: "300000000000000002" },
  });
  await quarantine.recordReport(unrelated, { reference: "NCA-3", reportedAt: new Date(clock.t).toISOString() }, "admin:1");

  // Same user as the first, same image as the second.
  const now = await quarantine.put({
    detection: detection({ pdq: Buffer.alloc(32, 9).toString("base64"), guild_id: "500000000000000004" }),
    content: Buffer.from("d"),
    subject: { user_id: "254307281023172608" },
  });
  const previous = (await quarantine.reportFields(now, "admin:1"))["8_previous_reports"];
  assert.equal(previous.relates_to_previous_report, true);
  assert.deepEqual(
    previous.reports.map((r) => [r.reference, r.relates_by]),
    [["NCA-1", "same user"], ["NCA-2", "same image"]],
  );

  // The unrelated report relates to nothing earlier.
  const alone = await quarantine.reportFields(unrelated, "admin:1");
  assert.deepEqual(alone["8_previous_reports"], { relates_to_previous_report: false, reports: [] });

  // A reference outlives its item, and still matches by the user it kept.
  clock.t += 400 * 86400_000;
  await quarantine.sweep();
  const later = await quarantine.put({
    detection: detection({ pdq: Buffer.alloc(32, 5).toString("base64") }),
    content: Buffer.from("e"),
    subject: { user_id: "254307281023172608" },
  });
  assert.deepEqual(
    (await quarantine.reportFields(later, "admin:1"))["8_previous_reports"].reports.map((r) => r.reference),
    ["NCA-1"],
  );

});

test("the report carries the file's EXIF, or says there is none", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:00:00Z") });
  const withExif = await sharp(pattern(32, 32, 2), { raw: { width: 32, height: 32, channels: 3 } })
    .jpeg()
    .withExif({ IFD0: { Make: "TestCam", Model: "Model 1" } })
    .toBuffer();
  const id = await quarantine.put({ detection: detection(), content: withExif, subject: {} });
  const fields = await quarantine.reportFields(id, "admin:1");
  assert.equal(fields["4_content"].exif.tags.Make, "TestCam");
  assert.equal(fields["4_content"].exif.tags.Model, "Model 1");
  assert.ok(fields["4_content"].exif.raw_base64.length > 0);
  assert.ok(!fields.not_available.some((line) => line.startsWith("EXIF")));

  const plain = await sharp(pattern(32, 32, 2), { raw: { width: 32, height: 32, channels: 3 } }).png().toBuffer();
  const bare = await quarantine.put({ detection: detection(), content: plain, subject: {} });
  const none = await quarantine.reportFields(bare, "admin:1");
  assert.deepEqual(none["4_content"].exif, { tags: null, raw_base64: null });
  assert.ok(none.not_available.includes("EXIF data: none in the file"));
});

test("billing records from the app go in the report, and decide what is said to be not held", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:00:00Z") });
  const id = await quarantine.put({ detection: detection(), content: Buffer.from("x"), subject: { user_id: "254307281023172608" } });

  const unchecked = await quarantine.reportFields(id, "admin:1");
  assert.equal(unchecked["3_user"].billing, null);
  assert.ok(unchecked.not_available.includes("Billing details: not checked"));

  const never = await quarantine.reportFields(id, "admin:1", { billing: [] });
  assert.deepEqual(never["3_user"].billing, []);
  assert.ok(never.not_available.some((line) => line.startsWith("Billing name, address, email and phone: the user has never paid")));

  const record = {
    source: "Stripe customer cus_1",
    name: "A Person",
    email: "a@example.com",
    phone: null,
    address: { line1: "1 Street", city: "Town", postal_code: "AB1 2CD", country: "GB" },
    payment_methods: [{ type: "card", name: "A Person", email: null, phone: null, address: null }],
  };
  const paid = await quarantine.reportFields(id, "admin:1", { billing: [record] });
  assert.deepEqual(paid["3_user"].billing, [record]);
  assert.ok(!paid.not_available.some((line) => line.startsWith("Email")));
  assert.ok(paid.not_available.includes("Telephone number: not on the user's billing records"));

  const down = await quarantine.reportFields(id, "admin:1", { billingError: "Stripe did not answer" });
  assert.equal(down["3_user"].billing, null);
  assert.ok(down.not_available.includes("Billing details: could not be checked (Stripe did not answer)"));
});

test("priority: one of three levels, recorded, logged, and in the report", async () => {
  const { client, quarantine } = storeAt({ t: Date.now() });
  const id = await quarantine.put({ detection: detection(), content: Buffer.from("x"), subject: {} });
  assert.equal((await quarantine.reportFields(id, "admin:1"))["2_priority"].level, null);
  await assert.rejects(quarantine.setPriority(id, "whenever", "admin:1"));
  const record = await quarantine.setPriority(id, "immediate_risk", "admin:1");
  assert.equal(record.priority.level, "immediate_risk");
  assert.equal(record.priority.set_by, "admin:1");
  const fields = await quarantine.reportFields(id, "admin:1");
  assert.match(fields["2_priority"].meaning, /call 999 first/);
  assert.ok(accessActions(client).includes("set_priority"));
});

test("the two weeks of relevant data are snapshotted: at the match, and parts added after", async () => {
  const { client, quarantine } = storeAt({ t: Date.now() });
  const atMatch = {
    window: { from: "2026-10-22T10:00:00.000Z", to: "2026-11-05T10:00:00.000Z" },
    cached_messages: [{ id: "9", content: "hello", attachments: [{ id: "2", name: "a.png", size: 10 }] }],
  };
  const id = await quarantine.put({
    detection: detection(), content: Buffer.from("x"), subject: {}, relevantData: atMatch,
  });
  await quarantine.addRelevantData(id, "website", { log_archive: { rows: [{ log_id: "L1" }] } }, "system:website");
  await assert.rejects(quarantine.addRelevantData(id, "../x", {}, "system:website"));
  for (const [name, body] of client.objects)
    if (!name.startsWith("access/")) assert.ok(!body.toString().includes("hello"), `${name} in the clear`);
  const item = await quarantine.get(id, "admin:1");
  assert.deepEqual(item.relevant_data, atMatch);
  assert.deepEqual(item.relevant_data_parts.website, { log_archive: { rows: [{ log_id: "L1" }] } });
  // The list never carries it.
  const [summary] = await quarantine.list("admin:1");
  assert.equal(summary.relevant_data, undefined);
  assert.ok(accessActions(client).includes("add_relevant_data"));
});

test("the report as submitted is kept with its reference, and a hold stops expiry", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { client, quarantine } = storeAt(clock);
  const id = await quarantine.put({ detection: detection(), content: Buffer.from("x"), subject: {} });
  await quarantine.recordReport(id, { reference: "NCA-9", reportedAt: new Date(clock.t).toISOString() }, "admin:1");
  const item = await quarantine.get(id, "admin:1");
  assert.equal(item.submitted.reference, "NCA-9");
  assert.ok(item.submitted.report["5_how_detected"], "the fields as they stood");

  await assert.rejects(quarantine.setHold(id, "  ", "admin:1"));
  await quarantine.setHold(id, "Police request, ref 123", "admin:1");
  clock.t += 6 * 365 * DAY;
  const held = await quarantine.sweep();
  assert.equal(held.items, 0);
  assert.equal(held.references, 0);
  assert.ok(client.objects.has(`items/${id}/content`));
  // Lifted: it goes, everything under it.
  await quarantine.setHold(id, null, "admin:1");
  const swept = await quarantine.sweep();
  assert.equal(swept.items, 1);
  assert.equal(swept.references, 1);
  assert.deepEqual([...client.objects.keys()].filter((k) => k.startsWith("items/")), []);
  assert.ok(accessActions(client).includes("set_hold"));
});

test("every access is logged, append-only, with who, what and when", async () => {
  const { client, quarantine } = storeAt({ t: Date.parse("2026-11-05T10:00:00Z") });
  const id = await quarantine.put({ detection: detection(), content: Buffer.from("x"), subject: {} });
  await quarantine.list("admin:1");
  await quarantine.get(id, "admin:1");
  await quarantine.reportFields(id, "admin:2");
  await quarantine.setPriority(id, "other", "admin:2");
  const names = [...client.objects.keys()].filter((k) => k.startsWith("access/"));
  assert.equal(names.length, 5, "one object per access, none overwritten");
  const entries = names.map((n) => JSON.parse(client.objects.get(n).toString()));
  assert.deepEqual(
    entries.map((e) => [e.actor, e.action]).sort(),
    [["admin:1", "list"], ["admin:1", "read"], ["admin:2", "export_fields"], ["admin:2", "set_priority"], ["system:dashboard", "write"]].sort(),
  );
  for (const e of entries) assert.match(e.time, /^2026-11-05T/);
  const log = await quarantine.accessLog("admin:1");
  assert.equal(log.length, 5);
});

// ---------------------------------------------------------------- frames

test("frames to hash: all up to the cap, then spread from first to last", () => {
  assert.deepEqual(framesToHash(1, 32), [0]);
  assert.deepEqual(framesToHash(5, 32), [0, 1, 2, 3, 4]);
  assert.deepEqual(framesToHash(100, 5), [0, 25, 50, 74, 99]);
  assert.deepEqual(framesToHash(9, 1), [0]);
});

for (const format of ["gif", "webp"]) {
  test(`every frame of an animated ${format} is checked, not just the first`, async () => {
    const image = await animation(6, format);
    const { frames, total } = await pdqHashFrames(image, 32);
    assert.equal(total, 6);
    assert.equal(frames.length, 6);
    assert.equal(new Set(frames.map((f) => f.hash.toString("base64"))).size, 6, "frames differ");

    // Only the fifth frame is "known".
    const known = frames[4].hash.toString("base64");
    const scanner = new Scanner({ matcher: stubMatcher(new Set([known])) });
    const verdict = await scanner.check(image);
    assert.equal(verdict.status, "match");
    assert.equal(verdict.frame, 4);
    assert.deepEqual(verdict.frames, { total: 6, checked: 6 });

    // Checking only the first frame would have missed it.
    const firstOnly = new Scanner({ matcher: stubMatcher(new Set([known])), maxFrames: 1 });
    assert.equal((await firstOnly.check(image)).status, "clear");
  });
}

test("past the frame cap, frames are spread out and the last one is checked", async () => {
  const image = await animation(10, "gif", 64, 48);
  const { frames, total } = await pdqHashFrames(image, 4);
  assert.equal(total, 10);
  assert.deepEqual(frames.map((f) => f.frame), [0, 3, 6, 9]);
});

test("one frame the matcher cannot answer for makes the whole file an error", async () => {
  const image = await animation(3);
  const scanner = new Scanner({ matcher: stubMatcher(new Set(), { fail: true }) });
  const verdict = await scanner.check(image);
  assert.deepEqual(verdict, { status: "error", reason: "matcher_unavailable" });
});

// ---------------------------------------------------------------- a match

test("a match is quarantined with the file, and the alert names the item but not the person's data", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { client, quarantine } = storeAt(clock);
  const image = await animation(2);
  const { frames } = await pdqHashFrames(image, 32);
  const known = frames[1].hash.toString("base64");

  const sent = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    sent.push({ url, body: JSON.parse(init.body) });
    return new Response(null, { status: 204 });
  };
  try {
    const scanner = new Scanner({
      matcher: stubMatcher(new Set([known])),
      quarantine,
      alertWebhook: "https://discord.test/api/webhooks/1/x",
    });
    const verdict = await scanner.check(image);
    assert.equal(verdict.status, "match");
    const id = await scanner.report(
      detection({ pdq: verdict.hash, frame: verdict.frame, hashes: verdict.hashes }),
      {
        content: image,
        contentType: "image/gif",
        subject: { user_id: "254307281023172608", guild_id: "706552170241064981", ip: "203.0.113.9" },
        relevantData: async () => ({ username: "someone" }),
      },
    );
    assert.ok(id);
    const record = await quarantine.get(id, "admin:1");
    assert.equal(record.detection.frame, 1);
    assert.deepEqual(record.relevant_data, { username: "someone" });
    assert.ok(client.objects.has(`items/${id}/content`));

    assert.equal(sent.length, 1);
    const alert = sent[0].body.content;
    assert.ok(alert.includes(id), "the alert names the quarantine item");
    assert.ok(!alert.includes("203.0.113.9"), "no IP in the alert");
    assert.ok(!alert.includes("someone"), "no relevant data in the alert");
    assert.ok(!/https?:\/\//.test(alert), "no link in the alert");

    // The same upload again is not kept twice.
    assert.equal(
      await scanner.report(detection({ pdq: verdict.hash }), { content: image }),
      undefined,
    );
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("with no quarantine, a match is still alerted, saying it was not kept", async () => {
  const sent = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    sent.push(JSON.parse(init.body));
    return new Response(null, { status: 204 });
  };
  try {
    const scanner = new Scanner({
      matcher: stubMatcher(),
      alertWebhook: "https://discord.test/api/webhooks/1/x",
    });
    assert.equal(await scanner.report(detection(), { content: Buffer.from("x") }), undefined);
    assert.match(sent[0].content, /NOT QUARANTINED/);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("no credentials: no scanner, and the check reads as off", () => {
  assert.equal(scannerFromEnv({}), undefined);
  assert.equal(scanCredentialsSet({}), false);
  assert.equal(scanCredentialsSet({ ARACHNID_SHIELD_USERNAME: "u", ARACHNID_SHIELD_PASSWORD: "p" }), true);
});

test("the start-up self-test logs one line: LIVE, or NOT LIVE with the reason", async () => {
  const lines = [];
  const log = console.log;
  const error = console.error;
  console.log = (line) => lines.push(line);
  console.error = (line) => lines.push(line);
  try {
    const live = new Scanner({ matcher: stubMatcher(), quarantine: {} });
    assert.equal(await live.selfTest("website"), true);
    const refused = new Scanner({
      matcher: { name: "arachnid-shield", lookup: async () => { throw new Error("Arachnid Shield answered 401"); } },
      quarantine: {},
    });
    assert.equal(await refused.selfTest("serverlog"), false);
  } finally {
    console.log = log;
    console.error = error;
  }
  assert.match(lines[0], /^\[FILE SCAN\] LIVE in website: hashing works and test-matcher accepted the credentials/);
  assert.match(lines[1], /^\[FILE SCAN\] NOT LIVE in serverlog, images cannot be checked: Arachnid Shield answered 401/);
});

test("the object store for log avatars puts, gets and deletes, and is off when not configured", async () => {
  const { ObjectStore, objectStoreFromEnv } = await import("../dist/src/objects/index.js");
  assert.equal(objectStoreFromEnv("LOG_AVATAR", {}), undefined);
  const client = memoryBucket();
  const realSend = client.send;
  client.send = async (command) => {
    const answer = await realSend(command);
    const bytes = answer.Body;
    if (bytes) answer.Body = { transformToByteArray: async () => bytes };
    return answer;
  };
  const store = new ObjectStore(client, "avatars");
  await store.put("log-avatars/1/abc.png", Buffer.from("png"), "image/png");
  assert.equal((await store.get("log-avatars/1/abc.png")).toString(), "png");
  assert.equal(await store.get("log-avatars/1/none.png"), null);
  assert.equal(await store.delete("log-avatars/1/abc.png"), true);
  assert.equal(await store.get("log-avatars/1/abc.png"), null);
  assert.equal(await store.delete("log-avatars/1/abc.png"), false);
});

// ---------------------------------------------------------------- writes that fail

/** Runs `work` with console.error collected. */
async function errorsOf(work) {
  const lines = [];
  const { error } = console;
  console.error = (...parts) => lines.push(parts.join(" "));
  try {
    await work();
  } finally {
    console.error = error;
  }
  return lines;
}

/** Makes the writes whose name `refused` accepts fail, until it is changed. */
function refusing(client) {
  const rule = { refused: () => false };
  const { send } = client;
  client.send = async (command) => {
    if (command.constructor.name === "PutObjectCommand" && rule.refused(command.input.Key))
      throw new Error("the bucket is away");
    return send(command);
  };
  return rule;
}

test("a file whose record was never written is listed after a day, held, and deleted after a year", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { client, quarantine } = storeAt(clock);
  const rule = refusing(client);
  rule.refused = (name) => name.endsWith("/record");
  const input = { detection: detection(), content: Buffer.from("file"), subject: {} };
  await assert.rejects(quarantine.put(input), /away/);
  await assert.rejects(quarantine.put(input), /away/);
  rule.refused = () => false;
  assert.deepEqual(await quarantine.list("admin:1"), [], "its record may still come");

  clock.t += DAY + 1;
  const items = await quarantine.list("admin:1");
  assert.equal(items.length, 2);
  const [item, other] = items;
  assert.match(item.incomplete, /never written/);
  assert.equal(item.detected_at, "2026-11-05T10:00:00.000Z");
  assert.equal(item.content.bytes, 4);
  assert.match(quarantine.autoReportBlocker(item), /by hand/);
  await assert.rejects(quarantine.submitToNca(item.id, "admin:1", NCA), /Cannot be reported from here/);
  const fields = await quarantine.reportFields(item.id, "admin:1");
  assert.match(fields["6_when_and_where"].where, /^Not known/);
  assert.match(fields["5_how_detected"].method, /^Not known/);
  assert.match(fields["4_content"].description, /^Not known/);
  await quarantine.setHold(other.id, "case 1", "admin:1");

  clock.t = Date.parse("2027-11-05T09:59:59Z");
  assert.equal((await quarantine.sweep()).items, 0);
  clock.t += 2000;
  assert.deepEqual(await quarantine.sweep(), { items: 1, references: 0, accessEntries: 0, failed: 0 });
  assert.ok(![...client.objects.keys()].some((name) => name.includes(item.id)));
  assert.ok(client.objects.has(`items/${other.id}/content`));
});

test("what cannot be read is kept and does not stop the sweep of the rest", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { client, quarantine } = storeAt(clock);
  const put = () => quarantine.put({ detection: detection(), content: Buffer.from("file"), subject: {} });
  const ids = [await put(), await put(), await put()].sort();
  const broken = `items/${ids[0]}/record`;
  client.objects.set(broken, Buffer.from("not sealed"));
  client.objects.set("references/0", Buffer.from("not sealed"));
  client.objects.set("register/0", Buffer.from("not sealed"));
  const undated = seal(KEY, "references/1", Buffer.from("{}"));
  client.objects.set("references/1", undated);
  clock.t += 366 * DAY;
  let done;
  const errors = await errorsOf(async () => (done = await quarantine.sweep()));
  assert.deepEqual(done, { items: 2, references: 0, accessEntries: 0, failed: 4 });
  assert.equal(client.objects.get("references/1"), undated);
  assert.deepEqual(
    [...client.objects.keys()].filter((name) => name.startsWith("items/")).sort(),
    [`items/${ids[0]}/content`, broken],
  );
  assert.equal(errors.length, 4);
  assert.ok(errors[0].includes(ids[0]));
});

test("when only the access log cannot be written, the file is in quarantine and the alert says so", async () => {
  const { client, quarantine } = storeAt({ t: Date.parse("2026-11-05T10:00:00Z") });
  refusing(client).refused = (name) => name.startsWith("access/");
  const sent = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    sent.push(JSON.parse(init.body).content);
    return new Response(null, { status: 204 });
  };
  try {
    const scanner = new Scanner({
      matcher: stubMatcher(),
      quarantine,
      alertWebhook: "https://discord.test/api/webhooks/1/x",
    });
    let id;
    const errors = await errorsOf(async () => {
      id = await scanner.report(detection(), { content: Buffer.from("x") });
      assert.equal(await scanner.settled(), 0);
    });
    assert.ok(client.objects.has(`items/${id}/record`));
    assert.equal(sent.length, 1);
    assert.ok(sent[0].includes(id));
    assert.ok(!sent[0].includes("NOT QUARANTINED"));
    assert.equal(errors.length, 1);
    assert.match(errors[0], new RegExp(`write of ${id} is done, but its access log entry could not be written`));
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("a second try of a write completes the item and never replaces a record that is there", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { quarantine } = storeAt(clock);
  const id = quarantine.newId();
  clock.t += 5 * 60 * 1000;
  const input = { id, detection: detection(), content: Buffer.from("file"), subject: {} };
  assert.equal(await quarantine.put(input), id);
  assert.equal((await quarantine.get(id, "admin:1")).detected_at, "2026-11-05T10:00:00.000Z");
  await quarantine.setPriority(id, "other", "admin:1");
  assert.equal(await quarantine.put(input), id);
  assert.equal((await quarantine.get(id, "admin:1")).priority.level, "other");
  await assert.rejects(quarantine.put({ ...input, id: "../x" }), QuarantineNotFound);
});

test("the list does not read a file whose record is missing, and has a blank for a record it cannot read", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { client, quarantine } = storeAt(clock);
  const put = (extra) =>
    quarantine.put({ detection: detection(extra), content: Buffer.from("file"), subject: {} });
  const whole = await put();
  clock.t += 1000;
  const torn = await put();
  clock.t += 1000;
  const bare = await put();
  client.objects.set(`items/${torn}/record`, Buffer.from("not sealed"));
  client.objects.delete(`items/${bare}/record`);
  clock.t += 2 * DAY;
  const read = [];
  const { send } = client;
  client.send = (command) => {
    if (command.constructor.name === "GetObjectCommand") read.push(command.input.Key);
    return send(command);
  };
  let items;
  const errors = await errorsOf(async () => (items = await quarantine.list("admin:1")));
  assert.deepEqual(items.map((i) => i.id), [bare, torn, whole]);
  assert.match(items[0].incomplete, /never written/);
  assert.match(items[1].unreadable, /Not a sealed/);
  assert.deepEqual(items.map((i) => i.content.bytes), [4, 4, 4]);
  assert.equal(items[1].detected_at, "2026-11-05T10:00:01.000Z");
  assert.equal(items[2].unreadable ?? items[2].incomplete, undefined);
  assert.ok(!read.some((name) => name.endsWith("/content")));
  assert.equal(errors.length, 1);
  assert.match(quarantine.autoReportBlocker(items[1], items), /cannot be read/);
  // The others are still reported, also with a reference that cannot be read.
  client.objects.set("references/0", Buffer.from("not sealed"));
  const fetchImpl = async () =>
    new Response(JSON.stringify({ referralID: "r", referralFriendlyID: "NCA-2", reportID: 1 }), { status: 200 });
  await errorsOf(async () => {
    const { record } = await quarantine.submitToNca(whole, "admin:1", { ...NCA, fetchImpl });
    assert.equal(record.report.reference, "NCA-2");
  });
});

test("a store that does not answer for one record stops the list, so that nothing is concluded from what is missing", async () => {
  const { client, quarantine } = storeAt({ t: Date.parse("2026-11-05T10:00:00Z") });
  const put = () =>
    quarantine.put({ detection: detection({ attachment_id: "5" }), content: Buffer.from("file"), subject: {} });
  const [first, twin] = [await put(), await put()].sort();
  const { send } = client;
  let away = `items/${first}/record`;
  client.send = async (command) => {
    if (command.constructor.name === "GetObjectCommand" && command.input.Key === away)
      throw Object.assign(new Error("socket hang up"), { code: "ECONNRESET" });
    return send(command);
  };
  await assert.rejects(quarantine.list("system:auto-report"), /socket hang up/);
  // A report that fails there was not sent: it is tried again.
  const fetchImpl = async () => assert.fail("nothing is sent");
  await assert.rejects(quarantine.submitToNca(twin, "system:auto-report", { ...NCA, fetchImpl }), /hang up/);
  away = "";
  const items = await quarantine.list("system:auto-report");
  const { error } = items.find((i) => i.id === twin).nca;
  assert.deepEqual([error.permanent, error.uncertain], [false, undefined]);
  assert.equal(quarantine.autoReportBlocker(items.find((i) => i.id === twin), items), `same file as ${first}`);
});

test("an item that becomes unreadable still covers the other item of the same file", async () => {
  const { client, quarantine } = storeAt({ t: Date.parse("2026-11-05T10:00:00Z") });
  const put = (attachment_id) =>
    quarantine.put({ detection: detection({ attachment_id }), content: Buffer.from("file"), subject: {} });
  const [first, twin] = [await put("5"), await put("5")].sort();
  const other = await put("6");
  const covers = () => accessActions(client).filter((action) => action === "mark_covered").length;
  await quarantine.list("system:auto-report");
  assert.equal(covers(), 0, "the first one is not reported yet");
  await quarantine.recordReport(first, { reference: "NCA-1", reportedAt: "2026-11-05T09:00:00Z" }, "admin:1");
  const before = client.objects.get(`items/${twin}/record`);
  await quarantine.list("system:auto-report");
  await quarantine.list("system:auto-report");
  assert.equal(covers(), 1);
  assert.equal(client.objects.get(`items/${twin}/record`), before, "the record is not written");
  client.objects.set(`items/${first}/record`, Buffer.from("not sealed"));
  let items;
  await errorsOf(async () => (items = await quarantine.list("system:auto-report")));
  const blocker = (id) => quarantine.autoReportBlocker(items.find((i) => i.id === id), items);
  assert.equal(blocker(twin), `same file as ${first}`);
  assert.equal(blocker(other), null);
});

test("a copy found later is neither reported again nor cleared when the time of the reported item is over", async () => {
  for (const category of ["csam", "harmful-abusive-material"]) {
    const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
    const { client, quarantine } = storeAt(clock);
    const put = (category) =>
      quarantine.put({ detection: detection({ category, attachment_id: "5" }), content: Buffer.from("file"), subject: {} });
    const first = await put("csam");
    await quarantine.recordReport(first, { reference: "NCA-1", reportedAt: "2026-11-05T09:00:00Z" }, "admin:1");
    clock.t += 25 * DAY;
    const copy = await put(category);
    await quarantine.list("system:auto-report");
    clock.t += 341 * DAY;
    await quarantine.sweep();
    const items = await quarantine.list("system:auto-report");
    assert.deepEqual(items.map((i) => i.id), [copy], "the reported one is gone");
    const isCsam = category === "csam";
    assert.equal(quarantine.autoReportBlocker(items[0], items), `same file as ${first}${isCsam ? "" : ", which is csam"}`);
    if (isCsam) continue;
    await assert.rejects(quarantine.deleteUnreported(copy, "not CSEA", "system:safety-auto"), new RegExp(`${first}, classified csam`));
    assert.ok(client.objects.has(`items/${copy}/content`));
  }
});

test("an item deleted without a report covers nothing any more", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:00:00Z") });
  const put = () =>
    quarantine.put({ detection: detection({ attachment_id: "5" }), content: Buffer.from("file"), subject: {} });
  const [first, twin] = [await put(), await put()].sort();
  const blocker = async () => {
    const items = await quarantine.list("system:auto-report");
    return quarantine.autoReportBlocker(items.find((i) => i.id === twin), items);
  };
  assert.equal(await blocker(), `same file as ${first}`);
  await quarantine.deleteUnreported(first, "a drawing", "admin:1");
  assert.equal(await blocker(), null);
});

/** Two readable items and one whose record another key sealed. */
async function withDamaged() {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { client, quarantine } = storeAt(clock);
  const put = (category, attachment_id, to = quarantine) =>
    to.put({ detection: detection({ category, attachment_id }), content: Buffer.from("file"), subject: {} });
  const old = await put("harmful-abusive-material", "6");
  const wrongKey = new Quarantine({ client, bucket: "quarantine", key: Buffer.alloc(32, 9), now: () => new Date(clock.t) });
  const damaged = await put("csam", "5", wrongKey);
  const list = async () => {
    let items;
    await errorsOf(async () => (items = await quarantine.list("system:auto-report")));
    return items;
  };
  const quietly = async (work) => {
    let result;
    await errorsOf(async () => (result = await work()));
    return result;
  };
  return {
    clock, client, quarantine, wrongKey, old, damaged, list, quietly,
    item: async (id) => (await list()).find((i) => i.id === id),
  };
}

test("a person records the reference of an item whose record cannot be opened, and the record is not touched", async () => {
  const d = await withDamaged();
  const record = d.client.objects.get(`items/${d.damaged}/record`);
  assert.match(d.quarantine.autoReportBlocker(await d.item(d.damaged)), /cannot be read/);
  const report = { reference: "NCA-7", reportedAt: "2026-11-05T09:00:00Z" };
  await assert.rejects(d.quietly(() => d.quarantine.recordReport(d.damaged, report, "system:x")));
  const answer = await d.quietly(() => d.quarantine.recordReport(d.damaged, report, "admin:1"));
  assert.equal(answer.report.reference, "NCA-7");
  const item = await d.item(d.damaged);
  assert.equal(item.report.reference, "NCA-7");
  assert.ok(item.unreadable);
  assert.equal(item.expires_at.slice(0, 10), "2027-11-05");
  assert.equal(d.quarantine.autoReportBlocker(item), "already reported");
  assert.deepEqual((await d.quarantine.references("admin:1")).map((r) => [r.id, r.reference]), [[d.damaged, "NCA-7"]]);
  assert.equal(d.client.objects.get(`items/${d.damaged}/record`), record);

  // It is recorded once.
  await assert.rejects(
    d.quietly(() => d.quarantine.recordReport(d.damaged, { ...report, reference: "NCA-8" }, "admin:1")),
    /recorded for it already \(NCA-7\)/,
  );
  assert.equal((await d.item(d.damaged)).report.reference, "NCA-7");
});

test("with its own key a record that was settled with another key opens again, and is not sent a second time", async () => {
  const d = await withDamaged();
  await d.quietly(() => d.quarantine.recordReport(d.damaged, { reference: "NCA-7", reportedAt: "2026-11-05T09:00:00Z" }, "admin:1"));
  const items = await d.quietly(() => d.wrongKey.list("admin:1"));
  const item = items.find((i) => i.id === d.damaged);
  assert.deepEqual([item.unreadable, item.detection.category], [undefined, "csam"]);
  assert.match(item.report.reference, /^unknown/);
  assert.equal(d.wrongKey.autoReportBlocker(item, items), "already reported");
  await d.quietly(() => assert.rejects(d.wrongKey.submitToNca(d.damaged, "admin:1", NCA), /Already reported \(unknown/));
  await assert.rejects(d.quietly(() => d.wrongKey.deleteUnreported(d.damaged, "x", "admin:1")), /one year/);

  // Whoever knows the reference can still give it, now that the record opens.
  await d.quietly(() => d.wrongKey.recordReport(d.damaged, { reference: "NCA-7", reportedAt: "2026-11-05T09:00:00Z" }, "admin:1"));
  const again = await d.quietly(() => d.wrongKey.list("admin:1"));
  assert.equal(again.find((i) => i.id === d.damaged).report.reference, "NCA-7");
});

test("a person deletes an item whose record cannot be opened, with a reason; a reported one after its year", async () => {
  const d = await withDamaged();
  const remove = (reason, actor = "admin:1") =>
    d.quietly(() => d.quarantine.deleteUnreported(d.damaged, reason, actor));
  await assert.rejects(remove("not CSEA", "system:safety-auto"));
  await assert.rejects(remove(" "), /1 to 500/);
  await d.quietly(() => d.quarantine.recordReport(d.damaged, { reference: "NCA-7", reportedAt: "2026-11-05T09:00:00Z" }, "admin:1"));
  await assert.rejects(remove("over"), /one year/);
  d.clock.t += 366 * DAY;
  const swept = await d.quietly(() => d.quarantine.sweep());
  assert.equal(swept.failed, 1, "the sweep keeps what it cannot read");
  await d.quarantine.put({ detection: detection({ attachment_id: "8" }), content: Buffer.from("new"), subject: {} });
  await remove("its year is over");
  assert.ok(![...d.client.objects.keys()].some((name) => name.startsWith(`items/${d.damaged}/`)));

  const other = await withDamaged();
  await other.quietly(() => other.quarantine.deleteUnreported(other.damaged, "made with a wrong key in a test", "admin:1"));
  const entry = (await other.quarantine.accessLog("admin:1", 50)).find((e) => e.action === "delete_unreported");
  assert.deepEqual([entry.actor, entry.id], ["admin:1", other.damaged]);
  assert.match(entry.detail, /^made with a wrong key in a test \(its record could not be opened\)$/);
});

test("a damaged item that was reported is not deleted as unreported, nor one on hold", async () => {
  const d = await withDamaged();
  const remove = () => d.quietly(() => d.quarantine.deleteUnreported(d.damaged, "x", "admin:1"));
  d.client.objects.set(`items/${d.damaged}/submitted`, Buffer.from("not sealed"));
  await assert.rejects(remove(), /record the reference first/);
  const name = `references/${d.damaged}`;
  const kept = { id: d.damaged, reference: "NCA-3", reported_at: "2026-11-05T09:00:00.000Z", expires_at: "2031-11-05T09:00:00.000Z" };
  d.client.objects.set(name, seal(KEY, name, Buffer.from(JSON.stringify(kept))));
  assert.equal((await d.item(d.damaged)).report.reference, "NCA-3");
  await assert.rejects(remove(), /one year/);
  d.clock.t += 366 * DAY;
  d.client.objects.set(name, seal(KEY, name, Buffer.from(JSON.stringify({ ...kept, hold: { reason: "police" } }))));
  await assert.rejects(remove(), /legal hold/);
});

test("an item is not deleted by hand when a wrong key is the likely cause, but its reference can be recorded", async () => {
  const cases = {
    "the service has the wrong key": async (d) =>
      new Quarantine({ client: d.client, bucket: "quarantine", key: Buffer.alloc(32, 1), now: () => new Date(d.clock.t) }),
    "the wrong key, and an item of its own": async (d) => {
      const put = { detection: detection({ attachment_id: "8" }), content: Buffer.from("own"), subject: {} };
      await d.quietly(() => d.wrongKey.put(put));
      return d.quarantine;
    },
    "only one item": async (d) => {
      await d.quarantine.deleteUnreported(d.old, "x", "admin:1");
      return d.quarantine;
    },
  };
  for (const [name, set] of Object.entries(cases)) {
    const d = await withDamaged();
    const service = await d.quietly(() => set(d));
    const items = () => [...d.client.objects.keys()].filter((key) => key.startsWith("items/")).sort();
    const before = items();
    await assert.rejects(
      d.quietly(() => service.deleteUnreported(d.damaged, "x", "admin:1")),
      /likely cause is a wrong QUARANTINE_KEY/,
      name,
    );
    assert.deepEqual(items(), before, name);
    const { report } = await d.quietly(() =>
      service.recordReport(d.damaged, { reference: "NCA-7", reportedAt: "2026-11-05T09:00:00Z" }, "admin:1"),
    );
    assert.equal(report.reference, "NCA-7", name);
  }
});

test("an item on legal hold is not deleted when its record is damaged, however the hold was kept", async () => {
  const beside = (d) => `items/${d.damaged}/hold`;
  const set = async (d) => {
    await d.wrongKey.setHold(d.damaged, "case 7", "admin:123456789012345678");
    assert.ok(d.client.objects.has(beside(d)));
  };
  const remove = (d) => d.quietly(() => d.quarantine.deleteUnreported(d.damaged, "x", "admin:1"));

  const today = await withDamaged();
  await set(today);
  assert.match((await today.item(today.damaged)).hold.reason, /^unknown/);
  await assert.rejects(remove(today), /legal hold/);

  // Set before holds were kept beside the record: only the access log knows.
  const old = await withDamaged();
  await set(old);
  old.client.objects.delete(beside(old));
  old.clock.t += 40 * DAY;
  await old.quarantine.setHold(old.old, "another item", "admin:1");
  await old.quarantine.setHold(old.old, null, "admin:1");
  await assert.rejects(remove(old), /access log says that this item is on legal hold/);
  await old.quietly(() => old.quarantine.setHold(old.damaged, null, "admin:1"));
  await remove(old);
  assert.ok(!old.client.objects.has(`items/${old.damaged}/record`));
});

test("a hold is in effect while either write of it stands, and gone when it is lifted", async () => {
  const d = await withDamaged();
  const rule = refusing(d.client);
  rule.refused = (name) => name.endsWith("/record");
  await assert.rejects(d.quarantine.setHold(d.old, "case 7", "admin:1"));
  assert.equal((await d.item(d.old)).hold.reason, "case 7");
  rule.refused = () => false;
  await d.quarantine.setHold(d.old, "case 7", "admin:1");
  d.clock.t += 800 * DAY;
  await d.quietly(() => d.quarantine.sweep());
  assert.ok(d.client.objects.has(`items/${d.old}/record`));
  await d.quarantine.setHold(d.old, null, "admin:1");
  assert.equal((await d.item(d.old)).hold, undefined);
  await d.quietly(() => d.quarantine.sweep());
  assert.ok(![...d.client.objects.keys()].some((name) => name.startsWith(`items/${d.old}/`)));
});

test("an item whose file alone is left and damaged can have its reference recorded", async () => {
  const d = await withDamaged();
  d.client.objects.delete(`items/${d.damaged}/record`);
  await d.quietly(() => d.quarantine.recordReport(d.damaged, { reference: "NCA-7", reportedAt: "2026-11-05T09:00:00Z" }, "admin:1"));
  assert.equal((await d.item(d.damaged)).report.reference, "NCA-7");
});

test("a damaged item stops the clearing of others only while the register cannot rule it out", async () => {
  const clear = (d) => d.quietly(() => d.quarantine.deleteUnreported(d.old, "not CSEA", "system:safety-auto"));
  const register = (d, item) =>
    d.quarantine.putRegister({ id: "case-1", opened_at: "", updated_at: "", route: "image check", reporter: "", type: "A", allegation: "",
      items: [{ quarantine_id: d.damaged, detected_at: "", outcome: "pending", ...item }] }, "system:x");
  const cases = [
    [undefined, false],
    [{ category: "unknown" }, false],
    [{ category: "csam", attachment_id: "6" }, false],
    [{ category: "csam", attachment_id: "5" }, true],
    [{ category: "csam" }, true],
    [{ category: "harmful-abusive-material", attachment_id: "6" }, true],
  ];
  for (const [item, isCleared] of cases) {
    const d = await withDamaged();
    if (item) await register(d, item);
    if (isCleared) await clear(d);
    else await assert.rejects(clear(d), /cannot be read/, JSON.stringify(item));
    assert.equal(!d.client.objects.has(`items/${d.old}/record`), isCleared);
  }
});

test("a cover that cannot be noted does not stop the list", async () => {
  const { client, quarantine } = storeAt({ t: Date.parse("2026-11-05T10:00:00Z") });
  const put = () =>
    quarantine.put({ detection: detection({ attachment_id: "5" }), content: Buffer.from("file"), subject: {} });
  const [first] = [await put(), await put()].sort();
  await quarantine.recordReport(first, { reference: "NCA-1", reportedAt: "2026-11-05T09:00:00Z" }, "admin:1");
  refusing(client).refused = (name) => name.endsWith("/covered-by");
  let items;
  const errors = await errorsOf(async () => (items = await quarantine.list("system:auto-report")));
  assert.equal(items.length, 2);
  assert.match(errors[0], /could not note that .* covers/);
});

/** One csam item, ready to be reported, and an NCA that answers with NCA-1. */
async function reportable(clock = { t: Date.parse("2026-11-05T10:00:00Z") }) {
  const { client, quarantine } = storeAt(clock);
  const id = await quarantine.put({ detection: detection({ attachment_id: "5" }), content: Buffer.from("file"), subject: {} });
  let sends = 0;
  let during = async () => {};
  const config = {
    ...NCA,
    fetchImpl: async () => {
      sends++;
      await during();
      return new Response(JSON.stringify({ referralID: "r", referralFriendlyID: "NCA-1", reportID: 1 }), { status: 200 });
    },
  };
  return {
    clock, client, quarantine, id, config,
    sends: () => sends,
    during: (work) => (during = work),
    item: async () => (await quarantine.list("admin:1")).find((i) => i.id === id),
  };
}

test("NCA: a process that ends during the send leaves a mark, and the report is not sent again without a person", async () => {
  const r = await reportable();
  let ended;
  const sending = new Promise((resolve) => r.during(() => (resolve(), new Promise((_, reject) => (ended = reject)))));
  const lost = r.quarantine.submitToNca(r.id, "system:auto-report", r.config);
  lost.catch(() => {});
  await sending;
  const item = await r.item();
  assert.equal(item.nca.sending_since, "2026-11-05T10:00:00.000Z");
  assert.match(r.quarantine.autoReportBlocker(item), /being sent at 2026-11-05 10:00 UTC.*may have reached the NCA.*Previously submitted reports/);
  for (const actor of ["system:auto-report", "admin:1"])
    await assert.rejects(r.quarantine.submitToNca(r.id, actor, r.config), /is being sent since/);
  assert.equal((await r.item()).nca.sending_since, "2026-11-05T10:00:00.000Z");
  assert.equal(await r.quarantine.noteUnknownResult(r.id, "system:auto-report"), false, "it may still be under way");

  r.clock.t += 11 * 60 * 1000;
  const rule = refusing(r.client);
  rule.refused = (name) => name.endsWith("/record");
  const errors = await errorsOf(async () =>
    assert.equal(await r.quarantine.noteUnknownResult(r.id, "system:auto-report"), false, "it is not written"),
  );
  assert.match(errors[0], /could not be noted/);
  rule.refused = () => false;
  assert.equal(await r.quarantine.noteUnknownResult(r.id, "system:auto-report"), true);
  assert.equal(await r.quarantine.noteUnknownResult(r.id, "system:auto-report"), false, "said once");
  const { error, sending_since, attempts } = (await r.item()).nca;
  assert.deepEqual([error.uncertain, error.permanent, sending_since, attempts], [true, true, undefined, 1]);
  assert.match(r.quarantine.autoReportBlocker(await r.item()), /may have reached the NCA/);
  await assert.rejects(r.quarantine.submitToNca(r.id, "system:auto-report", r.config), /may have reached the NCA/);
  assert.equal(r.sends(), 1);

  // A person looked at the portal, and it is not there.
  r.during(async () => {});
  const { record } = await r.quarantine.submitToNca(r.id, "admin:1", r.config);
  assert.equal(record.report.reference, "NCA-1");
  assert.deepEqual([record.nca.error, record.nca.sending_since], [undefined, undefined]);
  ended(new Error("over"));
});

test("NCA: a result that cannot be written names the reference, and the report is not sent again", async () => {
  const r = await reportable();
  const rule = refusing(r.client);
  r.during(async () => (rule.refused = () => true));
  const errors = await errorsOf(() =>
    assert.rejects(
      r.quarantine.submitToNca(r.id, "system:auto-report", r.config),
      /has the report of .* as NCA-1, but that could not be recorded/,
    ),
  );
  assert.ok(errors.some((line) => line.includes("NCA-1")));
  rule.refused = () => false;
  assert.match(r.quarantine.autoReportBlocker(await r.item()), /may have reached the NCA/);
  r.clock.t += 11 * 60 * 1000;
  await assert.rejects(r.quarantine.submitToNca(r.id, "system:auto-report", r.config), /may have reached/);
  assert.equal(r.sends(), 1);
  const record = await r.quarantine.recordReport(r.id, { reference: "NCA-1", reportedAt: "2026-11-05T09:59:00Z" }, "admin:1");
  assert.equal(record.nca.sending_since, undefined);
  assert.equal(r.quarantine.autoReportBlocker(record), "already reported");
});

test("NCA: when only the write of the report fails, the item keeps the reference it could not record", async () => {
  const r = await reportable();
  refusing(r.client).refused = (name) => name.endsWith("/submitted");
  await errorsOf(() => assert.rejects(r.quarantine.submitToNca(r.id, "system:auto-report", r.config), /NCA-1/));
  assert.match(r.quarantine.autoReportBlocker(await r.item()), /may have reached the NCA \(The NCA has the report of .* as NCA-1/);
});

test("NCA: a mark that cannot be written stops the send, which is tried again", async () => {
  const r = await reportable();
  const rule = refusing(r.client);
  rule.refused = (name) => name.endsWith("/record");
  await errorsOf(() => assert.rejects(r.quarantine.submitToNca(r.id, "system:auto-report", r.config), /away/));
  rule.refused = () => false;
  assert.equal(r.sends(), 0);
  assert.equal(r.quarantine.autoReportBlocker(await r.item()), null);
});

test("NCA: a hold set while the report is sent stays, whether it is received or refused", async () => {
  for (const refused of [false, true]) {
    const r = await reportable();
    r.during(async () => {
      await r.quarantine.setHold(r.id, "case 7", "admin:1");
      if (refused) throw Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" });
    });
    await r.quarantine.submitToNca(r.id, "system:auto-report", r.config).catch(() => {});
    const item = await r.item();
    assert.equal(item.hold.reason, "case 7");
    assert.equal(item.nca.sending_since, undefined);
    assert.equal(!!item.report, !refused);
    if (refused) assert.deepEqual([item.nca.error.permanent, item.nca.attempts], [false, 1]);
  }
});

test("NCA: a supplementary report is not sent twice either, and a failed access log entry leaves its reference in the log", async () => {
  const r = await reportable();
  await r.quarantine.submitToNca(r.id, "admin:1", r.config, {}, { withoutFile: "the NCA refused it" });
  assert.equal((await r.item()).report.file_not_sent, "the NCA refused it");
  const rule = refusing(r.client);
  r.during(async () => (rule.refused = () => true));
  await errorsOf(() => assert.rejects(r.quarantine.submitSupplementary(r.id, "system:auto-report", r.config), /NCA-1/));
  rule.refused = () => false;
  r.during(async () => {});
  r.clock.t += 11 * 60 * 1000;
  await assert.rejects(r.quarantine.submitSupplementary(r.id, "system:auto-report", r.config), /may have reached/);
  assert.equal(r.sends(), 2);
  assert.equal((await r.item()).nca.error.uncertain, true);

  rule.refused = (name) => name.startsWith("access/");
  const errors = await errorsOf(() => r.quarantine.submitSupplementary(r.id, "admin:1", r.config));
  assert.ok(errors.some((line) => /submit_nca_supplementary of .* NCA-1 supplements NCA-1/.test(line)), errors.join("\n"));
});

test("NCA: a damaged part is named in the report and does not stop it, nor a reference recorded by hand", async () => {
  for (const byHand of [false, true]) {
    const r = await reportable();
    await r.quarantine.addRelevantData(r.id, "website", { logs: ["damaged"] }, "system:website");
    await r.quarantine.addRelevantData(r.id, "other", { logs: ["kept"] }, "system:website");
    r.client.objects.set(`items/${r.id}/relevant/website`, Buffer.from("not sealed"));
    await errorsOf(() =>
      byHand
        ? r.quarantine.recordReport(r.id, { reference: "NCA-1", reportedAt: "2026-11-05T09:59:00Z" }, "admin:1")
        : r.quarantine.submitToNca(r.id, "system:auto-report", r.config),
    );
    let item;
    const errors = await errorsOf(async () => (item = await r.quarantine.get(r.id, "admin:1")));
    assert.match(errors[0], /website of .* cannot be opened/);
    assert.equal(item.report.reference, "NCA-1");
    assert.deepEqual(item.unreadable_parts, ["website"]);
    assert.deepEqual(Object.keys(item.relevant_data_parts), ["other"]);
    const { report } = item.submitted;
    const fields = byHand ? report : report.fields;
    const line = 'Relevant data, part "website": Quark\'s stored copy is damaged and cannot be read';
    assert.ok(fields.not_available.includes(line));
    if (!byHand)
      assert.ok(JSON.stringify(report.payload).includes(JSON.stringify(`Not available: ${line}`).slice(1, -1)));
  }
});

test("NCA: with the file itself damaged, it is reported without the file, or its reference recorded", async () => {
  for (const byHand of [false, true]) {
    const r = await reportable();
    r.client.objects.set(`items/${r.id}/content`, Buffer.from("not sealed"));
    await errorsOf(async () => {
      await assert.rejects(r.quarantine.submitToNca(r.id, "admin:1", r.config), /stored file could not be opened/);
      if (byHand)
        await r.quarantine.recordReport(r.id, { reference: "NCA-1", reportedAt: "2026-11-05T09:59:00Z" }, "admin:1");
      else await r.quarantine.submitToNca(r.id, "admin:1", r.config, {}, { withoutFile: "it is damaged" });
    });
    const item = await r.quarantine.get(r.id, "admin:1");
    assert.equal(item.report.reference, "NCA-1");
    const { report } = item.submitted;
    assert.deepEqual((byHand ? report : report.fields)["4_content"].exif, { error: "the stored file cannot be read" });
  }
});

test("NCA: while the file is damaged, further matches still go in a supplementary report that names it as missing", async () => {
  for (const owed of ["file_not_sent", "media_missing"]) {
    const r = await reportable();
    await r.quarantine.submitToNca(r.id, "admin:1", r.config, {}, owed === "file_not_sent" ? { withoutFile: "refused" } : {});
    if (owed === "media_missing") await r.quarantine.markMediaMissing(r.id, "NCA email", "admin:1");
    r.client.objects.set(`items/${r.id}/content`, Buffer.from("not sealed"));
    const send = () => errorsOf(() => r.quarantine.submitSupplementary(r.id, "system:auto-report", r.config));
    await assert.rejects(send(), /stored file could not be opened/, "nothing else to send");
    const other = await r.quarantine.put({
      detection: detection({ category: "harmful-abusive-material", attachment_id: "9" }),
      content: Buffer.from("another"),
      subject: {},
    });
    await send();
    const item = await r.item();
    assert.match(item.supplementary[0].reason, /^further matches from the same uploader/);
    assert.ok(item.report[owed], "the file is still owed");
    assert.equal(item.nca.error, undefined);
    const name = `items/${r.id}/submitted-1`;
    const { report } = JSON.parse(unseal(KEY, name, r.client.objects.get(name)).toString("utf8"));
    assert.deepEqual(report.files.map((f) => f.name.replace(/^other-match-1-.*/, "other")), ["quark-report.json", "other"]);
    assert.match(JSON.stringify(report.payload), /The reported file is NOT attached: the stored file could not be opened/);
    assert.equal((await r.quarantine.list("admin:1")).find((i) => i.id === other).included_in.item, r.id);
  }
});

/** An item with its first report (NCA-1), sent without the file, and what is stored about it. */
async function reportedOnce() {
  const r = await reportable();
  await r.quarantine.submitToNca(r.id, "admin:1", r.config, {}, { withoutFile: "refused" });
  const stored = (name) => JSON.parse(unseal(KEY, name, r.client.objects.get(name)).toString("utf8"));
  const byHand = (reference, more = {}) =>
    r.quarantine.recordReport(r.id, { reference, reportedAt: "2026-11-05T10:00:00Z", ...more }, "admin:1");
  return { ...r, stored, byHand, submitted: () => r.client.objects.get(`items/${r.id}/submitted`) };
}
const lostAnswer = async () => {
  throw new Error("socket hang up");
};

test("NCA: a supplementary report whose end is not known is settled by its reference, and the first report stays", async () => {
  const r = await reportedOnce();
  const other = await r.quarantine.put({
    detection: detection({ category: "harmful-abusive-material", attachment_id: "9" }),
    content: Buffer.from("another"),
    subject: {},
  });
  const [first, submitted] = [(await r.item()).report, r.submitted()];
  r.during(lostAnswer);
  await errorsOf(() => assert.rejects(r.quarantine.submitSupplementary(r.id, "system:auto-report", r.config), /hang up/));
  const open = (await r.item()).nca;
  assert.deepEqual([open.error.uncertain, open.sending_supplement.has_file], [true, true]);

  const record = await r.byHand("NCA-2");
  const { file_not_sent, ...rest } = first;
  assert.equal(file_not_sent, "refused");
  assert.deepEqual(record.report, rest, "the file went with the supplementary report");
  assert.equal(r.submitted(), submitted);
  const [{ reason, ...entry }] = record.supplementary;
  assert.match(reason, /^NCA-1 was sent without the file/);
  assert.deepEqual(entry, { reference: "NCA-2", reported_at: "2026-11-05T10:00:00.000Z", recorded_by: "admin:1", included: [other] });
  assert.deepEqual(Object.values(JSON.parse(JSON.stringify(record.nca))).filter((v) => typeof v === "object"), []);
  assert.equal(record.nca.sending_supplement, undefined);
  const kept = r.stored(`references/${r.id}`);
  assert.deepEqual([kept.reference, kept.supplementary], ["NCA-1", ["NCA-2"]]);
  assert.equal(r.stored(`items/${r.id}/submitted-1`).supplements, "NCA-1");
  await errorsOf(async () => assert.equal((await r.quarantine.list("admin:1")).find((i) => i.id === other).included_in.reference, "NCA-2"));
  await assert.rejects(r.quarantine.submitSupplementary(r.id, "system:auto-report", r.config), /Nothing to supplement/);
  assert.equal(r.sends(), 2);
});

test("NCA: a failed supplementary report is closed once nothing is left to send", async () => {
  const r = await reportedOnce();
  await r.quarantine.submitSupplementary(r.id, "admin:1", r.config);
  const other = await r.quarantine.put({
    detection: detection({ category: "harmful-abusive-material", attachment_id: "9" }),
    content: Buffer.from("another"),
    subject: {},
  });
  const refused = { ...r.config, fetchImpl: async () => new Response("bad", { status: 400 }) };
  await errorsOf(() => assert.rejects(r.quarantine.submitSupplementary(r.id, "admin:1", refused), /400/));
  assert.equal((await r.item()).nca.error.permanent, true);
  await r.quarantine.deleteUnreported(other, "not to be reported", "admin:1");

  await assert.rejects(r.quarantine.submitSupplementary(r.id, "admin:1", r.config), /Nothing to supplement/);
  assert.equal((await r.item()).nca.error, undefined);
  assert.ok(accessActions(r.client).includes("clear_nca_failure"));
});

test("NCA: an unknown end stays open while a match that was being sent cannot be opened", async () => {
  const r = await reportedOnce();
  await r.quarantine.submitSupplementary(r.id, "admin:1", r.config);
  const other = await r.quarantine.put({
    detection: detection({ category: "harmful-abusive-material", attachment_id: "9" }),
    content: Buffer.from("another"),
    subject: {},
  });
  r.during(lostAnswer);
  await errorsOf(() => assert.rejects(r.quarantine.submitSupplementary(r.id, "admin:1", r.config), /hang up/));
  const name = `items/${other}/record`;
  const readable = r.client.objects.get(name);
  r.client.objects.set(name, seal(Buffer.alloc(32, 9), name, unseal(KEY, name, readable)));

  await errorsOf(() => assert.rejects(r.quarantine.submitSupplementary(r.id, "admin:1", r.config), /^Error: Nothing to supplement now.*cannot be opened/));
  r.client.objects.set(name, readable);
  const { error, sending_included } = (await r.item()).nca;
  assert.deepEqual([error.uncertain, sending_included], [true, [other]]);
});

test("NCA: a failure is not cleared over the mark of a process that began to send meanwhile", async () => {
  const r = await reportedOnce();
  await r.quarantine.submitSupplementary(r.id, "admin:1", r.config);
  const other = await r.quarantine.put({
    detection: detection({ category: "harmful-abusive-material", attachment_id: "9" }),
    content: Buffer.from("another"),
    subject: {},
  });
  const refused = { ...r.config, fetchImpl: async () => new Response("bad", { status: 400 }) };
  await errorsOf(() => assert.rejects(r.quarantine.submitSupplementary(r.id, "admin:1", refused), /400/));
  await r.quarantine.deleteUnreported(other, "not to be reported", "admin:1");
  const name = `items/${r.id}/record`;
  const since = new Date(r.clock.t).toISOString();
  const allRecords = r.quarantine.allRecords.bind(r.quarantine);
  r.quarantine.allRecords = async () => {
    const records = await allRecords();
    const record = r.stored(name);
    record.nca.sending_since = since;
    r.client.objects.set(name, seal(KEY, name, Buffer.from(JSON.stringify(record))));
    return records;
  };

  await assert.rejects(r.quarantine.submitSupplementary(r.id, "admin:1", r.config), /is being sent since/);
  assert.equal(r.stored(name).nca.sending_since, since);
});

test("NCA: a further report made on the portal is recorded beside the first, with whether the file went with it", async () => {
  for (const isFileSent of [undefined, true]) {
    const r = await reportedOnce();
    r.clock.t += 30 * DAY;
    const reportedAt = new Date(r.clock.t).toISOString();
    const record = await r.byHand("NCA-2", { reportedAt, isFileSent });
    assert.equal(record.report.reference, "NCA-1");
    assert.equal(record.report.file_not_sent, isFileSent ? undefined : "refused");
    assert.deepEqual(record.supplementary.map((s) => [s.reference, s.reason]), [["NCA-2", "recorded by hand"]]);
    assert.equal(record.expires_at.slice(0, 10), "2027-12-05");
    assert.equal(r.stored(`references/${r.id}`).expires_at.slice(0, 4), "2031");
    await assert.rejects(r.byHand("NCA-2"), /NCA-2 is recorded for it already/);
    await assert.rejects(r.byHand("NCA-1"), /NCA-1 is recorded for it already/);
    assert.equal((await r.item()).supplementary.length, 1);
  }
});

test("NCA: the reference of the first report does not settle a supplementary one", async () => {
  const r = await reportedOnce();
  r.during(lostAnswer);
  await errorsOf(() => r.quarantine.submitSupplementary(r.id, "admin:1", r.config).catch(() => {}));
  await assert.rejects(r.byHand("NCA-1"), /A supplementary report has a reference of its own/);
  const { nca, report } = await r.item();
  assert.deepEqual([nca.error.uncertain, report.file_not_sent], [true, "refused"]);
});

test("NCA: a supplementary report that could be written only in part is completed by its reference, and is there once", async () => {
  for (const part of ["references/", "submitted-1"]) {
    const r = await reportedOnce();
    const config = {
      ...r.config,
      fetchImpl: async () => new Response(JSON.stringify({ referralID: "r2", referralFriendlyID: "NCA-2", reportID: 2 }), { status: 200 }),
    };
    const rule = refusing(r.client);
    rule.refused = (name) => name.includes(part);
    await errorsOf(() => assert.rejects(r.quarantine.submitSupplementary(r.id, "admin:1", config), /as NCA-2, but that could not be recorded/));
    rule.refused = () => false;
    assert.equal((await r.item()).nca.error.uncertain, true);
    const record = await r.byHand("NCA-2");
    assert.deepEqual(record.supplementary.map((s) => [s.reference, s.referral_id]), [["NCA-2", "r2"]]);
    assert.equal(record.nca.error, undefined);
    assert.deepEqual(r.stored(`references/${r.id}`).supplementary, ["NCA-2"]);
    assert.equal(r.stored(`items/${r.id}/submitted-1`).reference, "NCA-2");
  }
});

test("NCA: a first report whose record was written, but not the answer to that, is settled by its reference", async () => {
  const r = await reportable();
  const { send } = r.client;
  let writes = 0;
  r.client.send = async (command) => {
    const answer = await send(command);
    if (command.constructor.name === "PutObjectCommand" && command.input.Key.endsWith("/record") && ++writes === 2)
      throw new Error("socket hang up");
    return answer;
  };
  await errorsOf(() => assert.rejects(r.quarantine.submitToNca(r.id, "admin:1", r.config), /could not be recorded/));
  const before = await r.item();
  assert.deepEqual([before.report.reference, before.nca.error.uncertain], ["NCA-1", true]);
  const record = await r.quarantine.recordReport(r.id, { reference: "NCA-1", reportedAt: "2026-11-05T09:59:00Z" }, "admin:1");
  assert.deepEqual([record.report, record.supplementary, record.nca.error], [before.report, undefined, undefined]);
});

test("NCA: a reference recorded while the report is being sent does not hide the one that comes back", async () => {
  const r = await reportable();
  r.during(async () => {
    await r.quarantine.recordReport(r.id, { reference: "NCA-0", reportedAt: "2026-11-05T09:59:00Z" }, "admin:1");
  });
  const { record } = await r.quarantine.submitToNca(r.id, "admin:2", r.config);
  assert.equal(record.report.reference, "NCA-0");
  assert.deepEqual(record.supplementary.map((s) => [s.reference, s.referral_id]), [["NCA-1", "r"]]);
});

test("NCA: the same reference recorded by hand while the report is being sent is one report, and no failure", async () => {
  for (const which of ["report", "supplementary"]) {
    const isFirst = which === "report";
    const r = isFirst ? await reportable() : await reportedOnce();
    const reference = isFirst ? "NCA-1" : "NCA-2";
    const config = {
      ...r.config,
      fetchImpl: async () => {
        await r.quarantine.recordReport(r.id, { reference, reportedAt: "2026-11-05T09:59:00Z" }, "admin:1");
        return new Response(JSON.stringify({ referralID: "r2", referralFriendlyID: reference, reportID: 2 }), { status: 200 });
      },
    };
    const send = isFirst ? "submitToNca" : "submitSupplementary";
    const errors = await errorsOf(() => r.quarantine[send](r.id, "system:auto-report", config));
    assert.deepEqual(errors, []);
    const item = await r.item();
    assert.deepEqual([item.nca.error, item.nca.sending_since], [undefined, undefined]);
    const name = `items/${r.id}/${isFirst ? "submitted" : "submitted-1"}`;
    const { report } = JSON.parse(unseal(KEY, name, r.client.objects.get(name)).toString("utf8"));
    assert.equal(report.via, "api", "what was sent, not the fields as they stood");
    assert.equal(item.report.reference, "NCA-1");
    if (isFirst) {
      assert.deepEqual([item.report.via_api.referral_id, item.supplementary], ["r2", undefined]);
      continue;
    }
    assert.deepEqual(item.supplementary.map((s) => [s.reference, s.referral_id]), [["NCA-2", "r2"]]);
    assert.equal(item.report.file_not_sent, undefined);
    assert.deepEqual(r.stored(`references/${r.id}`).supplementary, ["NCA-2"]);
  }
});

test("a person corrects a reference that was mistyped, everywhere it is kept, and the access log has the old one", async () => {
  const r = await reportable();
  const other = await r.quarantine.put({
    detection: detection({ category: "harmful-abusive-material", attachment_id: "9" }),
    content: Buffer.from("another"),
    subject: {},
  });
  r.during(lostAnswer);
  await errorsOf(() => r.quarantine.submitToNca(r.id, "admin:1", r.config).catch(() => {}));
  const at = { reportedAt: "2026-11-05T09:59:00Z" };
  await r.quarantine.recordReport(r.id, { reference: "NAC-1", ...at }, "admin:1");
  await r.quarantine.recordReport(r.id, { reference: "NAC-2", ...at }, "admin:1");
  await r.quarantine.list("admin:1");
  await r.quarantine.correctReference(r.id, { from: "NAC-1", to: " NCA-1 " }, "admin:2");
  await r.quarantine.correctReference(r.id, { from: "NAC-2", to: "NCA-2" }, "admin:2");

  const stored = (name) => JSON.parse(unseal(KEY, name, r.client.objects.get(name)).toString("utf8"));
  const item = await r.item();
  assert.deepEqual([item.report.reference, item.supplementary[0].reference], ["NCA-1", "NCA-2"]);
  const kept = stored(`references/${r.id}`);
  assert.deepEqual([kept.reference, kept.supplementary], ["NCA-1", ["NCA-2"]]);
  assert.equal(stored(`items/${r.id}/submitted`).reference, "NCA-1");
  const further = stored(`items/${r.id}/submitted-1`);
  assert.deepEqual([further.reference, further.supplements], ["NCA-2", "NCA-1"]);
  assert.equal(stored(`items/${other}/record`).included_in.reference, "NCA-1");
  const log = await r.quarantine.accessLog("admin:1", 100);
  assert.deepEqual(
    log.filter((e) => e.action === "correct_reference").map((e) => [e.actor, e.detail]).sort(),
    [["admin:2", "NAC-1 -> NCA-1"], ["admin:2", "NAC-2 -> NCA-2"]],
  );
});

test("a reference is not corrected by the service itself, to one that is there, without the log, or when nobody typed it", async () => {
  const r = await reportedOnce();
  await r.byHand("NAC-2");
  const correct = (from, to, actor = "admin:1") => r.quarantine.correctReference(r.id, { from, to }, actor);
  await assert.rejects(correct("NAC-2", "NCA-2", "system:x"), /Only a person/);
  await assert.rejects(correct("NAC-2", " "), /1 to 200/);
  await assert.rejects(correct("NAC-2", "NCA-1"), /NCA-1 is recorded for it already/);
  await assert.rejects(correct("NAC-3", "NCA-3"), /NAC-3 is not a reference/);
  await assert.rejects(correct("NCA-1", "NCA-9"), /not recorded by hand/, "the NCA's own answer gave it");
  refusing(r.client).refused = (name) => name.startsWith("access/");
  await assert.rejects(correct("NAC-2", "NCA-2"));
  assert.equal(r.stored(`items/${r.id}/record`).supplementary[0].reference, "NAC-2");
});

test("a correction that the store refuses halfway is made again with the same words", async () => {
  for (const part of ["references/", "/submitted", "/record"]) {
    const r = await reportable();
    const at = { reportedAt: "2026-11-05T09:59:00Z" };
    await r.quarantine.recordReport(r.id, { reference: "NAC-1", ...at }, "admin:1");
    const correct = () => r.quarantine.correctReference(r.id, { from: "NAC-1", to: "NCA-1" }, "admin:1");
    const rule = refusing(r.client);
    rule.refused = (name) => name.includes(part);
    await assert.rejects(correct(), /the bucket is away/);
    rule.refused = () => false;
    await correct();
    const stored = (name) => JSON.parse(unseal(KEY, name, r.client.objects.get(name)).toString("utf8"));
    assert.equal((await r.item()).report.reference, "NCA-1", part);
    assert.equal(stored(`references/${r.id}`).reference, "NCA-1", part);
    assert.equal(stored(`items/${r.id}/submitted`).reference, "NCA-1", part);
  }
});

test("the mistyped reference of an item whose record cannot be opened is corrected beside it", async () => {
  const d = await withDamaged();
  const record = d.client.objects.get(`items/${d.damaged}/record`);
  await d.quietly(() => d.quarantine.recordReport(d.damaged, { reference: "NAC-7", reportedAt: "2026-11-05T09:00:00Z" }, "admin:1"));
  await d.quietly(() => d.quarantine.correctReference(d.damaged, { from: "NAC-7", to: "NCA-7" }, "admin:1"));
  assert.equal((await d.item(d.damaged)).report.reference, "NCA-7");
  assert.equal(d.client.objects.get(`items/${d.damaged}/record`), record);
  const unknown = "unknown (recorded with another key)";
  await d.quietly(() => assert.rejects(d.wrongKey.correctReference(d.damaged, { from: unknown, to: "NCA-8" }, "admin:1"), /is not a reference/));
});

test("NCA: no supplementary report while the first reference is not known; a person records that first", async () => {
  const d = await withDamaged();
  await d.quietly(() => d.quarantine.recordReport(d.damaged, { reference: "NCA-7", reportedAt: "2026-11-05T09:00:00Z" }, "admin:1"));
  await d.quietly(() => d.wrongKey.markMediaMissing(d.damaged, "NCA email", "admin:1"));
  const { calls, fetchImpl } = typedFetch(okN);
  for (const actor of ["admin:1", "system:auto-report"])
    await d.quietly(() =>
      assert.rejects(d.wrongKey.submitSupplementary(d.damaged, actor, { ...NCA, fetchImpl }), /reference of its first report is not known/),
    );
  assert.equal(calls.length, 0);

  const record = await d.quietly(() =>
    d.wrongKey.recordReport(d.damaged, { reference: "NCA-7", reportedAt: "2026-11-05T09:00:00Z" }, "admin:1"),
  );
  assert.deepEqual([record.report.reference, record.supplementary], ["NCA-7", undefined]);
  assert.equal(record.report.media_missing.note, "NCA email", "the file is still owed");
  await d.quietly(() => d.wrongKey.submitSupplementary(d.damaged, "admin:1", { ...NCA, fetchImpl }));
  assert.equal(calls[0].submission.reportedInformation.incidentSummary.relatedPreviousReferrals.split(",").includes("NCA-7"), true);
});

test("NCA: a match that went with a report is not sent again when the mark on it could not be written", async () => {
  for (const how of ["report", "supplementary", "unknown"]) {
    const r = await reportable();
    const match = () =>
      r.quarantine.put({ detection: detection({ category: "harmful-abusive-material", attachment_id: "9" }), content: Buffer.from("another"), subject: {} });
    if (how === "supplementary") await r.quarantine.submitToNca(r.id, "admin:1", r.config);
    const other = await match();
    // A second report about the same uploader could take it along, too.
    const second = await r.quarantine.put({ detection: detection({ attachment_id: "7" }), content: Buffer.from("second"), subject: {} });
    const rule = refusing(r.client);
    rule.refused = (name) => name === `items/${other}/record`;
    if (how === "unknown") r.during(async () => (rule.refused = () => true));
    const send = how === "supplementary" ? "submitSupplementary" : "submitToNca";
    await errorsOf(() => r.quarantine[send](r.id, "system:auto-report", r.config).catch(() => {}));
    r.during(async () => {});
    if (how !== "unknown") {
      const items = await r.quarantine.list("admin:1").catch(() => []);
      assert.equal(items.find((i) => i.id === other).included_in.item, r.id, how);
    }
    rule.refused = () => false;
    let items;
    await errorsOf(async () => (items = await r.quarantine.list("admin:1")));
    const related = (id) => r.quarantine.relatedMatches(items.find((i) => i.id === id), items).map((i) => i.id);
    assert.deepEqual(related(second), [], how);
    if (how === "unknown") {
      await assert.rejects(r.quarantine.deleteUnreported(other, "not CSEA", "system:safety-auto"), /may have gone to the NCA/);
      // A person found the report on the portal: the match went with it.
      await r.quarantine.recordReport(r.id, { reference: "NCA-1", reportedAt: "2026-11-05T09:59:00Z" }, "admin:1");
      items = await r.quarantine.list("admin:1");
    }
    assert.deepEqual(related(r.id), [], how);
    await assert.rejects(r.quarantine.deleteUnreported(other, "not CSEA", "system:safety-auto"), /Sent to the NCA with NCA-1/);
    const name = `items/${other}/record`;
    const written = JSON.parse(unseal(KEY, name, r.client.objects.get(name)).toString("utf8"));
    assert.equal(written.included_in.item, r.id, "the mark is written later");
  }
});

test("NCA: a damaged reference does not undo a supplementary report that was received", async () => {
  const r = await reportable();
  await r.quarantine.submitToNca(r.id, "admin:1", r.config, {}, { withoutFile: "refused" });
  r.client.objects.set(`references/${r.id}`, Buffer.from("not sealed"));
  await errorsOf(() => r.quarantine.submitSupplementary(r.id, "admin:1", r.config));
  const item = await r.item();
  assert.deepEqual(item.supplementary.map((s) => s.reference), ["NCA-1"]);
  assert.equal(item.nca.error, undefined);
});

test("NCA: a file that can never be opened needs a person; a store that fails for a moment does not", async () => {
  const r = await reportable();
  const { send } = r.client;
  r.client.send = async (command) => {
    if (command.constructor.name === "GetObjectCommand" && command.input.Key.endsWith("/content"))
      throw Object.assign(new Error("socket hang up"), { code: "ECONNRESET" });
    return send(command);
  };
  await assert.rejects(r.quarantine.submitToNca(r.id, "system:auto-report", r.config), /hang up/);
  assert.equal(r.quarantine.autoReportBlocker(await r.item()), null);
  r.client.send = send;
  r.client.objects.set(`items/${r.id}/content`, Buffer.from("not sealed"));
  await errorsOf(() => assert.rejects(r.quarantine.submitToNca(r.id, "system:auto-report", r.config), /could not be opened/));
  assert.match(r.quarantine.autoReportBlocker(await r.item()), /^not sent: the stored file could not be opened/);
  assert.equal(r.sends(), 0);
});

test("the copy of a csam file under the other category is kept with it, not cleared as no CSEA content", async () => {
  const { client, quarantine } = storeAt({ t: Date.parse("2026-11-05T10:00:00Z") });
  const put = (category, attachment_id) =>
    quarantine.put({ detection: detection({ category, attachment_id }), content: Buffer.from("file"), subject: {} });
  const copy = await put("harmful-abusive-material", "5");
  const other = await put("harmful-abusive-material", "6");
  const unknown = await put("harmful-abusive-material");
  const csam = await put("csam", "5");
  const items = await quarantine.list("admin:1");
  const item = (id) => items.find((i) => i.id === id);
  assert.equal(quarantine.csamTwin(item(copy), items), csam);
  assert.equal(quarantine.csamTwin(item(csam), items), undefined);
  assert.equal(quarantine.autoReportBlocker(item(copy), items), `same file as ${csam}, which is csam`);
  assert.match(quarantine.autoReportBlocker(item(other), items), /^classified/);
  for (const actor of ["system:safety-auto", "admin:1"])
    await assert.rejects(quarantine.deleteUnreported(copy, "not CSEA", actor), new RegExp(csam));
  await quarantine.deleteUnreported(other, "not CSEA", "system:safety-auto");

  // With a record that cannot be read, it is not known whose copy an item is.
  client.objects.set(`items/${csam}/record`, Buffer.from("not sealed"));
  await errorsOf(async () => {
    await assert.rejects(quarantine.deleteUnreported(copy, "not CSEA", "system:safety-auto"), /cannot be read/);
    await quarantine.deleteUnreported(unknown, "a drawing", "admin:1");
  });
  assert.ok(client.objects.has(`items/${copy}/content`));
});

test("a file kept first in the other category is not a further match of its own report", () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:00:00Z") });
  const item = (id, category, attachment_id) => ({
    id,
    detected_at: "2026-11-05T09:00:00.000Z",
    subject: { user_id: "254307281023172608", attachment_id },
    detection: detection({ category }),
    content: { stored: true },
  });
  const csam = item("a", "csam", "5");
  const itself = item("b", "harmful-abusive-material", "5");
  const another = item("c", "harmful-abusive-material", "6");
  const upload = item("d", "harmful-abusive-material");
  const related = quarantine.relatedMatches(csam, [csam, itself, another, upload]);
  assert.deepEqual(related.map((i) => i.id), ["c", "d"]);
});

test("a hold set between two tries of a write does not lose who, where and the hashes", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { client, quarantine } = storeAt(clock);
  const rule = refusing(client);
  rule.refused = (name) => name.endsWith("/record");
  const id = quarantine.newId();
  const input = {
    id,
    detection: detection(),
    content: Buffer.from("file"),
    subject: { user_id: "254307281023172608", username: "someone" },
  };
  await assert.rejects(quarantine.put(input), /away/);
  rule.refused = () => false;
  const held = await quarantine.setHold(id, "case 7", "admin:1");
  assert.match(held.incomplete, /never written/);
  assert.equal(await quarantine.put(input), id);
  const item = await quarantine.get(id, "admin:1");
  assert.equal(item.incomplete, undefined);
  assert.equal(item.hold.reason, "case 7");
  assert.equal(item.subject.username, "someone");
  assert.equal(item.detection.pdq, detection().pdq);
  assert.equal(item.detected_at, "2026-11-05T10:00:00.000Z");
});

test("relevant data that came late is reported as the data at the match, and is waited for", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { quarantine } = storeAt(clock);
  const put = () =>
    quarantine.put({
      detection: detection(),
      content: Buffer.from("file"),
      subject: {},
      relevantDataError: "not ready when the file was kept",
      relevantDataWaitMs: 300_000,
    });
  const [id, failed] = [await put(), await put()];
  const item = await quarantine.get(id, "admin:1");
  assert.match(quarantine.autoReportBlocker(item), /waiting for the user's data \(until 10:05 UTC\)/);
  const data = { guild: { name: "A server" }, posted_as: "as an ordinary message by the account" };
  await quarantine.addRelevantData(id, "at-match", { data }, "system:scanner");
  await quarantine.addRelevantData(id, "website", { logs: 1 }, "system:website");
  await quarantine.addRelevantData(failed, "at-match", { error: "the cache is away" }, "system:scanner");
  clock.t += 300_000;
  assert.equal(quarantine.autoReportBlocker(item), null);
  const fields = await quarantine.reportFields(id, "admin:1");
  assert.deepEqual(fields["7_relevant_data_two_weeks"], {
    at_match: data,
    at_match_error: null,
    added_since: { website: { logs: 1 } },
  });
  assert.equal(fields["6_when_and_where"].discord_server_name, "A server");
  assert.ok(!fields.not_available.some((line) => line.startsWith("Server name")));
  const without = await quarantine.reportFields(failed, "admin:1");
  assert.equal(without["7_relevant_data_two_weeks"].at_match_error, "the cache is away");
});

test("a csam match is not covered by an earlier match of the same file that is not reported", () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:00:00Z") });
  const item = (id, category, at) => ({
    id,
    detected_at: at,
    subject: { attachment_id: "5" },
    detection: detection({ category }),
  });
  const harmful = item("a", "harmful-abusive-material", "2026-11-05T09:00:00.000Z");
  const csam = item("b", "csam", "2026-11-05T09:30:00.000Z");
  const later = item("c", "csam", "2026-11-05T09:40:00.000Z");
  const all = [harmful, csam, later];
  assert.equal(quarantine.autoReportBlocker(csam, all), null);
  assert.equal(quarantine.autoReportBlocker(later, all), "same file as b");
});

test("NCA: a report that went out is recorded even when the access log cannot be written", async () => {
  const { client, quarantine } = storeAt({ t: Date.parse("2026-11-05T10:00:00Z") });
  const id = await quarantine.put({ detection: detection(), content: Buffer.from("file"), subject: {} });
  refusing(client).refused = (name) => name.startsWith("access/");
  const fetchImpl = async () =>
    new Response(JSON.stringify({ referralID: "r", referralFriendlyID: "NCA-1", reportID: 1 }), { status: 200 });
  await errorsOf(() => quarantine.submitToNca(id, "system:auto-report", { ...NCA, fetchImpl }));
  const record = JSON.parse(unseal(KEY, `items/${id}/record`, client.objects.get(`items/${id}/record`)));
  assert.equal(record.report.reference, "NCA-1");
});

// ---------------------------------------------------------------- NCA API

const NCA = {
  apiKey: "k",
  orgId: "989d7cc4-60f4-42bf-b65b-843c4ee09e5a",
  baseUrl: "https://nca.test/submission",
  espName: "Quark Bot Limited",
  reporter: { firstName: "A", lastName: "B", email: "a@b.test", phone: "", phoneCountryCode: "+44" },
};

function ncaFetch(answer) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    const form = init.body;
    calls.push({
      url,
      headers: init.headers,
      submission: JSON.parse(form.get("submission")),
      files: form.getAll("uploadedFiles").map((f) => ({ name: f.name, size: f.size })),
    });
    return typeof answer === "function" ? answer() : answer;
  };
  return { calls, fetchImpl };
}

const ok = () =>
  new Response(JSON.stringify({ success: true, referralID: "f6dec685-7474-41b5-9f05-f39e970e4b3a", referralFriendlyID: "SR-CSEAIRP-1257", reportID: 12345 }), { status: 201 });

test("NCA: a match is submitted with the file from the store, and the reference recorded", async () => {
  const { client, quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
  const content = Buffer.from("test bytes standing in for the file");
  const id = await quarantine.put({
    detection: detection({ stage: "store", source: "bot", category: "csam", channel_id: "706552170241064982", attachment_id: "706552170241064983", user_id: "301655085954367492" }),
    content,
    contentType: "image/png",
    fileName: "a.png",
    subject: { guild_id: "706552170241064981", message_id: "706552170241064984", username: "someone" },
  });
  const { calls, fetchImpl } = ncaFetch(ok);
  const { record, result } = await quarantine.submitToNca(id, "system:auto-report", { ...NCA, fetchImpl }, { billing: [] });
  assert.equal(result.referralFriendlyID, "SR-CSEAIRP-1257");
  assert.equal(record.report.reference, "SR-CSEAIRP-1257");
  assert.equal(record.report.via_api.referral_id, "f6dec685-7474-41b5-9f05-f39e970e4b3a");
  const [call] = calls;
  assert.equal(call.url, "https://nca.test/submission/api/referral/");
  assert.equal(call.headers["X-API-KEY"], "k");
  assert.equal(call.headers.orgId, NCA.orgId);
  assert.deepEqual(call.files, [{ name: "a.png", size: content.length }, { name: "quark-report.json", size: call.files[1].size }]);
  const sub = call.submission;
  assert.equal(sub.priorityId, "3");
  assert.equal(sub.reportedInformation.incidentSummary.espEscalation, "Priority 3 - other");
  assert.equal(sub.reportedInformation.incidentSummary.methodOfDetection, "An automated detection tool");
  assert.equal(sub.reportedInformation.reportedPeople.reportedPerson[0].espUserId, "301655085954367492");
  assert.equal(sub.reportedInformation.uploadedFiles.uploadedFile[0].links.link[0].href, "https://discord.com/channels/706552170241064981/706552170241064982/706552170241064984");
  assert.match(sub.reportedInformation.uploadedFiles.uploadedFile[0].originalFileHashes.originalFileHash[0].value, /^SHA-256: /);
  assert.ok(accessActions(client).includes("submit_nca"));
  await assert.rejects(quarantine.submitToNca(id, "admin:1", { ...NCA, fetchImpl }), /Already reported/);
});

test("NCA: a 400 is kept on the item and stops automatic reporting; a 5xx does not", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
  const id = await quarantine.put({ detection: detection({ category: "csam" }), content: Buffer.from("x"), subject: {} });
  const down = ncaFetch(() => new Response("busy", { status: 503 }));
  await assert.rejects(quarantine.submitToNca(id, "system:auto-report", { ...NCA, fetchImpl: down.fetchImpl }));
  let [rec] = await quarantine.list("admin:1");
  assert.equal(rec.nca.error.permanent, false);
  assert.equal(quarantine.autoReportBlocker(rec), null);
  const bad = ncaFetch(() => new Response('{"status":400,"message":"bad"}', { status: 400 }));
  await assert.rejects(quarantine.submitToNca(id, "system:auto-report", { ...NCA, fetchImpl: bad.fetchImpl }));
  [rec] = await quarantine.list("admin:1");
  assert.match(quarantine.autoReportBlocker(rec), /refused/);
});

test("NCA: only failures the NCA certainly did not process are retried", async () => {
  const cases = [
    [408, "retry"], [429, "retry"], [503, "retry"],
    [401, "refused"], [403, "refused"], [500, "uncertain"], [502, "uncertain"], [504, "uncertain"],
    [400, "refused"], [404, "refused"], [413, "refused"], [415, "refused"], [422, "refused"],
  ];
  for (const [status, kind] of cases) {
    const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
    const id = await quarantine.put({ detection: detection({ category: "csam" }), content: Buffer.from("x"), subject: {} });
    const { fetchImpl } = ncaFetch(() => new Response("{}", { status }));
    await assert.rejects(quarantine.submitToNca(id, "system:auto-report", { ...NCA, fetchImpl }));
    const [rec] = await quarantine.list("admin:1");
    assert.equal(rec.nca.error.permanent, kind !== "retry", `${status}`);
    assert.equal(!!rec.nca.error.uncertain, kind === "uncertain", `${status}`);
    const blocker = quarantine.autoReportBlocker(rec);
    if (kind === "retry") assert.equal(blocker, null, `${status}`);
    else if (kind === "uncertain") assert.match(blocker, /may have reached the NCA.*Previously submitted reports/, `${status}`);
    else assert.match(blocker, /refused/, `${status}`);
  }
});

test("NCA: network failures are retried only if nothing can have been sent", async () => {
  const fail = (code) => async () => {
    throw Object.assign(new TypeError("fetch failed"), { cause: Object.assign(new Error(code), { code }) });
  };
  for (const [code, uncertain] of [["ENOTFOUND", false], ["ECONNREFUSED", false], ["ECONNRESET", true], ["UND_ERR_SOCKET", true]]) {
    const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
    const id = await quarantine.put({ detection: detection({ category: "csam" }), content: Buffer.from("x"), subject: {} });
    await assert.rejects(quarantine.submitToNca(id, "system:auto-report", { ...NCA, fetchImpl: fail(code) }));
    const [rec] = await quarantine.list("admin:1");
    assert.equal(rec.nca.error.permanent, uncertain, code);
  }
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
  const id = await quarantine.put({ detection: detection({ category: "csam" }), content: Buffer.from("x"), subject: {} });
  const { fetchImpl } = ncaFetch(() => new Response('{"success":true}', { status: 200 }));
  await assert.rejects(quarantine.submitToNca(id, "system:auto-report", { ...NCA, fetchImpl }));
  const [rec] = await quarantine.list("admin:1");
  assert.equal(rec.nca.error.uncertain, true, "a 200 with no referral number may still have been received");
});

test("NCA: what is not reported automatically, and why", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
  const csam = await quarantine.put({ detection: detection({ category: "csam", attachment_id: "9" }), content: Buffer.from("x"), subject: {} });
  const ham = await quarantine.put({ detection: detection({ category: "harmful-abusive-material" }), content: Buffer.from("y"), subject: {} });
  const intake = await quarantine.put({
    detection: detection({ category: "csam" }),
    content: null,
    subject: { guild_id: "1" },
    intake: { route: "email", recorded_by: "admin:1", recorded_at: "2026-11-05T10:05:00Z", auto_report: false },
  });
  const all = await quarantine.list("admin:1");
  const by = (id) => all.find((r) => r.id === id);
  assert.equal(quarantine.autoReportBlocker(by(csam), all), null);
  assert.match(quarantine.autoReportBlocker(by(ham), all), /harmful-abusive-material/);
  assert.match(quarantine.autoReportBlocker(by(intake), all), /by hand/);
  assert.equal(by(intake).content.stored, false);
  await quarantine.setAutoReport(csam, "checking with the solicitor", "admin:1");
  const [paused] = (await quarantine.list("admin:1")).filter((r) => r.id === csam);
  assert.match(quarantine.autoReportBlocker(paused), /paused: checking/);
});

test("NCA: the same attachment matched twice (store, then re-upload) is reported once", async () => {
  const clock = { t: Date.parse("2026-11-05T10:05:00Z") };
  const { quarantine } = storeAt(clock);
  const first = await quarantine.put({ detection: detection({ category: "csam", attachment_id: "9" }), content: Buffer.from("x"), subject: {} });
  clock.t += 60_000;
  const second = await quarantine.put({ detection: detection({ category: "csam", attachment_id: "9", stage: "reupload" }), content: Buffer.from("x"), subject: {} });
  const all = await quarantine.list("admin:1");
  assert.equal(quarantine.autoReportBlocker(all.find((r) => r.id === first), all), null);
  assert.equal(quarantine.autoReportBlocker(all.find((r) => r.id === second), all), `same file as ${first}`);
});

test("NCA: main and Pro copying the same attachment at the same moment report it once", async () => {
  const clock = { t: Date.parse("2026-11-05T10:05:00Z") };
  const { quarantine } = storeAt(clock);
  const a = await quarantine.put({ detection: detection({ category: "csam", attachment_id: "77", provider: "main" }), content: Buffer.from("x"), subject: {} });
  const b = await quarantine.put({ detection: detection({ category: "csam", attachment_id: "77", provider: "pro" }), content: Buffer.from("x"), subject: {} });
  const all = await quarantine.list("admin:1");
  const blockers = [a, b].map((id) => quarantine.autoReportBlocker(all.find((r) => r.id === id), all));
  assert.equal(blockers.filter((x) => x === null).length, 1);
  const kept = [a, b].sort()[0];
  assert.equal(blockers[[a, b].indexOf(kept)], null);
});

test("NCA API key: stored sealed, shown only by its last four, reminders sent once", async () => {
  const clock = { t: Date.parse("2026-11-14T10:00:00Z") };
  const { client, quarantine } = storeAt(clock);
  assert.equal(await quarantine.ncaApiKeyStatus(), null);
  await assert.rejects(quarantine.setNcaApiKey("abc def", new Date("2027-05-14"), "admin:1"));
  await assert.rejects(quarantine.setNcaApiKey("key-1234", new Date("2026-11-01"), "admin:1"));
  const status = await quarantine.setNcaApiKey(" secret-key-9876 ", new Date("2027-05-14T00:00:00Z"), "admin:1");
  assert.deepEqual(status, { set_at: "2026-11-14T10:00:00.000Z", set_by: "admin:1", expires_at: "2027-05-14T00:00:00.000Z", last4: "9876" });
  assert.equal((await quarantine.ncaApiKey()).api_key, "secret-key-9876");
  const raw = [...client.objects.entries()].filter(([name]) => !name.startsWith("access/")).map(([, body]) => Buffer.from(body).toString("latin1")).join();
  assert.ok(!raw.includes("secret-key"), "the key is never stored in the clear");
  const log = await quarantine.accessLog("admin:1");
  assert.ok(log.some((e) => e.action === "set_nca_api_key" && !JSON.stringify(e).includes("secret-key")));
  assert.equal(await quarantine.markNcaKeyReminder(status.set_at, 30), true);
  assert.equal(await quarantine.markNcaKeyReminder(status.set_at, 30), false);
  assert.equal(await quarantine.markNcaKeyReminder("2026-01-01T00:00:00.000Z", 14), false);
});

test("the register keeps a case sealed, survives its items, and expires after six years", async () => {
  const clock = { t: Date.parse("2026-11-15T10:00:00Z") };
  const { client, quarantine } = storeAt(clock);
  const entry = {
    id: "case-abc",
    opened_at: "2026-11-15T09:00:00.000Z",
    updated_at: "2026-11-15T09:30:00.000Z",
    route: "image check",
    reporter: "image check",
    type: "A",
    allegation: "Two hash matches in one server.",
    items: [
      { quarantine_id: "q1", detected_at: "2026-11-15T09:00:00.000Z", category: "harmful-abusive-material", outcome: "cleared", reason: "below threshold" },
    ],
  };
  await quarantine.putRegister(entry, "admin:1");
  const sealed = client.objects.get("register/case-abc");
  assert.ok(sealed && !sealed.toString("utf8").includes("server"), "sealed");
  assert.deepEqual(await quarantine.register("admin:1"), [entry]);
  await assert.rejects(() => quarantine.putRegister({ ...entry, id: "../x" }, "admin:1"), /Bad register id/);
  assert.ok((await quarantine.accessLog("admin:1")).some((e) => e.action === "write_register"));

  clock.t = Date.parse("2032-11-10T00:00:00Z");
  await quarantine.sweep();
  assert.equal((await quarantine.register("admin:1")).length, 1, "kept inside six years");
  clock.t = Date.parse("2032-11-20T00:00:00Z");
  await quarantine.sweep();
  assert.equal((await quarantine.register("admin:1")).length, 0, "gone after six years");
  assert.ok((await quarantine.accessLog("admin:1")).some((e) => e.action === "expire_register"));
});

test("NCA payload: date-times as in the NCA's examples, phone numbers as digits", async () => {
  const { phoneOf } = await import("../dist/src/quarantine/nca.js");
  assert.deepEqual(phoneOf("07700 900123", "+44"), { countryCallingCode: "+44", value: "7700900123" });
  assert.deepEqual(phoneOf("+44 7700 900123", "+44"), { countryCallingCode: "+44", value: "7700900123" });
  assert.deepEqual(phoneOf("+1 (555) 010-9999"), { countryCallingCode: "", value: "15550109999" });
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
  const id = await quarantine.put({ detection: detection({ category: "csam" }), content: Buffer.from("x"), subject: {} });
  const { fetchImpl, calls } = ncaFetch(() => new Response(JSON.stringify({ referralID: "r", referralFriendlyID: "SR-1" }), { status: 201 }));
  await quarantine.submitToNca(id, "admin:1", { ...NCA, fetchImpl });
  const json = JSON.stringify(calls[0].submission);
  const dates = [...json.matchAll(/"(?:incidentDateTime|uploadedDateTime|verificationDate|dateTime|dateOfBirth|billingDateOfBirth|dateAccountClosed)":"([^"]+)"/g)].map((m) => m[1]);
  assert.ok(dates.length > 0);
  for (const d of dates) assert.match(d, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/, d);
  assert.match(json, /All dates and times in this report are UTC/);
});

test("NCA API key: what is saved on the dashboard is what goes in X-API-KEY, byte for byte", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-19T10:00:00Z") });
  const key = "AbC123-xyz_./+=~9876";
  await quarantine.setNcaApiKey(`  ${key}\n`, new Date("2027-05-19T00:00:00Z"), "admin:1");
  const stored = await quarantine.ncaApiKey();
  assert.equal(stored.api_key, key, "only surrounding whitespace is removed");
  const id = await quarantine.put({ detection: detection({ category: "csam" }), content: Buffer.from("x"), subject: {} });
  const { fetchImpl, calls } = ncaFetch(() => new Response(JSON.stringify({ referralID: "r", referralFriendlyID: "SR-1" }), { status: 201 }));
  await quarantine.submitToNca(id, "admin:1", { ...NCA, apiKey: stored.api_key, fetchImpl });
  const headers = new Headers(calls[0].headers);
  assert.equal(headers.get("x-api-key"), key);
  assert.equal(headers.get("orgid"), NCA.orgId);
});

test("NCA submission: one uploadedFile entry per attached file, named as attached", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-19T10:00:00Z") });
  const id = await quarantine.put({ detection: detection({ category: "csam" }), content: Buffer.from("x"), subject: {} });
  const { fetchImpl, calls } = ncaFetch(() => new Response(JSON.stringify({ referralID: "r", referralFriendlyID: "SR-1" }), { status: 201 }));
  await quarantine.submitToNca(id, "admin:1", { ...NCA, fetchImpl });
  const listed = calls[0].submission.reportedInformation.uploadedFiles.uploadedFile.map((f) => f.originalFilename);
  const attached = calls[0].files.map((f) => f.name);
  assert.deepEqual(listed, attached);
  assert.equal(attached.at(-1), "quark-report.json");
  const json = calls[0].submission.reportedInformation.uploadedFiles.uploadedFile.at(-1);
  assert.match(json.originalFileHashes.originalFileHash[0].value, /^SHA-256: [0-9a-f]{64}$/);
  assert.match(json.uploadedDateTime, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/);
});

// ------------------------------------------- NCA: the file, and follow-ups

const GIF = Buffer.concat([Buffer.from("GIF89a"), Buffer.alloc(40, 1), Buffer.from([0x3b])]);
const typedFetch = (answer) => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    const form = init.body;
    calls.push({
      submission: JSON.parse(form.get("submission")),
      files: form.getAll("uploadedFiles").map((f) => ({ name: f.name, type: f.type, size: f.size })),
    });
    return answer();
  };
  return { calls, fetchImpl };
};
let refN = 400;
const okN = () => {
  refN++;
  return new Response(JSON.stringify({ success: true, referralID: `id-${refN}`, referralFriendlyID: `SR-CSEAIRP-${refN}` }), { status: 201 });
};
const putGif = (quarantine, extra = {}) =>
  quarantine.put({ detection: detection({ category: "csam" }), content: GIF, contentType: "image/png", fileName: "wéird name ✨.png", subject: {}, ...extra });

test("NCA: the file is named and typed from its own bytes, and the report carries the declaration", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
  const id = await putGif(quarantine, { relevantData: { messages: [{ content: "hello" }] } });
  const { calls, fetchImpl } = typedFetch(okN);
  await quarantine.submitToNca(id, "admin:1", { ...NCA, fetchImpl });
  const [call] = calls;
  assert.deepEqual(call.files[0], { name: "w_ird_name.gif", type: "image/gif", size: GIF.length });
  assert.equal(call.submission.reportedInformation.uploadedFiles.uploadedFile[0].originalFilename, "w_ird_name.gif");
  const lines = call.submission.reportedInformation.additionalInformation.map((l) => l.value);
  assert.ok(lines.some((l) => /^Declaration \(SI 2026\/268, Schedule 1, item 5\)/.test(l)));
  assert.ok(lines.some((l) => /^Relevant data, two weeks before \(JSON, part 1 of 1\): .*hello/.test(l)));
});

test("NCA: a missing or altered file stops the report instead of sending it without the file", async () => {
  for (const spoil of ["delete", "alter"]) {
    const { client, quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
    const id = await putGif(quarantine);
    if (spoil === "delete") client.objects.delete(`items/${id}/content`);
    else client.objects.set(`items/${id}/content`, seal(KEY, `items/${id}/content`, Buffer.concat([GIF, Buffer.from("x")])));
    const { calls, fetchImpl } = typedFetch(okN);
    await assert.rejects(quarantine.submitToNca(id, "system:auto-report", { ...NCA, fetchImpl }), { name: "NcaLocalError" });
    assert.equal(calls.length, 0, spoil);
    const [rec] = await quarantine.list("admin:1");
    assert.equal(rec.nca.error.local, true);
    assert.equal(rec.nca.error.permanent, true);
    assert.match(quarantine.autoReportBlocker(rec), /^not sent: the stored file (is missing|does not match)/);
  }
});

test("NCA: a file shorter than Discord declared, or not ending properly, is sent with a note", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
  const id = await putGif(quarantine, { declaredBytes: GIF.length + 100 });
  const cut = await putGif(quarantine, { content: GIF.subarray(0, 20) });
  const { calls, fetchImpl } = typedFetch(okN);
  await quarantine.submitToNca(id, "admin:1", { ...NCA, fetchImpl });
  await quarantine.submitToNca(cut, "admin:1", { ...NCA, fetchImpl });
  const lines = (c) => c.submission.reportedInformation.additionalInformation.map((l) => l.value).join("\n");
  assert.match(lines(calls[0]), new RegExp(`holds ${GIF.length} bytes of the ${GIF.length + 100} Discord declared`));
  assert.match(lines(calls[1]), /does not end the way its format requires/);
  assert.equal(calls[1].files[0].size, 20);
});

test("NCA: sent without the file, then the file follows in a supplementary report", async () => {
  const { client, quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
  const id = await putGif(quarantine);
  const { calls, fetchImpl } = typedFetch(okN);
  await assert.rejects(quarantine.submitToNca(id, "admin:1", { ...NCA, fetchImpl }, {}, { withoutFile: " " }), /reason/);
  const first = await quarantine.submitToNca(id, "admin:1", { ...NCA, fetchImpl }, {}, { withoutFile: "the NCA's service refused the file (HTTP 403)" });
  assert.deepEqual(calls[0].files.map((f) => f.name), ["quark-report.json"]);
  assert.match(calls[0].submission.reportedInformation.additionalInformation[0].value, /^The reported file is NOT attached: the NCA's service refused/);
  assert.equal(first.record.report.file_not_sent, "the NCA's service refused the file (HTTP 403)");
  const ref = first.record.report.reference;

  const { record } = await quarantine.submitSupplementary(id, "admin:1", { ...NCA, fetchImpl });
  assert.deepEqual(calls[1].files.map((f) => f.name), ["w_ird_name.gif", "quark-report.json"]);
  assert.ok(calls[1].submission.reportedInformation.incidentSummary.relatedPreviousReferrals.split(",").includes(ref));
  assert.match(calls[1].submission.reportedInformation.additionalInformation[0].value, new RegExp(`^Supplementary report to ${ref}`));
  assert.equal(record.supplementary.length, 1);
  assert.equal(record.report.file_not_sent, undefined);
  assert.ok(client.objects.has(`items/${id}/submitted-1`));
  assert.ok(accessActions(client).includes("submit_nca_supplementary"));
  await assert.rejects(quarantine.submitSupplementary(id, "admin:1", { ...NCA, fetchImpl }), /Nothing to supplement/);
});

test("NCA: media the NCA says did not upload is marked, then sent again", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
  const id = await putGif(quarantine);
  const { calls, fetchImpl } = typedFetch(okN);
  await assert.rejects(quarantine.markMediaMissing(id, "x", "admin:1"), /Not reported/);
  const { record: sent } = await quarantine.submitToNca(id, "admin:1", { ...NCA, fetchImpl });
  const marked = await quarantine.markMediaMissing(id, "NCA email 22 Nov", "admin:1");
  assert.equal(marked.report.media_missing.note, "NCA email 22 Nov");
  const { record } = await quarantine.submitSupplementary(id, "admin:1", { ...NCA, fetchImpl });
  assert.match(calls[1].submission.reportedInformation.additionalInformation[0].value, new RegExp(`the NCA said the media of ${sent.report.reference} did not all upload`));
  assert.equal(record.report.media_missing, undefined);
  assert.equal(record.supplementary[0].reference, `SR-CSEAIRP-${refN}`);
});

test("NCA: a report recorded by hand is not sent automatically until its priority is set", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
  const id = await quarantine.put({
    detection: detection({ category: "csam" }),
    content: null,
    subject: {},
    intake: { route: "email", recorded_by: "admin:1", recorded_at: "2026-11-05T10:00:00Z", auto_report: true },
  });
  let [rec] = await quarantine.list("admin:1");
  assert.match(quarantine.autoReportBlocker(rec), /set the priority first/);
  await quarantine.setPriority(id, "other", "admin:1");
  [rec] = await quarantine.list("admin:1");
  assert.equal(quarantine.autoReportBlocker(rec), null);
});

// ------------------------------- NCA: the same uploader's other matches

test("NCA: a csam report carries the same uploader's harmful-abusive matches, which are then kept", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
  const by = (user, category, extra = {}) =>
    quarantine.put({ detection: detection({ category, user_id: user }), content: GIF, contentType: "image/gif", fileName: "x.gif", subject: { user_id: user, guild_id: "1", channel_id: "2", message_id: "3" }, ...extra });
  const csam = await by("100000000000000001", "csam");
  const mine = await by("100000000000000001", "harmful-abusive-material");
  const theirs = await by("100000000000000002", "harmful-abusive-material");
  const { calls, fetchImpl } = typedFetch(okN);
  const { record } = await quarantine.submitToNca(csam, "system:auto-report", { ...NCA, fetchImpl });
  const [call] = calls;
  assert.deepEqual(call.files.map((f) => f.name), ["x.gif", "quark-report.json", "other-match-1-x.gif"]);
  const entries = call.submission.reportedInformation.uploadedFile ?? call.submission.reportedInformation.uploadedFiles.uploadedFile;
  assert.equal(entries.length, 3);
  assert.equal(entries[2].originalFilename, "other-match-1-x.gif");
  assert.match(entries[2].additionalInformation[0].value, /reg\. 6\(4\)\(d\).*harmful-abusive-material.*Not assessed under UK law and not viewed by Quark/);
  const lines = call.submission.reportedInformation.additionalInformation.map((l) => l.value).join("\n");
  assert.match(lines, /1 further match from the same uploader/);
  const all = await quarantine.list("admin:1");
  const m = all.find((r) => r.id === mine);
  assert.equal(m.included_in.reference, record.report.reference);
  assert.match(quarantine.autoReportBlocker(m), /sent to the NCA with/);
  assert.equal(all.find((r) => r.id === theirs).included_in, undefined);
  await assert.rejects(quarantine.deleteUnreported(mine, "x", "admin:1"), /kept for one year/);
});

test("NCA: a later match from the same uploader goes in a supplementary report, without repeating the file", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
  const user = "100000000000000001";
  const csam = await quarantine.put({ detection: detection({ category: "csam", user_id: user }), content: GIF, fileName: "a.gif", subject: { user_id: user } });
  const { calls, fetchImpl } = typedFetch(okN);
  const { record } = await quarantine.submitToNca(csam, "system:auto-report", { ...NCA, fetchImpl });
  await assert.rejects(quarantine.submitSupplementary(csam, "system:auto-report", { ...NCA, fetchImpl }), /no further matches/);
  const later = await quarantine.put({ detection: detection({ category: "harmful-abusive-material", user_id: user }), content: GIF, fileName: "b.gif", subject: { user_id: user } });
  const [summary] = (await quarantine.list("admin:1")).filter((r) => r.id === csam);
  assert.equal(quarantine.relatedMatches(summary, await quarantine.list("admin:1")).length, 1);
  await quarantine.submitSupplementary(csam, "system:auto-report", { ...NCA, fetchImpl });
  assert.deepEqual(calls[1].files.map((f) => f.name), ["quark-report.json", "other-match-1-b.gif"]);
  const lines = calls[1].submission.reportedInformation.additionalInformation.map((l) => l.value).join("\n");
  assert.match(lines, new RegExp(`Supplementary report to ${record.report.reference}.*further matches from the same uploader`));
  assert.match(lines, new RegExp(`The reported file was sent with ${record.report.reference}`));
  const [l] = (await quarantine.list("admin:1")).filter((r) => r.id === later);
  assert.ok(l.included_in);
});

// ---------------------- NCA: one incident, how it was posted, chat record

test("NCA: reports from the same server within two weeks name each other; match type and how it was posted are stated", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
  const put = (user, extra = {}) =>
    quarantine.put({
      detection: detection({ category: "csam", user_id: user, guild_id: "777", match_type: "near" }),
      content: GIF,
      fileName: "x.gif",
      subject: { user_id: user, guild_id: "777", channel_id: "8", message_id: "9" },
      relevantData: { posted_as: "as an ordinary message by the account", message: { id: "9", content: "" } },
      ...extra,
    });
  const a = await put("100000000000000001");
  const { calls, fetchImpl } = typedFetch(okN);
  const first = await quarantine.submitToNca(a, "system:auto-report", { ...NCA, fetchImpl });
  const b = await put("100000000000000002");
  await quarantine.submitToNca(b, "system:auto-report", { ...NCA, fetchImpl });
  const summary = calls[1].submission.reportedInformation.incidentSummary;
  assert.ok(summary.relatedPreviousReferrals.split(",").includes(first.record.report.reference));
  assert.match(summary.additionalInfo, /near-duplicate match\. Not viewed by Quark\. How it was posted: as an ordinary message by the account\./);
});

test("NCA: the chat record is attached when switched on, and can be sent alone as a supplementary report", async () => {
  const { quarantine } = storeAt({ t: Date.parse("2026-11-05T10:05:00Z") });
  const id = await quarantine.put({
    detection: detection({ category: "csam", user_id: "100000000000000001" }),
    content: GIF,
    fileName: "x.gif",
    subject: { user_id: "100000000000000001", username: "someone" },
    relevantData: {
      message: { id: "9", channel_id: "8", created_at: "2026-11-05T10:00:00Z", content: "", attachments: [{ name: "x.gif", size: 47 }] },
      posted_as: "as an ordinary message by the account",
      cached_messages: {
        messages: [{ id: "5", channel_id: "8", created_at: "2026-11-04T10:00:00Z", content: "hello there" }],
        messages_to_user: [{ id: "6", author_id: "200000000000000002", channel_id: "8", created_at: "2026-11-04T11:00:00Z", content: "hi <@100000000000000001>", reply_to: "5" }],
      },
    },
  });
  const { calls, fetchImpl } = typedFetch(okN);
  await quarantine.submitToNca(id, "system:auto-report", { ...NCA, fetchImpl });
  assert.deepEqual(calls[0].files.map((f) => f.name), ["x.gif", "quark-report.json"]);
  await assert.rejects(quarantine.submitSupplementary(id, "admin:1", { ...NCA, fetchImpl }), /Nothing to supplement/);
  await quarantine.submitSupplementary(id, "admin:1", { ...NCA, fetchImpl }, {}, { chatDocument: true });
  assert.deepEqual(calls[1].files.map((f) => [f.name, f.type]), [[`chat-log-${id}.txt`, "text/plain"], ["quark-report.json", "application/json"]]);
  const lines = calls[1].submission.reportedInformation.additionalInformation.map((l) => l.value).join("\n");
  assert.match(lines, /the chat record Quark holds for SR-CSEAIRP-\d+, as a readable document/);
  assert.match(lines, /The reported file was sent with SR-CSEAIRP-\d+ and is not repeated here/);

  const id2 = await quarantine.put({ detection: detection({ category: "csam" }), content: GIF, fileName: "y.gif", subject: {} });
  await quarantine.submitToNca(id2, "system:auto-report", { ...NCA, chatDocument: "txt", fetchImpl });
  assert.deepEqual(calls[2].files.map((f) => f.name), ["y.gif", `chat-log-${id2}.txt`, "quark-report.json"]);
});

test("NCA: the chat record reads as a document, with no links", async () => {
  const { chatDocument } = await import("../dist/src/quarantine/nca.js");
  const text = chatDocument(
    { id: "abc", report: { reference: "SR-CSEAIRP-9" } },
    {
      "3_user": { username: "someone", discord_user_id: "1" },
      "6_when_and_where": { discord_server_id: "777", discord_server_name: "Srv", discord_channel_id: "8", discord_message_id: "9" },
      "7_relevant_data_two_weeks": {
        at_match: {
          message: { id: "9", channel_id: "8", created_at: "2026-11-05T10:00:00Z", content: "", attachments: [{ name: "x.gif", size: 47 }] },
          posted_as: "as an ordinary message by the account",
          cached_messages: { messages: [], messages_to_user: [{ id: "6", author_id: "2", channel_id: "8", created_at: "2026-11-04T11:00:00Z", content: "hi", reply_to: "5" }] },
        },
        added_since: { website: { logs: { ok: false, error: "archive down" }, moderation_cases: { ok: true, rows: [] } } },
      },
    },
  );
  assert.match(text, /NCA reference: SR-CSEAIRP-9/);
  assert.match(text, /\[2026-11-05 10:00:00 UTC\] someone \(1\) in channel 8 \(message 9\):\n    \(no text\)\n    \[attachment: x\.gif, 47 bytes\]\n    Posted as an ordinary message by the account\./);
  assert.match(text, /2\. THE USER'S OTHER MESSAGES.*\(0\)[\s\S]*None held\./);
  assert.match(text, /\[2026-11-04 11:00:00 UTC\] 2 in channel 8 \(message 6\), replying to message 5:\n    hi/);
  assert.match(text, /Log archive: could not be read \(archive down\)\./);
  assert.doesNotMatch(text, /https?:/);
});

// ------------------------------ NCA: the channel around the file (±15 min)

test("NCA: a match waits for the channel's messages around it, then reports with them", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { quarantine } = storeAt(clock);
  const id = await quarantine.put({ detection: detection({ category: "csam" }), content: GIF, fileName: "x.gif", subject: {} });
  await quarantine.expectChannelContext(id, "2026-11-05T10:15:00.000Z", "system:bot");
  await quarantine.expectChannelContext(id, "2026-11-05T10:12:00.000Z", "system:bot"); // never moved earlier
  let [rec] = await quarantine.list("admin:1");
  assert.equal(quarantine.autoReportBlocker(rec), "waiting for the channel's messages around it (until 10:15 UTC)");

  // A partial capture at the match does not end the wait.
  await quarantine.addRelevantData(id, "channel-context", { complete: false, messages: [] }, "system:bot");
  [rec] = await quarantine.list("admin:1");
  assert.match(quarantine.autoReportBlocker(rec), /^waiting/);

  // Extended by a later match in the same channel.
  await quarantine.expectChannelContext(id, "2026-11-05T10:25:00.000Z", "system:bot");
  clock.t = Date.parse("2026-11-05T10:20:00Z");
  await quarantine.addRelevantData(
    id,
    "channel-context",
    {
      complete: true,
      channel_id: "8",
      from: "2026-11-05T09:45:00.000Z",
      to: "2026-11-05T10:25:00.000Z",
      extended: true,
      messages: [{ id: "1", author_id: "2", channel_id: "8", created_at: "2026-11-05T09:58:00Z", content: "anyone got more" }],
    },
    "system:bot",
  );
  [rec] = await quarantine.list("admin:1");
  assert.equal(rec.channel_context.messages, 1);
  assert.equal(quarantine.autoReportBlocker(rec), null);

  const { chatDocument } = await import("../dist/src/quarantine/nca.js");
  const fields = await quarantine.reportFields(id, "admin:1");
  const text = chatDocument({ id }, fields);
  assert.match(text, /5\. THE CHANNEL AROUND THE FILE, ALL USERS[\s\S]*2026-11-05 09:45:00 UTC to 2026-11-05 10:25:00 UTC \(extended: further matches followed in this channel\)\. 1 message\(s\)\.\n\[2026-11-05 09:58:00 UTC\] 2 in channel 8 \(message 1\):\n    anyone got more/);
});

test("NCA: if the channel's messages never arrive, the report goes 10 minutes after the window", async () => {
  const clock = { t: Date.parse("2026-11-05T10:00:00Z") };
  const { quarantine } = storeAt(clock);
  const id = await quarantine.put({ detection: detection({ category: "csam" }), content: GIF, fileName: "x.gif", subject: {} });
  await quarantine.expectChannelContext(id, "2026-11-05T10:15:00.000Z", "system:bot");
  clock.t = Date.parse("2026-11-05T10:24:59Z");
  let [rec] = await quarantine.list("admin:1");
  assert.match(quarantine.autoReportBlocker(rec), /^waiting/);
  clock.t = Date.parse("2026-11-05T10:25:01Z");
  [rec] = await quarantine.list("admin:1");
  assert.equal(quarantine.autoReportBlocker(rec), null);
});

/**
 * "Is this file in the store" with the real S3 client, against a local server
 * that answers the way S3 does.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

const { default: FileStorage } = await import("../dist/src/index.js");

let status = 200;
const heads = [];
let server;
let storage;

before(async () => {
  server = http.createServer((req, res) => {
    req.resume();
    if (req.method === "HEAD") heads.push(req.url);
    res.writeHead(req.method === "HEAD" ? status : 200);
    res.end();
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  storage = new FileStorage({
    s3Url: `http://127.0.0.1:${server.address().port}/`,
    s3FileBucket: "files",
    s3AccessKeyId: "x",
    s3SecretAccessKey: "y",
    s3Region: "us-east-1",
  });
});

after(() => {
  server.closeAllConnections();
  server.close();
});

const file = ["1", "2", "3", false];

test("a stored file is there", async () => {
  status = 200;
  assert.equal(await storage.lookUpFile(...file), true);
  assert.equal(await storage.checkFileExists(...file), true);
});

test("a file the store does not have is not there", async () => {
  status = 404;
  assert.equal(await storage.lookUpFile(...file), false);
  assert.equal(await storage.checkFileExists(...file), false);
});

for (const [what, code] of [
  ["refuses", 403],
  ["fails", 500],
  ["is unavailable", 503],
]) {
  test(`when the store ${what}, the lookup says so and the check still answers no`, async () => {
    status = code;
    await assert.rejects(
      storage.lookUpFile(...file),
      (error) => error.$metadata.httpStatusCode === code,
    );
    assert.equal(await storage.checkFileExists(...file), false);
  });
}

test("both ask for the same object", () => {
  assert.equal(new Set(heads).size, 1);
});

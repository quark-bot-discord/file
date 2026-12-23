# file
 Downloads, compresses and encrypts files.

## Checking images against known illegal material

Every image is checked twice, or withheld when the credentials are missing:
before it is stored (`downloadFile`) and again before it is handed back
(`fetchFile`), because the database of known material grows in between.

The file never leaves the process. A PDQ perceptual hash is computed locally
(`sharp` to decode, `native/pdq.c` to hash) and only that 32-byte hash is sent to
the matcher.

| Outcome | At `downloadFile` | At `fetchFile` |
|---|---|---|
| Match | Nothing is stored except an empty marker object. Reported. Throws `FileWithheld`. | Not returned. Reported. Throws `FileWithheld`. The stored copy is marked as withheld at once, and replaced by the empty marker (under the names of both plans) when the quarantine has the file. |
| Could not be checked (matcher or hasher down, credentials refused, busy, image too large or undecodable) | Stored, without a "clear" mark. With a `key` (an asset, read without a check): nothing is stored, throws `FileWithheld("unchecked")`; `FILE_SCAN_FAIL_MODE=open` stores it. | Throws `FileWithheld("unchecked")` unless the file was marked clear when stored. `FILE_SCAN_FAIL_MODE=open` returns it instead. |
| No credentials (`FILE_SCAN_FAIL_MODE` not `open`) | Stored, without a "clear" mark. With a `key` (an asset, read without a check): nothing is stored, throws `FileWithheld("unchecked")`. | Throws `FileWithheld("unchecked")` for every image, also one marked clear before. |
| Clear | Stored, marked clear | Returned |
| Not an image | Stored | Returned |

A match in one picture of a file counts whatever happened to the others. When
pictures match in different categories, `csam` names the file, whatever the
order, and every match is in the record (`matches`; a caller that builds the
detection from a verdict passes it on). With no match, a file of which any picture could not be checked is not "clear".

A match is made known before anything that can fail: the log line, the count
and the alert come first, then the marker and the quarantine. A file that the
quarantine did not take is tried again for 12 hours (at most 50 files and 64
MiB wait, one is tried at a time; a stored file is read again rather than
held). When it is given up, a later copy of the file is taken in. The file
stays withheld throughout.

The file does not wait for `relevantData`. What is not ready at once is added
to the item when it comes, as the part `at-match`, and a report has it where it
always was. The item is not reported automatically for 5 minutes meanwhile. A
read that fails is tried again.

The readers of an asset get its address and key and make no check. So the
process that gives these out asks `mayHandOut` first. It is true for an asset
that passed the check at its upload (the mark on it is `clear`, or why there was
nothing to compare: `featureless`, `not_image`). One without a mark (stored
before the check) is checked at that moment, once for all who ask in the process.
A match is dealt with as in `fetchFile`; with no verdict it throws
`FileWithheld("unchecked")` and the next use tries again.

With `checkNotes` (`get` and `set`, in a store that all processes of the host
share) the result is kept for the next use, under the object's name and ETag, so
for these bytes only. The stored object is never written for it. The verdict
decides, and a note only saves the next check: when the notes cannot be read or
written, that is logged and counted, and the asset is checked at each use. The
host lets a note expire after the time that the store keeps a file, and one that
begins with `withheld` much later.

That an asset matched is noted first, before it is reported, and wins over the
mark of its upload: no process hands it out, however long the quarantine takes.
One that is still there after 12 hours is looked at and reported once more, as
the process that found it may have ended. Of one that the quarantine has, only
the delete is repeated. Whoever checks a stored asset in
another way writes the same notes (`noteChecked`, `noteWithheld`).

An image of an asset that could not be checked is not stored, so the next
request for it tries again. Nobody waits for a service that is down: after a
request that failed, images of assets are refused at once, unloaded, for 10
seconds, in the whole process. Then one of them asks. (One that needs no answer
does not count: it cannot be decoded, or was asked about before.) When that fails
too, the pause is twice as long, up to a minute. When it is answered, or a minute
after a pause in which nobody asked, all are checked again. Attachments do not
pause: they are stored unmarked, and each is asked about, as a match must not be
missed because the request before it failed.

`FileWithheld` has `reason` (`csam`, `harmful-abusive-material`, `unchecked`,
or whatever else the matcher classified it as) and `stage` (`store` or
`reupload`).

### Decisions of the owner

- 23 December 2026: an avatar, icon or banner that could not be checked, for
  whatever reason, is neither stored nor handed out, as without credentials.
  Only an explicit `FILE_SCAN_FAIL_MODE=open` changes that.
- 23 December 2026: `csam` wins over another category when the pictures of one
  file match in different ones.
- 23 December 2026: all pictures of an animated PNG, a TIFF and an AVIF are
  checked, and matches in them are reported.

### What it does not catch

- Anything that is not a JPEG, PNG, GIF, WebP, TIFF or AVIF image: video,
  archives, documents.
- Frames of an animation past `FILE_SCAN_MAX_FRAMES` (default 32): past that,
  32 frames spread evenly from the first to the last are checked.
- Material that is not already in the matcher's database.
- A new match of an asset (stored with a `key`) that passed the check before:
  its readers call `fetchFileRaw` directly and make no check. asset-storage's
  recheck job compares all of them again.

### Configuration

| Variable | |
|---|---|
| `ARACHNID_SHIELD_USERNAME`, `ARACHNID_SHIELD_PASSWORD` | Credentials for [Project Arachnid Shield](https://shield.projectarachnid.com/). Missing: no image is handed out (below). |
| `ARACHNID_SHIELD_URL` | Other address for the service. Default `https://shield.projectarachnid.com/`. Must be https; plain http only for this machine. With any other address every lookup fails. |
| `FILE_SCAN_ALERT_WEBHOOK` | Discord webhook that gets one message per detection: identifiers and hashes, never the file or a link to it. Further messages come only when the file was not put in quarantine at the first try. Missing: an error at the start. |
| `FILE_SCAN_FAIL_MODE` | `closed` (default) or `open`: images that could not be checked are handed out, and with no credentials all images are. Logged as an error at the start. Tests and local development without credentials set it. |
| `FILE_SCAN_MAX_BYTES` | Largest image read into memory to be checked. Default 33554432 (32 MiB). |
| `FILE_SCAN_CONCURRENCY` | Images decoded at once. Default 2. One decode may use up to about 150 MB. |
| `FILE_SCAN_MAX_FRAMES` | Pictures of one file checked: the frames of an animated GIF, WebP or PNG, the pages of a TIFF, the pictures of an AVIF. Default 32. |
| `QUARANTINE_BUCKET`, `QUARANTINE_KEY` | The restricted store for matches (below). |
| `QUARANTINE_S3_URL`, `QUARANTINE_S3_REGION`, `QUARANTINE_S3_ACCESS_KEY_ID`, `QUARANTINE_S3_SECRET_ACCESS_KEY` | Its endpoint and a key for that bucket alone. Fall back to `S3_URI`, `S3_REGION`, `S3_ACCESS_KEY_ID`, `S3_ACCESS_KEY_SECRET`. |

Set the same configuration on every process that shares a bucket. A process
with no matcher still refuses to return a marked file, but it will store over
a marker.

On start-up the scanner hashes a built-in image and makes one lookup, and logs
`[FILE SCAN] on: ...` or `[FILE SCAN] NOT WORKING ...`.

Each detection is logged as `[FILE SCAN] MATCH {json}`: the id of its
quarantine item and where it was found. Who sent it, the hashes and the
service's answer are only in the sealed record (and the ids and hashes in the
alert). Pass a `Scanner` with
`onDetection` to the constructor to record detections elsewhere. Callers can
pass a last argument to `downloadFile` and `fetchFile`, for example
`{ message_id, user_id }`, which is included in the detection.

To use another matching service, implement `Matcher` (`lookup(hash)` returning
a match or null) and pass `new Scanner({ matcher })`.

With no credentials, the start logs `[FILE SCAN] NOT WORKING: no credentials`
as an error, and a `FileStorage` hands no image out: attachments are stored
unmarked and withheld when read, images of assets are not stored.
Other files are as before. Only `FILE_SCAN_FAIL_MODE=open` hands images out
unchecked, and the line at the start says so. `scannerFromEnv` returns
`undefined` then: a caller that uses it directly must refuse images itself, or
use `scannerWithoutCredentials`, whose every check is an error. `scanner: null`
switches the check off in code, for a process that hands no user's file out.

### What the host does

At shutdown, after its own downloads and logs have ended and before its
metrics stop:

```js
await fileStorage.settled(waitMs); // or scanner.settled(waitMs)
```

It waits for the alerts, the quarantine and the stored copies of the matches
found so far, tries once more what is waiting for another try (one file after
the other, so give it the time there is), and resolves
with the number of matches whose file is not in quarantine.

For its metrics, once they are ready:

```js
import { onScanCount } from "file/scan";
onScanCount((name, labels, value) => counters[name].add(value, labels));
```

| Count | Labels |
|---|---|
| `checks` | `stage`, `result` (`clear`, `match`, `skipped`, `error`), `reason` (`busy`, `too_large`, `too_many_pixels`, `undecodable`, `hasher_unavailable`, `matcher_unavailable`, `featureless`) |
| `unchecked` | `stage`, `outcome` (`stored`, `withheld`, `returned`, `returned_checked_before`), `reason` (as above, or `no_credentials`) |
| `partly` | `stage`: clear, with only some of its many frames checked (`FILE_SCAN_MAX_FRAMES`) |
| `matches` | `stage`, `source`, `category`, `repeat` |
| `evidence` | `result` (`kept`, `waiting`, `lost`, `no_quarantine`) |
| `alerts` | `result` (`delivered`, `failed`, `no_webhook`) |
| `notes` | `result` (`written`, `failed`): what the check of a stored asset found, for the next use |
| `off` | `reason` (`no_credentials`) |

Each reason is also logged, at most once a minute.

## Quarantine (`file/quarantine`)

The full duty under the Online Safety Act applies, so a match is kept for a
report rather than discarded. `Scanner.report` puts the file, the detection
and what the caller knows about the person (`evidence`: the account, and the
relevant data from the two weeks before) into a `Quarantine`:

- a private bucket, `QUARANTINE_BUCKET`, with a key that can reach nothing else;
- every object sealed with AES-256-GCM under `QUARANTINE_KEY` (32 bytes, used
  for nothing else) and bound to its object name;
- every write, list, read, export, report reference and deletion logged under
  `access/` (who, what, when, the item id; never the person's data);
- `sweep()` deletes an item a year after detection, or a year after the
  report if that is later, and a report reference five years after the report.
  The bots run it daily. What it cannot read it keeps, logs and counts in
  `failed`, and it goes on with the rest.

A file whose record was never written (the process ended between the two) is
listed after a day with `incomplete` set, and deleted after a year like the
others. The alert that names its id says where it was found.

An item whose record cannot be opened is in `list()` too, as a blank with
`unreadable` set to the reason (a store that does not answer is an error, as
before). It may have been reported, or be on hold. The likely cause is one
service with another `QUARANTINE_KEY`: with the right key it opens again, so
the damaged record is never written over. A person settles the item:

- `recordReport` keeps a reference beside the record, once. (With a record that
  opens, a reference for an item that has a report goes into `supplementary`:
  the first one, what was submitted with it and its place in the five-year store
  are never replaced.) For a service with
  another key the reference is unknown, but the item counts as reported.
- `deleteUnreported` deletes the item, with a reason, when it is the only one
  that cannot be opened and another record opens. In any other case the key is
  the likely cause, and what would be deleted is not damaged. It is refused for
  a reported item until its year is over, and for one on legal hold. A hold is
  kept beside the record (`items/<id>/hold`) as well as in it, and the access
  log is asked for a hold from before that.

The sweep keeps such an item: once its time is over, a person deletes it.
Whoever keeps something elsewhere for each item (the website's register) must
leave what it has for that id as it is: neither overwrite it with the blank nor
take the item for deleted.

A report that is about to go to the NCA is noted on the item first
(`nca.sending_since`). If the process ends during the send, or the result
cannot be written, that note stays: `system:` actors do not send the item
again, because the NCA may have it. `noteUnknownResult(id, actor)` makes it a
failure for a person to settle once it is 10 minutes old, and returns true that
one time, so that the host can alert. False when that could not be written: the
next round tries again.

A person settles it for a supplementary report as for the first: `recordReport`
with the reference the portal shows for it, or `submitSupplementary` again.
`nca.sending_supplement` says why it was sent and whether the file that was owed
went with it; for one made on the portal itself, say so with `isFileSent`. While
the first reference is not known (`UNKNOWN_REFERENCE`), `submitSupplementary`
refuses: the first `recordReport` gives that one. A reference that a person
mistyped is corrected with `correctReference`, everywhere it is kept; the access
log has the old one.

A part of an item that is damaged does not stop a report: it is left out, named
under `not_available`, and `get` lists it in `unreadable_parts`. When the file
itself is damaged, a person sends the report without it (`withoutFile`), and
supplementary reports with further matches go out and name it as missing. With
the right key, a reference can be recorded by hand for every item.

An item that a report of the same attachment covers gets an object
`covered-by`, so that this holds when the reported item is damaged later, or
deleted when its time is over (a copy found later is kept longer). The item's
own record is not written for it.

The same file can be here twice, as `csam` and under another category. The
other item is not CSEA content by its category, but its file is.
`csamTwin(item, items)` gives the id of the csam item, and `deleteUnreported` refuses the
other one. A host that clears items of other categories after a time leaves out
those with a twin. While an item is `unreadable`, it clears nothing that this
one could be the twin of. The register can rule that out: what it has for the
item was written while its record opened. `deleteUnreported` checks this for
`system:` actors.

`reportFields(id)` gives the report's fields (Schedule 1, "where available"),
and `exportContent(id)` the file sealed under a one-off key, opened with
`node dist/src/cli/openExport.js <file> <key> <output>`. Nothing is submitted
automatically.

The dashboard imports the same checker as `file/scan` and the store as
`file/quarantine`.

---
title: 'Virtual files'
---

In yolo mode, for tests, weed serves files that are on no storage. Their names say what they are, and how they misbehave:

    $ curl -u alice -O https://weed.example.org/webdav/100gb-latency20s

downloads 100 GB, whose first byte comes 20 seconds late. Uploads work too, and are thrown away (see [Uploads](#uploads)). They test what reads from a storage, or writes to it, when it is large, slow or broken: a client, FTS, Rucio, a dashboard or an alarm.

    [yolo]
    enabled = true

weed serves either virtual files or a directory, never both: with `yolo.enabled`, it does not start if `server.dir` or `server.require_mount` is set. Authentication, accounts and third-party copies are the same in both modes. To have both, run two weeds, each with its own `server.port`, `admin.socket` and `admin.bans`.

## Names {#names}

A name is words, with dashes between them, in any order and case (see [Combining words](#combining)). GET /webdav/ lists them too.

| Word | What it does |
|----|----|
| 100gb | The size, which every name has: in b, kb, mb, gb, tb, or kib, mib, gib, tib. |
| latency20s | Every answer comes 20 seconds late: in ms, s, m, h, d. |
| rate50mb | The data comes at 50 MB a second, at most. |
| stall10gb | After 10 GB, no more data comes, until weed drops the connection, after `yolo.max_silence`. |
| cut10gb | After 10 GB, weed drops the connection. |
| fail503 | Every request fails with this status, from 400 to 599. fail503p30: 30% of them do, at random. |
| retry30s | Every request gets 429 Too Many Requests, with Retry-After: 30. retry30sp10: 10% of them do. Next to fail, it adds the Retry-After to its failures. |
| corrupt10gb | The byte at 10 GB is wrong; the checksum announced is the right one. |
| badsum | The checksum announced is wrong; the data is right. |
| \_0001 | A label, which comes last, and starts with \_ or a dot. Files with other labels have other contents. |

So 4gb-fail503p30_0001.root is a file of 4 GB, of which 30% of the requests fail, and 4gb-fail503p30_0002.root is another. The directories before the name do not matter: /webdav/test/ab/cd/4gb is the same file as /webdav/4gb.

The words apply to every request for the file: GET, HEAD, PROPFIND, and the COPY that pushes it. A client that resumes a download that stalled or was cut gets the rest; one that starts again gets no further than the first time.

## Uploads {#uploads}

weed takes files under /webdav/null/, and throws them away:

    $ curl -u alice -T file https://weed.example.org/webdav/null/ok/any/path/file

It reads them whole, and remembers their sizes and adler32, which it answers to HEAD and PROPFIND: clients, FTS and Rucio, which check both after a copy, find them right. It does not have the data, so GET gets 405. Uploads can be replaced, renamed and deleted, and directories made, as real ones, with the same rights: a token with storage.modify:/null covers all of them. They are not listed.

The first directory, ok, says that uploads succeed. Others say how they misbehave. Make each an RSE, such as /webdav/null/fail507p10.

| Directory | What it does |
|----|----|
| ok | Uploads succeed. |
| latency20s | Every answer comes 20 seconds late. |
| rate50mb | weed takes 50 MB of data a second, at most. |
| stall1gb | After 1 GB, weed takes no more data, until it drops the connection, after `yolo.max_silence`. |
| cut1gb | After 1 GB, weed drops the connection. |
| fail507 | Every upload fails with this status, here that of a full disk. fail507p10: 10% of them do, at random. |
| retry30s | Every upload gets 429 Too Many Requests, with Retry-After: 30. retry30sp10: 10% of them do. Next to fail, it adds the Retry-After to its failures. |
| badsum | A byte of every upload arrives wrong, and so its checksum is. weed refuses it if the client says what it should be (Repr-Digest). |

They [combine](#combining), as rate50mb-fail507p10, and a label, as ok_cms, makes another. Only latency applies to other requests than uploads (PUT, and COPY from another server). Any other name gets 400, so that a typo does not pass for a directory where uploads succeed.

weed remembers uploads in the memory of the worker of their account: other accounts do not see them. It forgets them once it restarts, or the account has made no request for `unix_users.idle_timeout` (10 minutes), and the oldest beyond about 150,000. They then get 404.

## Combining words {#combining}

All the words of a name apply, of files and of directories of uploads alike. Their order does not matter, nor do the dashes: cut10mb-latency2s, latency2s-cut10mb and cut10mblatency2s are the same. Whatever their order, weed:

1.  waits, for latency;
2.  then fails the request, for fail and retry, and that is all, if it is one of those that fail;
3.  otherwise sends or takes the data, as fast as rate allows, wrong where corrupt and badsum say so;
4.  and drops the connection once the data gets to cut, or later to stall.

| Name | What it does |
|----|----|
| 100mb-latency2s-cut10mb | Nothing for 2 seconds, then 10 MB of the 100, and weed drops the connection. |
| 4gb-rate50mb-fail503p30-retry60s | 30% of the requests get 503, with Retry-After: 60. The others take 80 seconds. |
| 100mb-rate50mb-latency1s-corrupt5mb | 100 MB in 3 seconds, one byte of which is wrong. |
| null/cut50mb-latency2s-rate25mb/ | Nothing for 2 seconds, then weed takes 50 MB, for 2 seconds more, and drops the connection. Smaller uploads succeed. |
| null/latency5s-fail507/ | A full disk, which takes 5 seconds to say so. |
| null/rate50mb-badsum_cms/ | Uploads that are slow, and arrive wrong. |

Some names make no sense, and get 400, with the reason:

| Name | Why |
|----|----|
| cut10latency2s | Numbers need a unit: cut10mb-latency2s. |
| stall10mb-cut20mb | The data ends once: stall or cut, not both. |
| rate50mb-rate10mb | Each word comes once at most. |
| ok-latency2s | ok says that nothing misbehaves: only a label goes with it. |
| fail503p30-retry60sp10 | Next to fail, retry has no percentage of its own: fail503p30-retry60s. |
| cut10mbp30 | Only fail and retry have a percentage: the other words apply to every request. |
| latency20mstall10mb | Without a dash, it reads latency20ms, then tall10mb. |

## Limits {#limits}

A name that asks for more than these gets 400 Bad Request at once, whatever the request, with the reason, which weed also logs. weed never serves less than what a name asks for: a test of 5 TB would pass, having moved 1 TB. Nor does it answer 404, which would pass for a lost file. A name that weed does not understand gets 400 too.

| Option | Default | What |
|----|----|----|
| `yolo.max_size` | 1TB | The largest file. A larger upload gets 413. |
| `yolo.max_silence` | 10m | The longest latency and retry. A file that stalls is dropped after it. |
| `yolo.max_time` | 24h | The longest request. 100gb-rate1kb, of 3 years, gets 400; a client that is slow itself is dropped after it. An upload that would take longer gets 413. |
| `yolo.max_requests` | 100 | Requests in progress for each account. More get 503, with Retry-After. |

Every user of weed can read every virtual file that their credentials cover, and so make weed send, and take, as much as the network does.

Third-party copies push virtual files only to the servers of `yolo.tpc_hosts`, and pull files only from them, none by default, or a user could have weed flood any server, or download from it without end. Other servers can always copy from weed, and to it, themselves.

    [yolo]
    enabled = true
    tpc_hosts = ["eos.example.org", "*.example.net"]

## Content and checksums {#content}

The content looks random, so that nothing compresses it, and depends only on the label: 1gb is the start of 2gb, and 1gb-latency20s is the same as 1gb. It will not change in later versions.

weed announces its adler32, as that of any file (see [Storage and checksums](storage.html)), computed from the name, in milliseconds. It has no other checksum. gfal-sum gives it, to register the file in Rucio:

    $ gfal-sum davs://weed.example.org/webdav/100gb_0001 ADLER32

Virtual files are only read: uploads, outside /webdav/null/, deletions, renames and new directories get 405, and copies that are not to another server 403. They are not listed.

## Uses {#uses}

Is it the disk or the network?
:   Download a real file, then a virtual one from a weed in yolo mode on the same machine, on another port, with the same client. Only the disk tells them apart.

What does Rucio do with...
:   Make weed an RSE with the prefix /webdav, and register files whose names say how they fail: 1gb-fail404 is lost, 1gb-badsum corrupt, 1gb-stall500mb on a storage that hangs. Both of Rucio's algorithms for paths, hash and identity, keep the name of the file. Rucio cannot delete them: make the RSE unavailable for deletion.

Can a site send that much?
:   Copy its files to /webdav/null/ok/. No disk at the other end slows them.

What if the destination is full?
:   Copy files to /webdav/null/fail507p10/, or see what a rule does on an RSE that is.

Can we move 20 TB a day?
:   Register 5000 files, 4gb_0001 to 4gb_5000, and copy them to where the real ones will go. Not to tape, which they would fill. Or to /webdav/null/ok/ of another weed in yolo mode, for the network alone.

Does the alarm ring?
:   Copy files named fail503p30, or to /webdav/null/fail507p30/, and see whether the dashboards say 30%.

Does the client notice?
:   corrupt, badsum, cut, stall and retry: a client should find the first two, resume after the third, give up on the fourth, and wait for the fifth.

`weed_yolo_requests_total` counts the requests for virtual files, and uploads, by how they ended (see [Metrics](metrics.html)). The other metrics count them, and their data, as those of any file.

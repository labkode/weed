# Changelog

The changes of each version of weed, the newest first. Versions are numbered
MAJOR.MINOR.PATCH, as in Semantic Versioning: a version with a new MAJOR number (until
1.0.0, a new MINOR number) is not compatible with the one before it, and its section
begins with Incompatible changes, what to change before upgrading to it. The guide's
Upgrading page says what counts as incompatible.

## Unreleased

### Fixed

- A request whose client goes before the answer counts as 499, in the log and in
  weed_http_requests_total, rather than as 502, an error of the server.

## v0.2.3 (2026-12-08)

### New

- server.metrics_by_account (false by default) tells the requests and transfers of each
  account apart in the metrics: they get a label more, account. It names the accounts
  that logged in, up to 100, so that the series stay few. See the guide's Metrics page.
- The metric weed_worker_start_last_successful is 0 once a worker fails to start, until
  one does: alert on it, as /healthz does not see it.

### Fixed

- After an update of glibc, weed could start no worker until it was restarted: every
  request of an account without one got 503, while /healthz said that all was well. The
  packages of weed, which are built with cgo, were affected. Workers now start with the
  new glibc.
- weed_worker_starts_total has its series from the start, at 0, as an alert would not see
  the first failures otherwise.
- The Monitoring page's alert on third-party copies that fail fired on the first of them,
  rather than on one in ten.

## v0.2.2 (2026-12-07)

### New

- Yolo mode, for tests ([yolo], disabled by default): weed serves virtual files, which
  are on no storage, and whose names say what they are and how they misbehave.
  /webdav/100gb-latency20s is a file of 100 GB, whose answers come 20 seconds late;
  others are slow, stall, drop the connection, fail, or are corrupt. They have the right
  adler32, and gfal2, davix and XRootD copy them as any file. Uploads to
  /webdav/null/ok/ are thrown away, but for their sizes and checksums, which clients
  check; those to /webdav/null/fail507p10/, and others, misbehave. The words of names
  combine, as /webdav/null/cut10mb-latency2s/. Names that ask for more than the limits
  (yolo.max_size, 1 TB by default, max_silence, max_time) get 400. weed serves either
  virtual files or a directory: in yolo mode, server.dir must not be set. See the
  guide's Virtual files page.

## v0.2.1 (2026-11-10)

### Fixed

- Pushes to EOS failed with "connection reset by peer" after a few hundred KB. EOS
  answers the PUT with a redirect to a disk server at once, without 100 Continue and
  keeping the connection open. Go's HTTP client, which weed copies with, then sent the
  data anyway, to keep the connection, and EOS took it for the next request and reset
  the connection. weed now closes the connection without sending the data, as curl and
  davix do, and sends it to where it is redirected. After a redirect, Go even sent the
  data without waiting for 100 Continue: weed now waits on every request of a push.
- The Third-party copies page says that pushes to EOS need tpc.allow_http too, as EOS
  redirects uploads to its disk servers over plain http.

## v0.2.0 (2026-11-10)

### Incompatible changes

- The RPM's configuration, /etc/weed/weed.toml, and the guide's examples serve the
  metrics, /status and the dashboard on port 9180 rather than 9100, which Prometheus's
  node_exporter listens on, on many machines: weed did not start there ("metrics
  server: listen tcp 127.0.0.1:9100: bind: address already in use"). An upgrade
  replaces /etc/weed/weed.toml only if it was never changed, as rpm does with
  configuration files, and the running weed keeps 9100 until it restarts. Then move
  what reads /metrics or /status, such as Prometheus, to 9180, or set
  server.metrics_address back to 127.0.0.1:9100.

### New

- The guide's Third-party copies page says that weed pulls from EOS only with
  tpc.allow_http, as EOS redirects downloads to its disk servers over plain http, and
  to which servers weed sends the source's credentials on with a redirect.

## v0.1.1 (2026-11-06)

### Fixed

- weed reads CRLs of version 1, which some IGTF CAs still publish: 14 of the 128 CRLs
  of ca-policy-egi-core in November 2026 (NIKHEF, NorduGrid, UK e-Science, ASGC and
  ArmeSFo). weed 0.1.0 refused them, and so did not start with x509.crl_path =
  "/etc/grid-security/certificates" where fetch-crl keeps them: "failed to load CRLs:
  /etc/grid-security/certificates/16da7552.r0: x509: unsupported crl version". A CRL
  of version 1 with extensions, which only version 2 may have, is still refused.

## v0.1.0 (2026-11-06)

The first release. weed serves files over HTTP and WebDAV to the clients and services
of the WLCG (gfal2, davix, FTS, Rucio, XRootD): authentication with X.509 certificates
and proxies, WLCG and SciTokens tokens, macaroons, an OIDC login page and passwords;
third-party copies in both directions; checksums from end to end; each request served
as the Unix account that its credentials map to, by a worker process confined with
Landlock and seccomp; cgroup limits per user and group; bans; metrics, /status and a
dashboard.

Until now, weed was built from the main branch. For a server that ran a build of it
from 2026-10-29 or later, when the administration guide came, these are the changes.

### Incompatible changes

- weed builds and runs on Linux alone, on amd64 and arm64: weed utils, config, check
  and version no longer build for other systems, and weed no longer serves on macOS
  for development.
- weed needs Linux 5.19 or later with landlock among the security modules (lsm=), and
  seccomp: it confines itself and its workers, and does not start otherwise.
  unix_users.landlock is gone: a configuration that sets it is refused.
- weed gives up root, and its capabilities, as it starts. It first starts a process
  of its own, the starter of workers ("weed starter"), which keeps CAP_SETUID,
  CAP_SETGID and CAP_KILL alone, and does nothing but start weed's workers as their
  accounts and stop them; weed itself keeps CAP_NET_BIND_SERVICE alone, for a port
  below 1024. A unit that runs weed as an account of its own needs CAP_KILL in
  AmbientCapabilities=, beside CAP_SETUID and CAP_SETGID: weed does not start without
  it. If the starter exits, weed exits too, with status 1.
- weed's own process, which terminates TLS and authenticates requests, is confined
  with Landlock: it writes only the directories of admin.socket and admin.bans and
  its log file, reads not the exported directory, which its workers alone reach, and
  binds only its ports. weed does not keep its files in /.
- weed no longer gives the sockets to its workers buffers beyond net.core.wmem_max
  and rmem_max, as root too: raise them to 1048576 (the RPM does), or downloads lose
  a third of their speed. weed limits suggests it.
- Network rate limits are gone: the [network] section (egress_rate, ingress_rate,
  account_egress_rate, account_ingress_rate), the rates in the file of
  unix_users.limits, which weed now refuses, /status's network and the metric
  weed_network_delay_seconds_total. The kernel paces transfers, with tc (see the
  guide's Limits per account).
- weed follows no symbolic link beneath the exported directory, wherever it points: a
  name with a link in it gets 403, and links are left out of listings (see Fixed).
  Links that stayed inside were followed: put what they point to in their place, or
  bind-mount it there. Workers open files with openat2(2), and refuse to serve where a
  seccomp filter refuses it.
- When the storage of the exported directory, at startup or mounted since, is no
  longer mounted, weed refuses requests
  with 503, /healthz too, rather than serve the directory beneath; when a storage is
  mounted again over the exported directory, weed replaces its workers with workers
  confined to it, and goes on serving.
- weed listens with TCP, not with MPTCP, which Go listened with where the kernel has
  it. Clients with MPTCP fall back to TCP.
- The content type of a file, GET's Content-Type and PROPFIND's getcontenttype, comes
  from its name's extension alone, and is application/octet-stream when the system's
  MIME types (shared-mime-info or /etc/mime.types) and Go's do not know it: weed no
  longer reads the first 512 bytes of a file to guess it.

### New

- weed utils password asks for the password, twice, on a terminal, and reads it from
  stdin otherwise, rather than taking it on the command line, where ps shows it (it is
  still taken there, with a warning). It sets the password in the file of
  basic.htpasswd of /etc/weed/weed.toml, of -config, or -file, rather than ./.htpasswd,
  and replaces a user's entry rather than adding another; -delete removes a user. It
  replaces the file at once, keeping its owner, group and mode, and makes a new one of
  the group weed, 0640. weed utils token generate writes basic.app_tokens's file
  alike.
- weed check, run by root, checks again as the account that weed runs as (User= of
  weed.service, or -as), with the unit's capabilities, and says which file that
  account cannot read; -as root checks as root alone.
- The RPM checks the configuration with the new version as it upgrades weed, which it
  does not restart, and dnf shows whether that version would start with it. It warns
  of a unit /etc/systemd/system/weed.service, which hides the RPM's. It installs
  /etc/logrotate.d/weed, for server.log_file.
- Writes that the storage refuses for lack of space, as it is full (ENOSPC) or the
  account over its quota (EDQUOT), get 507 Insufficient Storage rather than 500 or 403:
  uploads, MKCOL, COPY and MOVE; third-party copies fail saying so. The metric
  weed_storage_full_total counts them, by reason, and weed logs one a minute.
- weed says, as it starts, that a seccomp filter refuses openat2(2) or clone3(2), and
  that systemd's RestrictSUIDSGID= or RestrictNamespaces= does, rather than failing
  later with ENOSYS ("function not implemented").
- An RPM for EL10 (AlmaLinux, Rocky Linux, RHEL 10 and later), x86_64 and aarch64, in
  each release: weed, its systemd unit, which runs it as the account weed that the
  RPM makes, with sandboxing; the sysctl settings of its socket buffers; and a
  configuration in /etc/weed that serves /srv/weed locally, to the users of an empty
  .htpasswd. It neither starts weed nor restarts it on upgrade.
- weed's processes are named weed, its starter of workers too, rather than exe, the
  name that the kernel gave weed once it executed itself again confined: ps -C weed
  and pgrep -x weed find them.
- seccomp: weed opens Unix, netlink, TCP and UDP sockets alone, and its workers Unix
  sockets alone (as weed with tpc.enabled), and neither has io_uring.
- server.require_mount refuses to start while the exported directory is on the file
  system of /.
- weed serves on the sockets that systemd passes (socket activation), and the guide's
  systemd unit, the RPM's, runs it as the account weed, sandboxed, and restarts it
  with a backoff that never gives up.
- /status's storage_unmounted and the metric weed_storage_unmounted.
- Releases, with this changelog, and the version that the guide is for in its header.
- weed answers PROPFIND, GET and HEAD itself, rather than golang.org/x/net/webdav:
  PROPFIND from the metadata of a stat and a listing (getdents64, then statx), without
  opening any file, nor allocating for each entry. A worker spends about 0.3 ms of CPU
  on a Depth 1 PROPFIND of 100 files, from 3.2 ms, and its listing halves that again.
  On a laptop of 12 cores, weed answers 25000 of them a second, and 5000 of a
  directory of 1000 files.
- PROPFIND's include, with allprop, which x/net/webdav ignored.
- unix_users.max_storage_calls (default 256) bounds the calls to the storage in
  progress at once in each worker, and so its threads: the requests beyond wait for
  one to end without a thread, and stop waiting when their client goes.
- The guide's Performance page: what limits each kind of request, which settings of
  weed, systemd and the kernel to change, and how to measure a server. The guide's
  systemd unit sets TasksMax=infinity: systemd's default, 15% of kernel.threads-max,
  is fewer than the threads that weed's workers hold when the storage stops
  answering, on a machine of less than about 64 GB of memory.
- weed limits finds what weed can serve on its machine, as its configuration sets it.
  It runs a weed of its own on 127.0.0.1, with credentials it makes, measures the
  storage, and puts that weed under a load that grows until weed or the machine
  gives. It then reads what the kernel and weed's cgroups dropped, and checks the
  settings of systemd, journald and the kernel. It writes a summary and the files of
  the settings it suggests: a weed.toml with each change under a comment that says
  why, a file of /etc/sysctl.d, one of /etc/modules-load.d, and a drop-in of weed's
  unit. It changes nothing on the machine. make find-limits runs it.

### Fixed

- Built with Go 1.26.0 (as go.mod allows), weed copied a directory (COPY of a
  collection) without what it holds, and answered 201: the os package of that Go
  looked up each entry of a directory by a path that is not the directory's in the
  file system. weed looks each up in the directory itself, as with any Go. The
  releases, built with the latest Go, were not affected.
- weed started with a password or app tokens file that it could not read, which left
  nobody able to log in, with a warning: it does not start, saying which file. A
  reload that cannot read one still keeps the entries it has.
- weed running as an account of its own could not stop its workers, which ran as
  other accounts: a ban left the user's workers serving the requests in progress,
  and a worker that did not stop when asked ran on. The starter of workers kills
  them, with CAP_KILL, and weed logs a kill that fails.
- Workers could open MPTCP, SCTP and other sockets that the rules of TCP of Landlock
  do not cover, and bind and connect with them where the rules refuse it.
- Symbolic links led outside the exported directory: a user who can make links in it
  could have weed read and write whatever their account can. And a link in a
  directory took a macaroon or token for that directory to wherever it points.
- A file could not be read through a directory that the account may search but not
  read (such as one of mode 711), nor uploaded to a directory that it may write and
  search but not read: weed now asks of directories what the kernel does.
- GET or HEAD of a FIFO in the exported directory, a COPY or third-party push of one,
  and a PROPFIND of Depth 1 of its directory, waited for a writer to open it, forever.
  A FIFO gets 405 to GET, as directories do, and 403 to COPY.
- A worker serving thousands of requests at once made a thread for each, which Go
  never gives back, and died, its requests with 502, when its cgroup's pids.max
  refused one more: Podman's default of 2048, for one, at some 2000 clients listing
  directories at once. Its threads are now bounded by unix_users.max_storage_calls:
  serving 8192 clients, a worker had 8559 threads, and now has 285.
- An upload whose collection was removed while it was written (a DELETE or MOVE of
  the collection) got 500, and weed logged an error, "cannot store an upload": it
  gets 409, as one into a collection that does not exist does, and weed logs a
  warning.

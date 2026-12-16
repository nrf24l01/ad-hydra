# Hydra operator guide

Hydra is the operations console for your Attack/Defense CTF team. It watches your
own services on the wire, helps you find stolen flags, and lets you block or
deflect attacks — all from a web page. You never need to know how it works
inside: simple screens, plain messages, and a short error code on every failure.

---

## 1. What Hydra does for you

- **Watches your services.** You tell it which ports and interfaces to watch; it
  captures the traffic in place and shows it as live streams.
- **Finds flags.** Anything matching your flag regex is highlighted, in streams
  and in Farm output, and queued for submission.
- **Blocks attacks.** You write a rule — a regex or a Python program — and Hydra
  drops matching traffic (in the modes that support it).
- **Runs your exploits.** The Exploit farm runs uploaded or pasted exploits
  against every team on a schedule and collects the flags they find.
- **Sends flags.** Queued flags go to your competition checker through a built-in
  ForcAD adapter or your own Python script.

---

## 2. Install and first sign-in

Hydra runs on an x86_64 Linux VM with systemd. Install as root:

```bash
wget -O install-hydra.sh https://raw.githubusercontent.com/nrf24l01/ad-hydra/main/scripts/install-hydra.sh
sudo bash install-hydra.sh --archive ./hydra-linux-x86_64-musl.tar.gz
```

(You can instead let the installer download a verified build itself:
`sudo bash install-hydra.sh --source github`.)

On first install, read the generated administrator credentials on the VM:

```bash
sudo cat /root/hydra-install-credentials.json
```

If you ever need another account (for example after losing the password), create
one on the VM — it asks for the password interactively:

```bash
sudo runuser -u hydra-core -- /usr/local/bin/hydra-core --database /var/lib/hydra-core/hydra.sqlite3 --key /var/lib/hydra-core/jwt.pem create user alice
```

The console is served only on the VM's loopback address, so open an SSH tunnel
from your workstation (`user@your-vm` is your SSH login):

```bash
ssh -N -L 8080:127.0.0.1:8080 user@your-vm
```

Then open **https://localhost:8080**. A fresh install uses a self-signed
localhost certificate; accept the browser warning. Sign in with the username
and password from the credentials file. Additional accounts are created from
the **Users / audit** page — all active accounts have identical full privileges.

The top of every page shows a status line such as
`Guard connected · watching N live streams · changes applied X/Y`. If it says
`Guard not connected`, see Troubleshooting below.

---

## 3. Quick start

The navigation bar has eight pages: **Services · Filters · Traffic · Mirroring ·
Farm · Flags · Users / audit · Settings**. A typical first round looks like this:

1. **Add a service (Services).** Choose the interface and local IPv4 address,
   enter the port and select the traffic type. Click **Add service** and
   wait for **Ready**. Hydra generates a name and starts observing traffic
   with history enabled. Use **Edit** for advanced settings.
2. **Watch traffic (Traffic).** Streams appear on the **Traffic** page as soon
   as traffic flows. Select a stream on the left to read the conversation.
   Streams whose text matches the flag regex are marked **Contains flag** and
   the matching text is highlighted inside.
3. **Test a filter.** Open a closed conversation and click **Create filter
   from stream**. Enter a **Pattern** and check the preview. On a new service,
   **Save filter** records matches without blocking traffic. Use **Test** on
   the saved filter to check another stream.
4. **Set the flag regex (Settings).** On the **Settings** page set the
   **Flag regex** (default `[A-Z0-9]{31}=`). This one regex is used
   everywhere: highlights in Traffic, flag extraction from Farm output and
   pasted text, and the queue.
5. **Run exploits (Farm).** On the **Farm** page (titled **Exploit farm**):
   first add every competition **Service** (name + port) and **Team** (name +
   numeric IP address), then **Add exploit** — upload a file or paste code —
   and click **Test run**. Flags found in the run output are matched by the
   flag regex and queued automatically. Set **Run automatically every N
   seconds** to have an exploit run on its own.
6. **Send flags (Flags).** On the **Flags** page configure the **Automatic
   flag submitter**: the built-in **ForcAD** adapter (server IP, port, team
   token) or a **Custom Python script**. Tick **Enable automatic submission**
   and queued flags are sent as they arrive.
7. **Check Settings.** The Settings page also holds **Space for saved traffic
   (MiB)**, the compression level, the checker adapter and **Exploit
   execution** (needed before Farm runs work — see Troubleshooting).

---

## 4. Pages in depth

### Services

Where you tell Hydra which traffic to watch. The table shows each service with
its **Name**, **Color**, **Transport**, **Guard scope** and **Decoder**, and a
status line under the name: **Ready**, **Off**, **Starting…** or an error.
Above the table you see the configuration revision and whether it is
**Applied to Guard**, **Waiting for Guard** or **Apply failed**.

The **Edit service** form fields:

| Field | Meaning |
| --- | --- |
| **Name** | A label for the service (up to 256 bytes). |
| **Transport** | TCP or UDP. |
| **Observation interfaces** | Up to 8 existing Linux interfaces, e.g. `lab0, eth1`. No wildcards, no whole-machine attachment. |
| **Local service addresses** | The concrete addresses the service listens on. No `0.0.0.0`. |
| **Service ports** | Up to 32 ports, 1–65535. |
| **Blocking strictness** | Observe / Inline / Shadow / Fast / Strict response — see §6. |
| **When Guard cannot inspect the service** | **Allow** — the service stays reachable; **Deny** — the service is refused without inspection. |
| **Decoder** | How the captured bytes are shown — see §7. |
| **Framing fields** | Extra parameters for the three framed decoders — see §7. |
| **Traffic handling** | **Capture in place** or **Relay to another host** — see §5. |
| **Enable Guard observation** | Turns watching on or off for this service. |
| **Retain completed stream history** | Keeps compressed history so finished streams remain inspectable. |

When you click **Save service**, the configuration is saved as a new numbered
change ("revision"). Pending service and filter changes are applied to the
watcher together; the status line shows the change number Guard is running.
If the watcher rejected a change, a red banner shows the reason and an
enabled service shows a **Retry snapshot** button to try again.

### Traffic

Select a TCP stream or UDP conversation on the left. Closed streams open at
the first retained message; live streams follow new messages. HTTP cards can
show the method and path, without the query string. Read the exchange on
the right: **red** is sent by the client, **blue** is received from the
server, and **amber** marks flags. Use the direction selector to isolate
one side. Switch between decoded messages, the terminal transcript and
the retained bytes (hex, UTF-8 or ASCII). A preview can be shorter than
the saved bytes; check the capture status if part of the exchange is missing.
If Guard no longer has the body, **Show bytes** can use the original bytes
saved with the message. **From retained history** means the saved bytes
cover the entire recorded prefix. It does not mean the capture was complete.

- **Pause live** freezes the display while capture continues. You can still
  page through older streams and messages or run a search. **Resume live**
  returns the list to the newest streams. In a conversation, use **First**,
  **Older**, **Newer** and **Latest** to move through retained messages.
  With a stream card focused, Ctrl+↑/↓ moves between cards, Ctrl+Home/End
  jumps to the first/last visible card, and Enter opens it.
- **Search all traffic** searches retained records, including streams outside
  the current list. Choose case-insensitive text, a case-sensitive regex or
  hex byte pairs such as `48 54 54 50`. Choose a service to narrow the
  results to its traffic. **Find in stream** limits the search
  to the open conversation. Each record is searched separately.
- Select a message result to see it with surrounding exchanges. The results
  stay beside the conversation. **Continue search** or **More results**
  checks the next range, even if the current range has no hits. **Previous**
  revisits the preceding range.
- Use **More filters** for source or destination IP, UTC time range, parsed
  field, rule, transport, direction, flag finding or packet size. Both size
  bounds apply to one packet's payload. **Clear filters** resets these fields.
- **Copy link** shares the selected stream with another signed-in operator.
  The link works while the stream is retained. **Expand traffic** fills the
  screen. Select up to 50 streams using the checkboxes to **Create filter
  from N streams**.
- **Generate exploit** writes a Python script from the selected stream.
  The script repeats the attacker's requests against whichever team you run
  it on, and prints any flag it finds. See [Generating an exploit from a
  stream](#generating-an-exploit-from-a-stream).

Farm page
: titled **Exploit farm**. Work top to bottom:

- **Services** — the destination port for each competition service
  (name + **Port**, TCP).
- **Teams** — the authorized numeric IP address of each team
  (field: **Numeric IP address**, e.g. `10.60.1.2`).
- **Add exploit** — **Name**, **Service**, **Runtime** (**Python**,
  **Binary (ELF)** or **Bash**), optional **Python dependencies**, optional
  team selection (leave all unchecked for all enabled teams), the source as
  **Upload file** or **Paste code** (maximum 2 MiB), and
  **Execution settings** (mode **Per target** or **Batch**, **Timeout
  (seconds)**). Entrypoints receive `HOST` and `PORT` as the first two
  arguments (also as `TARGET_HOST`/`TARGET_PORT`); batch mode receives
  `TARGETS_JSON`. Print results to stdout and diagnostics to stderr.
  **Run automatically every N seconds** (10–86400) makes it run on its own;
  empty means manual only.
- **Exploits** table — **Edit**, **Enable/Disable**, **Versions**, a
  per-exploit team selector, **Test run** (a normal run started by hand,
  recorded like any other), **Delete**.
- **Run history** — every run with team, exploit, flags found (new and
  duplicate), state and **Open output** (the run detail with logs). Runs can
  be **Cancel**led while running and retried afterwards. **Apply log
  retention policy** removes completed runs older than 7 days; logs are
  bounded (max 1,000 completed runs, 64 MiB compressed).

Every flag the farm finds in run output is matched against the shared flag
regex and queued on the Flags page automatically.

### Flags

Every flag Hydra finds — from Farm runs, captured traffic or pasted text — is
queued here. Sections:

- **Automatic flag submitter** — shows whether submission is
  **ON — queued flags are sent as they arrive** or **OFF — flags queue up and
  nothing is sent until you enable it**. **Submission adapter**: **ForcAD**
  (server IP, port, team token; batches of at most 100 flags) or
  **Custom Python script** (paste or upload code, optional dependencies,
  **Flags per Python call** up to 240; exit 0 accepts a whole batch, failures
  retry up to 10 attempts). **Script timeout (seconds)** 1–120. The
  **Flag regex (shared by all of Hydra)** is shown read-only — change it on
  Settings. **Run saved submitter now** sends up to the given number of
  queued flags by hand, even while automatic submission is off.
- **Paste captured flags** — paste up to 64 KiB of text; **Parse and queue
  flags** reports matches, new flags, queued and duplicates.
- **Flags** — the retained flag records with search, filters by service and
  state, sorting (Time found, Service, Target, Sending state, Source, Flag
  text) and paging. Each record shows its source (**Captured in traffic**,
  **From a Farm run**, **Pasted by you**), its sending state and attempts,
  and per-record actions to submit it now or triage it
  (**Own service exposed**, **Dismissed**, **Marked captured**).
- **Submissions** — past submission batches with checker outcome.

### Filters

One entry per rule. Each rule belongs to a service (and can also apply to
others with **Also apply to**), has a **Mode** — **Shadow (observe only)** or
**Enforce** — and a **Priority**. The editor has two tabs:

- **Regex** — the simple form is one **Pattern** plus a **Direction**; the
  **Advanced expression** editor builds AND/OR groups of conditions with per-
  condition directions. Actions include **Alert**, **Log**, **Allow**,
  **Tag**, and **Drop packet** when all selected services are Inline.
  Rules can **Expire** (optional date/time).
- **Python** — a program (up to 64 KiB) that receives one packet of bytes and
  returns `DROP` (matches the rule) or `ACCEPT` (continue). On match:
  **Drop packet (INLINE)** or **Alert**. Python requires an Inline service
  for Enforce mode; otherwise use Shadow. Choose **Add filter → Python**,
  select the service and edit the starter program. For example:

  ```python
  from hydra_filters import ACCEPT, DROP, RawPacket

  def raw_filter(packet: RawPacket):
      return DROP if packet.is_input and b"test-marker" in packet.data else ACCEPT
  ```

  Save, then check that the revision is applied. Promoting a saved filter
  to Enforce keeps its Python program, direction and error policy. Guard
  starts isolated Python workers before applying the first enabled rule.
  `checker_start` means the worker could not get ready; check the configured
  program directory, Python and bubblewrap on the Guard host.

When you create a filter from Traffic, the editor previews the draft beside
the selected streams. A text search is copied as a literal pattern. For a
saved filter, choose **Test**, select a recent stream and click **Run test**.
Both checks read stored messages without replaying requests, changing rules
or incrementing hit counts. Wait for open streams to close. A partial result
only covers the inspected bytes; missing history cannot prove a non-match.
Python, rate counters and rolling windows require live data.

### Traffic handling details

See §5. The relay state per service is shown on the Services page
("Relay — service …: Running/Failed").

### Generating an exploit from a stream

Select a stream that shows a working attack on your own service and click
**Generate exploit**. Hydra reads the stream's requests and writes a Python
script that repeats them. Copy or download the script, read it, then add it
to Farm or run it yourself with `python3 exploit.py <host> <port>`.

What the script does differently from the attacker:

- It takes the target from its arguments. The attacker's and your service's
  addresses never appear in the script.
- Account names, passwords and email addresses in the requests are replaced
  with new values each run, so the script registers its own account. A name
  used in several requests is one value in all of them.
- A cookie or header value that the service issued earlier in the stream is
  read from the service's own answer at run time, not replayed. The script
  logs in as itself and uses the session it is given.
- Headers that identify the tool (`User-Agent`, `X-Forwarded-For` and
  similar) are dropped and replaced with a browser's headers.
- Every response is searched for your flag pattern. Matches are printed one
  per line, which is what Farm and the Flag Vault read.

What it does not do:

- **Only HTTP.** A stream that is not HTTP has nothing to generate and the
  button explains so.
- **Repeats requests, it does not invent them.** If the attack lay in a
  crafted value the script leaves alone (a payload, an offset), read the
  script and add it yourself.
- **No loops.** A stream with a hundred similar requests becomes a hundred
  requests in the script.
- **A captured address inside a request body is left as it is.** Only headers
  are cleaned.

The script needs the `requests` library. In Farm, add `requests` to the
exploit's Python dependencies.

A flag pattern must be configured in Settings; without one the script could
not recognise a flag, and the button says so.

### Mirroring

Diagnostic copies of selected service traffic to an approved collector or a
managed archive. This is **not** forwarding, not flag substitution and not a
filter. It is off by default and never changes the original service response.

- **Destinations** — an approved collector identity or a managed archive
  identifier; credentials stay as opaque references.
- **Policies** — which services, directions and ports to copy, at which
  capture level (metadata only, preview or full payload) and to which
  destination. A policy that would copy raw payload content stays
  **Pending raw approval** until you explicitly click **Approve raw**;
  **Revoke approval** returns it to pending and stops it.
- **Apply history** — what the data plane actually applied or rejected.

### Users / audit

All active accounts have identical full privileges. Create accounts in the form at the top of the
page, **Edit account** (username, active
yes/no) and **Reset password** (at least 12 characters; a password change
revokes every session of that account). **Your sessions** lists your current
sign-ins. **Load audit** shows the history of every performed action with
time, actor, action, target and outcome.

### Settings

- **Traffic history** — **Space for saved traffic (MiB)** (default 1024,
  allowed 64–65536) and **Zstandard compression level (1–19)** (default 1).
  Both apply live when saved. Saved traffic is compressed; the space limit is
  the only retention limit, and flagged streams keep their first and last
  512 KiB until everything else is gone.
- **Flag regex** — the one regex used everywhere (default ForcAD format,
  31 uppercase letters or digits followed by `=`). Clear the field to disable
  flag matching entirely.
- **Automatically submit captured flags** — sends flags found in traffic to
  the submitter queue without manual pasting.
- **Checker adapter** — the competition checker Hydra itself queries: protocol
  **HTTP**, **HTTPS**, **TCP** or **Custom TCP** (request template with
  `{items}`, accepted response prefix, batch size), its address, and an
  optional credential (leave untouched to preserve the saved one).
- **Exploit execution** — **Run exploits as host child processes** enables
  Farm runs on the server (see Troubleshooting). When enabled you set the
  **uv executable**, the **Python launcher** (uv or system python), the
  system python path and the **Host working directory**. Uploaded code runs
  with the console's host permissions — use trusted competition code only.
- **Running configuration** — a read-only table of the effective values.
  **Export service and filter configuration** downloads the configuration as
  a JSON file. Some changes take effect after the console service restarts;
  the page says so explicitly when it does.

---

## 5. Traffic handling: capture in place vs relay

Both choices live in the service form under **How to handle it** →

**Traffic handling**.

**Capture in place** (default). The service keeps its port; Hydra reads the
traffic on the wire as it passes and stores what you see on Traffic. Nothing
about the service changes.

**Relay to another host**. Traffic arriving for the service port is redirected
through a firewall rule to a Hydra relay listener on this machine and forwarded
from there to a destination you name — so your real service keeps listening on
its port exactly as it is. You enter the **Destination host** and
**Destination port**, and optionally flag substitution:

| **Replace flags with fakes** | What the destination receives |
| --- | --- |
| **Off** | Traffic forwarded unchanged. |
| **In responses only** | Matches of the flag pattern in the service's replies are replaced with same-length fake values. |
| **In both directions** | Flag matches in both directions are replaced. |

This lets you hand a copy of the game traffic to another machine (for example
a honeypot or analysis host) without leaking real flag values to it. Relay is
limited to your own service traffic and a destination you entered yourself;
the form states it plainly: "Relay works through a firewall rule: Guard
redirects traffic arriving for the service port to its own relay listener, so
the service can keep listening on its port as it is."

---

## 6. Blocking: Observe vs Inline

**Blocking strictness** on the service form decides what Hydra may do:

- **Observe (report only)** — captures and reports traffic. Nothing is ever
  blocked.
- **Shadow (hypothetical verdicts, no blocking)** — filters run and matches
  are recorded, so you can test a rule before it can drop anything.
- **Inline (packet enforcement)** — matching packets are dropped
  before they are delivered. This is the only mode in which **Enforce**
  filters and **Drop packet** actions really block.
- **Fast (supported packet/network enforcement)** — packet-level enforcement
  for supported predicates only.
- **Strict response (held-response suppression)** — **not available.** Its
  acceptance gates have not passed, so the option is shown disabled and
  cannot be saved.

Plain limits of Inline blocking: it decides **per packet**. A packet that
carries the matching bytes is dropped before delivery, but bytes already
delivered are never recalled, and a rule that only makes sense once a whole
message is assembled cannot stop the first packet of that message. Choose the
**Inspection scope** (one queued packet, whole UDP datagram, or a
reconstructed stream window), the **Inspection direction**, and what happens
**On incomplete capture** and **On inspection error** — **Allow (fail open)**
keeps traffic flowing, **Deny (fail closed)** drops it.

For an exact byte match, use **Regex → Advanced expression → Raw bytes
(hex) → contains bytes**. For example, `41 00 ff` matches those three
bytes anywhere in one packet. For a regex, enter a pattern such as
`deny[0-9]{3}`. Select **Drop packet**, **Enforce** and **Packet payload**.

With one IPv4 Inline service, Guard can check the first enabled rule for
incoming packets in eBPF. It must be a non-expiring drop rule for a single
byte pattern or a regex that reduces to 1–32 fixed byte positions. Examples
include `deny[0-9]{3}` and `[A-Z0-9]{31}=`. The whole match must fit in the
first 256 payload bytes. **Services → eBPF drops** counts both kinds of
matches in `kernel_literal_drops`, separately from **Queue drops**.

Later matches, variable lengths like `deny[0-9]+`, anchors, and other
unsupported expressions are checked automatically in the Inline queue.
Packets that reach the queue still use the full rules, including Python. The queue
requests up to 65,535 bytes by default. An explicit smaller copy range
still applies the configured incomplete-capture policy.

The rolling TCP inspection window (4,096 bytes by default) is for analysis.
Traffic shows original bytes once, even when a window spans several
packets. A window match can be reported on the packet that completes it.

---

## 7. Decoders: when to pick which

The **Decoder** dropdown offers exactly six choices:

| Decoder | Use it when | Parameters |
| --- | --- | --- |
| **Raw bytes — no decoding** | Binary or unknown protocols; you read hex and byte summaries. | — |
| **UTF-8 text** | Plain text protocols; gives the terminal-style stream view. | — |
| **HTTP/1.x · TCP only** | Web services; shows requests, responses and headers. | — |
| **Delimiter-framed · TCP only** | Messages separated by a fixed separator, e.g. line protocols. | **Delimiter** (escape sequences like `\n`, `\r`, `\t`, `\0`, `\\`, `\xHH`, or short literal text; 1–64 bytes), **Max frame length (bytes)**. |
| **Fixed-size frames · TCP only** | Protocols that send fixed-size records. | **Frame size (bytes)**, **Max frame length (bytes)**. |
| **Length-prefixed frames · TCP only** | Messages that start with a length field. | **Length field offset (bytes)**, **Length field width** (1, 2, 4 or 8 bytes), **Byte order** (little- or big-endian), **Length includes its own header**, **Max frame length (bytes)**. |

The three framed decoders follow the stream of bytes on **TCP only**; switch
the transport to UDP and they are rejected. Max frame length is always
1–8192 bytes; a frame never buffers beyond it.

---

## 8. Limits you should know

- **Whole packets are saved** — there is no packet-size cutoff on what is
  captured.
- **The only limit on saved traffic is its total size**: **Space for saved
  traffic (MiB)** in Settings, default **1024 MiB** (allowed 64–65536). When
  the limit is reached the **oldest traffic is deleted first**; a flagged
  stream keeps its **first and last 512 KiB** until everything else is gone.
  If part of a flagged stream was evicted, the stream view says so explicitly
  ("Middle evicted by quota") instead of joining the two ends silently.
- **One watched service per network interface.** Guard cannot watch two
  services on the same interface; the save is rejected with the
  `unsupported_scope` error below.
- **The flag regex is one shared setting.** What is highlighted as a flag in
  Streams, what the Farm extracts from run output and what the paste box
  queues all come from **Flag regex** in Settings.
- **Starting the watcher takes about 15 seconds** on a typical server (kernel
  attachment), so a freshly saved service may show no streams for a moment.

---

## 9. Error messages

Every failure shows one short sentence plus a code in parentheses, and often a
request reference you can quote when asking for help.

| Code | What you see | What to do |
| --- | --- | --- |
| `invalid_request` | The server's field-specific detail. | Fix the named field and try again. |
| `conflict` | Someone changed this item in the meantime. Reload the page and try again. | Reload, re-apply your change. |
| `revision_conflict` | This item changed since you opened it; reload and try again. | Reload and re-apply. |
| `not_found` | This item no longer exists. Reload the page. | Reload; the item was deleted. |
| `quota_exhausted` | A storage or count limit was reached. Remove old items first. | Delete old items or raise the limit in Settings. |
| `rate_limited` | Too many requests at once. Wait a moment and try again. | Wait and retry. |
| `unavailable` | Hydra is temporarily unavailable. Try again shortly. | Retry; check the service status if it persists. |
| `request_failed` | Hydra reported a problem it could not describe. Try again or reload the page. | Retry; note the reference ID. |
| `unsupported_scope` | Guard watches one service per interface; remove the other service on this interface or use a different port. | Split services across interfaces or ports. |
| `synchronous_enforcement` / `capability_unsupported` / `unsupported_capability` | This action needs Inline blocking; change the service's blocking strictness to Inline. | Set **Blocking strictness** to **Inline**. |
| `farm_request_failed` | The farm request could not be completed. Check the entry and try again. | Check the farm entry and retry. |
| `flags_request_failed` | The flag operation could not be completed. Try again. | Retry. |
| `authentication_failed` | Sign-in failed. Check the user name and password. | Check credentials. |
| `authentication_unavailable` | Sign-in is temporarily unavailable. Try again shortly. | Retry. |
| `login_rate_limited` | Too many failed sign-in attempts. Wait a moment and try again. | Wait and retry. |
| `user_update_failed` | The account change was not saved. Check the fields and try again. | Fix the fields and retry. |
| `python_program_invalid` | The Python filter program was rejected. Check it for errors and try again. | Fix the program. |
| `invalid_relay` | The relay destination settings are not valid. Check host and port. | Fix the relay destination. |
| `relay_unavailable` | The relay listener is not running right now. | Check the relay state on Services and retry. |
| `relay_bind_failed` | Guard could not open the relay listener port on this host. | Choose a free port / check the host. |
| `relay_resolve_failed` | Guard could not resolve the relay destination address. | Check the destination host name. |
| `relay_too_many_listeners` | Too many relay listeners are configured for this Guard. | Remove some relay services. |
| `relay_accept_failed` | Guard could not accept a connection on the relay listener. | Retry; check the host. |
| `relay_recv_failed` | Relay data transfer failed; the connection was closed. | Retry; check the destination. |
| `relay_upstream_bind_failed` | Guard could not open the outgoing relay connection. | Check host networking. |
| `relay_upstream_connect_failed` | Guard could not reach the relay destination. | Check the destination host and port. |
| `relay_upstream_send_failed` | Relay forwarding failed while writing to the destination. | Check the destination. |

---

## 10. Troubleshooting

**"Guard not connected" / "Guard is installed but not connected".**
The top-bar status line says the watcher is not there. On the VM check the two
services and their logs:

```bash
sudo systemctl status hydra-core hydra-guard
sudo journalctl -u hydra-core -u hydra-guard -f
```

If Guard was never started, `systemctl start hydra-guard` (the installer
enables both). While Guard is not connected nothing is observed and services
stay **Waiting for Guard**.

**Apply failed / red banner on Services or Filters.**
Guard rejected the change; the banner shows the reason and code (see §9).
Fix the cause — for example the one-service-per-interface rule — and click
**Retry snapshot** on the affected enabled service. Pending service and
filter changes always apply together as one numbered change.

**"Waiting for Guard".**
Your saved change number is higher than the number Guard is running. This is
normal for up to ~15 s after a save (watcher startup) or while a previous
apply failed. If it stays, see "Apply failed".

**Relay failed.**
The Services page shows `Relay — service …: Failed: <reason> (code)`. The
relay codes are in the table above; the common causes are a listener port that
cannot be opened, an unresolvable destination, or an unreachable destination.

**No traffic in Streams.**
Check in order: the service is **Enabled** and shows **Applied to Guard** (not
*Waiting for Guard*); Guard is connected; interfaces/addresses/ports actually
match where the service listens; the watched service is on an interface named
in **Observation interfaces**; allow ~15 s after saving. A red banner above
the stream list means capture itself halted — read it and the
`systemctl`/`journalctl` output above.

**Farm run fails: "host runtime not configured".**
Exploit execution is off on the server. Enable it in **Settings → Exploit
execution** by ticking **Run exploits as host child processes** (the fields
are pre-filled with the standard paths; a `uv` installation must exist, the
installer provides it). On a hand-installed server the same setting lives in
the operations configuration file; see `deploy/README.md`. Farm runs need this
before any exploit can start. The **Settings** page shows the current state as
**Exploit host execution configured: Yes/No**; if a run still reports it as not
configured right after saving, restart the Core service on the VM
(`systemctl restart hydra-core`) and try the run again.

**A stream link no longer opens.**
Links open an exact stream; if that stream has expired or was evicted by the
storage limit, you get "The linked stream is unavailable, expired or unknown."
Nothing else opens in its place. Raise **Space for saved traffic (MiB)** or
keep links shorter-lived.

---

## 11. Keeping it running

**Updates.** For a standard installation, rerun the installer with the new
verified build archive. It preserves existing users, settings, certificates
and service units, backs up the current database and files under
`/var/backups/hydra/`, checks both services and the console afterwards, and
restores the previous installation if a check fails. A host that still runs
the removed proxy component is cleaned up automatically.

**Where data lives.** Only three places to remember:

- Console state (accounts, configuration, flags, traffic index, signing key):
  `/var/lib/hydra-core/`
- Watcher state (last applied configuration, capture spool):
  `/var/lib/hydra-guard/`
- Configuration files: `/etc/hydra/guard.toml` and
  `/etc/hydra/core-settings/operations.json`.

**Backups.** Stop the console service first, then archive the whole
`/var/lib/hydra-core/` directory with ownership and permissions intact
(archive `/var/lib/hydra-guard/` separately). The signing key and flag
database are secrets. Restore matching state and key files together, and never
replace Guard state while Guard is running.

**Health checks.** From the VM:

```bash
sudo systemctl status hydra-core hydra-guard
sudo journalctl -u hydra-core -u hydra-guard -f
```

The console also exposes its API documentation at `/docs/` and the machine-
readable contract at `/openapi.yaml` for scripted use.

---

## Not available yet

- **Strict response** blocking mode — shown in the strictness list but
  disabled; it cannot be saved until its acceptance gates pass.
- **Sandboxed exploit execution** — the only execution mode is host child
  processes; there is no sandbox mode to configure. (Files a run writes in
  its working directory are removed when it finishes; only in host execution
  mode does the run's home directory persist.)
- **Mirroring diagnostic counters** — mirroring shows policies, destinations
  and apply results, but does not publish live copy counters.
- **Global traffic totals** — the Traffic page counts the streams currently
  loaded in your window, not retained or global totals.

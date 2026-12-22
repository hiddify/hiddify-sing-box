# Balancer

[فارسی](balancer.fa.md) · [All Hiddify features](../../index.md)

The balancer is an outbound group that spreads connections over its members. It picks a member
for each connection, using the test results from Hiddify's [monitoring](monitoring.en.md). It is
an outbound: `"type": "balancer"` in the `outbounds` list.

## Why use it

- Spread traffic over several servers instead of loading one.
- Keep each site, or each device and site, on the same server, so logins and sessions do not
  break.
- Always use the fastest server, without the URL test group's own test schedule.

The Hiddify app uses it for its "lowest delay" and "load balance" groups.

## How it gets past filtering

It does not. It only chooses among outbounds that do. It helps when some of your servers are
blocked: members that fail their test are left out.

## How it works

The monitoring tests every outbound and reports the results to the group. For each member, the
balancer uses the delay from the last test:

- A member that failed its test, or has no test result yet, counts as dead.
- A result loaded from the cache at start, not yet tested again, gets 20,000 ms added. A fresh
  test always wins over an old one.
- The acceptable delay is the fastest member's delay (at least 100 ms) times
  `delay_acceptable_ratio`. It always stays below the timeout value, so a dead member is never
  acceptable. A member whose delay is not above the acceptable delay counts as alive.

For UDP connections, the group uses only the members that support UDP, when there are any.

When a connection through a member fails to open, that member is tested again at once. The
connection is not retried on another member.

### Which connections are closed

Every connection is tracked under the member it went through. A member that becomes faster
only takes the new connections: nothing is closed for speed, so a call or a download through
a working server goes on, also one opened right after start on the provisional first choice. The
connections of a member are closed in one case only: the member itself does not work, by the result
of a test of this run. Those of the other members stay.

A member that carries connections is therefore tested for as long as it does, also when the group
no longer chooses it, or [keep top](keep-top.en.md) put it to rest: in every cycle, and at once when
another member works and this one has no result of this run. One missed test of a member that worked
is made a second time before it counts (see [monitoring](monitoring.en.md)).

`interrupt_exist_connections` says whether the connections that came in from inbounds are
closed too in this case; connections opened inside sing-box always are.

### During a test cycle

The results of a regular test cycle arrive one by one. `lowest-delay` and `round-robin` do not
take each as it comes: while a cycle runs, they keep the members they use as long as these
answer in this run, and choose again with all the results when the cycle ends. A member in use
that fails, or that has no result of this run yet (at start, the cached or the first member),
is replaced at once by the best member known so far, until the cycle ends and the best of all is
chosen. `lowest-delay` holds only until the cycle has tested the member in use: from then on a
faster member takes the selection at once, as outside a cycle. Holding for the whole cycle kept
a member chosen while the fast one did not answer (a failed test) long after the fast one
answered again. Tests outside a cycle, such as a test the user asks for, apply at once.

The first cycle after start, and one after a network change, are not held: there is no selection
worth keeping yet, and each result is taken as it comes, after the debounce of the group events.

hiddify-core shows a `round-robin` group in the app as its fastest member, and keeps that member
until another one is faster by more than the larger of 50 ms and a tenth of its delay, or it
stops answering; during a regular cycle, until it stops answering.

### Strategies

- **`round-robin`** (default): members are sorted by delay, and connections take turns among
  the alive ones. Until the first test results arrive, all members take turns in config order.
- **`lowest-delay`**: every connection uses the member with the lowest delay. At start it uses
  the member that was fastest in the cached results, or the first member when there are none.
  It keeps that member while it answers: another member takes the selection only when it is
  faster by more than `tolerance` and by more than `tolerance_ratio` of the selected member's
  delay, whichever is larger, so the jitter between two close servers does not move the
  group. A member that failed its test is left at once for the fastest live one; when no
  member is live, the selection stays. A member that took the selection with a real ping stays
  for 30 s while it answers, whatever faster result comes in, then the best known takes it: the
  first cycle's results arrive one by one, and the selection hopped at each faster one. A ping
  cached from the previous run decides nothing and is not shown: it only orders the members
  until the real pings arrive (the first choice at start, and the order the cycle tests them
  in). A cached pick is left for a better cached one and for the first real ping that works,
  however slow; a cached ping never takes a member whose real ping answers.
- **`consistent-hashing`**: the member is chosen from the destination: its registrable domain
  (for example `example.com` for `www.example.com`) or its IP address. The same destination
  always gets the same member while that member is alive, across reconnects and restarts too. If
  it is dead, the group tries other picks from the hash (`max_retry` picks in all, the first one
  included; 3 when unset), then the first alive member in the list. If none is alive, it uses the
  hashed member anyway.
- **`sticky-sessions`**: the member is chosen from what `sticky_hash` names, the source address
  and the destination unless set. A new key gets a random member, and the group remembers it, for
  up to 1,000 keys, for `ttl`. A remembered member that is dead is replaced with another alive member, picked the
  same way as above.
- **`pool`**: a fixed number of slots (`pool`, 3 by default, at most the number of members),
  each held by a working member. A connection goes to the slot picked by a hash of what
  `sticky_hash` names, so the same app or site keeps its member.
  - A member keeps its slot while it answers, so the connections of the other slots never move.
  - A dead member is replaced in its slot by a working member outside the pool. While there is
    none, the slot is skipped: its connections spread over the working slots, the same way each
    time, and come back when the member answers again.
  - With `tolerance` unset, the slots keep the first working members in config order. With it,
    a member outside replaces a slot member only when it is faster by more than `tolerance` and
    `tolerance_ratio` of the slot member's delay, as for `lowest-delay`.
  - `sticky_hash` is a list of `process`, `domain` (the registrable domain), `source_ip`,
    `dest_ip` and `dest_port`; the pool's default is `["process", "domain"]`. `["none"]` sends
    connections round-robin over the working slots.
  - Refilling a slot does not interrupt connections.

#### Ranking by jitter

With `jitter_weight`, `lowest-delay` ranks each member by its delay plus `jitter_weight` times its
jitter: how much the round trips of one connection through it vary, as the
[monitoring](monitoring.en.md) measures it with `measure_jitter`. Tolerance, the 30 s stay and the
hold during a test cycle work on that score, so a steady member wins over a slightly faster one
whose ping swings, which is what a game or a call feels. A member without a measured jitter counts
by its delay; one that answers never scores as dead. The group gets no jitter unless the monitoring
measures it. hiddify-core uses it for its gaming (`2`) and streaming (`1`) goals.

#### Ranking by transfer time

With `transfer_weight`, `lowest-delay` ranks each member by its delay plus `transfer_weight` times
the time, in milliseconds, its last [transfer check](monitoring.en.md#transfer-check) took. Every
member moves the same sizes, so the member that moves them fastest wins over one with a lower
ping that moves them slowly (hiddify-app #2939). A member without a measured time (not among the
check's candidates, or not checked yet) counts as the slowest measured one; a member that failed
the check stays behind every other. Without a measured time in the group the weight counts for
nothing. Tolerance, the stay and the hold work on that score, so set `tolerance_ratio` to keep a
member while the times swing. Use it with the check's `concurrency: 1`, so the checks do not share
the bandwidth. hiddify-core uses it for its highest speed goal (`1`).

#### Ranking by the transfer check

When the [monitoring's transfer check](monitoring.en.md#transfer-check) is on and a member of the
group passed it, every strategy ranks a member that failed it behind every member that did not
fail (unchecked ones too), in its own order, after the jitter score: a server that answers a URL
test but does not carry an upload or a longer stream is picked only when nothing else answers.
Before a member passed, the endpoint may be what failed, and the check counts for nothing. No
option of the group: it follows the monitoring.

A `lowest-delay` group leaves the member it uses as soon as that member failed the check and the
best member did not, whatever its tolerance, `tolerance_ratio` and the 30 s stay: by the rank alone
a failed member a few milliseconds from the others stayed. The other strategies only rank by the
check: a failed member that holds a `pool` slot, or is within the acceptable delay, is still used.

A `lowest-delay` group with `tolerance_ratio` `1` or more never leaves a member that answers, since
no member is faster by all of its delay: it stays until the member fails its test or the transfer
check (hiddify-core's stable goal). A `pool` of one slot without `tolerance` is the first working member in config order, kept
until it fails (its first-alive goal).

## Configuration

```json
{
  "type": "balancer",
  "tag": "balance",
  "outbounds": ["server-a", "server-b", "server-c"],
  "strategy": "round-robin",
  "delay_acceptable_ratio": 2
}
```

| Field | Type | Default | Meaning |
|---|---|---|---|
| `outbounds` | list of strings | required | Tags of the members. |
| `strategy` | string | `"round-robin"` | `round-robin`, `lowest-delay`, `consistent-hashing`, `sticky-sessions` or `pool`. |
| `pool` | int | `3` | For `pool`: the number of slots. |
| `sticky_hash` | list of strings | pool `["process", "domain"]`, sticky-sessions `["source_ip", "domain"]` | For `pool` and `sticky-sessions`: what a connection sticks to its member by. `["none"]` turns sticking off. |
| `delay_acceptable_ratio` | number | `2` | How much slower than the fastest member a member may be and still be used. `2` means up to twice the fastest delay. Unset or `0` is `2`. |
| `max_retry` | int | `0` (3 for `consistent-hashing`) | For `consistent-hashing` and `sticky-sessions`: how many hash picks to try before going down the list. |
| `ttl` | duration | `0` (no expiry) | For `sticky-sessions`: how long a pair keeps its member. |
| `interrupt_exist_connections` | bool | `false` | When a member dies, or at the one move after start, also close the connections that came in from inbounds. Without it, only connections opened inside sing-box are closed. |
| `tolerance` | int | `50` | For `lowest-delay`: how much faster, in milliseconds, another member must be to take the selection. |
| `tolerance_ratio` | number | `0.1` | For `lowest-delay`: how much faster, as a share of the selected member's delay, another member must be to take the selection. The larger of the two tolerances applies. |
| `jitter_weight` | number | `0` | For `lowest-delay`: rank a member by its delay plus this many times its jitter; needs the monitoring's `measure_jitter`. `0` ranks by delay alone. |
| `transfer_weight` | number | `0` | For `lowest-delay`: rank a member by its delay plus this many times the time its transfer check took, in ms; needs the monitoring's `transfer_check`. `0` ranks by delay alone. |

## See also

- [Monitoring](monitoring.en.md)
- [Fallback](fallback.en.md)

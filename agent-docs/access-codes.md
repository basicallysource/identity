# Access codes

An access code unlocks one resource for whoever was given it, with no
account. It is for sharing a thing with somebody outside the services
(a folder of documents, a set of files) where an account would be too much
and a link alone too little. It is not an account password: a code proves
nothing about who somebody is, only that they were given the code, and it
never signs anybody in.

## The model

- A **resource** is something a service protects and names. Identity knows
  only its id and which service owns it; what it covers (which pages, which
  files) is the owning service's business, as a group's meaning is.
- A **resource service** is a service allowed to have resources. It is
  configured by the SHA-256 of a static secret, the way a group reader is
  (`IDENTITY_RESOURCE_SERVICES=name:sha256-hex`), and sees and changes only
  the resources it made.
- An **access code** unlocks a resource. A resource has one live code at a
  time; setting a new one revokes the old.
- A **pass** is what one browser holds: an opaque credential,
  `bspass_<id>_<secret>`, with only the secret's hash stored. It names nobody
  and records no address. The service the browser typed the code at keeps it
  in an HttpOnly cookie of its own.
- A **grant** is a pass's right to a resource, from one code, for 30 days.
  Grants add up: a browser that typed the codes of two resources holds both
  on the same pass, and an account's own rights (its groups) are untouched by
  either. Without a grant for a resource, a browser does not hold it,
  whatever else it holds.
- A **ticket** is a pass's grant for one resource, for two minutes, carrying
  an opaque item the minting service chose (the one file it is for). It is
  how a browser is sent to another service, a file host say, without the pass.
  A pass holds at most 100 live tickets.

## The API

The owning service, with its secret as the bearer:

| | |
|---|---|
| `PUT /v1/resources/{id}` | Set the code (`code`, or `code_hash` to carry a hash over). Creates the resource; revokes every other code and ends every grant at once. |
| `GET /v1/resources/{id}` | Its codes (ids and times, never a hash), `live_grants`, and the newest 200 live grants: created, expires, last used to the hour. No pass, address or person. |
| `DELETE /v1/resources/{id}` | Delete it with its codes and grants. |
| `POST /v1/resources/{id}/redeem` | A code a visitor typed, the visitor's address as `client`, and the browser's pass if it has one. A right code answers the pass (the same one, or a new one) and the grant. |
| `POST /v1/resources/{id}/grants` | Grant a pass the resource under its current code without the code, until a time at most 30 days away: for a browser the service checked another way, such as its own session from before it used access codes. It grants nothing setting the code could not. |

Anybody holding a pass or a ticket:

| | |
|---|---|
| `GET /v1/grant?resource=ID` | 200 with the grant's expiry (and a ticket's item) while the bearer holds the resource; 404 for anything else. A pass's answer never has an item. |
| `POST /v1/tickets` | With a pass: a ticket for one resource it holds, and an item. 429 past 100 live tickets for the pass. |

`api/openapi.yaml` has the shapes.

A gate, end to end: the visitor types the code into the service's own page;
the service posts it to `redeem` with the visitor's address and their pass;
on 200 it sets the pass in a cookie and shows the resource. On every later
request it reads the pass from the cookie and asks `GET /v1/grant`. To hand
the browser a file kept elsewhere, it mints a ticket for that file and
redirects the browser to the file host with the ticket; the file host asks
`GET /v1/grant` with the ticket, checks that the item is the file asked for,
and serves the file only to a yes. A file host that insists on the item gives a
pass nothing, since a pass's answer has none.

## Choices, and why

**Codes are slow hashes.** PBKDF2-HMAC-SHA256, a 16-byte salt and at least
600,000 iterations, the floor current guidance gives for PBKDF2-SHA256. The
stored form is `pbkdf2-sha256$ITERATIONS$SALT$KEY`, a common one, so a
service that already stores codes that way can carry them over as hashes and
nobody has to be given a new code. A carried-over hash must meet the same
floor. Codes are compared in constant time and never logged.

**Every refusal is the same.** An unknown resource, another service's, a
revoked code and a wrong code all hash once and answer the same 403, so
neither the answer nor its timing tells them apart.

**Attempts are counted before hashing.** Ten per client and resource, thirty
per client across resources, fifty per resource from every client, each
followed by waits doubling from a minute to an hour. A right code takes its
attempt back, so only wrong codes add up: any number of people who were given
the code never make anybody wait. A count starts again after ten minutes
without an attempt, an hour once it reached its limit. The counts are in
memory, so a restart starts them again. The client address is the one the owning
service reports: it is the service that saw the visitor. A service that
forwards a forged address only moves attempts between per-client counts; the
per-resource count still holds them. At most two codes are hashed at once.

**A grant ends with its code, at once.** Setting a new code deletes every
grant of the resource in the same transaction, and a service asks about a
pass on every request rather than caching the answer, so a rotated or revoked
code shuts every browser out on its next request.

**The browser holds a pass, kept by the service; identity holds the
grants.** A cookie only works where it is set. A cookie on a parent domain
would reach every sibling service's server, each of which could then replay
it, and a third-party cookie on identity's own host is what browsers block.
So each service keeps its own host-only cookie (`__Host-` prefix, HttpOnly,
Secure, SameSite=Lax, Path=/) holding the pass, and asks identity. A second
service never sees the pass: it gets a ticket, which is good for one resource
and, by its item, one file, for two minutes. Tickets are kept in memory; a
restart costs a download one retry.

**No personal data.** A pass is random. Grants record when they were made,
until when, and when last used to the hour, which is what an owner needs to
know how many people are reading and since when. Nothing records an address,
an account or the code itself.

## Threat model

- *Guessing a code.* Bounded by the attempt limits per client and per
  resource, and by the code's own length (six characters at least; give out
  long ones). A slow hash makes a stolen database expensive to search.
- *A stolen pass.* It gives exactly what the browser had, until the grants
  expire or the code changes. It lives only in an HttpOnly, Secure, host-only
  cookie, so page scripts and sibling hosts cannot read it.
- *A leaked ticket* (a URL in a log or a history). It is good for one item of
  one resource for at most two minutes, and dies with the grant.
- *A pass read out of a browser by its own user.* It mints tickets only for
  what the browser could already read, at most 100 live at once, and opens
  nothing at a file host that serves only a ticket's item.
- *A malicious or compromised resource service.* It can grant its own
  resources to anybody, which it could already do by setting the code, and
  nothing else: not another service's resources, not accounts or groups.
- *A forged client address.* Moves attempts between per-client counts only.
- *Denial of service by attempts.* A reached per-resource limit also holds
  back the person the code was given to until it passes; browsers that already
  hold the resource keep it.

## Not here

Codes tied to an account (an account's grants come from groups), several
live codes per resource, and a client package for it. Each is an addition
to the same tables and routes.

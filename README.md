# fileshare

[![Go Reference](https://pkg.go.dev/badge/github.com/go-fileshare/fileshare.svg)](https://pkg.go.dev/github.com/go-fileshare/fileshare)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-0A6E96?style=flat-square)](LICENSE)
[![CI](https://github.com/go-fileshare/fileshare/actions/workflows/ci.yml/badge.svg)](https://github.com/go-fileshare/fileshare/actions/workflows/ci.yml)
[![cgo](https://img.shields.io/badge/cgo-none-0079A8?style=flat-square)](https://github.com/go-fileshare/fileshare)

**Share a disk image — or a directory — over SMB, NFS, WebDAV, SFTP and S3 —
one configuration, one binary, pure Go.**

Documentation: **<https://go-fileshare.github.io/docs/>**

```sh
go install github.com/go-fileshare/fileshare@latest          # with Go 1.27.4 or later
```

**Or a binary, with no Go at all** (since v0.29.1): every release carries one
static binary per platform (Linux on amd64, arm64, riscv64, ppc64le, s390x and
loong64; macOS; Windows; FreeBSD; OpenBSD; NetBSD on amd64 since v0.29.2) on its
[release page](https://github.com/go-fileshare/fileshare/releases). Check what
you downloaded, in either of two ways:

```sh
sha256sum -c --ignore-missing SHA256SUMS                     # the file is the one published
gh attestation verify fileshare_v0.29.1_linux_amd64.tar.gz -R go-fileshare/fileshare
                                                             # and GitHub built it, from that tag
```

The archives are reproducible: `hack/release.sh` rebuilds them from a checkout
of the tag with the same Go, byte for byte.

Nothing is published that was not run first. Before the files are added to a
release, CI starts each binary on its own system: Linux amd64 and arm64, macOS,
Windows, and NetBSD, FreeBSD and OpenBSD in a virtual machine. It puts each
through the quickstart: a directory over WebDAV, a file put and read back, and
`401` for an anonymous client and for a wrong password (`hack/smoke.sh`).

```sh
fileshare --image disk.img --user alice --password-file pw   # one image, now
fileshare --config /etc/fileshare.d                          # several, with users
```

The password comes from a **file**, never a flag: an argument is visible in the
process list to every user on the machine.

```
smb    on 0.0.0.0:445  — photos and scratch
webdav on 0.0.0.0:8080 — photos and scratch
sftp   on 0.0.0.0:2222 — photos and scratch
nfs    on 0.0.0.0:2049 — scratch
       photos is not served over nfs: it is restricted to alice and bob, and
       NFSv3 on its own has no authentication: AUTH_UNIX is a claim the client
       makes about itself and the wire cannot disagree with it. A kerberos
       block lifts this: sec=krb5 carries a principal a ticket proves; so
       does identity = "certificate" on the nfs serve block: RPC-over-TLS
       with a client certificate naming the person
```

That last refusal is the one that used to be permanent. A `kerberos` block
makes NFS able to tell people apart (so does a client certificate, with
[`identity = "certificate"`](#nfs-with-identities-from-certificates)), and `photos` is then served over it like
anywhere else — to `alice` and `bob`, and to nobody else:

```hcl
kerberos {
  realm  = "EXAMPLE.ORG"
  keytab = "/etc/fileshare/krb5.keytab"
}
```

The realm is compared, not just the name before the `@`: two realms can each
have an `alice`, and only one of them is yours.

A person wants to **share an image**. Which protocol carries it is a property
of the client at the other end: macOS and Windows reach for SMB, a Linux fleet
already has NFS, a browser or a phone has HTTP. Running three servers, each
with its own configuration file and its own idea of who `alice` is, is a way to
get two of them subtly wrong.

The filesystem inside the image is worked out rather than declared —
[`go-filesystems/detect`](https://github.com/go-filesystems/detect) reads the
magic and hands back the driver that owns it: **fat32, exfat, ext4, ntfs, ufs,
iso9660, squashfs or hfsplus**.

That is every driver of the one shape — `OpenReader(io.ReaderAt, int64)`, a
filesystem at offset zero.

**apfs, btrfs, xfs and zfs cannot be recognised that way**: each opens a *disk*
image and picks a **partition**, so there is no magic at offset zero to find.
A share says which:

```hcl
share "photos" {
  image      = "/srv/disk.img"
  filesystem = "xfs"
  partition  = 2       # or leave it out: -1, the first data partition
}
```

### A partition, for any filesystem

A disk image holding FAT32, ext4 or exFAT has a partition table in front of it
as often as one holding XFS does — and detection reads offset zero, where a
partitioned image has the *table*. So the partition is chosen first, and the
driver is handed a view of it:

```hcl
share "photos" {
  image           = "/srv/disk.img"
  partition_label = "photos"          # what lsblk calls PARTLABEL
}
```

Three ways to name one, and **only one may be given** — two that disagree would
serve whichever the code tried first:

| | |
|---|---|
| `partition = 2` | counting from 1, the way partitioning tools print them |
| `partition_label = "photos"` | the GPT partition name |
| `partition_uuid = "…"` | the GPT unique GUID — Linux's `PARTUUID` |

⛔ **An index moves.** A disk repartitioned, a tool that writes entries in
another order, an image restored with one partition fewer — and `partition = 2`
names something else, silently, because a filesystem is still found there. A
label or a UUID names the partition itself, which is why fstabs stopped using
indexes years ago. The index is here for MBR images, which have neither.

A share that chose a partition is **read-only**, and says so at startup: the
driver's offsets are the partition's while the file underneath is the whole
disk, so a write would land at that offset from the start of the *image* — on
the partition table, as often as not.

⛔ **Naming a filesystem turns detection off for that share.** That is the
point — and it is the risk, so the image is opened as *that* or refused. A
FAT32 image told it is XFS does not become an XFS share; it fails to start,
saying what it was asked to open it as.

`filesystem` is accepted for the sniffable ones too, and then the two are
compared: a share that says `ext4` over a FAT32 image is refused with *the
share says ext4 and the image holds fat32*. That is how a site refuses a
misdetection rather than discovering one later. `check` marks a named driver
with an asterisk, because that row was not recognised — it was asserted.

## What a protocol can promise

The protocols do not agree about the one thing access control needs: whether
the server can tell **who** is asking.

| | |
|---|---|
| **SMB** | NTLMv2, or **Kerberos** with a [`kerberos` block](#smb-with-kerberos-no-password-no-ntlm) (a ticket in place of a password; `ntlm = false` turns NTLM off). The password never crosses the wire, and the share tells a reader they are one — in the access mask, before they try. |
| **WebDAV** | HTTP Basic, over whatever TLS the transport gives it. A share a person may not use answers 404, not 403: it is not confirmed to exist. Nor to somebody who has not authenticated: a share and a name that is none get the same challenge, and only then the same 404. |
| **SFTP** | A **public key**, or an **SSH certificate** from an authority you trust: the server never holds the secret, and with a certificate a person's access is issued and expires elsewhere. No password: a client that prompts for one is doing the thing keys exist to avoid. |
| **S3** | **SigV4**, header or presigned. The secret proves itself by computing an HMAC and never crosses the wire — so, like NTLMv2, the directory must HOLD the password rather than merely check it. A share is a bucket. |
| **OIDC** (over WebDAV) | A **bearer token** an identity provider signed. Verified by [go-authn/oidc](https://github.com/go-authn/oidc): signature, issuer, audience, expiry. No other protocol here has anywhere to put one. |
| **NFSv3** | **Nothing.** `AUTH_UNIX` is a claim — the client says "uid 501" and the wire cannot disagree. There is no encryption either. |

So **a share that names who may use it is not exported over NFS**. Not a
warning, not an option: a configuration saying "photos belongs to alice" and a
protocol handing photos to whoever connects cannot both be honoured, and
quietly widening access is the worse of the two failures. The refusal is
printed at startup and in `check`, with the reason.

⛔ **Nothing waits for ever on somebody who has not said who they are.** WebDAV
and S3 give a request 30 seconds to finish its headers — the TLS handshake
included — and close a keep-alive connection idle for two minutes; SFTP gives
the SSH handshake and its authentication 30 seconds, and lifts the deadline at
login, so a session left idle stays open. Up to v0.16.7 none of the three had
a deadline, and a client that sent half a request held its connection for
good.

**A large upload over WebDAV can go in pieces** (since v0.29.0). One PUT is
held in memory whole, up to 1 GiB, so a client that cannot stream (a browser,
the go-fileshare explorer) sends an empty PUT, then each piece with a
`Content-Range` that starts where the last one ended, then a MOVE to the real
name. A range that starts past the end is still 416: it would leave bytes
nobody sent.

**The root lists the shares, to WebDAV clients too** (since v0.29.0). A
browser at `/` gets a page of the shares it may open; a PROPFIND of `/` gets
them as collections (207), so a file manager can mount the server rather than
one share. Depth infinity is refused (403, `propfind-finite-depth`), and so is
anything that would write at the root (405). Up to v0.28 every method at `/`
got the page, with a 200 no WebDAV client could read.

## SMB with Kerberos: no password, no NTLM

The `kerberos` block that lets NFS tell people apart also lets SMB take a
ticket in place of a password. **One keytab** holds both services: the key for
`nfs/<host>@REALM` and the key for `cifs/<host>@REALM`, each protocol answering
for its own (a ticket made for `nfs/` is refused by SMB, which only reads the
`cifs/` principals of the block's realm). A keytab with no `cifs/` principal
leaves SMB exactly as it was, NTLM only, and the server says so at startup.

```hcl
kerberos {
  realm  = "EXAMPLE.ORG"
  keytab = "/etc/fileshare/krb5.keytab"   # nfs/fs.example.org and cifs/fs.example.org
}

serve "smb" {
  addr = "0.0.0.0:445"
  ntlm = false          # Kerberos only: no password is ever checked
}
```

**The keytab file itself** is checked before anything is read from it, for NFS
and SMB alike: it must be a regular file, owned by **root or by the account
fileshare runs as**, and not readable or writable by others nor writable by
its group. `root:fileshare 0640` (fileshare in that group) or
`fileshare:fileshare 0600` both work; `krb5:fileshare 0640` is refused,
because its owner could rewrite the keys or the mode. The keys in that file
are the right to be this server for every person of the realm.

The client's name and realm are taken from the **ticket**, which the KDC
sealed with the service key, never from the authenticator the client writes
(gokrb5 compares only the name, jcmturner/gokrb5#577); an authenticator that
names another client or realm is refused, as RFC 4120 3.2.3 requires.

The client's principal goes through the same `userOf` as an NFS one — another
realm's `alice` is nobody — and then must also be **somebody this configuration
knows**: a ticket proves the KDC knows the person, not that this server does,
and NTLM never let in a name it did not hold. With a `kerberos` block a person
is declared with no credential at all, `user "alice" {}`: the ticket is their
credential, as a certificate is with `trusted_user_ca_file`. The name is what
precedes the **last** `@` of the principal, so a name that holds one
(`user "alice@example.org" {}`, for the principal `alice@example.org@EXAMPLE.ORG`
an identity provider's local account gets) is matched whole. The share's `allow`
and `writers` lists then apply as they do for a password. A session ends with its
ticket, and a Windows client authenticates again by itself.

`ntlm = false` is refused at load without a `kerberos` block, and the server
refuses to start if the keytab holds no `cifs/` key for the realm: a server
nobody can log in to is not one. A `check` run says SMB can serve a person
whose directory holds no NT hash once a `kerberos` block is there.

A Windows machine that is **not in a domain** reaches it with a ticket from this
realm: `ksetup /addkdc EXAMPLE.ORG <kdc>` and `ksetup /addhosttorealmmap
fs.example.org EXAMPLE.ORG` once, a ticket-granting ticket in the logon session,
and `net use \\fs.example.org\photos` (by name: Windows falls back to NTLM for
an address). `Set-SmbClientConfiguration -BlockNTLM $true` makes a client refuse
the fallback. How the ticket is obtained without a password is the identity
provider's side, not this server's.

## SMB: signing and encryption required of every client

```hcl
serve "smb" {
  addr               = "0.0.0.0:445"
  require_signing    = true    # [MS-SMB2] 3.3.5.4: NEGOTIATE says signing is required
  require_encryption = true    # 3.3.5.5: a client that cannot encrypt is refused at SESSION_SETUP
}
```

`require_signing` makes the server the one that insists on message signing: a
request that arrives neither signed nor encrypted is refused, whether or not the
client asked for signing. `require_encryption` encrypts every session (SMB 3.0
and later): a client that cannot -- SMB 2.1,
or no cipher in common -- is refused with `STATUS_ACCESS_DENIED`, and one that can
is told to encrypt every message. Both are **per `serve "smb"` block, not per
share**, because the SMB library has signing only as a server setting.

**Defaults.** Left out, each is **true on an address that is not loopback**
(`0.0.0.0`, `:445`, a LAN address) and false on loopback; an explicit value wins
either way. Both are accepted only on the smb block. `check` prints what SMB asks
of every client, and the server says so at startup. This is the **breaking part**
of the release that introduced it: an SMB 2.1 client, or an old appliance that
cannot encrypt, no longer connects to a non-loopback address until the config
says `require_encryption = false` (and `require_signing = false` for a client
that cannot sign). Windows 8 and later, macOS and the Linux kernel client all
sign and encrypt. The server serves only SMB 2.1 and 3.x, so there is no
dialect setting to conflict with `require_encryption`: the client's dialect is
what decides, at the session.

Measured on macOS with `mount_smbfs` and `smbutil statshares -m`: required gives
`SIGNING_REQUIRED TRUE`, `SIGNING_ON TRUE`, `SMB_CURR_ENCRYPT_ALGORITHM AES-128-GCM`;
`require_encryption = false` gives `OFF`; the loopback default gives signing off
(`go test -tags macmount -run TestMacMount .`).

## The configuration

```hcl
name = "ATTIC"

user "alice" { password_file = "/etc/fileshare/alice.pw" }
user "bob"   { password_file = "/etc/fileshare/bob.pw" }

group "family" { members = ["alice", "bob"] }

share "photos" {
  image   = "/srv/photos.img"
  allow   = ["@family"]        # a group, or a person, in either list
  writers = ["alice"]          # bob gets it read-only
}

share "scratch" {
  image = "/srv/scratch.img"   # anyone who authenticates, read-write
}

tls {
  cert_file = "/etc/fileshare/tls/fullchain.pem"
  key_file  = "/etc/fileshare/tls/key.pem"
}

serve "smb"    { addr = "0.0.0.0:445" }
serve "webdav" {
  addr = "0.0.0.0:443"
  tls  = true
}
serve "sftp"   { addr = "0.0.0.0:2222" }
serve "nfs"    { addr = "0.0.0.0:2049" }
```

## SFTP: keys, or certificates

Every client already has it — `sftp` ships with OpenSSH, the Finder and GNOME
mount it, editors speak it — and it is the one protocol here whose shape does
not fit: a person logs in and lands in **one** filesystem, not a list of
shares. So the shares become the top-level directories of a tree built for
whoever just authenticated:

```
$ sftp -i ~/.ssh/id_ed25519 -P 2222 alice@attic
sftp> ls
photos  scratch
sftp> cd photos
sftp> get holiday.jpg
```

A share alice may not use is not a directory alice can see, and a share she may
only read refuses her writes **in the tree**, before a driver that would have
allowed them. A rename across two shares is refused: it would be a copy and a
delete over two images, and that is not what rename promises anywhere.

```hcl
host_key_file        = "/etc/fileshare/ssh_host_ed25519_key"
trusted_user_ca_file = "/etc/fileshare/ca.pub"   # optional

user "alice" {
  authorized_keys_file = "/etc/fileshare/alice.pub"
}

user "carol" {}   # nothing here: her certificate is her credential
```

With `trusted_user_ca_file`, a certificate signed by that authority and naming
the user among its principals is enough — so a person's access is **issued and
expires elsewhere**, and no file here is edited when somebody joins or leaves.
The signature, the validity window and the principals are checked by
`x/crypto/ssh`'s `CertChecker`; verified against OpenSSH's own client, which
also refuses the same key once its certificate is moved aside.

⛔ An `authorized_keys_file` may not lie inside a share, and a share holding one
is refused at start: whoever may write there would add a key of their own and
log in as its owner. A `/home` share and `~/.ssh/authorized_keys` files are
exactly that, so keep the keys this server reads outside every share.

### Certificates meant for this host: the domain grant

The [EuroHPC Federation Platform's SSH CA](https://integration.docs.my-eurohpc.eu/aai/ssh-ca-overview/)
(GÉANT / MyAccessID) signs certificates that every site of the federation
trusts, and says in the `ssh-domain-grant@core.aai.geant.org` extension which
hosts each one is meant for. sshd ignores the extension, and so did this
server: a certificate granted for somebody else's machines was as good here.
With `ssh_domains`, it is read -- parsed and matched by
[go-authn/sshcert](https://github.com/go-authn/sshcert), as the specification
says -- and a certificate whose grant names none of this host's names is
refused.

```hcl
trusted_user_ca_file = "/etc/fileshare/efp-ssh-ca.pub"
ssh_domains          = ["files.example.org", "sftp.example.org"]
# ssh_accept_ungranted = true   # only if a trusted CA never writes a grant
```

| key | |
|---|---|
| `ssh_domains` | this host's names, as a grant names them. A certificate is accepted if one pattern of its grant matches one of them: `*` is **one or more characters within one label**, so `*.example.org` grants `files.example.org` and not `a.files.example.org`, `files-*.example.org` does not grant `files-.example.org`, and the comparison ignores case. Host names, not patterns; at least one authority (`trusted_user_ca_file`, or the oidc block's `ssh_ca_file`) must be trusted. |
| `ssh_accept_ungranted` | let in a certificate with **no** grant. Off by default. |

| certificate | `ssh_domains` | `+ ssh_accept_ungranted` | no `ssh_domains` |
|---|---|---|---|
| granted one of `ssh_domains` | in | in | in |
| granted other hosts only, or `[]` | refused | refused | in |
| no grant | refused | in, logged | in |
| a grant that does not parse (`null`, `[1]`, not compact...) | refused | **refused** | in |

Without `ssh_domains` nothing is read and nothing changes. The grant is read on
the certificates an **authority** signed: `trusted_user_ca_file`'s, and the
provider's (`ssh_ca_file`). An OpenPubkey certificate is signed by the user's own
key, so a grant in it would be the user's word about themselves; its audience
is `opkssh_client_id`. Plain keys carry no grant and are not concerned.

Each refusal is logged with the certificate's serial and key ID and the reason:

```
sftp: alice: certificate 42 ("alice@efp") refused: its domain grant [login.example.eu] names none of this host's names [files.example.org sftp.example.org]
sftp: alice: certificate 43 ("staff") refused: it has no domain grant (ssh-domain-grant@core.aai.geant.org), and ssh_domains requires one
```

and counted, by decision, in `fileshare_sftp_domain_grant_total{result=...}`:
`granted`, `accepted_ungranted`, `refused_not_granted`, `refused_absent`,
`refused_malformed`. A client offers a certificate before it proves it holds the
key, so these count attempts, not people.

⛔ **Why fail-closed.** GÉANT's own `ssh-cert-authorize` lets a certificate with
no grant through ("might be valid for non-domain-based auth"), and reads a grant
that does not parse as no grant. On a host that trusts a second authority -- its
own CA for staff, a test CA, EFP's staging CA appended to the same file, a
go-authn/bridge client without grants -- that authority's certificates carry no
grant, and the filter filters nothing. So no grant is a refusal unless
`ssh_accept_ungranted` says otherwise, and a grant that is present and does not
parse is a refusal whatever it says: an authority that wrote one meant to
restrict the certificate. go-authn/sshcert's README walks through the
[multi-CA scenario](https://github.com/go-authn/sshcert#why-fail-closed-the-multi-ca-scenario).

**With EFP's CA.** `trusted_user_ca_file` is OpenSSH's `TrustedUserCAKeys`:
put in it the key EFP publishes at <https://sshca.my-eurohpc.eu/config>
(`{"PublicKey": "ssh-ed25519 ..."}`, the value of `PublicKey` on a line of its
own), as EFP's [trust page](https://integration.docs.my-eurohpc.eu/aai/ssh-ca-trust/)
says, and set `ssh_domains` to the names your hosting entity's grant uses. An
EFP certificate's one principal is the MyAccessID identifier
(`<id>@myaccessid.org`), so that is the user name it logs in as: a `user` block
of that name, with no credential of its own, receives it.

**With go-authn/bridge.** A bridge client with `ssh_certificates = true` and
`ssh_domain_grants = ["files.example.org"]` issues certificates in the EFP
profile, granted for this host. Trust bridge's CA either way this server
does: as `trusted_user_ca_file` (bridge serves its key, EFP's format, at
`/ssh/config`), for local accounts, or as the oidc block's `ssh_ca_file`, for
people the provider vouches for. bridge's other clients write no grant; if
their certificates must keep working here, that is what `ssh_accept_ungranted`
is for -- and it lets in **every** ungranted certificate of every trusted
authority, so prefer giving those clients a grant.

**A certificate pinned to an address is accepted from that address only.**
bridge's `ssh_source_address` writes the `source-address` critical option, and
it is enforced with `ssh_domains` as without it: a login from an address the
certificate allows is let in (when its grant also names this host), one from
any other address is refused. This holds for `trusted_user_ca_file`, for the
oidc block's `ssh_ca_file`, and for an OpenPubkey certificate pinned with
`ssh-keygen -O source-address=...`: since v0.22.1, built on
go-filesystems/sftp v0.5.1, its sshd enforces it on every certificate path
(go-filesystems/sftp#19). The tests log in from 127.0.0.1, `::1` and, on Linux,
127.0.0.2, so an address is matched as an address, IPv6 included, and not as
"loopback". Any other critical option
(`force-command`, `verify-required`, ...) is refused, since this server does not
act on it.

### People the identity provider vouches for, over SFTP

```hcl
oidc {
  issuer           = "https://login.example.org"
  audience         = "fileshare"
  ssh_ca_file      = "/etc/fileshare/bridge-ca.pub"   # go-authn/bridge's ssh_ca
  opkssh_client_id = "opkssh"                         # OpenPubkey logins
  opkssh_max_age   = "24h"                            # 12h, 24h, 48h, 1week
}
```

- **A certificate the provider's SSH CA signed** -- `authn-bridge ssh-cert` writes
  one after a login through the federation. Its principal is the person, its
  `groups@go-authn.org` extension their groups, so `oidc:groups:` rules
  apply. It is *not* `trusted_user_ca_file`, whose certificates are about
  local accounts: a local authority's certificate claiming the provider's
  groups is read as the local account it names.
- **An OpenPubkey certificate**, as `opkssh login` writes: signed by the
  user's own key, with an ID token that commits to that key. It is checked as
  `opkssh verify` checks it -- the [openpubkey](https://github.com/openpubkey/openpubkey)
  verifier (the provider's signature against its published keys, the nonce
  commitment, the client ID, the age), then the certificate's key against the
  token's -- and the SSH user name must be the token's username, because there
  is no auth_id file here to map one to the other:
  `sftp alice@univ-example.fr@files.example.org`.

⛔ **A certificate is checked at login, and revoking the person does not
revoke it.** Disabling somebody in go-authn/bridge revokes their tokens and
deletes their application passwords -- which a directory reload applies here,
closing their SMB, WebDAV and S3 sessions -- but a certificate already issued
still opens SFTP until it expires, and an SFTP session already open stays
open: these people are not in the directory, so no reload concerns them. The
window is the certificate's lifetime: bridge's `ssh_ca { validity }` (12h by
default, at most 168h, and never past the IdP session's end) and
`opkssh_max_age` here. Keep it as short as the clients' re-login allows --
`authn-bridge token` and opkssh fetch a new one without asking the person.

#### Revoking a certificate

```hcl
oidc {
  # ...
  ssh_ca_file     = "/etc/fileshare/bridge-ca.pub"
  ssh_krl_url        = "https://bridge.example.org/ssh/krl"   # or ssh_krl_file
  ssh_krl_state_file = "/var/lib/fileshare/ssh.krl.state"    # the order, across a restart
  ssh_krl_max_age    = "1h"                                  # default; ssh_krl_refresh = "1m"
}
```

go-authn/bridge publishes the SSH certificates it has revoked — a person
disabled, an IdP disabled — as an OpenSSH **KRL** (`PROTOCOL.krl`, the list
`sshd`'s `RevokedKeys` reads), and fileshare keeps a copy of it, read with
[go-authn/krl](https://github.com/go-authn/krl). A revoked certificate is
refused at login, and **a session it already opened stops being served**: SSH
checks a certificate once, so every operation of a federated SFTP session asks
the KRL again, open files included.

⛔ **It fails closed.** While the KRL cannot be fetched, or its last good copy is
older than `ssh_krl_max_age`, the provider's certificates are refused: a
revocation check that lets everything through when the list is unreachable is
the one an attacker who can block the list defeats. The list must then be
served as reliably as the logins it governs; `fileshare_revocation_list_age_seconds`
is the metric to alert on before `max_age` is reached.

⛔ **A KRL from `ssh_krl_url` must be signed and say when it expires**, as
[go-authn/revocation](https://github.com/go-authn/revocation) describes and
go-authn/bridge serves from **v0.10.0**:
- **The signature:** `<url>.sig` is a detached SSHSIG signature by the
  provider's SSH CA (`ssh_ca_file`, which `ssh_krl_url` therefore requires), in
  the namespace `krl@go-authn.github.io`. It is fetched with `If-Match` on the
  list's ETag, and fetched again at once if the list was re-issued in between.
- **The expiry:** the `expires@go-authn.github.io` extension. Past it, the list
  is not current, however recently a `304` confirmed it.

HTTPS (`ssh_krl_ca_file` pins its authorities) authenticates the server that
answered, not the list: a mirror, a cache or a compromised web server could
serve an empty one, and nothing in a KRL alone says it is stale. A list that
does not verify is refused, and the last good copy is kept. A list placed by
hand with `ssh_krl_file` is trusted as the filesystem that holds it, and needs
neither signature nor expiry; one it carries is honoured.

**Never backwards, across a restart too.** A list is refused if it is older
than the one held: a lower version (CRL number), or the same version issued
earlier. With `ssh_krl_state_file` (`crl_state_file` for NFS), the last list
that verified is kept on disk, verified again at start, and orders the next
one. On its own it does not count as current until a list is fetched.
Without it, a restart forgets the order, and fileshare says so at start: an
older list, still signed and unexpired, would be taken. These files, like
`ssh_ca_file`, the CA files and the list files, may not lie inside a share,
since whoever writes there would decide who gets in. For a plain `sshd`
next to fileshare, go-authn/revocation's `authn-revokd` does the same and writes
`RevokedKeys`.

OpenPubkey (opkssh) certificates are not in any KRL — nothing issued them but
the person's own key — and are bounded by `opkssh_max_age`: a login, and the
session it opens, end when the PK Token's `iat` is older than that, or at the
certificate's own end if sooner. The certificate's validity alone bounds
nothing, since the person signs it themselves and may write "forever"; up to
v0.16.7 an open session outlived `opkssh_max_age` that way.

#### Revoking what no list covers: shared signals

```hcl
ssf {
  transmitter = "https://bridge.example.org"          # its issuer
  audience    = "https://files.example.org"           # what this server is to it
  client_id          = "fileshare"                    # OAuth client credentials,
  client_secret_file = "/etc/fileshare/ssf.secret"    # scope "ssf" (or token_file)
  state_file  = "/var/lib/fileshare/revocations.json"
  max_age     = "10m"                                 # default; retain = "192h"
}
```

A certificate has a revocation list; an access token fileshare verifies on its
own, and an OpenPubkey certificate the person's own key signed, do not — they
are valid until they expire. The [OpenID Shared Signals
Framework](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html)
with a [CAEP](https://openid.net/specs/openid-caep-1_0-final.html)
`session-revoked` event closes that: go-authn/bridge sends one when a person or
an IdP is disabled, fileshare polls for it (RFC 8936, the SSF default) and keeps,
per person, when it happened. **Everything the provider issued them before is
refused** — a token over WebDAV (its `iat`), a provider or OpenPubkey
certificate over SFTP (its validity start, the ID token's `iat`), a client
certificate over NFS (its `NotBefore`) — and **the sessions those opened stop
being served**, for good: an SFTP session found revoked stays revoked after the
revocation is forgotten (`retain`), and its connection is closed. (Up to
v0.16.7 it was only refused, and served again once the revocation was pruned.)
A list that is merely not known to be current refuses without ending the
session, which resumes when the transmitter is heard from again. What the
provider issues after is theirs: a person re-enabled is not locked out.

The subject is RFC 9493's `account` (`acct:user@domain`, the name the shares use),
`iss_sub`, `email`, or `aliases` of them. **An IdP disabled whole** arrives as a
CAEP *tenant* subject with the IdP's scopes in the event: everyone whose name is
`@` one of them — compared whole, `evil-univ-a.fr` is not `univ-a.fr` — and
whose credential was issued before, is refused, including people the provider
no longer remembers. The receiver authenticates to the transmitter with OAuth
client credentials (RFC 6749 §4.4, scope `ssf`), the token fetched from the
transmitter's own token endpoint and renewed before it expires; `token_file`
is there for transmitters that hand out a long-lived one. A revocation is written down before it
is acknowledged, so it survives a restart, and kept for `retain` — longer than
any credential it could void. The transport is
[github.com/hstern/go-ssf](https://github.com/hstern/go-ssf); what an event means
is fileshare's. ⛔ **It fails closed**, like the KRL: while the transmitter has not
answered a poll within `max_age`, federated credentials are refused —
`fileshare_ssf_last_heard_seconds` is the metric to alert on. A poll counts as
heard only when every event it brought was verified and written down: an event
signed by a key not yet published, or a state file that will not take a write,
fails the round, so the event stays queued at the transmitter rather than being
reported and dropped. Every endpoint the transmitter names is reached over
https, a stream it reports as paused or disabled stops the session, and the
keys used are its public, asymmetric ones only. `max_age` is a minute or more;
`retain` is at least 169 hours, longer than any credential a revocation voids.
A session's certificate is also checked against its own end, since an expired
certificate leaves the provider's revocation list.

**The name.** It is `preferred_username`, or `username_claim`. Without
`preferred_username`, it is the email only if the provider says
`email_verified: true`, and otherwise `sub`. With `username_claim = "email"`, a
token or PK Token whose email is not verified is refused. Until it is
verified, the email is only what the person typed, and a signed token that
carried it would bind as an address nobody checked (OpenID Connect Core 5.1;
go-authn/oidc v0.2.0).

#### Which institutions, and which groups

```hcl
oidc {
  # ...
  domains = ["univ-a.fr", "univ-b.fr"]   # nobody else from the federation gets in
}

share "projet-x" {
  image   = "/srv/projet-x.img"
  allow   = ["oidc:groups:urn:mace:univ-a.fr:projet-x", "oidc:domain:univ-b.fr"]
  writers = ["oidc:groups:urn:mace:univ-a.fr:projet-x"]
}
```

`domains` is checked at authentication, over SFTP and WebDAV alike: a name
must be `<something>@<one of them>`, compared whole (`evilunivb.fr` is not
`univb.fr`). `oidc:domain:` is the same test for one share. The domain can be
trusted as far as the provider: go-authn/bridge drops an eppn or subject-id
whose scope the IdP's federation metadata does not grant it.
⛔ That holds for the names it scope-checks. A bridge that takes the name
from `uid` or `mail` (`claims { username = ... }`) over a federation of several
IdPs lets one IdP mint `alice@univ-a.fr`, and `domains` then lets it through:
take the name from eppn or subject-id, or run go-authn/bridge v0.9.0 or later,
which refuses that configuration unless a single IdP is listed.

**Groups** are what the institution's IdP releases, turned into the `groups`
claim by go-authn/bridge's `claims { groups = [...] }`: `eduPersonEntitlement`
by default (a lab's or a VO's groups, as eduTEAMS or an institution's group
manager publishes them), or `eduPersonScopedAffiliation` (`staff@univ-a.fr`,
`student@univ-b.fr`). They travel in the token over WebDAV and in the
certificate's `groups@go-authn.org` extension over SFTP. To see them:

```sh
ssh-keygen -L -f ~/.ssh/id_ed25519-cert.pub     # the Extensions section
```

and this server says, at every federated SFTP login,
`sftp: alice@univ-a.fr, vouched for by the provider, in groups [...]`.

⛔ Somebody the provider vouches for is still a stranger here unless a rule
names them or `trust_all` says the provider is the directory -- the same test a
token passes over WebDAV. A provider certificate with no principal, valid for
*anybody* by the format's own definition, is refused.

Without `host_key_file` a fresh identity is generated at every start, and the
server says so: every client that has seen it before will warn about a changed
key, which is the client doing its job.

A directory of small files is one configuration: `--config /etc/fileshare.d`
merges them, so a user in one file and a share in another belong together. A
name in `allow` or `writers` that belongs to no `user` block is refused at
startup — `allow = ["alise"]` would otherwise lock Alice out of her own share
and start happily. A `serve` block with no `addr` lands on the registered port
for that protocol, on loopback.

## A token, over the one protocol that can carry one

```hcl
oidc {
  issuer   = "https://login.example.org"
  audience = "fileshare"
}
```

A browser has a token and no password. So WebDAV accepts `Authorization:
Bearer`, and the challenge it sends offers **both** — a client picks the one it
can answer.

⛔ **A bearer token: only WebDAV.** SMB authenticates with NTLMv2, SFTP with a
key or a certificate, NFS with nothing at all, and **S3 with a SigV4
signature** — an HMAC computed over the request, with no field a bearer token
fits in. None of them has anywhere to put an Authorization header. That is a
fact about the protocols, not a limit of this program. For S3, the route is
STS: the token is exchanged for temporary credentials (see below).

**The provider's word over SFTP** arrives in a certificate instead, in two
shapes (see below): one its SSH CA signed, or an opkssh one. A configuration
naming a provider and serving neither WebDAV nor such an SFTP is refused rather
than started.

### S3 with a token: STS `AssumeRoleWithWebIdentity`

The way to reach S3 with an OIDC token is **STS
`AssumeRoleWithWebIdentity`**, which exchanges the token for temporary
credentials the client then signs with. It is not a bearer token accepted by S3:
it is the AWS STS API (version 2011-06-15) answered on the S3 listener, and
`aws`, `rclone` and the AWS SDKs speak it as they do to AWS.

```hcl
oidc {
  issuer   = "https://login.example.org"
  audience = "fileshare"          # the audience of the token: what bridge's client lists
}

serve "s3" {
  addr             = "0.0.0.0:9000"
  tls              = true
  sts              = true         # POST / with Action=AssumeRoleWithWebIdentity
  sts_duration     = "1h"         # the default; 15m to 12h
  sts_max_duration = "4h"         # the most DurationSeconds may ask; defaults to sts_duration
  static_keys      = false        # no more access-key-is-a-user: only temporary credentials sign
}
```

- **The token** is an access token (`typ` `at+jwt`) from the `oidc` block's
  provider, verified for that block's issuer and audience — there is no second
  provider configuration. A person's, or a machine's: go-authn/bridge's
  `client_credentials` token for a client that authenticates with a private key
  (`private_key_jwt`) has `sub` = the client ID, which is the name here.
- ⛔ **It passes the same rule as a token over WebDAV.** A valid token for a name
  no source here knows is refused unless `trust_all = true` or a share's `oidc:`
  rule names it (`allow = ["oidc:user:winpc-17"]`, `oidc:groups:...`); the
  share's rules then decide what is visible, buckets and objects alike.
- **The answer** is `AccessKeyId` (`ASIA…`), `SecretAccessKey`, `SessionToken`
  and `Expiration`. Requests are signed with them and carry the session token in
  `x-amz-security-token`, **signed** (as the AWS signers do). The credentials are
  random, held in memory only and never written anywhere; a restart ends them,
  and the client asks again.
- ⛔ **A session is judged at every request**, not once: it expires; it is bound
  to its access key (a session token replayed beside another key is refused); it
  ends when the provider revokes the person after the token was issued (the
  `ssf` block, as for every other federated credential); and when the
  configuration stops admitting the name.
- ⛔ **The credentials never outlive the token**: their lifetime is the shorter of
  `sts_duration` / `DurationSeconds` and what the token has left, and a token
  with under 6 minutes left is refused (`ExpiredTokenException`) — shorter
  credentials would sit inside the SDKs' renewal window (about 5 minutes before
  `Expiration`) and be renewed at once, for ever. A client presents a fresh token
  at each exchange, as awscred does. One name holds 16 sessions at most, and a
  source address 60 requests a minute (an IPv6 address counts as its /64; the
  table is bounded and a flood of fresh sources cannot reset another's count).
  Behind the proxy that `plaintext = true` is for, every client would be one
  source: name the proxies, `trusted_proxies = ["10.0.0.0/24"]` (addresses or
  CIDRs, on the `s3` serve block), and only a request arriving FROM one is
  believed about its client, by the right-most `X-Forwarded-For` hop that is not
  itself a trusted proxy. From anybody else the header is ignored.
  ⛔ **The list must name the proxies and nothing else.** A prefix wider than one
  host is accepted (a pool of proxies, a /29, is legitimate) and a warning is
  printed at start: a client that can have an address inside it chooses its own
  `X-Forwarded-For`, and with it the bucket it is counted in. The count is O(1)
  per request and held under its own lock, so a flood of fresh sources cannot
  slow the credentialed S3 requests. A source seen in the last minute is counted
  as long as the table holds fewer than 2 × 10000 entries (that is the bound,
  however long a flood lasts; past it such a source is counted in its network's
  bucket too); a source the full table has not seen is counted in an overflow
  bucket of its network — its /48 (IPv6) or /24 (IPv4), ten times the rate each —
  so a flood exhausts the buckets of the networks it comes from, not
  everybody's. IPv4 neighbours behind one /24 (CGNAT, a campus) share one
  bucket. Past 1024 networks a minute one shared bucket serves the rest: an
  attacker holding more networks than that is this design's limit. ⚠ Once such
  an attacker has filled the table and drained that shared bucket, EXISTING
  clients are refused too, not only new ones, until the flood stops (a minute
  after it does, every count is fresh again). Bounding memory per network makes
  that the price; rate-limit in front of fileshare as well if it matters.
- `Policy`, `PolicyArns` and a second `WebIdentityToken` are refused rather than
  ignored, and the parameters must be in the POST body — never the URL.
- `static_keys = false` turns the access-key-is-a-user, secret-key-is-the-password
  way OFF. It needs `sts = true`; without it the configuration is refused at load,
  since a listener nobody could sign for would look configured. Over a
  non-loopback address `sts` needs `tls = true`, or `plaintext = true` when TLS is
  terminated in front.

On an unattended machine the credentials renew themselves: the AWS SDKs and
CLI run a `credential_process` command, which signs a `private_key_jwt`, gets a
token from the provider, calls this endpoint and prints the JSON they read.

⛔ **A token says who the provider thinks somebody is. It does not say this
server has a share for them.** A valid token for a name no source here knows is
refused — the safe reading of *I do not know you* is not *you are allowed*. A
site where the provider **is** the directory says so:

```hcl
oidc {
  issuer    = "https://login.example.org"
  audience  = "fileshare"
  trust_all = true      # everybody that provider vouches for, not just these people
}
```

### People the provider names, not this file

A federation -- RENATER through [go-authn/bridge](https://github.com/go-authn/bridge),
say -- knows who is in a project, and a share can ask IT rather than copy the
list:

```hcl
share "photos" {
  image   = "/srv/photos.img"
  allow   = ["oidc:groups:urn:mace:univ-example.fr:photos", "oidc:user:bob@univ-example.fr", "alice"]
  writers = ["oidc:groups:urn:mace:univ-example.fr:photos"]
}
```

`oidc:groups:<value>` is somebody whose token's groups claim holds the value;
`oidc:user:<name>` is somebody the token names. The spelling is opkssh's, so
that one vocabulary says who reaches a shell and who reaches a share. Somebody
a rule names is known to this server as far as tokens go -- the open shares
too -- and somebody no rule names is still a stranger.

⛔ **A rule is about the provider's people only.** `oidc:user:bob` is the bob
the provider vouches for; a local account called bob, with a password, is
somebody else and matches no rule. A rule with no `oidc` block, a malformed
one, or one that may write without being allowed to connect is refused at
startup.

⛔ **Nor is the provider's `alice` the local `alice`, unless the configuration
says so.** A plain name in `allow` or `writers` is a local account; a token or
a provider certificate is reached only by a share's `oidc:` rules. A site whose
provider's names ARE its local names says it:

```hcl
oidc {
  # ...
  local_names = true   # the provider's "alice" is this file's alice
  domains     = ["univ-a.fr"]
}
```

Only then does the provider's `alice` get the shares written for the local
`alice`, write included — so set `domains` with it, or take the name from a
claim the provider controls (`username_claim`): a provider where people choose
their own `preferred_username` would otherwise hand anybody who signs up a
local account's shares. Before v0.20.0 that was the default (security audit
F4). A federated name that is also a local account's, refused for want of
`local_names`, is logged with the line to add, and `fileshare check` says which
rule is in force.

An NFS client certificate (`identity = "certificate"`) is the exception: it is
signed by the CA its serve block's `client_ca_file` pins, chosen for exactly
that, and plain names are the only way an NFS share can name somebody — so its
names are local names, whatever `local_names` says.

There is no login flow here: no redirect, no client secret, no cookies. This is
the resource server.

## Where the people come from

A `user` block is the whole directory for a household. A site whose people are
already in a database or in LDAP should not copy them into a second place that
goes stale, so a `users` block reads them where they are:

```hcl
users "sql" {
  driver   = "postgres"                 # or sqlite, or mysql
  dsn_file = "/etc/fileshare/dsn"       # a DSN holds a password: it lives in a file
  users    = "select login, nt_hash, ssh_keys from staff"
  groups   = "select team, member from team_members"
}

users "ldap" {
  url                = "ldaps://ldap.example.org"
  base_dn            = "ou=people,dc=example,dc=org"
  bind_dn            = "cn=reader,dc=example,dc=org"
  bind_password_file = "/etc/fileshare/bind.pw"
}
```

The **queries are yours**, because a site's people are already in that site's
shape; a schema invented here would mean copying them into a second one. The
LDAP side reads what a Samba-aware directory already publishes —
`sambaNTPassword`, `sshPublicKey`, `memberUid` — and the filters and the
user, group and member attributes are configurable; `sambaNTPassword` is
read under that name only. By default (go-authn/directory v0.14.0) people are
`(|(objectClass=posixAccount)(objectClass=account)(objectClass=uidObject))`
and groups `(|(objectClass=posixGroup)(objectClass=groupOfNames))`, whose
`member` DNs count only when they are the DN of somebody the people search
returned. That is what go-authn/authnd v0.11.0 publishes; an older default
read `posixAccount` and `posixGroup` alone.

⛔ The `dsn_file`, the `bind_password_file` and — for sqlite — the database
file the DSN names (with its `-journal`, `-wal` and `-shm` files) may not lie
inside a share: whoever may write there would read the directory's
credentials, rewrite them, or point the server at a directory of their own. A
share holding one is refused at start. The LDAP client verifies the server
against the system's trust store; there is no CA file of its own to protect.

Sources are asked **in the order they are written**, and the first one that
knows a name owns it. The `user` and `group` blocks come first, so a service
account written down locally is not overridden by somebody with the same name
in LDAP. Groups are the exception: a group's members are the **union** of every
source, because a team can have people in a file and in a database.

A group is written `@name` wherever a person could be:

```hcl
share "photos" {
  allow   = ["@engineers", "alice"]
  writers = ["@owners"]
}
```

Expansion happens **once, at startup**. A membership that changes in LDAP is
picked up by a restart — said plainly, because asking the directory on every
connection is a different design and this is not it.

### What a source can prove, and what each protocol needs

This is the part a site discovers otherwise at a mount, so `check` says it
first:

| the source has | SMB | S3 | WebDAV | SFTP |
|---|---|---|---|---|
| a password (file, or a cleartext column) | yes | yes | yes | — |
| an NT hash (`sambaNTPassword`, `nt_hash`) | yes | **no** | — | — |
| only a bind, or a bcrypt column | **no** | **no** | yes | — |
| public keys, or a trusted CA | — | — | — | yes |

**NTLMv2 needs the password or its MD4, and nothing else will do.** A client
never sends a password to an SMB server — it sends a proof computed from it —
so a directory that only *checks* passwords cannot answer SMB, however good the
check is. That is a property of the protocol, not a limitation of this program,
and no amount of configuration changes it. WebDAV asks only "is this the right
password", which a bind answers.

A person a directory names but proves nothing for is legitimate — a listing
with the secrets elsewhere — and `check` says so in one line rather than
leaving them to find out.

## `check`, before you restart something people are using

```
$ fileshare check /etc/fileshare.d
ATTIC

SHARE    IMAGE               FILESYSTEM  WHO MAY CONNECT           WHO MAY WRITE   SMB  WEBDAV  NFS
photos   /srv/photos.img     fat32       alice and bob             alice           yes  yes     NO
scratch  /srv/scratch.img    ext4        anyone who authenticates  anyone …        yes  yes     yes

photos is not served over nfs: it is restricted to alice and bob, and NFSv3 has
no authentication at all: AUTH_UNIX is a claim the client makes about itself and
the wire cannot disagree with it

USER   FROM                    AUTHENTICATES WITH                 SMB  WEBDAV  SFTP
alice  the configuration file  a password from /etc/…/alice.pw    yes  yes     yes
bob    the configuration file  a password from /etc/…/bob.pw      yes  yes     -
dora   ldaps://ldap.example.org  a password check and an NT hash  yes  yes     -
eli    ldaps://ldap.example.org  a password check                 -    yes     -

this configuration can be served
```

Every image is opened **read-only** and closed again, so this is safe to run
against a live server's images. It prints where a credential comes from and
never what is in it — and the per-person columns are why
[`Identity.Can`](https://github.com/go-authn/directory) exists: eli is in the
same group as dora and SMB still cannot serve him, because LDAP holds his
password and gives it to nobody.

## Building only what you want

Each protocol is behind a build tag, and a tag leaves it out **entirely**: no
listener, no parser, no dependency, no code.

```sh
go install -tags nonfs,nowebdav,nosftp github.com/go-fileshare/fileshare@latest   # SMB only
go build   -tags nosmb,nonfs,nosftp .                                            # WebDAV only
```

Where the **people** come from is behind tags of its own: `nosql` leaves out
the three database drivers, `noldap` the LDAP client.

| build | size |
|---|---|
| everything | 31.2 MB |
| `-tags noldap` | 30.9 MB |
| `-tags nosftp` | 30.6 MB |
| `-tags noopenpubkey` (no opkssh logins over SFTP) | about 2 MB less |
| `-tags nos3` | 31.1 MB |
| `-tags nonfs,nowebdav,nosftp,nos3` (SMB only) | 28.1 MB |
| `-tags nopartitioned` (no apfs, btrfs, xfs, zfs) | 29.2 MB |
| `-tags nosql` | 20.2 MB |
| `-tags nosql,noldap` | 19.8 MB |
| `-tags nosql,noldap,nonfs,nowebdav,nosftp,nos3` | 16.2 MB |

The admin API brought gRPC and protobuf in, and they are behind `nogrpc`
(linux/amd64, measured 2026-09-29, when the rows above had grown to 34.1 MB for
everything):

| build | size |
|---|---|
| everything, with the admin API | 46.1 MB |
| `-tags nogrpc` | 34.4 MB |
| `-tags nosql,noldap,nogrpc` | 22.5 MB |

`-tags noprovisioner` leaves out the provisioner role and go-fsctl's zfs,
btrfs and projquota with it; `nogrpc` leaves it out too.

gRPC costs **11.7 MB** — the measurement below, taken again, now that it is
here for a reason of its own. A configuration with an `admin` block, in a
`nogrpc` build, is refused rather than served without one.

`nosql` is by a distance the biggest lever: PostgreSQL, MySQL and SQLite
together weigh **11.7 MB**, more than every protocol in this program put
together. A site whose users are in the file wants it. The drivers are imported
by this command and not by the library that uses them, which is what makes the
choice a build tag rather than a fork.

A configuration naming a protocol this binary was built without is told *that*,
rather than "there is no such protocol" — the difference between a typo and a
build tag.

**Why not subprocess plugins.** It was measured rather than argued:
`hashicorp/go-plugin` brings gRPC and protobuf, which cost **13.2 MB on their
own** — more than this entire binary with all three protocols and every driver
in it. A plugin host would be twice the size before loading anything, and each
plugin binary would carry gRPC again.

For attack surface, a tag is also the stronger tool for anything you do not
run: code that was never compiled cannot be reached, sandboxed or not. What
tags do *not* give is isolation between the protocols you **do** run — today
they share an address space and the same open images — nor a way to add a
protocol without recompiling. Both are real, and both are arguments for a
process boundary rather than for a smaller binary — and the next step for them
is one process per protocol using this same binary, not a plugin framework.
[docs/plugins.md](docs/plugins.md) has the measurements and the design
question that decides it: who owns the image.

### As a WebAssembly container (`wasip1`)

fileshare builds for `GOOS=wasip1 GOARCH=wasm`, and serves WebDAV as a WASI
container: for example in the [go-wasmcontainers](https://github.com/go-wasmcontainers)
engine, natively or in a browser tab.

```sh
GOOS=wasip1 GOARCH=wasm go build -trimpath \
  -tags nosql,noopenpubkey,nosmb,nonfs,nos3,nosftp,nogrpc,nopartitioned,noprovisioner \
  -o fileshare.wasm .                              # WebDAV only: 6.5 MB gzip
```

- `nosql` and `noopenpubkey` are required there: the SQLite driver (modernc's
  libc) and openpubkey's dependencies (memguard's `mlock`, logrus) do not build
  for wasip1. A full wasip1 build (`-tags nosql,noopenpubkey`) is 11.5 MB gzip.
- **Listening** goes through the engine's sockets (`stealthrocket/net/wasip1`,
  the WasmEdge socket extension): Go's `net.Listen` has none on wasip1.
- **No signals**: nothing subscribes to one on wasip1. The Go runtime waits for
  a signal there by yielding in a loop, and a single `signal.Notify` starved the
  network poller, so the server listened and accepted nothing.
  `TestNoSignalSubscriptionOnWasip1` keeps it out, and the container ends when
  its engine stops it.
- **TLS** ends in front of a container: serve WebDAV with `plaintext = true`
  when the hop to it is private, an engine's in-memory network for one.

CI builds both variants. Measured in the engine (`wctrd`, a container with
`-p 18080:80`):
- no credentials: 401;
- GET with credentials: 200;
- a PUT: 201, and the file reads back;
- a wrong password: 401.

## One process per protocol

```sh
fileshare --config /etc/fileshare.d --isolate
```

```
smb    on 0.0.0.0:445  — process 19810, serving public, photos and scratch
webdav on 0.0.0.0:8080 — process 19811, serving public and photos
nfs    on 0.0.0.0:2049 — process 19812, serving public
```

The parent binds the listeners and then execs **itself** once per protocol,
handing each child only the shares that protocol may serve. Checked with
`lsof`, not by reading the code:

```
smb     (pid 19810) has open: scratch.img photos.img
webdav  (pid 19811) has open: photos.img
nfs     (pid 19812) has open: photos.img
```

The writable image is open in **exactly one process**, and the WebDAV child
never opens it at all. That is what build tags cannot give: a panic or an
exhausted heap in one protocol takes down one protocol, each child can be
confined by whatever the operating system offers, and a bug in one parser
cannot reach an image that process never opened.

On Unix the parent passes the bound listener to the child, so **a privileged
port works with unprivileged children** — the parent binds 445, the child
never needs the privilege. Windows has no `ExtraFiles`, so there the child
binds the address itself; the isolation is the same, the privileged-port
half is not.

**The rule that makes it honest.** A child opens the image itself, so an image
served *writable* by two protocols would be two drivers over one file with no
lock between them — exactly what the shared lock below prevents inside one
process. That is refused, and the refusal says how to fix it:

```
scratch is writable over smb and webdav, and one process per protocol means
that many drivers writing one file with no lock between them. Say
`protocols = ["smb"]` on the share, or make it read_only, or do not isolate.
```

`protocols = [...]` on a share says which of them carry it — useful on its own,
not only under `--isolate`: a share declared SMB-only is a share the WebDAV
process is never told about. A `serve` block that would end up carrying nothing
is refused too, before any image is opened, naming the shares that were kept
from it and why.

Each child runs as the server does, over the listener the parent bound: its own
TLS generation and panic recovery, the directory read again on `reload` and
SIGHUP (the parent takes it and passes it to each child), and the CRL and KRL
refresh. A protocol that no share is served over
gets no process: it is announced as `NOTHING` and skipped, and the others run;
the server stops only when no protocol serves anything. An `ssf` block is
refused with `--isolate`: a shared-signals stream has one consumer, and a
receiver in every process would split its events between them. Serve without
`--isolate` to use one.

## A device, not only an image

```hcl
share "photos" {
  image = "/dev/sda"        # a device node, not a file
}
```

**No privilege is involved.** Nothing here mounts anything -- the
[`go-filesystems`](https://github.com/go-filesystems) drivers read ext4, xfs and
the rest in user space -- so there is no `mount(2)` and therefore no
`CAP_SYS_ADMIN`. Opening a device is an ordinary `open(2)`, governed by the
permissions on the node:

| | owner | mode | enough |
|---|---|---|---|
| Linux `/dev/sda` | `root:disk` | 0660 | membership of `disk` |
| macOS `/dev/disk0` | `root:operator` | 0640 | membership of `operator`, plus Full Disk Access |

A refusal says which group, rather than `permission denied` -- the answer is
never `sudo`. Port 445 is the one privileged act left, and `--isolate` already
handles it: the parent binds the listener, the child that speaks SMB never
needs the privilege.

⛔ **A device share is read-only.** The same reasoning as a share that chose a
partition. Writing to a live disk is not a decision to make on your behalf.

⛔⛔ **The device is opened exclusively, and that is about correctness, not
caution.** If the kernel has a filesystem mounted from it, the filesystem's
page cache holds newer metadata than the device does -- so a raw reader sees a
directory block from before an update beside an inode block from after it, a
state that never existed on disk at any one moment. `O_EXCL` on a block device
is the kernel's own primitive for "nobody else, a mount included"; it is what
`mkfs` and `fsck` use. A device in use is refused, by name, with the reason.

Two things were measured rather than assumed, and both were surprises:

- `Stat().Size()` is **0** for a device, so the length is asked of the device
  itself. Seeking to the end answers on Linux and returns **0 with no error**
  on macOS, which is why Darwin uses `DKIOCGETBLOCKCOUNT` instead.
- A **raw** node (`/dev/rdiskN`, or `O_DIRECT` on Linux) refuses an unaligned
  read, and reading a two-byte field at offset 11 is what parsing a FAT BPB
  *is*. Reads to a device are rounded out to whole blocks; without that,
  `/dev/rdisk4` reported `unknown filesystem` -- the `EINVAL` swallowed by a
  detector that found no magic number.

## A directory, not only an image

A share may serve a directory of the host — a container's volume, say —
instead of an image:

```hcl
share "photos" {
  directory = "/data/photos"
  allow     = ["@family"]
}
```

It is [go-filesystems/osfs](https://github.com/go-filesystems/osfs), which
reaches the tree through an `os.Root`: `..` that climbs out, and a symbolic link
leading out, are refused by the kernel-backed root, not by a string test. A
client may *create* a link to `/etc`; nothing will follow it. A FIFO planted in
the tree is refused rather than left to hang the server.

A directory is **not** put behind the one lock images share (see below): an
image driver owns one file and promises nothing about two calls at once, while
a host tree is the kernel's. `filesystem` and `partition` are for an image, and
a directory share naming one is refused.

⛔ **A share may not lie inside another share, nor be another share's
source.** A directory share holding an image or a directory that is a share
of its own would be a second way in, with the outer share's rules: the people
the inner share refuses — and every protocol that refuses it, NFS refusing a
restricted share included — would read and write it as files of the outer one.
So a share whose source (links followed) is another share's source, lies
inside another share's directory, or is a directory holding one, is refused at
start and by the admin API, whichever is written first. Two shares choosing
*different* partitions of one disk image are the one overlap allowed: each
driver is confined to its partition, and such a share is read-only.

## A directory, served as each person

Ordinarily one fileshare process serves everybody, as one account: fileshare
decides who may do what, and every file it creates belongs to that account.
A directory share can instead be served **as each person**. The files of
whoever logged in are opened by a process running with their uid, gid and
groups. The kernel then applies the tree's permissions, and what they create
belongs to them.

```hcl
identity {
  service_user = "fileshare"   # the account the protocols are served as
  min_uid      = 1000          # the default; uid 0 is refused whatever this says
  min_gid      = 1000
  deny_uids    = [65534]
  idle         = "2m"          # how long an unused worker is kept
}

share "home" {
  directory = "/srv/home"
  identity  = "system"
}
```

`fileshare serve` must then be **started as root**. It stays root only to
start each person's worker, and runs everything that faces the network in a
second process, as `service_user`:

- **The launcher** (`fileshare serve`, root) binds the listeners, starts the
  front and answers the front's requests for workers. It speaks no protocol.
- **The front** (`service_user`, no privilege) speaks the protocols and
  authenticates, as `serve` always has. For a share served as its people, it
  names a **person and a share** to the launcher, and never a uid or a path.
- **A worker** (the person) is started by the launcher for one person and one
  share. It checks that it is running as exactly that uid, gid and set of
  groups, and that it cannot become root again, before it opens the tree
  through an `os.Root`. Then it serves the tree to the front over a socket the
  launcher handed across. One worker serves all of that person's connections
  to the share, and it stops once nothing has used it for `idle`.

The launcher resolves the person **itself**: first the directory's
`uidNumber` and `gidNumber`, then `/etc/passwd` and `/etc/group`. The
directory has them when it is told to carry them: a `user` block's
`attributes = { uidNumber = "2001", gidNumber = "2001" }`, an LDAP source's
`attributes = ["uidNumber", "gidNumber"]` (and `group_attributes =
["gidNumber"]` for the supplementary groups), or an SQL source's
`users_attributes` and `groups_attributes` queries. It refuses uid 0, gid 0, `(uid_t)-1`,
anything below `min_uid` or `min_gid`, and `deny_uids`. A person it cannot
resolve is refused: no shared fallback account exists. So a front that has
been taken over can ask only for a person who exists and is allowed, on a
share that exists. It still decides **who** authenticated, and the launcher
cannot check that for it.

⛔ What this does not do yet:

- **SFTP and WebDAV only.** SMB, NFS and S3 refuse such a share, and `check`
  says so. SMB and NFS need a filesystem per session in their libraries; NFS
  will only ever do it under Kerberos, since `AUTH_UNIX` is the client's own
  claim.
- **Unix only**: Linux, the BSDs and macOS.
- **The front reads the configuration.** The configuration file, and every
  file it names (password files, host key, certificates), must be readable by
  `service_user`. The binary must be executable by the people, who run it as
  their workers.
- **Restart to add or change such a share.** The launcher reads the
  configuration once. A share the front learns of later is refused by the
  launcher, never served as the front.
- `--isolate` does not go with it.

The design, and why each of these choices was made, is in
[docs/identity.md](docs/identity.md).

## The admin API

```hcl
admin {
  listen       = "unix:///run/fileshare/admin.sock"   # made 0600
  state_file   = "/var/lib/fileshare/shares.json"
  source_roots = ["/srv/images", "/data"]
}
```

A gRPC service, [`fileshare.admin.v1.AdminService`](proto/fileshare/admin/v1/admin.proto):
create, update and delete shares, **disable** and **enable** them, **grant** a
user, a `@group`, an `oidc:groups:` value or an `oidc:user:` name read or write
access, and **revoke** it; list the shares, the users (with the protocols their
credentials can answer) and the groups, and **reload the directory** now. Every
change answers with what serving
it did — the generation now served and how many connections were closed.
`grpc.health.v1` answers on the same listener.

- **Disabling is Samba's `available = no`**: the share stays defined and every
  attempt to connect fails; its open connections are closed and its image or
  directory is let go of, so the file can be replaced while it is offline.
  Unlike every other change it applies to a share of the configuration too —
  taking a share offline is an operation, not a definition — and it survives a
  restart; `fileshare check` lists what is offline.

- **Over TCP it is mutual TLS or nothing**: `tls_cert_file`, `tls_key_file` and
  `client_ca_file` together, loopback included — any local user can reach
  loopback, and this API decides who reads whose files. The listener is
  [grpc-transports/control](https://github.com/grpc-transports/control). Each
  change is logged with who made it: the client certificate's CN, or the
  socket peer's uid. A refusal is logged too, and anything a caller sent that
  could break the line is quoted.
- **`allowed_uids`, on a unix socket**, are the only uids whose calls are
  answered — read from the kernel (`SO_PEERCRED`, `LOCAL_PEERCRED`) at the
  connection; any other is `PERMISSION_DENIED` before its request is decoded,
  the health service included, and the refusal is audited. ⛔ **The socket's
  0600 mode stays the floor**: only its owner and root can connect at all, so
  the list narrows that (`allowed_uids = [990]` refuses a process running as
  root) and can never widen it. Linux and macOS only.
- **It manages the shares it created.** A share written in the configuration is
  listed and cannot be changed through the API: a share defined in two places
  is a question nobody wants to answer. The API's shares live in `state_file`,
  written atomically, and are served again at the next start.
- **A source must lie under `source_roots`**, resolved — links followed, `..`
  taken out — and it is the resolved path that is kept. Without `source_roots`
  the API cannot create shares: the process can read `/dev` and `/etc`, and
  nobody meant to hand those to a caller. It is checked again at every start,
  and a share in `state_file` that is no longer under a root stops the start,
  naming it. The share is opened through its root (`os.Root`), so a component
  swapped for a link out of the root later is refused by the kernel.
- **Names a protocol can carry.** A share name is at most 80 characters, does
  not begin or end with a space, is not `.` or `..`, and holds no unprintable
  character and none of `:*?"<>|{}%`. Subjects hold no unprintable character
  either, and one share takes at most 1000 grants — a group's job long before.
- **No share may contain** the configuration, the state file, or the secrets
  and trust anchors they name — keys and certificates, `password_file`,
  `authorized_keys_file`, a `users` block's `dsn_file`, `bind_password_file`
  and sqlite database, the shared signals' `ca_file`, token and state, the CA
  and revocation-list files: whoever writes into it would rewrite who may do
  what.
- **No share may contain another share**, nor be another share's source —
  a configured one or one of the API's, served or offline (see
  [A directory, not only an image](#a-directory-not-only-an-image)).
- **Every share has at least one grant.** A share with none is open to anyone
  who authenticates; the file may say that on purpose, an API call should not
  say it by omission. So `CreateShare` needs a grant and revoking the last one
  is refused.
- **A change is checked like a configuration, opened, written down, then
  served** — and a change the server cannot honour (an image that will not
  open, a name nobody in the directory has) is refused with what was served and
  what was written left as they were.
- ⛔ **A change restarts the protocol servers, and closes their connections.**
  SMB checks who may connect once per tree connect and SFTP builds a person's
  tree once per login, so a session that outlived a revocation would keep the
  access just taken away. The ports stay bound, so a client connecting during a
  change waits instead of being refused; images whose share did not change keep
  their driver, never opened a second time.

The Go code under `proto/` is generated and committed, so `go install` needs no
`protoc`; after changing the `.proto`, regenerate it with the versions CI pins
(protoc 34.1, protoc-gen-go v1.36.12, protoc-gen-go-grpc v1.6.2,
protoc-gen-connect-go v2.0.0):

```sh
protoc -I proto --go_out=. --go_opt=module=github.com/go-fileshare/fileshare \
  --go-grpc_out=. --go-grpc_opt=module=github.com/go-fileshare/fileshare \
  proto/fileshare/admin/v1/admin.proto proto/fileshare/provision/v1/provision.proto
protoc -I proto --connect-go_out=. --connect-go_opt=module=github.com/go-fileshare/fileshare \
  proto/fileshare/admin/v1/admin.proto
```

### The admin API over HTTPS, for OIDC tokens

The same API, the same state and audit, is also served over HTTPS when the
admin block has a `web` block (since v0.28.0): Connect, gRPC-Web and gRPC on
one listener, with the `tls` block's certificate. It is what the UIs talk to
(see [docs/ui.md](docs/ui.md)).

```hcl
admin {
  listen     = "unix:///run/fileshare/admin.sock"
  state_file = "/var/lib/fileshare/shares.json"
  web {
    listen = "0.0.0.0:8443"
    issuer "https://login.example.org" {
      audience = "fileshare-a"            # what THIS server is called there
      groups   = ["fileshare-admins"]
    }
    issuer "https://idp.partner.example" {
      audience = "fileshare-a.partner"
      subjects = ["5b0c…"]                # a person is (issuer, sub)
    }
  }
}
```

A call is answered when one issuer's verifier accepts its bearer token --
signature, `iss`, an `aud` naming this server, times -- **and** that issuer's
block names the token's subject or one of its groups. A subject listed at one
issuer is nobody at another. Each server has its own audience: a token
addressed to several could be replayed by any of them to the others
(RFC 8707, RFC 9068). The check runs on the headers alone, before a byte of the
message is decoded. A refused caller is told "refused" and nothing more; the
reason, and every change made, goes to the audit output under
`oidc=<issuer> <sub>`. There is no CORS: browsers reach it through the UIs'
server, not directly. Requests are bounded to 1 MiB and every phase of a
connection has a timeout.

The token must be an access token: its header `typ` is `at+jwt` (RFC 9068), and
a token that carries a login's claims (`nonce`, `at_hash`, `c_hash`) is an ID
token and is refused whatever its `typ`. A provider that types its access
tokens `JWT` (Keycloak, Microsoft Entra) is served by saying so on its issuer
block, `access_token_typ = "JWT"` (the default is `"at+jwt"`); the ID-token
refusal stays. The WebDAV bearer of an `oidc` block applies the same
ID-token refusal.

⛔ With `access_token_typ = "JWT"` the header can no longer tell an access token
from an ID token, and a provider is free to omit `nonce`, `at_hash` and
`c_hash` from an ID token. Two more checks stand in: the token must carry a
`scope` (or Entra's `scp`) claim, which an access token has and an ID token
does not; and when the issuer block (or the `oidc` block) names the login
application with `client_id = "..."`, a token addressed to it as well as to this
server is refused. Name the client: without it the residual risk is an ID token
of the login application that happens to carry a `scope` and this server's
audience, which only a provider that mints such tokens can produce. An `oidc`
block that serves WebDAV or STS **must** name `client_id`, and it must differ
from the `audience` (the configuration is refused otherwise). The WebDAV bearer
does not require a `scope`: Entra's application tokens carry `roles` instead,
and its `typ` is not checked at all, so `client_id` is the check to rely on
there.

`--isolate` does not go with an `admin` block yet: there is no one process a
change could be applied to.

## The provisioner: storage fileshare creates

`fileshare provisioner` is the binary's second role: the privileged half that
creates the storage a volume share will be served from — a **ZFS dataset**, a
**btrfs subvolume**, an **XFS or ext4 directory under a project quota** — sized,
owned and tracked. Creating storage needs `CAP_SYS_ADMIN`; `fileshare serve`
parses five network protocols for strangers and holds no privilege, so the
part that does is a separate process with a small, closed protocol,
[`fileshare.provision.v1.ProvisionService`](proto/fileshare/provision/v1/provision.proto).
Linux only. The admin API creates volumes through it and serves shares from
them: see [Volumes](#volumes), and the design, `docs/volumes.md`.

```hcl
provisioner {
  listen     = "unix:///run/fileshare-provisioner/provisioner.sock"
  client_uid = 990                       # fileshare's, and never 0
  group      = "fileshare"               # every volume root is root:fileshare 2770
  max_volume = "10T"
  state_file = "/var/lib/fileshare-provisioner/volumes.json"

  parent "tank" {
    zfs  = "tank/fileshare"
    root = "/srv/fileshare/volumes/tank"
  }
  parent "fast" { btrfs = "/srv/fileshare/volumes/fast" }
  parent "plain" {
    xfs         = "/srv/fileshare/volumes/plain"
    project_ids = "100000-199999"
  }
}
```

- **One uid, read from the kernel.** The socket's peer is identified with
  `SO_PEERCRED` at the handshake, through
  [go-authn/peercred](https://github.com/go-authn/peercred) (grpc-go's
  `credentials/local` does not report it), and anybody but `client_uid` — root included — is
  `PERMISSION_DENIED` before a byte of the request is decoded. The socket is
  0660 `root:<group>`, in a directory the provisioner owns and nobody else may
  write.
- **A closed set of verbs.** A method outside the service, or a message that
  does not decode or carries a field this version does not define, gets no
  answer: the connection is closed.
- **A request never carries a path.** It names a `parent` from this file and a
  name matching `^[a-z0-9][a-z0-9_-]{0,62}$`; the volume is
  `<parent root>/<name>`. A quota of 0 is refused, one above `max_volume` is
  `OUT_OF_RANGE`, one the parent cannot hold `RESOURCE_EXHAUSTED`.
- **Idempotent by name, as CSI is.** The same create twice is OK; the same
  name with another quota is `ALREADY_EXISTS`; deleting what is not there is OK.
- **It never touches what it did not create.** ZFS: the dataset's own
  `fileshare:volume` property — set locally, since user properties are
  inherited and an inherited mark is not ours. btrfs: the subvolume id and
  uuid recorded in `state_file`. XFS/ext4: a project id inside the parent's
  range *and* recorded. Checked before every resize, snapshot and delete.
- **Delete refuses data and snapshots** unless `destroy_data` is set, and is
  logged before it happens.
- ⛔ **`fileshare serve` must not run as root nor with `CAP_SYS_RESOURCE`**: ext4
  lets either write past a project quota. So `client_uid = 0` is refused, and
  fileshare writes into a volume through its group, never as its owner — the
  owner of a directory may clear its project id without privilege.

A systemd unit for it:

```ini
[Service]
ExecStart=/usr/local/bin/fileshare provisioner -c /etc/fileshare-provisioner.hcl
RuntimeDirectory=fileshare-provisioner
RuntimeDirectoryMode=0755
StateDirectory=fileshare-provisioner
StateDirectoryMode=0700
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_CHOWN CAP_FOWNER
# Run as root, or as a dedicated user with:
# AmbientCapabilities=CAP_SYS_ADMIN CAP_CHOWN CAP_FOWNER
NoNewPrivileges=yes
# The quota calls are named rather than trusted to a group. (An example:
# CI runs the provisioner as root under sudo, not under this unit.)
SystemCallFilter=@system-service @mount quotactl quotactl_fd
SystemCallArchitectures=native
LockPersonality=yes
RestrictRealtime=yes
# NOT ProtectSystem= nor ReadWritePaths=: they give the service its own
# mount namespace, and the ZFS volumes it mounts would be seen by nobody
# else. And no Landlock: a Landlock-restricted thread cannot mount(2).
```

The socket lives in its **own** directory (`/run/fileshare-provisioner`), not
in fileshare's: fileshare must be able to write its own admin socket in
`/run/fileshare`, and the provisioner refuses a socket directory anybody but
itself may write into.

## Volumes

With a [provisioner](#the-provisioner-storage-fileshare-creates) running, the
admin API creates storage and serves shares from it:

| call | does |
|---|---|
| `ListParents` | where volumes may be created, their kind, free and total space |
| `CreateVolume` / `ResizeVolume` | a quota'd volume, idempotent by name |
| `SnapshotVolume` | a read-only snapshot (ZFS, btrfs) |
| `GetVolume` / `ListVolumes` | each volume, with **the shares that use it** |
| `DeleteVolume` | refused while a share uses it; `DeleteShare` never deletes a volume |
| `CreateShare` with `volume { parent, name }` | a share served from it, as a directory |

The provisioner's status codes come back as it gave them — `ALREADY_EXISTS`,
`RESOURCE_EXHAUSTED`, `OUT_OF_RANGE`, `NOT_FOUND`, `FAILED_PRECONDITION`,
`UNIMPLEMENTED`. Without a `provisioner` every one of these is
`FAILED_PRECONDITION`; a provisioner that refuses this server's uid is
`FAILED_PRECONDITION` too (its `client_uid` is wrong), one that does not answer
`UNAVAILABLE`.

**Before a volume is served**, fileshare asks the provisioner where it is and
checks, itself: that the path is clean, absolute and — resolved — under
`source_roots`; that it is a directory; that `statfs` reports the kind's
filesystem (`ZFS_SUPER_MAGIC`, `BTRFS_SUPER_MAGIC`, `XFS_SUPER_MAGIC`,
`EXT4_SUPER_MAGIC`); for ZFS that it is a mount point (its device is not its
parent's — an unmounted dataset's directory would take writes under no
quota); for btrfs that it is a subvolume's root; for XFS and ext4 that it
carries a project id its new files inherit. The state file keeps the volume's
**name**, and every start asks and checks again: a volume that is gone or
fails a check leaves its share defined and **not served** — said at the
start, by `check`, and in the share's `unavailable` field — while the rest of
the server starts. `EnableShare` tries it again.

⛔ **`fileshare serve` refuses to serve volumes while it runs as root or holds
`CAP_SYS_RESOURCE`** (read from `/proc/self/status`): ext4 lets either write
past a project quota — root wrote 16 MiB into an 8 MiB project in
go-fsctl/projquota's CI. `fileshare check` says which it is.

**A full share says so on every protocol.** XFS says a full project with
`ENOSPC`, ext4, btrfs and ZFS with `EDQUOT` (Windows: `ERROR_DISK_FULL`,
`ERROR_DISK_QUOTA_EXCEEDED`):

| protocol | no space (`ENOSPC`) | quota (`EDQUOT`) |
|---|---|---|
| WebDAV | `507 Insufficient Storage` | `507 Insufficient Storage` |
| NFS | `NFS3ERR_NOSPC` (28) | `NFS3ERR_DQUOT` (69), RFC 1813 §2.6 |
| SMB | `STATUS_DISK_FULL` (0xC000007F) | `STATUS_DISK_FULL`, as Samba answers |
| SFTP | `SSH_FX_FAILURE`, "no space left on device (the share is full)" — version 3 has no code for it | the same |
| S3 | served read-only | |

Both processes, configured:

```hcl
# /etc/fileshare/fileshare.hcl -- `fileshare serve`, as user fileshare (uid 990)
admin {
  listen          = "unix:///run/fileshare/admin.sock"
  state_file      = "/var/lib/fileshare/shares.json"
  source_roots    = ["/srv/fileshare/volumes"]
  provisioner     = "unix:///run/fileshare-provisioner/provisioner.sock"
  provisioner_uid = 0          # who must answer on that socket; 0 is the default
  allowed_uids    = [990]      # who may call this API
}
```

```hcl
# /etc/fileshare-provisioner.hcl -- `fileshare provisioner`, as root
provisioner {
  listen     = "unix:///run/fileshare-provisioner/provisioner.sock"
  client_uid = 990
  group      = "fileshare"
  max_volume = "10T"
  state_file = "/var/lib/fileshare-provisioner/volumes.json"

  parent "tank" {
    zfs  = "tank/fileshare"
    root = "/srv/fileshare/volumes/tank"
  }
  parent "fast" { btrfs = "/srv/fileshare/volumes/fast" }
  parent "plain" {
    xfs         = "/srv/fileshare/volumes/plain"
    project_ids = "100000-199999"
  }
}
```

and the pair of units — the provisioner's is
[above](#the-provisioner-storage-fileshare-creates):

```ini
# fileshare.service
[Unit]
Requires=fileshare-provisioner.service
After=fileshare-provisioner.service

[Service]
User=fileshare
Group=fileshare
ExecStart=/usr/local/bin/fileshare serve -c /etc/fileshare/fileshare.hcl
RuntimeDirectory=fileshare
StateDirectory=fileshare
# No capability at all: CAP_SYS_RESOURCE would let it past an ext4 quota,
# and fileshare refuses to serve volumes with it.
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/srv/fileshare/volumes /var/lib/fileshare
```

`fileshare` must be in the provisioner's `group`: a volume root is
`root:fileshare` 2770, and fileshare writes through the group, never as the
owner. `ProtectSystem=` is fine **here**: it is the provisioner that mounts,
and `ReadWritePaths=` keeps a ZFS volume mounted after the server started
visible — mounts propagate into the server's namespace, not out of it. (Not
exercised in CI: the end-to-end job runs both processes under sudo.)

## Running in an LXC container

Written from a code review (code, and `lxc.container.conf(5)`,
`user_namespaces(7)`, `zfs-zone(8)`), **not from a run**: CI does not test
fileshare in a container. Items marked *expected* are inferences.

| Configuration | Verdict |
|---|---|
| Unprivileged LXC, ZFS dataset bind-mounted from the host, a plain `directory` share | works |
| Privileged LXC, the same bind mount | works (no uid shifting, weaker isolation) |
| Dataset delegated into the container, with the zfs provisioner inside | untested, probably blocked unprivileged: run the provisioner on the host and `fileshare serve` in the container |

Why a bind-mounted directory needs nothing special: NFS is served in userspace
on port 2049 (no capability); MOUNT and NFS share that port, and there is no
rpcbind, no port 111 and no NLM; a plain directory share uses no xattrs, ACLs,
inotify, `mknod` or `O_DIRECT`; NFS file handles come from the path, not the
inode, so a bind mount is fine.

A handle a client holds survives a reload or an admin change that keeps the
share. A share that is removed and created again, or pointed at another image,
answers the old handles `NFS3ERR_STALE` (RFC 1813 §2.5): the client remounts
instead of reaching whatever now sits at the same path.

Client mount (no portmapper, no lock manager):

```sh
mount -t nfs -o vers=3,tcp,port=2049,mountport=2049,nolock container:/share /mnt/share
```

**Ownership is the one requirement.** Every NFS operation runs as the single uid
of `fileshare serve`; the uid in a client's AUTH_SYS credential is ignored. In an
unprivileged container, files owned by an unmapped host uid show as 65534 and
writes fail with `EACCES`. Either `chown -R` the dataset on the host to
`100000 + <service uid in the container>`, or pass the uid through with
`lxc.idmap` (here uid and gid 1000), in the container's configuration:

```
lxc.mount.entry = /tank/share srv/share none bind,create=dir 0 0
lxc.idmap = u 0 100000 1000
lxc.idmap = g 0 100000 1000
lxc.idmap = u 1000 1000 1
lxc.idmap = g 1000 1000 1
lxc.idmap = u 1001 101001 64535
lxc.idmap = g 1001 101001 64535
```

The host needs `root:1000:1` in `/etc/subuid` and `/etc/subgid`. Run
`fileshare serve` in the container as a non-root user owning the tree (the
refusal to run as root applies to provisioned volumes only).

The provisioner opens `/dev/zfs`, creates datasets with a `refquota` and calls
`mount(2)`; inside a user namespace that needs a delegated dataset
(`zoned=on`, `zfs zone`), and `zfs-zone(8)` says the quota property cannot be
changed from within a user namespace. Untested: keep it on the host. Its
`client_uid` is then the host-side uid (101000 in the example above) -
*expected*, since `SO_PEERCRED` translates across namespaces; not verified.

Current limits: NFS clients see every file as uid/gid 0, and a client `chown`
fails with `EPERM`.

## Health and metrics

```hcl
metrics { listen = "127.0.0.1:9100" }   # or unix:///run/fileshare/metrics.sock
```

`/healthz` (the process answers), `/readyz` (every protocol is bound and a
generation is serving — 503, and why, while starting, applying a change or
stopping) and `/metrics` in Prometheus text format, served by
[go-net-health/endpoint](https://github.com/go-net-health/endpoint) on a
listener of its own, never a public port.

`fileshare_shares{origin}`, `fileshare_generation`,
`fileshare_connections_accepted_total{protocol}`,
`fileshare_connections_open{protocol}`, `fileshare_admin_changes_total{result}`,
`fileshare_admin_requests_total{method,code}`, `fileshare_directory_people`,
`fileshare_directory_reloads_total{result}`, the Go runtime, build info.
⛔ **No metric names a share or a person**: WebDAV answers 404 for a share
somebody may not use, so that it is not confirmed to exist, and a scrape must
not confirm it either.

## Reading the directory again

```hcl
reload = "5m"   # and on SIGHUP, and on the admin API's ReloadDirectory
```

The people come from directories other things change — go-authn/bridge
writes an application password into a table, and deletes the row when the
person is disabled. A reload reads them again, and what it does depends on
what changed:

- **only additions** — somebody new, who changes no share's lists (a new
  application password, a person the shares reach through `oidc:` rules or
  none at all): added in place, SMB's running server included, and **no
  connection is touched**. Somebody new who joins a group a share names *does*
  change that share, and goes through a new generation like any other change
  to it: SMB fixes a share's lists when it starts;
- **anything taken away** — somebody gone, a credential changed, a share whose
  expanded lists changed: a new generation, and the old one's connections
  closed, so a removal reaches the sessions already open;
- **a directory that cannot be read** — nothing changes. An outage must not
  empty a file server.

⛔ A share written for `@engineers` whose last engineer has left is served to
**nobody**, not to everybody: an empty `allow` means "anyone who
authenticates", so what decides whether a share is open is what was
*written*, not what it expands to now. Such a share is not offered over SMB at
all, whose empty `AllowUsers` would read as everyone.

⛔ The same holds one level up: a directory that is read and holds **nobody**
— the last application password deleted — leaves a server whose people are
gone, not an anonymous one. Whether WebDAV asks for a password is decided by
whether the configuration has a `user` or `users` block (or a provider), never
by how many people the directory holds at the moment; up to v0.16.7 an emptied
directory turned "anyone who authenticates" into anyone, read-write. SMB, SFTP
and S3 have no anonymous mode at all, and NFS serves only unrestricted shares
by what the configuration says.

It is the `users` blocks — SQL, LDAP — that are read again; the `user` blocks
of the configuration file are the configuration, read at the start.

## TLS, and certificates from ACME

WebDAV and S3 are served over HTTPS, and NFS over RPC-with-TLS (RFC 9289),
with `tls = true` on their serve block and one `tls` block saying where the
certificate comes from — files, reloaded when they change:

```hcl
tls {
  cert_file = "/etc/fileshare/tls/fullchain.pem"
  key_file  = "/etc/fileshare/tls/key.pem"
}

serve "webdav" {
  addr = "0.0.0.0:443"
  tls  = true
}
```

— or an ACME CA, through [go-authn/servercert](https://github.com/go-authn/servercert).
Let's Encrypt by default; a CA that knows you through external account
binding, such as GÉANT TCS through HARICA:

```hcl
tls {
  acme {
    directory_url     = "https://acme-v02.harica.gr/acme/<uuid>/directory"   # the Server URL cm.harica.gr shows
    domains           = ["files.example.org"]
    cache_dir         = "/var/lib/fileshare/acme"
    eab_key_id        = "…"
    eab_hmac_key_file = "/etc/fileshare/tls/eab.key"   # a secret: a file, never the config
  }
}
```

What decides whether ACME can work is how the CA checks the name:

| challenge | the CA connects to | so |
|---|---|---|
| tls-alpn-01 (RFC 8737) | port **443** | a TLS protocol must be served on 443 |
| http-01 (RFC 8555 §8.3) | port **80** | `http_challenge = "0.0.0.0:80"` answers it |
| none | nothing | a CA account with the domain **pre-validated** asks for no challenge: HARICA's enterprise EAB accounts for GÉANT TCS — so a server nobody outside can reach still gets its certificate |

A certificate is asked for at the first TLS connection that names the host
(SNI); a client connecting by IP address gets none.

⛔ **WebDAV with passwords is no longer served in the clear** on an address
other machines can reach. HTTP Basic is the password on every request and a
bearer token is as good as one, so such a configuration is refused, not
warned about. Serve it with `tls = true`, or — when TLS is terminated in front
of it, by a proxy — say so with `plaintext = true`. Loopback addresses, and a
server with nobody to authenticate, are unaffected. `fileshare check` says, per
protocol, what is encrypted and what is in the clear on purpose.

**Guessing a password is slowed down, per source.** WebDAV Basic and S3
signature checks count a source's own failures: 30 failed attempts from one
address (an IPv6 address counts as its /64) in the window, or 10 for one
(address, name) pair, are answered `429` with `Retry-After: 60` (an S3 request
counts when its signature failed; a HEAD refused with 403 counts against that
address and that (address, name) pair ONLY, since its answer has no body to
tell a bad signature from a policy: it never counts toward the /24 or /48
wall or the name's delay. The price is that every client behind one shared
address, such as a NAT or a proxy not listed in `trusted_proxies`, shares that
address's allowance, so HEADs a policy keeps denying can fill it for the others
behind the same address, and for no other address). Failures from one /24
(IPv4) or /48 (IPv6) in the window past 300 refuse the whole range. **The
per-source and per-network walls are the real bound on guessing**; the name's
delay only slows. On WebDAV Basic, a name that is being guessed from anywhere
makes the answer to a WRONG password wait (none for 10 failures in a minute,
then 200 ms doubling to 30 s), and failing as a person cannot lock out a
source that person has already logged in from through the name's delay or the
waiter bounds below: a known (address, name) pair is never refused by those
bounds (the per-address, per-pair and per-network walls above still apply to
it). A person logging in from a NEW address can still get `429` while the
waiting capacity is saturated (that is the trade-off stated below). A source
that has NEVER logged in as that name (this process remembers up to 10000
such pairs) waits the same time whatever the password, and the
password is looked at only AFTER the wait: whether the house is full decides
nothing about the answer, so a guesser gains nothing by hanging up early, by
reading the speed of an answer or by filling the places (4096 waiting at once,
64 per name; a request past them still waits the same, without a place). A
source that has logged in as that name before is answered at once when right,
and a wrong password from it waits when a place is free. That wait is bounded
(at most 30 s) and a request that hangs up stops waiting. The waiters are
bounded BEFORE the password is looked at: 8 per source address, 4 per
(address, name) pair, 32 per /24 or /48, 256 without a place per name and 4096 without a place in
all (a ceiling on memory: below it one name's failures never refuse another
name); a request over one is refused with `429` whatever its password. This trades
availability for confidentiality: a flood of waiters can make a stranger's
right password get `429` too, but never tells it from a wrong one; the same
holds for a known user logging in from a new address. Every successful login
of a known source refreshes its stamp. A full table of known sources makes
room for a newcomer by looking at a sample of 8 entries and dropping
the one seen longest ago, and only if that one has been silent for a day; so
it is not always the oldest entry of the whole table that goes, and otherwise
the newcomer is not kept.
The padding of a failed login
ends with the request and is capped at 5 s. S3 signature checks have no name
wait, only the walls above. A table that fills makes room for a new source by
dropping the least-failing entries it samples, so a flood of one-off sources
cannot hide the next one. Behind a proxy every client is one address: name the
proxies with `trusted_proxies = ["10.0.0.0/24"]` on the `webdav` or `s3` serve
block, and only a request arriving from one is believed about its client (by
the right-most `X-Forwarded-For` hop that is not itself a trusted proxy). Every
failed login is padded up to the larger of 20 ms and the highest AVERAGE
refusal time of any one source (a moving average per source, each new refusal
weighing one eighth), but never to more than 5 s: a source whose average is
slower than that is not hidden past 5 s. The padding ends with the request.
Within that cap timing tells neither a name that exists from one that does not,
nor which source holds it. SMB's NTLM check is
done inside the SMB library and is **not** throttled here: do not expose it to
networks you do not trust, or turn it off with `ntlm = false` and a `kerberos`
block.

**NFS over TLS proves the machine, not the person.** `client_ca_file` makes a
client present a certificate from that authority — which host is mounting —
and RFC 9289 leaves user authentication as it was: the uid inside is still the
one AUTH_SYS claims. So a share that names who may use it is still refused over
NFS without a `kerberos` block. TLS is offered, not required: a client that
never asks for it is still served the open shares. SMB over TCP and SFTP do not
take `tls`: SMB 3 encrypts with its own keys, and SFTP is SSH.

## SMB over QUIC

```hcl
tls {
  cert_file = "/var/lib/caddy/certificates/acme-v02.api.letsencrypt.org-directory/files.example.org/files.example.org.crt"
  key_file  = "/var/lib/caddy/certificates/acme-v02.api.letsencrypt.org-directory/files.example.org/files.example.org.key"
}

serve "smb" {
  addr      = ":443"          # UDP: it does not clash with an HTTPS proxy on TCP 443
  transport = "quic"
  tls       = true
  # client_cert    = "required"                        # in addition to Kerberos
  # client_ca_file = "/etc/fileshare/client-ca.pem"
}
```

SMB 3.1.1 over QUIC ([MS-SMB2] 3.1.1 and [MS-QUIC]) is the same protocol inside
TLS 1.3 on UDP 443, with ALPN `smb`: `net use \\files.example.org\share
/TRANSPORT:QUIC` on Windows 11 and Server 2025, with TCP 445 closed. The
certificate is the `tls` block's, files reloaded when they change, so pointing
`cert_file` and `key_file` at a reverse proxy's ACME storage follows its
renewals. A Windows client checks the server name against the certificate's DNS
names, so use a name, not an IP address. A proxy on the same host must not
offer HTTP/3 on that UDP port (Caddy: `protocols h1 h2`).

By default only Kerberos authenticates the person. `client_cert = "required"`
adds a client certificate, chaining to `client_ca_file`, demanded in the TLS
handshake before any SMB byte is read; it says which machine or session may
connect, and the Kerberos principal is still who the person is. The CA file is
read when the server starts. Over QUIC the server grants one credit per request
and advertises no large MTU, as [MS-SMB2] 3.3.5.4 requires, so each read or
write is at most 64 KiB. `identity = "system"` and isolated children do not
serve QUIC yet; the server refuses to start with them.

## NFS, with identities from certificates

```hcl
serve "nfs" {
  tls            = true
  client_ca_file = "/etc/fileshare/bridge-x509-ca.pem"
  identity       = "certificate"
  crl_url        = "https://bridge.example.org/x509/crl"   # or crl_file; required
  crl_state_file = "/var/lib/fileshare/nfs.crl.state"     # the order, across a restart
}
```

After an identity provider login, go-authn/bridge issues a short-lived X.509
client certificate naming the person the way FreeBSD's `rpc.tlsservd -u` reads
it — the SubjectAltName otherName `1.3.6.1.4.1.2238.1.1.1`, a UTF8String
`user@domain` ([draft-cel-nfsv4-rpc-tls-othername](https://www.ietf.org/archive/id/draft-cel-nfsv4-rpc-tls-othername-04.html)
describes it; its OIDs are not assigned yet) — and their groups as
`tag:go-authn.github.io,2026:group:…` URIs (RFC 4151). With `identity =
"certificate"`, a share that names people is served over NFS without kerberos:
every call on it must arrive over TLS, with a certificate that is **not in the
CRL** (fetched and kept failing closed, like the KRL above — a CRL past its
NextUpdate counts as unknown), that names exactly one person, somebody this
server admits the way it admits a token, and whom the share allows.

⛔ **What it cannot promise, and why RFC 9289 alone refuses to**: the server sees
a *connection's* certificate, and a Linux client attaches one to a **mount**
(`tlshd`, the keyring serial on `mount -o xprtsec=mtls,...`). Every user of that
mount acts as the person the certificate names. On a workstation one person
uses, that is exactly them; on a machine several people log into, it is whoever
mounted — use `sec=krb5` there. The certificate's lifetime bounds a revocation
only if the CRL is not reachable; with it, the next call after the CRL changes
is refused.

Measured with a real Linux client (kernel 6.17, ktls-utils 0.9, in
go-filesystems/nfs's CI):

- **MOUNT's MNT arrives in the clear**, whatever `xprtsec=` says: the kernel's
  mount client has no TLS. It is answered, and every NFS call made without TLS
  is then refused, so a person the share does not allow sees *access denied* at
  the first access rather than at `mount`. Nothing of a share crosses in the
  clear.
- `tlshd` checks this server's certificate against the **system** trust store
  only (it ignores `x509.truststore`), and wants the client's certificate and
  key owned by root, the key mode 600 — otherwise it fails with *gnutls: Error
  in the certificate (-43)*, naming neither.

## Files report their real times

Since v0.39.0 (`go-filesystems/interface` v0.6.0, whose optional `TimesReader`
capability reads the access, modification, change and birth times a format
records) a **directory** share and a **FAT image** share answer each file's own
times over NFS, SMB, SFTP and WebDAV, instead of "now". They cross the
`remote` worker (v0.2.0) too, so a share served as its people reports the
host's times. exFAT, NTFS, ext4 and HFS+ have no `TimesReader` yet
(exfat#29, ntfs#32, ext4#41, hfsplus#25): those shares answer as before.

Each protocol states what it does with a time the format does not keep (FAT
has no change time, and the root of an image has none at all):

| Protocol | A time that is not recorded |
|---|---|
| SMB | sent as 0 ("not specified"); a driver **without** the capability still answers now |
| NFS | atime and ctime become the mtime; a missing mtime is the server's start time (nanosecond resolution) |
| SFTP | a missing mtime clears the ACMODTIME flag (seconds resolution) |
| WebDAV | `creationdate` is the birth time; an unrecorded time is absent |

A time is reported at the resolution of the format (FAT: 2 s for the write
time, one day for the access time, 10 ms for creation).

A client that **sets** a time over SMB (SET_INFO `FileBasicInformation`, what
`touch`, `robocopy /COPY:T` and Explorer's copies do) is obeyed since
`go-filesystems/smb` v0.10.0 (go-filesystems/smb#45): the access and write
times are applied through the driver's `Chtimes`, on a directory share and, since
v0.42.0, on an image whose driver has one (before that, every image dropped them) (0 keeps
a time, -1 freezes it and -2 resumes, per handle). A time that cannot be stored
(the creation time, a change time sent alone, or any time on a driver without
`Chtimes`) is **ignored**: the request succeeds and the field is dropped, as
Samba does. That is the smb option `UnstorableTimes`, which a share sets since
v0.42.0 with `unstorable_times`:

```hcl
share "attic" {
  directory        = "/srv/attic"
  unstorable_times = "refuse"   # "ignore" (the default), "refuse" or "log"
}
```

| `unstorable_times` | a client sets a time that cannot be stored |
|--------------------|--------------------------------------------|
| `ignore` (absent)  | success, the field is dropped, as Samba does: Explorer and `robocopy /COPY:T` keep working |
| `refuse`           | `STATUS_NOT_SUPPORTED`, and nothing in that request is applied, so a backup tool never believes a time was kept |
| `log`              | as `ignore`, plus one line per request naming the share, the path and the fields, written where the server writes its own lines |

Any other word is refused when the configuration is read, naming the share. It
is a setting of SMB: a share whose `protocols` leave SMB out cannot set it.
There is no server-wide default; say it on each share. (A share made through the
admin API is on `ignore`.)

**When is a time unstorable?** A request is judged field by field; one
unstorable field is enough for `refuse` to refuse the whole request and for
`log` to write its line. A time is unstorable when:

1. **CreationTime** is set to a value different from the one the driver reports
   (or the driver reports none): there is no creation-time setter. A value equal
   to the reported one is accepted.
2. **ChangeTime** is sent **alone**, with a value different from the reported
   one. With an access or write time in the same request it is accepted, when
   the driver can set times, because `Chtimes` refreshes the change time.
3. **An access or write time** on a share whose driver cannot set times (no
   `Chtimes`): any real value, equal to the current one or not.

Not decided by the policy: 0, -1 and -2 are never unstorable; -1 on a driver
with `Chtimes` but no `TimesReader` (ufs, btrfs, xfs, zfs images) is always
`STATUS_NOT_SUPPORTED` in every mode, because the value to freeze cannot be
read (a missing capability, not a dropped field); and a request on a
**read-only** share (`read_only`, a device, a chosen partition, a person who
may not write) gets `STATUS_MEDIA_WRITE_PROTECTED` before any of it.

What a share can store depends on its driver, at the versions this release pins:

| Share | CreationTime | ChangeTime alone | Access or write time |
|---|---|---|---|
| directory (osfs) | unstorable unless equal to the reported birth time | unstorable unless equal | stored (a ChangeTime sent with it is accepted) |
| image, driver with `Chtimes`: ext4, ufs, btrfs, xfs, zfs | unstorable unless equal to the reported one (only ext4 reports any: for the others, always) | the same | stored (a ChangeTime sent with it is accepted) |
| image, FAT or exFAT (since v0.43.0) | unstorable unless equal to the reported one (both report one) | the same | stored at the format's resolution: FAT write time 2 s (rounded down) and access time the date only; exFAT write time 10 ms and access time 2 s (a ChangeTime sent with it is accepted) |
| image, HFS+ (since v0.44.0; opt-in since v0.45.1: `hfsplus_writable_max`) | unstorable unless equal to the reported one (it reports one) | the same | stored to the second (a ChangeTime sent with it is accepted) when the share is writable; with the default setting the share is read-only: see "HFS+ image shares" below |
| image, driver without `Chtimes`: NTFS, APFS, ISO 9660, SquashFS | the same (NTFS reports one; the others never) | the same, **also** with an access or write time | **always unstorable** |

The drivers with `Chtimes` are osfs (`osfs.go:383`), ext4 (`metadata.go:93`),
ufs (`metadata.go:63`), btrfs (`fs.go:382`), xfs (`fs.go:521`), zfs
(`metadata.go:94`) and, since v0.43.0, fat32 v0.13.0 and exFAT v0.6.0
(`filesystem.MetadataSetter` in full: their `Chmod` and `Chown` return
`ErrNotSupported`, since FAT has no mode bits or owners); NTFS, APFS, ISO 9660
and SquashFS have none. hfsplus implements `Chtimes`, `Chmod` and `Chown`
(v0.8.0), and since v0.44.0 (hfsplus v0.9.0) an HFS+ image share can be opened
writable, so a time set over SMB is stored there; since v0.45.1 only when the
share sets `hfsplus_writable_max` (see the next section).
`lockedfs.Lock` carries `Chtimes` (and `Chmod`,
`Chown`) exactly when the driver
has it, under the image's one lock. Windows Explorer and `robocopy /COPY:T` send
a CreationTime; Linux `touch -d` and `cp -p` send only access and write times
(the kernel client adds a ChangeTime of "now"): a directory and a driver with
`Chtimes` store those, a driver without it does not.

## HFS+ image shares: read-only unless a share opts in to writing

Since v0.44.0 (hfsplus v0.9.0, go-filesystems/hfsplus#31) a share whose image
holds HFS+ can be **opened for writing**, like FAT, exFAT and ext4: files can be
created, changed and deleted, and a client's `Chtimes`, `Chmod` and `Chown` are
stored. Before, it was opened through `hfsplus.OpenReader`, whose volume is
read-only, so every write failed and a time set over SMB was dropped.

**Since v0.45.1 that is off by default, and it still is.** hfsplus v0.9.0 was not
crash-safe (it held the whole image in memory, rewrote it whole on every
operation and never marked the volume as in use), so v0.45.1 turned writing off
after v0.44.0 and v0.45.0 had written by default (up to 256 MiB). **Since
v0.46.0 (hfsplus v0.10.0, go-filesystems/hfsplus#34)** a writable HFS+ volume is
written **in place**: no copy of the image in memory (an 8 MiB read cache), only
the sectors a commit changes, no 64 GiB ceiling, and each commit marks the volume
as in use (the unmounted and journaled bits are cleared in the first header write
and restored at the end), so a crash is visible to `fsck_hfs -q`, journaled
volumes included. After a failed write the volume refuses further writes
(`ErrVolumeFailed`) until the share is reopened.

It stays **opt-in**, for what hfsplus has not finished: a durable small write
(create, one byte, fsync) takes 12.66 ms at the default durability against 5.13
ms on macOS, about 2.5x slower, and 8.20 ms, 1.6x, at `hfsplus_durability =
"mounted"` (measured at hfsplus v0.12.2, go-filesystems/hfsplus#35; the rest of
the gap is go-filesystems/hfsplus#45, writing journaled volumes through their
journal), and after a crash a journaled volume mounts without its journal until
`diskutil enableJournal`. The default can come back when those are fixed. Until then an HFS+ share is served **read-only** (through
`hfsplus.OpenReader`, with range reads and times as before, marked read-only)
unless it sets `hfsplus_writable_max`:

```hcl
share "mac" {
  image                = "/srv/mac.img"
  hfsplus_writable_max = "256M"   # opt in: the largest image to write; default "0" = never; a number of bytes, or K, M, G, T
}
```

Setting a size accepts the costs above. Since v0.46.0 the size no longer bounds
memory (nothing scales with the image); it stays a size so that a configuration
written for v0.44.0 to v0.45.1 means what it did (a share that said "256M" does
not start writing a 2 TiB image), and a large value such as "1T" is the plain
opt-in. Back up the image first. An image above the size, or of unknown size, is
served read-only too. Each of these opens writes one line naming the image and
the reason, for instance with no setting:

```text
/srv/mac.img is an HFS+ volume and hfsplus_writable_max is 0, the default: HFS+ images are written only when a share sets a size, because a durable small write is about 2.5x slower than on macOS (go-filesystems/hfsplus#45), 1.6x at the "mounted" durability level, and after a crash a journaled volume mounts without its journal until diskutil enableJournal, so mac is read-only
```

and over the size:

```text
/srv/mac.img is an HFS+ volume and it is 1073741824 bytes, over hfsplus_writable_max (268435456 bytes), so mac is read-only
```

### `hfsplus_durability`: when a write is on the medium

hfsplus v0.12.0 (go-filesystems/hfsplus#41) lets a writable volume trade
durability for speed per volume, and a share chooses with `hfsplus_durability`
(go-filesystems/hfsplus#35 measured the gap against macOS at v0.12.2: 2.5x at
the default, 1.6x at `mounted`; the rest is go-filesystems/hfsplus#45):

```hcl
share "mac" {
  image                = "/srv/mac.img"
  hfsplus_writable_max = "256M"
  hfsplus_durability   = "mounted"   # strict (default) | mounted | lazy
}
```

| value | write barriers per commit | what it means |
|---|---|---|
| `strict` (default) | 3 (first write, without data and with data alike, on a volume that was clean when opened); `Sync` 1 | every commit is durable when it returns, and the volume is marked clean between commits. Unchanged since v0.46.0 |
| `mounted` | 2 for the first write, 1 without data, 2 with data; `Sync` 1 | data is written before the metadata that points at it, and the volume stays marked as in use between commits, as TN1150 describes a mounted volume: what macOS does |
| `lazy` | 1 for the first write, 0 after; `Sync` 2 | data is written back with no order. A change is on the medium only when the volume is synced: by a client's flush (SMB FLUSH, NFS COMMIT, SFTP `fsync@openssh.com`, see below), when it is closed, or when a reload changes the level |

It applies to a **writable HFS+ image only** and is ignored, with no error and
no log line, when the share is read-only (the default `hfsplus_writable_max` of
`0`, a size over it, `read_only`, a device, an image with a journal that holds
transactions). An unknown value makes the configuration refuse to load, naming
the share. `mounted` and `lazy` leave the volume marked as not cleanly unmounted
until the volume is synced (a client's flush does that, see below), closed, or a
reload changes the level, so after a crash the next mount runs `fsck_hfs`, and a
journaled volume stays unjournaled until `diskutil enableJournal`. **`lazy` must
not be used for a share that other clients mount at the same time**, nor where
different users share the volume: nothing orders file data before the metadata
that points at it (data-writeback), so after a crash a file may hold stale bytes
of a deleted one, and a crash loses what was written since the volume was last
synced, which the clients were told succeeded unless they flushed. Writable
HFS+ stays opt-in: `hfsplus_durability` does not turn it on.

**A client's flush syncs the volume** (go-fileshare/fileshare#135), under the
image's lock, so at `mounted` and `lazy` the acknowledgement of a flush means the
data is on the medium and the volume is marked clean again. The paths:

| Protocol | Request that syncs | Scope |
|---|---|---|
| SMB | FLUSH on a handle open for writing | the volume |
| NFS | COMMIT; a WRITE that asks for DATA_SYNC or FILE_SYNC | the volume (an UNSTABLE WRITE is answered UNSTABLE, so the client sends COMMIT) |
| SFTP | `fsync@openssh.com` on a handle open for writing | the share under the handle's path only (the sftp module passes the handle's path to `SyncPath`; N writable shares cost one sync, and a failed share B never fails an fsync on share A; a read-only share syncs nothing). A tree whose filesystem has only `Sync` (no `SyncPath`) syncs every writable share of the person in turn |
| WebDAV, S3 | none: they have no flush, and a PUT's response does not wait for a sync | not synced at `lazy` or `mounted` until the volume is synced by another client or closed |

A failed sync is returned to the client as an I/O error (SMB
`STATUS_UNEXPECTED_IO_ERROR`, NFS `NFS3ERR_IO`, an SFTP failure), never as a
success. It stays one where the sync is the volume's or the image's: hfsplus
latches the failure (`ErrVolumeFailed`; go-filesystems/hfsplus#42), and for the
image drivers (fat32, exfat, ext4, ntfs, ufs) the first failed fsync of the image,
whether from the lock wrapper's `Sync` or from a positional file handle's own `Sync`, is
latched until the share is reopened, so a retried flush or COMMIT, on that handle
or any other, is refused too instead of being told its data is durable because
the kernel forgot an fsync error. At
`strict` a flush costs one barrier and finds nothing to do. A share whose
clients never flush (a WebDAV or S3 share, or an SFTP client that does not send
`fsync@openssh.com`) gets `lazy`'s exposure in full.

**What a flush or COMMIT makes durable, by driver** (the five image drivers this
program serves writable, counted from `registerDrivers`: fat32, exfat, ext4, ntfs,
ufs; hfsplus is the sixth; iso9660 and squashfs are read-only):

| Driver | A flush reaches | Truthful because |
|---|---|---|
| hfsplus | `Volume.Sync` | it settles the held writes and marks the volume clean |
| fat32, exfat, ext4 | the handle's own `Sync` (fsync of the image, plus FSInfo for fat32); for a file the driver opened without positional writes, an fsync of the image | the driver writes each change through to the file as it is made |
| ntfs, ufs | an fsync of the image file | the driver writes each change through to the file as it is made (no write-back cache found in its source) |
| a directory share | nothing (`nil`) | its files are the host's; fileshare does not fsync them |

None of these drivers holds file data or metadata back in memory past the call
that wrote it, so an fsync of the image is enough where the driver has no `Sync`
of its own. One thing is held: fat32 keeps its FSInfo free-cluster count in
memory (an advisory hint, written by the file `Sync`, and one a reader may not
trust). A driver that held real writes would have to say so and keep `Sync` nil
rather than return a success.

A reload that changes `hfsplus_durability` changes the open volume in place (the
driver is kept, so no second writer has to take the image lock), after the old
connections are stopped and before the new list of shares is served: a reload
that is refused leaves the level as it was. Leaving a lazier level flushes first;
if that flush fails, one log line says so, the volume stays at its level, and the
share accepts no write until it is reopened (the volume refuses them after a
failed flush).

A **journaled** volume (what `hdiutil create -fs "Journaled HFS+"` and macOS
make) is written only when its journal is empty, which is what a clean unmount
leaves: macOS then has nothing to replay at the next mount. A journal with
transactions in it, or one that cannot be verified, would be replayed over what
this server writes, so hfsplus refuses it (`ErrJournaled`) and **the share opens
read-only instead**, again with one line. To make such a share writable, get the
journal replayed first (mount the image on a Mac and eject it cleanly, or run
`fsck_hfs` on it). While a journaled volume is being written its journaled bit is
cleared; after a crash it stays cleared, so it mounts non-journaled until
`diskutil enableJournal`.

The volume is written through the share's own file descriptor (hfsplus v0.11.0,
`OpenWritableAt`): the file that is already confined and locked, never the image's
name opened again. A size that does not match the volume (`ErrVolumeSize`) opens
the share read-only, with one line.

**Another writer.** A second writer on the same image would corrupt it, as with
any filesystem. A writable open takes an exclusive advisory
`flock` on the image (Linux, macOS and the BSDs); if another process holds it
(a second fileshare on the same image, anything that takes the lock) the share
opens read-only and says so. The lock is advisory: the OS does not take it when
it mounts an image, which is why the next section exists, and on other
platforms there is no lock at all.

A share configured `read_only = true`, a device and a partition are still opened
through `hfsplus.OpenReader` and never try the writable open.

**Do not write an image that is mounted**, here or anywhere else: neither the
server nor macOS knows about the other's changes (hfsplus README). Serve an
image that nothing else has open. Follow-ups: go-filesystems/hfsplus#32.

## A writable image the OS has mounted is served read-only

Since v0.45.0 (Closes #126), before **any** writable image share (FAT32, exFAT,
ext4, UFS, btrfs, XFS, ZFS, HFS+, whatever the driver) is opened for writing,
the server asks the OS whether it has that image attached or mounted. If it
has, the share opens **read-only**, is marked read-only, and the server writes
one line naming the image, the OS's device and mount, and the share:

```text
/srv/disk.img is in use by the OS (/dev/loop3, mounted at /mnt/disk), and a second writer would corrupt it, so disk is read-only
```

The image is matched by device and inode, never by comparing path strings, so a
symbolic link or a hard link to the mounted file is caught too.

| OS | How it is asked |
| --- | --- |
| Linux | `/sys/block/loop*/loop/backing_file` of each loop device (loop(4): what `mount -o loop`, `losetup` and udisks make), compared by device and inode with the image; the mount point is read from `/proc/self/mountinfo` (proc(5)). An attached loop device counts even when nothing is mounted on it. |
| macOS | `hdiutil info -plist` (hdiutil(1)), the `image-path` of each attached image, parsed as XML, bounded by a 15 s timeout. An image attached with `-nomount` counts. |
| FreeBSD, other BSDs, Windows | **Cannot be detected.** The share is writable, as before. |

**When the check itself fails** (no `/sys/block` in a container, `hdiutil`
missing or timing out, output that is not a property list), nobody knows whether
the image is mounted. A share setting decides:

```hcl
share "disk" {
  image               = "/srv/disk.img"
  image_mount_unknown = "read_only"   # the default; "write" serves it writable anyway
}
```

The default is `read_only`: a read-only share is a visible state with a log line
that names its cause, and a person can fix it; a writable share under a mount
corrupts both sides' data, and nobody sees it until later. `write` is for a host
where the check cannot work (a container that has no sysfs) and nobody mounts
images. An image the OS is known to have mounted is read-only whatever this says.

A backing path the check cannot read (permission denied, a symbolic-link loop)
is "could not be judged", not "another image": it goes to the same setting. Only
a path that is not there is skipped, since it cannot be this image. On Linux a
loop device whose backing file was deleted is matched through the kernel's own
record (`LOOP_GET_STATUS64`, loop(4)) when the process may open `/dev/loopN`
(usually the `disk` group), and is otherwise not matched.

**What the check cannot see**

- **A mount made after the share opened the image.** The check runs when an
  image is opened: at start, for a share created through the admin API, and when
  a reload rebuilds the shares (a change of people or lists) and finds the image
  mounted since, in which case that share gets a read-only open of its own. A
  reload that changes nothing does not look again, and nothing watches for a
  later `hdiutil attach` or `mount -o loop`. Stop the share, or restart the
  server, before mounting an image it serves writable.
- **Mounts that go through no loop device or `hdiutil`:** `qemu-nbd -c` (an nbd
  device: the kernel does not record the backing file), FUSE mounts (`fuse2fs`,
  `guestmount`), and a virtual machine or other program that has the image open.
- A Linux loop device attached in another mount namespace, or whose backing file
  was deleted when `/dev/loopN` cannot be opened.
- A share that was made read-only because of a mount stays read-only on a
  reload even if the mount has gone; restart it to open it for writing again.

## SFTP answers requests concurrently

Since `go-filesystems/sftp` v0.9.0 a session answers up to 64 requests at once
(and all sessions together at most 256: a server-wide bound on memory), with
replies sent in the order the requests arrived, which OpenSSH's resume needs,
so a client that pipelines 64 `READ`s — OpenSSH's
`sftp` does — is no longer served one packet at a time. `READ` and `WRITE`
run in parallel through the driver's positional `ReadAt`/`WriteAt`; overlapping
ranges on one file, `OPEN`, `CLOSE` and every metadata request stay in order.
A **directory** share reaches the host's files without a lock of its own, so it
gets the whole gain; an **image** share is still behind the one lock above,
which keeps it correct and keeps it serial. Since v0.38.0 (`go-filesystems/sftp`
v0.11.0) the replies of a burst are written together and the SSH transport
(the `go-filesystems/ssh` fork of `x/crypto/ssh`) flushes once per channel
write instead of once per packet: 32 `write(2)` calls per MiB sent instead of 96.

**NFS** (`go-filesystems/nfs` v0.12.0) gets the same for a **directory** share:
it is exported with `WithConcurrentPathOps()`, the embedder's word that the
driver's read-only path calls (`Stat`, `Open`, `Close`) are safe beside each
other, which `osfs` documents ("safe for concurrent use") and no image driver
does. A READ then takes one shared lock around the attributes, the open, the
`ReadAt`, the close and the post-op attributes, so READs of any connection never
wait for each other, while every mutating call stays exclusive and a WRITE never
overlaps a READ in the driver (a test counts both). An **image** share is not
given the option: it sits behind `lockedfs.LockImage`, and the interface promises only
`ReadAt` and non-overlapping `WriteAt` as concurrent. The decision is the
`share.concurrentPathOps` field, set by `openDirectory` and nowhere else.

To measure it, `FILESHARE_THROUGHPUT_MIB=256 go test -run
TestThroughputAgainstTheHost -v` reads one file through every protocol and
prints it against the host: sftp with 64 requests in flight and with 1, nfs
over 1, 4 and 8 connections, one client and four at once, interleaved rounds,
median. It refuses to run when the 1-minute load average is above 8
(`FILESHARE_THROUGHPUT_FORCE=1` runs it and stamps the table INVALID), and
`FILESHARE_THROUGHPUT_COLD=1` evicts the file from the page cache before each
run on Linux. The comment on the test gives the matching commands for Linux
knfsd, Samba and OpenSSH's `sftp-server`.

## One image, several protocols, one lock

Every server in this family serialises the driver itself, because
[`go-filesystems/interface`](https://github.com/go-filesystems/interface)
promises nothing about concurrent path-based calls — and each of them holds
**its own** lock, knowing nothing about the others. Serving one image over
three protocols at once would therefore have no common lock anywhere, so the
image is wrapped once here and the same wrapper is handed to all of them.

Measured, so as not to overstate it: eight goroutines writing through an
unwrapped fat32 driver under `-race` produce no race today. This is insurance
on a contract, not a reproduction of a defect — ext4 and ntfs are not fat32,
and a driver update is not a thing this program should have to re-audit.

The wrapper carries the optional capabilities through rather than hiding them:
a driver that answers `Opener` gets a locked `File` back, and one whose `File`
answers `WritableFile` keeps its positional writes. The difference between
those and the whole-file fallback was measured at ~70× elsewhere in the family,
so a wrapper that erased them would be a performance defect disguised as
safety.

**Every driver this program serves now reads by range** (since v0.36.0, and since v0.37.0 a
compressed NTFS stream too, read unit by unit:
hfsplus v0.6.0, ntfs v0.4.1, xfs v0.5.0, apfs v0.6.0, btrfs v0.5.0, zfs v0.5.0
and ufs v0.5.0 implement `Opener`; a test fails if one loses it). A READ at 66 MiB
of a 72 MiB file allocates 0 bytes through them (1 MB on zfs) and 75 MB (538 MB
on zfs) through the whole-file read. Two bounds remain as the safety net for a
driver that has no `Opener` (a third-party one, or a future one), added in
v0.34.0 after the audit of 2026-11-05:

- **SFTP.** An open reads nothing; the first read of a handle loads the file
  once, and every handle open on that file shares the bytes, freed when the last
  closes. Memory is the distinct files open, not handles x size (one SFTP
  session may hold 1024 handles). A file over 64 MiB, or one that would take the
  process's snapshots past 512 MiB, is refused (`errSnapshotTooLarge`). Measured
  with 64 handles on an 8 MiB file: 537 MB allocated before, 8.4 MB after.
- **NFS** (go-filesystems/nfs v0.10.0). A READ of a file over 64 MiB through such
  a driver answers `NFS3ERR_IO` instead of loading the file for each request;
  a partial `SETATTR` of the owner (uid alone or gid alone) is refused
  (`NFS3ERR_NOTSUPP`) unless the driver can say the other one, where it used to
  set it to 0.

The remedy for a large file on such a share is a driver that implements
`Opener`, which is read by range. The compressed (LZNT1) streams of a real NTFS
volume are the one case that is still read whole, once, on the first read,
within the driver's data ceiling.

## NFS: parallelism

Client, on Linux:

```sh
mount -t nfs -o vers=3,tcp,port=2049,mountport=2049,nolock,nconnect=8,rsize=1048576,wsize=1048576 \
  host:/share /mnt/share
```

`nconnect=N` opens N TCP connections (Linux allows at most 16). 1 MiB is the
server's READ maximum and the Linux default `rsize`/`wsize`. The test harness
compares `nconnect=1`, `4` and `8`:

```sh
FILESHARE_THROUGHPUT_MIB=256 go test -run TestThroughputAgainstTheHost -v
```

Server: the NFS library allows 32 calls in flight per connection, 128 across the
whole server and 1024 connections, so 128 / 32 = 4 connections already fill the
server-wide budget. `nconnect` beyond 4 helps only while other clients are idle;
several clients with `nconnect=8` share the same 128. These limits are **not
configurable from fileshare today**.

Which shares overlap calls: host directory shares are exported with concurrent
path operations, so READs and WRITEs run in parallel. Disk-image shares (ext4,
btrfs, ... drivers) are serialised by one lock (see "One image, several
protocols, one lock"), so parallelism does not help them.

## Verified

- **macOS** mounts a share over SMB while `curl` is writing to the same image
  over WebDAV, and reads back what WebDAV wrote. Bob's WebDAV write to a share
  he may only read is `403`; a wrong password is `401`.
- **go-smb2** (a client this project did not write) drives twenty concurrent
  reads through SMB while twenty run through WebDAV, under `-race`, in CI.
- The access rules are checked **through every protocol** rather than in the
  configuration alone: alice writes and bob does not, over SMB and over WebDAV,
  and NFS is not offered the share at all.

## S3: a share is a bucket

```hcl
serve "s3" { addr = "0.0.0.0:9000" }
```

The fifth protocol, and the one that makes an image reachable from anything
that speaks object storage — a backup tool, a data pipeline, `rclone`, a
browser’s `fetch()`. Nothing mounts.

```
GET /                      the shares this person may use, as buckets
GET /photos?list-type=2    the files in that share, as keys
GET /photos/holiday.jpg    the file itself, Range and all
```

It is served over the **same per-user tree SFTP uses**, so a share alice may
not use is not a bucket alice can see — and the access rules are applied in
one place rather than copied into a second protocol. A share's
`protocols = [...]` holds here as everywhere: a share that does not name `s3`
is not a bucket for anybody (up to v0.16.7 S3 ignored the list).

**An access key is a user, and the secret key is their password.** SigV4
proves possession by computing an HMAC, so the directory must hold the
password: the same column as NTLMv2, and `check` prints it. An identity
holding only an NT hash serves SMB and **not** S3 — MD4 is not a secret an
HMAC can be built from.

⛔ The secret never leaves the directory. `Identity.Derive` runs the key
schedule over the password and hands back only the result, which is why there
is no `Password()` accessor anywhere in this program.

⛔ The access key is read before any signature is checked, so it is a claim
and nothing is built from it: a key the directory does not know is answered by
one shared server that knows no secret, and only the people the directory
knows get a server of their own — at most 4096 kept at once. Up to v0.16.7
every unsigned request with a fresh key pinned a server and the key itself.

The object API itself is [`go-filesystems/s3`](https://github.com/go-filesystems/s3):
`ListBuckets`, `ListObjectsV2` with prefix and delimiter, `HeadObject`,
`GetObject` with `Range`. Costs **0.1 MB** — SigV4 is stdlib crypto.

## Not yet

**Writes over S3.** `PUT` and `DELETE` answer 403. The library can write, but
a share a person may only read has to refuse them at the same place SFTP
does, and that is not wired yet — refusing is better than a half-written
object. **Multipart upload** is refused by name, so a client falls back to a
single `PUT` rather than failing at the end of a 5 GB one.

## Licence

BSD-3-Clause.

# Accounts and access

For administrators: who may come in, what they may do, how they prove who they are, and how to shut somebody out or get back in yourself.

Signing in and being let in are separate. A password or a GitHub account proves who somebody is. Whether that person has an account, and what the account reaches, is decided here and nowhere else.

The commands on this page run on the controller's machine as root or the service account; [the CLI](cli.md#host-administration) says how. Everything else is done in the web interface or with [the API](api.md).

## Roles

Repositories belong to an **organization** or to a person's own **personal namespace**. A member of an organization has one role in it, and each repository grant names what the member may do there: `read`, `run`, `publish`, `secrets`.

| Role | Repositories | Administration |
|---|---|---|
| Reader | Reads those granted. A `run` grant does nothing | None |
| Operator | Reads and runs those granted | None |
| Organization administrator | Reads, runs and writes secrets in all of the organization's | Members, grants, secrets, service accounts, storage of this organization |
| Service account | Only those granted, within its token's scopes | None |
| Platform administrator | None by being one | The deployment: registration, organizations, pools, workers, settings, accounts |

- `publish` counts together with `run`: jobs of runs the member starts by hand may get a [GitHub token](pipeline-schema.md#github-token-permissions) that writes. For a reader it has no effect.
- `secrets` allows writing secrets and is granted separately, to readers too. Nobody can read a secret back ([secrets](secrets.md)).
- What somebody may not see answers like something that does not exist.
- Every request checks the role and the grant again. A change takes effect at the next one, and open streams are cut when they no longer apply.
- Removing a member takes their grants and their tokens for that organization with them. Adding them again brings neither back.
- The owner of a personal namespace cannot be removed from it.

A platform administrator who is not an administrator of an organization can still change its members, grants, invitations and service accounts, for example to help one that lost its administrator. That takes a fresh [confirmation](#confirm-it-is-you) and a written reason, and the audit log keeps both. It does not open the organization's data; **Join**, at the top of the organization's pages, makes you an administrator there, and is recorded the same way.

An administrator of an organization can look at it as one of its members sees it: **See as this person** in the menu of a member lists the repositories they see, what they may do in each and which grant or role that comes from, and the pages they get. It is a page to read. Nobody can act as somebody else.

## The first administrator

A controller without an administrator is in setup mode. It prints a one-time token to its own log and to the file `setup-token` in its data directory, so only somebody with access to the machine can finish the setup. Open `/setup`, enter the token, and choose the administrator, the registration policy, the name of the deployment and optionally the first organization.

The token works for an hour and a restart makes a new one. Five wrong tokens lock the page for five minutes. From a shell, the same is done with the password on standard input:

```sh
sudo sentinel admin bootstrap --username root < password-file
```

Whichever comes first closes the setup for good. Make a second platform administrator soon: the last one can be neither suspended nor demoted.

```sh
sudo sentinel admin account promote --user bob     # signs bob out; demote withdraws it
```

## Who may come in

| Setting | Values, default first | Meaning |
|---|---|---|
| Registration | `invite-only` | An account needs an invitation, which is also the approval |
| | `approval-required` | Anybody may apply. Without an invitation the account waits for a platform administrator |
| | `closed` | No new accounts, not even with an invitation. Existing ones keep working |
| GitHub installations | `tenant-admins`, `super-admin-only` | Who may connect a GitHub App installation to an organization |

Change them on the registration page or on the machine:

```sh
sudo sentinel admin policy show
sudo sentinel admin policy set --registration approval-required
```

A waiting account can do nothing. Approving lets it sign in. Rejecting is final: the name and the identity stay taken, so the same person cannot apply again. To keep somebody out for a while, [suspend](#shut-somebody-out) them.

### Invite people

An organization administrator invites by email address, also where the GitHub App is installed (but not where [the members come from GitHub](#take-the-members-from-github)), with a role and the repositories the person sees from the start: chosen ones, all there are when they join, or none yet. The person opens the link, proves the address and is a member. An invitation works once, for 7 days unless you choose otherwise (at most 30), and only while the one who sent it is still an administrator there. An organization can send 50 an hour.

Without [mail delivery](configuration.md#email-delivery) the interface shows the link once, for you to pass on. On the machine:

```sh
sudo sentinel admin invite create --tenant acme --role operator --email bob@example.com
sudo sentinel admin invite create --tenant acme --role operator --expires-in 2d > link-secret
sudo sentinel admin invite create --identity github:583231      # an account for exactly this GitHub account
sudo sentinel admin invite list
sudo sentinel admin invite revoke --id inv_...
```

`--identity` takes GitHub's numeric account id, not the login name: names can be changed and reused. It is how somebody without a password gets in, because signing in with GitHub alone creates no account. An invitation made on the machine cannot make a platform administrator a member of an organization; they [join](#roles) on its page.

### Let a mail domain in

With the setting `auto_join`, whoever proves an address in a listed domain joins its organization as a reader ([configuration](configuration.md#domain-auto-join)). It replaces no approval: under `approval-required` the person joins after being approved. It skips platform administrators, people an administrator removed from the organization, and organizations that take their members from GitHub. One that is only connected to GitHub for its repositories is not skipped.

## Email addresses

An account may have one address, and only a proven one counts: it signs in, matches invitations and is exclusive. Anybody can claim an address, so the link alone is not enough to prove it: it also needs the account's password or its open session. Until a new address is proven the old one stays.

- A link works once, for 24 hours. An account gets 5 an hour, and a mailbox at most one message of a kind per minute.
- Sentinel never tells whether an address has an account. Registering a known one looks like registering a new one.
- An account that was registered by address and never proved it is removed after 7 days, unless it holds something by then.

Without mail delivery, or when a message does not arrive:

```sh
sudo sentinel admin account email-link --user alice@example.com > link
sudo sentinel admin account email-verify --user alice       # you vouch for the address
```

## Organizations

Only platform administrators create organizations, for others too. A name is used once in a deployment, so whoever could choose one would learn from "taken" [which others there are](tenancy.md). Names are 2 to 63 lower-case letters, digits and hyphens and cannot be changed.

```sh
sudo sentinel admin tenant create --slug acme
```

### Take the members from GitHub

An organization that is connected to a GitHub organization's App installation can follow its membership. Switch it with **Change** on the organization's Members page, with [`PUT /tenants/{slug}/membership-source`](api.md), or on the machine:

```sh
sudo sentinel admin source github-backing --tenant tnt_...          # --off returns to managing members here
```

It works for people who linked their GitHub account, and needs the App's organization permission **Members: read**.

| On GitHub | In Sentinel |
|---|---|
| Organization owner | Organization administrator |
| Member | Operator |
| Invited, removed or unknown | Not a member |
| Repository role `admin` | `read`, `run`, `publish`, `secrets` |
| `maintain`, `write` | `read`, `run`, `publish` |
| `triage`, `read` | `read` |

Members, roles, grants and invitations can then no longer be edited in Sentinel; service accounts still can. Existing members are checked against GitHub after the switch. You need a linked GitHub account yourself if you are a member, so that you do not lock yourself out.

A removal on GitHub counts as soon as its webhook arrives. Without webhooks it is noticed within an hour. When GitHub cannot be asked, because of an outage, a rate limit or a missing permission, people keep what they have for 24 hours after the last confirmation and nobody gets anything new. The organization's page shows when GitHub last confirmed you.

### Which workers an organization uses

A pool of workers is either **dedicated** to one organization or **shared**. A shared pool runs jobs only of organizations it was opened to. Closing it stops new jobs at once; running ones finish.

```sh
sudo sentinel admin pool create --name shared-linux
sudo sentinel admin pool create --name acme-builders --tenant acme
```

Open a shared pool to an organization on the pools page. What organizations that share machines can notice of each other, and how to give each a fixed share, is in [several organizations](tenancy.md).

## Sign in

**With a password.** Use the username or a proven address. Passwords have 12 to 256 bytes and no other rules. After ten wrong attempts the client that made them is refused for 15 minutes; the account's owner can still sign in from elsewhere. Forty, from any number of clients, lock the account for as long. Changing a password signs out everywhere, clients authorized with `sentinel auth login` included.

**With GitHub.** GitHub's page names the [App](github-app.md#whose-app) a person signs in through, so a sign-in belongs to an organization. One with an App of its own has its own sign-in address, `/login?organization=` and 32 random characters. Its administrators find it on the organization's GitHub page and give it to their members; invitations lead there by themselves. If it got to somebody it was not for, renew it there: the old one stops working, and nobody is signed out. The general page has the button only if there is a shared App. It does not say which organizations there are, and the name of one in place of the characters is answered like any other text.

A browser remembers for 30 days how somebody signed in with it: with a password, through the shared App, or through the App of which organization. When their session has run out and they open a link to a run, the sign-in page has the right button. It keeps the random characters and no name, and only after a sign-in that succeeded. Signing out forgets it. On a computer that others use, sign out.

Sentinel reads only the numeric account id, asks for no permission and keeps no GitHub token. It signs in an account that is already linked, or one an invitation names. An existing account links GitHub on its account page, separately for each App. No command can do that, because whoever could type an id could sign in as anybody. Unlinking is done on the machine:

```sh
sudo sentinel admin identity list --user alice
sudo sentinel admin identity unlink --user alice --provider github
```

**What an organization's sign-in opens.** An organization controls its own App, so its word counts for that organization and no other. A session from its address reaches that organization alone, even if the person belongs to several or administers the platform, and shows nothing of the others. It stays one account. In such a session the account's password, address, second factor and GitHub links cannot be changed. To reach everything, sign in with a password or through a shared App; to reach another organization, use its address.

A session ends after 8 hours without use, and after 7 days in any case. The account page lists the browsers you are signed in with, with their address and when they were last seen, and signs any of them out.

## Second factor

Everybody can add an authenticator app on their account page and gets ten recovery codes, each good for one use. An account with a password gives it first. An account that has only GitHub must have signed in within the last 10 minutes. A platform administrator without a password needs an authenticator app, because nothing else can confirm the changes below.

Five wrong codes end the session. Ten end all sessions of the account and refuse every code for 15 minutes, recovery codes included.

When the device and the codes are lost, remove the factor on the machine. That also signs the account out:

```sh
sudo sentinel admin mfa disable --user alice
```

### Confirm it is you

Changes that decide who gets in ask for a fresh code, or for the password if the account has no second factor. It counts for 10 minutes. The password you just signed in with, or set in the first-run setup, counts as given; the code of a second factor is still asked for. After a sign-in with GitHub nothing counts yet. A token can never confirm, so a stolen one cannot make these changes.

| Who | Change |
|---|---|
| Anybody, on their own account | Link GitHub; replace recovery codes; change the password when a second factor is set; replace a proven address when the session is older than 10 minutes |
| Organization administrators | Make or invite an administrator; create the organization's GitHub App; anything about service accounts; follow GitHub's membership; open a pull request in the repository; give a secret with [fewer approvals](secrets.md#only-for-jobs-that-somebody-approved) than before; authorize a client for `tenant:admin` |
| Platform administrators | Registration policy and settings; reactivate an organization; reject an approved account; create the shared GitHub App; enroll a worker, change its limits; authorize a client for `platform:admin`; act in an organization they do not administer, with a reason |

**What cannot be taken back asks each time**, however recent the last confirmation is. Two dialogs: the first says what goes, the second has the name typed in and asks for the password, and for a code where there is a second factor. An account that only signs in with GitHub needs an authenticator app for these. They are: deleting logs or artifacts, a shorter time for keeping them, deleting a secret, removing a repository, a GitHub App or a worker, suspending an organization, and installing a release.

Commands on the machine need no confirmation: whoever can run them already has the database.

## Service accounts and tokens

For automation, create a **service account** in the organization, grant it repositories, and issue a token with the scopes it needs. It belongs to that organization, is never an administrator, and its token ends after 30 days unless you choose otherwise (1 hour to 90 days). The refresh token is shown once.

A token that replaces credentials on a schedule needs the scope `secrets:write`, an account that is an operator, and `secrets` access to the repository. It can set and bind that repository's secrets; those of the whole organization stay with its administrators.

On the machine that uses the token:

```sh
sentinel auth login --server https://ci.example.com --grant-file agent.token
```

Ending a session, or all of an account's, also ends the service tokens that were issued from it.

People authorize the CLI and coding agents with their own account ([CLI](cli.md), [MCP](mcp.md)); the account page lists and withdraws those.

A fixed token for a script, which cannot be renewed, is made on the machine. It acts as the account, capped to the scope, and lasts 30 days unless stated, at most 90:

```sh
sudo sentinel admin token issue --user alice --name backup-check --scope read --tenant acme --repo app --expires-in 7d > token
sudo sentinel admin token list --user alice
sudo sentinel admin token revoke --id tok_...
```

Scopes are `read`, `run`, `publish`, `secrets`, `tenant-admin` and `platform-admin`. A scope is a ceiling: the token never does more than the account may at that moment. The token goes to standard output and is not stored, so it cannot be shown again.

## Shut somebody out

| To stop | Do | It ends |
|---|---|---|
| One session | `sentinel admin session list --user alice`, then `session revoke --user alice --id ses_...` | That session and the service tokens issued from it |
| Everything an account has open | `sentinel admin session logout-all --user alice` | All sessions, and the service tokens issued from them |
| An account | `sentinel admin account suspend --user alice` | Sessions, tokens and authorized clients, at once |
| A member of one organization | Remove the member | Membership, grants and tokens for that organization |
| An authorized client | `sentinel admin oauth-client disable --client ID` | All of that client's tokens |
| An organization | Suspend it on the organizations page | Its tokens, invitations and schedules; waiting jobs are canceled, running ones are told to stop |

`sentinel admin account reactivate` and reactivating an organization let them in again. What was revoked stays revoked and what was canceled has to be run again. Runs, logs and artifacts are kept.

## Get back in

```sh
sudo sentinel admin recover --username root < new-password-file
```

This sets a new password, lifts both lockouts and signs the account out everywhere. It works while GitHub or mail delivery is down. A lost second factor is removed with `mfa disable`, above. `sudo sentinel admin status` shows whether an administrator exists and the last entries of the audit log.

## The audit log

The audit page and `GET /api/v1/admin/audit` show sign-ins, refusals and administrative changes, with who did it and whether it was done on the machine. Entries cannot be changed or deleted. They hold names and identifiers, never passwords, tokens or email addresses.

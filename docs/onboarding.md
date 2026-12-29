# From an empty machine to the first run

You need a Linux machine with systemd for the controller, a name that leads to it (`ci.example.com` below), and a machine for jobs, which can be the same one.

## 1. Install the controller

Download the server package of the release for the machine's architecture and check it ([releasing](releasing.md)). Then:

```sh
tar -xzf sentinel-<version>-x86_64-linux-server.tar.gz
sudo sentinel-*/bin/sentinel server install --public-url https://ci.example.com --caddy --with-packages
```

```text
checked   Ubuntu 24.04, x86_64, systemd, git, ports free
placed    sentinel 0.2.0-1f0c…
started   sentinel-server.service
started   sentinel-web.service
proxy     Caddy answers for ci.example.com. It obtains the certificate once the name leads here and ports 80 and 443 are open
workers   connect to port 7443; open it in this machine's firewall
backup    none yet: name a directory on another disk in /etc/sentinel/server.toml (docs/operate.md)
setup     https://ci.example.com/setup
token     5f0e…   (works for an hour; a restart of the service writes a new one to /var/lib/sentinel/setup-token)
```

`--with-packages` installs what the machine lacks of Git, an SSH client, libatomic (which Node needs) and Caddy; without it, the installer names what is missing and stops. Leave `--caddy` out if you have a reverse proxy already: the installer then prints what to put into it ([behind Coolify](coolify.md)). [Deployment](deployment.md) says what is on the machine and what the options are.

## 2. Set it up

Open the setup link, paste the token, and choose the administrator, who may register, and the first organization. From a shell instead:

```sh
printf '%s' "$PASSWORD" | sudo sentinel admin bootstrap --username root
sudo sentinel admin tenant create --slug acme
```

## 3. Connect repositories

**GitHub.** Under GitHub App, one click registers an App of your own, and installing it on GitHub brings its repositories in ([GitHub App](github-app.md#the-flow)). GitHub has to reach `https://ci.example.com`.

**Any other Git server.** Approve its host, then bind each repository; the binding is described in [sources](sources.md#commands):

```sh
sudo sentinel admin settings set source_destinations '["https://git.example.com"]'
sudo sentinel admin source create --tenant tnt_… --name app
sudo sentinel admin source bind --repo rep_… --expected 0 < binding.json
sudo sentinel admin source hook-token --repo rep_…      # for examples/hooks/post-receive
```

## 4. Add a machine

On the Workers page choose **Add a worker** and paste the command it shows on the machine. The page says when it is ready ([workers](workers.md)).

Choose there whether jobs may use the network. They have none by default, and most projects download their dependencies. Allow it if you trust the code that will run; you can change it later on the machine with `sudo sentinel-worker job-network egress --with-packages`, or `none`.

The organization needs a pool; the page makes one, or `sudo sentinel admin pool create --name default --tenant acme`.

## 5. Run something

The repository's page offers a pipeline that fits its files ([first pipeline](sources.md#the-first-pipeline)). Commit it as `.sentinel.yml` and push. For a Rust project without a cache ([pipelines](pipeline-schema.md)):

```yaml
schema: 1
on: [push, pull_request]
jobs:
  test:
    image: rust:1
    runs_on: {labels: [egress]}  # a worker whose jobs may use the network
    env:
      HOME: /tmp
    steps:
      - id: test
        run: cargo test
```

`sentinel pipeline validate .sentinel.yml` checks it on any machine. The run is on the first page a few seconds after the push. If it is not, `sudo sentinel admin intake list --repo rep_…` says what became of the push.

## 6. Before you rely on it

- **Back up** to another disk or machine, keep `master.key` somewhere else, and restore once to see that it works ([backup](operate.md#back-up)).
- **Watch** `/api/v1/ready` and the metrics ([monitoring](operate.md#metrics)).
- **Sign in from the command line** with `sentinel auth login --server https://ci.example.com` ([CLI](cli.md#authentication-and-profiles)), and from an MCP client ([MCP](mcp.md)).
- **Know the limits**: [support limits](../README.md#what-it-does).

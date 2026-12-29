# Behind Coolify

For a machine on which Coolify already runs. Its proxy, Traefik or Caddy, holds ports 80 and 443 in a Docker container, and the controller goes behind it instead of behind a proxy of its own. Nothing of what Coolify serves changes, and nothing of it is restarted.

The controller and the web interface listen on loopback only, and a container does not reach the loopback of its host. So the proxy gets a Docker network that holds nobody else, and systemd passes on what comes from there:

```text
browser, GitHub ── 443 ──> coolify-proxy ── network "sentinel" ──> 172.30.71.1:7080, :7081 ──> 127.0.0.1
workers ── 7443 ──────────────────────────────────────────────────────────────────────────> controller
```

| Who | Reaches |
|---|---|
| The proxy | The controller and the web interface |
| Other containers, those of Coolify's applications included | Neither. The kernel takes connections to these ports from the bridge `sentinel0` alone |
| The internet and the machine's own networks | Neither. They get to the proxy, over HTTPS, and to port 7443, which has a TLS of its own |

## Set up

1. **Install the controller** without `--caddy`. The DNS record of the name has to lead to this machine.

   ```sh
   sudo sentinel-*/bin/sentinel server install --public-url https://ci.example.com
   ```

   The files used below are then in `/etc/sentinel/proxy/coolify/`, with your name in them. The setup page opens once the last step is done.

2. **Make the network and the way to it.**

   ```sh
   sudo docker network create --internal --subnet 172.30.71.0/29 --gateway 172.30.71.1 --opt com.docker.network.bridge.name=sentinel0 sentinel
   sudo cp /etc/sentinel/proxy/coolify/sentinel-bridge@.socket /etc/sentinel/proxy/coolify/sentinel-bridge@.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now sentinel-bridge@7080.socket sentinel-bridge@7081.socket
   ```

   If 172.30.71.0/29 is taken, choose another network and write its address into the socket file and into the file of step 4.

3. **Put the proxy into it.** The proxy keeps running, and the sites behind it stay up:

   ```sh
   sudo docker network connect sentinel coolify-proxy
   ```

   Coolify makes the container anew when the proxy is restarted or updated, and then only its own configuration counts. So open *Servers > your server > Proxy > Configuration*, add the marked lines, and save. There is no need to restart. The service is called `caddy` instead of `traefik` where Caddy runs.

   ```yaml
   services:
     traefik:
       networks:
         - coolify
         - sentinel          # add
   networks:
     coolify:
       external: true
     sentinel:               # add
       external: true        # add
   ```

4. **Add the site.** Under *Proxy > Dynamic Configurations*, add a file and paste one of these:

   | Proxy | Name | Content |
   |---|---|---|
   | Traefik | `sentinel.yaml` | `/etc/sentinel/proxy/coolify/sentinel.yaml` |
   | Caddy | `sentinel.caddy` | `/etc/sentinel/proxy/coolify/sentinel.caddy` |

   The proxy obtains the certificate by itself, as for Coolify's own sites.

   Coolify has Caddy load the file when you save it. If you copy it to `/data/coolify/proxy/caddy/dynamic/` by hand, check it and load it yourself. No site goes down meanwhile:

   ```sh
   sudo docker exec coolify-proxy caddy validate --config /dynamic/Caddyfile --adapter caddyfile
   sudo docker exec coolify-proxy caddy reload --config /config/caddy/Caddyfile.autosave
   ```

   Take a file that `validate` rejects out again at once: with it the proxy would not start the next time.

5. **Open the port of the workers**, 7443, in the firewall of the hosting provider. With `ufw` on the machine, the bridge needs a rule too, because `ufw` also stops containers on their way to the host:

   ```sh
   sudo ufw allow 7443/tcp
   sudo ufw allow in on sentinel0 to 172.30.71.1 port 7080,7081 proto tcp
   ```

   Open neither 7080 nor 7081 to anybody else. If all workers are in a private network, install with `--listen` and that network's address, and leave 7443 shut ([workers](workers.md#only-on-a-private-network)).

Then open `https://ci.example.com` and [set up](accounts.md#the-first-administrator) the administrator.

## What to know

- **Client addresses.** Both proxies replace the `X-Forwarded-For` a client sends, and the controller believes loopback alone. If you gave Traefik `forwardedHeaders.trustedIPs`, for example because the name goes through Cloudflare, the controller sees the address of the last hop before Traefik, and everybody behind it shares one allowance.
- **Slow uploads.** Traefik ends a request that takes more than 60 seconds to arrive. An upload is sent in chunks of 8 MiB, so a client below about 1.1 Mbit/s needs `--entrypoints.https.transport.respondingTimeouts.readTimeout=10m` among the commands of the proxy.
- **`ufw` does not cover Docker.** Ports that containers publish are open whatever `ufw` says, that of Traefik's dashboard, 8080, included. Shut them at the hosting provider ([Coolify](https://coolify.io/docs/knowledge-base/server/firewall)).
- **Workers on the same machine** share it with your applications; [cap what jobs may use](workers.md#beside-other-services).

## When it does not answer

| You see | Cause |
|---|---|
| 502 from Traefik or Caddy | `systemctl status sentinel-server sentinel-web` first. A refused connection to 172.30.71.1 means that the sockets are not there: `systemctl status sentinel-bridge@7080.socket` |
| 504, or no answer for long | The firewall stops the proxy: the `ufw` rule of step 5 |
| 404, or a page of Coolify | The proxy did not take the file: *Proxy > Logs* |
| `no such device`, or `network sentinel not found` | The network was deleted: step 2, then step 3 |

## Take it away

Delete the dynamic configuration and the lines of step 3, then:

```sh
sudo docker network disconnect sentinel coolify-proxy
sudo systemctl disable --now sentinel-bridge@7080.socket sentinel-bridge@7081.socket
sudo systemctl stop sentinel-bridge@7080.service sentinel-bridge@7081.service
sudo rm /etc/systemd/system/sentinel-bridge@.socket /etc/systemd/system/sentinel-bridge@.service
sudo systemctl daemon-reload
sudo docker network rm sentinel
```

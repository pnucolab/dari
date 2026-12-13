# DARI site satellite

A building (site) with its own private NFS network gets one **satellite**: a small Docker host on
that network that runs

- `ldap`: a **read-only replica** of the central directory (OpenLDAP syncrepl, refreshAndPersist).
  The building's compute and storage nodes use it as their first LDAP server
  (`ldaps://<SATELLITE_IP>`), with the central LDAPS as fallback, so logins keep working when the
  link to the central DARI is down.
- `site` (`dari site`): fetches the site configuration from the central DARI every minute and
  applies it. That covers the replica's syncrepl directive and node ACLs, the site-to-site
  WireGuard interface `dari-site`, routes to the other buildings' site networks, and an nftables
  forwarding policy. It keeps the last good configuration when the central DARI is unreachable.

Traffic between buildings is **routed, not NATed**: a compute node in building A reaches the
storage server in building B at the server's real site address. The storage server sees the
node's real address, so the per-node NFS exports keep working. Only NFS (TCP 2049), ICMP and the
ports in **Admin > Settings > site forward ports** are forwarded between site networks. The site
network that holds the central DARI host (`central_nfs_ip`) may reach the others on any port.

## Requirements

- Linux host with the **wireguard** kernel module (any kernel ≥ 5.6) and Docker with Compose v2.
- An address on the building's site network inside the site's NFS subnet (`SATELLITE_IP`). The
  nodes route the other buildings' subnets via this address (delivered by the node packages).
- UDP port of `SITE_ENDPOINT` (default 51820) reachable from the other satellites.
- **IPv4 forwarding enabled before Docker starts**. When Docker enables forwarding itself, it sets
  the iptables `FORWARD` policy to `DROP`, which also drops the routed site traffic:

  ```bash
  echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/90-dari-site.conf
  sudo sysctl --system
  # or, with Docker ≥ 28: keep the FORWARD policy as is
  #   /etc/docker/daemon.json: { "ip-forward-no-drop": true }
  sudo systemctl restart docker
  ```

  `dari site` logs a warning when it finds the `DROP` policy.
- Outbound HTTPS to the central DARI, with a post-quantum key exchange (Caddy offers
  `X25519MLKEM768` by default). Also outbound LDAPS (636) to the central LDAP (`LDAP_PUBLIC_URI` of
  the central DARI).

## Setup

1. Central DARI, **Admin > Sites**: create the site (name and NFS subnet, e.g. `192.168.10.0/24`).
   The site's **API key is shown once**. "Rotate key" issues a new one and invalidates the old
   one; the satellite also gets a new replication password then.
2. On the satellite host:

   ```bash
   cd site
   cp .env.example .env      # DARI_URL, SITE_KEY, SATELLITE_IP, SITE_ENDPOINT, LDAP_DOMAIN/BASE_DN
   docker compose up -d --build
   docker compose logs -f
   ```

   The images are built from `../ldap` and `../server`, so check out the whole repository.
3. On first start the satellite:
   - generates its WireGuard key (`data/site/wg.key`, root 0600);
   - generates the replica's ML-DSA-65 CA and certificate (for `SATELLITE_IP`);
   - registers its public key, replica CA, endpoint and site address with the central DARI;
   - starts replicating.

   The Sites page then shows the endpoint, the replica CA fingerprint, the replica's contextCSN,
   the last contact and the tunnel handshakes.
4. Point the building's nodes at the satellite. Give each server the site and its NFS IP in
   **Admin > Servers**. The node packages then receive `ldaps://<SATELLITE_IP>` first in their LDAP
   URI list, the replica CA in their CA bundle, and routes to the other buildings via
   `SATELLITE_IP`.
5. If the central DARI host is on a site network itself, set **Admin > Settings > central NFS
   IP** to its address there. Also start the central stack with `COMPOSE_PROFILES=sites`: the
   `site-routes` service routes the other buildings' subnets via that building's satellite, so VPN
   users (masqueraded to the host) and the DARI host reach servers in every building.

### Endpoint and address semantics

- `SITE_ENDPOINT` (`host:port`, IPv6 as `[addr]:port`) is what the satellite registers. An endpoint
  set by an admin on the Sites page takes precedence, for example a public NAT address. Clearing
  it there falls back to the registered one. The port is also the WireGuard listen port.
- `SATELLITE_IP` must lie inside the site's NFS subnet. It is the replica's LDAPS address (and
  certificate SAN) and the gateway the nodes use.
- The overlay addresses of `dari-site` come from `WG_SUBNET` of the central DARI (one per site),
  and each pair of sites shares a pre-shared key. The site subnets themselves are routed over the
  tunnel as they are.

## Security notes

- The replica holds the **password hashes** (`{ARGON2}`) of every user and the node service
  accounts. `data/ldap_data` and `data/ldap_config` are mode 0700 (owned by the container's `ldap`
  user); keep the satellite host as protected as the central DARI host.
- The replica is read-only. Nodes bind to it with their own per-node DN, and the ACLs come from the
  central DARI (same per-node rules as on the central LDAP, restricted to this site's nodes).
  Password-policy failures and lockouts from failed logins are recorded locally. Administrative
  locks (deactivation) replicate from the central DARI.
- The replication account `cn=site-<id>,ou=sites` can only read the replicated subtrees
  (`ou=users`, `ou=groups`, `ou=nodes`, `ou=policies`). Guests (`ou=guests`) and the site accounts
  are not replicated. Its password is issued by the central DARI, travels only inside the
  authenticated HTTPS config response and is renewed when the site key is rotated.
- Syncrepl to the central LDAP is TLS 1.3 with the ML-KEM hybrid groups only
  (`tls_ecname=X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024`) and the central CA pinned
  (`tls_reqcert=demand`). The replica's own LDAPS is post-quantum only, like the central one.
- `data/site/config.json` (the last good configuration) contains the replication password and the
  WireGuard pre-shared keys: root 0600.

## Behaviour when the central DARI is unreachable

- Logins on the building's nodes keep working against the replica, with the last replicated
  state. New users, password changes and deactivations arrive once the link is back. syncrepl
  retries every 5 s, then 30 s.
- `dari site` keeps applying the last good configuration, including after a restart, so the
  tunnels, routes and firewall stay up. Tunnels to other buildings do not depend on the central
  DARI.

## Data (`./data`)

| path | content |
|---|---|
| `site/` | `wg.key` (WireGuard private key), `config.json` (last good configuration), `applied.json` |
| `replica/` | `central-ca.pem` (CA of the central LDAPS, for syncrepl) |
| `ldap_data/`, `ldap_config/` | the replica (0700) |
| `ldap_certs/` | replica CA (+ key) and server certificate (ML-DSA-65); `ca.crt` is registered with the central DARI and handed to the nodes |

## Troubleshooting

```bash
docker compose logs -f site ldap
docker compose exec site wg show dari-site
docker compose exec site nft list table inet dari_site
ip route show proto 222                        # routes managed by dari site
docker compose exec ldap ldapsearch -Q -Y EXTERNAL -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi \
    -s base -b dc=example,dc=org contextCSN       # compare with the central LDAP
echo Q | openssl s_client -connect "$SATELLITE_IP":636 -groups X25519MLKEM768   # replica LDAPS
```

- **`replica: … HTTP 401`**: the site key is wrong or was rotated. Update `SITE_KEY`.
- **Replica empty, slapd log shows `syncrepl … TLS` errors**: the central LDAP must be reachable on
  636 at the central `LDAP_PUBLIC_URI` host, and its certificate must match that name.
- **Tunnel has no handshake**: check the endpoints on the Sites page and UDP reachability. Both
  satellites need each other's endpoint (at least one side must be reachable).
- **Routed traffic dropped**: see the `FORWARD` policy note under Requirements.

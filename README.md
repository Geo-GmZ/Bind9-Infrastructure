# BIND9 DNS Farm Deployment Guide
## Hidden Primary + Secondary + Resolver Architecture with VRRP Redundancy

This guide walks through deploying a production-style DNS farm using **BIND9**, structured as:

- A **hidden primary** — holds the authoritative zone data, never queried directly by the public, only reachable by secondaries.
- A **secondary cluster** (2+ nodes) — public-facing authoritative servers, replicated from the hidden primary via zone transfers, made highly available with **VRRP** (via `keepalived`).
- A **resolver cluster** (2+ nodes) — recursive resolvers for internal clients, also made highly available with **VRRP**.

All zone transfers are secured with **TSIG**, and both critical tiers (secondaries and resolvers) get a floating VIP so a node failure is transparent to clients.

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Prerequisites & Node Inventory](#2-prerequisites--node-inventory)
3. [Step 1 — Hidden Primary Setup](#3-step-1--hidden-primary-setup)
4. [Step 2 — Secondary Servers Setup](#4-step-2--secondary-servers-setup)
5. [Step 3 — VRRP for the Secondary Cluster](#5-step-3--vrrp-for-the-secondary-cluster)
6. [Step 4 — Resolver Setup](#6-step-4--resolver-setup)
7. [Step 5 — VRRP for the Resolver Cluster](#7-step-5--vrrp-for-the-resolver-cluster)
8. [Testing & Validation](#8-testing--validation)
9. [Security Hardening Checklist](#9-security-hardening-checklist)
10. [Monitoring & Logging](#10-monitoring--logging)
11. [Appendix — Full Sample Configs](#11-appendix--full-sample-configs)

---

## 1. Architecture Overview

**Design principles:**

- The primary is *hidden*: it does not appear in any `NS` record and is not reachable from the public internet — only the secondaries (and your management network) can talk to it.
- Secondaries are the only servers advertised in `NS` records / registrar glue.
- Resolvers are internal-only, used by LAN clients for recursive lookups (never authoritative, never open to the internet).
- Each critical tier has 2 nodes sharing a **VRRP virtual IP (VIP)** managed by `keepalived`. Clients/registrars only ever point at the VIP, not individual node IPs.

```mermaid
graph TB
    subgraph HP["Hidden Primary (not advertised, mgmt-network only)"]
        P["Primary NS<br/>10.0.0.10"]
    end

    subgraph SEC["Secondary Cluster — VIP 10.0.1.100"]
        S1["ns1 (Secondary)<br/>10.0.1.11 — MASTER"]
        S2["ns2 (Secondary)<br/>10.0.1.12 — BACKUP"]
    end

    subgraph RES["Resolver Cluster — VIP 10.0.2.100"]
        R1["resolver1<br/>10.0.2.11 — MASTER"]
        R2["resolver2<br/>10.0.2.12 — BACKUP"]
    end

    Internet(("Internet<br/>Public Clients"))
    LAN(("Internal LAN<br/>Clients"))
    Root(("Root / TLD<br/>Servers"))

    P -- "AXFR/IXFR + TSIG + NOTIFY" --> S1
    P -- "AXFR/IXFR + TSIG + NOTIFY" --> S2

    Internet -- "queries VIP:53" --> S1
    S1 -. "VRRP failover" .-> S2

    LAN -- "queries VIP:53" --> R1
    R1 -. "VRRP failover" .-> R2

    R1 -- "recursive queries" --> Root
    R2 -- "recursive queries" --> Root
```

**Why hide the primary?**
- It removes the single most valuable target from public reach — nobody can attempt a zone transfer, DoS, or exploit attempt against it directly.
- All writes/edits happen on one controlled node, avoiding split-brain zone data.
- Secondaries can be freely rebuilt, scaled, or rotated without ever touching the source of truth.

---

## 2. Prerequisites & Node Inventory

- OS: Debian/Ubuntu (commands below assume `apt`; adjust for RHEL/`dnf` if needed).
- Packages: `bind9`, `bind9utils`, `bind9-dnsutils`, `keepalived`.
- All nodes time-synced (NTP) — TSIG is time-sensitive.
- A management network/VLAN that only the primary and secondaries can reach (for zone transfers).

| Role | Hostname | IP | Notes |
|---|---|---|---|
| Hidden Primary | ns-primary | 10.0.0.10 | Not in any NS record, mgmt-net only |
| Secondary 1 | ns1 | 10.0.1.11 | Public-facing, VRRP MASTER |
| Secondary 2 | ns2 | 10.0.1.12 | Public-facing, VRRP BACKUP |
| Secondary VIP | ns-vip | 10.0.1.100 | Published in NS / glue records |
| Resolver 1 | resolver1 | 10.0.2.11 | Internal only, VRRP MASTER |
| Resolver 2 | resolver2 | 10.0.2.12 | Internal only, VRRP BACKUP |
| Resolver VIP | resolver-vip | 10.0.2.100 | Configured in clients'/DHCP DNS settings |

Install the base packages on every node:

```bash
sudo apt update
sudo apt install -y bind9 bind9utils bind9-dnsutils keepalived
```

---

## 3. Step 1 — Hidden Primary Setup

### 3.1 Generate a TSIG key (used for all zone transfers)

Run once, on the primary:

```bash
tsig-keygen -a hmac-sha256 transfer-key > /etc/bind/transfer.key
cat /etc/bind/transfer.key
```

Copy the resulting `key "transfer-key" { algorithm hmac-sha256; secret "..."; };` block — you'll paste it, unchanged, on the primary and every secondary.

### 3.2 `/etc/bind/named.conf.options` on the primary

```conf
key "transfer-key" {
    algorithm hmac-sha256;
    secret "PASTE_THE_GENERATED_SECRET_HERE";
};

acl "secondaries" {
    10.0.1.11;   // ns1
    10.0.1.12;   // ns2
};

options {
    directory "/var/cache/bind";

    // Hidden primary: never answers recursive or public queries
    recursion no;
    allow-query { none; };          // no one queries the primary directly
    allow-query-cache { none; };

    // Only secondaries may pull zone data
    allow-transfer { !any; };        // global default: deny
    also-notify { 10.0.1.11 key transfer-key; 10.0.1.12 key transfer-key; };

    listen-on { 10.0.0.10; };        // bind only to the mgmt interface
    listen-on-v6 { none; };

    dnssec-validation auto;
};
```

### 3.3 `/etc/bind/named.conf.local` on the primary

```conf
zone "example.com" {
    type master;
    file "/etc/bind/zones/db.example.com";
    allow-transfer { key transfer-key; secondaries; };
    also-notify { 10.0.1.11 key transfer-key; 10.0.1.12 key transfer-key; };
    notify yes;
};
```

### 3.4 Sample zone file `/etc/bind/zones/db.example.com`

```dns
$TTL 3600
@   IN  SOA  ns1.example.com. hostmaster.example.com. (
                2026070801 ; serial (yyyymmddnn)
                3600       ; refresh
                900        ; retry
                1209600    ; expire
                3600 )     ; negative TTL

@       IN  NS   ns1.example.com.
@       IN  NS   ns2.example.com.

ns1     IN  A    10.0.1.100
ns2     IN  A    10.0.1.100
www     IN  A    203.0.113.10
```

> Note: the zone's `NS` and glue records point only at the **secondary VIP infrastructure** — the primary's IP never appears anywhere public.

Restrict firewall access to the primary so **only** the secondary IPs can reach port 53:

```bash
sudo ufw allow from 10.0.1.11 to any port 53
sudo ufw allow from 10.0.1.12 to any port 53
sudo ufw deny 53
```

Reload and check:

```bash
sudo named-checkconf
sudo named-checkzone example.com /etc/bind/zones/db.example.com
sudo systemctl restart bind9
```

---

## 4. Step 2 — Secondary Servers Setup

Repeat on **ns1** and **ns2** (10.0.1.11 / 10.0.1.12).

### 4.1 `/etc/bind/named.conf.options`

```conf
key "transfer-key" {
    algorithm hmac-sha256;
    secret "PASTE_THE_SAME_SECRET_AS_PRIMARY";
};

options {
    directory "/var/cache/bind";
    recursion no;                 // authoritative-only, no recursion for the public
    allow-query { any; };         // public queries allowed
    allow-transfer { none; };     // no further transfers downstream (unless you add tertiaries)
    dnssec-validation auto;
};
```

### 4.2 `/etc/bind/named.conf.local`

```conf
zone "example.com" {
    type slave;
    file "/var/cache/bind/db.example.com";  // secondaries store their own copy
    masters { 10.0.0.10 key transfer-key; };
    allow-notify { 10.0.0.10 key transfer-key; };
};
```

Reload and force an initial transfer:

```bash
sudo named-checkconf
sudo systemctl restart bind9
sudo rndc retransfer example.com
```

Verify the zone actually replicated:

```bash
dig @10.0.1.11 example.com SOA +short
```

```mermaid
sequenceDiagram
    participant P as Hidden Primary
    participant S1 as Secondary ns1
    participant S2 as Secondary ns2

    P->>S1: NOTIFY (zone updated)
    P->>S2: NOTIFY (zone updated)
    S1->>P: SOA query
    P-->>S1: SOA serial
    S1->>P: AXFR/IXFR request (TSIG signed)
    P-->>S1: Zone data transfer
    S2->>P: SOA query
    P-->>S2: SOA serial
    S2->>P: AXFR/IXFR request (TSIG signed)
    P-->>S2: Zone data transfer
```

---

## 5. Step 3 — VRRP for the Secondary Cluster

Install `keepalived` on **ns1** and **ns2** (already done in Step 2 prerequisites).

### 5.1 Health-check script (both nodes)

`/etc/keepalived/check_bind.sh`:

```bash
#!/bin/bash
# Exit 0 if named is healthy, non-zero otherwise
rndc status > /dev/null 2>&1
exit $?
```

```bash
sudo chmod +x /etc/keepalived/check_bind.sh
```

### 5.2 `/etc/keepalived/keepalived.conf` on ns1 (MASTER)

```conf
vrrp_script chk_bind {
    script "/etc/keepalived/check_bind.sh"
    interval 2
    weight 20
    fall 2
    rise 2
}

vrrp_instance VI_DNS_SECONDARY {
    state MASTER
    interface eth0
    virtual_router_id 51
    priority 150
    advert_int 1
    authentication {
        auth_type PASS
        auth_pass Ch4ngeMe1
    }
    virtual_ipaddress {
        10.0.1.100/24
    }
    track_script {
        chk_bind
    }
}
```

### 5.3 `/etc/keepalived/keepalived.conf` on ns2 (BACKUP)

Identical, except:

```conf
    state BACKUP
    priority 100
```

Enable and start on both:

```bash
sudo systemctl enable --now keepalived
sudo systemctl status keepalived
ip addr show eth0     # VIP 10.0.1.100 should appear only on the current MASTER
```

```mermaid
stateDiagram-v2
    [*] --> Backup
    Backup --> Master: Higher priority peer down / wins election
    Master --> Backup: Preempted by higher-priority peer
    Master --> Fault: chk_bind fails (named down)
    Fault --> Backup: named recovers, re-enters election
```

At this point, registrar/glue records for `ns1.example.com` and `ns2.example.com` should both resolve to **10.0.1.100** (the VIP) — clients always hit whichever secondary currently holds it.

---

## 6. Step 4 — Resolver Setup

Repeat on **resolver1** and **resolver2** (10.0.2.11 / 10.0.2.12). These serve only your internal network — never the public internet.

### 6.1 `/etc/bind/named.conf.options`

```conf
acl "internal-net" {
    10.0.0.0/8;
};

options {
    directory "/var/cache/bind";

    recursion yes;
    allow-query { internal-net; };
    allow-recursion { internal-net; };
    allow-query-cache { internal-net; };

    listen-on { 10.0.2.11; };   // resolver's own IP; adjust per node
    listen-on-v6 { none; };

    dnssec-validation auto;

    // Optional: forward everything instead of doing full iterative resolution
    // forwarders { 1.1.1.1; 9.9.9.9; };
};
```

No `named.conf.local` zone entries are needed unless you want the resolvers to also serve internal-only zones (split-horizon) — see the earlier discussion on `view`/`match-clients` if you need that layered in.

Restrict firewall so only internal subnets can query:

```bash
sudo ufw allow from 10.0.0.0/8 to any port 53
sudo ufw deny 53
```

Restart and test:

```bash
sudo named-checkconf
sudo systemctl restart bind9
dig @10.0.2.11 example.com +short
```

---

## 7. Step 5 — VRRP for the Resolver Cluster

Same pattern as Step 3, but with a **different `virtual_router_id`** (VRRP IDs must be unique per broadcast domain/VLAN) and a different VIP.

### 7.1 `/etc/keepalived/keepalived.conf` on resolver1 (MASTER)

```conf
vrrp_script chk_bind {
    script "/etc/keepalived/check_bind.sh"
    interval 2
    weight 20
    fall 2
    rise 2
}

vrrp_instance VI_DNS_RESOLVER {
    state MASTER
    interface eth0
    virtual_router_id 52          # must differ from the secondary cluster's ID (51)
    priority 150
    advert_int 1
    authentication {
        auth_type PASS
        auth_pass Ch4ngeMe2
    }
    virtual_ipaddress {
        10.0.2.100/24
    }
    track_script {
        chk_bind
    }
}
```

On **resolver2**: same block, `state BACKUP`, `priority 100`.

Point your DHCP scope / internal clients' DNS setting at **10.0.2.100** (the resolver VIP) rather than at either node individually.

---

## 8. Testing & Validation

**Zone replication:**
```bash
dig @10.0.0.10 example.com SOA +short   # from mgmt network only
dig @10.0.1.11 example.com SOA +short
dig @10.0.1.12 example.com SOA +short   # serials should match
```

**Public resolution via VIP:**
```bash
dig @10.0.1.100 example.com A
```

**Recursive resolution via resolver VIP:**
```bash
dig @10.0.2.100 www.example.com A
```

**Failover test (secondary cluster):**
```bash
# On ns1 (current MASTER)
sudo systemctl stop keepalived
# On ns2, confirm it took over
ip addr show eth0   # 10.0.1.100 should now appear here
dig @10.0.1.100 example.com A +short   # should still resolve, uninterrupted
```

**Failover test (resolver cluster):** repeat the same against `resolver1` / `resolver2` and the `10.0.2.100` VIP.

**Confirm the primary is genuinely unreachable from outside mgmt:**
```bash
dig @10.0.0.10 example.com   # should time out / be refused from any non-mgmt network
```

---

## 9. Security Hardening Checklist

- [x] TSIG-signed zone transfers only (`allow-transfer { key transfer-key; ... };`), never bare IP-based ACLs alone.
- [x] Hidden primary: `allow-query { none; }`, firewalled to mgmt network + secondary IPs only, never in `NS`/glue.
- [x] Secondaries: `allow-transfer { none; }` unless you deliberately chain further secondaries.
- [x] Resolvers: `allow-recursion`/`allow-query` restricted to internal ACLs — never open resolvers.
- [x] `dnssec-validation auto;` on resolvers so forged/tampered responses from upstream are rejected.
- [x] Rate limiting on secondaries against query floods:
  ```conf
  rate-limit {
      responses-per-second 10;
      window 5;
  };
  ```
- [x] Run `named` as a non-root user (`named` user, default on most distros) and consider AppArmor/SELinux confinement.
- [x] Keep BIND9 patched — subscribe to ISC's security advisories.
- [x] Separate VRRP `auth_pass` values per cluster, and treat `keepalived.conf` as sensitive (it's world-readable secrets otherwise).
- [x] Consider TSIG or IP+interface binding for `rndc` as well, not just zone transfers.

---

## 10. Monitoring & Logging

Add a dedicated logging channel on every node to make failures/troubleshooting easier:

```conf
logging {
    channel query_log {
        file "/var/log/bind/query.log" versions 5 size 50m;
        severity info;
        print-time yes;
    };
    category queries { query_log; };
    category notify { query_log; };
    category xfer-in { query_log; };
    category xfer-out { query_log; };
};
```

For fleet-wide visibility, consider exporting metrics with `bind_exporter` (Prometheus) reading BIND's `statistics-channels`, plus `keepalived`'s own logs (`journalctl -u keepalived`) to track VRRP state transitions over time.

---

## 11. Appendix — Full Sample Configs

Directory layout suggestion, kept consistent across all nodes for easy config management (e.g. via Ansible):

```
/etc/bind/
├── named.conf.options
├── named.conf.local
├── transfer.key
└── zones/
    └── db.example.com      # primary only; secondaries cache their copy in /var/cache/bind
/etc/keepalived/
├── keepalived.conf
└── check_bind.sh
```

**Full picture, all tiers together:**

```mermaid
graph TB
    subgraph HP["Hidden Primary — mgmt network only"]
        P["ns-primary<br/>10.0.0.10<br/>type: master<br/>recursion: no<br/>allow-query: none"]
    end

    subgraph SEC["Secondary Cluster — VIP 10.0.1.100 (VRRP id 51)"]
        S1["ns1<br/>10.0.1.11<br/>type: slave<br/>priority 150 (MASTER)"]
        S2["ns2<br/>10.0.1.12<br/>type: slave<br/>priority 100 (BACKUP)"]
    end

    subgraph RES["Resolver Cluster — VIP 10.0.2.100 (VRRP id 52)"]
        R1["resolver1<br/>10.0.2.11<br/>recursion: yes<br/>priority 150 (MASTER)"]
        R2["resolver2<br/>10.0.2.12<br/>recursion: yes<br/>priority 100 (BACKUP)"]
    end

    Internet(("Public Internet"))
    LAN(("Internal LAN Clients"))

    P -->|AXFR/IXFR + TSIG| S1
    P -->|AXFR/IXFR + TSIG| S2
    Internet -->|"53/udp,tcp"| S1
    S1 -.->|VRRP heartbeat| S2

    LAN -->|"53/udp,tcp"| R1
    R1 -.->|VRRP heartbeat| R2
    R1 --> Internet
    R2 --> Internet
```

---

### Summary

| Tier | Role | Public? | HA mechanism |
|---|---|---|---|
| Primary | Source of truth for zone data | No — hidden, mgmt-net only | None needed (single node; back it up, don't cluster it) |
| Secondary | Public authoritative answers | Yes | VRRP VIP (keepalived), 2+ nodes |
| Resolver | Internal recursive resolution | No — internal only | VRRP VIP (keepalived), 2+ nodes |

This design keeps the single most sensitive component (the primary) off the network entirely except to the two servers that need it, while giving both public-facing and internal-facing tiers transparent failover through VRRP.

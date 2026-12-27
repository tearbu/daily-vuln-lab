# 2026-12-26: GHSA-ppcf-545x-q33p, Adminer pre-auth RCE

Adminer 6.3.3 and earlier let anyone who can open the login page run code on the web server. The PDO PostgreSQL driver accepts a NUL byte in the database name, the connection string gets cut at that byte, and the user name is then read as libpq options. One option makes OpenSSL load a file the visitor sent in the same request. CVSS 3.1 9.8, public proof of concept, no CVE assigned yet when I checked. Fixed in 6.3.4 on December 25, 2026. The official Docker image still shipped 6.3.2 when I checked on December 26.

The full write up is in [analysis.md](analysis.md).

## The lab

`adminer_check.py` does the two checks I would want first, on fictional sample data:

1. A fleet check. Each host gets a verdict from its Adminer version and whether pdo_pgsql is present. Docker tags latest, 6, standalone and fastcgi are treated as 6.3.2, because that is what they shipped on December 26. A host with pdo_pgsql recorded as absent still gets CHECK, not a pass. Confirm it with php -m before trusting an inventory field.
2. An access log scan. It looks for the pattern the advisory names: a db parameter carrying %00 together with sslkey in the username. A db parameter with %00 on its own is flagged as suspicious.

Run it with:

```
python3 adminer_check.py
```

It reads `fixtures/sample_fleet.json` and `fixtures/sample_access.log` by default, and takes other file paths as arguments. Python standard library only, no network calls, and it never sends a request to Adminer.

## Real output from my run

```
GHSA-ppcf-545x-q33p Adminer pre-auth RCE check

Fleet:
  db-admin.example         docker latest      latest     EXPOSED      docker tag latest still shipped 6.3.2 on 2026-12-26, 6.3.3 or earlier with pdo_pgsql, replace with 6.3.4
  php-tools.example        apache mod_php     6.3.3      EXPOSED      6.3.3 or earlier with pdo_pgsql, replace with 6.3.4
  old-panel.example        nginx php-fpm      5.4.2      EXPOSED      6.3.3 or earlier with pdo_pgsql, replace with 6.3.4
  patched.example          apache mod_php     6.3.4      PATCHED      6.3.4 or later, NUL byte refused in shared PDO code
  mysql-only.example       nginx php-fpm      6.3.2      CHECK        version is in range but pdo_pgsql is recorded as absent, confirm with php -m before trusting that
  unknown.example          unknown            ?          CHECK        version not recorded, confirm the deployed file
  driver-unknown.example   docker 6           6.3.2      CHECK        version is in range and pdo_pgsql presence is unknown, check php -m, the Docker image installs it

Access log scan (db parameter with %00, sslkey in username):
  line 3   ATTACK PATTERN 203.0.113.7 - - [25/Dec/2026:11:02:19 +0000] "POST /adminer.php?pgsql=203.0.113.99&username=sslmode%3Drequire+sslkey%3D%2Fproc%2Fself%2Ffd%2F6%3Ak&db=a%00 HTTP/1.1" 200 3980
  line 4   SUSPICIOUS     198.51.100.12 - - [25/Dec/2026:12:40:01 +0000] "GET /adminer.php?db=reports%00backup HTTP/1.1" 200 4102

3 exposed host(s), 2 log hit(s).
Replace every Adminer copy with 6.3.4. Do not wait for a rebuilt
Docker tag. Until then put HTTP authentication or a VPN in front
of the login page. The login-ip plugin does not stop this attack.
```

The sample fleet covers the cases that matter: a Docker latest container that looks updated and is not, a plain 6.3.3 install, an old 5.4.2 copy, a patched 6.3.4 host, and three hosts where the honest answer is check rather than guess.

## Limits

The checker trusts the inventory you feed it. It does not read a PHP file, query a container, or connect to any host, so a stale version gives a stale verdict. The Docker tag mapping is a snapshot from December 26, 2026. Once a fixed tag ships, that mapping is wrong, and the version inside the container is the thing to trust. The log scan only sees the lines you hand it, and only in the shape the advisory describes. A clean scan does not prove nobody tried.

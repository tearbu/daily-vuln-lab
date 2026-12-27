# GHSA-ppcf-545x-q33p: Adminer pre-auth RCE through a NUL byte

Adminer is the single file PHP database manager a lot of teams drop on a server and forget about. On December 25, 2026 its maintainer published advisory GHSA-ppcf-545x-q33p. Anyone who can open the login page can run code on the web server. No account. No password. The advisory rates it CVSS 3.1 9.8, and it includes a working proof of concept from the reporter, credited as thecasual.

Version 6.3.4 fixes it. That part is simple. The awkward part is Docker. When I checked Docker Hub on December 26, the latest, 6, standalone and fastcgi tags had last been pushed on December 21 and still shipped Adminer 6.3.2. Pulling the image again gets you the vulnerable build. The Hacker News reported the same gap on December 25, shortly after 3:30 p.m. UTC, and noted more than 100 million pulls of the image. Pulls are not running copies, but they tell you how common this tool is.

## Affected and fixed

Every Adminer release through 6.3.3 is in the affected range, package vrana/adminer. The fix is 6.3.4, released December 25. I found no fixed 5.x release listed. The 5.x line is inside the range, so an old copy under a forgotten filename counts just as much as the main one.

There was no CVE number assigned when the sources I read were published on December 25. Track it by GHSA-ppcf-545x-q33p, or PKSA-spqx-vywz-bqz9 on Packagist. Weaknesses listed in secondary coverage are CWE-88 and CWE-158. No source I read reports exploitation in the wild. That could change fast, because the proof of concept is public and the login page is usually the whole barrier.

The same 6.3.4 release also fixes a second issue, GHSA-g58q-jvwr-x3pg, where importing a database dump could run text from a table row as the administrator's own SQL on MySQL and MariaDB. That one needs an administrator doing an import. Today's pick is the one that needs nobody.

## How it works

Adminer connects before it checks who you are. The login form lets a visitor name the database system, the server, the user name and the database. In auth.inc.php the connection opens as soon as a user name is present. The password is checked after. A strong password does not help here, and neither does the login-ip plugin. The advisory tested that plugin with only 127.0.0.1 allowed, on the adminer:6.3.2 image, and the code still ran.

The bug sits in the PDO PostgreSQL driver. It builds a libpq connection string and puts the database name from the db parameter inside quotes. Quotes and backslashes get escaped. A NUL byte does not. Version 6.3.1 had added a NUL check to the plain pgsql variant, where pg_connect() throws on NUL anyway. The PDO variant never got one, and a request parameter lets a visitor choose the PDO path when PHP has both extensions.

So a database name carrying %00 truncates the connection string at that byte. The closing quote is lost. libpq then reads what follows, the user name the visitor typed, as connection options. One option, sslkey, can name an OpenSSL engine. OpenSSL loads an engine name that starts with a slash as a shared library, and its constructor runs. The visitor sends that library in the same request. PHP keeps a large request body in an open temporary file, so the file the visitor just uploaded is reachable through /proc/self/fd. The advisory walks through the descriptor numbers for the Docker image, php-fpm and Apache. I am not reproducing the proof of concept here. The point for a defender is the shape of the request, which is covered below.

Four things have to be true for the published attack. The pdo_pgsql extension is present. The web server can open a connection out to a host the attacker controls. The temporary directory is not mounted noexec. OpenSSL 3.x with engine support is in use. Both official 6.x Docker builds install pdo_pgsql. A team that uses Adminer only for MySQL can still have the PostgreSQL driver sitting in the PHP runtime. What matters is the runtime, not the database you meant to manage.

The advisory shows the attack on the Docker image with 6.3.3, 6.3.2, 5.4.2 and 5.0.6, and on Debian 13 with Apache mod_php and with nginx plus php-fpm, both on 6.3.3. Code runs as the web server user, not root. In the Docker image that user owns the web root. An attacker can change Adminer itself and collect the database logins people type into it, then reach the databases on its network. No escape to the Docker host has been shown.

The fix refuses a NUL byte in the shared PDO code, in PdoDb::dsn(). The advisory says that covers every PDO driver, and that with the change the attack runs nothing.

## Detection

Look in web access logs for a db parameter carrying %00 together with sslkey in the username. That is the pattern the advisory names. Either half on its own is worth a look. Together they are the attack.

Also inventory the copies, not just the one you remember. Old Adminer files under other names, test folders and stale containers are the usual hiding places. Check the version inside a running container rather than trusting the tag name. On December 26 the latest tag still meant 6.3.2.

If a login page was reachable from the internet, patching is the first step, not the last. Compare the deployed file against a known good 6.3.4 copy. Think about which database logins were typed into that page while it was exposed.

## Mitigation

Replace every Adminer file with 6.3.4 or later. If you run the official Docker image, do not wait for a rebuilt tag. Mount the 6.3.4 file over the one in the container, build your own image, or take Adminer off the network until a fixed tag exists.

Until the update lands, the advisory suggests HTTP authentication in front of Adminer, or refusing requests with %00 in the query string. It marks both as not tested. A VPN or an IP allowlist at the network or web server level works on the same idea. The login-ip plugin inside Adminer does not stop this, because the connection happens before that check matters.

Removing Adminer from servers where nobody needs it is still the cleanest answer. It is a powerful tool to leave sitting on a public page.

## Sources

- GitHub advisory GHSA-ppcf-545x-q33p, vrana/adminer, published December 25, 2026. https://github.com/vrana/adminer/security/advisories/GHSA-ppcf-545x-q33p
- The Hacker News, Adminer Fixes Critical Pre-Auth RCE Flaw, But Official Docker Image Still Ships Vulnerable Version, December 25, 2026. https://thehackernews.com/2026/12/adminer-fixes-critical-pre-auth-rce.html?m=1
- Corgea, Adminer pre-auth RCE through a NUL byte, December 25, 2026. https://corgea.com/research/adminer-pdo-pgsql-nul-byte-pre-auth-rce-december-2026
- Docker Hub tag listing for library/adminer, checked December 26, 2026. latest, 6, standalone and fastcgi last pushed December 21, 2026, at Adminer 6.3.2.
- Hacker News story 51054931, December 25, 2026. https://news.ycombinator.com/item?id=51054931

What I could not verify: a CVE number, because none had been assigned in the sources checked. Exploitation in the wild, because no source reported any. Whether a fixed Docker tag ships after December 26. Check the tag listing before you trust a pull.

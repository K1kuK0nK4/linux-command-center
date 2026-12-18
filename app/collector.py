"""Agentless inventory scan.

1. Host: a single read-only script run over SSH (no sudo, installs nothing, writes nothing to the server).
2. Containers (Docker/Podman): they are listed and, for the running ones, a read-only script runs inside
   to get their OS and packages. Docker usually needs root: it is tried without sudo and,
   if there is no permission, with sudo (without a password or with the server's sudo password).
3. Probes: "program --version" for software installed outside packages, on the host and in containers.
"""
import asyncio
import json
import re
import shlex

from . import db, eol, versions
from .ssh import SSHError, connect, sudo_password

MARK = "@@@VMINV@@@ "
PROBE_MARK = "@@@P "
MAX_CONTAINERS = 40

SCRIPT_HEAD = r"""
export LC_ALL=C LANG=C
sec() { echo "@@@VMINV@@@ $1"; }
has() { command -v "$1" >/dev/null 2>&1; }
T=""; has timeout && T="timeout 10"
# Package manager of the distribution itself: a RHEL host can also have dpkg (EPEL) and must still be read as rpm
PKG=""
if has rpm && grep -qiE '^ID(_LIKE)?="?[^"]*(rhel|fedora|centos|suse|amzn)' /etc/os-release 2>/dev/null; then PKG=rpm
elif has dpkg-query; then PKG=deb
elif has rpm; then PKG=rpm
elif has apk; then PKG=apk
elif [ -d /var/lib/pacman/local ]; then PKG=pacman
fi
# Package that installed a file ("" = none: installed by hand). /usr/bin/x may be registered as /bin/x.
lcc_owner_q() {
  case "$PKG" in
    rpm) rpm -qf --qf '%{NAME}\n' "$1" 2>/dev/null | grep -v ' ' | head -n 1 ;;
    deb) dpkg -S "$1" 2>/dev/null | head -n 1 | cut -d: -f1 ;;
    apk) apk info --who-owns "$1" 2>/dev/null | awk '{print $NF}' | head -n 1 ;;
    pacman) pacman -Qqo "$1" 2>/dev/null | head -n 1 ;;
  esac
}
lcc_owner() {
  o=$(lcc_owner_q "$1")
  if [ -z "$o" ]; then case "$1" in /usr/bin/*|/usr/sbin/*|/usr/lib/*|/usr/lib64/*) o=$(lcc_owner_q "${1#/usr}");; esac; fi
  echo "$o"
}
# Arch Linux and derivatives: the local package database is read directly, nothing is run
# (name|version|arch|install time|base package|packager)
lcc_pacman() {
  awk 'FNR==1 && NR>1 {print n"|"v"|"a"|"d"|"b"|"p; n=v=a=d=b=p=""}
       /^%/ {k=$0; next} NF {if (k=="%NAME%") n=$0; else if (k=="%VERSION%") v=$0; else if (k=="%ARCH%") a=$0;
       else if (k=="%INSTALLDATE%") d=$0; else if (k=="%BASE%") b=$0; else if (k=="%PACKAGER%") p=$0}
       END {if (n!="") print n"|"v"|"a"|"d"|"b"|"p}' /var/lib/pacman/local/*/desc 2>/dev/null
}
"""

SCRIPT = SCRIPT_HEAD + r"""
sec OSRELEASE; cat /etc/os-release 2>/dev/null
sec REDHAT; cat /etc/redhat-release 2>/dev/null
sec HOSTNAME; hostname 2>/dev/null || uname -n
sec KERNEL; uname -r
sec ARCH; uname -m
sec UPTIME; cat /proc/uptime 2>/dev/null
sec REBOOTREQ; { [ -f /var/run/reboot-required ] || [ -f /run/reboot-needed ]; } && echo yes
if [ "$PKG" = deb ]; then
  sec DPKG; dpkg-query -W -f='${Status}|${Package}|${Version}|${Architecture}\n' </dev/null 2>/dev/null
  sec APTHIST
  { cat /var/log/apt/history.log 2>/dev/null; zcat /var/log/apt/history.log.*.gz 2>/dev/null; } \
    | awk '/^Start-Date:/{d=$2" "$3} /^Upgrade:/{print d" U"} /^Install:/{print d" I"}' | sort -r | head -n 20
  sec DPKGMTIME; stat -c %Y /var/lib/dpkg/status 2>/dev/null
  sec DPKGVENDOR; dpkg-query -W -f='${Package}|${Maintainer}\n' </dev/null 2>/dev/null
  sec DPKGSRC; dpkg-query -W -f='${Package}|${source:Package}\n' </dev/null 2>/dev/null
  sec APTUPG; has apt && apt list --upgradable </dev/null 2>/dev/null
elif [ "$PKG" = rpm ]; then
  sec RPM; rpm -qa --qf '%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{INSTALLTIME}\n' </dev/null 2>/dev/null
  sec RPMVENDOR; rpm -qa --qf '%{NAME}|%{VENDOR}\n' </dev/null 2>/dev/null
  sec RPMSRC; rpm -qa --qf '%{NAME}|%{SOURCERPM}\n' </dev/null 2>/dev/null
  if has zypper; then
    # SUSE: only when the repositories are already in the local cache. Without it zypper would try to download
    # their metadata even with --no-refresh, and nothing must be downloaded or changed on the server.
    if [ -n "$(ls -A /var/cache/zypp/raw 2>/dev/null)" ]; then
      sec ZYPPUPG; timeout 60 zypper --non-interactive --no-refresh list-updates </dev/null 2>/dev/null; echo "EXIT=$?"
      sec ZYPPSEC; timeout 60 zypper --non-interactive --no-refresh list-patches --category security </dev/null 2>/dev/null; echo "EXIT=$?"
    else
      sec ZYPPUPG; echo "EXIT=nocache"
    fi
  else
    if has dnf; then PM=dnf; else PM=yum; fi
    sec RPMUPG; timeout 60 $PM -q -C check-update </dev/null 2>/dev/null; echo "EXIT=$?"
    sec RPMSEC
    if [ "$PM" = dnf ]; then timeout 60 dnf -q -C updateinfo list --security </dev/null 2>/dev/null; echo "EXIT=$?"
    else timeout 60 yum -q -C updateinfo list security </dev/null 2>/dev/null; echo "EXIT=$?"; fi
  fi
elif [ "$PKG" = apk ]; then
  sec APK; apk info -v </dev/null 2>/dev/null
  sec APKSRC; awk -F: '/^P:/{p=$2} /^o:/{print p"|"$2}' /lib/apk/db/installed 2>/dev/null
  sec APKUPG; apk version -l '<' </dev/null 2>/dev/null; echo "EXIT=$?"
elif [ "$PKG" = pacman ]; then
  sec PACMAN; lcc_pacman
fi
sec SNAP; has snap && snap list </dev/null 2>/dev/null
sec PORTS; ss -tuln </dev/null 2>/dev/null || netstat -tuln </dev/null 2>/dev/null
sec SERVICES; has systemctl && systemctl list-units --type=service --state=running --no-legend --no-pager --plain </dev/null 2>/dev/null
# Software that no package installed (nothing is run: paths are read and the package manager is asked who owns
# each file). R = a running process started from that file; F = installed under /opt, /usr/local... (one per
# application folder). Processes of containers are left out: their paths do not exist on the host.
sec UNMANAGED
{ ps -eo args= </dev/null 2>/dev/null | awk '{print $1}' | grep '^/' | sort -u | head -n 150 | while read -r f; do
    [ -f "$f" ] && [ -x "$f" ] && echo "R|$f"; done
  $T find /opt /srv /usr/local/bin /usr/local/sbin -maxdepth 4 -type f -perm -u+x 2>/dev/null \
    | grep -v -E '\.(so[.0-9]*|a|o|sh|py|pl|rb|js|jar|txt|conf|xml|json|html?|bat|cmd|ps1|exe|dll|md)$' \
    | grep -v -E '/(LICENSE|LICENCE|NOTICE|README|CHANGELOG|COPYING)[^/]*$' \
    | awk -F/ '{k=($2=="opt"||$2=="srv")?$2"/"$3:$0; if (!(k in s)) {s[k]=1; print "F|"$0}}' | head -n 80
} | while IFS='|' read -r kind f; do
  r=$(readlink -f "$f" 2>/dev/null || echo "$f")
  [ -z "$(lcc_owner "$r")" ] && echo "$kind|$r"
done | sort -u | head -n 150
"""
# Every command runs with stdin closed (</dev/null): the script itself arrives through stdin
# (/bin/sh -s), so a command that reads stdin (e.g. a dnf/yum plugin) would swallow the rest
# of the script and the scan would stop half-way without any error.

# Script run INSIDE each running container (read-only)
CONTAINER_SCRIPT = SCRIPT_HEAD + r"""
sec OSRELEASE; cat /etc/os-release 2>/dev/null
if [ "$PKG" = deb ]; then
  sec DPKG; dpkg-query -W -f='${Status}|${Package}|${Version}|${Architecture}\n' 2>/dev/null
  sec DPKGSRC; dpkg-query -W -f='${Package}|${source:Package}\n' 2>/dev/null
  sec DPKGVENDOR; dpkg-query -W -f='${Package}|${Maintainer}\n' 2>/dev/null
elif [ "$PKG" = rpm ]; then
  sec RPM; rpm -qa --qf '%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{INSTALLTIME}\n' 2>/dev/null
  sec RPMSRC; rpm -qa --qf '%{NAME}|%{SOURCERPM}\n' 2>/dev/null
  sec RPMVENDOR; rpm -qa --qf '%{NAME}|%{VENDOR}\n' 2>/dev/null
elif [ "$PKG" = apk ]; then
  sec APK; apk info -v 2>/dev/null
  sec APKSRC; awk -F: '/^P:/{p=$2} /^o:/{print p"|"$2}' /lib/apk/db/installed 2>/dev/null
elif [ "$PKG" = pacman ]; then
  sec PACMAN; lcc_pacman
fi
"""

RPM_KERNELS = {"kernel", "kernel-core", "kernel-uek", "kernel-uek-core", "kernel-rt-core",
               "kernel-default", "kernel-default-base", "kernel-azure", "kernel-rt", "kernel-64kb"}      # last: SUSE

# Default probes: (name, executable, command, regular expression with the version in group 1)
DEFAULT_PROBES = [
    ("nginx", "nginx", "nginx -v", r"nginx/([\w.\-]+)"),
    ("apache httpd", "httpd", "httpd -v", r"Apache/([\w.\-]+)"),
    ("apache2", "apache2", "apache2 -v", r"Apache/([\w.\-]+)"),
    ("openssl", "openssl", "openssl version", r"OpenSSL ([\w.\-]+)"),
    ("openssh", "ssh", "ssh -V", r"OpenSSH_([\w.\-]+)"),
    ("java", "java", "java -version", r'version "([^"]+)"'),
    ("node", "node", "node -v", r"v(\d[\w.\-]*)"),
    ("python3", "python3", "python3 -V", r"Python ([\d.]+\w*)"),
    ("php", "php", "php -v", r"PHP ([\d.]+)"),
    ("postgresql", "postgres", "postgres --version", r"\(PostgreSQL\) ([\d.]+)"),
    ("psql", "psql", "psql --version", r"\(PostgreSQL\) ([\d.]+)"),
    ("mysql/mariadb", "mysqld", "mysqld --version", r"Ver ([\d.]+[\w.\-]*)"),
    ("redis", "redis-server", "redis-server -v", r"v=([\d.]+)"),
    ("mongodb", "mongod", "mongod --version", r"db version v([\d.]+)"),
    ("haproxy", "haproxy", "haproxy -v", r"version ([\d.]+)"),
    ("docker", "docker", "docker --version", r"version ([\d.]+)"),
    ("podman", "podman", "podman --version", r"version ([\d.]+)"),
    ("kubelet", "kubelet", "kubelet --version", r"v([\d.]+)"),
    ("sudo", "sudo", "sudo -V", r"Sudo version ([\w.]+)"),
    ("curl", "curl", "curl --version", r"curl ([\d.]+)"),
    ("glibc", "ldd", "ldd --version", r"^ldd \(.*\) (\d+\.\d+)"),
    ("bash", "bash", "bash --version", r"version ([\d.]+)"),
    ("git", "git", "git --version", r"git version ([\d.]+)"),
    ("tomcat", "catalina.sh", "catalina.sh version", r"Apache Tomcat/([\d.]+)"),
]


# Product of each default probe as "vendor:product" of its CPE: the CVE lookup uses it to find the software
# vendor's affected versions (CVE.org / NVD). Any probe added in Settings can be given one too.
DEFAULT_PROBE_CPE = {
    "nginx": "f5:nginx", "apache httpd": "apache:http_server", "apache2": "apache:http_server",
    "openssl": "openssl:openssl", "openssh": "openbsd:openssh", "java": "oracle:jdk", "node": "nodejs:node.js",
    "python3": "python:python", "php": "php:php", "postgresql": "postgresql:postgresql",
    "psql": "postgresql:postgresql", "mysql/mariadb": "oracle:mysql", "redis": "redis:redis",
    "mongodb": "mongodb:mongodb", "haproxy": "haproxy:haproxy", "docker": "docker:engine",
    "podman": "podman_project:podman", "kubelet": "kubernetes:kubernetes", "sudo": "sudo_project:sudo",
    "curl": "haxx:curl", "glibc": "gnu:glibc", "bash": "gnu:bash", "git": "git-scm:git", "tomcat": "apache:tomcat",
}


def seed_probes():
    if not db.get_setting("probes_seeded"):
        for p in DEFAULT_PROBES:
            db.ex("INSERT INTO probes(name, bin, command, regex) VALUES(?,?,?,?)", p)
        db.set_setting("probes_seeded", 1)
    for name, cpe in DEFAULT_PROBE_CPE.items():          # also for installations created before the CPE existed
        db.ex("UPDATE probes SET cpe=? WHERE name=? AND (cpe IS NULL OR cpe='')", (cpe, name))


def active_probes():
    return db.q("SELECT * FROM probes WHERE enabled=1 ORDER BY name")


FILE_MARK = "@@@F "
SEARCH_DIRS = "/opt /usr/local /srv /app /home"


def probe_block(probes):
    """Part of the script that runs the probes. For every program it finds EVERY copy (the ones in the PATH and
    the ones under /opt, /usr/local... up to a few levels), runs each one, and asks the package manager who
    installed it (rpm -qf / dpkg -S / apk info --who-owns): a copy owned by no package was installed by hand.
    Output per copy: "@@@F <path>|<owning package>" followed by the program's answer."""
    bins = sorted({p["bin"] for p in probes if re.fullmatch(r"[\w.+-]+", p["bin"] or "")})
    names = " -o ".join(f"-name {shlex.quote(b)}" for b in bins) or "-name lcc-none"
    lines = ["sec PROBES",
             # One single search for every program (bounded in depth and time), reused by each probe
             f"LCC_FOUND=$($T find {SEARCH_DIRS} -maxdepth 6 -type f \\( {names} \\) -perm -u+x 2>/dev/null | head -n 200)",
             "lcc_where() {",
             '  { IFS=:; for d in $PATH; do [ -f "$d/$1" ] && [ -x "$d/$1" ] && echo "$d/$1"; done; unset IFS',
             '    printf "%s\\n" "$LCC_FOUND" | grep "/$1\\$"; } | while read -r f; do [ -n "$f" ] && '
             '(readlink -f "$f" 2>/dev/null || echo "$f"); done | sort -u | head -n 10',
             "}"]
    for p in probes:
        lines.append(f"printf '%s\\n' {shlex.quote(PROBE_MARK + p['name'])}")
        cmd, exe = p["command"] or "", p["bin"] or ""
        if exe and re.fullmatch(r"[\w.+-]+", exe) and cmd.split(" ", 1)[0] == exe:
            rest = cmd[len(exe):]
            lines.append(f'for f in $(lcc_where {shlex.quote(exe)}); do printf "{FILE_MARK}%s|%s\\n" "$f" "$(lcc_owner "$f")"; '
                         f"$T sh -c {shlex.quote(chr(34) + '$1' + chr(34) + rest)} lcc \"$f\" </dev/null 2>&1 | head -n 5; done")
        else:            # a custom command that does not start with the program: run it as written
            lines.append(f"if has {shlex.quote(exe)}; then $T sh -c {shlex.quote(cmd)} </dev/null 2>&1 | head -n 5; fi")
        if exe == "openssl":
            # OpenSSL libraries bundled inside applications (/opt/app/lib/libssl.so.1.1), the usual hiding place
            lines.append(f"$T find {SEARCH_DIRS} -maxdepth 7 -name 'libssl.so*' -type f 2>/dev/null | head -n 20 | "
                         'while read -r f; do o=$(lcc_owner "$f"); v=$(grep -a -m 1 -o "OpenSSL [0-9][0-9a-z.]*" "$f" 2>/dev/null | head -n 1); '
                         f'[ -n "$v" ] && printf "{FILE_MARK}%s|%s\\n%s\\n" "$f" "$o" "$v"; done')
        if exe == "catalina.sh":
            # Tomcat has no command in the PATH: its folders come from the running processes and a short search
            lines.append("{ ps -eo args 2>/dev/null | grep -o 'catalina.home=[^ ]*' | cut -d= -f2; "
                         f"$T find {SEARCH_DIRS} /usr/share /var/lib -maxdepth 4 -name RELEASE-NOTES -path '*omcat*' 2>/dev/null "
                         "| xargs -r -n 1 dirname; } | sort -u | head -n 10 | while read -r h; do "
                         '[ -f "$h/RELEASE-NOTES" ] || continue; '
                         f'printf "{FILE_MARK}%s|%s\\n" "$h" "$(lcc_owner "$h/RELEASE-NOTES")"; '
                         'grep -m 1 -o "Apache Tomcat Version [0-9][0-9.]*" "$h/RELEASE-NOTES" | sed "s/ Version /\\//"; done')
    return "\n".join(lines) + "\n"


def host_script(probes):
    return SCRIPT + probe_block(probes) + "sec END\n"


def container_script(probes):
    return CONTAINER_SCRIPT + probe_block(probes) + "sec END\n"


def probe_variant(name, text):
    """Who made the program, when its own output says it: Oracle Java vs OpenJDK builds, MySQL vs MariaDB."""
    if name == "java":
        if "Java(TM)" in text:
            return "Oracle"
        m = re.search(r"(Temurin|Zulu|Corretto|Semeru|Red_Hat|Microsoft|SapMachine|Liberica|GraalVM)", text)
        return f"OpenJDK ({m.group(1).replace('_', ' ')})" if m else "OpenJDK"
    if name == "mysql/mariadb":
        return "MariaDB" if "mariadb" in text.lower() else "MySQL"
    return ""


def parse_probes(lines, probes):
    """Returns [(name, version, meta)] for every copy found; meta = {"path", "owner", "variant"}.
    owner is the package that installed that file, "" when none (installed by hand), None if unknown
    (older output without paths)."""
    regex = {p["name"]: p["regex"] for p in probes}
    found, current, buf, meta = [], None, [], {}

    def flush():
        if current and buf and current in regex:
            text = "\n".join(buf)
            try:
                m = re.search(regex[current], text, re.M)
            except re.error:
                m = None
            if m and m.group(1):
                found.append((current, m.group(1), {**meta, "variant": probe_variant(current, text)}))

    for line in lines:
        if line.startswith(PROBE_MARK):
            flush()
            current, buf, meta = line[len(PROBE_MARK):].strip(), [], {"path": None, "owner": None}
        elif current and line.startswith(FILE_MARK):
            flush()
            path, _, owner = line[len(FILE_MARK):].rstrip("\n").partition("|")
            buf, meta = [], {"path": path.strip(), "owner": owner.strip()}
        elif current:
            buf.append(line)
    flush()
    # The same copy can be found twice (PATH and search): keep one per (name, path, version)
    seen, out = set(), []
    for name, version, m in found:
        key = (name, m.get("path"), version)
        if key not in seen:
            seen.add(key)
            out.append((name, version, m))
    return out


def split_sections(out):
    sections, current = {}, None
    for line in out.splitlines():
        if line.startswith(MARK):
            current = line[len(MARK):].strip()
            sections[current] = []
        elif current:
            sections[current].append(line)
    return sections


def parse_os_release(lines):
    data = {}
    for line in lines:
        if "=" in line:
            k, v = line.split("=", 1)
            data[k.strip()] = v.strip().strip('"').strip("'")
    return data


def parse_package_sections(s):
    """Packages from the DPKG / RPM / APK sections. Returns (family, [(name, version, arch, source)])."""
    packages = []
    if "DPKG" in s:
        for line in s["DPKG"]:
            parts = line.split("|")
            if len(parts) == 4 and parts[0].endswith(" installed"):
                packages.append((parts[1], parts[2], parts[3], "deb"))
        return "deb", packages
    if "RPM" in s:
        for line in s["RPM"]:
            parts = line.split("|")
            if len(parts) == 6:
                name, epoch, ver, rel, arch, _ = parts
                evr = f"{ver}-{rel}" if epoch in ("(none)", "", "0") else f"{epoch}:{ver}-{rel}"
                packages.append((name, evr, arch, "rpm"))
        return "rpm", packages
    if "APK" in s:
        for line in s["APK"]:
            m = re.match(r"^(.+)-(\d[^-]*-r\d+)$", line.strip())
            if m:
                packages.append((m.group(1), m.group(2), "", "apk"))
        return "apk", packages
    if "PACMAN" in s:
        for name, version, arch, *_ in _pacman_rows(s):
            packages.append((name, version, arch, "pacman"))
        return "pacman", packages
    return "", packages


def _pacman_rows(s):
    """[(name, version, arch, installed epoch, base package, packager)] from the PACMAN section."""
    out = []
    for line in s.get("PACMAN", []):
        parts = line.strip().split("|")
        if len(parts) == 6 and parts[0] and parts[1]:
            out.append(tuple(parts))
    return out


def os_identity(osr):
    """ID_LIKE and the Ubuntu/Debian release a derivative is built on (Linux Mint and Pop!_OS write
    UBUNTU_CODENAME, LMDE and others DEBIAN_CODENAME): the CVE lookup uses them to apply the right data."""
    like = " ".join(osr.get("ID_LIKE", "").lower().split())
    base = (osr.get("UBUNTU_CODENAME") or osr.get("DEBIAN_CODENAME") or "").lower().strip()
    if not base and osr.get("ID", "").lower() not in ("ubuntu", "debian") and ("ubuntu" in like or "debian" in like):
        base = osr.get("VERSION_CODENAME", "").lower().strip()
    return like or None, base or None


def parse_container(out, probes=()):
    s = split_sections(out)
    if "END" not in s:
        raise SSHError("The container script did not finish correctly")
    osr = parse_os_release(s.get("OSRELEASE", []))
    family, packages = parse_package_sections(s)
    packages += [(name, ver, "", "probe", meta) for name, ver, meta in parse_probes(s.get("PROBES", []), probes)]
    like, base = os_identity(osr)
    return {"os_id": osr.get("ID", ""), "os_name": osr.get("NAME", ""), "os_version": osr.get("VERSION_ID", ""),
            "os_like": like, "os_base": base, "os_family": family, "packages": packages, "sources": parse_sources(s), "vendors": parse_vendors(s)}


def parse_unmanaged(lines):
    """[(path, running)] of executables that no package installed (a path seen both as a running process and on
    disk counts as running)."""
    found = {}
    for line in lines:
        kind, sep, path = line.strip().partition("|")
        if sep and path.startswith("/") and kind in ("R", "F"):
            found[path] = found.get(path, False) or kind == "R"
    return sorted(found.items())


def parse_vendors(s):
    """{package: who built it} (rpm Vendor / dpkg Maintainer): tells distribution packages from third-party ones."""
    out = {}
    for line in s.get("DPKGVENDOR", []) + s.get("RPMVENDOR", []):
        name, sep, vendor = line.partition("|")
        if sep and name.strip():
            out[name.strip()] = vendor.strip() if vendor.strip() not in ("", "(none)") else "(none)"
    for name, *_, packager in _pacman_rows(s):
        out[name] = packager.strip() or "(none)"
    return out


def parse_sources(s):
    """{package: source package}. Security trackers (Red Hat, Ubuntu, Debian, Alpine) publish fixes per
    source package (e.g. apache2), while what is installed are binary packages (apache2-bin...)."""
    out = {}
    for line in s.get("DPKGSRC", []) + s.get("APKSRC", []):
        name, sep, src = line.strip().partition("|")
        if sep and name:
            out[name] = src.split(" ")[0] or name          # dpkg may add "(version)" after the name
    for line in s.get("RPMSRC", []):
        name, sep, srpm = line.strip().partition("|")
        if sep and name and srpm.endswith((".src.rpm", ".nosrc.rpm")):
            # httpd-2.4.57-5.el9.src.rpm -> httpd (SUSE kernels come from .nosrc.rpm)
            out[name] = srpm.rsplit(".", 2)[0].rsplit("-", 2)[0]
    for name, _, _, _, base, _ in _pacman_rows(s):
        out[name] = base or name                                     # Arch: pkgbase (the tracker uses it)
    return out


def script_failure(message, result):
    """Explains why a remote script stopped early: exit code, last section reached and the end of stderr."""
    details = []
    if result.exit_status not in (0, None):
        details.append(f"exit code {result.exit_status}")
    if getattr(result, "exit_signal", None):
        details.append(f"signal {result.exit_signal[0]}")
    reached = re.findall(re.escape(MARK) + r"\s*(\w+)", result.stdout or "")
    details.append(f"last step: {reached[-1]}" if reached else "no output (restricted shell or /bin/sh not available?)")
    stderr = " | ".join(line.strip() for line in (result.stderr or "").strip().splitlines()[-3:] if line.strip())
    if stderr:
        details.append(f"server said: {stderr[:300]}")
    return f"{message} ({'; '.join(details)})"


def parse(out, probes=()):
    s = split_sections(out)
    if "END" not in s:
        raise SSHError("The inventory script did not finish correctly")
    first = lambda key: next((l.strip() for l in s.get(key, []) if l.strip()), "")

    info = {"hostname": first("HOSTNAME"), "kernel": first("KERNEL"), "arch": first("ARCH")}
    osr = parse_os_release(s.get("OSRELEASE", []))
    info["os_id"] = osr.get("ID", "")
    info["os_name"] = osr.get("NAME") or first("REDHAT")
    info["os_version"] = osr.get("VERSION_ID", "")
    info["os_like"], info["os_base"] = os_identity(osr)
    if not info["os_version"] and first("REDHAT"):
        m = re.search(r"release\s+([\d.]+)", first("REDHAT"))
        info["os_version"] = m.group(1) if m else ""

    try:
        info["uptime_s"] = int(float(first("UPTIME").split()[0]))
    except (ValueError, IndexError):
        info["uptime_s"] = None

    packages = []
    info["reboot_required"] = 0
    info["last_pkg_update"] = None
    info["pending_updates"] = None
    info["pending_security"] = None

    if "DPKG" in s:
        info["os_family"] = "deb"
        for line in s["DPKG"]:
            parts = line.split("|")
            if len(parts) == 4 and parts[0].endswith(" installed"):
                packages.append((parts[1], parts[2], parts[3], "deb"))
        info["reboot_required"] = 1 if first("REBOOTREQ") == "yes" else 0
        hist = [l.strip() for l in s.get("APTHIST", []) if l.strip()]
        upgrades = [l[:-2] for l in hist if l.endswith(" U")]
        if upgrades:
            info["last_pkg_update"] = upgrades[0]
        elif hist:
            info["last_pkg_update"] = hist[0][:-2]
        elif first("DPKGMTIME").isdigit():
            info["last_pkg_update"] = db.from_epoch(first("DPKGMTIME"))
        if "APTUPG" in s:
            upg = [l for l in s["APTUPG"] if "upgradable from" in l]
            info["pending_updates"] = len(upg)
            info["pending_security"] = sum(1 for l in upg if "-security" in l.split(" ")[0])

    elif "RPM" in s:
        info["os_family"] = "rpm"
        newest_install, kernels = 0, []
        for line in s["RPM"]:
            parts = line.split("|")
            if len(parts) != 6:
                continue
            name, epoch, ver, rel, arch, itime = parts
            evr = f"{ver}-{rel}" if epoch in ("(none)", "", "0") else f"{epoch}:{ver}-{rel}"
            packages.append((name, evr, arch, "rpm"))
            if itime.isdigit():
                newest_install = max(newest_install, int(itime))
            if name in RPM_KERNELS:
                kernels.append(f"{ver}-{rel}")
        if newest_install:
            info["last_pkg_update"] = db.from_epoch(newest_install)
        if kernels:
            latest = kernels[0]
            for k in kernels[1:]:
                if versions.rpm_compare(k, latest) > 0:
                    latest = k
            # SUSE: uname 5.14.21-150500.55.39-default for the package 5.14.21-150500.55.39.1
            running = re.sub(r"-(default|azure|rt|64kb)$", "", info["kernel"])
            info["reboot_required"] = 0 if (info["kernel"].startswith(latest) or latest.startswith(running + ".")) else 1
        if "ZYPPUPG" in s:                       # SUSE
            info["pending_updates"] = _parse_zypper(s["ZYPPUPG"], updates=True)
            info["pending_security"] = _parse_zypper(s.get("ZYPPSEC", []), updates=False)
            info["reboot_required"] = max(info["reboot_required"], 1 if first("REBOOTREQ") == "yes" else 0)
        else:
            info["pending_updates"] = _parse_rpm_updates(s.get("RPMUPG", []))
            info["pending_security"] = _parse_rpm_security(s.get("RPMSEC", []))
    elif "APK" in s:
        info["os_family"], packages = parse_package_sections(s)
        if _exit_code(s.get("APKUPG", [])) == 0:
            info["pending_updates"] = sum(1 for l in s["APKUPG"] if " < " in l)
    elif "PACMAN" in s:
        info["os_family"], packages = parse_package_sections(s)
        dates = [int(r[3]) for r in _pacman_rows(s) if r[3].isdigit()]
        if dates:
            info["last_pkg_update"] = db.from_epoch(max(dates))
        # Arch: a kernel update replaces the running kernel's modules, so a newer installed "linux" means reboot
        kernel = next((r[1] for r in _pacman_rows(s) if r[0] == "linux"), None)
        if kernel and info["kernel"]:
            info["reboot_required"] = 0 if info["kernel"].replace("-arch", ".arch").startswith(kernel) else 1
    else:
        info["os_family"] = ""

    info["sources"] = parse_sources(s)
    info["vendors"] = parse_vendors(s)
    info["unmanaged"] = parse_unmanaged(s.get("UNMANAGED", []))

    for line in s.get("SNAP", [])[1:]:
        parts = line.split()
        if len(parts) >= 2:
            packages.append((parts[0], parts[1], "", "snap"))

    if info["kernel"]:
        packages.append(("kernel-running", info["kernel"], info["arch"], "kernel"))
    packages += [(name, ver, "", "probe", meta) for name, ver, meta in parse_probes(s.get("PROBES", []), probes)]

    ports = set()
    for line in s.get("PORTS", []):
        t = line.split()
        if len(t) < 5 or not (t[0].startswith("tcp") or t[0].startswith("udp")):
            continue
        local = t[3] if t[1].isdigit() else t[4]
        if ":" not in local:
            continue
        addr, port = local.rsplit(":", 1)
        if port.isdigit():
            ports.add((t[0][:3], addr.strip("[]"), int(port)))

    services = []
    for line in s.get("SERVICES", []):
        t = line.split()
        if t and t[0].endswith(".service"):
            services.append(t[0][:-8])

    return info, packages, sorted(ports, key=lambda p: (p[2], p[0])), services


def _exit_code(lines):
    for l in lines:
        if l.startswith("EXIT="):
            return int(l[5:]) if l[5:].isdigit() else None
    return None


def _parse_rpm_updates(lines):
    code = _exit_code(lines)
    if code == 0:
        return 0
    if code != 100:
        return None
    count = 0
    for l in lines:
        if l.startswith("Obsoleting"):
            break
        t = l.split()
        if len(t) == 3 and "." in t[0] and not l.startswith("EXIT="):
            count += 1
    return count


def _parse_zypper(lines, updates):
    """zypper list-updates / list-patches tables: one row per pending package / patch ("v | repo | name..." or
    "repo | SUSE-2024-1234 | security | ..."). None if zypper could not answer (e.g. no permission)."""
    if _exit_code(lines) not in (0, 100):
        return None
    rows = [l for l in lines if l.count("|") >= 3 and not l.startswith(("EXIT=", "S ", "Repository"))
            and not set(l.replace("|", "").replace("+", "").strip()) <= {"-"}]
    if updates:
        rows = [l for l in rows if l.split("|")[0].strip() == "v"]
    return len(rows)


def _parse_rpm_security(lines):
    if _exit_code(lines) != 0:
        return None
    pkgs = {l.split()[2] for l in lines if len(l.split()) >= 3 and not l.startswith("EXIT=")}
    return len(pkgs)


def save(vm_id, started_at, info, packages, ports, services, containers=None, containers_error=None):
    """packages: host packages [(name, version, arch, source[, meta])]; containers: [{..., "packages": [...]}].
    meta (version probes only): {"path", "owner", "variant"}."""
    rows, metas = [], []
    for container, items in [(None, packages)] + [(ct["name"], ct.get("packages", [])) for ct in containers or []]:
        for p in items:
            rows.append((*p[:4], container))
            metas.append(p[4] if len(p) > 4 else {})
    old = {(r["name"], r["arch"], r["source"], r["container"]): r["version"]
           for r in db.q("SELECT name, version, arch, source, container FROM packages WHERE vm_id=?", (vm_id,))}
    new = {(n, a, src, ct): v for n, v, a, src, ct in rows}
    changes = []
    if old:
        for k, v in new.items():
            if k not in old:
                changes.append((k[0], None, v, "added", k[3]))
            elif old[k] != v:
                changes.append((k[0], old[k], v, "updated", k[3]))
        for k, v in old.items():
            if k not in new:
                changes.append((k[0], v, None, "removed", k[3]))

    ts = db.now()
    count = sum(1 for p in packages if p[3] not in ("kernel", "probe"))
    with db.tx() as c:
        c.execute("DELETE FROM packages WHERE vm_id=?", (vm_id,))
        # Who built each package and its source package (host and each container), for EOL and the CVE lookup
        vendors = {None: info.get("vendors") or {}}
        vendors.update({ct["name"]: ct.get("vendors") or {} for ct in containers or []})
        sources = {None: info.get("sources") or {}}
        sources.update({ct["name"]: ct.get("sources") or {} for ct in containers or []})
        # Version probes: where each copy is and which package installed it ("" = installed by hand). Their
        # vendor column holds who made the program when it says so (Oracle / OpenJDK, MySQL / MariaDB).
        c.executemany("INSERT INTO packages(vm_id, name, version, arch, source, container, vendor, src_name, "
                      "path, owner) VALUES(?,?,?,?,?,?,?,?,?,?)",
                      [(vm_id, *r,
                        (vendors.get(r[4], {}).get(r[0]) if r[3] in ("rpm", "deb", "pacman")
                         else (m.get("variant") or None) if r[3] == "probe" else None),
                        sources.get(r[4], {}).get(r[0]) if r[3] in ("rpm", "deb", "apk", "pacman") else None,
                        m.get("path"), m.get("owner"))
                       for r, m in zip(rows, metas)])
        if "unmanaged" in info:          # scans from older scripts do not touch what was found before
            c.execute("DELETE FROM unmanaged WHERE vm_id=?", (vm_id,))
            c.executemany("INSERT OR IGNORE INTO unmanaged(vm_id, path, running) VALUES(?,?,?)",
                          [(vm_id, path, 1 if running else 0) for path, running in info["unmanaged"]])
        c.execute("DELETE FROM containers WHERE vm_id=?", (vm_id,))
        c.executemany("""INSERT INTO containers(vm_id, runtime, cid, name, image, state, status, ports, os_name,
                         os_version, os_family, pkg_count, error, os_id, os_like, os_base)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      [(vm_id, ct["runtime"], ct["cid"], ct["name"], ct["image"], ct["state"], ct["status"],
                        ct["ports"], ct.get("os_name"), ct.get("os_version"), ct.get("os_family"),
                        len([p for p in ct.get("packages", []) if p[3] != "probe"]) if ct.get("packages") else None,
                        ct.get("error"), ct.get("os_id"), ct.get("os_like"), ct.get("os_base"))
                       for ct in containers or []])
        c.execute("UPDATE vms SET container_count=?, containers_error=? WHERE id=?",
                  (len(containers) if containers is not None else None, containers_error, vm_id))
        c.execute("DELETE FROM ports WHERE vm_id=?", (vm_id,))
        c.executemany("INSERT INTO ports(vm_id, proto, address, port) VALUES(?,?,?,?)",
                      [(vm_id, *p) for p in ports])
        c.execute("DELETE FROM services WHERE vm_id=?", (vm_id,))
        c.executemany("INSERT INTO services(vm_id, name) VALUES(?,?)", [(vm_id, n) for n in services])
        c.execute("""UPDATE vms SET hostname=?, os_id=?, os_name=?, os_version=?, os_family=?, kernel=?,
                     arch=?, uptime_s=?, reboot_required=?, pending_updates=?, pending_security=?,
                     last_pkg_update=?, pkg_count=?, last_scan_at=?, last_ok_at=?, os_like=?, os_base=?,
                     last_scan_status='ok', last_scan_error=NULL WHERE id=?""",
                  (info["hostname"], info["os_id"], info["os_name"], info["os_version"], info["os_family"],
                   info["kernel"], info["arch"], info["uptime_s"], info["reboot_required"],
                   info["pending_updates"], info["pending_security"], info["last_pkg_update"], count,
                   ts, ts, info.get("os_like"), info.get("os_base"), vm_id))
        scan_id = c.execute("""INSERT INTO scan_history(vm_id, started_at, finished_at, status, pkg_count,
                               added, removed, changed) VALUES(?,?,?,?,?,?,?,?)""",
                            (vm_id, started_at, ts, "ok", count,
                             sum(1 for ch in changes if ch[3] == "added"),
                             sum(1 for ch in changes if ch[3] == "removed"),
                             sum(1 for ch in changes if ch[3] == "updated"))).lastrowid
        c.executemany("INSERT INTO package_changes(scan_id, vm_id, name, old_version, new_version, change, container) "
                      "VALUES(?,?,?,?,?,?,?)", [(scan_id, vm_id, *ch) for ch in changes])
    eol.sync_tags([vm_id])   # the OS or the applications may have changed (also bumps)


def save_error(vm_id, started_at, error):
    ts = db.now()
    with db.tx() as c:
        c.execute("UPDATE vms SET last_scan_at=?, last_scan_status='error', last_scan_error=? WHERE id=?",
                  (ts, error, vm_id))
        c.execute("INSERT INTO scan_history(vm_id, started_at, finished_at, status, error) VALUES(?,?,?,?,?)",
                  (vm_id, started_at, ts, "error", error))
    db.bump()


def parse_ps(runtime, out):
    """Docker returns one JSON line per container; Podman, a JSON array."""
    text = (out or "").strip()
    if not text:
        return []
    data = json.loads(text) if text.startswith("[") else \
        [json.loads(line) for line in text.splitlines() if line.strip().startswith("{")]
    items = []
    for d in data:
        names = d.get("Names") or ""
        if isinstance(names, list):
            names = ",".join(names)
        ports = d.get("Ports") or ""
        if isinstance(ports, list):
            ports = ", ".join(f"{p.get('host_ip') or '0.0.0.0'}:{p.get('host_port')}->{p.get('container_port')}/"
                              f"{p.get('protocol', 'tcp')}" for p in ports if isinstance(p, dict))
        items.append({"runtime": runtime, "cid": str(d.get("ID") or d.get("Id") or "")[:12],
                      "name": names.lstrip("/"), "image": d.get("Image") or "",
                      "state": str(d.get("State") or "").lower(), "status": d.get("Status") or "",
                      "ports": ports})
    return items


async def _runtime_access(conn, runtime, vm, override):
    """How to talk to Docker/Podman: without sudo, with passwordless sudo, or with the sudo password.

    Returns (prefix, stdin) or (None, None) if there is no permission.
    """
    r = await conn.run(f"{runtime} ps -q", check=False, timeout=30)
    if r.exit_status == 0:
        return "", None
    r = await conn.run(f"sudo -n {runtime} ps -q", check=False, timeout=30)
    if r.exit_status == 0:
        return "sudo -n ", None
    try:
        pw = sudo_password(vm, override)
    except SSHError:
        pw = ""
    if pw:
        r = await conn.run(f"sudo -S -p '' {runtime} ps -q", input=pw + "\n", check=False, timeout=30)
        if r.exit_status == 0:
            return "sudo -S -p '' ", pw + "\n"
    return None, None


async def scan_containers(conn, vm, override, probes):
    """Returns (containers, error). containers = None if the server has neither Docker nor Podman."""
    r = await conn.run("for r in docker podman; do command -v $r >/dev/null 2>&1 && echo $r; done",
                       check=False, timeout=20)
    runtimes = [l.strip() for l in (r.stdout or "").splitlines() if l.strip() in ("docker", "podman")]
    if not runtimes:
        return None, None
    containers, errors = [], []
    script = container_script(probes)
    for rt in runtimes:
        prefix, stdin = await _runtime_access(conn, rt, vm, override)
        if prefix is None:
            errors.append(f"{rt}: no permission (the user is not in the {rt} group and sudo does not work) "
                          "or the service is not running")
            continue
        if prefix:
            db.audit("contenedores_sudo", f"{vm['name']}: {rt} with sudo (read-only)")
        fmt = "--format json" if rt == "podman" else "--format '{{json .}}'"
        ps = await conn.run(f"{prefix}{rt} ps -a --no-trunc {fmt}", input=stdin, check=False, timeout=60,
                            encoding="utf-8", errors="replace")
        if ps.exit_status != 0:
            err_lines = (ps.stderr or "").strip().splitlines()
            errors.append(f"{rt}: {err_lines[-1] if err_lines else 'error al listar contenedores'}")
            continue
        try:
            items = parse_ps(rt, ps.stdout)
        except ValueError:
            errors.append(f"{rt}: could not understand the output of '{rt} ps'")
            continue
        if len(items) > MAX_CONTAINERS:
            errors.append(f"{rt}: only the first {MAX_CONTAINERS} containers are inventoried")
        for ct in items[:MAX_CONTAINERS]:
            if ct["state"] != "running":
                ct["error"] = "Stopped: only running containers are inventoried"
                continue
            try:
                ex = await conn.run(f"{prefix}{rt} exec {shlex.quote(ct['cid'])} sh -c {shlex.quote(script)}",
                                    input=stdin, check=False, timeout=90, encoding="utf-8", errors="replace")
                if MARK + "END" not in (ex.stdout or ""):
                    ct["error"] = "Could not inspect it (image without a shell, e.g. distroless?)"
                else:
                    ct.update(parse_container(ex.stdout, probes))
            except (asyncio.TimeoutError, TimeoutError):
                ct["error"] = "Timed out while inspecting the container"
        containers += items[:MAX_CONTAINERS]
    return containers, "; ".join(errors) or None


async def scan_vm(vm_id, override=None):
    vm = db.q1("SELECT * FROM vms WHERE id=?", (vm_id,))
    if not vm:
        return
    started = db.now()
    probes = active_probes()
    try:
        async with await connect(vm, override) as conn:
            result = await conn.run("/bin/sh -s", input=host_script(probes), check=False, timeout=180,
                                    encoding="utf-8", errors="replace")
            if MARK + "END" not in (result.stdout or ""):
                raise SSHError(script_failure("The inventory script did not finish correctly", result))
            info, packages, ports, services = parse(result.stdout or "", probes)
            # A failure with the containers does not spoil the host inventory
            try:
                containers, containers_error = await scan_containers(conn, vm, override, probes)
            except Exception as e:
                containers, containers_error = [], f"Error while checking containers: {type(e).__name__}: {e}"
        save(vm_id, started, info, packages, ports, services, containers, containers_error)
    except SSHError as e:
        save_error(vm_id, started, str(e))
    except (asyncio.TimeoutError, TimeoutError):
        save_error(vm_id, started, "The scan took more than 3 minutes")
    except Exception as e:
        save_error(vm_id, started, f"{type(e).__name__}: {e}")


# ---------- scan queue ----------

running = {}
_tasks = set()
_sem = None
_sem_size = None


def _semaphore():
    global _sem, _sem_size
    size = int(db.get_setting("scan_concurrency", 15))
    if _sem is None or size != _sem_size:
        _sem, _sem_size = asyncio.Semaphore(size), size
    return _sem


async def _scan_task(vm_id, override):
    try:
        async with _semaphore():
            running[vm_id] = "running"
            await scan_vm(vm_id, override)
    finally:
        running.pop(vm_id, None)


def start_scans(vm_ids, overrides=None):
    """overrides: {vm_id: {username, password, sudo_password}} typed when launching (not stored)."""
    started = 0
    for vm_id in vm_ids:
        if vm_id in running:
            continue
        running[vm_id] = "queued"
        t = asyncio.create_task(_scan_task(vm_id, (overrides or {}).get(vm_id)))
        _tasks.add(t)
        t.add_done_callback(_tasks.discard)
        started += 1
    return started

#!/bin/sh
""":"
for candidate in python3.13 python3.12 python3.11 python3.10 python3.9 python3.8 python3; do
    if command -v "$candidate" >/dev/null 2>&1 &&
        "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)'
    then
        exec "$candidate" "$0" "$@"
    fi
done
echo "ERROR CertM Agent requires Python 3.8 or newer" >&2
exit 1
":"""

import sys

if sys.version_info < (3, 8):
    print(
        "ERROR CertM Agent requires Python 3.8 or newer; "
        f"current version is {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        file=sys.stderr,
    )
    sys.exit(1)

import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import re
import resource
import shutil
import socket
import ssl
import stat
import shlex
import pwd
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional


AGENT_VERSION = "1.0.0-rc.34"
NOFILE_FLOOR = 4096
LOG_TIMEZONE = timezone(timedelta(hours=7))
DEFAULT_CONFIG_FILE = Path("/etc/certm/agent.json")
LOGGER = logging.getLogger("certm-agent")
CONFIG = {}
CONFIG_FILE = DEFAULT_CONFIG_FILE


class ApiError(RuntimeError):
    def __init__(self, code, detail):
        self.code = int(code)
        self.detail = detail
        if isinstance(detail, dict) and detail.get("status") in (
            "ip_pending_approval",
            "ip_rejected",
            "ip_revoked",
        ):
            source_ip = str(detail.get("source_ip", "unknown"))
            message = str(detail.get("message", "Source IP is not approved."))
            rendered = (
                f"CertM source IP {source_ip} is blocked: {message} "
                "Certificate and agent-update operations were not allowed."
            )
        else:
            rendered = f"CertM API HTTP {self.code}: {detail}"
        super().__init__(rendered)


@dataclass
class NginxNode:
    name: str
    args: List[str]
    children: Optional[List["NginxNode"]] = None
    source_file: Optional[str] = None
    start: int = 0
    end: int = 0


@dataclass
class NginxToken:
    value: str
    start: int
    end: int


def log(message, level=logging.INFO):
    LOGGER.log(level, message)
    print(message)


def warn(message):
    log(message, logging.WARNING)


def service_type():
    value = str(CONFIG.get("service", {}).get("type", "nginx")).strip().lower()
    if value not in ("nginx", "apache", "zimbra"):
        raise RuntimeError(f"Unsupported service.type: {value or 'empty'}")
    return value


def service_unit():
    default = "nginx" if service_type() == "nginx" else "httpd"
    value = str(CONFIG.get("service", {}).get("systemd_unit", default)).strip()
    if not value:
        raise RuntimeError("service.systemd_unit must not be empty")
    return value


def control_binary():
    configured = str(CONFIG.get("service", {}).get("control_binary", "")).strip()
    if configured:
        return configured
    if service_type() == "nginx":
        return "nginx"
    for candidate in ("apache2ctl", "apachectl", "httpd"):
        if shutil.which(candidate):
            return candidate
    return "apachectl"


def format_domains(domains, limit=8):
    values = list(dict.fromkeys(str(item) for item in domains))
    visible = values[:limit]
    rendered = ", ".join(visible)
    if len(values) > limit:
        rendered += f", ... (+{len(values) - limit} more)"
    return rendered


def atomic_write(path, data, default_mode=0o600, restore_attributes=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = default_mode
    owner = None
    try:
        existing = path.stat()
        mode = stat.S_IMODE(existing.st_mode)
        owner = (existing.st_uid, existing.st_gid)
    except FileNotFoundError:
        pass
    if restore_attributes is not None:
        mode, uid, gid = restore_attributes
        owner = (uid, gid)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            if isinstance(data, str):
                data = data.encode()
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        if owner is not None:
            os.chown(temporary, owner[0], owner[1])
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def load_config(path):
    global CONFIG, CONFIG_FILE
    CONFIG_FILE = Path(path)
    if not CONFIG_FILE.exists():
        raise RuntimeError(f"Configuration file not found: {CONFIG_FILE}")
    CONFIG = json.loads(CONFIG_FILE.read_text())
    if int(CONFIG.get("config_version", 0)) != 3:
        raise RuntimeError("CertM Linux agent 1.0 requires config_version=3")
    if CONFIG.get("inventory_path_reporting", "agent_only") not in ("agent_only", "reported"):
        raise RuntimeError("inventory_path_reporting must be agent_only or reported")
    service_type()
    service_unit()
    api_base = str(CONFIG.get("api_base", "")).rstrip("/")
    if not api_base.startswith("https://") or not api_base.endswith("/api/v2"):
        raise RuntimeError("api_base must use HTTPS and end with /api/v2")
    client_token = str(CONFIG.get("client_token", "")).strip()
    enrollment_token = str(CONFIG.get("enrollment_token", "")).strip()
    if bool(client_token) == bool(enrollment_token):
        raise RuntimeError(
            f"Exactly one of client_token or enrollment_token is required in {CONFIG_FILE}"
        )
    if len(str(CONFIG.get("display_name", "")).strip()) > 100:
        raise RuntimeError("display_name must not exceed 100 characters")
    roots = CONFIG.get("discovery", {}).get("allowed_certificate_roots", [])
    if not isinstance(roots, list) or not roots:
        raise RuntimeError("discovery.allowed_certificate_roots must not be empty")
    for root in roots:
        if not Path(str(root)).is_absolute():
            raise RuntimeError(f"Allowed certificate root must be absolute: {root}")
    config_roots = CONFIG.get("discovery", {}).get(
        "allowed_config_roots",
        ["/etc/nginx"] if service_type() == "nginx" else ["/etc/httpd", "/etc/apache2"],
    )
    if not isinstance(config_roots, list) or not config_roots:
        raise RuntimeError("discovery.allowed_config_roots must not be empty")
    for root in config_roots:
        if not Path(str(root)).is_absolute():
            raise RuntimeError(f"Allowed web-server config root must be absolute: {root}")
    managed_root = Path(
        CONFIG.get("paths", {}).get(
            "managed_certificate_root",
            "/etc/certm/live",
        )
    )
    if not managed_root.is_absolute():
        raise RuntimeError("paths.managed_certificate_root must be absolute")
    if not path_is_allowed(managed_root, roots):
        raise RuntimeError(
            "paths.managed_certificate_root must be inside an allowed certificate root"
        )
    return CONFIG


def setup_logging():
    log_file = Path(CONFIG.get("paths", {}).get("log_file", "/var/log/certm/certm-agent.log"))
    log_file.parent.mkdir(parents=True, exist_ok=True)
    LOGGER.setLevel(logging.INFO)
    LOGGER.handlers.clear()
    handler = logging.FileHandler(log_file)
    formatter = logging.Formatter(
        "%(asctime)s+07:00 %(levelname)s %(message)s",
        "%Y-%m-%dT%H:%M:%S",
    )
    formatter.converter = lambda timestamp: datetime.fromtimestamp(
        timestamp,
        LOG_TIMEZONE,
    ).timetuple()
    handler.setFormatter(formatter)
    LOGGER.addHandler(handler)


def run(cmd, input_data=None, check=True, timeout=30):
    result = subprocess.run(
        cmd,
        input=input_data,
        text=isinstance(input_data, str) or input_data is None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"Command failed ({' '.join(cmd)}): {detail}")
    return result


def normalize_fingerprint(value):
    if not value:
        return ""
    normalized = re.sub(r"[^0-9a-fA-F]", "", str(value)).lower()
    return normalized if re.fullmatch(r"[0-9a-f]{64}", normalized) else ""


def load_identity():
    token = str(CONFIG.get("client_token", "")).strip()
    if not token:
        token = str(CONFIG.get("enrollment_token", "")).strip()
    machine_path = Path(CONFIG.get("machine_id_file", "/etc/machine-id"))
    if not machine_path.exists():
        raise RuntimeError(f"Machine ID file not found: {machine_path}")
    machine_id = machine_path.read_text().strip()
    if not machine_id:
        raise RuntimeError("Machine ID is empty")
    return token, machine_id


def save_client_token(token):
    token = str(token or "").strip()
    if not token:
        raise RuntimeError("CertM returned an empty client token")
    CONFIG["client_token"] = token
    CONFIG.pop("enrollment_token", None)
    atomic_write(CONFIG_FILE, json.dumps(CONFIG, indent=2) + "\n", 0o600)
    log(f"Client token saved to {CONFIG_FILE}")


def api_request(method, path, token, machine_id, payload=None, query=None):
    url = str(CONFIG["api_base"]).rstrip("/") + path
    if query:
        url += "?" + urllib.parse.urlencode(query)
    data = None
    headers = {
        "Accept": "application/json",
        "Authorization": f"Bearer {token}",
        "X-CertM-Agent-Type": service_type(),
        "X-CertM-Agent-Version": AGENT_VERSION,
        "X-CertM-Machine-ID": machine_id,
        "User-Agent": f"CertM-Agent/{AGENT_VERSION}",
    }
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    timeout = int(CONFIG.get("network", {}).get("api_timeout_seconds", 30))
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode()
            return json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode(errors="replace")
        try:
            detail = json.loads(body)
        except Exception:
            detail = body
        raise ApiError(exc.code, detail) from exc


def configured_ip_addresses():
    addresses = set()
    ip_command = shutil.which("ip")
    commands = []
    if ip_command:
        commands.append([ip_command, "-o", "addr", "show", "up", "scope", "global"])
    hostname_command = shutil.which("hostname")
    if hostname_command:
        commands.append([hostname_command, "-I"])

    for command in commands:
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode != 0:
            continue

        candidates = []
        if command[-1] == "-I":
            candidates = result.stdout.split()
        else:
            for line in result.stdout.splitlines():
                fields = line.split()
                for family in ("inet", "inet6"):
                    if family in fields:
                        index = fields.index(family)
                        if index + 1 < len(fields):
                            candidates.append(fields[index + 1].split("/", 1)[0])

        for candidate in candidates:
            candidate = candidate.split("%", 1)[0]
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if (
                address.is_loopback
                or address.is_link_local
                or address.is_unspecified
                or address.is_multicast
            ):
                continue
            addresses.add(address.compressed)

        if addresses:
            break

    return sorted(
        addresses,
        key=lambda value: (
            ipaddress.ip_address(value).version,
            int(ipaddress.ip_address(value)),
        ),
    )


def read_os_release():
    values = {}
    path = Path("/etc/os-release")
    if path.exists():
        for line in path.read_text(errors="replace").splitlines():
            if "=" not in line or line.startswith("#"):
                continue
            key, value = line.split("=", 1)
            values[key.lower()] = value.strip().strip('"')
    return values


def validate_local_environment():
    if os.geteuid() != 0:
        raise RuntimeError("CertM agent must run as root")
    if sys.version_info < (3, 8):
        raise RuntimeError("Python 3.8 or newer is required")
    control = control_binary()
    for command in ("openssl", control, "systemctl"):
        if shutil.which(command) is None:
            raise RuntimeError(f"Required command not found: {command}")
    openssl = run(["openssl", "version"], check=False)
    if openssl.returncode != 0:
        raise RuntimeError("openssl version failed")
    if service_type() == "nginx":
        web_service = run([control, "-v"], check=False)
        test_command = [control, "-t"]
    else:
        web_service = run([control, "-v"], check=False)
        test_command = [control, "configtest"]
    if web_service.returncode != 0:
        raise RuntimeError(f"{control} version check failed")
    run(test_command, timeout=60)
    unit = service_unit()
    loaded = run(
        ["systemctl", "show", unit, "--property=LoadState", "--value"],
        check=False,
    )
    if loaded.returncode != 0 or loaded.stdout.strip() != "loaded":
        raise RuntimeError(f"systemd unit is not loaded: {unit}")
    active = run(["systemctl", "is-active", "--quiet", unit], check=False)
    if active.returncode != 0:
        raise RuntimeError(f"systemd unit is not active: {unit}")
    machine_path = Path(CONFIG.get("machine_id_file", "/etc/machine-id"))
    if not machine_path.is_file() or not machine_path.read_text().strip():
        raise RuntimeError(f"Machine ID file is missing or empty: {machine_path}")
    mode = stat.S_IMODE(CONFIG_FILE.stat().st_mode)
    if mode & 0o077:
        raise RuntimeError(
            f"Configuration file permissions are too open: {CONFIG_FILE} mode={mode:04o}; "
            "expected 0600"
        )
    return {
        "python": (
            f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        ),
        "openssl": (openssl.stdout or openssl.stderr).strip(),
        "web_service": (web_service.stderr or web_service.stdout).strip(),
        "service_type": service_type(),
        "control_binary": control,
        "systemd_unit": unit,
        "machine_id_file": str(machine_path),
    }


def process_open_file_limit(pid):
    limits = Path(f"/proc/{pid}/limits")
    if not limits.is_file():
        raise RuntimeError(f"Cannot read running service limits: {limits}")
    for line in limits.read_text(errors="replace").splitlines():
        if line.startswith("Max open files"):
            values = line.split()
            if len(values) >= 5:
                soft = values[3]
                hard = values[4]
                return (
                    None if soft == "unlimited" else int(soft),
                    None if hard == "unlimited" else int(hard),
                )
    raise RuntimeError(f"Max open files limit is missing from {limits}")


def service_main_pid():
    result = run(
        ["systemctl", "show", service_unit(), "--property=MainPID", "--value"],
        check=False,
    )
    try:
        pid = int(result.stdout.strip())
    except ValueError as exc:
        raise RuntimeError(f"Cannot determine MainPID for {service_unit()}") from exc
    if result.returncode != 0 or pid < 1 or not Path(f"/proc/{pid}").is_dir():
        raise RuntimeError(f"Invalid MainPID for active service {service_unit()}: {pid}")
    return pid


def process_open_file_count(pid):
    return len(list(Path(f"/proc/{pid}/fd").iterdir()))


def raise_process_nofile(pid, soft, hard, target):
    if not hasattr(resource, "prlimit"):
        raise RuntimeError("Python resource.prlimit is unavailable on this platform")
    target_soft = max(int(soft), int(target))
    if hard is None:
        target_hard = resource.RLIM_INFINITY
    else:
        target_hard = max(int(hard), target_soft)
    resource.prlimit(
        int(pid),
        resource.RLIMIT_NOFILE,
        (target_soft, target_hard),
    )


def validate_reload_capacity(bindings, announce=False):
    pid = service_main_pid()
    soft, hard = process_open_file_limit(pid)
    open_count = process_open_file_count(pid)
    adjusted = False
    adjustment_error = None
    original_soft = soft
    if soft is not None and soft < NOFILE_FLOOR:
        try:
            raise_process_nofile(pid, soft, hard, NOFILE_FLOOR)
            soft, hard = process_open_file_limit(pid)
            adjusted = soft is None or soft >= NOFILE_FLOOR
            if not adjusted:
                adjustment_error = (
                    f"running limit remained {soft} after requesting {NOFILE_FLOOR}"
                )
        except Exception as exc:
            adjustment_error = str(exc)
        if adjusted:
            log(
                f"NOFILE adjusted live for {service_unit()} MainPID={pid}: "
                f"{original_soft} -> {soft}; persistent systemd floor={NOFILE_FLOOR}; "
                "no web-server restart was performed"
            )
        else:
            warn(
                f"NOFILE could not be adjusted live for {service_unit()} MainPID={pid}: "
                f"current={original_soft}, requested={NOFILE_FLOOR}, error={adjustment_error}. "
                "Deployment will continue with normal reload verification and rollback on failure"
            )
    elif announce:
        log(
            f"PREFLIGHT OK: Reload limit MainPID={pid}, "
            f"NOFILE={'unlimited' if soft is None else soft}/"
            f"{'unlimited' if hard is None else hard}, open_fds={open_count}, "
            f"configured_floor={NOFILE_FLOOR}"
        )
    return {
        "main_pid": pid,
        "soft_nofile": "unlimited" if soft is None else soft,
        "hard_nofile": "unlimited" if hard is None else hard,
        "open_fds": open_count,
        "configured_floor": NOFILE_FLOOR,
        "adjusted": adjusted,
        "adjustment_error": adjustment_error,
        "binding_count": len(bindings),
    }


def validate_discovered_environment(bindings):
    if not bindings:
        raise RuntimeError(
            f"No concrete {service_type()} HTTPS bindings were discovered"
        )
    pairs = {}
    config_files = set()
    for binding in bindings:
        certificate = Path(binding["certificate_write_path"])
        key = Path(binding["key_write_path"])
        pairs.setdefault(
            (str(certificate), str(key), binding.get("chain_write_path")),
            binding,
        )
        source = binding.get("config_file")
        if source:
            config_files.add(str(Path(source).resolve(strict=False)))
    for (certificate_value, key_value, _chain_value), binding in pairs.items():
        certificate = Path(certificate_value)
        key = Path(key_value)
        if not certificate.is_file():
            raise RuntimeError(
                f"Configured certificate file is missing for {binding['domain']}: {certificate}"
            )
        if not key.is_file():
            raise RuntimeError(
                f"Configured private key file is missing for {binding['domain']}: {key}"
            )
        if not os.access(certificate, os.R_OK):
            raise RuntimeError(f"Configured certificate is not readable: {certificate}")
        if not os.access(key, os.R_OK):
            raise RuntimeError(f"Configured private key is not readable: {key}")
        if not os.access(certificate.parent, os.W_OK):
            raise RuntimeError(f"Certificate directory is not writable: {certificate.parent}")
        if not os.access(key.parent, os.W_OK):
            raise RuntimeError(f"Private-key directory is not writable: {key.parent}")
        fingerprint_file(certificate)
        validate_cert_key(certificate, key)
        chain_value = binding.get("chain_write_path")
        if chain_value:
            chain = Path(chain_value)
            if not chain.is_file() or not os.access(chain, os.R_OK):
                raise RuntimeError(f"Configured certificate chain is missing or unreadable: {chain}")
            if not os.access(chain.parent, os.W_OK):
                raise RuntimeError(f"Certificate-chain directory is not writable: {chain.parent}")
    for source_value in config_files:
        source = Path(source_value)
        if not source.is_file() or not os.access(source, os.R_OK | os.W_OK):
            raise RuntimeError(f"Web-server config file is not readable and writable: {source}")
    managed_root = Path(
        CONFIG.get("paths", {}).get("managed_certificate_root", "/etc/certm/live")
    )
    if not managed_root.is_dir() or not os.access(managed_root, os.W_OK):
        raise RuntimeError(f"Managed certificate directory is not writable: {managed_root}")
    return {
        "certificate_pairs": len(pairs),
        "config_files": len(config_files),
    }


def nginx_dump():
    result = run([control_binary(), "-T"], timeout=60)
    if "# configuration file " in result.stdout:
        return result.stdout
    if "# configuration file " in result.stderr:
        return "".join(
            line for line in result.stderr.splitlines(keepends=True)
            if not line.lstrip().startswith("nginx:")
        )
    return result.stdout + "\n" + result.stderr


def nginx_prefix():
    result = run([control_binary(), "-V"], check=False)
    text = result.stderr + " " + result.stdout
    match = re.search(r"(?:^|\s)--prefix=([^\s]+)", text)
    return Path(match.group(1)) if match else Path("/")


def tokenize_nginx(text):
    tokens = []
    current = []
    current_start = None
    quote = None
    escaped = False
    comment = False

    def flush(end):
        nonlocal current_start
        if current:
            tokens.append(NginxToken("".join(current), current_start, end))
            current.clear()
            current_start = None

    for position, char in enumerate(text):
        if comment:
            if char == "\n":
                comment = False
            continue
        if quote:
            if escaped:
                current.append(char)
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            else:
                current.append(char)
            continue
        if char == "#":
            flush(position)
            comment = True
        elif char in ("'", '"'):
            if current_start is None:
                current_start = position
            quote = char
        elif char.isspace():
            flush(position)
        elif char in ("{", "}", ";"):
            flush(position)
            tokens.append(NginxToken(char, position, position + 1))
        else:
            if current_start is None:
                current_start = position
            current.append(char)
    if quote:
        raise RuntimeError("Unterminated quote in nginx configuration")
    flush(len(text))
    return tokens


def parse_nginx_nodes(tokens, start=0, nested=False, source_file=None):
    nodes = []
    index = start
    while index < len(tokens):
        if tokens[index].value == "}":
            if not nested:
                raise RuntimeError("Unexpected closing brace in nginx configuration")
            return nodes, index + 1, tokens[index].end
        words = []
        while index < len(tokens) and tokens[index].value not in ("{", "}", ";"):
            words.append(tokens[index])
            index += 1
        if not words:
            raise RuntimeError("Invalid nginx configuration token sequence")
        if index >= len(tokens):
            raise RuntimeError(
                f"Unterminated nginx directive: {' '.join(token.value for token in words)}"
            )
        delimiter = tokens[index]
        if delimiter.value == "}":
            raise RuntimeError(
                f"Missing semicolon before closing brace: "
                f"{' '.join(token.value for token in words)}"
            )
        if delimiter.value == ";":
            nodes.append(
                NginxNode(
                    words[0].value,
                    [token.value for token in words[1:]],
                    source_file=source_file,
                    start=words[0].start,
                    end=delimiter.end,
                )
            )
            index += 1
            continue
        children, index, block_end = parse_nginx_nodes(
            tokens,
            index + 1,
            nested=True,
            source_file=source_file,
        )
        nodes.append(
            NginxNode(
                words[0].value,
                [token.value for token in words[1:]],
                children,
                source_file=source_file,
                start=words[0].start,
                end=block_end,
            )
        )
    if nested:
        raise RuntimeError("Unclosed block in nginx configuration")
    return nodes, index, len(tokens)


def nginx_dump_sections(text):
    sections = []
    source_file = None
    lines = []
    marker = re.compile(r"^# configuration file (.+):\s*$")
    for line in text.splitlines(keepends=True):
        match = marker.match(line.rstrip("\r\n"))
        if match:
            if source_file is not None:
                sections.append((source_file, "".join(lines)))
            source_file = match.group(1)
            lines = []
        elif source_file is not None:
            lines.append(line)
    if source_file is not None:
        sections.append((source_file, "".join(lines)))
    return sections


def parse_nginx_dump(text):
    sections = nginx_dump_sections(text)
    if not sections:
        sections = [(None, text)]
    nodes = []
    for source_file, content in sections:
        filtered = content if source_file else "\n".join(
            line for line in content.splitlines()
            if not line.lstrip().startswith("nginx:")
        )
        parsed, _, _ = parse_nginx_nodes(
            tokenize_nginx(filtered),
            source_file=source_file,
        )
        nodes.extend(parsed)
    return nodes


def walk_server_nodes(nodes):
    for node in nodes:
        if node.children is None:
            continue
        if node.name.lower() == "server":
            yield node
            continue
        yield from walk_server_nodes(node.children)


def node_directives(node, name):
    return [
        child.args for child in (node.children or [])
        if child.children is None and child.name.lower() == name.lower()
    ]


def direct_nodes(node, name):
    return [
        child for child in (node.children or [])
        if child.children is None and child.name.lower() == name.lower()
    ]


def normalize_domain(value):
    value = str(value).strip().rstrip(".").lower()
    if not value or value == "_" or value.startswith(("~", ".")):
        return None
    if "*" in value or "$" in value or "/" in value:
        return None
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if len(value) > 253 or "." not in value:
        return None
    label = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if not all(label.fullmatch(part) for part in value.split(".")):
        return None
    return value


def parse_listen(args, ssl_enabled=False):
    lowered = [str(item).lower() for item in args]
    if not args or ("ssl" not in lowered and not ssl_enabled):
        return None
    target = str(args[0])
    if target.startswith("unix:"):
        return None
    host = "127.0.0.1"
    port_text = target
    if target.startswith("["):
        match = re.fullmatch(r"\[([^]]+)\]:(\d+)", target)
        if not match:
            return None
        host, port_text = match.group(1), match.group(2)
    elif ":" in target:
        host, port_text = target.rsplit(":", 1)
    try:
        port = int(port_text)
    except ValueError:
        return None
    if not 1 <= port <= 65535:
        return None
    if host in ("*", "0.0.0.0"):
        host = "127.0.0.1"
    elif host == "::":
        host = "::1"
    return host, port


def resolved_nginx_path(value, prefix):
    value = str(value).strip()
    if not value or "$" in value:
        return None
    path = Path(value)
    if not path.is_absolute():
        path = Path(prefix) / path
    return Path(os.path.normpath(str(path)))


def path_is_allowed(path, roots):
    resolved = Path(path).resolve(strict=False)
    for root in roots:
        allowed = Path(root).resolve(strict=False)
        try:
            if os.path.commonpath((str(resolved), str(allowed))) == str(allowed):
                return True
        except ValueError:
            continue
    return False


def make_binding_id(domain, port, certificate_path, key_path):
    digest = hashlib.sha256(
        f"{service_type()}\0{domain}\0{port}\0{certificate_path}\0{key_path}".encode()
    ).hexdigest()[:20]
    return f"{service_type()}:{domain}:{port}:{digest}"


def bindings_from_dump(text, prefix, allowed_roots, max_bindings=1000):
    candidates = {}
    warnings = []
    roots = [Path(item) for item in allowed_roots]
    source_contents = {source: content for source, content in nginx_dump_sections(text)}

    for position, server in enumerate(walk_server_nodes(parse_nginx_dump(text)), start=1):
        ssl_enabled = any(
            args and str(args[0]).lower() == "on"
            for args in node_directives(server, "ssl")
        )
        listens = []
        for args in node_directives(server, "listen"):
            parsed = parse_listen(args, ssl_enabled)
            if parsed and parsed not in listens:
                listens.append(parsed)
        if not listens:
            continue

        domains = []
        for args in node_directives(server, "server_name"):
            for raw_domain in args:
                domain = normalize_domain(raw_domain)
                if domain and domain not in domains:
                    domains.append(domain)
                elif not domain:
                    warnings.append(
                        f"server block {position}: skip non-concrete server_name {raw_domain!r}"
                    )
        if not domains:
            warnings.append(f"server block {position}: no concrete DNS server_name")
            continue

        certificate_nodes = [node for node in direct_nodes(server, "ssl_certificate") if node.args]
        key_nodes = [node for node in direct_nodes(server, "ssl_certificate_key") if node.args]
        certificate_values = {str(node.args[0]) for node in certificate_nodes}
        key_values = {str(node.args[0]) for node in key_nodes}
        if (
            len(certificate_values) != 1
            or len(key_values) != 1
            or len(certificate_nodes) != 1
            or len(key_nodes) != 1
        ):
            warnings.append(
                f"server block {position}: require exactly one ssl_certificate and one ssl_certificate_key"
            )
            continue
        certificate_path = resolved_nginx_path(next(iter(certificate_values)), prefix)
        key_path = resolved_nginx_path(next(iter(key_values)), prefix)
        if certificate_path is None or key_path is None:
            warnings.append(f"server block {position}: variable or invalid certificate path")
            continue
        certificate_write_path = certificate_path.resolve(strict=False)
        key_write_path = key_path.resolve(strict=False)
        if certificate_write_path == key_write_path:
            warnings.append(f"server block {position}: certificate and key paths are identical")
            continue
        if not path_is_allowed(certificate_path, roots) or not path_is_allowed(
            certificate_write_path, roots
        ):
            warnings.append(
                f"server block {position}: certificate path is outside allowed roots: {certificate_path}"
            )
            continue
        if not path_is_allowed(key_path, roots) or not path_is_allowed(key_write_path, roots):
            warnings.append(
                f"server block {position}: key path is outside allowed roots: {key_path}"
            )
            continue

        certificate_node = certificate_nodes[0]
        key_node = key_nodes[0]
        source_content = source_contents.get(server.source_file)
        server_text = (
            source_content[server.start:server.end]
            if source_content is not None else None
        )
        server_identity = hashlib.sha256(
            f"{server.source_file or ''}\0{server.start}\0{server.end}\0{server_text or ''}".encode()
        ).hexdigest()[:20]
        site_name = domains[0]
        for host, port in listens:
            for domain in domains:
                binding = {
                    "site_name": site_name,
                    "domain": domain,
                    "port": port,
                    "protocol": "https",
                    "listen_host": host,
                    "certificate_path": str(certificate_path),
                    "key_path": str(key_path),
                    "certificate_write_path": str(certificate_write_path),
                    "key_write_path": str(key_write_path),
                    "binding_id": make_binding_id(domain, port, certificate_path, key_path),
                    "config_file": server.source_file,
                    "config_server_id": server_identity,
                    "config_server_text": server_text,
                    "certificate_directive_start": certificate_node.start - server.start,
                    "certificate_directive_end": certificate_node.end - server.start,
                    "key_directive_start": key_node.start - server.start,
                    "key_directive_end": key_node.end - server.start,
                }
                identity = (domain, port)
                existing = candidates.get(identity)
                if existing:
                    existing_paths = (
                        existing["certificate_write_path"],
                        existing["key_write_path"],
                    )
                    new_paths = (
                        binding["certificate_write_path"],
                        binding["key_write_path"],
                    )
                    if existing_paths != new_paths:
                        raise RuntimeError(
                            f"Ambiguous nginx binding {domain}:{port} uses different certificate paths"
                        )
                    continue
                candidates[identity] = binding

    bindings = sorted(candidates.values(), key=lambda item: (item["domain"], item["port"]))
    if len(bindings) > int(max_bindings):
        raise RuntimeError(
            f"Discovered {len(bindings)} bindings, exceeding configured maximum {max_bindings}"
        )

    certificate_to_key = {}
    key_to_certificate = {}
    for binding in bindings:
        certificate = binding["certificate_write_path"]
        key = binding["key_write_path"]
        if certificate in certificate_to_key and certificate_to_key[certificate] != key:
            raise RuntimeError(f"Certificate path {certificate} is paired with multiple key paths")
        if key in key_to_certificate and key_to_certificate[key] != certificate:
            raise RuntimeError(f"Key path {key} is paired with multiple certificate paths")
        certificate_to_key[certificate] = key
        key_to_certificate[key] = certificate
    return bindings, warnings


def discover_nginx_bindings():
    discovery = CONFIG.get("discovery", {})
    bindings, warnings = bindings_from_dump(
        nginx_dump(),
        nginx_prefix(),
        discovery["allowed_certificate_roots"],
        int(discovery.get("max_bindings", 1000)),
    )
    for message in warnings:
        warn(message)
    log(f"Discovered {len(bindings)} concrete nginx HTTPS binding(s)")
    return bindings


def discover_bindings():
    if service_type() == "nginx":
        return discover_nginx_bindings()
    from certm_agent.apache import discover_apache_bindings

    bindings, warnings = discover_apache_bindings(CONFIG, run, control_binary())
    for message in warnings:
        warn(message)
    log(f"Discovered {len(bindings)} concrete apache HTTPS binding(s)")
    return bindings


def fingerprint_file(path):
    path = Path(path)
    if not path.exists():
        return ""
    result = run(["openssl", "x509", "-in", str(path), "-noout", "-fingerprint", "-sha256"])
    return normalize_fingerprint(result.stdout.split("=", 1)[-1])


def openssl_date_iso(value):
    return datetime.strptime(
        value.strip(), "%b %d %H:%M:%S %Y %Z"
    ).replace(tzinfo=timezone.utc).isoformat()


def inspect_certificate(path):
    path = Path(path)
    if not path.exists():
        return {}
    result = run(
        ["openssl", "x509", "-in", str(path), "-noout", "-subject", "-issuer", "-serial", "-dates"]
    )
    info = {"fingerprint_sha256": fingerprint_file(path)}
    for line in result.stdout.splitlines():
        if line.startswith("subject="):
            info["subject"] = line.split("=", 1)[1].strip()
        elif line.startswith("issuer="):
            info["issuer"] = line.split("=", 1)[1].strip()
        elif line.startswith("serial="):
            info["serial_number"] = line.split("=", 1)[1].strip()
        elif line.startswith("notBefore="):
            info["not_before"] = openssl_date_iso(line.split("=", 1)[1])
        elif line.startswith("notAfter="):
            info["not_after"] = openssl_date_iso(line.split("=", 1)[1])
    return info


def served_fingerprint(binding):
    host = verification_host(binding)
    timeout = int(CONFIG.get("verify", {}).get("connect_timeout_seconds", 15))
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, int(binding["port"])), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=binding["domain"]) as tls:
            return hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()


def verification_host(binding):
    configured_host = str(CONFIG.get("verify", {}).get("connect_host", "")).strip()
    return configured_host or binding.get("listen_host") or "127.0.0.1"


def verify_served(binding, expected):
    timeout = int(CONFIG.get("verify", {}).get("retry_timeout_seconds", 30))
    interval = float(CONFIG.get("verify", {}).get("retry_interval_seconds", 1))
    deadline = time.monotonic() + timeout
    last = ""
    while True:
        try:
            last = normalize_fingerprint(served_fingerprint(binding))
            if last == expected:
                return last
        except Exception as exc:
            last = f"ERROR: {exc}"
        if time.monotonic() >= deadline:
            break
        time.sleep(interval)
    raise RuntimeError(
        f"{binding['domain']}:{binding['port']} via "
        f"{verification_host(binding)}:{binding['port']} does not serve expected certificate; "
        f"expected={expected}; served={last}; "
        f"certificate_path={binding['certificate_path']}; "
        f"config_file={binding.get('config_file') or 'unknown'}"
    )


def validate_cert_key(certificate, key):
    certificate_public = run(
        ["openssl", "x509", "-in", str(certificate), "-pubkey", "-noout"]
    ).stdout
    key_public = run(
        ["openssl", "pkey", "-in", str(key), "-pubout"]
    ).stdout
    if hashlib.sha256(certificate_public.encode()).digest() != hashlib.sha256(
        key_public.encode()
    ).digest():
        raise RuntimeError("Certificate and private key do not match")


def validate_hostname(certificate, domain):
    result = run(
        ["openssl", "x509", "-in", str(certificate), "-noout", "-checkhost", domain],
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"Downloaded certificate does not cover {domain}")


def validate_download_metadata(desired, metadata, expected):
    checks = {
        "id": int(desired["certificate_id"]),
        "certificate_version_id": int(desired["certificate_version_id"]),
        "version_id": str(desired["version_id"]),
        "package_revision": int(desired["package_revision"]),
        "deployment_revision": str(desired["deployment_revision"]),
    }
    for key, wanted in checks.items():
        if key not in metadata:
            raise RuntimeError(f"Download metadata missing {key}")
        actual = metadata[key]
        if key in ("id", "certificate_version_id", "package_revision"):
            actual = int(actual)
        else:
            actual = str(actual)
        if actual != wanted:
            raise RuntimeError(
                f"Download metadata mismatch for {key}: desired={wanted} downloaded={actual}"
            )
    if normalize_fingerprint(metadata.get("fingerprint_sha256")) != expected:
        raise RuntimeError("Downloaded fingerprint metadata does not match desired certificate")


def decode_package(response, desired, domains):
    if response.get("status") != "ok":
        raise RuntimeError(f"Unexpected download response: {response}")
    deployment_id = int(response.get("deployment_id", 0))
    metadata = response.get("certificate", {})
    files = response.get("files", {})
    expected = normalize_fingerprint(desired.get("fingerprint_sha256"))
    if deployment_id < 1 or len(expected) != 64:
        raise RuntimeError("Invalid deployment metadata")
    validate_download_metadata(desired, metadata, expected)
    try:
        certificate = base64.b64decode(files["certificate.pem"], validate=True)
        key = base64.b64decode(files["privkey.pem"], validate=True)
        fullchain = (
            base64.b64decode(files["fullchain.pem"], validate=True)
            if files.get("fullchain.pem") else certificate
        )
    except Exception as exc:
        raise RuntimeError(f"Invalid certificate package encoding: {exc}") from exc

    with tempfile.TemporaryDirectory(prefix="certm-package-") as temporary:
        certificate_path = Path(temporary) / "certificate.pem"
        fullchain_path = Path(temporary) / "fullchain.pem"
        key_path = Path(temporary) / "privkey.pem"
        certificate_path.write_bytes(certificate)
        fullchain_path.write_bytes(fullchain)
        key_path.write_bytes(key)
        validate_cert_key(certificate_path, key_path)
        for domain in domains:
            validate_hostname(certificate_path, domain)
        leaf = fingerprint_file(certificate_path)
        first_fullchain = fingerprint_file(fullchain_path)
        if leaf != expected:
            raise RuntimeError("Downloaded certificate fingerprint does not match metadata")
        if first_fullchain != leaf:
            raise RuntimeError("fullchain.pem does not start with the downloaded leaf certificate")
    return {
        "deployment_id": deployment_id,
        "certificate": certificate,
        "fullchain": fullchain,
        "chain": certificate_chain_tail(fullchain),
        "key": key,
        "expected": expected,
    }


def certificate_chain_tail(fullchain):
    blocks = re.findall(
        rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----[\r\n]*",
        fullchain,
        flags=re.DOTALL,
    )
    return b"".join(blocks[1:])


def restore_selinux_context(paths):
    if shutil.which("restorecon"):
        run(["restorecon", "-F"] + [str(path) for path in paths], check=False)


def group_id(bindings):
    first = bindings[0]
    return hashlib.sha256(
        f"{first['certificate_write_path']}\0{first['key_write_path']}\0"
        f"{first.get('chain_write_path') or ''}".encode()
    ).hexdigest()[:20]


def create_backup(bindings):
    first = bindings[0]
    certificate = Path(first["certificate_write_path"])
    key = Path(first["key_write_path"])
    root = Path(CONFIG.get("paths", {}).get("backup_root", "/opt/certm-agent/bkup"))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = root / group_id(bindings) / stamp
    suffix = 0
    while target.exists():
        suffix += 1
        target = root / group_id(bindings) / f"{stamp}-{suffix}"
    target.mkdir(mode=0o700, parents=True, exist_ok=False)
    manifest = {
        "certificate_path": str(certificate),
        "key_path": str(key),
        "certificate_backup": None,
        "key_backup": None,
        "chain_path": first.get("chain_write_path"),
        "chain_backup": None,
    }
    if certificate.exists():
        destination = target / "certificate.pem"
        shutil.copy2(certificate, destination)
        manifest["certificate_backup"] = str(destination)
    if key.exists():
        destination = target / "privkey.pem"
        shutil.copy2(key, destination)
        manifest["key_backup"] = str(destination)
    if first.get("chain_write_path"):
        chain = Path(first["chain_write_path"])
        if chain.exists():
            destination = target / "chain.pem"
            shutil.copy2(chain, destination)
            manifest["chain_backup"] = str(destination)
    atomic_write(target / "manifest.json", json.dumps(manifest, indent=2) + "\n", 0o600)
    return target, manifest


def restore_backup(manifest):
    for path_key, backup_key, mode in (
        ("certificate_path", "certificate_backup", 0o644),
        ("key_path", "key_backup", 0o600),
        ("chain_path", "chain_backup", 0o644),
    ):
        if not manifest.get(path_key):
            continue
        path = Path(manifest[path_key])
        backup = manifest.get(backup_key)
        if backup:
            atomic_write(path, Path(backup).read_bytes(), mode)
        else:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
    restore_selinux_context(
        [
            value
            for value in (
                manifest.get("certificate_path"),
                manifest.get("key_path"),
                manifest.get("chain_path"),
            )
            if value
        ]
    )


def install_package(bindings, package):
    first = bindings[0]
    certificate = Path(first["certificate_write_path"])
    key = Path(first["key_write_path"])
    chain_value = first.get("chain_write_path")
    if service_type() == "apache" and chain_value:
        if not package["chain"]:
            raise RuntimeError("Apache configuration requires a chain file but package has no chain")
        atomic_write(certificate, package["certificate"], 0o644)
        atomic_write(Path(chain_value), package["chain"], 0o644)
    else:
        atomic_write(certificate, package["fullchain"], 0o644)
    atomic_write(key, package["key"], 0o600)
    restore_selinux_context(
        [certificate, key] + ([Path(chain_value)] if chain_value else [])
    )
    validate_cert_key(certificate, key)


def state_path(binding):
    root = Path(CONFIG.get("paths", {}).get("state_root", "/var/lib/certm/bindings"))
    digest = hashlib.sha256(binding["binding_id"].encode()).hexdigest()
    return root / f"{digest}.json"


def load_state(binding):
    path = state_path(binding)
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def save_state(binding, desired, fingerprint):
    payload = {
        "binding_id": binding["binding_id"],
        "domain": binding["domain"],
        "port": int(binding["port"]),
        "certificate_id": desired["certificate_id"],
        "certificate_version_id": desired["certificate_version_id"],
        "version_id": desired["version_id"],
        "package_revision": int(desired["package_revision"]),
        "deployment_revision": desired["deployment_revision"],
        "fingerprint_sha256": fingerprint,
        "certificate_path": binding["certificate_path"],
        "key_path": binding["key_path"],
        "verified_at": datetime.now(timezone.utc).isoformat(),
    }
    atomic_write(state_path(binding), json.dumps(payload, indent=2) + "\n", 0o600)


def desired_for(binding, token, machine_id):
    try:
        response = api_request(
            "GET",
            "/cert/desired",
            token,
            machine_id,
            query={"domain": binding["domain"]},
        )
    except ApiError as exc:
        detail = exc.detail if isinstance(exc.detail, dict) else {}
        if exc.code == 404 and detail.get("status") == "not_found":
            return None
        raise
    if response.get("status") != "ok":
        raise RuntimeError(
            f"Unexpected desired certificate response for {binding['domain']}: {response}"
        )
    return response


def desired_identity(desired):
    return (
        int(desired["certificate_id"]),
        int(desired["certificate_version_id"]),
        str(desired["version_id"]),
        int(desired["package_revision"]),
        str(desired["deployment_revision"]),
        normalize_fingerprint(desired["fingerprint_sha256"]),
    )


def report_deployment(
    token,
    machine_id,
    deployment_id,
    status,
    installed=None,
    served=None,
    message="",
):
    if status == "FAILED" and CONFIG.get("inventory_path_reporting", "agent_only") == "agent_only":
        log(message, logging.ERROR)
        message = "Deployment failed. Review the local agent log for details."
    payload = {
        "deployment_id": deployment_id,
        "status": status,
        "message": message,
    }
    if installed:
        payload["installed_fingerprint"] = installed
    if served:
        payload["served_fingerprint"] = served
    return api_request("POST", "/deployment/report", token, machine_id, payload)


def inventory_item(binding):
    info = inspect_certificate(binding["certificate_write_path"])
    served = ""
    try:
        served = normalize_fingerprint(served_fingerprint(binding))
    except Exception:
        pass
    item = {
        "site_name": binding["site_name"],
        "domain": binding["domain"],
        "port": int(binding["port"]),
        "protocol": "https",
        "subject": info.get("subject"),
        "issuer": info.get("issuer"),
        "serial_number": info.get("serial_number"),
        "fingerprint_sha256": info.get("fingerprint_sha256") or None,
        "served_fingerprint_sha256": served or None,
        "not_before": info.get("not_before"),
        "not_after": info.get("not_after"),
        "binding_id": binding["binding_id"],
    }
    if CONFIG.get("inventory_path_reporting", "agent_only") == "agent_only":
        item["path_reporting"] = "agent_only"
    else:
        item["cert_path"] = binding["certificate_path"]
        item["key_path"] = binding["key_path"]
    return item


def push_inventory(bindings, token, machine_id):
    items = [inventory_item(binding) for binding in bindings]
    response = api_request(
        "POST",
        "/client/inventory",
        token,
        machine_id,
        {
            "service": service_type(),
            "hostname": socket.gethostname(),
            "display_name": str(CONFIG.get("display_name", "")).strip(),
            "agent_version": AGENT_VERSION,
            "ip_addresses": configured_ip_addresses(),
            "items": items,
        },
    )
    log(f"Inventory submitted: {response.get('summary', {})}")
    return response


def binding_groups(bindings):
    groups = {}
    for binding in bindings:
        key = (
            binding["certificate_write_path"],
            binding["key_write_path"],
            binding.get("chain_write_path"),
        )
        groups.setdefault(key, []).append(binding)
    return [groups[key] for key in sorted(groups)]


def managed_certificate_directory_name(desired):
    pattern = str(
        desired.get("certificate_primary_domain")
        or desired.get("matched_pattern")
        or desired.get("domain")
        or ""
    ).strip().lower().rstrip(".")
    if pattern.startswith("*."):
        pattern = pattern[2:]

    labels = pattern.split(".")
    if (
        not pattern
        or len(pattern) > 253
        or len(labels) < 2
        or any(
            len(label) > 63
            or not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
                label,
            )
            for label in labels
        )
    ):
        raise RuntimeError("Desired certificate domain is not safe for a managed path")
    return pattern


def managed_certificate_paths(desired):
    certificate_id = int(desired["certificate_id"])
    if certificate_id < 1:
        raise RuntimeError("Desired certificate_id must be positive")
    revision = str(desired.get("deployment_revision", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", revision):
        raise RuntimeError("Desired deployment_revision is not safe for a managed path")
    root = Path(
        CONFIG.get("paths", {}).get(
            "managed_certificate_root",
            "/etc/certm/live",
        )
    )
    allowed_roots = CONFIG.get("discovery", {}).get("allowed_certificate_roots", [])
    directory = root / managed_certificate_directory_name(desired) / revision
    certificate = directory / "fullchain.pem"
    key = directory / "privkey.pem"
    certificate_write = certificate.resolve(strict=False)
    key_write = key.resolve(strict=False)
    for path in (certificate, key, certificate_write, key_write):
        if not path_is_allowed(path, allowed_roots):
            raise RuntimeError(f"Managed certificate path is outside allowed roots: {path}")
    if certificate_write == key_write:
        raise RuntimeError("Managed certificate and key paths resolve to the same file")
    return {
        "certificate_path": str(certificate),
        "key_path": str(key),
        "certificate_write_path": str(certificate_write),
        "key_write_path": str(key_write),
    }


def split_plan(bindings, desired_values):
    if len(bindings) != len(desired_values):
        raise RuntimeError("Internal error: binding and desired counts differ")
    servers = {}
    for binding, desired in zip(bindings, desired_values):
        server_id = binding.get("config_server_id")
        if not server_id:
            raise RuntimeError(
                f"Cannot locate {service_type()} virtual host for "
                f"{binding['domain']}:{binding['port']}"
            )
        item = servers.setdefault(
            server_id,
            {
                "binding": binding,
                "bindings": [],
                "desired": [],
            },
        )
        item["bindings"].append(binding)
        item["desired"].append(desired)

    for item in servers.values():
        identities = {
            desired_identity(value) if value is not None else None
            for value in item["desired"]
        }
        if len(identities) != 1:
            domains = sorted({binding["domain"] for binding in item["bindings"]})
            split_hint = (
                "Split these server_name values into separate server blocks first"
                if service_type() == "nginx"
                else "Split these ServerName/ServerAlias values into separate VirtualHost blocks first"
            )
            raise RuntimeError(
                f"One {service_type()} virtual host cannot use different CertM assignments: "
                + ", ".join(domains)
                + f". {split_hint}"
            )
        item["desired"] = item["desired"][0]

    targets = {}
    untouched = []
    for item in servers.values():
        desired = item["desired"]
        if desired is None:
            untouched.extend(item["bindings"])
            continue
        identity = desired_identity(desired)
        target = targets.setdefault(
            identity,
            {
                "desired": desired,
                "bindings": [],
                "servers": [],
                "paths": managed_certificate_paths(desired),
            },
        )
        target["bindings"].extend(item["bindings"])
        target["servers"].append(item)
    target_values = list(targets.values())
    path_owners = {}
    for identity, target in targets.items():
        path_key = (
            target["paths"]["certificate_write_path"],
            target["paths"]["key_write_path"],
        )
        previous = path_owners.get(path_key)
        if previous is not None and previous != identity:
            raise RuntimeError(
                "Different desired certificate revisions resolve to the same managed paths"
            )
        path_owners[path_key] = identity
    return target_values, untouched


def nginx_path_literal(path):
    value = str(path)
    if not re.fullmatch(r"[A-Za-z0-9_./:+-]+", value):
        raise RuntimeError(f"Managed nginx path contains unsupported characters: {value}")
    return value


def nginx_directive_replacement(binding, start_key, end_key, replacement):
    server_text = binding["config_server_text"]
    start = int(binding[start_key])
    end = int(binding[end_key])
    line_end = server_text.find("\n", end)
    if line_end < 0:
        line_end = len(server_text)
    trailing = server_text[end:line_end]
    if re.fullmatch(
        r"[ \t]*#\s*managed\s+by\s+Certbot[ \t]*",
        trailing,
        flags=re.IGNORECASE,
    ):
        end = line_end
        replacement += " # managed by CertM"
    return start, end, replacement


def render_nginx_split_config_updates(targets):
    changes = {}
    allowed_roots = CONFIG.get("discovery", {}).get(
        "allowed_config_roots",
        ["/etc/nginx"],
    )
    for target in targets:
        paths = target["paths"]
        certificate_literal = nginx_path_literal(paths["certificate_path"])
        key_literal = nginx_path_literal(paths["key_path"])
        for server in target["servers"]:
            binding = server["binding"]
            source_value = binding.get("config_file")
            expected = binding.get("config_server_text")
            if not source_value or expected is None:
                raise RuntimeError(
                    f"nginx -T did not identify an editable config file for {binding['domain']}"
                )
            source = Path(source_value)
            if not source.is_absolute():
                raise RuntimeError(f"nginx config path is not absolute: {source}")
            try:
                write_path = source.resolve(strict=True)
            except FileNotFoundError as exc:
                raise RuntimeError(f"nginx config file disappeared: {source}") from exc
            if not path_is_allowed(source, allowed_roots) or not path_is_allowed(
                write_path,
                allowed_roots,
            ):
                raise RuntimeError(f"nginx config path is outside allowed roots: {source}")
            key = str(write_path)
            entry = changes.setdefault(
                key,
                {
                    "path": write_path,
                    "content": write_path.read_text(),
                    "replacements": [],
                },
            )
            positions = [
                match.start()
                for match in re.finditer(re.escape(expected), entry["content"])
            ]
            if len(positions) != 1:
                raise RuntimeError(
                    f"nginx server block changed or is not unique in {source}; rerun discovery"
                )
            base = positions[0]
            certificate_edit = nginx_directive_replacement(
                binding,
                "certificate_directive_start",
                "certificate_directive_end",
                f"ssl_certificate {certificate_literal};",
            )
            key_edit = nginx_directive_replacement(
                binding,
                "key_directive_start",
                "key_directive_end",
                f"ssl_certificate_key {key_literal};",
            )
            entry["replacements"].extend(
                [
                    (
                        base + certificate_edit[0],
                        base + certificate_edit[1],
                        certificate_edit[2],
                    ),
                    (
                        base + key_edit[0],
                        base + key_edit[1],
                        key_edit[2],
                    ),
                ]
            )

    rendered = {}
    for entry in changes.values():
        content = entry["content"]
        replacements = sorted(entry["replacements"], reverse=True)
        previous_start = len(content) + 1
        for start, end, replacement in replacements:
            if not 0 <= start < end <= len(content) or end > previous_start:
                raise RuntimeError(f"Overlapping or invalid nginx edit in {entry['path']}")
            content = content[:start] + replacement + content[end:]
            previous_start = start
        rendered[str(entry["path"])] = content
    return rendered


def render_split_config_updates(targets):
    if service_type() == "nginx":
        return render_nginx_split_config_updates(targets)
    from certm_agent.apache import render_apache_split_config_updates

    return render_apache_split_config_updates(targets, CONFIG, path_is_allowed)


def create_file_set_backup(bindings, paths):
    root = Path(CONFIG.get("paths", {}).get("backup_root", "/opt/certm-agent/bkup"))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = root / group_id(bindings) / f"{stamp}-config-split"
    suffix = 0
    while target.exists():
        suffix += 1
        target = root / group_id(bindings) / f"{stamp}-config-split-{suffix}"
    target.mkdir(mode=0o700, parents=True, exist_ok=False)
    manifest = []
    for index, value in enumerate(sorted({str(Path(item)) for item in paths}), start=1):
        path = Path(value)
        record = {
            "path": str(path),
            "backup": None,
        }
        if path.exists():
            destination = target / f"{index:03d}-{path.name}"
            info = path.stat()
            record["attributes"] = [stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid]
            shutil.copy2(path, destination)
            record["backup"] = str(destination)
        manifest.append(record)
    atomic_write(target / "manifest.json", json.dumps(manifest, indent=2) + "\n", 0o600)
    return target, manifest


def restore_file_set(manifest):
    restored = []
    for record in manifest:
        path = Path(record["path"])
        backup = record.get("backup")
        if backup:
            atomic_write(path, Path(backup).read_bytes(), restore_attributes=record.get("attributes"))
        else:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        restored.append(path)
    restore_selinux_context(restored)


def binding_with_managed_paths(binding, paths):
    updated = dict(binding)
    updated.update(paths)
    updated["binding_id"] = make_binding_id(
        updated["domain"],
        int(updated["port"]),
        updated["certificate_path"],
        updated["key_path"],
    )
    return updated


def public_binding(binding):
    fields = (
        "site_name",
        "domain",
        "port",
        "protocol",
        "listen_host",
        "certificate_path",
        "key_path",
        "certificate_write_path",
        "key_write_path",
        "binding_id",
    )
    return {field: binding[field] for field in fields}


def webserver_config_test():
    control = control_binary()
    command = [control, "-t"] if service_type() == "nginx" else [control, "configtest"]
    run(command, timeout=60)


def process_children(pid):
    path = Path(f"/proc/{pid}/task/{pid}/children")
    if not path.is_file():
        return set()
    return {int(value) for value in path.read_text().split() if value.isdigit()}


def webserver_test_reload():
    webserver_config_test()
    unit = service_unit()
    main_pid = service_main_pid()
    before = process_children(main_pid)
    run(["systemctl", "reload", unit])
    active = run(["systemctl", "is-active", "--quiet", unit], check=False)
    if active.returncode != 0:
        raise RuntimeError(f"Web-server systemd unit is not active after reload: {unit}")
    if before:
        deadline = time.monotonic() + 10
        after = process_children(main_pid)
        while not (after - before) and time.monotonic() < deadline:
            time.sleep(0.25)
            after = process_children(main_pid)
        if not (after - before):
            raise RuntimeError(
                f"{unit} reload returned success but created no new worker process; "
                "the running master likely rejected reconfiguration. Check the global "
                "web-server error log and NOFILE limit"
            )


def deploy_group(bindings, desired, token, machine_id, dry_run=False):
    expected = normalize_fingerprint(desired.get("fingerprint_sha256"))
    revision = str(desired.get("deployment_revision", ""))
    domains = [binding["domain"] for binding in bindings]
    certificate_path = bindings[0]["certificate_write_path"]
    local_fingerprint = fingerprint_file(certificate_path)
    states_current = all(
        load_state(binding).get("deployment_revision") == revision for binding in bindings
    )
    if local_fingerprint == expected:
        try:
            for binding in bindings:
                verify_served(binding, expected)
            if dry_run:
                note = "already current" if states_current else "would refresh state"
            else:
                for binding in bindings:
                    save_state(binding, desired, expected)
                note = "state refreshed" if not states_current else "already current"
            log(
                f"Group {group_id(bindings)} {note} and verified for "
                f"{format_domains(domains)}"
            )
            return False
        except Exception as exc:
            warn(f"Local certificate matches but served verification failed; redeploying: {exc}")

    if dry_run:
        log(
            f"DRY RUN would deploy {revision} to group {group_id(bindings)} "
            f"for {format_domains(domains)}"
        )
        return False

    representative = bindings[0]
    response = api_request(
        "GET",
        "/cert/download",
        token,
        machine_id,
        query={
            "domain": representative["domain"],
            "service": service_type(),
            "port": int(representative["port"]),
        },
    )
    package = decode_package(response, desired, domains)
    deployment_id = package["deployment_id"]
    _, manifest = create_backup(bindings)
    complete_backup = bool(
        manifest["certificate_backup"]
        and manifest["key_backup"]
        and (not manifest.get("chain_path") or manifest.get("chain_backup"))
    )
    try:
        install_package(bindings, package)
        webserver_test_reload()
        installed = fingerprint_file(certificate_path)
        if installed != expected:
            raise RuntimeError("Installed fingerprint does not match desired certificate")
        served_values = [verify_served(binding, expected) for binding in bindings]
        report = report_deployment(
            token,
            machine_id,
            deployment_id,
            "SUCCESS",
            installed=installed,
            served=served_values[-1],
            message=(
                f"Certificate installed, {service_type()} reloaded and "
                f"{len(bindings)} binding(s) verified"
            ),
        )
        if report.get("status") != "ok":
            raise RuntimeError(f"CertM rejected SUCCESS report: {report}")
        for binding in bindings:
            save_state(binding, desired, expected)
        log(
            f"CERTIFICATE UPDATE SUCCESSFUL: {revision} for "
            f"{format_domains(domains)}"
        )
        return True
    except Exception as exc:
        failure = str(exc)
        if complete_backup:
            try:
                restore_backup(manifest)
                webserver_test_reload()
                rollback_text = "Rollback completed successfully"
            except Exception as rollback_exc:
                rollback_text = f"Rollback failed: {rollback_exc}"
        else:
            rollback_text = "No complete previous certificate/key pair was available for rollback"
        try:
            report_deployment(
                token,
                machine_id,
                deployment_id,
                "FAILED",
                message=f"{failure}. {rollback_text}",
            )
        except Exception as report_exc:
            warn(f"Unable to report failed deployment: {report_exc}")
        raise RuntimeError(f"Deployment failed: {failure}. {rollback_text}")


def managed_target_is_current(target, dry_run=False):
    desired = target["desired"]
    paths = target["paths"]
    expected = normalize_fingerprint(desired.get("fingerprint_sha256"))
    managed_certificate = paths["certificate_write_path"]
    managed_key = paths["key_write_path"]

    for binding in target["bindings"]:
        if (
            binding["certificate_write_path"] != managed_certificate
            or binding["key_write_path"] != managed_key
        ):
            return False

    if fingerprint_file(managed_certificate) != expected:
        return False

    try:
        for binding in target["bindings"]:
            verify_served(binding, expected)
    except Exception as exc:
        warn(f"Managed certificate matches but served verification failed; redeploying: {exc}")
        return False

    if not dry_run:
        for binding in target["bindings"]:
            save_state(binding, desired, expected)

    domains = sorted({binding["domain"] for binding in target["bindings"]})
    log(
        f"Managed certificate {desired['deployment_revision']} is current and verified for "
        f"{format_domains(domains)}"
    )
    return True


def deploy_split_group(bindings, desired_values, token, machine_id, dry_run=False, all_bindings=None):
    targets, untouched = split_plan(bindings, desired_values)
    targets = [
        target
        for target in targets
        if not managed_target_is_current(target, dry_run)
    ]
    if not targets:
        return False

    for target in targets:
        domains = sorted({binding["domain"] for binding in target["bindings"]})
        paths = target["paths"]
        log(
            f"{'DRY RUN would manage' if dry_run else 'Managing'} {service_type()} config for "
            f"{format_domains(domains)} -> {paths['certificate_path']}"
        )
    if untouched:
        domains = sorted({binding["domain"] for binding in untouched})
        log(
            "No CertM assignment for "
            + format_domains(domains)
            + f"; their current {service_type()} paths will remain unchanged"
        )
    config_updates = render_split_config_updates(targets)
    if dry_run:
        log(
            f"DRY RUN validated {service_type()} config edits for: "
            + ", ".join(sorted(config_updates))
        )
        return False

    deployments = []
    manifest = None
    local_changes_started = False
    try:
        for target in targets:
            representative = target["bindings"][0]
            response = api_request(
                "GET",
                "/cert/download",
                token,
                machine_id,
                query={
                    "domain": representative["domain"],
                    "service": service_type(),
                    "port": int(representative["port"]),
                },
            )
            domains = sorted({binding["domain"] for binding in target["bindings"]})
            package = decode_package(response, target["desired"], domains)
            deployments.append(
                {
                    "target": target,
                    "package": package,
                    "bindings": [
                        binding_with_managed_paths(binding, target["paths"])
                        for binding in target["bindings"]
                    ],
                }
            )

        changed_paths = list(config_updates)
        for deployment in deployments:
            paths = deployment["target"]["paths"]
            changed_paths.extend(
                [paths["certificate_write_path"], paths["key_write_path"]]
            )
        directory, manifest = create_file_set_backup(bindings, changed_paths)
        if service_type() == "nginx":
            # Include every hostname using a touched config or certificate.
            affected = set(changed_paths)
            original_bindings = [
                b for b in (all_bindings or bindings)
                if binding_uses_files(b, affected)
            ]
            endpoints = endpoint_snapshot(original_bindings)
            originals = backup_original_pairs(directory, original_bindings, affected)

        local_changes_started = True
        for deployment in deployments:
            install_package([deployment["target"]["paths"]], deployment["package"])
        for path, content in config_updates.items():
            atomic_write(path, content)
        restore_selinux_context(config_updates)
        webserver_test_reload()

        for deployment in deployments:
            target = deployment["target"]
            desired = target["desired"]
            expected = normalize_fingerprint(desired.get("fingerprint_sha256"))
            installed = fingerprint_file(target["paths"]["certificate_write_path"])
            if installed != expected:
                raise RuntimeError("Installed fingerprint does not match desired certificate")
            served_values = [
                verify_served(binding, expected)
                for binding in deployment["bindings"]
            ]
            deployment["installed"] = installed
            deployment["served"] = served_values[-1]

        for deployment in deployments:
            target = deployment["target"]
            package = deployment["package"]
            domains = sorted({binding["domain"] for binding in deployment["bindings"]})
            report = report_deployment(
                token,
                machine_id,
                package["deployment_id"],
                "SUCCESS",
                installed=deployment["installed"],
                served=deployment["served"],
                message=(
                    f"Certificate installed, {service_type()} config split, "
                    f"{service_type()} reloaded and "
                    f"{len(deployment['bindings'])} binding(s) verified"
                ),
            )
            if report.get("status") != "ok":
                raise RuntimeError(f"CertM rejected SUCCESS report: {report}")
            expected = normalize_fingerprint(target["desired"].get("fingerprint_sha256"))
            for binding in deployment["bindings"]:
                save_state(binding, target["desired"], expected)
            log(
                "CERTIFICATE UPDATE SUCCESSFUL: "
                f"{target['desired']['deployment_revision']} for {format_domains(domains)}"
            )
        if service_type() == "nginx":
            record_rollback(directory, manifest, endpoints, originals)
        return True
    except Exception as exc:
        failure = str(exc)
        if local_changes_started and manifest is not None:
            try:
                restore_file_set(manifest)
                webserver_test_reload()
                rollback_text = "Config and certificate rollback completed successfully"
            except Exception as rollback_exc:
                rollback_text = f"Rollback failed: {rollback_exc}"
        else:
            rollback_text = "No local changes were made"
        for deployment in deployments:
            try:
                report_deployment(
                    token,
                    machine_id,
                    deployment["package"]["deployment_id"],
                    "FAILED",
                    message=f"{failure}. {rollback_text}",
                )
            except Exception as report_exc:
                warn(f"Unable to report failed deployment: {report_exc}")
        raise RuntimeError(f"Split deployment failed: {failure}. {rollback_text}")


def read_active_identity():
    token, machine_id = load_identity()
    identity = api_request("GET", "/client/preflight", token, machine_id)
    if identity.get("status") == "pending_approval":
        raise RuntimeError(f"Client {identity.get('client_id')} is waiting for administrator approval")
    if identity.get("status") != "active":
        raise RuntimeError(f"CertM denied client identity: {identity.get('status')}")
    status = api_request("GET", "/client/status", token, machine_id)
    if status.get("status") != "active":
        raise RuntimeError(f"Client is not ACTIVE: {status.get('status')}")
    return token, machine_id


def enrollment_payload(os_release):
    machine_id = Path(CONFIG.get("machine_id_file", "/etc/machine-id")).read_text().strip()
    return {
        "machine_id": machine_id,
        "hostname": socket.gethostname(),
        "display_name": str(CONFIG.get("display_name", "")).strip(),
        "agent_type": service_type(),
        "agent_version": AGENT_VERSION,
        "os_name": os_release.get("id") or os_release.get("name") or "linux",
        "os_version": os_release.get("version_id") or "",
        "ip_addresses": configured_ip_addresses(),
    }


def preflight(auto_enroll=False):
    environment = validate_local_environment()
    bindings = discover_bindings()
    discovered = validate_discovered_environment(bindings)
    validate_reload_capacity(bindings, announce=True)
    token, machine_id = load_identity()
    os_release = read_os_release()
    log(f"PREFLIGHT OK: CertM Agent version={AGENT_VERSION}")
    log(
        "PREFLIGHT OK: Platform="
        f"{os_release.get('pretty_name', os_release.get('name', 'Linux'))}"
    )
    log(f"PREFLIGHT OK: Python={environment['python']} (minimum 3.8)")
    log(f"PREFLIGHT OK: OpenSSL={environment['openssl']}")
    log(f"PREFLIGHT OK: Web service={environment['web_service']}")
    log(f"PREFLIGHT OK: {environment['service_type']} configuration syntax is valid")
    log(f"PREFLIGHT OK: systemd unit {environment['systemd_unit']} is active")
    log(f"PREFLIGHT OK: Machine ID={environment['machine_id_file']}")
    log(
        f"PREFLIGHT OK: Discovered bindings={len(bindings)}, "
        f"certificate/key pairs={discovered['certificate_pairs']}, "
        f"config files={discovered['config_files']}"
    )
    identity = api_request("GET", "/client/preflight", token, machine_id)
    status = str(identity.get("status", "")).lower()
    if status == "enrollment_available":
        log("PREFLIGHT OK: CertM API is reachable and enrollment is available")
        if not auto_enroll:
            answer = input(
                "All preflight checks passed. Enroll this server now? [y/N]: "
            ).strip().lower()
            if answer not in ("y", "yes"):
                log("Enrollment skipped")
                return
        response = api_request(
            "POST", "/client/enroll", token, machine_id, enrollment_payload(os_release)
        )
        if str(response.get("status", "")).lower() != "pending_approval":
            raise RuntimeError(f"Unexpected enrollment response: {response}")
        save_client_token(response.get("client_token"))
        log(
            f"Enrollment successful. Client ID={response.get('client_id')} "
            "status=PENDING_APPROVAL"
        )
        return
    if status == "pending_approval":
        log(f"Client ID={identity.get('client_id')} is PENDING_APPROVAL")
        return
    if status == "active":
        log(f"Client identity valid. Client ID={identity.get('client_id')} status=ACTIVE")
        return
    raise RuntimeError(f"CertM denied client identity: {status or identity}")


def inventory():
    validate_local_environment()
    token, machine_id = read_active_identity()
    bindings = discover_bindings()
    push_inventory(bindings, token, machine_id)


def renew(dry_run=False):
    validate_local_environment()
    token, machine_id = read_active_identity()
    bindings = discover_bindings()
    validate_reload_capacity(bindings)
    push_inventory(bindings, token, machine_id)
    changed = 0
    errors = []

    for group in binding_groups(bindings):
        try:
            desired_values = [desired_for(binding, token, machine_id) for binding in group]
            present = [value for value in desired_values if value is not None]
            domains = [binding["domain"] for binding in group]
            if not present:
                log(
                    f"Group {group_id(group)} has no assigned certificate for "
                    f"{format_domains(domains)}; keeping current files"
                )
                continue
            identities = {desired_identity(value) for value in present}
            if service_type() == "nginx":
                changed_now = deploy_split_group(
                    group,
                    desired_values,
                    token,
                    machine_id,
                    dry_run,
                    all_bindings=bindings,
                )
            elif len(present) == len(group) and len(identities) == 1:
                changed_now = deploy_group(group, present[0], token, machine_id, dry_run)
            else:
                changed_now = deploy_split_group(
                    group,
                    desired_values,
                    token,
                    machine_id,
                    dry_run,
                )
            if changed_now:
                changed += 1
        except Exception as exc:
            errors.append(str(exc))
            log(f"ERROR {exc}", logging.ERROR)

    if changed:
        try:
            post_bindings = discover_bindings()
            push_inventory(post_bindings, token, machine_id)
        except Exception as exc:
            warn(f"Post-renew inventory failed: {exc}")
    if errors:
        raise RuntimeError("; ".join(errors))
    log(f"Renew completed successfully; changed_groups={changed}; dry_run={dry_run}")


# Zimbra uses its certificate manager, never edits its generated nginx config.
ZIMBRA_HOME = Path('/opt/zimbra')
ZIMBRA_COMM = ZIMBRA_HOME / 'ssl/zimbra/commercial'


def zimbra_run(*args, check=True, timeout=120):
    return run(['su', '-', 'zimbra', '-c', shlex.join(str(x) for x in args)],
               check=check, timeout=timeout)


def zimbra_window(now=None):
    # Vietnam has a fixed UTC+07 offset; works on Python 3.8 without zoneinfo.
    now = now or datetime.now(LOG_TIMEZONE)
    return 0 <= now.astimezone(LOG_TIMEZONE).hour < 4


def zimbra_binding():
    if os.geteuid() != 0:
        raise RuntimeError('CertM Zimbra agent must run as root')
    if stat.S_IMODE(CONFIG_FILE.stat().st_mode) & 0o077:
        raise RuntimeError('Agent config must have mode 0600')
    for name in ('zmhostname', 'zmcertmgr', 'zmcontrol'):
        if not (ZIMBRA_HOME / 'bin' / name).is_file():
            raise RuntimeError('Missing Zimbra tool: ' + name)
    domain = zimbra_run('/opt/zimbra/bin/zmhostname').stdout.strip().lower()
    if not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?', domain) or '.' not in domain:
        raise RuntimeError('Invalid Zimbra hostname')
    cert = str(ZIMBRA_COMM / 'commercial.crt')
    key = str(ZIMBRA_COMM / 'commercial.key')
    if not Path(cert).is_file() or not Path(key).is_file():
        raise RuntimeError('Existing commercial certificate/key are required for this Zimbra adapter')
    return {'domain': domain, 'port': 443, 'listen_host': '127.0.0.1',
            'site_name': 'Zimbra server certificate', 'binding_id': 'zimbra:' + domain,
            'certificate_path': cert, 'certificate_write_path': cert,
            'key_path': key, 'key_write_path': key}


def zimbra_ldap_endpoint():
    value = zimbra_run('/opt/zimbra/bin/zmlocalconfig', 'ldap_url').stdout
    match = re.search(r'^ldap_url\s*=\s*(.+)$', value, re.M)
    urls = match.group(1).split() if match else []
    if len(urls) != 1:
        raise RuntimeError('Zimbra single-server verification requires exactly one configured ldap_url')
    parsed = urllib.parse.urlsplit(urls[0])
    if (parsed.scheme not in ('ldap', 'ldaps') or not parsed.hostname or
            parsed.username is not None or parsed.password is not None or
            parsed.path not in ('', '/') or parsed.query or parsed.fragment):
        raise RuntimeError('Unsupported Zimbra ldap_url')
    port = parsed.port or (636 if parsed.scheme == 'ldaps' else 389)
    host = parsed.hostname
    address = '[' + host + ']' if ':' in host else host
    command = ['openssl', 's_client', '-connect', address + ':' + str(port),
               '-servername', host, '-showcerts']
    if parsed.scheme == 'ldap':
        command.extend(['-starttls', 'ldap'])
    return command


def zimbra_trusted_roots():
    context = ssl.create_default_context()
    # OpenSSL loads hashed CA directories lazily. Enumerating an unused context
    # can therefore return zero even though openssl verify succeeds.
    capath = ssl.get_default_verify_paths().capath
    for directory in (capath or '').split(os.pathsep):
        if not directory:
            continue
        for candidate in sorted(Path(directory).glob('*')):
            # Only entries OpenSSL itself treats as trusted CA certificates.
            if not re.fullmatch(r'[0-9a-fA-F]{8}\.[0-9]+', candidate.name):
                continue
            if not candidate.is_file():
                continue
            try:
                context.load_verify_locations(cafile=str(candidate))
            except (OSError, ssl.SSLError):
                continue
    return context.get_ca_certs(binary_form=True)


class ZimbraServiceHealthError(RuntimeError):
    """Certificate checks passed, but service health needs operator attention."""


def zimbra_check_service_health():
    try:
        status = zimbra_run('/opt/zimbra/bin/zmcontrol', 'status', check=False, timeout=120)
    except Exception as exc:
        raise ZimbraServiceHealthError(
            'Zimbra certificate verified; unable to check service health. '
            'No certificate redeployment or rollback: ' + str(exc)) from exc
    output = (status.stdout or '') + (status.stderr or '')
    stopped = re.findall(r'^\s*([\w.-]+)\s+Stopped\b', output, re.M | re.I)
    if stopped:
        detail = 'stopped services: ' + ', '.join(stopped)
    elif status.returncode != 0 or re.search(
            r'\bStopped\b|certificate verify failed|Cannot determine services', output, re.I):
        detail = 'zmcontrol status failed (exit ' + str(status.returncode) + ')'
    elif not re.search(r'^\s*[\w.-]+(?: webapp)?\s+Running\s*$', output, re.M):
        detail = 'zmcontrol status returned no recognized running services'
    else:
        return
    raise ZimbraServiceHealthError(
        'Zimbra certificate verified; ' + detail +
        '. No certificate redeployment or rollback; repair service health separately')


def zimbra_verify(binding, expected):
    served = zimbra_verify_certificate(binding, expected)
    zimbra_check_service_health()
    return served


def zimbra_verify_certificate(binding, expected):
    # mailboxd.pem is an exported view, not the authoritative Java keystore.
    zimbra_run('/opt/zimbra/bin/zmcertmgr', 'viewdeployedcrt', 'mailboxd')
    if not (ZIMBRA_HOME / 'mailboxd/etc/mailboxd.pem').is_file():
        raise RuntimeError('Zimbra mailbox keystore export is missing')
    # Check all deployed service files, not just the public HTTPS proxy.
    for relative in ('conf/slapd.crt', 'conf/nginx.crt', 'conf/smtpd.crt',
                     'conf/imapd.crt', 'mailboxd/etc/mailboxd.pem'):
        path = ZIMBRA_HOME / relative
        if path.exists() and fingerprint_file(path) != expected:
            raise RuntimeError('Zimbra deployed certificate mismatch: ' + str(path))
    served = verify_served(binding, expected)
    for port in (8443, 7071):
        verify_served(dict(binding, port=port), expected)
    result = run(zimbra_ldap_endpoint(), input_data='', timeout=30)
    pem = re.search(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',
                    result.stdout, re.S)
    if not pem:
        raise RuntimeError('LDAP STARTTLS did not return a certificate')
    der = ssl.PEM_cert_to_DER_cert(pem.group(0))
    if hashlib.sha256(der).hexdigest() != expected:
        raise RuntimeError('LDAP STARTTLS is not serving the expected certificate')
    return served


def zimbra_stage(package):
    user = pwd.getpwnam('zimbra')
    parent = ZIMBRA_HOME / 'certm-staging'
    if parent.is_symlink():
        raise RuntimeError('Zimbra staging parent must not be a symlink')
    parent.mkdir(mode=0o700, exist_ok=True)
    os.chown(parent, user.pw_uid, user.pw_gid)
    parent.chmod(0o700)
    stage = Path(tempfile.mkdtemp(prefix='cert-', dir=str(parent)))
    os.chown(stage, user.pw_uid, user.pw_gid)
    for name, data in (('commercial.crt', package['certificate']),
                       ('commercial.key', package['key']),
                       ('commercial_ca.crt', package['chain'])):
        path = stage / name
        atomic_write(path, data, 0o600)
        os.chown(path, user.pw_uid, user.pw_gid)
    return stage


def zimbra_complete_trust_chain(cert, chain):
    """Append only an OS-trusted, self-issued root that verifies this package.

    ACME fullchains normally omit the trust anchor. Zimbra verifies using the
    supplied CA file and may not consult the operating system's CA bundle.
    Never download or trust a root just because its subject matches an issuer.
    """
    blocks = re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',
                        chain.read_bytes(), re.S)
    if not blocks:
        raise RuntimeError('Zimbra CA chain is empty')
    with tempfile.TemporaryDirectory(prefix='certm-root-check-') as temporary:
        candidate = Path(temporary) / 'candidate.pem'
        candidate.write_bytes(blocks[-1] + b'\n')
        issuer = run(['openssl', 'x509', '-in', str(candidate), '-noout',
                      '-issuer', '-nameopt', 'RFC2253']).stdout.strip().split('=', 1)[-1]
        for der in zimbra_trusted_roots():
            pem = ssl.DER_cert_to_PEM_cert(der).encode('ascii')
            candidate.write_bytes(pem)
            subject = run(['openssl', 'x509', '-in', str(candidate), '-noout',
                           '-subject', '-nameopt', 'RFC2253']).stdout.strip().split('=', 1)[-1]
            if subject != issuer:
                continue
            root_issuer = run(['openssl', 'x509', '-in', str(candidate), '-noout',
                               '-issuer', '-nameopt', 'RFC2253']).stdout.strip().split('=', 1)[-1]
            if subject != root_issuer:
                continue
            verified = run(['openssl', 'verify', '-purpose', 'sslserver',
                            '-no-CApath', '-CAfile', str(candidate),
                            '-untrusted', str(chain), str(cert)], check=False)
            if verified.returncode != 0:
                continue
            atomic_write(chain, chain.read_bytes().rstrip() + b'\n' + pem)
            log('Completed Zimbra CA chain with OS-trusted root: ' + subject)
            return
    raise RuntimeError('No OS-trusted root completes the Zimbra CA chain; '
                       'check CertM fullchain and the OS CA trust store')


def zimbra_validate_stage(stage, domain):
    cert, key, chain = (stage / x for x in
                        ('commercial.crt', 'commercial.key', 'commercial_ca.crt'))
    if not chain.read_bytes().strip():
        raise RuntimeError('CertM package has no CA chain; upload the complete chain in CertM')
    validate_cert_key(cert, key)
    validate_hostname(cert, domain)
    run(['openssl', 'x509', '-in', str(cert), '-checkend', '86400', '-noout'])
    # Preserve existing DNS coverage; changing a wildcard to one hostname could
    # silently break users accessing other mail aliases.
    old_san = run(['openssl', 'x509', '-in', str(ZIMBRA_COMM / 'commercial.crt'),
                   '-noout', '-ext', 'subjectAltName']).stdout
    new_san = run(['openssl', 'x509', '-in', str(cert), '-noout', '-ext', 'subjectAltName']).stdout
    new_names = set(re.findall(r'DNS:([^,\s]+)', new_san))
    for name in re.findall(r'DNS:([^,\s]+)', old_san):
        if name.startswith('*.'):
            if name not in new_names:
                raise RuntimeError('New certificate would remove existing wildcard coverage: ' + name)
        else:
            validate_hostname(cert, name)
    checked = zimbra_run('/opt/zimbra/bin/zmcertmgr', 'verifycrt', 'comm', key, cert, chain,
                         check=False)
    if checked.returncode != 0:
        detail = checked.stdout + checked.stderr
        if 'unable to get issuer certificate' not in detail.lower() and 'unable to get local issuer certificate' not in detail.lower():
            raise RuntimeError('Zimbra certificate validation failed: ' + detail)
        zimbra_complete_trust_chain(cert, chain)
        zimbra_run('/opt/zimbra/bin/zmcertmgr', 'verifycrt', 'comm', key, cert, chain)


def zimbra_backup():
    root = Path(CONFIG.get('paths', {}).get('backup_root', '/opt/certm-agent/bkup'))
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    destination = Path(tempfile.mkdtemp(prefix='zimbra-', dir=str(root)))
    relative_paths = ['ssl', 'conf/ca', 'mailboxd/etc/keystore', 'mailboxd/etc/mailboxd.pem']
    for name in ('slapd', 'nginx', 'smtpd', 'imapd'):
        relative_paths.extend(['conf/' + name + '.crt', 'conf/' + name + '.key'])
    for relative in relative_paths:
        source = ZIMBRA_HOME / relative
        if source.exists():
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            run(['cp', '-a', str(source), str(target)], timeout=120)
    log('Zimbra certificate backup: ' + str(destination))
    return destination


def zimbra_deploy(stage, binding, expected):
    backup = zimbra_backup()
    old_valid = run(['openssl', 'x509', '-in', str(ZIMBRA_COMM / 'commercial.crt'),
                     '-checkend', '0', '-noout'], check=False).returncode == 0
    old_fingerprint = fingerprint_file(ZIMBRA_COMM / 'commercial.crt')
    try:
        user = pwd.getpwnam('zimbra')
        key = ZIMBRA_COMM / 'commercial.key'
        atomic_write(key, (stage / 'commercial.key').read_bytes(), 0o600)
        os.chown(key, user.pw_uid, user.pw_gid)
        key.chmod(0o600)
        # LDAP may reject TLS with the expired old certificate. Deploy locally
        # first, restore healthy TLS, then save the certificate settings to LDAP.
        zimbra_run('/opt/zimbra/bin/zmcertmgr', 'deploycrt', 'comm',
                   stage / 'commercial.crt', stage / 'commercial_ca.crt', '-localonly', timeout=300)
        log('Restarting Zimbra to activate the new certificate; this may take several minutes')
        restart = zimbra_run('/opt/zimbra/bin/zmcontrol', 'restart', check=False, timeout=900)
        served = zimbra_verify_certificate(binding, expected)
        zimbra_run('/opt/zimbra/bin/zmcertmgr', 'savecrt', 'comm', timeout=120)
    except Exception as exc:
        if not old_valid:
            # Never automatically replace the new cert with an expired cert.
            raise RuntimeError('Zimbra deployment/health check failed; backup=' + str(backup) +
                               '. Old certificate is expired; automatic rollback skipped. ' + str(exc)) from exc
        try:
            # Re-deploy via the supported tool so every generated store is restored.
            previous = backup / 'ssl/zimbra/commercial'
            for name in ('commercial.crt', 'commercial.key', 'commercial_ca.crt'):
                atomic_write(stage / name, (previous / name).read_bytes())
            atomic_write(ZIMBRA_COMM / 'commercial.key', (stage / 'commercial.key').read_bytes())
            zimbra_run('/opt/zimbra/bin/zmcertmgr', 'deploycrt', 'comm',
                       stage / 'commercial.crt', stage / 'commercial_ca.crt',
                       '-localonly', timeout=300)
            zimbra_run('/opt/zimbra/bin/zmcontrol', 'restart', timeout=900)
            zimbra_verify(binding, old_fingerprint)
            zimbra_run('/opt/zimbra/bin/zmcertmgr', 'savecrt', 'comm')
            rollback = 'Previous valid certificate restored and verified'
        except Exception as rollback_exc:
            rollback = 'Rollback failed: ' + str(rollback_exc)
        raise RuntimeError(str(exc) + '. ' + rollback + '; backup=' + str(backup)) from exc

    # Service health cannot undo a certificate verified on every TLS endpoint.
    # Keep this outside the certificate transaction's rollback handler.
    zimbra_check_service_health()
    if restart.returncode != 0:
        raise ZimbraServiceHealthError(
            'Zimbra certificate deployed, verified and saved; restart returned exit ' +
            str(restart.returncode) + '. No rollback; inspect Zimbra service logs')
    return served


def zimbra_main(args):
    binding = zimbra_binding()
    if args.command == 'discover':
        print(json.dumps(binding, indent=2))
        return
    if args.command == 'preflight':
        token, machine = load_identity()
        identity = api_request('GET', '/client/preflight', token, machine)
        status = identity.get('status')
        if status == 'enrollment_available' and args.enroll:
            response = api_request('POST', '/client/enroll', token, machine,
                                   enrollment_payload(read_os_release()))
            if response.get('status') != 'pending_approval':
                raise RuntimeError('Unexpected enrollment response')
            save_client_token(response.get('client_token'))
            log('Zimbra enrolled; approve client ID=' + str(response.get('client_id')) +
                ' and assign the certificate covering ' + binding['domain'])
        elif status in ('active', 'pending_approval', 'enrollment_available'):
            log('Zimbra preflight: ' + str(status))
        else:
            raise RuntimeError('CertM rejected Zimbra client identity')
        return
    token, machine = read_active_identity()
    push_inventory([binding], token, machine)
    if args.command == 'inventory':
        return
    desired = desired_for(binding, token, machine)
    if not desired:
        raise RuntimeError('No certificate assigned for ' + binding['domain'] + '; assign it in CertM')
    expected = normalize_fingerprint(desired.get('fingerprint_sha256'))
    if args.command == 'verify':
        zimbra_verify(binding, expected)
        push_inventory([binding], token, machine)
        log('ZIMBRA VERIFICATION SUCCESSFUL: certificate, HTTPS, mailbox, LDAP and services; no restart')
        return
    if fingerprint_file(binding['certificate_path']) == expected:
        try:
            zimbra_verify(binding, expected)
            log('Zimbra certificate is current and verified')
            return
        except ZimbraServiceHealthError:
            # A stopped stats collector must never trigger a new deployment.
            raise
        except Exception as exc:
            warn('Zimbra needs certificate repair: ' + str(exc))
    if args.dry_run:
        log('DRY RUN: would download, validate, deploy and restart Zimbra; window=00:00-04:00 UTC+07')
        return
    if not args.emergency and not zimbra_window():
        # Do not create repeated unfinished deployment records every cycle.
        log('WAITING_MAINTENANCE_WINDOW: deployment deferred until 00:00-04:00 UTC+07')
        return
    response = api_request('GET', '/cert/download', token, machine,
                           query={'domain': binding['domain'], 'service': 'zimbra', 'port': 443})
    deployment_id = response.get('deployment_id')
    stage = None
    try:
        package = decode_package(response, desired, [binding['domain']])
        stage = zimbra_stage(package)
        zimbra_validate_stage(stage, binding['domain'])
        # Do not start a restart transaction after the maintenance window closes.
        if not args.emergency and not zimbra_window():
            raise RuntimeError('Maintenance window closed before deployment; no changes made')
        if args.emergency:
            log('EMERGENCY: operator requested immediate Zimbra deployment and restart')
        served = zimbra_deploy(stage, binding, expected)
    except Exception as exc:
        if deployment_id:
            try:
                report_deployment(token, machine, deployment_id, 'FAILED', message=str(exc)[:1900])
            except Exception:
                warn('Unable to send failure report to CertM')
        raise
    finally:
        if stage is not None:
            shutil.rmtree(stage)
    # Reporting/network failures must never roll back a healthy deployed cert.
    report_deployment(token, machine, deployment_id, 'SUCCESS', installed=expected,
                      served=served, message='Zimbra deployed; HTTPS, LDAP STARTTLS and services verified')
    push_inventory([binding], token, machine)
    log('ZIMBRA CERTIFICATE UPDATE SUCCESSFUL')


def backup_root():
    return Path(CONFIG.get("paths", {}).get("backup_root", "/opt/certm-agent/bkup"))


def file_revision(path):
    path = Path(path)
    if path.is_symlink() or path.resolve() != path:
        raise RuntimeError(f"Path changed or contains a symlink: {path}")
    if not path.exists():
        return None
    if not path.is_file():
        raise RuntimeError(f"Expected a regular file: {path}")
    info = path.stat()
    return [hashlib.sha256(path.read_bytes()).hexdigest(), stat.S_IMODE(info.st_mode),
            info.st_uid, info.st_gid]


def binding_uses_files(binding, paths):
    return any(
        str(Path(binding[key]).resolve()) in paths
        for key in ("config_file", "certificate_write_path", "key_write_path")
        if binding.get(key)
    )


def endpoint_snapshot(bindings):
    endpoints = []
    for binding in bindings:
        try:
            fingerprint = normalize_fingerprint(served_fingerprint(binding))
        except Exception:
            fingerprint = None
        endpoints.append({
            "domain": binding["domain"], "port": binding["port"],
            "listen_host": verification_host(binding),
            "certificate_path": binding["certificate_path"],
            "config_file": binding.get("config_file", ""),
            "fingerprint": fingerprint,
        })
    return endpoints


def backup_original_pairs(directory, bindings, touched):
    originals = {}
    for binding in bindings:
        for key in ("certificate_path", "key_path"):
            reference = binding[key]
            if reference in originals:
                continue
            target = Path(reference).resolve(strict=True)
            if str(target) in touched:
                continue
            destination = directory / f"original-{len(originals):03d}.pem"
            shutil.copy2(target, destination)
            originals[reference] = {
                "path": str(target), "backup": str(destination),
                "revision": file_revision(target), "copy_revision": file_revision(destination),
            }
    return originals


def record_rollback(directory, manifest, endpoints, originals):
    files = []
    for record in manifest:
        backup = record["backup"]
        files.append({
            **record, "previous": file_revision(backup) if backup else None,
            "deployed": file_revision(record["path"]),
        })
    plan = {"files": files, "endpoints": endpoints, "originals": originals}
    atomic_write(directory / "rollback.json", json.dumps(plan, indent=2) + "\n")


def rollback_command(args):
    if service_type() != "nginx":
        raise RuntimeError("Manual rollback is supported for nginx only")
    root = backup_root().resolve()
    if args.command == "backup":
        for manifest in sorted(root.glob("*/*/manifest.json"), reverse=True):
            directory = manifest.parent
            plan_path = directory / "rollback.json"
            if plan_path.exists():
                plan = json.loads(plan_path.read_text())
                names = ", ".join(entry["domain"] for entry in plan["endpoints"])
                print(f"{directory.relative_to(root)}  {names}")
            else:
                print(f"{directory.relative_to(root)}  (no verified deployment record)")
        return

    directory = (root / args.backup_id).resolve()
    if directory.parent.parent != root or str(directory.relative_to(root)) != args.backup_id:
        raise RuntimeError("Choose an ID from backup list")
    if not (directory / "rollback.json").is_file():
        raise RuntimeError("This backup has no verified deployment record")
    plan = json.loads((directory / "rollback.json").read_text())
    endpoints = plan["endpoints"]
    files = plan["files"]
    if not files or not endpoints:
        raise RuntimeError("Incomplete rollback record")
    for endpoint in endpoints:
        print(f"{endpoint['domain']}:{endpoint['port']}  nginx: {endpoint['config_file']}")
        if not endpoint["fingerprint"]:
            raise RuntimeError("Previous served fingerprint unavailable; manual verification required")
    for record in files:
        dest = Path(record["path"])
        backup = record["backup"]
        print(f"{'Restore' if backup else 'Remove'} {dest}")
        if file_revision(dest) != record["deployed"]:
            raise RuntimeError(f"File changed since deployment: {dest}. Review it before rollback")
        if backup:
            src = Path(backup)
            if src.parent != directory or file_revision(src) != record["previous"]:
                raise RuntimeError(f"Backup file missing or changed: {src}")

    missing = {}
    for reference, original in plan["originals"].items():
        target = Path(original["path"])
        copy = Path(original["backup"])
        if Path(reference).resolve() != target:
            raise RuntimeError(f"Original certificate or key now points elsewhere: {reference}")
        if copy.parent != directory or file_revision(copy) != original["copy_revision"]:
            raise RuntimeError(f"Original certificate or key backup changed: {copy}")
        current_revision = file_revision(target)
        if current_revision is None:
            print(f"Restore missing original {target}")
            missing[target] = original
        elif current_revision != original["revision"]:
            raise RuntimeError(f"Original certificate or key changed: {reference}")

    # Verify that this group's hostname mapping still exists in nginx.
    current = discover_bindings()
    affected = {entry["path"] for entry in files}
    affected_now = {
        (b["domain"], b["port"]) for b in current
        if binding_uses_files(b, affected)
    }
    expected = {(e["domain"], e["port"]) for e in endpoints}
    if affected_now != expected:
        raise RuntimeError("Bindings sharing these files have changed; review the current nginx configuration")
    before = endpoint_snapshot([b for b in current if (b["domain"], b["port"]) in expected])
    if any(not endpoint["fingerprint"] for endpoint in before):
        raise RuntimeError("Unable to verify the current HTTPS endpoints before rollback")
    if args.dry_run:
        print("DRY RUN: rollback checks passed")
        return
    recovery_dir, recovery = create_file_set_backup(
        [b for b in current if (b["domain"], b["port"]) in expected], sorted(affected | {str(path) for path in missing})
    )
    log(f"Rollback recovery files: {recovery_dir}")
    try:
        for target, original in missing.items():
            _, mode, uid, gid = original["revision"]
            atomic_write(target, Path(original["backup"]).read_bytes(), restore_attributes=(mode, uid, gid))
        if missing:
            restore_selinux_context(missing)
        restore_file_set(files)
        webserver_test_reload()
        for endpoint in endpoints:
            verify_served(endpoint, endpoint["fingerprint"])
    except Exception as exc:
        restore_file_set(recovery)
        webserver_test_reload()
        for endpoint in before:
            verify_served(endpoint, endpoint["fingerprint"])
        raise RuntimeError(f"Rollback failed; previous live state restored: {exc}") from exc
    log("Rollback completed. Review the desired assignment before the next scheduled renew.")


def parse_args():
    parser = argparse.ArgumentParser(description="CertM API v2 Linux web-server agent")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_FILE))
    subcommands = parser.add_subparsers(dest="command", required=True)
    backup = subcommands.add_parser("backup")
    backup.add_argument("action", choices=["list"])
    rollback = subcommands.add_parser("rollback")
    rollback.add_argument("--backup-id", required=True)
    rollback.add_argument("--dry-run", action="store_true")
    preflight_parser = subcommands.add_parser("preflight")
    preflight_parser.add_argument("--enroll", action="store_true")
    subcommands.add_parser("discover")
    subcommands.add_parser("inventory")
    subcommands.add_parser("verify", help="Zimbra health verification only; no deployment or restart")
    renew_parser = subcommands.add_parser("renew")
    renew_parser.add_argument("--dry-run", action="store_true")
    renew_parser.add_argument("--emergency", action="store_true", help="Zimbra only: deploy outside maintenance hours")
    return parser.parse_args()


def main():
    args = parse_args()
    load_config(args.config)
    setup_logging()
    lock_path = Path(CONFIG.get("paths", {}).get("lock_file", "/run/certm-agent.lock"))
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if args.command == "rollback":
                raise RuntimeError("Another CertM agent process is running; retry rollback when it finishes")
            warn("Another CertM agent process is already running; this run was skipped")
            return
        log(f"Starting certm-agent command={args.command} version={AGENT_VERSION}")
        if args.command in ("backup", "rollback"):
            rollback_command(args)
            return
        if service_type() == "zimbra":
            zimbra_main(args)
            return
        if args.command == "verify":
            raise RuntimeError("verify is currently supported only for Zimbra")
        if args.command == "preflight":
            preflight(bool(args.enroll))
        elif args.command == "discover":
            validate_local_environment()
            print(
                json.dumps(
                    [public_binding(binding) for binding in discover_bindings()],
                    indent=2,
                )
            )
        elif args.command == "inventory":
            inventory()
        else:
            if args.emergency:
                raise RuntimeError("--emergency is only supported for Zimbra")
            renew(bool(args.dry_run))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        LOGGER.exception("CertM agent failed")
        print(f"ERROR {exc}", file=sys.stderr)
        sys.exit(1)


import json, base64, re, urllib.parse
from .compat import *

_FLAG_CACHE: dict[str, str] = {}


def country_flag(code: str) -> str:
    if not code or len(code) != 2:
        return ""
    cached = _FLAG_CACHE.get(code)
    if cached is not None:
        return cached
    flag = chr(ord(code[0]) + 127397) + chr(ord(code[1]) + 127397)
    _FLAG_CACHE[code] = flag
    return flag

PROTOCOL_PREFIXES = (
    'vless://', 'vmess://', 'trojan://', 'ss://', 'shadowsocks://',
    'hysteria2://', 'hy2://', 'hysteria://', 'hy://', 'tuic://',
    'socks5://', 'socks4://', 'http://', 'https://', 'naive+',
    'wireguard://', 'wg://',
)

PERF_PRESETS = {
    "low": {"max_repos": 10, "max_files": 20},
    "medium": {"max_repos": 30, "max_files": 50},
    "high": {"max_repos": 100, "max_files": 150},
}

THEMES = {
    "dark": {
        "bg": "#181c2e",
        "fg": "#d8dee9",
        "input_bg": "#1e2338",
        "button_bg": "#282e45",
        "border": "#363d57",
        "accent": "#5b8def",
        "success": "#74c7a0",
        "success_bg": "#1a2e26",
        "success_border": "#2d4d3e",
        "danger": "#e36262",
        "danger_bg": "#2e1a1e",
        "danger_border": "#523238",
        "warning": "#ebcb8b",
        "warning_bg": "rgba(235,203,139,0.10)",
        "warning_border": "rgba(235,203,139,0.3)",
        "muted": "#4a5168",
        "muted_fg": "#7c89a8",
        "table_ok_bg": "#1a2e26",
        "table_ok_fg": "#74c7a0",
        "table_fail_bg": "#2e1a1e",
        "table_fail_fg": "#e36262",
        "ping_fast": "#00e676",
        "ping_med": "#ffd740",
        "ping_slow": "#ff6d00",
        "ping_dead": "#ff5252",
        "accent2": "#7c5cbf",
        "progress_bg": "#1e293b",
        "code_bg": "#1a1d23",
        "code_fg": "#cdd6f4",
        "tab_muted": "#6b7089",
        "tab_hover_bg": "rgba(255,255,255,0.04)",
    },
    "light": {
        "bg": "#f5f2ed",
        "fg": "#3d424a",
        "input_bg": "#ffffff",
        "button_bg": "#e6e2da",
        "border": "#d0cbc0",
        "accent": "#5f8bc8",
        "success": "#2e7d32",
        "success_bg": "#e8f5e9",
        "success_border": "#a5d6a7",
        "danger": "#c62828",
        "danger_bg": "#ffebee",
        "danger_border": "#ef9a9a",
        "warning": "#f57f17",
        "warning_bg": "rgba(245,127,23,0.08)",
        "warning_border": "rgba(245,127,23,0.25)",
        "muted": "#9e9e9e",
        "muted_fg": "#616161",
        "table_ok_bg": "#e8f5e9",
        "table_ok_fg": "#2e7d32",
        "table_fail_bg": "#ffebee",
        "table_fail_fg": "#c62828",
        "ping_fast": "#2e7d32",
        "ping_med": "#b26a00",
        "ping_slow": "#ef6c00",
        "ping_dead": "#c62828",
        "accent2": "#6a4fb8",
        "progress_bg": "#e0e0e0",
        "code_bg": "#f5f2ed",
        "code_fg": "#3d424a",
        "tab_muted": "#8a8f9e",
        "tab_hover_bg": "rgba(0,0,0,0.04)",
    }
}


DEFAULT_SETTINGS = {
    "proxy_enabled": True, "proxy_type": "http", "proxy_host": "127.0.0.1",
    "proxy_port": 12334, "perf_mode": "medium", "sources": [], "language": "en",
    "theme": "dark",
    "default_repo": "",
    "proxy_cache": [],
    "clean_uris": True,
    "sub_title": "My Subscription",
    "rkn_quorum": 1,
    "check_mode": "fair",
    "export_recheck": True,
}

def current_theme() -> str:
    return _settings_data.get("theme", "dark")


def set_theme(theme: str):
    if theme in THEMES:
        _settings_data["theme"] = theme
        _save_settings(_settings_data)

_VALID_NETWORKS = {
    'tcp', 'ws', 'websocket', 'grpc', 'http', 'kcp', 'quic', 'xhttp',
}


def sanitize_network(uri: str) -> str:
    """Pass-through: network types are not repaired in-place.

    A half-fixed entry can still be rejected by a client core (Hiddify panics
    on unknown values), so validation happens in the exporter
    (``exporters._is_valid_entry``), which drops incompatible entries instead.
    """
    return uri


# Open HTTP/SOCKS proxies carry no encryption of their own: using one for a
# site check would expose the whole request, so they are excluded from it.
PLAIN_PROXY_PROTOCOLS = frozenset({"HTTP", "HTTPS", "SOCKS", "SOCKS4", "SOCKS5"})


def is_plain_proxy(protocol_or_uri: str) -> bool:
    """True for a plain HTTP/SOCKS proxy (no TLS, no node-level encryption).

    Accepts either a protocol label (``"HTTP"``) or a raw URI.
    """
    text = (protocol_or_uri or "").strip().upper()
    if "://" in text:
        text = text.split("://", 1)[0]
    return text in PLAIN_PROXY_PROTOCOLS


_GH_RAW_RE = re.compile(
    r'^https?://raw\.githubusercontent\.com/([^/\s]+)/([^/\s]+)/([^/\s]+)/(.*)$')
_GH_BLOB_RE = re.compile(
    r'^https?://(?:www\.)?github\.com/([^/\s]+)/([^/\s]+?)/(?:blob|raw)/([^/\s]+)/(.*)$')
_GH_REPO_URL_RE = re.compile(
    r'^https?://(?:www\.)?github\.com/([^/\s]+)/([^/\s]+?)(?:\.git)?/?(?:$|/(?:tree|blob)/.*)')
_GH_SHORT_REPO_RE = re.compile(r'^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$')


def parse_github_repo_input(text: str) -> tuple[str, str | None]:
    """Split whatever the user pasted into ``(owner/repo, file path | None)``.

    Users paste full links, not ``owner/repo``: a repo page, a ``blob`` link,
    a ``raw.githubusercontent.com`` URL, or a link with an empty path. Sending
    such a string straight to the contents API yields 404, so normalise it.
    Unrecognised input is returned unchanged with no path.
    """
    t = (text or "").strip()
    if not t:
        return "", None

    m = _GH_RAW_RE.match(t)
    if m:
        return f"{m.group(1)}/{m.group(2)}", m.group(4).strip("/") or None

    m = _GH_BLOB_RE.match(t)
    if m:
        return f"{m.group(1)}/{m.group(2)}", m.group(4).strip("/") or None

    m = _GH_REPO_URL_RE.match(t)
    if m:
        return f"{m.group(1)}/{m.group(2)}", None

    m = _GH_SHORT_REPO_RE.match(t)
    if m:
        return f"{m.group(1)}/{m.group(2)}", None

    return t, None


class ProxyEntry:
    __slots__ = ('uri', 'protocol', 'host', 'port', 'sni', 'country', 'source',
                 'tcp_ok', 'deep_ok', 'rkn_ok', 'latency_ms', 'deep_error', 'is_embedded',
                 'tcp_tested', 'deep_tested', 'rkn_tested', 'geo_tested', 'rkn_results',
                 'security', '_clean_uri', 'strategy_name', 'strategy_overrides',
                 'block_type', 'probe_reason', 'probe_stages', 'remark')

    def __init__(self, uri: str, source: str = ""):
        from .parsers import normalize_uri, guess_country
        raw = uri or ""
        # The remark is stripped from ``uri`` (exports want clean links) but is
        # still the only place many subscriptions put the country/flag.
        self.remark = ""
        hash_idx = raw.rfind('#')
        if hash_idx != -1:
            self.remark = urllib.parse.unquote(raw[hash_idx + 1:])
        self.uri = sanitize_network(normalize_uri(raw))
        self.protocol = ""
        self.host = ""
        self.port = 0
        self.sni = ""
        self.country = ""
        self.source = source
        self.tcp_ok = False
        self.deep_ok = False
        self.rkn_ok = False
        self.latency_ms = 0.0
        self.deep_error = ""
        self.is_embedded = False
        self.tcp_tested = False
        self.deep_tested = False
        self.rkn_tested = False
        self.geo_tested = False
        self.rkn_results = []
        self.security = ""
        self._clean_uri = ""
        # Filled by StrategyWorker: raw strategy name and overrides for export.
        self.strategy_name = ""
        self.strategy_overrides = None
        self.block_type = ""
        # Human-readable reason from the fair deep test (timeout/reset/...).
        self.probe_reason = ""
        # Stage-by-stage record of the last deep check (dns/tcp/core/probe).
        self.probe_stages = {}
        self._parse()
        if not self.country and raw:
            self.country = guess_country(raw)

    def _parse(self):
        try:
            uri_lower = self.uri.lower()
            if uri_lower.startswith('vmess://'):
                self.protocol = 'VMESS'
                try:
                    b64 = self.uri[8:]
                    pad = 4 - len(b64) % 4
                    if pad != 4:
                        b64 += '=' * pad
                    decoded = base64.b64decode(b64).decode('utf-8', errors='ignore')
                    data = json.loads(decoded)
                    self.host = data.get('add', '') or data.get('host', '')
                    self.port = int(data.get('port', 0))
                    self.sni = data.get('sni', '') or data.get('host', '')
                    tls = data.get('tls', '')
                    self.security = 'tls' if tls and tls not in ('none', '') else 'none'
                except Exception:
                    pass
                return
            if uri_lower.startswith('ss://') or uri_lower.startswith('shadowsocks://'):
                self.protocol = 'SS'
                try:
                    body = self.uri[5:] if uri_lower.startswith('ss://') else self.uri[14:]
                    body = body.split('#')[0].split('?')[0]
                    # Legacy format base64-encodes the whole
                    # ``method:password@host:port``; SIP002 keeps
                    # ``[base64|plain]method:password@host:port``.  A base64
                    # alphabet never contains '@', so its presence tells the
                    # formats apart without guessing at the payload length.
                    decoded = ""
                    try:
                        pad = -len(body) % 4
                        payload = body.replace('-', '+').replace('_', '/')
                        decoded = base64.b64decode(payload + '=' * pad).decode(
                            'utf-8', errors='ignore')
                    except Exception:
                        pass
                    if '@' in body:
                        host_port = body.rsplit('@', 1)[1]
                    elif '@' in decoded:
                        host_port = decoded.rsplit('@', 1)[1]
                    else:
                        host_port = body
                    host_port = host_port.strip().strip('/')
                    if host_port.startswith('['):
                        end = host_port.find(']')
                        if end != -1:
                            self.host = host_port[1:end]
                            rest = host_port[end + 1:]
                            if rest.startswith(':') and rest[1:].isdigit():
                                self.port = int(rest[1:])
                    elif ':' in host_port:
                        host, port_str = host_port.rsplit(':', 1)
                        self.host = host.strip('[]')
                        if port_str.isdigit():
                            self.port = int(port_str)
                    else:
                        self.host = host_port.strip('[]')
                except Exception:
                    pass
                self.security = 'none'
                return
            if uri_lower.startswith('tuic://'):
                self.protocol = 'TUIC'
                try:
                    u = urllib.parse.urlparse(self.uri)
                    self.host = u.hostname or ""
                    self.port = u.port or 0
                    if u.query:
                        qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
                        for k in ('sni', 'peer', 'host', 'servername'):
                            if qs.get(k):
                                self.sni = qs[k][0]
                                break
                    if u.fragment:
                        import html
                        frag = html.unescape(u.fragment)
                        if '📡' in frag:
                            parts = frag.split('📡')
                            if len(parts) > 1:
                                self.country = parts[1].strip()
                except Exception:
                    pass
                self.security = 'none'
                return
            u = urllib.parse.urlparse(self.uri)
            self.protocol = u.scheme.rstrip(':').upper()
            self.host = u.hostname or ""
            self.port = u.port or 0
            if u.query:
                qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
                for k in ('sni', 'peer', 'host', 'servername'):
                    if qs.get(k):
                        self.sni = qs[k][0]
                        break
                if qs.get('security'):
                    val = qs['security'][0].lower()
                    if val in ('tls', 'reality', 'xtls', 'none', 'auto'):
                        self.security = val
            # extract from fragment
            if not self.sni and u.fragment:
                import html
                frag = html.unescape(u.fragment)
                if '📡' in frag:
                    parts = frag.split('📡')
                    if len(parts) > 1:
                        self.country = parts[1].strip()
        except Exception:
            pass

    def key(self) -> str:
        # Full normalized URI: same host:port with a different UUID/SNI/path is
        # a different node (CDN endpoints often share host:port).
        if self.uri:
            return self.uri
        proto = (self.protocol or "?").lower()
        return f"{proto}:{self.host}:{self.port}"

    def display_protocol(self) -> str:
        p = self.protocol
        if p in ('VLESS', 'VMESS', 'TROJAN', 'HYSTERIA2', 'HY2', 'TUIC', 'WIREGUARD', 'WG', 'NAIVE+'):
            return p
        return p

    def status_emoji(self) -> str:
        if self.rkn_ok: return "🛡"
        if self.deep_ok: return "⚡"
        if self.tcp_ok: return "✅"
        return "❌"

    def clean_uri(self) -> str:
        """Return cached clean URI (without #remark), normalized."""
        if not self._clean_uri:
            self._clean_uri = self.uri.split('#', 1)[0]
        return self._clean_uri

    def display_uri(self, clean: bool = True) -> str:
        """URI for export; ``clean=False`` restores the original remark."""
        if clean or not self.remark:
            return self.clean_uri()
        return f"{self.clean_uri()}#{urllib.parse.quote(self.remark, safe='')}"

    def __repr__(self):
        return f"<{self.status_emoji()} {self.display_protocol()} {self.host}:{self.port}>"


def _coerce_bool(value, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("1", "true", "yes", "on"):
            return True
        if text in ("0", "false", "no", "off", ""):
            return False
    return default


def _coerce_int(value, default: int, lo: int, hi: int) -> int:
    try:
        result = int(str(value).strip()) if not isinstance(value, (int, float)) else int(value)
    except (TypeError, ValueError):
        result = default
    return max(lo, min(hi, result))


def _normalize_settings(data) -> dict:
    """Make settings.json values safe for the widgets that consume them.

    The file is user-editable, and older builds wrote strings. A string port
    used to raise ``TypeError`` in ``QSpinBox.setValue`` — which surfaced as
    "Настройки не открываются" on Windows.
    """
    if not isinstance(data, dict):
        data = {}
    normalized = dict(DEFAULT_SETTINGS)
    normalized.update(data)
    for key in ("proxy_enabled", "clean_uris", "include_failed", "max_latency_enabled",
                "export_recheck"):
        if key in normalized:
            normalized[key] = _coerce_bool(normalized[key], bool(DEFAULT_SETTINGS.get(key, True)))
    normalized["proxy_port"] = _coerce_int(normalized.get("proxy_port", 12334), 12334, 1, 65535)
    normalized["max_latency_ms"] = _coerce_int(normalized.get("max_latency_ms", 3100), 3100, 100, 30000)
    normalized["rkn_quorum"] = _coerce_int(normalized.get("rkn_quorum", 1), 1, 1, 4)
    mode = str(normalized.get("check_mode", "fair")).strip().lower()
    normalized["check_mode"] = "happ" if mode == "happ" else "fair"
    for key in ("proxy_type", "proxy_host", "language", "theme", "gh_repo",
                "gh_file", "gh_branch", "sub_title", "default_repo", "perf_mode"):
        if key in normalized and normalized[key] is not None:
            normalized[key] = str(normalized[key])
    return normalized


def _load_settings() -> dict:
    try:
        if os.path.exists(SETTINGS_FILE):
            with open(SETTINGS_FILE) as f:
                return _normalize_settings(json.load(f))
    except Exception:
        pass
    return dict(DEFAULT_SETTINGS)


def _save_settings(data: dict):
    os.makedirs(SETTINGS_DIR, exist_ok=True)
    tmp = SETTINGS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(tmp, SETTINGS_FILE)


def _load_auth() -> dict:
    try:
        if os.path.exists(AUTH_FILE):
            with open(AUTH_FILE) as f:
                return json.load(f)
    except Exception:
        pass
    return {"github_tokens": []}


def _env_tokens() -> list[str]:
    try:
        return [v for v in [os.getenv("GH_TOKEN"), os.getenv("GITHUB_TOKEN"), os.getenv("GITHUB")] if v]
    except Exception:
        return []


def _save_auth(data: dict):
    from .compat import IS_WINDOWS
    os.makedirs(SETTINGS_DIR, exist_ok=True)
    tmp = AUTH_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    if not IS_WINDOWS:
        os.chmod(tmp, 0o600)
    os.replace(tmp, AUTH_FILE)


_auth_data = _load_auth()
_settings_data = _load_settings()

if not _auth_data.get("github_tokens") and _settings_data.get("github_tokens"):
    _auth_data["github_tokens"] = _settings_data.pop("github_tokens")
    _save_auth(_auth_data)
if not _auth_data.get("github_tokens") and _settings_data.get("github_token"):
    _auth_data["github_tokens"] = [_settings_data["github_token"]]
    del _settings_data["github_token"]
    _save_auth(_auth_data)
_settings_data.pop("github_tokens", None)

if not _auth_data.get("github_tokens"):
    _auth_data["github_tokens"] = _env_tokens()


def _get_tokens() -> list[str]:
    tokens = _auth_data.get("github_tokens", [])
    if not tokens:
        tokens = _env_tokens()
    return tokens


def format_probe_stages(stages: dict | None) -> str:
    """Render the deep-check stage trail for a tooltip (localized labels)."""
    if not stages:
        return ""
    from .i18n import _
    labels = (("dns", "DNS"), ("tcp", "TCP"),
              ("core", _("probe.stage.core")), ("probe", _("probe.stage.probe")))
    parts = []
    for key, label in labels:
        value = stages.get(key)
        if value in (None, ""):
            continue
        parts.append(f"{label}: {value}")
    return (f"\n{_('table.tip.stages')}: " + " · ".join(parts)) if parts else ""


class ProxyTableModel(QAbstractTableModel):
    HEADERS = ["Статус", "Протокол", "Хост", "Порт", "Страна", "Пинг", "Профиль"]

    # Pre-allocated QColor objects for data() hot path (per-theme cache)
    _FG_PROTO: dict[str, QColor] = {}
    _PROTO_LIGHT: dict[str, QColor] = {}
    _theme_cache: dict[str, dict] = {}
    _last_theme: str = ""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.proxies: list[ProxyEntry] = []
        # Cache translated headers once
        from .i18n import _
        self._headers = [
            _("table.header.status"), _("table.header.proto"),
            _("table.header.host"), _("table.header.port"),
            _("table.header.country"), _("table.header.ping"),
            _("table.header.strategy"),
        ]
        # Build QColor cache for protocol foregrounds (once per class)
        if not ProxyTableModel._FG_PROTO:
            ProxyTableModel._build_proto_colors()

    @classmethod
    def _theme_colors(cls) -> dict:
        """QColor objects for the current theme, cached per theme."""
        if not cls._FG_PROTO:
            cls._build_proto_colors()
        theme = current_theme()
        if cls._theme_cache.get("__theme__") == theme:
            return cls._theme_cache
        t = THEMES[theme]
        cls._theme_cache = {
            "__theme__": theme,
            "ok_bg": QColor(t["table_ok_bg"]),
            "ok_fg": QColor(t["table_ok_fg"]),
            "fail_bg": QColor(t["table_fail_bg"]),
            "fail_fg": QColor(t["table_fail_fg"]),
            "ping_fast": QColor(t["ping_fast"]),
            "ping_med": QColor(t["ping_med"]),
            "ping_slow": QColor(t["ping_slow"]),
            "ping_dead": QColor(t["ping_dead"]),
            "proto": cls._PROTO_LIGHT if theme == "light" else cls._FG_PROTO,
        }
        return cls._theme_cache

    @classmethod
    def _build_proto_colors(cls):
        PROTO_COLORS = {
            "VLESS": "#7c4dff", "VMESS": "#448aff", "TROJAN": "#ff5252",
            "HYSTERIA2": "#ff6d00", "HY2": "#ff6d00", "TUIC": "#00bfa5",
            "WIREGUARD": "#76ff03", "WG": "#76ff03", "SS": "#69f0ae",
        }
        cls._FG_PROTO.update(
            {proto: QColor(c) for proto, c in PROTO_COLORS.items()}
        )
        cls._PROTO_LIGHT.update(
            {proto: QColor(c).darker(230) for proto, c in PROTO_COLORS.items()}
        )

    def rowCount(self, parent=None):
        return len(self.proxies)

    def columnCount(self, parent=None):
        return len(self.HEADERS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            if section < len(self._headers):
                return self._headers[section]
        return None

    def rebuild_headers(self):
        """Refresh translated headers after a language switch."""
        from .i18n import _
        self._headers = [
            _("table.header.status"), _("table.header.proto"),
            _("table.header.host"), _("table.header.port"),
            _("table.header.country"), _("table.header.ping"),
            _("table.header.strategy"),
        ]
        self.headerDataChanged.emit(Qt.Orientation.Horizontal, 0, len(self._headers) - 1)

    COUNTRY_FLAGS = {
        "Russia":"🇷🇺","Germany":"🇩🇪","France":"🇫🇷","Netherlands":"🇳🇱","UK":"🇬🇧",
        "USA":"🇺🇸","Canada":"🇨🇦","Japan":"🇯🇵","Singapore":"🇸🇬","Hong Kong":"🇭🇰",
        "South Korea":"🇰🇷","Australia":"🇦🇺","Brazil":"🇧🇷","India":"🇮🇳","China":"🇨🇳",
        "Taiwan":"🇹🇼","Switzerland":"🇨🇭","Sweden":"🇸🇪","Norway":"🇳🇴","Finland":"🇫🇮",
        "Denmark":"🇩🇰","Italy":"🇮🇹","Spain":"🇪🇸","Poland":"🇵🇱","Czech":"🇨🇿",
        "Austria":"🇦🇹","Belgium":"🇧🇪","Ireland":"🇮🇪","UAE":"🇦🇪","Turkey":"🇹🇷",
        "Israel":"🇮🇱","Iran":"🇮🇷","Seychelles":"🇸🇨","Armenia":"🇦🇲","Bulgaria":"🇧🇬",
        "Romania":"🇷🇴","Hungary":"🇭🇺","Ukraine":"🇺🇦","Vietnam":"🇻🇳",
        "Thailand":"🇹🇭","Malaysia":"🇲🇾","Indonesia":"🇮🇩","Philippines":"🇵🇭",
        "Mexico":"🇲🇽","Argentina":"🇦🇷","Chile":"🇨🇱","South Africa":"🇿🇦",
        "Nigeria":"🇳🇬","Egypt":"🇪🇬","Morocco":"🇲🇦","Kazakhstan":"🇰🇿",
        "Saudi Arabia":"🇸🇦","Iceland":"🇮🇸","New Zealand":"🇳🇿","Greece":"🇬🇷",
        "Portugal":"🇵🇹","Croatia":"🇭🇷","Slovakia":"🇸🇰","Lithuania":"🇱🇹",
        "Latvia":"🇱🇻","Estonia":"🇪🇪","Serbia":"🇷🇸","Albania":"🇦🇱",
        "Algeria":"🇩🇿","Colombia":"🇨🇴",
    }

    def _status_text(self, p: ProxyEntry) -> str:
        parts = []
        if p.deep_ok:
            parts.append("⚡")
        if p.rkn_ok:
            parts.append("🛡")
        if not parts and (p.deep_tested or p.rkn_tested):
            parts.append("❌")
        if not parts:
            parts.append("⏳")
        if p.strategy_name:
            parts.append("🛠")
        return "".join(parts)

    def _strategy_text(self, p: ProxyEntry) -> str:
        if not p.strategy_name:
            return ""
        from .i18n import current_lang
        from .strategies import strategy_label
        return strategy_label(p.strategy_name, current_lang())

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        p = self.proxies[index.row()]
        col = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0: return self._status_text(p)
            if col == 1: return p.display_protocol()
            if col == 2: return p.host
            if col == 3: return str(p.port) if p.port else ""
            if col == 4:
                flag = self.COUNTRY_FLAGS.get(p.country, "")
                return f"{flag} {p.country}" if flag else (p.country or "")
            if col == 5: return f"{p.latency_ms:.0f}ms" if p.latency_ms else ""
            if col == 6: return self._strategy_text(p)
        if role == Qt.ItemDataRole.ForegroundRole:
            tc = self._theme_colors()
            if col == 1:
                qc = tc["proto"].get(p.protocol)
                if qc:
                    return qc
            if col == 5 and p.latency_ms:
                ms = p.latency_ms
                if ms < 100: return tc["ping_fast"]
                if ms < 300: return tc["ping_med"]
                if ms < 500: return tc["ping_slow"]
                return tc["ping_dead"]
            if col == 6 and p.strategy_name:
                return tc["ping_fast"]
            return None
        if role == Qt.ItemDataRole.BackgroundRole:
            tc = self._theme_colors()
            if p.deep_ok or p.rkn_ok:
                return tc["ok_bg"]
            if p.deep_tested or p.rkn_tested:
                return tc["fail_bg"]
            return None
        if role == Qt.ItemDataRole.ToolTipRole:
            from .i18n import _ as tr
            country_display = p.country or "-"
            rkn_str = (f"  {tr('table.tip.sites')}: {'🛡' if p.rkn_ok else '-'}"
                       if p.rkn_tested else "")
            strategy = self._strategy_text(p) or "-"
            reason = ""
            if p.probe_reason and not p.deep_ok:
                from .i18n import current_lang
                from .dpi import probe_reason_label
                reason = f"\n{tr('table.tip.reason')}: {probe_reason_label(p.probe_reason, current_lang())}"
            stages = format_probe_stages(p.probe_stages)
            return (f"{p.display_protocol()} {p.host}:{p.port}\n"
                    f"SNI: {p.sni or '-'}\n"
                    f"{tr('table.tip.country')}: {country_display}\n"
                    f"{tr('table.tip.source')}: {p.source or '-'}\n"
                    f"{tr('table.tip.profile')}: {strategy}\n"
                    f"Deep: {'⚡' if p.deep_ok else '❌'}{rkn_str}  "
                    f"{tr('table.header.ping')}: "
                    f"{f'{p.latency_ms:.0f}ms' if p.latency_ms else '-'}{reason}{stages}")
        return None

    def add_proxies(self, entries: list[ProxyEntry]):
        if not entries:
            return
        self.beginInsertRows(QModelIndex(), len(self.proxies), len(self.proxies) + len(entries) - 1)
        self.proxies.extend(entries)
        self.endInsertRows()

    def update_entry(self, row: int, ok: bool, latency: float, error: str, ttype: int):
        if 0 <= row < len(self.proxies):
            p = self.proxies[row]
            if ttype == 1:
                p.deep_ok = ok
                p.deep_error = error
                p.deep_tested = True
                # A failed deep probe (e.g. protocol mismatch) does not make a
                # reachable TCP port unreachable: only promote on success.
                if ok:
                    p.tcp_ok = True
                    p.tcp_tested = True
                    if latency:
                        p.latency_ms = latency
            elif ttype == 2:
                p.rkn_ok = ok
                p.rkn_tested = True
                if latency:
                    p.latency_ms = latency
            self.dataChanged.emit(self.index(row, 0), self.index(row, len(self.HEADERS) - 1))

    def clear(self):
        self.beginResetModel()
        self.proxies.clear()
        self.endResetModel()

    def dedup_by_key(self, prefer_deep: bool = True):
        seen = {}
        for p in self.proxies:
            k = p.key()
            if k not in seen:
                seen[k] = p
            else:
                existing = seen[k]
                if prefer_deep:
                    if p.deep_ok and not existing.deep_ok:
                        seen[k] = p
                    elif p.tcp_ok and not existing.tcp_ok and not existing.deep_ok:
                        seen[k] = p
                else:
                    if p.tcp_ok and not existing.tcp_ok:
                        seen[k] = p
        deduped = list(seen.values())
        self.beginResetModel()
        self.proxies = deduped
        self.endResetModel()
        return len(deduped)

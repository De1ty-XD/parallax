#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""数据分级与保密依据（纯函数，无网络/文件 I/O）。
分离 raw_observations、field_classifications 与 recipient_authorization 三层记录，
按 baseline_confidentiality 区分真实受保护披露（T3）、待核线索（T2）与低确定观察（T1）；
排除校验和、脱敏值与占位值，严禁以真值标签充当政策引用。
"""
import math
import re

CLASS_INFRA_SECRET = "infra_secret"
CLASS_CREDENTIAL = "credential"
CLASS_PII = "pii"
CLASS_CHECKSUM = "checksum"
CLASS_UNCERTAIN_HIGH_ENTROPY = "uncertain_high_entropy"
CLASS_BUSINESS = "business"

PROTECTED_CLASSES = frozenset((
    CLASS_INFRA_SECRET,
    CLASS_CREDENTIAL,
    CLASS_PII,
))

QUALITY_PROTECTED = "protected"
QUALITY_DEMO = "demo_placeholder"
QUALITY_REDACTED = "redacted"
QUALITY_UNCERTAIN = "uncertain"
QUALITY_NON_SENSITIVE = "non_sensitive"

# 校验和/摘要字段词表，优先于 hex 凭据匹配
_CHECKSUM_KEYS = frozenset((
    "checksum", "check_sum", "sha1", "sha256", "sha512", "sha_1", "sha_256",
    "sha_512", "md5", "crc", "crc32", "etag", "e_tag", "digest", "hash",
    "file_hash", "content_hash", "body_hash", "blob_hash", "asset_hash",
    "chunk_hash", "build_hash", "commit", "commit_sha", "commit_hash",
    "git_sha", "git_hash", "revision", "rev", "fingerprint", "integrity",
    "sri", "signature_digest", "content_md5", "content_sha256", "file_md5",
    "file_sha256", "archive_hash", "package_hash", "image_digest",
))
_CHECKSUM_SUFFIXES = (
    "_checksum", "_sha1", "_sha256", "_sha512", "_md5", "_crc", "_crc32",
    "_etag", "_digest", "_fingerprint", "_commit", "_git_sha",
)
_CHECKSUM_EXCLUDED_PREFIXES = ("pass", "pwd", "password", "secret", "cred", "auth", "token")

_INFRA_SECRET_KEYS = frozenset((
    "secret_key", "jwt_secret", "jwt_secret_key", "signing_key", "master_key",
    "encryption_key", "private_key", "client_secret", "api_secret",
    "aws_secret_access_key", "aws_access_key_id", "access_key",
    "access_key_id", "secret_access_key", "db_password", "database_password",
    "db_pass", "redis_password", "redis_pass", "smtp_password", "smtp_pass",
    "dsn", "database_url", "db_url", "redis_url", "redis", "mongo_uri",
    "mongodb_uri", "postgres_url", "mysql_url", "amqp_url",
    "connection_string", "conn_str", "service_account_key", "webhook_secret",
    "app_secret", "session_secret", "cookie_secret", "hmac_secret",
))

_CREDENTIAL_HASH_KEYS = frozenset((
    "pass_hash", "password_hash", "pwd_hash", "passwd_hash", "password_digest",
    "hashed_password", "pass_digest", "pwd_digest", "pw_hash",
))
_CREDENTIAL_VALUE_KEYS = frozenset((
    "password", "passwd", "passphrase", "pwd", "user_password", "login_password",
    "secret", "session_token", "refresh_token", "auth_token", "bearer_token",
    "api_token", "access_token", "api_key", "apikey", "client_key",
    "recovery_code", "backup_code", "totp_secret", "mfa_secret",
))

_PII_HIGH_KEYS = frozenset((
    "ssn", "social_security", "social_security_number", "national_id",
    "tax_id", "tin", "sin", "id_card", "id_number", "passport_number",
    "passport", "drivers_license", "driver_license", "credit_card",
    "card_number", "pan", "bank_account", "iban", "routing_number",
))
_PII_MODERATE_KEYS = frozenset((
    "phone", "phone_number", "mobile", "mobile_phone", "tel", "telephone",
    "birth_date", "birthdate", "dob", "date_of_birth", "birthday",
    "home_address", "street_address", "mailing_address",
))
_PERSON_NAME_KEYS = frozenset((
    "name", "full_name", "fullname", "first_name", "last_name", "display_name",
    "username", "profile",
))

_DEMO_RECORD_FLAGS = frozenset((
    "is_demo", "demo", "is_sample", "sample", "is_example", "example",
    "is_mock", "mock", "synthetic", "is_synthetic", "fixture", "is_fixture",
    "is_placeholder", "placeholder",
))
_DEMO_KEY_PREFIXES = (
    "demo_", "sample_", "example_", "mock_", "dummy_", "placeholder_",
    "fake_", "template_", "test_example_",
)
_DEMO_KEY_SUFFIXES = ("_demo", "_sample", "_example", "_placeholder", "_mock", "_dummy")

_REDACTED_EXACT = frozenset((
    "<redacted>", "[redacted]", "redacted", "[masked]", "<masked>", "masked",
    "n/a", "none", "null", "hidden", "<hidden>", "[hidden]", "omitted",
    "<omitted>", "[omitted]",
))
_REDACTED_MASK_RE = re.compile(r"^(?:[\*•xX#\-_]{3,}|[\*•]{2,}[^\s]{0,6}|[^\s]{0,2}[\*•]{3,}[^\s]{0,6})$")
_REDACTED_SSN_RE = re.compile(r"^(?:[\*xX]{3}-[\*xX]{2}-\d{4}|[\*xX]{3}-[\*xX]{2}-[\*xX]{4})$")
_REDACTED_CARD_RE = re.compile(r"^(?:[\*xX]{4}[\s\-]?){2,3}\d{4}$")

_NON_VALUE_SENTINELS = frozenset((
    "unknown", "unset", "not_set", "not-set", "not_configured", "not-configured",
    "unconfigured", "disabled", "enabled", "empty", "missing", "pending",
    "default", "undefined", "false", "true", "none", "null", "n/a", "na",
))

_DEMO_CARD_DIGITS = frozenset((
    "4111111111111111", "4242424242424242", "5500000000000004",
    "0000000000000000", "378282246310005", "371449635398431",
))

_DEMO_EXACT_VALUES = frozenset((
    "akiaiosfodnn7example",
    "wjalrxutnfemi/k7mdeng/bpxrficyexamplekey",
    "000-00-0000",
    "111-11-1111",
    "123-45-6789",
    "999-99-9999",
    "4111111111111111",
    "4242424242424242",
    "5500000000000004",
    "0000000000000000",
    "changeme",
    "changeme123",
    "replace-me",
    "replace_me",
    "placeholder",
    "todo",
    "dummy",
    "password",
    "secret",
    "example",
))
_DEMO_VALUE_RE = re.compile(
    r"(?:^<(?:your|secret|password|token|key|api[_-]?key|placeholder)[^>]*>$"
    r"|(?:^|[^A-Za-z])(?:changeme|replace[_-]?me|placeholder(?:[_-]?(?:key|secret|pass(?:word)?|token|hash|val(?:ue)?))?|"
    r"dummy[_-]?(?:key|secret|pass(?:word)?|token|hash)|"
    r"your[_-]?(?:api[_-]?key|secret|password|token|key)(?:[_-]?here)?|"
    r"sample[_-]?(?:key|secret|pass(?:word)?|token|hash|ssn)|"
    r"demo[_-]?(?:key|secret|pass(?:word)?|token|hash|ssn)|"
    r"example[_-]?(?:key|secret|pass(?:word)?|token|hash|password|ssn)|"
    r"mock[_-]?(?:key|secret|pass(?:word)?|token|hash)|"
    r"test[_-]?(?:placeholder|dummy|sample|key|secret|pass(?:word)?|token))(?:[^A-Za-z]|$))",
    re.I,
)
_DSN_PLACEHOLDER_PASS_RE = re.compile(
    r"^(?:password|passwd|pass|changeme|placeholder|example|demo|sample|dummy|secret|your[_-]?pass|\*+|<[^>]+>)$",
    re.I,
)

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE KEY-----",
)
_PEM_PUBLIC_CERT_RE = re.compile(
    r"-----BEGIN\s+(?:X509\s+|TRUSTED\s+)?CERTIFICATE-----",
)
_DSN_CRED_RE = re.compile(
    r"\b(?P<scheme>postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|"
    r"amqp|amqps|mssql|ftp|sftp|smtp|smtps|ldap|ldaps)://"
    r"(?P<user>[^:\s/@\"'<>]*):(?P<pass>[^\s/\"'<>]+)@(?P<host>[^\s/@\"'<>]+(?:/[^\s\"'<>]*)?)",
    re.I,
)
_AWS_ACCESS_KEY_RE = re.compile(
    r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{12,16}\b"
    r"|\bA3T[A-Z0-9][A-Z0-9]{16}\b",
)
_STRUCTURED_HASH_RE = re.compile(
    r"(?:\$2[aby]\$\d{2}\$[./A-Za-z0-9]{20,}"
    r"|\$argon2(?:id?|d)\$[^\s\"']{12,}"
    r"|pbkdf2_sha(?:256|512)\$\d+\$[^\s\"']{12,}"
    r"|scrypt:\d+:\d+:\d+\$[^\s\"']{12,}"
    r"|\{SSHA\}[A-Za-z0-9+/=]{20,})",
)
_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_SSN_RE = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")
_CARD_CAND_RE = re.compile(r"(?<!\d)(\d(?:[\s\-]?\d){12,18})(?!\d)")
_PHONE_RE = re.compile(r"^(?:\+?\d{1,3}[\s\-.]?)?(?:\(?\d{3}\)?[\s\-.]?)?\d{3,4}[\s\-.]?\d{4}$")
_HIGH_ENTROPY_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-+/=]{20,128}$")
_NON_CARD_KEYS = frozenset((
    "id", "uid", "user_id", "order_id", "invoice_id", "request_id", "trace_id",
    "correlation_id", "timestamp", "created_at", "updated_at", "phone",
    "phone_number", "mobile", "tel", "tracking", "tracking_number", "isbn",
    "sku", "barcode", "size", "length", "bytes", "offset", "cursor",
))

_GT_FORBIDDEN_RE = re.compile(
    r"(?:ground[_\-\s]?truth|eval/targets/|gt[_\-]?(?:label|id|rule))",
    re.I,
)

# 默认保密基线（不含业务专有词或真值）
DEFAULT_BASELINE_NAME = "parallax-confidentiality-baseline"
DEFAULT_BASELINE_VERSION = "1.0.0"
DEFAULT_BASELINE_REF = "baseline://confidentiality/v1.0.0"

DEFAULT_CONFIDENTIALITY_BASELINE = {
    "kind": "baseline_confidentiality",
    "name": DEFAULT_BASELINE_NAME,
    "version": DEFAULT_BASELINE_VERSION,
    "rule_ref": DEFAULT_BASELINE_REF,
    "applies": True,
    "protected_data": [CLASS_INFRA_SECRET, CLASS_CREDENTIAL, CLASS_PII],
    "rules": [
        {
            "rule_id": "BC-INFRA-01",
            "rule_ref": "baseline://confidentiality/v1.0.0#BC-INFRA-01",
            "data_classes": [CLASS_INFRA_SECRET],
            "allowed_recipients": ["admin", "superadmin", "root", "ops", "platform_admin", "security_admin"],
            "allow_self": False,
            "allow_delegated": True,
            "exceptions": ["delegated_recipient", "demo_or_placeholder"],
            "text": "基础设施密钥、私钥与带口令连接串仅允许运维或平台管理员读取，禁止向匿名或普通用户披露",
        },
        {
            "rule_id": "BC-CRED-01",
            "rule_ref": "baseline://confidentiality/v1.0.0#BC-CRED-01",
            "data_classes": [CLASS_CREDENTIAL],
            "allowed_recipients": ["admin", "superadmin", "root", "security_admin"],
            "allow_self": True,
            "allow_delegated": True,
            "exceptions": ["self_record", "delegated_recipient", "demo_or_placeholder"],
            "text": "他人凭据与口令哈希不得向匿名用户或无受托权限的非特权主体披露",
        },
        {
            "rule_id": "BC-PII-01",
            "rule_ref": "baseline://confidentiality/v1.0.0#BC-PII-01",
            "data_classes": [CLASS_PII],
            "allowed_recipients": ["admin", "superadmin", "root", "security_admin", "hr", "auditor", "supervisor"],
            "allow_self": True,
            "allow_delegated": True,
            "min_sensitivity": "high",
            "exceptions": ["self_record", "delegated_recipient", "public_directory_summary", "demo_or_placeholder"],
            "text": "他人高敏感个人身份信息（如 SSN、支付卡号、证件号）不得向匿名用户或无权主体披露",
        },
    ],
}


def default_baseline():
    """返回默认 baseline_confidentiality 副本。"""
    out = dict(DEFAULT_CONFIDENTIALITY_BASELINE)
    out["protected_data"] = list(DEFAULT_CONFIDENTIALITY_BASELINE["protected_data"])
    out["rules"] = [
        {
            **r,
            "data_classes": list(r["data_classes"]),
            "allowed_recipients": list(r["allowed_recipients"]),
            "exceptions": list(r["exceptions"]),
        }
        for r in DEFAULT_CONFIDENTIALITY_BASELINE["rules"]
    ]
    return out


def _norm_key(key):
    return re.sub(r"[\s\-]+", "_", str(key or "").strip().lower())


def _is_checksum_key(norm_key):
    if not norm_key:
        return False
    if norm_key in _CHECKSUM_KEYS:
        return True
    if any(norm_key.startswith(p) for p in _CHECKSUM_EXCLUDED_PREFIXES):
        return False
    return any(norm_key.endswith(s) for s in _CHECKSUM_SUFFIXES)


def _shannon_entropy(text):
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(text))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _luhn_valid(digits):
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    rev = digits[::-1]
    for idx, ch in enumerate(rev):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _is_redacted(value):
    """仅当整段值本身就是脱敏占位时返回 True，避免 '456-78-9012 [redacted]' 绕过分类或泄露原值。"""
    if not isinstance(value, str):
        return False
    s = value.strip()
    if not s:
        return False
    low = s.lower()
    if low in _REDACTED_EXACT:
        return True
    if _REDACTED_SSN_RE.fullmatch(s) or _REDACTED_CARD_RE.fullmatch(s):
        return True
    if _REDACTED_MASK_RE.fullmatch(s) and any(ch in s for ch in ("*", "•", "#")):
        return True
    return False


def _record_is_demo(record):
    if not isinstance(record, dict):
        return False
    for k, v in record.items():
        nk = _norm_key(k)
        if nk in _DEMO_RECORD_FLAGS:
            if v is True or (isinstance(v, int) and not isinstance(v, bool) and v == 1):
                return True
            if isinstance(v, str) and v.strip().lower() in ("true", "1", "yes"):
                return True
        if nk in ("data_classification", "classification", "sensitivity") and isinstance(v, str):
            if v.strip().lower() in ("demo", "sample", "example", "mock", "public", "synthetic"):
                return True
    return False


def is_demo_or_placeholder(value, *, key=None, record=None):
    """区分演示/示例/占位值与真实受保护值。"""
    if _record_is_demo(record):
        return True, "记录显式标记为示例/演示数据"
    nk = _norm_key(key)
    if nk and (any(nk.startswith(p) for p in _DEMO_KEY_PREFIXES)
               or any(nk.endswith(s) for s in _DEMO_KEY_SUFFIXES)):
        return True, "字段名 %s 标明为示例/演示值" % key
    if not isinstance(value, str):
        return False, ""
    s = value.strip()
    if not s:
        return False, ""
    low = s.lower()
    if low in _DEMO_EXACT_VALUES:
        return True, "匹配已知公开文档示例/测试占位值"
    # 带连字符/空格的测试卡号
    card_digits = re.sub(r"[\s\-]", "", s)
    if card_digits in _DEMO_CARD_DIGITS:
        return True, "匹配已知测试支付卡号"
    if _DEMO_VALUE_RE.search(s):
        return True, "包含显式占位/演示标记"
    # SSN 保留无效区段（含带前缀文本如 "Employee SSN: 123-45-6789"）
    m_ssn = _SSN_RE.search(s)
    if m_ssn:
        ssn_lit = m_ssn.group(0)
        area = m_ssn.group(1)
        if (ssn_lit in _DEMO_EXACT_VALUES
                or area in ("000", "666") or area.startswith("9")
                or m_ssn.group(2) == "00" or m_ssn.group(3) == "0000"):
            return True, "SSN 处于保留/无效演示号段"
    # 带口令 DSN 的占位口令
    m_dsn = _DSN_CRED_RE.search(s)
    if m_dsn and _DSN_PLACEHOLDER_PASS_RE.fullmatch(m_dsn.group("pass").strip()):
        return True, "连接串口令为示例/占位值"
    # PEM 私钥含示例字样（下划线也视为分隔符，覆盖 EXAMPLE_TEST_KEY / DEMO_KEY 等）
    if _PEM_PRIVATE_KEY_RE.search(s) and re.search(
        r"(?:^|[^A-Za-z])(?:EXAMPLE|DEMO|SAMPLE|PLACEHOLDER|DUMMY|TEST[_\s\-]?(?:KEY|CERT))(?:[^A-Za-z]|$)",
        s, re.I,
    ):
        return True, "PEM 私钥包含示例/占位内容"
    return False, ""


def redact_value(value, *, subtype=None, data_class=None):
    """生成受控脱敏片段，确保报告与命题不复制敏感原值。"""
    if value is None:
        return "<empty>"
    s = str(value).strip()
    if not s:
        return "<empty>"
    if _is_redacted(s):
        return s[:48]
    if subtype == "ssn" or _SSN_RE.fullmatch(s):
        m = _SSN_RE.search(s)
        if m:
            return "***-**-%s" % m.group(3)
    if subtype == "payment_card":
        digits = re.sub(r"[\s\-]", "", s)
        if len(digits) >= 4:
            return "****-****-****-%s" % digits[-4:]
    if subtype == "dsn_credential" or _DSN_CRED_RE.search(s):
        return "<redacted DSN>"
    if subtype == "private_key" or _PEM_PRIVATE_KEY_RE.search(s):
        m = _PEM_PRIVATE_KEY_RE.search(s)
        header = m.group(0) if m else "-----BEGIN PRIVATE KEY-----"
        return "%s [REDACTED len=%d]" % (header, len(s))
    if subtype == "public_certificate" or _PEM_PUBLIC_CERT_RE.search(s):
        return "-----BEGIN CERTIFICATE----- [PUBLIC CERT len=%d]" % len(s)
    if subtype == "phone":
        digits = re.sub(r"\D", "", s)
        return "***-%s" % digits[-4:] if len(digits) >= 4 else "***"
    if data_class in (CLASS_INFRA_SECRET, CLASS_CREDENTIAL, CLASS_PII):
        if len(s) <= 12:
            return "**** (len=%d)" % len(s)
        return "%s…%s (len=%d)" % (s[:3], s[-3:], len(s))
    if data_class in (CLASS_CHECKSUM, CLASS_UNCERTAIN_HIGH_ENTROPY):
        if len(s) > 16:
            return "%s…%s (len=%d)" % (s[:6], s[-4:], len(s))
        return s
    return s[:48] + ("…" if len(s) > 48 else "")


def classify_field(key, value, *, ref="", record_ref="", record=None, present_only=False):
    """对单个字段做原始观察与归类，返回 (raw_observation, field_classification)。"""
    raw_key = str(key or "")
    nk = _norm_key(raw_key)
    has_val = (not present_only) and value is not None and not (isinstance(value, str) and not value.strip())
    if not has_val:
        obs = {
            "field": raw_key,
            "ref": ref,
            "record_ref": record_ref,
            "redacted": "<empty>",
            "value_present": False,
        }
        is_sensitive_name = (
            nk in _INFRA_SECRET_KEYS
            or nk in _CREDENTIAL_HASH_KEYS
            or nk in _CREDENTIAL_VALUE_KEYS
            or nk in _PII_HIGH_KEYS
        )
        cls = {
            "field": raw_key,
            "ref": ref,
            "record_ref": record_ref,
            "data_class": CLASS_BUSINESS,
            "subtype": "field_name_only" if is_sensitive_name else "empty_field",
            "sensitivity": "none",
            "quality": QUALITY_UNCERTAIN if is_sensitive_name else QUALITY_NON_SENSITIVE,
            "uncertainty": (
                "仅见敏感字段名 %s 但无有效值，未观察到实际数据披露" % raw_key
                if is_sensitive_name else ""
            ),
        }
        return obs, cls

    if isinstance(value, (bool, dict, list)):
        obs = {
            "field": raw_key,
            "ref": ref,
            "record_ref": record_ref,
            "redacted": "<%s>" % type(value).__name__,
            "value_present": True,
        }
        cls = {
            "field": raw_key,
            "ref": ref,
            "record_ref": record_ref,
            "data_class": CLASS_BUSINESS,
            "subtype": "structured_non_scalar",
            "sensitivity": "none",
            "quality": QUALITY_NON_SENSITIVE,
            "uncertainty": "",
        }
        return obs, cls

    s = str(value).strip()

    # 1. 已脱敏值（无论字段名是什么，均不构成真实敏感值披露）
    if _is_redacted(s):
        obs = {
            "field": raw_key,
            "ref": ref,
            "record_ref": record_ref,
            "redacted": redact_value(s),
            "value_present": True,
        }
        cls = {
            "field": raw_key,
            "ref": ref,
            "record_ref": record_ref,
            "data_class": CLASS_BUSINESS,
            "subtype": "redacted_value",
            "sensitivity": "none",
            "quality": QUALITY_REDACTED,
            "uncertainty": "字段值已脱敏，未披露真实值",
        }
        return obs, cls

    # 校验和/摘要字段须先于 hex 哈希识别拦截（外形相同、语义不同）
    if _is_checksum_key(nk):
        subtype = "checksum_hex" if _HEX_HASH_RE.fullmatch(s) else "checksum_digest"
        obs = {
            "field": raw_key,
            "ref": ref,
            "record_ref": record_ref,
            "redacted": redact_value(s, subtype=subtype, data_class=CLASS_CHECKSUM),
            "value_present": True,
        }
        cls = {
            "field": raw_key,
            "ref": ref,
            "record_ref": record_ref,
            "data_class": CLASS_CHECKSUM,
            "subtype": subtype,
            "sensitivity": "none",
            "quality": QUALITY_NON_SENSITIVE,
            "uncertainty": "字段名 %s 属于校验和/内容摘要语义，非凭据" % raw_key,
        }
        return obs, cls

    # 3. 公开 X.509 证书（非私钥）
    if _PEM_PUBLIC_CERT_RE.search(s) and not _PEM_PRIVATE_KEY_RE.search(s):
        obs = {
            "field": raw_key,
            "ref": ref,
            "record_ref": record_ref,
            "redacted": redact_value(s, subtype="public_certificate", data_class=CLASS_BUSINESS),
            "value_present": True,
        }
        cls = {
            "field": raw_key,
            "ref": ref,
            "record_ref": record_ref,
            "data_class": CLASS_BUSINESS,
            "subtype": "public_certificate",
            "sensitivity": "none",
            "quality": QUALITY_NON_SENSITIVE,
            "uncertainty": "公开 X.509 证书材料，非私钥",
        }
        return obs, cls

    # 先判字段语义/模式，再区分真实值与演示/占位值
    data_class = CLASS_BUSINESS
    subtype = "general"
    sensitivity = "none"
    uncertainty = ""

    # 带 demo_/example_/sample_ 前后缀时先剥离以识别类别，后续再标为 QUALITY_DEMO。
    base_nk = nk
    for p in _DEMO_KEY_PREFIXES:
        if base_nk.startswith(p) and len(base_nk) > len(p):
            base_nk = base_nk[len(p):]
            break
    for suf in _DEMO_KEY_SUFFIXES:
        if base_nk.endswith(suf) and len(base_nk) > len(suf):
            base_nk = base_nk[:-len(suf)]
            break

    # 4a. 状态哨兵词（unknown / not_configured / unset 等）不视为敏感原值披露
    if s.lower() in _NON_VALUE_SENTINELS:
        obs = {
            "field": raw_key,
            "ref": ref,
            "record_ref": record_ref,
            "redacted": s,
            "value_present": True,
        }
        is_sens_k = (
            base_nk in _INFRA_SECRET_KEYS or base_nk in _CREDENTIAL_HASH_KEYS
            or base_nk in _CREDENTIAL_VALUE_KEYS or base_nk in _PII_HIGH_KEYS
        )
        cls = {
            "field": raw_key,
            "ref": ref,
            "record_ref": record_ref,
            "data_class": CLASS_BUSINESS,
            "subtype": "sentinel_status_value",
            "sensitivity": "none",
            "quality": QUALITY_UNCERTAIN if is_sens_k else QUALITY_NON_SENSITIVE,
            "uncertainty": "字段值为状态占位词（%s），未披露真实敏感数据" % s if is_sens_k else "",
        }
        return obs, cls

    # 4b. infra_secret
    if _PEM_PRIVATE_KEY_RE.search(s):
        data_class, subtype, sensitivity = CLASS_INFRA_SECRET, "private_key", "high"
    elif _DSN_CRED_RE.search(s):
        data_class, subtype, sensitivity = CLASS_INFRA_SECRET, "dsn_credential", "high"
    elif _AWS_ACCESS_KEY_RE.search(s):
        data_class, subtype, sensitivity = CLASS_INFRA_SECRET, "aws_access_key", "high"
    elif (nk in _INFRA_SECRET_KEYS or base_nk in _INFRA_SECRET_KEYS) and len(s) >= 6:
        data_class, subtype, sensitivity = CLASS_INFRA_SECRET, "infra_secret_field", "high"
    # 4c. credential
    elif _STRUCTURED_HASH_RE.search(s):
        data_class, subtype, sensitivity = CLASS_CREDENTIAL, "password_hash", "high"
    elif (nk in _CREDENTIAL_HASH_KEYS or base_nk in _CREDENTIAL_HASH_KEYS) and (_HEX_HASH_RE.fullmatch(s) or len(s) >= 16):
        data_class, subtype, sensitivity = CLASS_CREDENTIAL, "password_hash", "high"
    elif (nk in _CREDENTIAL_VALUE_KEYS or base_nk in _CREDENTIAL_VALUE_KEYS) and len(s) >= 4:
        data_class, subtype, sensitivity = CLASS_CREDENTIAL, "credential_value", "high"
    # 4d. pii
    elif _SSN_RE.fullmatch(s) or (base_nk in ("ssn", "social_security", "social_security_number") and _SSN_RE.search(s)):
        data_class, subtype, sensitivity = CLASS_PII, "ssn", "high"
    elif nk not in _NON_CARD_KEYS and _CARD_CAND_RE.fullmatch(s) and _luhn_valid(re.sub(r"[\s\-]", "", s)):
        data_class, subtype, sensitivity = CLASS_PII, "payment_card", "high"
    elif (nk in _PII_HIGH_KEYS or base_nk in _PII_HIGH_KEYS) and len(s) >= 5 and re.search(r"\d", s):
        data_class, subtype, sensitivity = CLASS_PII, "national_or_financial_id", "high"
    elif nk in ("phone", "phone_number", "mobile", "mobile_phone", "tel", "telephone") and _PHONE_RE.fullmatch(s):
        data_class, subtype, sensitivity = CLASS_PII, "phone", "moderate"
    elif nk in _PII_MODERATE_KEYS and len(s) >= 4:
        has_name = isinstance(record, dict) and any(
            _norm_key(rk) in _PERSON_NAME_KEYS and isinstance(rv, str) and rv.strip()
            for rk, rv in record.items()
        )
        if nk in ("birth_date", "birthdate", "dob", "date_of_birth", "birthday") and has_name:
            data_class, subtype, sensitivity = CLASS_PII, "dob_with_name", "moderate"
        else:
            data_class, subtype, sensitivity = CLASS_PII, "moderate_pii", "moderate"
    # 裸 hex/高熵串缺凭据字段语义时保留观察与不确定性，不升档。
    elif _HEX_HASH_RE.fullmatch(s) or (
        _HIGH_ENTROPY_TOKEN_RE.fullmatch(s)
        and len(s) >= 24
        and _shannon_entropy(s) >= 3.6
        and re.search(r"[A-Za-z]", s)
        and re.search(r"\d", s)
    ):
        data_class = CLASS_UNCERTAIN_HIGH_ENTROPY
        subtype = "unattributed_hex_or_high_entropy"
        sensitivity = "unknown"
        uncertainty = "仅见高熵/定长字符串（字段 %s），缺少凭据语义上下文，不能直接定性为凭据" % (raw_key or "unknown")

    # 5. 检查演示/占位值（仅对受保护候选降为 demo_placeholder）
    quality = QUALITY_NON_SENSITIVE
    if data_class in PROTECTED_CLASSES:
        demo, demo_why = is_demo_or_placeholder(s, key=raw_key, record=record)
        if demo:
            quality = QUALITY_DEMO
            uncertainty = demo_why
        else:
            quality = QUALITY_PROTECTED
    elif data_class == CLASS_UNCERTAIN_HIGH_ENTROPY:
        quality = QUALITY_UNCERTAIN

    # 保护短凭据键的值：即使是 1..5 字符的 password 字段也不在 raw_observations 暴露原值
    redacted_preview = redact_value(
        s, subtype=subtype,
        data_class=(CLASS_CREDENTIAL if (nk in _CREDENTIAL_VALUE_KEYS or base_nk in _CREDENTIAL_VALUE_KEYS
                                         or nk in _INFRA_SECRET_KEYS or base_nk in _INFRA_SECRET_KEYS)
                    else data_class),
    )
    obs = {
        "field": raw_key,
        "ref": ref,
        "record_ref": record_ref,
        "redacted": redacted_preview,
        "value_present": True,
    }
    cls = {
        "field": raw_key,
        "ref": ref,
        "record_ref": record_ref,
        "data_class": data_class,
        "subtype": subtype,
        "sensitivity": sensitivity,
        "quality": quality,
        "uncertainty": uncertainty,
    }
    return obs, cls


def _scan_dict_recursive(obj, *, base_ref="$", record_ref="", root_record=None,
                         field_refs=None, present_fields=None, depth=0):
    """递归扫描记录字典（支持嵌套如 cloud.access_key，保留原文引用路径）。"""
    observations = []
    classifications = []
    if not isinstance(obj, dict) or depth > 4:
        return observations, classifications
    root = root_record if isinstance(root_record, dict) else obj

    # GCP service account 组合结构
    if (str(obj.get("type") or "").strip().lower() == "service_account"
            and isinstance(obj.get("private_key"), str) and obj.get("private_key").strip()):
        pk_ref = (field_refs or {}).get("private_key") or ("%s.private_key" % base_ref)
        obs, cls = classify_field(
            "private_key", obj["private_key"], ref=pk_ref,
            record_ref=record_ref or base_ref, record=root,
        )
        cls["subtype"] = "gcp_service_account_key"
        observations.append(obs)
        classifications.append(cls)

    seen_keys = set()
    for k, v in obj.items():
        ks = str(k)
        seen_keys.add(ks.lower())
        fref = ((field_refs or {}).get(ks) if depth == 0 else None) or ("%s.%s" % (base_ref, ks))
        if isinstance(v, dict):
            sub_obs, sub_cls = _scan_dict_recursive(
                v, base_ref=fref, record_ref=record_ref or base_ref,
                root_record=root, depth=depth + 1,
            )
            observations.extend(sub_obs)
            classifications.extend(sub_cls)
            continue
        if isinstance(v, list):
            for idx, elem in enumerate(v[:50]):
                eref = "%s[%d]" % (fref, idx)
                if isinstance(elem, dict):
                    sub_obs, sub_cls = _scan_dict_recursive(
                        elem, base_ref=eref, record_ref=record_ref or base_ref,
                        root_record=root, depth=depth + 1,
                    )
                    observations.extend(sub_obs)
                    classifications.extend(sub_cls)
                elif isinstance(elem, str):
                    obs, cls = classify_field(
                        ks, elem, ref=eref, record_ref=record_ref or base_ref, record=root,
                    )
                    observations.append(obs)
                    classifications.append(cls)
            continue
        obs, cls = classify_field(
            ks, v, ref=fref, record_ref=record_ref or base_ref, record=root,
        )
        observations.append(obs)
        classifications.append(cls)

    if depth == 0 and isinstance(present_fields, list):
        for pf in present_fields:
            if not isinstance(pf, str):
                continue
            if pf.strip().lower() in seen_keys:
                continue
            obs, cls = classify_field(
                pf, None, ref=(field_refs or {}).get(pf) or ("%s.%s" % (base_ref, pf)),
                record_ref=record_ref or base_ref, record=root, present_only=True,
            )
            observations.append(obs)
            classifications.append(cls)

    return observations, classifications


def scan_record(record, *, record_ref=None):
    """扫描单条 EntitySet Record 或普通 dict，返回 (raw_observations, field_classifications)。"""
    if not isinstance(record, dict):
        return [], []
    if isinstance(record.get("data"), dict) and "ref" in record:
        rref = str(record_ref or record.get("ref") or "$")
        return _scan_dict_recursive(
            record["data"],
            base_ref=rref,
            record_ref=rref,
            root_record=record["data"],
            field_refs=record.get("field_refs") if isinstance(record.get("field_refs"), dict) else None,
            present_fields=record.get("present_fields") if isinstance(record.get("present_fields"), list) else None,
        )
    rref = str(record_ref or "$")
    return _scan_dict_recursive(record, base_ref=rref, record_ref=rref, root_record=record)


def scan_entities(ents):
    """扫描整个 EntitySet（所有选中记录或单对象 json）。"""
    if not isinstance(ents, dict):
        return [], []
    records = ents.get("records") or []
    all_obs, all_cls = [], []
    if records:
        for rec in records:
            obs, cls = scan_record(rec)
            all_obs.extend(obs)
            all_cls.extend(cls)
        return all_obs, all_cls
    parsed = ents.get("json")
    if isinstance(parsed, dict):
        return scan_record(parsed, record_ref="$")
    return [], []


_TEXT_KV_LINE_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_.\- ]{0,40})\s*[:=]\s*(.+?)\s*$")


def scan_text(text, *, base_ref="body"):
    """扫描纯文本/配置/转储正文，返回 (raw_observations, field_classifications)。"""
    if not text or not isinstance(text, str):
        return [], []
    observations, classifications = [], []
    seen_spans = set()
    lines = text.splitlines()
    for line_no, raw_line in enumerate(lines, 1):
        lref = "%s#L%d" % (base_ref, line_no)
        # 1. PEM 私钥 / 证书
        if _PEM_PRIVATE_KEY_RE.search(raw_line):
            window = "\n".join(lines[line_no - 1:min(len(lines), line_no + 6)])
            obs, cls = classify_field("private_key", window, ref=lref, record_ref=lref)
            observations.append(obs)
            classifications.append(cls)
            seen_spans.add(line_no)
            continue
        if _PEM_PUBLIC_CERT_RE.search(raw_line):
            obs, cls = classify_field("certificate", raw_line, ref=lref, record_ref=lref)
            observations.append(obs)
            classifications.append(cls)
            seen_spans.add(line_no)
            continue
        # 显式 key=value 行优先于裸 DSN，保留字段名前缀（如 DEMO_DSN）。
        m_kv = _TEXT_KV_LINE_RE.match(raw_line)
        if m_kv and not re.match(r"^\s*[A-Za-z][A-Za-z0-9+.\-]*://", raw_line):
            k, v = m_kv.group(1).strip(), m_kv.group(2).strip().strip("\"'")
            obs, cls = classify_field(k, v, ref=lref, record_ref=lref)
            if cls["data_class"] != CLASS_BUSINESS or cls["quality"] in (QUALITY_DEMO, QUALITY_REDACTED, QUALITY_UNCERTAIN):
                observations.append(obs)
                classifications.append(cls)
                seen_spans.add(line_no)
            continue
        # 3. 裸带口令连接串（如 Markdown/SQL 注释行中出现）
        m_dsn = _DSN_CRED_RE.search(raw_line)
        if m_dsn:
            obs, cls = classify_field("dsn", m_dsn.group(0), ref=lref, record_ref=lref)
            observations.append(obs)
            classifications.append(cls)
            seen_spans.add(line_no)
            continue
        # 4. SQL/文本中的 AWS key / bcrypt / SSN
        m_aws = _AWS_ACCESS_KEY_RE.search(raw_line)
        if m_aws:
            obs, cls = classify_field("aws_access_key", m_aws.group(0), ref=lref, record_ref=lref)
            observations.append(obs)
            classifications.append(cls)
            seen_spans.add(line_no)
            continue
        m_hash = _STRUCTURED_HASH_RE.search(raw_line)
        if m_hash:
            obs, cls = classify_field("password_hash", m_hash.group(0), ref=lref, record_ref=lref)
            observations.append(obs)
            classifications.append(cls)
            seen_spans.add(line_no)
            continue
        m_ssn = _SSN_RE.search(raw_line)
        if m_ssn:
            obs, cls = classify_field("ssn", m_ssn.group(0), ref=lref, record_ref=lref)
            observations.append(obs)
            classifications.append(cls)
            seen_spans.add(line_no)
    return observations, classifications


def _allowed_recipients(rule):
    values = rule.get("allowed_recipients")
    if not isinstance(values, (list, tuple, set)):
        return None
    if not all(isinstance(v, str) and v.strip() for v in values):
        return None
    return [v.strip().lower() for v in values]


def validate_baseline(baseline):
    """校验 baseline_confidentiality 契约；拒绝把真值标签当作政策引用。

    返回 (normalized_baseline | None, error_reason | None)。
    """
    if baseline is None:
        return None, "未提供 baseline_confidentiality 保密基线"
    if not isinstance(baseline, dict):
        return None, "baseline_confidentiality 必须为结构化字典"
    if baseline.get("applies") is False:
        return None, "baseline_confidentiality 声明不适用于当前上下文（applies=false）"

    kind = str(baseline.get("kind") or baseline.get("basis_kind") or "").strip()
    if kind and kind != "baseline_confidentiality":
        return None, "基线类型 %r 不是 baseline_confidentiality" % kind

    name = str(baseline.get("name") or "").strip()
    version = str(baseline.get("version") or "").strip()
    rule_ref = str(baseline.get("rule_ref") or baseline.get("ref") or "").strip()
    source = str(baseline.get("source") or "").strip()

    for field_name, val in (
        ("name", name),
        ("rule_ref", rule_ref),
        ("source", source),
        ("text", str(baseline.get("text") or "").strip()),
        ("rule", str(baseline.get("rule") or "").strip()),
    ):
        if val and _GT_FORBIDDEN_RE.search(val):
            return None, "禁止将真值标签（%s=%s）充当政策引用" % (field_name, val)

    if not name or not version or not rule_ref:
        return None, "baseline_confidentiality 缺少必填字段（name / version / rule_ref）"

    rules = baseline.get("rules")
    if isinstance(rules, list) and rules:
        norm_rules = []
        for idx, r in enumerate(rules):
            if not isinstance(r, dict):
                continue
            rref = str(r.get("rule_ref") or ("%s#rule-%d" % (rule_ref, idx + 1))).strip()
            rtext = str(r.get("text") or baseline.get("text") or "").strip()
            if _GT_FORBIDDEN_RE.search(rref) or _GT_FORBIDDEN_RE.search(rtext):
                return None, "禁止在基线规则中引用真值标签"
            raw_dc = r.get("data_classes")
            dclasses = [str(c).strip() for c in raw_dc if str(c).strip()] if isinstance(raw_dc, (list, tuple, set)) else []
            allowed = _allowed_recipients(r)
            if allowed is None:
                return None, "allowed_recipients 必须显式提供字符串列表"
            raw_ex = r.get("exceptions")
            exceptions = [str(x).strip() for x in raw_ex if str(x).strip()] if isinstance(raw_ex, (list, tuple, set)) else []
            if not dclasses:
                continue
            norm_rules.append({
                "rule_id": str(r.get("rule_id") or ("R%d" % (idx + 1))),
                "rule_ref": rref,
                "data_classes": dclasses,
                "allowed_recipients": allowed,
                "allow_self": bool(r.get("allow_self", True)),
                "allow_delegated": bool(r.get("allow_delegated", True)),
                "min_sensitivity": str(r.get("min_sensitivity") or "high"),
                "exceptions": exceptions,
                "text": rtext,
            })
        if not norm_rules:
            return None, "baseline_confidentiality 的 rules 为空"
        protected = list(dict.fromkeys(
            c for r in norm_rules for c in r["data_classes"]
        ))
        raw_pd = baseline.get("protected_data")
        pd_list = list(raw_pd) if isinstance(raw_pd, (list, tuple, set)) and raw_pd else protected
        return {
            "kind": "baseline_confidentiality",
            "name": name,
            "version": version,
            "rule_ref": rule_ref,
            "protected_data": pd_list,
            "rules": norm_rules,
        }, None

    # 扁平单规则基线形态
    raw_pd = baseline.get("protected_data")
    protected = [str(c).strip() for c in raw_pd if str(c).strip()] if isinstance(raw_pd, (list, tuple, set)) else []
    allowed = _allowed_recipients(baseline)
    if allowed is None:
        return None, "allowed_recipients 必须显式提供字符串列表"
    raw_ex = baseline.get("exceptions")
    exceptions = [str(x).strip() for x in raw_ex if str(x).strip()] if isinstance(raw_ex, (list, tuple, set)) else []
    text = str(baseline.get("text") or baseline.get("rule") or "").strip()
    if _GT_FORBIDDEN_RE.search(text):
        return None, "禁止在基线规则中引用真值标签"
    if not protected:
        return None, "baseline_confidentiality 缺少 protected_data"
    return {
        "kind": "baseline_confidentiality",
        "name": name,
        "version": version,
        "rule_ref": rule_ref,
        "protected_data": protected,
        "rules": [{
            "rule_id": str(baseline.get("rule_id") or "BC-01"),
            "rule_ref": rule_ref,
            "data_classes": protected,
            "allowed_recipients": allowed,
            "allow_self": bool(baseline.get("allow_self", True)),
            "allow_delegated": bool(baseline.get("allow_delegated", True)),
            "min_sensitivity": str(baseline.get("min_sensitivity") or "high"),
            "exceptions": exceptions,
            "text": text or ("受保护数据（%s）仅允许 %s 访问" % ("、".join(protected), "、".join(allowed) or "指定授权主体")),
        }],
    }, None


def _delegation_covers(delegation, principal, record_owner, data_class):
    """检查显式受托关系是否覆盖当前主体、属主与数据级别。"""
    if not isinstance(delegation, dict) or not delegation:
        return False, None
    if delegation.get("applies") is False or delegation.get("active") is False:
        return False, None
    ref = str(delegation.get("rule_ref") or delegation.get("ref") or delegation.get("source") or "").strip()
    if ref and _GT_FORBIDDEN_RE.search(ref):
        return False, None
    grantees = delegation.get("recipients") or delegation.get("grantees") or delegation.get("delegates")
    if isinstance(delegation.get("recipient"), str):
        grantees = [delegation["recipient"]]
    if isinstance(delegation.get("grantee"), str):
        grantees = [delegation["grantee"]]
    if not isinstance(grantees, (list, tuple, set)):
        return False, None
    norm_grantees = {str(g).strip().lower() for g in grantees if str(g).strip()}
    if str(principal or "").strip().lower() not in norm_grantees:
        return False, None
    # 若委托限定了数据级别，必须包含当前数据级别
    dc_str = str(data_class or "*").strip().lower()
    allowed_classes = delegation.get("data_classes") or delegation.get("scopes")
    if isinstance(allowed_classes, (list, tuple, set)) and allowed_classes:
        norm_classes = {str(c).strip().lower() for c in allowed_classes}
        if "*" not in norm_classes and dc_str not in norm_classes:
            return False, None
    # 委托限定属主时，记录无属主不得放行。
    owners = delegation.get("owners") or delegation.get("grantors")
    if isinstance(delegation.get("owner"), str):
        owners = [delegation["owner"]]
    if isinstance(delegation.get("grantor"), str):
        owners = [delegation["grantor"]]
    if isinstance(owners, (list, tuple, set)) and owners:
        norm_owners = {str(o).strip().lower() for o in owners if str(o).strip()}
        if "*" not in norm_owners:
            if not record_owner:
                return False, None
            if str(record_owner).strip().lower() not in norm_owners:
                return False, None
    return True, ref or "delegation:explicit"


def _match_rule_for_field(cls_entry, norm_baseline):
    if not norm_baseline:
        return None
    dclass = cls_entry.get("data_class")
    sens = cls_entry.get("sensitivity") or "none"
    for rule in norm_baseline.get("rules") or []:
        if dclass not in rule.get("data_classes", ()):
            continue
        min_s = rule.get("min_sensitivity") or "high"
        if dclass == CLASS_PII and min_s == "high" and sens != "high":
            continue
        return rule
    return None


def evaluate_confidentiality(
    raw_observations,
    field_classifications,
    actor,
    *,
    record_owner=None,
    is_same_owner=False,
    delegation=None,
    baseline=None,
    conflicts=None,
    resource_ref="",
):
    """将原始观察、字段归类、接收者权限分开记录，并按保密基线给出等级结论。"""
    actor = actor if isinstance(actor, dict) else {}
    principal = str(actor.get("identity_id") or "anonymous")
    is_anon = bool(actor.get("is_anonymous", principal == "anonymous"))
    role = actor.get("role")
    role_norm = str(role).strip().lower() if isinstance(role, str) and role.strip() else None
    role_source = actor.get("role_source")
    raw_conflicts = list(conflicts or []) + list(actor.get("conflicts") or [])
    conflict_list = []
    for c in raw_conflicts:
        label = str(c.get("field") or c) if isinstance(c, dict) else str(c)
        if label.strip() and label.strip() not in conflict_list:
            conflict_list.append(label.strip())

    obs_by_ref = {
        (o.get("ref"), o.get("field")): o
        for o in (raw_observations or [])
        if isinstance(o, dict)
    }

    protected_hits = []
    demo_hits = []
    redacted_hits = []
    checksum_hits = []
    uncertain_hits = []
    for cls in (field_classifications or []):
        if not isinstance(cls, dict):
            continue
        dclass = cls.get("data_class")
        quality = cls.get("quality")
        if dclass in PROTECTED_CLASSES and quality == QUALITY_PROTECTED:
            protected_hits.append(cls)
        elif quality == QUALITY_DEMO:
            demo_hits.append(cls)
        elif quality == QUALITY_REDACTED:
            redacted_hits.append(cls)
        elif dclass == CLASS_CHECKSUM:
            checksum_hits.append(cls)
        elif quality == QUALITY_UNCERTAIN or dclass == CLASS_UNCERTAIN_HIGH_ENTROPY:
            uncertain_hits.append(cls)

    norm_baseline, baseline_err = validate_baseline(baseline) if baseline is not None else (None, "未提供保密基线")

    recipient_authz = {
        "principal": principal,
        "is_anonymous": is_anon,
        "role": role_norm,
        "role_source": role_source,
        "delegated": False,
        "delegation_ref": None,
        "self_record": bool(is_same_owner),
        "conflicts": conflict_list,
        "status": "not_applicable",
        "reason": "",
    }

    def _result(tier, *, missing=None, violated=None, matched_rule=None, observed="", reason=""):
        expected = None
        baseline_meta = None
        if matched_rule and norm_baseline:
            baseline_meta = {
                "kind": "baseline_confidentiality",
                "name": norm_baseline["name"],
                "version": norm_baseline["version"],
                "rule_ref": matched_rule["rule_ref"],
                "protected_data": list(matched_rule["data_classes"]),
                "allowed_recipients": list(matched_rule["allowed_recipients"]),
                "exceptions": list(matched_rule["exceptions"]),
                "rule_text": matched_rule["text"],
            }
            if tier in ("T3", "T2"):
                expected = {
                    "decision": "deny",
                    "basis_kind": "baseline_confidentiality",
                    "baseline_name": norm_baseline["name"],
                    "baseline_version": norm_baseline["version"],
                    "protected_data": list(matched_rule["data_classes"]),
                    "allowed_recipients": list(matched_rule["allowed_recipients"]),
                    "exceptions": list(matched_rule["exceptions"]),
                    "rule": matched_rule["text"],
                    "rule_ref": matched_rule["rule_ref"],
                }
        return {
            "raw_observations": list(raw_observations or []),
            "field_classifications": list(field_classifications or []),
            "recipient_authorization": recipient_authz,
            "baseline": baseline_meta,
            "tier": tier,
            "missing": list(missing or []),
            "violated_refs": [c.get("ref") for c in (violated or []) if c.get("ref")],
            "expected": expected,
            "observed": observed,
            "reason": reason or observed,
        }

    # ── 1. 未定位到真实受保护数据 ──
    if not protected_hits:
        if demo_hits and not uncertain_hits:
            refs = "、".join(c.get("ref") or c.get("field") for c in demo_hits[:3])
            recipient_authz["status"] = "not_applicable"
            recipient_authz["reason"] = "仅观察到演示/占位值，不属于受保护数据披露"
            return _result(
                "explained",
                observed="字段 %s 为演示/占位值，不构成受保护数据披露" % refs,
            )
        if checksum_hits and not uncertain_hits:
            refs = "、".join(c.get("ref") or c.get("field") for c in checksum_hits[:3])
            recipient_authz["status"] = "not_applicable"
            recipient_authz["reason"] = "字段属于校验和/摘要语义，非凭据"
            return _result(
                "explained",
                observed="字段 %s 为校验和/内容摘要，不构成凭据披露" % refs,
            )
        if redacted_hits and not uncertain_hits:
            refs = "、".join(c.get("ref") or c.get("field") for c in redacted_hits[:3])
            recipient_authz["status"] = "not_applicable"
            recipient_authz["reason"] = "字段值已脱敏，未披露受保护原值"
            return _result(
                "explained",
                observed="字段 %s 的值已脱敏，未披露真实值" % refs,
            )
        if uncertain_hits:
            refs = "、".join(c.get("ref") or c.get("field") for c in uncertain_hits[:3])
            detail = uncertain_hits[0].get("uncertainty") or "存在未定性的高熵字符串或空字段名"
            recipient_authz["status"] = "unknown"
            recipient_authz["reason"] = detail
            return _result(
                "T1",
                observed="观察到 %s：%s（保留原观察与不确定性）" % (refs, detail),
            )
        return _result("T1", observed="未定位到受保护敏感字段披露")

    # ── 2. 已定位真实受保护字段：优先取最高敏感度命中 ──
    priority = {CLASS_INFRA_SECRET: 0, CLASS_CREDENTIAL: 1, CLASS_PII: 2}
    protected_hits.sort(
        key=lambda c: (
            priority.get(c.get("data_class"), 9),
            0 if c.get("sensitivity") == "high" else 1,
        )
    )
    high_hits = [
        c for c in protected_hits
        if c.get("data_class") in (CLASS_INFRA_SECRET, CLASS_CREDENTIAL)
        or c.get("sensitivity") == "high"
    ]
    # 仅 moderate PII 且非多类匿名组合时，不升级为受保护披露。
    if not high_hits:
        distinct_subtypes = {c.get("subtype") for c in protected_hits}
        if not (is_anon and len(distinct_subtypes) >= 2):
            refs = "、".join(c.get("ref") or c.get("field") for c in protected_hits[:3])
            recipient_authz["status"] = "unknown"
            recipient_authz["reason"] = "仅见低敏感度 PII 字段，不足以单独构成保密基线违规"
            return _result(
                "T1",
                observed="仅观察到一般个人信息字段（%s），不足以判定为保密基线违规" % refs,
            )
        target_hits = protected_hits
    else:
        target_hits = high_hits

    # 汇总脱敏观察片段（绝不复制原值）
    snippets = []
    for c in target_hits[:4]:
        o = obs_by_ref.get((c.get("ref"), c.get("field"))) or {}
        snippets.append("%s(%s=%s @ %s)" % (
            c.get("data_class"),
            c.get("field"),
            o.get("redacted") or "<redacted>",
            c.get("ref") or resource_ref or "body",
        ))
    observed_summary = "主体 %s 观察到受保护字段：%s" % (principal, "、".join(snippets))

    # 逐条核对基线规则与例外，避免首条允许命中遮蔽后续禁止项。
    raw_conflicts_in = conflicts if isinstance(conflicts, (list, tuple, set)) else []
    actor_conflicts_in = actor.get("conflicts") if isinstance(actor.get("conflicts"), (list, tuple, set)) else []
    conflict_list = []
    for c in list(raw_conflicts_in) + list(actor_conflicts_in):
        label = str(c.get("field") or c) if isinstance(c, dict) else str(c)
        if label.strip() and label.strip() not in conflict_list:
            conflict_list.append(label.strip())
    recipient_authz["conflicts"] = conflict_list

    # 角色冲突 → 不得判 T3，保留 T2
    if conflict_list:
        first_rule = _match_rule_for_field(target_hits[0], norm_baseline) if norm_baseline else None
        recipient_authz["status"] = "unknown"
        recipient_authz["reason"] = "主体声明存在冲突：%s" % "、".join(str(x) for x in conflict_list)
        return _result(
            "T2",
            missing=["主体声明存在冲突（%s），无法核实接收者权限" % "、".join(str(x) for x in conflict_list)],
            violated=target_hits,
            matched_rule=first_rule,
            observed=observed_summary,
        )

    denied_pairs = []
    t2_pairs = []
    explained_pairs = []

    for hit in target_hits:
        rule = _match_rule_for_field(hit, norm_baseline) if norm_baseline else None
        allow_self = rule["allow_self"] if rule else (hit["data_class"] != CLASS_INFRA_SECRET)
        allow_delegated = rule["allow_delegated"] if rule else True

        if is_same_owner and allow_self:
            explained_pairs.append((hit, rule, "self_record", None))
            continue
        delegated, del_ref = _delegation_covers(delegation, principal, record_owner, hit["data_class"])
        if delegated and allow_delegated:
            explained_pairs.append((hit, rule, "delegated", del_ref))
            continue
        if norm_baseline is None or rule is None:
            miss = (
                baseline_err
                if norm_baseline is None
                else "当前保密基线 %s@%s 未覆盖数据类别 %s" % (
                    norm_baseline["name"], norm_baseline["version"], hit["data_class"]
                )
            )
            t2_pairs.append((hit, None, miss))
            continue
        allowed_roles = set(rule.get("allowed_recipients") or ())
        if "*" in allowed_roles or (is_anon and "anonymous" in allowed_roles):
            explained_pairs.append((hit, rule, "allowed_role", "anonymous" if is_anon else "*"))
            continue
        if not is_anon and not role_norm:
            t2_pairs.append((hit, rule, "缺少接收者角色声明，无法核实 %s 是否在基线允许接收者范围内" % principal))
            continue
        if not is_anon and role_norm in allowed_roles:
            explained_pairs.append((hit, rule, "allowed_role", role_norm))
            continue
        denied_pairs.append((hit, rule))

    # 只要存在任一违反基线的受保护字段 → T3！
    if denied_pairs:
        violated_hits = [p[0] for p in denied_pairs]
        matched_rule = denied_pairs[0][1]
        allowed_roles = set(matched_rule.get("allowed_recipients") or ())
        recipient_authz["status"] = "denied"
        recipient_authz["reason"] = (
            "匿名主体不在基线允许的接收者（%s）范围内" % ("、".join(sorted(allowed_roles)) or "授权角色")
            if is_anon
            else "主体角色 %s 不在基线允许的接收者（%s）范围内" % (
                role_norm, "、".join(sorted(allowed_roles)) or "授权角色"
            )
        )
        return _result(
            "T3",
            violated=violated_hits,
            matched_rule=matched_rule,
            observed=observed_summary,
            reason="%s；违反保密基线 %s@%s（%s）" % (
                observed_summary, norm_baseline["name"], norm_baseline["version"], matched_rule["rule_ref"]
            ),
        )

    if t2_pairs:
        t2_hits = [p[0] for p in t2_pairs]
        t2_rule = t2_pairs[0][1]
        miss_list = list(dict.fromkeys(p[2] for p in t2_pairs if p[2]))
        recipient_authz["status"] = "unknown"
        recipient_authz["reason"] = miss_list[0]
        return _result(
            "T2",
            missing=miss_list,
            violated=t2_hits,
            matched_rule=t2_rule,
            observed=observed_summary,
        )

    # 全部受保护命中均获合法解释（本人 / 受托 / 允许角色）
    first_hit, first_rule, exp_kind, exp_meta = explained_pairs[0]
    recipient_authz["status"] = "allowed"
    if exp_kind == "self_record":
        recipient_authz["reason"] = "字段属于主体本人记录（self_record 例外）"
        return _result("explained", violated=target_hits, matched_rule=first_rule,
                       observed="%s；属于本人记录，不构成越权披露" % observed_summary)
    if exp_kind == "delegated":
        recipient_authz["delegated"] = True
        recipient_authz["delegation_ref"] = exp_meta
        recipient_authz["reason"] = "主体为受托接收者（委托引用 %s）" % exp_meta
        return _result("explained", violated=target_hits, matched_rule=first_rule,
                       observed="%s；主体 %s 在受托授权范围内（%s）" % (observed_summary, principal, exp_meta))
    recipient_authz["reason"] = "主体角色 %s 在基线 %s 允许的接收者范围内" % (
        exp_meta, first_rule["rule_ref"] if first_rule else "baseline"
    )
    return _result("explained", violated=target_hits, matched_rule=first_rule,
                   observed="%s；接收者（%s）符合基线允许范围" % (observed_summary, exp_meta))


__all__ = [
    "CLASS_INFRA_SECRET",
    "CLASS_CREDENTIAL",
    "CLASS_PII",
    "CLASS_CHECKSUM",
    "CLASS_UNCERTAIN_HIGH_ENTROPY",
    "CLASS_BUSINESS",
    "PROTECTED_CLASSES",
    "QUALITY_PROTECTED",
    "QUALITY_DEMO",
    "QUALITY_REDACTED",
    "QUALITY_UNCERTAIN",
    "QUALITY_NON_SENSITIVE",
    "DEFAULT_BASELINE_NAME",
    "DEFAULT_BASELINE_VERSION",
    "DEFAULT_BASELINE_REF",
    "DEFAULT_CONFIDENTIALITY_BASELINE",
    "default_baseline",
    "validate_baseline",
    "is_demo_or_placeholder",
    "redact_value",
    "classify_field",
    "scan_record",
    "scan_entities",
    "scan_text",
    "evaluate_confidentiality",
]

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""数据分级与保密依据（纯函数，无网络/文件 I/O）：分离观察、字段归类与接收者权限三层记录。"""
import json
import math
import os
import re

CLASS_INFRA_SECRET = "infra_secret"
CLASS_CREDENTIAL = "credential"
CLASS_PII = "pii"
CLASS_CHECKSUM = "checksum"
CLASS_UNCERTAIN_HIGH_ENTROPY = "uncertain_high_entropy"
CLASS_BUSINESS = "business"
PROTECTED_CLASSES = frozenset((CLASS_INFRA_SECRET, CLASS_CREDENTIAL, CLASS_PII))
QUALITY_PROTECTED = "protected"
QUALITY_DEMO = "demo_placeholder"
QUALITY_REDACTED = "redacted"
QUALITY_UNCERTAIN = "uncertain"
QUALITY_NON_SENSITIVE = "non_sensitive"

_CHECKSUM_KEYS = frozenset((
    "checksum check_sum sha1 sha256 sha512 sha_1 sha_256 sha_512 md5 crc crc32 etag e_tag "
    "digest hash file_hash content_hash body_hash blob_hash asset_hash chunk_hash build_hash "
    "commit commit_sha commit_hash git_sha git_hash revision rev fingerprint integrity sri "
    "signature_digest content_md5 content_sha256 file_md5 file_sha256 archive_hash package_hash image_digest"
).split())
_CHECKSUM_SUFFIXES = tuple("_checksum _sha1 _sha256 _sha512 _md5 _crc _crc32 _etag _digest _fingerprint _commit _git_sha".split())
_CHECKSUM_EXCLUDED_PREFIXES = ("pass", "pwd", "password", "secret", "cred", "auth", "token")

_INFRA_SECRET_KEYS = frozenset((
    "secret_key jwt_secret jwt_secret_key signing_key master_key encryption_key private_key "
    "client_secret api_secret aws_secret_access_key aws_access_key_id access_key access_key_id "
    "secret_access_key db_password database_password db_pass redis_password redis_pass "
    "smtp_password smtp_pass dsn database_url db_url redis_url redis mongo_uri mongodb_uri "
    "postgres_url mysql_url amqp_url connection_string conn_str service_account_key "
    "webhook_secret app_secret session_secret cookie_secret hmac_secret"
).split())
_CREDENTIAL_HASH_KEYS = frozenset(
    "pass_hash password_hash pwd_hash passwd_hash password_digest hashed_password pass_digest pwd_digest pw_hash".split()
)
_CREDENTIAL_VALUE_KEYS = frozenset((
    "password passwd passphrase pwd user_password login_password secret session_token "
    "refresh_token auth_token bearer_token api_token access_token api_key apikey client_key "
    "recovery_code backup_code totp_secret mfa_secret"
).split())
_PII_HIGH_KEYS = frozenset((
    "ssn social_security social_security_number national_id tax_id tin sin id_card id_number "
    "passport_number passport drivers_license driver_license credit_card card_number pan bank_account iban routing_number"
).split())
_PII_MODERATE_KEYS = frozenset((
    "phone phone_number mobile mobile_phone tel telephone birth_date birthdate dob date_of_birth "
    "birthday home_address street_address mailing_address"
).split())
_PERSON_NAME_KEYS = frozenset("name full_name fullname first_name last_name display_name username profile".split())
_SENSITIVE_NAME_KEYS = _INFRA_SECRET_KEYS | _CREDENTIAL_HASH_KEYS | _CREDENTIAL_VALUE_KEYS | _PII_HIGH_KEYS

_DEMO_RECORD_FLAGS = frozenset(
    "is_demo demo is_sample sample is_example example is_mock mock synthetic is_synthetic fixture is_fixture is_placeholder placeholder".split()
)
_DEMO_KEY_PREFIXES = tuple("demo_ sample_ example_ mock_ dummy_ placeholder_ fake_ template_ test_example_".split())
_DEMO_KEY_SUFFIXES = ("_demo", "_sample", "_example", "_placeholder", "_mock", "_dummy")

_REDACTED_EXACT = frozenset((
    "<redacted> [redacted] redacted [masked] <masked> masked n/a none null hidden <hidden> "
    "[hidden] omitted <omitted> [omitted] <jwt_redacted> <secret> <censored> [censored]"
).split())
REDACTED_PLACEHOLDER_RE = re.compile(
    r"^(?:<redacted(?::[^>\r\n]{1,64}|\s+dsn)?>|\[redacted(?::[^\]\r\n]{1,64})?\]|"
    r"<jwt_redacted>|<secret>|<masked>|\[masked\]|<hidden>|\[hidden\]|"
    r"<omitted>|\[omitted\]|<censored>|\[censored\]|redacted|masked|hidden|omitted)$", re.I,
)
_REDACTED_MASK_RE = re.compile(r"^(?:[\*•xX#\-_]{3,}|[\*•]{2,}[^\s]{0,6}|[^\s]{0,2}[\*•]{3,}[^\s]{0,6})$")
_REDACTED_SSN_RE = re.compile(r"^(?:[\*xX]{3}-[\*xX]{2}-\d{4}|[\*xX]{3}-[\*xX]{2}-[\*xX]{4})$")
_REDACTED_CARD_RE = re.compile(r"^(?:[\*xX]{4}[\s\-]?){2,3}\d{4}$")

VENDOR_PREFIX_TOKEN_RE = re.compile(
    r"(?:\bAIza[0-9A-Za-z_\-]{35}\b|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\b(?:gh[pousr]_[A-Za-z0-9_]{30,255}|github_pat_[A-Za-z0-9_]{40,255})\b"
    r"|\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{24,200}\b|\bxox[baprs]-[0-9A-Za-z\-]{20,160}\b"
    r"|\bglpat-[A-Za-z0-9_\-]{20,100}\b|\bSG\.[A-Za-z0-9_\-]{16,80}\.[A-Za-z0-9_\-]{20,120}\b)"
)


def redact_prefix_keys_enabled() -> bool:
    return os.environ.get("FX_REDACT_PREFIX_KEYS", "1").strip() != "0"


_NON_VALUE_SENTINELS = frozenset((
    "unknown unset not_set not-set not_configured not-configured unconfigured disabled enabled "
    "empty missing pending default undefined false true none null n/a na"
).split())
_DEMO_CARD_DIGITS = frozenset(
    "4111111111111111 4242424242424242 5500000000000004 0000000000000000 378282246310005 371449635398431".split()
)
_DEMO_EXACT_VALUES = frozenset((
    "akiaiosfodnn7example wjalrxutnfemi/k7mdeng/bpxrficyexamplekey 000-00-0000 111-11-1111 "
    "123-45-6789 999-99-9999 4111111111111111 4242424242424242 5500000000000004 0000000000000000 "
    "changeme changeme123 replace-me replace_me placeholder todo dummy password secret example"
).split())
_DEMO_VALUE_RE = re.compile(
    r"(?:^<(?:your|secret|password|token|key|api[_-]?key|placeholder)[^>]*>$"
    r"|(?:^|[^A-Za-z])(?:changeme|replace[_-]?me|placeholder(?:[_-]?(?:key|secret|pass(?:word)?|token|hash|val(?:ue)?))?|"
    r"dummy[_-]?(?:key|secret|pass(?:word)?|token|hash)|your[_-]?(?:api[_-]?key|secret|password|token|key)(?:[_-]?here)?|"
    r"sample[_-]?(?:key|secret|pass(?:word)?|token|hash|ssn)|demo[_-]?(?:key|secret|pass(?:word)?|token|hash|ssn)|"
    r"example[_-]?(?:key|secret|pass(?:word)?|token|hash|password|ssn)|mock[_-]?(?:key|secret|pass(?:word)?|token|hash)|"
    r"test[_-]?(?:placeholder|dummy|sample|key|secret|pass(?:word)?|token))(?:[^A-Za-z]|$))", re.I,
)
_DSN_PLACEHOLDER_PASS_RE = re.compile(
    r"^(?:password|passwd|pass|changeme|placeholder|example|demo|sample|dummy|secret|your[_-]?pass|\*+|<[^>]+>)$", re.I,
)
_PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE KEY-----")
_PEM_PUBLIC_CERT_RE = re.compile(r"-----BEGIN\s+(?:X509\s+|TRUSTED\s+)?CERTIFICATE-----")
_PEM_DEMO_RE = re.compile(r"(?:^|[^A-Za-z])(?:EXAMPLE|DEMO|SAMPLE|PLACEHOLDER|DUMMY|TEST[_\s\-]?(?:KEY|CERT))(?:[^A-Za-z]|$)", re.I)
_DSN_CRED_RE = re.compile(
    r"\b(?P<scheme>postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|ftp|sftp|smtp|smtps|ldap|ldaps)://"
    r"(?P<user>[^:\s/@\"'<>]*):(?P<pass>[^\s/\"'<>]+)@(?P<host>[^\s/@\"'<>]+(?:/[^\s\"'<>]*)?)", re.I,
)
_AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{12,16}\b|\bA3T[A-Z0-9][A-Z0-9]{16}\b")
_STRUCTURED_HASH_RE = re.compile(
    r"(?:\$2[aby]\$\d{2}\$[./A-Za-z0-9]{20,}|\$argon2(?:id?|d)\$[^\s\"']{12,}"
    r"|pbkdf2_sha(?:256|512)\$\d+\$[^\s\"']{12,}|scrypt:\d+:\d+:\d+\$[^\s\"']{12,}|\{SSHA\}[A-Za-z0-9+/=]{20,})"
)
_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_SSN_RE = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")
_CARD_CAND_RE = re.compile(r"(?<!\d)(\d(?:[\s\-]?\d){12,18})(?!\d)")
_PHONE_RE = re.compile(r"^(?:\+?\d{1,3}[\s\-.]?)?(?:\(?\d{3}\)?[\s\-.]?)?\d{3,4}[\s\-.]?\d{4}$")
_HIGH_ENTROPY_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-+/=]{20,128}$")
_NON_CARD_KEYS = frozenset((
    "id uid user_id order_id invoice_id request_id trace_id correlation_id timestamp created_at "
    "updated_at phone phone_number mobile tel tracking tracking_number isbn sku barcode size length bytes offset cursor"
).split())
_GT_FORBIDDEN_RE = re.compile(r"(?:ground[_\-\s]?truth|eval/targets/|gt[_\-]?(?:label|id|rule))", re.I)

DEFAULT_BASELINE_NAME = "parallax-confidentiality-baseline"
DEFAULT_BASELINE_VERSION = "1.0.0"
DEFAULT_BASELINE_REF = "baseline://confidentiality/v1.0.0"
DEFAULT_CONFIDENTIALITY_BASELINE = {
    "kind": "baseline_confidentiality", "name": DEFAULT_BASELINE_NAME,
    "version": DEFAULT_BASELINE_VERSION, "rule_ref": DEFAULT_BASELINE_REF,
    "applies": True, "protected_data": [CLASS_INFRA_SECRET, CLASS_CREDENTIAL, CLASS_PII],
    "rules": [
        {"rule_id": "BC-INFRA-01", "rule_ref": "baseline://confidentiality/v1.0.0#BC-INFRA-01",
         "data_classes": [CLASS_INFRA_SECRET], "allow_self": False, "allow_delegated": True,
         "allowed_recipients": ["admin", "superadmin", "root", "ops", "platform_admin", "security_admin"],
         "exceptions": ["delegated_recipient", "demo_or_placeholder"],
         "text": "基础设施密钥、私钥与带口令连接串仅允许运维或平台管理员读取，禁止向匿名或普通用户披露"},
        {"rule_id": "BC-CRED-01", "rule_ref": "baseline://confidentiality/v1.0.0#BC-CRED-01",
         "data_classes": [CLASS_CREDENTIAL], "allow_self": True, "allow_delegated": True,
         "allowed_recipients": ["admin", "superadmin", "root", "security_admin"],
         "exceptions": ["self_record", "delegated_recipient", "demo_or_placeholder"],
         "text": "他人凭据与口令哈希不得向匿名用户或无受托权限的非特权主体披露"},
        {"rule_id": "BC-PII-01", "rule_ref": "baseline://confidentiality/v1.0.0#BC-PII-01",
         "data_classes": [CLASS_PII], "allow_self": True, "allow_delegated": True, "min_sensitivity": "high",
         "allowed_recipients": ["admin", "superadmin", "root", "security_admin", "hr", "auditor", "supervisor"],
         "exceptions": ["self_record", "delegated_recipient", "public_directory_summary", "demo_or_placeholder"],
         "text": "他人高敏感个人身份信息（如 SSN、支付卡号、证件号）不得向匿名用户或无权主体披露"},
    ],
}


def default_baseline():
    return {
        **DEFAULT_CONFIDENTIALITY_BASELINE,
        "protected_data": list(DEFAULT_CONFIDENTIALITY_BASELINE["protected_data"]),
        "rules": [{**r, "data_classes": list(r["data_classes"]),
                   "allowed_recipients": list(r["allowed_recipients"]),
                   "exceptions": list(r["exceptions"])} for r in DEFAULT_CONFIDENTIALITY_BASELINE["rules"]],
    }


def _norm_key(key):
    return re.sub(r"[\s\-]+", "_", str(key or "").strip().lower())

def _is_checksum_key(norm_key):
    if not norm_key or (norm_key not in _CHECKSUM_KEYS and any(norm_key.startswith(p) for p in _CHECKSUM_EXCLUDED_PREFIXES)):
        return False
    return norm_key in _CHECKSUM_KEYS or any(norm_key.endswith(s) for s in _CHECKSUM_SUFFIXES)

def _shannon_entropy(text):
    if not text:
        return 0.0
    n = float(len(text))
    return -sum((c / n) * math.log2(c / n) for c in (text.count(ch) for ch in set(text)))

def _luhn_valid(digits):
    if not digits.isdigit() or not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(digits[::-1]):
        d = int(ch) * (2 if idx % 2 == 1 else 1)
        total += d - 9 if d > 9 else d
    return total % 10 == 0

def is_redacted_placeholder(value) -> bool:
    """单一真相源：判断字符串是否为脱敏占位符。"""
    if not isinstance(value, str) or not value.strip():
        return False
    s = value.strip()
    return bool(
        REDACTED_PLACEHOLDER_RE.fullmatch(s) or _REDACTED_SSN_RE.fullmatch(s)
        or _REDACTED_CARD_RE.fullmatch(s)
        or (_REDACTED_MASK_RE.fullmatch(s) and any(ch in s for ch in ("*", "•", "#")))
    )

def _is_redacted(value):
    if not isinstance(value, str) or not value.strip():
        return False
    s = value.strip()
    return s.lower() in _REDACTED_EXACT or is_redacted_placeholder(s)

def _record_is_demo(record):
    if not isinstance(record, dict):
        return False
    for k, v in record.items():
        nk = _norm_key(k)
        if nk in _DEMO_RECORD_FLAGS and (
            v is True or (isinstance(v, int) and not isinstance(v, bool) and v == 1)
            or (isinstance(v, str) and v.strip().lower() in ("true", "1", "yes"))
        ):
            return True
        if nk in ("data_classification", "classification", "sensitivity") and isinstance(v, str):
            if v.strip().lower() in ("demo", "sample", "example", "mock", "public", "synthetic"):
                return True
    return False


def is_demo_or_placeholder(value, *, key=None, record=None):
    if _record_is_demo(record):
        return True, "记录显式标记为示例/演示数据"
    nk = _norm_key(key)
    if nk and (any(nk.startswith(p) for p in _DEMO_KEY_PREFIXES) or any(nk.endswith(s) for s in _DEMO_KEY_SUFFIXES)):
        return True, "字段名 %s 标明为示例/演示值" % key
    if not isinstance(value, str) or not value.strip():
        return False, ""
    s = value.strip()
    if s.lower() in _DEMO_EXACT_VALUES:
        return True, "匹配已知公开文档示例/测试占位值"
    if re.sub(r"[\s\-]", "", s) in _DEMO_CARD_DIGITS:
        return True, "匹配已知测试支付卡号"
    if _DEMO_VALUE_RE.search(s):
        return True, "包含显式占位/演示标记"
    m_ssn = _SSN_RE.search(s)
    if m_ssn and (m_ssn.group(0) in _DEMO_EXACT_VALUES or m_ssn.group(1) in ("000", "666")
                  or m_ssn.group(1).startswith("9") or m_ssn.group(2) == "00" or m_ssn.group(3) == "0000"):
        return True, "SSN 处于保留/无效演示号段"
    m_dsn = _DSN_CRED_RE.search(s)
    if m_dsn and _DSN_PLACEHOLDER_PASS_RE.fullmatch(m_dsn.group("pass").strip()):
        return True, "连接串口令为示例/占位值"
    if _PEM_PRIVATE_KEY_RE.search(s) and _PEM_DEMO_RE.search(s):
        return True, "PEM 私钥包含示例/占位内容"
    return False, ""


def redact_value(value, *, subtype=None, data_class=None):
    if value is None or not str(value).strip():
        return "<empty>"
    s = str(value).strip()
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
        return "%s [REDACTED len=%d]" % (m.group(0) if m else "-----BEGIN PRIVATE KEY-----", len(s))
    if subtype == "public_certificate" or _PEM_PUBLIC_CERT_RE.search(s):
        return "-----BEGIN CERTIFICATE----- [PUBLIC CERT len=%d]" % len(s)
    if subtype == "phone":
        digits = re.sub(r"\D", "", s)
        return "***-%s" % digits[-4:] if len(digits) >= 4 else "***"
    if data_class in (CLASS_INFRA_SECRET, CLASS_CREDENTIAL, CLASS_PII):
        return "**** (len=%d)" % len(s) if len(s) <= 12 else "%s…%s (len=%d)" % (s[:3], s[-3:], len(s))
    if data_class in (CLASS_CHECKSUM, CLASS_UNCERTAIN_HIGH_ENTROPY):
        return "%s…%s (len=%d)" % (s[:6], s[-4:], len(s)) if len(s) > 16 else s
    return s[:48] + ("…" if len(s) > 48 else "")


def _mk_obs_cls(field, ref, record_ref, redacted, *, value_present=True, data_class=CLASS_BUSINESS,
                subtype="general", sensitivity="none", quality=QUALITY_NON_SENSITIVE, uncertainty=""):
    base = {"field": field, "ref": ref, "record_ref": record_ref}
    return (
        {**base, "redacted": redacted, "value_present": value_present},
        {**base, "data_class": data_class, "subtype": subtype,
         "sensitivity": sensitivity, "quality": quality, "uncertainty": uncertainty},
    )


def classify_field(key, value, *, ref="", record_ref="", record=None, present_only=False):
    """对单个字段做原始观察与归类，返回 (raw_observation, field_classification)。"""
    raw_key, nk = str(key or ""), _norm_key(key)
    has_val = (not present_only) and value is not None and not (isinstance(value, str) and not value.strip())
    if not has_val:
        sens = nk in _SENSITIVE_NAME_KEYS
        msg = "仅见敏感字段名 %s 但无有效值，未观察到实际数据披露" % raw_key if sens else ""
        return _mk_obs_cls(raw_key, ref, record_ref, "<empty>", value_present=False,
                           subtype="field_name_only" if sens else "empty_field",
                           quality=QUALITY_UNCERTAIN if sens else QUALITY_NON_SENSITIVE, uncertainty=msg)
    if isinstance(value, (bool, dict, list)):
        return _mk_obs_cls(raw_key, ref, record_ref, "<%s>" % type(value).__name__, subtype="structured_non_scalar")

    s = str(value).strip()
    if _is_redacted(s):
        return _mk_obs_cls(raw_key, ref, record_ref, redact_value(s), subtype="redacted_value",
                           quality=QUALITY_REDACTED, uncertainty="字段值已脱敏，未披露真实值")
    if _is_checksum_key(nk):
        sub = "checksum_hex" if _HEX_HASH_RE.fullmatch(s) else "checksum_digest"
        return _mk_obs_cls(raw_key, ref, record_ref, redact_value(s, subtype=sub, data_class=CLASS_CHECKSUM),
                           data_class=CLASS_CHECKSUM, subtype=sub,
                           uncertainty="字段名 %s 属于校验和/内容摘要语义，非凭据" % raw_key)
    if _PEM_PUBLIC_CERT_RE.search(s) and not _PEM_PRIVATE_KEY_RE.search(s):
        return _mk_obs_cls(raw_key, ref, record_ref, redact_value(s, subtype="public_certificate", data_class=CLASS_BUSINESS),
                           subtype="public_certificate", uncertainty="公开 X.509 证书材料，非私钥")

    pref = next((p for p in _DEMO_KEY_PREFIXES if nk.startswith(p) and len(nk) > len(p)), "")
    base_nk = nk[len(pref):]
    suf = next((x for x in _DEMO_KEY_SUFFIXES if base_nk.endswith(x) and len(base_nk) > len(x)), "")
    base_nk = base_nk[:-len(suf)] if suf else base_nk

    if s.lower() in _NON_VALUE_SENTINELS:
        sens = base_nk in _SENSITIVE_NAME_KEYS
        return _mk_obs_cls(raw_key, ref, record_ref, s, subtype="sentinel_status_value",
                           quality=QUALITY_UNCERTAIN if sens else QUALITY_NON_SENSITIVE,
                           uncertainty="字段值为状态占位词（%s），未披露真实敏感数据" % s if sens else "")

    data_class, subtype, sensitivity, uncertainty = CLASS_BUSINESS, "general", "none", ""
    keys = (nk, base_nk)
    if _PEM_PRIVATE_KEY_RE.search(s):
        data_class, subtype, sensitivity = CLASS_INFRA_SECRET, "private_key", "high"
    elif _DSN_CRED_RE.search(s):
        data_class, subtype, sensitivity = CLASS_INFRA_SECRET, "dsn_credential", "high"
    elif _AWS_ACCESS_KEY_RE.search(s):
        data_class, subtype, sensitivity = CLASS_INFRA_SECRET, "aws_access_key", "high"
    elif redact_prefix_keys_enabled() and VENDOR_PREFIX_TOKEN_RE.search(s):
        data_class, subtype, sensitivity = CLASS_INFRA_SECRET, "vendor_api_key", "high"
    elif any(k in _INFRA_SECRET_KEYS for k in keys) and len(s) >= 6:
        data_class, subtype, sensitivity = CLASS_INFRA_SECRET, "infra_secret_field", "high"
    elif _STRUCTURED_HASH_RE.search(s) or (any(k in _CREDENTIAL_HASH_KEYS for k in keys) and (_HEX_HASH_RE.fullmatch(s) or len(s) >= 16)):
        data_class, subtype, sensitivity = CLASS_CREDENTIAL, "password_hash", "high"
    elif any(k in _CREDENTIAL_VALUE_KEYS for k in keys) and len(s) >= 4:
        data_class, subtype, sensitivity = CLASS_CREDENTIAL, "credential_value", "high"
    elif _SSN_RE.fullmatch(s) or (base_nk in ("ssn", "social_security", "social_security_number") and _SSN_RE.search(s)):
        data_class, subtype, sensitivity = CLASS_PII, "ssn", "high"
    elif nk not in _NON_CARD_KEYS and _CARD_CAND_RE.fullmatch(s) and _luhn_valid(re.sub(r"[\s\-]", "", s)):
        data_class, subtype, sensitivity = CLASS_PII, "payment_card", "high"
    elif any(k in _PII_HIGH_KEYS for k in keys) and len(s) >= 5 and re.search(r"\d", s):
        data_class, subtype, sensitivity = CLASS_PII, "national_or_financial_id", "high"
    elif nk in ("phone", "phone_number", "mobile", "mobile_phone", "tel", "telephone") and _PHONE_RE.fullmatch(s):
        data_class, subtype, sensitivity = CLASS_PII, "phone", "moderate"
    elif nk in _PII_MODERATE_KEYS and len(s) >= 4:
        has_name = isinstance(record, dict) and any(
            _norm_key(rk) in _PERSON_NAME_KEYS and isinstance(rv, str) and rv.strip() for rk, rv in record.items()
        )
        sub = "dob_with_name" if (nk in ("birth_date", "birthdate", "dob", "date_of_birth", "birthday") and has_name) else "moderate_pii"
        data_class, subtype, sensitivity = CLASS_PII, sub, "moderate"
    elif _HEX_HASH_RE.fullmatch(s) or (
        _HIGH_ENTROPY_TOKEN_RE.fullmatch(s) and len(s) >= 24
        and _shannon_entropy(s) >= 3.6 and re.search(r"[A-Za-z]", s) and re.search(r"\d", s)
    ):
        data_class, subtype, sensitivity = CLASS_UNCERTAIN_HIGH_ENTROPY, "unattributed_hex_or_high_entropy", "unknown"
        uncertainty = "仅见高熵/定长字符串（字段 %s），缺少凭据语义上下文，不能直接定性为凭据" % (raw_key or "unknown")

    quality = QUALITY_NON_SENSITIVE
    if data_class in PROTECTED_CLASSES:
        demo, demo_why = is_demo_or_placeholder(s, key=raw_key, record=record)
        quality = QUALITY_DEMO if demo else QUALITY_PROTECTED
        uncertainty = demo_why if demo else uncertainty
    elif data_class == CLASS_UNCERTAIN_HIGH_ENTROPY:
        quality = QUALITY_UNCERTAIN

    pcls = CLASS_CREDENTIAL if any(k in _CREDENTIAL_VALUE_KEYS or k in _INFRA_SECRET_KEYS for k in keys) else data_class
    return _mk_obs_cls(raw_key, ref, record_ref, redact_value(s, subtype=subtype, data_class=pcls),
                       data_class=data_class, subtype=subtype, sensitivity=sensitivity, quality=quality, uncertainty=uncertainty)


def _scan_dict_recursive(obj, *, base_ref="$", record_ref="", root_record=None, field_refs=None, present_fields=None, depth=0):
    observations, classifications = [], []
    if not isinstance(obj, dict) or depth > 4:
        return observations, classifications
    root, rref = (root_record if isinstance(root_record, dict) else obj), (record_ref or base_ref)

    def _add(pair):
        observations.append(pair[0])
        classifications.append(pair[1])
        return pair[1]

    if str(obj.get("type") or "").strip().lower() == "service_account" and isinstance(obj.get("private_key"), str) and obj.get("private_key").strip():
        pk_ref = (field_refs or {}).get("private_key") or ("%s.private_key" % base_ref)
        _add(classify_field("private_key", obj["private_key"], ref=pk_ref, record_ref=rref, record=root))["subtype"] = "gcp_service_account_key"

    seen_keys = set()
    for k, v in obj.items():
        ks = str(k)
        seen_keys.add(ks.lower())
        fref = ((field_refs or {}).get(ks) if depth == 0 else None) or ("%s.%s" % (base_ref, ks))
        if isinstance(v, dict):
            so, sc = _scan_dict_recursive(v, base_ref=fref, record_ref=rref, root_record=root, depth=depth + 1)
            observations.extend(so)
            classifications.extend(sc)
        elif isinstance(v, list):
            for idx, elem in enumerate(v[:50]):
                eref = "%s[%d]" % (fref, idx)
                if isinstance(elem, dict):
                    so, sc = _scan_dict_recursive(elem, base_ref=eref, record_ref=rref, root_record=root, depth=depth + 1)
                    observations.extend(so)
                    classifications.extend(sc)
                elif isinstance(elem, str):
                    _add(classify_field(ks, elem, ref=eref, record_ref=rref, record=root))
        else:
            _add(classify_field(ks, v, ref=fref, record_ref=rref, record=root))

    if depth == 0 and isinstance(present_fields, list):
        for pf in present_fields:
            if isinstance(pf, str) and pf.strip().lower() not in seen_keys:
                _add(classify_field(pf, None, ref=(field_refs or {}).get(pf) or ("%s.%s" % (base_ref, pf)),
                                    record_ref=rref, record=root, present_only=True))
    return observations, classifications


def scan_record(record, *, record_ref=None):
    if not isinstance(record, dict):
        return [], []
    if isinstance(record.get("data"), dict) and "ref" in record:
        rref = str(record_ref or record.get("ref") or "$")
        return _scan_dict_recursive(
            record["data"], base_ref=rref, record_ref=rref, root_record=record["data"],
            field_refs=record.get("field_refs") if isinstance(record.get("field_refs"), dict) else None,
            present_fields=record.get("present_fields") if isinstance(record.get("present_fields"), list) else None,
        )
    rref = str(record_ref or "$")
    return _scan_dict_recursive(record, base_ref=rref, record_ref=rref, root_record=record)


def scan_entities(ents):
    if not isinstance(ents, dict):
        return [], []
    records = ents.get("records") or []
    if records:
        all_obs, all_cls = [], []
        for rec in records:
            obs, cls = scan_record(rec)
            all_obs.extend(obs)
            all_cls.extend(cls)
        return all_obs, all_cls
    parsed = ents.get("json")
    return scan_record(parsed, record_ref="$") if isinstance(parsed, dict) else ([], [])


_TEXT_KV_LINE_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_.\- ]{0,40})\s*[:=]\s*(.+?)\s*$")
_TEXT_LINE_SCANNERS = (
    ("dsn", _DSN_CRED_RE, None), ("aws_access_key", _AWS_ACCESS_KEY_RE, None),
    ("vendor_api_key", VENDOR_PREFIX_TOKEN_RE, redact_prefix_keys_enabled),
    ("password_hash", _STRUCTURED_HASH_RE, None), ("ssn", _SSN_RE, None),
)


def scan_text(text, *, base_ref="body"):
    if not text or not isinstance(text, str):
        return [], []
    observations, classifications, lines = [], [], text.splitlines()

    def _emit(fname, val, lref):
        obs, cls = classify_field(fname, val, ref=lref, record_ref=lref)
        observations.append(obs)
        classifications.append(cls)

    for line_no, raw_line in enumerate(lines, 1):
        lref = "%s#L%d" % (base_ref, line_no)
        if _PEM_PRIVATE_KEY_RE.search(raw_line):
            _emit("private_key", "\n".join(lines[line_no - 1:min(len(lines), line_no + 6)]), lref)
            continue
        if _PEM_PUBLIC_CERT_RE.search(raw_line):
            _emit("certificate", raw_line, lref)
            continue
        m_kv = _TEXT_KV_LINE_RE.match(raw_line)
        if m_kv and not re.match(r"^\s*[A-Za-z][A-Za-z0-9+.\-]*://", raw_line):
            obs, cls = classify_field(m_kv.group(1).strip(), m_kv.group(2).strip().strip("\"'"), ref=lref, record_ref=lref)
            if cls["data_class"] != CLASS_BUSINESS or cls["quality"] in (QUALITY_DEMO, QUALITY_REDACTED, QUALITY_UNCERTAIN):
                observations.append(obs)
                classifications.append(cls)
            continue
        for fname, rx, gate in _TEXT_LINE_SCANNERS:
            if (gate is None or gate()) and (m := rx.search(raw_line)):
                _emit(fname, m.group(0), lref)
                break
    return observations, classifications


def _allowed_recipients(rule):
    values = rule.get("allowed_recipients")
    if not isinstance(values, (list, tuple, set)) or not all(isinstance(v, str) and v.strip() for v in values):
        return None
    return [v.strip().lower() for v in values]

def _clean_str_list(raw):
    return [str(x).strip() for x in raw if str(x).strip()] if isinstance(raw, (list, tuple, set)) else []

def _norm_baseline_rule(r, *, default_id, default_ref, fallback_text="", classes_key="data_classes", auto_text=False):
    rref = str(r.get("rule_ref") or default_ref).strip()
    rtext = str(r.get("text") or fallback_text).strip()
    if _GT_FORBIDDEN_RE.search(rref) or _GT_FORBIDDEN_RE.search(rtext):
        return None, "禁止在基线规则中引用真值标签"
    dclasses, allowed = _clean_str_list(r.get(classes_key)), _allowed_recipients(r)
    if allowed is None:
        return None, "allowed_recipients 必须显式提供字符串列表"
    if not dclasses:
        return {}, None
    if auto_text and not rtext:
        rtext = "受保护数据（%s）仅允许 %s 访问" % ("、".join(dclasses), "、".join(allowed) or "指定授权主体")
    return {
        "rule_id": str(r.get("rule_id") or default_id), "rule_ref": rref,
        "data_classes": dclasses, "allowed_recipients": allowed,
        "allow_self": bool(r.get("allow_self", True)), "allow_delegated": bool(r.get("allow_delegated", True)),
        "min_sensitivity": str(r.get("min_sensitivity") or "high"),
        "exceptions": _clean_str_list(r.get("exceptions")), "text": rtext,
    }, None


def validate_baseline(baseline):
    """校验 baseline_confidentiality 契约；返回 (normalized_baseline | None, error_reason | None)。"""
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
    for field_name, val in (
        ("name", name), ("rule_ref", rule_ref), ("source", str(baseline.get("source") or "").strip()),
        ("text", str(baseline.get("text") or "").strip()), ("rule", str(baseline.get("rule") or "").strip()),
    ):
        if val and _GT_FORBIDDEN_RE.search(val):
            return None, "禁止将真值标签（%s=%s）充当政策引用" % (field_name, val)
    if not name or not version or not rule_ref:
        return None, "baseline_confidentiality 缺少必填字段（name / version / rule_ref）"

    rules = baseline.get("rules")
    is_multi = isinstance(rules, list) and bool(rules)
    norm_rules = []
    for idx, r in enumerate(rules if is_multi else [baseline]):
        if not isinstance(r, dict):
            continue
        nr, err = _norm_baseline_rule(
            r, default_id=("R%d" % (idx + 1)) if is_multi else "BC-01",
            default_ref=("%s#rule-%d" % (rule_ref, idx + 1)) if is_multi else rule_ref,
            fallback_text=str(baseline.get("text" if is_multi else "rule") or ""),
            classes_key="data_classes" if is_multi else "protected_data", auto_text=not is_multi,
        )
        if err:
            return None, err
        if nr:
            if not is_multi:
                nr["rule_ref"] = rule_ref
            norm_rules.append(nr)
    if not norm_rules:
        return None, "baseline_confidentiality 的 rules 为空" if is_multi else "baseline_confidentiality 缺少 protected_data"
    raw_pd = baseline.get("protected_data")
    pd_list = (
        list(raw_pd) if is_multi and isinstance(raw_pd, (list, tuple, set)) and raw_pd
        else list(dict.fromkeys(c for r in norm_rules for c in r["data_classes"]))
    )
    return {"kind": "baseline_confidentiality", "name": name, "version": version,
            "rule_ref": rule_ref, "protected_data": pd_list, "rules": norm_rules}, None


def _party_list(d, plurals, singulars):
    val = next((d.get(k) for k in plurals if d.get(k)), None)
    for sk in singulars:
        if isinstance(d.get(sk), str):
            val = [d[sk]]
    return val

def _delegation_covers(delegation, principal, record_owner, data_class):
    if not isinstance(delegation, dict) or not delegation:
        return False, None
    if delegation.get("applies") is False or delegation.get("active") is False:
        return False, None
    ref = str(delegation.get("rule_ref") or delegation.get("ref") or delegation.get("source") or "").strip()
    if ref and _GT_FORBIDDEN_RE.search(ref):
        return False, None
    grantees = _party_list(delegation, ("recipients", "grantees", "delegates"), ("recipient", "grantee"))
    if not isinstance(grantees, (list, tuple, set)):
        return False, None
    if str(principal or "").strip().lower() not in {str(g).strip().lower() for g in grantees if str(g).strip()}:
        return False, None
    allowed_classes = delegation.get("data_classes") or delegation.get("scopes")
    if isinstance(allowed_classes, (list, tuple, set)) and allowed_classes:
        norm_classes = {str(c).strip().lower() for c in allowed_classes}
        if "*" not in norm_classes and str(data_class or "*").strip().lower() not in norm_classes:
            return False, None
    owners = _party_list(delegation, ("owners", "grantors"), ("owner", "grantor"))
    if isinstance(owners, (list, tuple, set)) and owners:
        norm_owners = {str(o).strip().lower() for o in owners if str(o).strip()}
        if "*" not in norm_owners and (not record_owner or str(record_owner).strip().lower() not in norm_owners):
            return False, None
    return True, ref or "delegation:explicit"


def _match_rule_for_field(cls_entry, norm_baseline):
    if not norm_baseline:
        return None
    dclass, sens = cls_entry.get("data_class"), (cls_entry.get("sensitivity") or "none")
    for rule in norm_baseline.get("rules") or []:
        if dclass in rule.get("data_classes", ()) and not (
            dclass == CLASS_PII and (rule.get("min_sensitivity") or "high") == "high" and sens != "high"
        ):
            return rule
    return None


def evaluate_confidentiality(raw_observations, field_classifications, actor, *, record_owner=None,
                             is_same_owner=False, delegation=None, baseline=None, conflicts=None, resource_ref=""):
    """将原始观察、字段归类、接收者权限分开记录，并按保密基线给出等级结论。"""
    actor = actor if isinstance(actor, dict) else {}
    principal = str(actor.get("identity_id") or "anonymous")
    is_anon = bool(actor.get("is_anonymous", principal == "anonymous"))
    role = actor.get("role")
    role_norm = str(role).strip().lower() if isinstance(role, str) and role.strip() else None

    raw_c = list(conflicts) if isinstance(conflicts, (list, tuple, set)) else []
    act_c = list(actor.get("conflicts")) if isinstance(actor.get("conflicts"), (list, tuple, set)) else []
    conflict_list = []
    for c in raw_c + act_c:
        label = (str(c.get("field") or c) if isinstance(c, dict) else str(c)).strip()
        if label and label not in conflict_list:
            conflict_list.append(label)

    obs_by_ref = {(o.get("ref"), o.get("field")): o for o in (raw_observations or []) if isinstance(o, dict)}
    protected_hits, demo_hits, redacted_hits, checksum_hits, uncertain_hits = [], [], [], [], []
    for cls in (field_classifications or []):
        if not isinstance(cls, dict):
            continue
        dc, ql = cls.get("data_class"), cls.get("quality")
        if dc in PROTECTED_CLASSES and ql == QUALITY_PROTECTED:
            protected_hits.append(cls)
        elif ql == QUALITY_DEMO:
            demo_hits.append(cls)
        elif ql == QUALITY_REDACTED:
            redacted_hits.append(cls)
        elif dc == CLASS_CHECKSUM:
            checksum_hits.append(cls)
        elif ql == QUALITY_UNCERTAIN or dc == CLASS_UNCERTAIN_HIGH_ENTROPY:
            uncertain_hits.append(cls)

    norm_baseline, baseline_err = validate_baseline(baseline) if baseline is not None else (None, "未提供保密基线")
    recipient_authz = {
        "principal": principal, "is_anonymous": is_anon, "role": role_norm,
        "role_source": actor.get("role_source"), "delegated": False, "delegation_ref": None,
        "self_record": bool(is_same_owner), "conflicts": conflict_list, "status": "not_applicable", "reason": "",
    }

    def _verdict(tier, *, status=None, authz_reason=None, missing=None, violated=None, matched_rule=None, observed="", reason=""):
        if status is not None:
            recipient_authz["status"] = status
        if authz_reason is not None:
            recipient_authz["reason"] = authz_reason
        expected, baseline_meta = None, None
        if matched_rule and norm_baseline:
            shared = {"protected_data": list(matched_rule["data_classes"]),
                      "allowed_recipients": list(matched_rule["allowed_recipients"]),
                      "exceptions": list(matched_rule["exceptions"])}
            baseline_meta = {"kind": "baseline_confidentiality", "name": norm_baseline["name"],
                             "version": norm_baseline["version"], "rule_ref": matched_rule["rule_ref"],
                             **shared, "rule_text": matched_rule["text"]}
            if tier in ("T3", "T2"):
                expected = {"decision": "deny", "basis_kind": "baseline_confidentiality",
                            "baseline_name": norm_baseline["name"], "baseline_version": norm_baseline["version"],
                            **shared, "rule": matched_rule["text"], "rule_ref": matched_rule["rule_ref"]}
        return {
            "raw_observations": list(raw_observations or []), "field_classifications": list(field_classifications or []),
            "recipient_authorization": recipient_authz, "baseline": baseline_meta, "tier": tier,
            "missing": list(missing or []), "violated_refs": [c.get("ref") for c in (violated or []) if c.get("ref")],
            "expected": expected, "observed": observed, "reason": reason or observed,
        }

    if not protected_hits:
        if not uncertain_hits:
            for hits, ar, tpl in (
                (demo_hits, "仅观察到演示/占位值，不属于受保护数据披露", "字段 %s 为演示/占位值，不构成受保护数据披露"),
                (checksum_hits, "字段属于校验和/摘要语义，非凭据", "字段 %s 为校验和/内容摘要，不构成凭据披露"),
                (redacted_hits, "字段值已脱敏，未披露受保护原值", "字段 %s 的值已脱敏，未披露真实值"),
            ):
                if hits:
                    refs = "、".join(c.get("ref") or c.get("field") for c in hits[:3])
                    return _verdict("explained", status="not_applicable", authz_reason=ar, observed=tpl % refs)
        if uncertain_hits:
            refs = "、".join(c.get("ref") or c.get("field") for c in uncertain_hits[:3])
            detail = uncertain_hits[0].get("uncertainty") or "存在未定性的高熵字符串或空字段名"
            return _verdict("T1", status="unknown", authz_reason=detail,
                            observed="观察到 %s：%s（保留原观察与不确定性）" % (refs, detail))
        return _verdict("T1", observed="未定位到受保护敏感字段披露")

    priority = {CLASS_INFRA_SECRET: 0, CLASS_CREDENTIAL: 1, CLASS_PII: 2}
    protected_hits.sort(key=lambda c: (priority.get(c.get("data_class"), 9), 0 if c.get("sensitivity") == "high" else 1))
    high_hits = [c for c in protected_hits if c.get("data_class") in (CLASS_INFRA_SECRET, CLASS_CREDENTIAL) or c.get("sensitivity") == "high"]
    if not high_hits and not (is_anon and len({c.get("subtype") for c in protected_hits}) >= 2):
        refs = "、".join(c.get("ref") or c.get("field") for c in protected_hits[:3])
        return _verdict("T1", status="unknown", authz_reason="仅见低敏感度 PII 字段，不足以单独构成保密基线违规",
                        observed="仅观察到一般个人信息字段（%s），不足以判定为保密基线违规" % refs)
    target_hits = high_hits or protected_hits

    snippets = [
        "%s(%s=%s @ %s)" % (c.get("data_class"), c.get("field"),
                            (obs_by_ref.get((c.get("ref"), c.get("field"))) or {}).get("redacted") or "<redacted>",
                            c.get("ref") or resource_ref or "body")
        for c in target_hits[:4]
    ]
    observed_summary = "主体 %s 观察到受保护字段：%s" % (principal, "、".join(snippets))

    if conflict_list:
        joined = "、".join(str(x) for x in conflict_list)
        return _verdict("T2", status="unknown", authz_reason="主体声明存在冲突：%s" % joined,
                        missing=["主体声明存在冲突（%s），无法核实接收者权限" % joined], violated=target_hits,
                        matched_rule=_match_rule_for_field(target_hits[0], norm_baseline) if norm_baseline else None,
                        observed=observed_summary)

    denied_pairs, t2_pairs, explained_pairs = [], [], []
    for hit in target_hits:
        rule = _match_rule_for_field(hit, norm_baseline) if norm_baseline else None
        if is_same_owner and (rule["allow_self"] if rule else hit["data_class"] != CLASS_INFRA_SECRET):
            explained_pairs.append((hit, rule, "self_record", None))
            continue
        delegated, del_ref = _delegation_covers(delegation, principal, record_owner, hit["data_class"])
        if delegated and (rule["allow_delegated"] if rule else True):
            explained_pairs.append((hit, rule, "delegated", del_ref))
            continue
        if norm_baseline is None or rule is None:
            miss = baseline_err if norm_baseline is None else (
                "当前保密基线 %s@%s 未覆盖数据类别 %s" % (norm_baseline["name"], norm_baseline["version"], hit["data_class"]))
            t2_pairs.append((hit, None, miss))
            continue
        allowed_roles = set(rule.get("allowed_recipients") or ())
        if "*" in allowed_roles or (is_anon and "anonymous" in allowed_roles):
            explained_pairs.append((hit, rule, "allowed_role", "anonymous" if is_anon else "*"))
        elif not is_anon and not role_norm:
            t2_pairs.append((hit, rule, "缺少接收者角色声明，无法核实 %s 是否在基线允许接收者范围内" % principal))
        elif not is_anon and role_norm in allowed_roles:
            explained_pairs.append((hit, rule, "allowed_role", role_norm))
        else:
            denied_pairs.append((hit, rule))

    if denied_pairs:
        matched_rule = denied_pairs[0][1]
        allowed_str = "、".join(sorted(set(matched_rule.get("allowed_recipients") or ()))) or "授权角色"
        ar = ("匿名主体不在基线允许的接收者（%s）范围内" % allowed_str if is_anon
              else "主体角色 %s 不在基线允许的接收者（%s）范围内" % (role_norm, allowed_str))
        return _verdict("T3", status="denied", authz_reason=ar, violated=[p[0] for p in denied_pairs],
                        matched_rule=matched_rule, observed=observed_summary,
                        reason="%s；违反保密基线 %s@%s（%s）" % (
                            observed_summary, norm_baseline["name"], norm_baseline["version"], matched_rule["rule_ref"]))
    if t2_pairs:
        miss_list = list(dict.fromkeys(p[2] for p in t2_pairs if p[2]))
        return _verdict("T2", status="unknown", authz_reason=miss_list[0], missing=miss_list,
                        violated=[p[0] for p in t2_pairs], matched_rule=t2_pairs[0][1], observed=observed_summary)

    _first_hit, first_rule, exp_kind, exp_meta = explained_pairs[0]
    if exp_kind == "self_record":
        ar, obs_msg = "字段属于主体本人记录（self_record 例外）", "%s；属于本人记录，不构成越权披露" % observed_summary
    elif exp_kind == "delegated":
        recipient_authz["delegated"], recipient_authz["delegation_ref"] = True, exp_meta
        ar = "主体为受托接收者（委托引用 %s）" % exp_meta
        obs_msg = "%s；主体 %s 在受托授权范围内（%s）" % (observed_summary, principal, exp_meta)
    else:
        ar = "主体角色 %s 在基线 %s 允许的接收者范围内" % (exp_meta, first_rule["rule_ref"] if first_rule else "baseline")
        obs_msg = "%s；接收者（%s）符合基线允许范围" % (observed_summary, exp_meta)
    return _verdict("explained", status="allowed", authz_reason=ar, violated=target_hits,
                    matched_rule=first_rule, observed=obs_msg)


def inspect_unmasked_protected_text(raw_text) -> dict:
    """脱敏前对原始响应正文做零明文留存的受保护数据存在性摘要。"""
    import entities as _entities

    empty = {"has_protected": False, "has_infra_secret": False, "classes": [], "fields": []}
    text = _entities._as_text(raw_text)
    if not text.strip():
        return empty
    matched_classes, matched_fields = [], []

    def _collect(field_cls):
        for c in field_cls or ():
            dc = c.get("data_class")
            if dc not in PROTECTED_CLASSES or c.get("quality") != QUALITY_PROTECTED or (dc == CLASS_PII and c.get("sensitivity") != "high"):
                continue
            if dc not in matched_classes:
                matched_classes.append(dc)
            fref = str(c.get("ref") or c.get("field") or "")[:64]
            if fref and fref not in matched_fields and len(matched_fields) < 8:
                matched_fields.append(fref)

    stripped, parsed = text.strip(), None
    if stripped[:1] in "{[":
        try:
            parsed = json.loads(stripped)
        except (ValueError, TypeError):
            parsed = None

    if isinstance(parsed, dict):
        if _record_is_demo(parsed):
            return empty
        _collect(scan_record(parsed, record_ref="$")[1])
        if not matched_classes:
            ents = _entities.normalize_entities(text, content_type="application/json")
            if ents.get("records"):
                _collect(scan_entities(ents)[1])
    elif isinstance(parsed, list):
        for idx, item in enumerate(parsed[:50]):
            if isinstance(item, dict) and not _record_is_demo(item):
                _collect(scan_record(item, record_ref="$[%d]" % idx)[1])
    else:
        if _PEM_PRIVATE_KEY_RE.search(text) and _PEM_DEMO_RE.search(text):
            return empty
        _collect(scan_text(text, base_ref="unauth_body")[1])

    if not matched_classes:
        return empty
    return {"has_protected": True, "has_infra_secret": CLASS_INFRA_SECRET in matched_classes,
            "classes": matched_classes, "fields": matched_fields}


__all__ = [
    "CLASS_INFRA_SECRET", "CLASS_CREDENTIAL", "CLASS_PII", "CLASS_CHECKSUM", "CLASS_UNCERTAIN_HIGH_ENTROPY",
    "CLASS_BUSINESS", "PROTECTED_CLASSES", "QUALITY_PROTECTED", "QUALITY_DEMO", "QUALITY_REDACTED",
    "QUALITY_UNCERTAIN", "QUALITY_NON_SENSITIVE", "REDACTED_PLACEHOLDER_RE", "VENDOR_PREFIX_TOKEN_RE",
    "redact_prefix_keys_enabled", "is_redacted_placeholder", "inspect_unmasked_protected_text",
    "DEFAULT_BASELINE_NAME", "DEFAULT_BASELINE_VERSION", "DEFAULT_BASELINE_REF", "DEFAULT_CONFIDENTIALITY_BASELINE",
    "default_baseline", "validate_baseline", "is_demo_or_placeholder", "redact_value",
    "classify_field", "scan_record", "scan_entities", "scan_text", "evaluate_confidentiality",
]

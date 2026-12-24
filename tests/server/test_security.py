"""UNIT TEST — các thành phần bảo mật, không cần gọi API."""
import base64
from datetime import timedelta

import jwt
import pytest
from pydantic import ValidationError

from core.ratelimit import SlidingWindowLimiter
from core.security import (ENROLLMENT_ALPHABET, TokenError, canonical_json, create_token, decode_token,
                           decrypt_field, encrypt_field, generate_enrollment_code, hash_password,
                           validate_password_strength, verify_password)
from models import Policy
from schemas import EventIn, PolicyConfig
from services.policy import normalize_config, sign_at_rest, sign_for_device, verify_at_rest


def test_01_password_is_hashed_with_argon2id():
    h = hash_password("Mat-khau-manh-123")
    assert h.startswith("$argon2id$")          # đúng biến thể Argon2id
    assert "Mat-khau" not in h
    assert verify_password("Mat-khau-manh-123", h)
    assert not verify_password("sai-mat-khau-123", h)
    assert hash_password("Mat-khau-manh-123") != h      # salt ngẫu nhiên mỗi lần


def test_02_password_policy_min_10_chars():
    with pytest.raises(ValueError):
        validate_password_strength("ngan123")
    with pytest.raises(ValueError):
        validate_password_strength("aaaaaaaaaaaa")      # đủ dài nhưng quá đơn giản
    assert validate_password_strength("Mat-khau-manh-123")


def test_03_aes_gcm_roundtrip_and_tamper_detection():
    token = encrypt_field("bi-mat-thiet-bi", aad="device:1:secret")
    assert decrypt_field(token, aad="device:1:secret") == "bi-mat-thiet-bi"
    assert encrypt_field("bi-mat-thiet-bi", "device:1:secret") != token       # nonce ngẫu nhiên
    with pytest.raises(ValueError):                                           # sai AAD (hoán đổi giữa các dòng)
        decrypt_field(token, aad="device:2:secret")
    raw = bytearray(base64.urlsafe_b64decode(token))
    raw[-1] ^= 0x01                                                           # lật 1 bit bản mã
    with pytest.raises(ValueError):
        decrypt_field(base64.urlsafe_b64encode(bytes(raw)).decode(), aad="device:1:secret")


def test_04_jwt_rejects_expired_wrong_type_and_alg_none():
    good, _ = create_token(subject=1, role="device", token_type="access", ttl=timedelta(minutes=5))
    assert decode_token(good, "access")["sub"] == "1"

    expired, _ = create_token(subject=1, role="device", token_type="access", ttl=timedelta(seconds=-60))
    with pytest.raises(TokenError):
        decode_token(expired, "access")

    refresh, _ = create_token(subject=1, role="device", token_type="refresh", ttl=timedelta(days=1))
    with pytest.raises(TokenError):                       # refresh token không được dùng như access token
        decode_token(refresh, "access")

    forged = jwt.encode({"sub": "1", "role": "parent", "typ": "access", "iat": 1, "exp": 9999999999},
                        key=None, algorithm="none")       # tấn công alg=none
    with pytest.raises(TokenError):
        decode_token(forged, "access")


def test_05_policy_hmac_detects_tampering():
    config = normalize_config(PolicyConfig())
    p = Policy(id=7, parent_id=1, child_id=None, version=3, config_data=config, hmac_signature="")
    p.hmac_signature = sign_at_rest(p)
    assert verify_at_rest(p)
    p.config_data = {**config, "grace_seconds": 600}      # kẻ tấn công sửa DB
    assert not verify_at_rest(p)

    # Chữ ký gửi agent: khớp hợp đồng "canonical_json({config, device_id, version})" + khóa thiết bị
    sig = sign_for_device("secret-A", 5, 3, config)
    assert sig == sign_for_device("secret-A", 5, 3, config)
    assert sig != sign_for_device("secret-B", 5, 3, config)           # khác thiết bị -> khác chữ ký
    assert sig != sign_for_device("secret-A", 5, 4, config)           # khác phiên bản -> khác chữ ký
    assert canonical_json({"b": 1, "a": 2}) == b'{"a":2,"b":1}'


def test_06_enrollment_code_format():
    codes = {generate_enrollment_code() for _ in range(200)}
    assert len(codes) > 190                               # không lặp (entropy đủ)
    for c in codes:
        assert len(c) == 8 and set(c) <= set(ENROLLMENT_ALPHABET)
    assert not set("0O1IL") & set(ENROLLMENT_ALPHABET)    # bỏ ký tự dễ nhầm


def test_07_rate_limiter_blocks_after_limit():
    lim = SlidingWindowLimiter()
    assert all(lim.check("login", "1.2.3.4", 3, 60) is None for _ in range(3))
    assert lim.check("login", "1.2.3.4", 3, 60) is not None          # lần 4 bị chặn
    assert lim.check("login", "5.6.7.8", 3, 60) is None              # IP khác không bị ảnh hưởng


def test_08_event_subject_rejects_full_url():
    ok = dict(idempotency_key="abc12345", type="domain_query", timestamp="2026-01-01T00:00:00Z")
    assert EventIn(subject="wikipedia.org", **ok).subject == "wikipedia.org"
    for bad in ("https://wikipedia.org/wiki/Hanoi", "wikipedia.org/wiki", "a.com?q=1", "C:\\Users\\x"):
        with pytest.raises(ValidationError):              # NT2: không lưu URL đầy đủ
            EventIn(subject=bad, **ok)


def test_09_policy_cannot_block_always_allowed_domains():
    cfg = PolicyConfig(domains={"blacklist": ["tongdai111.vn"]})
    with pytest.raises(ValueError):
        normalize_config(cfg)
    cfg = PolicyConfig(domains={"blacklist": ["www.tongdai111.vn"]})
    with pytest.raises(ValueError):
        normalize_config(cfg)
    data = normalize_config(PolicyConfig())
    assert "tongdai111.vn" in data["domains"]["whitelist"]            # tự chèn vào whitelist (NT6)


def test_10_policy_schedule_must_be_7x48_binary():
    assert len(PolicyConfig().weekly_schedule) == 7
    with pytest.raises(ValidationError):
        PolicyConfig(weekly_schedule=[[1] * 48] * 6)
    with pytest.raises(ValidationError):
        PolicyConfig(weekly_schedule=[[2] * 48] * 7)
    with pytest.raises(ValidationError):
        PolicyConfig(domains={"blacklist": ["not a domain"]})

"""Conector restrito de identidade para Active Directory e Samba AD."""
from contextlib import contextmanager
from datetime import datetime, timezone
import ipaddress
import json
import os
import re
import socket
import ssl
from secret_store import read_secret, SecretError

ACCOUNTDISABLE = 0x0002
LOCKOUT = 0x0010
SUPPORTED_PROVIDERS = {"active_directory", "samba_ad"}
PROTECTED_GROUPS = {
    "administrators", "domain admins", "enterprise admins", "schema admins",
    "administradores", "admins. do domínio", "admins. da empresa", "admins. de esquema",
}
DEFAULT_PROTECTED_ACCOUNTS = {
    "administrator", "administrador", "krbtgt", "guest", "convidado",
}


class IdentityError(RuntimeError):
    """Erro seguro para a API; a mensagem contém somente um código estável."""


def _clean_text(value, field, minimum=1, maximum=255):
    text = str(value or "").strip()
    if not minimum <= len(text) <= maximum or any(ch in text for ch in "\x00\r\n"):
        raise ValueError(field)
    return text


def _valid_hostname(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    if len(value) > 253 or value.endswith("."):
        value = value[:-1]
    labels = value.split(".")
    return bool(labels) and all(
        label and len(label) <= 63 and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
        for label in labels
    )


def validate_connector_payload(payload):
    provider = str(payload.get("provider", "active_directory")).strip().lower()
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError("provider")
    name = _clean_text(payload.get("name"), "name", 2, 80)
    host = _clean_text(payload.get("host"), "host", 1, 253)
    if "://" in host or not _valid_hostname(host):
        raise ValueError("host")
    try:
        port = int(payload.get("port", 636))
    except (TypeError, ValueError):
        raise ValueError("port") from None
    if not 1 <= port <= 65535:
        raise ValueError("port")
    domain = _clean_text(payload.get("domain"), "domain", 3, 253).lower()
    if not _valid_hostname(domain) or "." not in domain:
        raise ValueError("domain")
    base_dn = _clean_text(payload.get("base_dn"), "base_dn", 3, 500)
    expected_suffix = ",".join(f"DC={part}" for part in domain.split("."))
    if not base_dn.casefold().endswith(expected_suffix.casefold()):
        raise ValueError("base_dn")
    bind_username = _clean_text(payload.get("bind_username"), "bind_username", 3, 300)
    ca_file = _clean_text(payload.get("ca_file", "ad-ca.pem"), "ca_file", 5, 100)
    if os.path.basename(ca_file) != ca_file or not re.fullmatch(r"[A-Za-z0-9_.-]+\.(?:pem|crt)", ca_file, re.I):
        raise ValueError("ca_file")
    certificate_name = str(payload.get("certificate_name") or host).strip()
    if not _valid_hostname(certificate_name):
        raise ValueError("certificate_name")
    return {
        "name": name, "provider": provider, "host": host, "port": port,
        "domain": domain, "base_dn": base_dn, "bind_username": bind_username,
        "ca_file": ca_file, "certificate_name": certificate_name,
        "enabled": payload.get("enabled") in {True, 1, "1", "true", "on"},
    }


def _fernet():
    try:
        key = read_secret('connector_key')
    except SecretError:
        raise IdentityError("connector_key_missing")
    try:
        from cryptography.fernet import Fernet
        return Fernet(key.encode("ascii"))
    except (ImportError, ValueError, TypeError):
        raise IdentityError("connector_key_invalid") from None


def encrypt_secret(value):
    return _fernet().encrypt(_clean_text(value, "password", 1, 2048).encode()).decode("ascii")


def decrypt_secret(ciphertext):
    try:
        return _fernet().decrypt(str(ciphertext).encode("ascii")).decode("utf-8")
    except IdentityError:
        raise
    except Exception:
        raise IdentityError("connector_secret_invalid") from None


def issue_user_ref(connector_id, distinguished_name, username):
    payload = {
        "connector_id": str(connector_id),
        "dn": _clean_text(distinguished_name, "distinguished_name", 3, 1000),
        "username": _clean_text(username, "username", 1, 256),
        "issued_at": int(datetime.now(timezone.utc).timestamp()),
    }
    return _fernet().encrypt(json.dumps(payload, separators=(",", ":")).encode()).decode("ascii")


def read_user_ref(token, connector_id, ttl_seconds=600):
    try:
        raw = _fernet().decrypt(str(token).encode("ascii"), ttl=ttl_seconds)
        payload = json.loads(raw)
    except IdentityError:
        raise
    except Exception:
        raise IdentityError("user_reference_invalid") from None
    if payload.get("connector_id") != str(connector_id):
        raise IdentityError("user_reference_invalid")
    return payload


def account_enabled(user_account_control):
    return not (int(user_account_control) & ACCOUNTDISABLE)


def updated_user_account_control(user_account_control, enable):
    current = int(user_account_control)
    return current & ~ACCOUNTDISABLE if enable else current | ACCOUNTDISABLE


def account_locked(lockout_time, computed_user_account_control=None):
    """Return the current AD lockout state without treating stale lockoutTime as active.

    Active Directory may preserve ``lockoutTime`` after the configured lockout
    duration expires.  The computed UAC flag is authoritative when the server
    provides it; Samba/older directories can fall back to lockoutTime.
    """
    if computed_user_account_control not in {None, ''}:
        return bool(int(computed_user_account_control) & LOCKOUT)
    return int(lockout_time or 0) > 0


def normalized_account_name(value):
    account = str(value or "").strip().casefold()
    if "\\" in account:
        account = account.rsplit("\\", 1)[-1]
    if "@" in account:
        account = account.split("@", 1)[0]
    return account


def _group_name(value):
    match = re.search(r"(?:^|,)CN=((?:\\.|[^,])*)", str(value), re.I)
    return match.group(1).replace("\\,", ",").casefold() if match else ""


def protection_reason(user, connector, protected_accounts=()):
    account = normalized_account_name(user.get("username"))
    configured = {normalized_account_name(item) for item in protected_accounts if item}
    if account in DEFAULT_PROTECTED_ACCOUNTS or account in configured:
        return "protected_account"
    if account == normalized_account_name(connector.get("bind_username")):
        return "connector_account"
    if int(user.get("admin_count") or 0) == 1:
        return "privileged_group"
    if any(_group_name(group) in PROTECTED_GROUPS for group in user.get("member_of", [])):
        return "privileged_group"
    return None


def _ca_path(connector):
    root = os.path.realpath(os.environ.get("IDENTITY_CA_DIRECTORY", "/app/security-certs"))
    path = os.path.realpath(os.path.join(root, connector["ca_file"]))
    try:
        inside = os.path.commonpath([root, path]) == root
    except ValueError:
        inside = False
    if not inside or not os.path.isfile(path):
        raise IdentityError("ca_file_not_found")
    return path


def _assert_allowed_destination(host):
    configured = os.environ.get("IDENTITY_ALLOWED_NETWORKS", "").strip()
    if not configured:
        raise IdentityError("identity_network_allowlist_missing")
    try:
        networks = [ipaddress.ip_network(item.strip(), strict=False)
                    for item in configured.split(",") if item.strip()]
        addresses = {ipaddress.ip_address(item[4][0])
                     for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    except (ValueError, OSError):
        raise IdentityError("identity_destination_invalid") from None
    if not networks or not addresses or any(
        address.is_loopback or address.is_link_local or address.is_multicast
        or not any(address in network for network in networks)
        for address in addresses
    ):
        raise IdentityError("identity_destination_not_allowed")


@contextmanager
def ldap_connection(connector, password):
    try:
        from ldap3 import AUTO_BIND_NO_TLS, Connection, NONE, Server, Tls
        _assert_allowed_destination(connector["host"])
        tls = Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT,
                  ca_certs_file=_ca_path(connector), valid_names=[connector["certificate_name"]])
        server = Server(connector["host"], port=int(connector["port"]), use_ssl=True,
                        tls=tls, get_info=NONE, connect_timeout=5)
        connection = Connection(server, user=connector["bind_username"], password=password,
                                auto_bind=AUTO_BIND_NO_TLS, raise_exceptions=True, receive_timeout=8)
    except IdentityError:
        raise
    except ImportError:
        raise IdentityError("ldap_dependency_missing") from None
    except Exception as error:
        name = type(error).__name__.lower()
        if "credential" in name or "bind" in name:
            raise IdentityError("bind_failed") from None
        if "socket" in name or "communication" in name:
            raise IdentityError("directory_unreachable") from None
        raise IdentityError("directory_connection_failed") from None
    try:
        yield connection
    finally:
        try:
            connection.unbind()
        except Exception:
            pass


def _first(attributes, name, default=""):
    value = attributes.get(name, default)
    return value[0] if isinstance(value, (list, tuple)) and value else (default if value == [] else value)


def _entry_user(entry, connector, protected_accounts=()):
    attributes = entry.entry_attributes_as_dict
    username = str(_first(attributes, "sAMAccountName") or _first(attributes, "userPrincipalName"))
    uac = int(_first(attributes, "userAccountControl", 0) or 0)
    groups = attributes.get("memberOf") or []
    if not isinstance(groups, list):
        groups = [groups]
    lockout_time = int(_first(attributes, "lockoutTime", 0) or 0)
    computed_uac = _first(attributes, "msDS-User-Account-Control-Computed", None)
    user = {
        "username": username,
        "display_name": str(_first(attributes, "displayName") or username),
        "user_principal_name": str(_first(attributes, "userPrincipalName")),
        "distinguished_name": str(_first(attributes, "distinguishedName") or entry.entry_dn),
        "enabled": account_enabled(uac), "user_account_control": uac,
        "admin_count": int(_first(attributes, "adminCount", 0) or 0),
        "member_of": [str(item) for item in groups],
        "locked": account_locked(lockout_time, computed_uac),
        "lockout_time": lockout_time,
    }
    user["protection_reason"] = protection_reason(user, connector, protected_accounts)
    return user


def test_directory(connector, password):
    try:
        from ldap3 import BASE
    except ImportError:
        raise IdentityError("ldap_dependency_missing") from None
    with ldap_connection(connector, password) as connection:
        ok = connection.search(connector["base_dn"], "(objectClass=*)", BASE,
                               attributes=["distinguishedName"], size_limit=1)
        if not ok:
            raise IdentityError("base_dn_not_found")
    return {"available": True, "transport": "LDAPS", "tls_verified": True}


def search_directory_users(connector, password, query, protected_accounts=(), exact=False, limit=20):
    term = _clean_text(query, "query", 1 if exact else 2, 100)
    try:
        from ldap3 import SUBTREE
        from ldap3.utils.conv import escape_filter_chars
    except ImportError:
        raise IdentityError("ldap_dependency_missing") from None
    escaped = escape_filter_chars(term)
    if exact:
        match = f"(|(sAMAccountName={escaped})(userPrincipalName={escaped}))"
    else:
        match = (f"(|(sAMAccountName=*{escaped}*)(userPrincipalName=*{escaped}*)"
                 f"(displayName=*{escaped}*))")
    search_filter = f"(&(objectClass=user)(!(objectClass=computer)){match})"
    attributes = ["distinguishedName", "sAMAccountName", "userPrincipalName", "displayName",
                  "userAccountControl", "memberOf", "adminCount", "lockoutTime",
                  "msDS-User-Account-Control-Computed"]
    with ldap_connection(connector, password) as connection:
        ok = connection.search(connector["base_dn"], search_filter, SUBTREE,
                               attributes=attributes, size_limit=max(1, min(int(limit), 50)))
        if not ok and connection.result.get("result") not in {0}:
            raise IdentityError("directory_search_failed")
        return [_entry_user(entry, connector, protected_accounts) for entry in connection.entries]


def read_directory_user(connector, password, distinguished_name, protected_accounts=()):
    try:
        from ldap3 import BASE
    except ImportError:
        raise IdentityError("ldap_dependency_missing") from None
    attributes = ["distinguishedName", "sAMAccountName", "userPrincipalName", "displayName",
                  "userAccountControl", "memberOf", "adminCount", "lockoutTime",
                  "msDS-User-Account-Control-Computed"]
    with ldap_connection(connector, password) as connection:
        ok = connection.search(distinguished_name, "(&(objectClass=user)(!(objectClass=computer)))",
                               BASE, attributes=attributes, size_limit=1)
        if not ok or len(connection.entries) != 1:
            raise IdentityError("user_not_found")
        return _entry_user(connection.entries[0], connector, protected_accounts)


def set_directory_user_enabled(connector, password, distinguished_name, enable,
                               protected_accounts=(), dry_run=False):
    try:
        from ldap3 import BASE, MODIFY_REPLACE
    except ImportError:
        raise IdentityError("ldap_dependency_missing") from None
    attributes = ["distinguishedName", "sAMAccountName", "userPrincipalName", "displayName",
                  "userAccountControl", "memberOf", "adminCount", "lockoutTime",
                  "msDS-User-Account-Control-Computed"]
    with ldap_connection(connector, password) as connection:
        ok = connection.search(distinguished_name, "(&(objectClass=user)(!(objectClass=computer)))",
                               BASE, attributes=attributes, size_limit=1)
        if not ok or len(connection.entries) != 1:
            raise IdentityError("user_not_found")
        user = _entry_user(connection.entries[0], connector, protected_accounts)
        if not enable and user["protection_reason"]:
            raise IdentityError(user["protection_reason"])
        previous = user["enabled"]
        if previous == bool(enable):
            return {**user, "previous_enabled": previous, "changed": False, "dry_run": dry_run}
        new_uac = updated_user_account_control(user["user_account_control"], enable)
        if not dry_run:
            changed = connection.modify(
                user["distinguished_name"],
                {"userAccountControl": [(MODIFY_REPLACE, [str(new_uac)])]},
            )
            if not changed or connection.result.get("result") != 0:
                raise IdentityError("directory_modify_failed")
            verified = connection.search(
                user["distinguished_name"], "(&(objectClass=user)(!(objectClass=computer)))",
                BASE, attributes=attributes, size_limit=1,
            )
            if not verified or len(connection.entries) != 1:
                raise IdentityError("directory_verify_failed")
            observed = _entry_user(connection.entries[0], connector, protected_accounts)
            if observed["enabled"] != bool(enable):
                raise IdentityError("directory_state_mismatch")
        return {
            **user, "enabled": bool(enable), "previous_enabled": previous,
            "user_account_control": new_uac, "changed": True, "dry_run": dry_run,
        }


def unlock_directory_user(connector, password, distinguished_name,
                          protected_accounts=(), dry_run=False):
    """Clear an AD/Samba AD authentication lockout and verify the result."""
    try:
        from ldap3 import BASE, MODIFY_REPLACE
    except ImportError:
        raise IdentityError("ldap_dependency_missing") from None
    attributes = ["distinguishedName", "sAMAccountName", "userPrincipalName", "displayName",
                  "userAccountControl", "memberOf", "adminCount", "lockoutTime",
                  "msDS-User-Account-Control-Computed"]
    with ldap_connection(connector, password) as connection:
        ok = connection.search(distinguished_name, "(&(objectClass=user)(!(objectClass=computer)))",
                               BASE, attributes=attributes, size_limit=1)
        if not ok or len(connection.entries) != 1:
            raise IdentityError("user_not_found")
        user = _entry_user(connection.entries[0], connector, protected_accounts)
        if user["protection_reason"]:
            raise IdentityError(user["protection_reason"])
        previous_locked = user["locked"]
        if not previous_locked:
            return {**user, "previous_locked": False, "changed": False, "dry_run": dry_run}
        if not dry_run:
            changed = connection.modify(
                user["distinguished_name"],
                {"lockoutTime": [(MODIFY_REPLACE, ["0"])]},
            )
            if not changed or connection.result.get("result") != 0:
                raise IdentityError("directory_modify_failed")
            verified = connection.search(
                user["distinguished_name"], "(&(objectClass=user)(!(objectClass=computer)))",
                BASE, attributes=attributes, size_limit=1,
            )
            if not verified or len(connection.entries) != 1:
                raise IdentityError("directory_verify_failed")
            observed = _entry_user(connection.entries[0], connector, protected_accounts)
            if observed["locked"]:
                raise IdentityError("directory_state_mismatch")
        return {
            **user, "locked": False, "previous_locked": previous_locked,
            "lockout_time": 0, "changed": True, "dry_run": dry_run,
        }

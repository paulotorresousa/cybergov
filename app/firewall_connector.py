"""Conector restrito para contenção de IPs por alias no pfSense REST API v2."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request


class FirewallError(RuntimeError):
    """Erro seguro: a mensagem contém somente um código estável."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


def _text(value, field, minimum=1, maximum=255):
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
    labels = value.rstrip(".").split(".")
    return bool(labels) and len(value) <= 253 and all(
        label and len(label) <= 63
        and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
        for label in labels
    )


def validate_connector_payload(payload):
    name = _text(payload.get("name"), "name", 2, 80)
    host = _text(payload.get("host"), "host", 1, 253)
    if "://" in host or not _valid_hostname(host):
        raise ValueError("host")
    try:
        port = int(payload.get("port", 443))
    except (TypeError, ValueError):
        raise ValueError("port") from None
    if not 1 <= port <= 65535:
        raise ValueError("port")
    alias_name = _text(payload.get("alias_name", "CyberGov_Blocked"), "alias_name", 1, 64)
    if not re.fullmatch(r"[A-Za-z0-9_]+", alias_name):
        raise ValueError("alias_name")
    ca_file = _text(payload.get("ca_file", "pfsense-ca.pem"), "ca_file", 5, 100)
    if os.path.basename(ca_file) != ca_file or not re.fullmatch(r"[A-Za-z0-9_.-]+\.(?:pem|crt)", ca_file, re.I):
        raise ValueError("ca_file")
    protected = payload.get("protected_networks") or []
    if isinstance(protected, str):
        protected = [item.strip() for item in protected.split(",") if item.strip()]
    if not isinstance(protected, list) or not protected or len(protected) > 100:
        raise ValueError("protected_networks")
    try:
        protected = sorted({str(ipaddress.ip_network(str(item).strip(), strict=False)) for item in protected})
    except ValueError:
        raise ValueError("protected_networks") from None
    try:
        max_entries = int(payload.get("max_entries", 500))
    except (TypeError, ValueError):
        raise ValueError("max_entries") from None
    if not 1 <= max_entries <= 5000:
        raise ValueError("max_entries")
    return {
        "name": name, "provider": "pfsense_rest_v2", "host": host, "port": port,
        "alias_name": alias_name, "ca_file": ca_file, "protected_networks": protected,
        "max_entries": max_entries,
        "enabled": payload.get("enabled") in {True, 1, "1", "true", "on"},
    }


def validate_target_ip(value, connector):
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        raise FirewallError("invalid_target_ip") from None
    if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
        raise FirewallError("protected_target")
    protected = [ipaddress.ip_network(item, strict=False) for item in connector.get("protected_networks", [])]
    if any(address in network for network in protected):
        raise FirewallError("protected_target")
    try:
        firewall_addresses = {ipaddress.ip_address(item[4][0])
                              for item in socket.getaddrinfo(connector["host"], None, type=socket.SOCK_STREAM)}
    except OSError:
        raise FirewallError("firewall_destination_invalid") from None
    if address in firewall_addresses:
        raise FirewallError("protected_target")
    return str(address)


def _assert_allowed_destination(host):
    configured = os.environ.get("FIREWALL_ALLOWED_NETWORKS", "").strip()
    if not configured:
        raise FirewallError("firewall_network_allowlist_missing")
    try:
        networks = [ipaddress.ip_network(item.strip(), strict=False)
                    for item in configured.split(",") if item.strip()]
        addresses = {ipaddress.ip_address(item[4][0])
                     for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    except (ValueError, OSError):
        raise FirewallError("firewall_destination_invalid") from None
    if not networks or not addresses or any(
        address.is_loopback or address.is_link_local or address.is_multicast
        or not any(address in network for network in networks)
        for address in addresses
    ):
        raise FirewallError("firewall_destination_not_allowed")


def _ca_path(connector):
    root = os.path.realpath(os.environ.get("FIREWALL_CA_DIRECTORY", "/app/security-certs"))
    path = os.path.realpath(os.path.join(root, connector["ca_file"]))
    try:
        inside = os.path.commonpath([root, path]) == root
    except ValueError:
        inside = False
    if not inside or not os.path.isfile(path):
        raise FirewallError("firewall_ca_file_not_found")
    return path


def _api_request(connector, api_key, path, method="GET", body=None):
    _assert_allowed_destination(connector["host"])
    context = ssl.create_default_context(cafile=_ca_path(connector))
    url_host = f"[{connector['host']}]" if ":" in connector["host"] else connector["host"]
    url = f"https://{url_host}:{int(connector['port'])}/api/v2/{path.lstrip('/')}"
    data = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
    request = urllib.request.Request(
        url, data=data, method=method,
        headers={"Accept": "application/json", "Content-Type": "application/json", "X-API-Key": api_key},
    )
    try:
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context), _NoRedirect(),
        )
        with opener.open(request, timeout=8) as response:
            payload = json.load(response)
    except urllib.error.HTTPError as error:
        if error.code in {401, 403}:
            raise FirewallError("firewall_auth_failed") from None
        if error.code == 404:
            raise FirewallError("firewall_api_not_found") from None
        raise FirewallError("firewall_api_rejected") from None
    except ssl.SSLError:
        raise FirewallError("firewall_tls_failed") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise FirewallError("firewall_unreachable") from None
    except (ValueError, TypeError):
        raise FirewallError("firewall_invalid_response") from None
    if not isinstance(payload, dict) or int(payload.get("code", 200)) >= 400:
        raise FirewallError("firewall_api_rejected")
    return payload.get("data", payload)


def _alias(connector, api_key):
    query = urllib.parse.urlencode({"name": connector["alias_name"], "limit": 20})
    data = _api_request(connector, api_key, f"firewall/aliases?{query}")
    aliases = data if isinstance(data, list) else [data]
    alias = next((item for item in aliases if isinstance(item, dict)
                  and item.get("name") == connector["alias_name"]), None)
    if not alias:
        raise FirewallError("firewall_alias_not_found")
    if alias.get("type") not in {"host", "network"}:
        raise FirewallError("firewall_alias_invalid_type")
    if alias.get("id") is None:
        raise FirewallError("firewall_invalid_response")
    alias["address"] = list(alias.get("address") or [])
    alias["detail"] = list(alias.get("detail") or [])
    return alias


def test_firewall(connector, api_key):
    alias = _alias(connector, api_key)
    return {"available": True, "transport": "HTTPS", "tls_verified": True,
            "alias_name": alias["name"], "entries": len(alias["address"])}


def list_blocked_addresses(connector, api_key):
    alias = _alias(connector, api_key)
    results = []
    for index, address in enumerate(alias["address"]):
        detail = alias["detail"][index] if index < len(alias["detail"]) else ""
        results.append({"address": address, "detail": detail,
                        "managed": str(detail).startswith("CyberGov ")})
    return results


def set_address_blocked(connector, api_key, target_ip, blocked, correlation_id):
    target = validate_target_ip(target_ip, connector)
    alias = _alias(connector, api_key)
    addresses = list(alias["address"])
    details = list(alias["detail"])
    while len(details) < len(addresses):
        details.append("")
    previous = target in addresses
    if previous == bool(blocked):
        return {"address": target, "previous_blocked": previous, "blocked": previous, "changed": False}
    if blocked:
        if len(addresses) >= int(connector.get("max_entries", 500)):
            raise FirewallError("firewall_alias_limit")
        addresses.append(target)
        details.append(f"CyberGov {str(correlation_id)[:8]}")
    else:
        index = addresses.index(target)
        if not str(details[index]).startswith("CyberGov "):
            raise FirewallError("firewall_entry_not_managed")
        addresses.pop(index)
        details.pop(index)
    _api_request(connector, api_key, "firewall/alias", method="PATCH", body={
        "id": alias["id"], "address": addresses, "detail": details, "apply": True,
    })
    verified = _alias(connector, api_key)
    observed = target in verified["address"]
    if observed != bool(blocked):
        raise FirewallError("firewall_state_mismatch")
    return {"address": target, "previous_blocked": previous, "blocked": observed, "changed": True}

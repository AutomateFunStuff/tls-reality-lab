"""Validate same-session chain structure before accepting native metadata."""
import json
import re
from datetime import datetime
from ipaddress import ip_address
from types import MappingProxyType


def freeze(value):
    if isinstance(value, dict):
        return MappingProxyType({k: freeze(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(freeze(v) for v in value)
    return value


def check(condition):
    if not condition:
        raise ValueError("INVALID_PUBLIC_CERTIFICATE_EVIDENCE")


def oid(value):
    check(type(value) is str and len(value) <= 128 and
          re.fullmatch(r"[0-2](?:\.(?:0|[1-9][0-9]*))+", value))
    arcs = value.split(".")
    check(arcs[0] == "2" or int(arcs[1]) <= 39)


def timestamp(value):
    check(type(value) is str and
          re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value))
    return datetime.fromisoformat(value[:-1] + "+00:00")


def validate_metadata(cert):
    version = cert["version"]
    check(type(version) is int and 1 <= version <= 3)
    serial = cert["serial_number"]
    check(type(serial) is str and re.fullmatch("[0-9A-F]{1,128}", serial) and int(serial, 16) > 0)
    check(timestamp(cert["not_before"]) <= timestamp(cert["not_after"]))
    for name in ("public_key_algorithm", "signature_algorithm"):
        oid(cert[name])
    for name, maximum in (("public_key_bits", 1048576), ("public_key_security_bits", 1024)):
        value = cert[name]
        check(value is None or type(value) is int and 0 < value <= maximum)
    for name, limit in (("subject", 2048), ("issuer", 2048), ("common_name", 253)):
        value = cert[name]
        if value is not None:
            check(type(value) is str and 0 < len(value.encode("utf-8")) <= limit and
                  all(ord(c) >= 32 and ord(c) != 127 for c in value))
    curve = cert["public_key_curve"]
    if curve is not None:
        check(cert["public_key_algorithm"] == "1.2.840.10045.2.1" and type(curve) is str
              and re.fullmatch(r"[A-Za-z0-9_.+\-]{1,128}", curve))
    dns, ips = cert["dns_sans"], cert["ip_sans"]
    check(type(dns) is list and type(ips) is list and len(dns) + len(ips) <= 100)
    for item in dns:
        check(type(item) is str and re.fullmatch(r"[!-~]{1,253}", item))
    for item in ips:
        check(type(item) is str and 0 < len(item) <= 45 and "%" not in item)
        ip_address(item)


def validate_extensions(ext, leaf, issuer):
    groups = {
        "basic_constraints": ("basic_constraints_critical", "basic_constraints_ca"),
        "key_usage": ("key_usage_critical", "digital_signature", "key_cert_sign", "crl_sign"),
        "extended_key_usage": ("extended_key_usage_critical",),
    }
    for name, fields in groups.items():
        present = ext[name + "_present"]
        check(type(present) is bool)
        for field in fields:
            check(type(ext[field]) is bool if present else ext[field] is None)
    classification = ext["openssl_ca_classification"]
    check(type(classification) is int and classification in (0, 1, 3, 4, 5))
    ca = ext["basic_constraints_ca"]
    if ca is not None:
        check(classification == int(ca))
    if ext["key_cert_sign"]:
        check(ca is True)
    path = ext["path_length_constraint"]
    if path is not None:
        check(type(path) is int and 0 <= path <= 2147483647 and ca is True)
        check(not ext["key_usage_present"] or ext["key_cert_sign"])
    if leaf:
        check(not ext["key_usage_present"] or ext["digital_signature"])
    if issuer:
        check(classification != 0 and (not ext["key_usage_present"] or ext["key_cert_sign"]))
    oids = ext["extended_key_usage_oids"]
    if ext["extended_key_usage_present"]:
        check(type(oids) is list and 1 <= len(oids) <= 32)
        for item in oids:
            oid(item)
        check(len(set(oids)) == len(oids))
        if leaf:
            check("1.3.6.1.5.5.7.3.1" in oids or "2.5.29.37.0" in oids)
    else:
        check(oids is None)


def same_record(left, right):
    # Ordinary Python equality treats true, 1 and 1.0 as equal.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(
        right, sort_keys=True, allow_nan=False)


def validate_chains(report):
    check(type(report) is dict)
    data = report.get("certificate_evidence")
    check(type(data) is dict and data.keys() == {
        "source", "evidence_semantics", "peer_chain_length", "verified_chain_length",
        "leaf_certificate", "peer_chain", "verified_chain",
    })
    check(data["source"] == "NATIVE_X509_CHAIN_METADATA")
    check(data["evidence_semantics"] == "CHAIN_METADATA_ONLY")
    known = {}
    for key in ("peer_chain", "verified_chain"):
        chain = data[key]
        count = data[key + "_length"]
        check(type(count) is int and 1 <= count <= 10 and
              type(report.get(key + "_length")) is int and report[key + "_length"] == count)
        check(type(chain) is list and len(chain) == count)
        seen = set()
        for index, record in enumerate(chain):
            check(type(record) is dict and record.keys() == {"certificate", "extensions"})
            cert = record["certificate"]
            extensions = record["extensions"]
            check(type(cert) is dict and type(extensions) is dict)
            check(cert.keys() == {
                "version", "subject", "issuer", "common_name", "serial_number",
                "sha256_fingerprint", "not_before", "not_after", "public_key_algorithm",
                "public_key_bits", "public_key_security_bits", "public_key_curve",
                "signature_algorithm", "dns_sans", "ip_sans",
            })
            check(extensions.keys() == {
                "basic_constraints_present", "basic_constraints_critical", "basic_constraints_ca",
                "path_length_constraint", "openssl_ca_classification", "key_usage_present",
                "key_usage_critical", "digital_signature", "key_cert_sign", "crl_sign",
                "extended_key_usage_present", "extended_key_usage_critical", "extended_key_usage_oids",
            })
            fingerprint = cert["sha256_fingerprint"]
            check(type(fingerprint) is str and re.fullmatch("[A-F0-9]{64}", fingerprint))
            check(fingerprint not in seen)
            seen.add(fingerprint)
            validate_metadata(cert)
            validate_extensions(extensions, index == 0, key == "verified_chain" and index > 0)
            check(fingerprint not in known or same_record(known[fingerprint], record))
            known[fingerprint] = record
        check(same_record(chain[0], data["leaf_certificate"]))
    return freeze(data)

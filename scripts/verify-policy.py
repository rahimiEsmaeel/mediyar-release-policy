#!/usr/bin/env python3
"""Verify the public Mediyar Bazaar Android release policy with Git and OpenSSL."""

import argparse
import base64
import datetime as dt
import json
from pathlib import Path
import re
import subprocess
import tempfile


# Wire protocol matches the Mediyar Android release policy v1 verifier.
KEY_ID = "policy-01"
ENVELOPE = "published/android/bazaar.json"
PUBLIC_KEY = "public-keys/policy-01-public.pem"
VERSION_METADATA = "bazaar-release.json"
BASELINE = (1, "1.0")
MAX_PAYLOAD = 2048
MAX_ENVELOPE = 4096
MAX_PUBLIC_KEY = 1024
MAX_VERSION_METADATA = 1024
MAX_VERSION_CODE = 2_100_000_000
VERSION_NAME = re.compile(r"[0-9][A-Za-z0-9._+\-]{0,39}")
PUBLIC_PEM = re.compile(
    rb"-----BEGIN PUBLIC KEY-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END PUBLIC KEY-----\r?\n"
)
SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
FIELDS = {
    "schemaVersion", "policyRevision", "platform", "distribution", "applicationId",
    "updatesEnabled", "latestVersionCode", "latestVersionName",
    "minimumSupportedVersionCode", "issuedAt", "expiresAt",
}
VERSION_FIELDS = {"latestVersionCode", "latestVersionName"}
UTC = dt.timezone.utc


class PolicyError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise PolicyError(message)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def timestamp(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value),
            "timestamps must use UTC YYYY-MM-DDTHH:MM:SSZ")
    return dt.datetime.fromisoformat(value[:-1] + "+00:00")


def release_version(data):
    code, name = data["latestVersionCode"], data["latestVersionName"]
    require(type(code) is int and 1 <= code <= MAX_VERSION_CODE, "invalid latest Android version code")
    require(type(name) is str and VERSION_NAME.fullmatch(name), "invalid version name")
    return code, name


def validate_payload(payload):
    require(0 < len(payload) <= MAX_PAYLOAD, "policy payload size is out of bounds")
    data = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_fields)
    require(type(data) is dict and data.keys() == FIELDS, "policy fields differ from schema 1")
    require(type(data["schemaVersion"]) is int and data["schemaVersion"] == 1, "unsupported schema")
    require(data["platform"] == "android" and data["distribution"] == "bazaar" and data["applicationId"] == "ir.mediyar",
            "policy target must be ir.mediyar for Android on Bazaar")
    require(type(data["updatesEnabled"]) is bool, "updatesEnabled must be a JSON boolean")
    require(type(data["policyRevision"]) is int and data["policyRevision"] >= 1, "invalid policy revision")
    latest, _ = release_version(data)
    minimum = data["minimumSupportedVersionCode"]
    require(type(minimum) is int and 1 <= minimum <= latest, "invalid minimum supported Android version code")
    require(minimum == 1, "Phase 02.1 requires minimumSupportedVersionCode=1")
    issued, expires = timestamp(data["issuedAt"]), timestamp(data["expiresAt"])
    require(dt.timedelta(0) < expires - issued <= dt.timedelta(hours=72), "policy lifetime exceeds 72 hours or is empty")
    require(data["policyRevision"] <= int(issued.timestamp()) * 1_000, "policy revision exceeds issuance bound")
    return data


def decode_base64url(data):
    result = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
    require(base64.urlsafe_b64encode(result).rstrip(b"=").decode("ascii") == data, "noncanonical base64url")
    return result


def openssl(*args, message=None):
    return subprocess.run(
        ["openssl", *args], input=message, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, check=False,
    )


def authenticate(raw, public_pem):
    envelope = json.loads(raw.decode("ascii"), object_pairs_hook=unique_fields)
    require(type(envelope) is dict and list(envelope) == ["keyId", "payload", "signature"] and
            all(type(value) is str for value in envelope.values()) and
            json.dumps(envelope, separators=(",", ":")).encode("ascii") == raw,
            "noncanonical policy envelope")
    require(envelope["keyId"] == KEY_ID, "unexpected key ID")
    require(re.fullmatch(r"[A-Za-z0-9_-]{1,2731}", envelope["payload"]) and
            re.fullmatch(r"[A-Za-z0-9_-]{1,100}", envelope["signature"]), "invalid envelope encoding")
    payload = decode_base64url(envelope["payload"])
    signature = decode_base64url(envelope["signature"])
    message = f"mediyar-release-policy/v1\n{KEY_ID}\n".encode("ascii") + payload

    require(PUBLIC_PEM.fullmatch(public_pem), "expected exactly one public PEM block")
    with tempfile.TemporaryDirectory(prefix="mediyar-verify-") as directory:
        public_file = Path(directory, "public.pem")
        public_file.write_bytes(public_pem)
        public = openssl("pkey", "-pubin", "-in", str(public_file), "-text_pub", "-noout")
        require(public.returncode == 0 and
                (b"ASN1 OID: prime256v1" in public.stdout or b"NIST CURVE: P-256" in public.stdout),
                "expected a named P-256 public key")
        signature_file = Path(directory, "signature.der")
        signature_file.write_bytes(signature)
        result = openssl("dgst", "-sha256", "-verify", str(public_file), "-signature",
                         str(signature_file), message=message)
        require(result.returncode == 0, "policy signature verification failed")
    return validate_payload(payload)


def report(data, change, allow_historical):
    now = dt.datetime.now(UTC)
    status = "current"
    if now >= timestamp(data["expiresAt"]):
        status = "expired"
    elif timestamp(data["issuedAt"]) > now + dt.timedelta(minutes=5):
        status = "issued_in_future"
    require(allow_historical or status == "current", "policy is not currently usable")
    print(json.dumps({**data, "change": change, "keyId": KEY_ID, "status": status}, sort_keys=True))


def read_bounded(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "file exceeds size limit")
    return data


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)


def read_blob(entry, limit):
    mode, kind, oid = entry
    require(kind == b"blob" and mode == b"100644", "expected a regular file with mode 100644")
    digest = oid.decode("ascii")
    require(int(git("cat-file", "-s", digest)) <= limit, "Git blob exceeds size limit")
    return git("cat-file", "blob", digest)


def publication(commit):
    entries = {}
    tree = git("ls-tree", "-r", "-z", commit, "--", "published", "public-keys", VERSION_METADATA)
    for row in tree.split(b"\0")[:-1]:
        entry, path = row.split(b"\t", 1)
        require(path in {ENVELOPE.encode(), PUBLIC_KEY.encode(), VERSION_METADATA.encode()},
                "unexpected publication path")
        entries[path.decode("ascii")] = entry.split()
    require(VERSION_METADATA in entries, "missing Bazaar version metadata")
    raw_metadata = read_blob(entries[VERSION_METADATA], MAX_VERSION_METADATA)
    metadata = json.loads(raw_metadata.decode("utf-8"), object_pairs_hook=unique_fields)
    require(type(metadata) is dict and metadata.keys() == VERSION_FIELDS, "invalid Bazaar version metadata fields")
    version = release_version(metadata)
    require((ENVELOPE in entries) == (PUBLIC_KEY in entries), "the envelope and public key must be published together")
    if ENVELOPE not in entries:
        return None, None, raw_metadata, version
    envelope = read_blob(entries[ENVELOPE], MAX_ENVELOPE)
    public_key = read_blob(entries[PUBLIC_KEY], MAX_PUBLIC_KEY)
    return envelope, public_key, raw_metadata, version


def validate_commit(head, base):
    require(SHA.fullmatch(head) and (base is None or SHA.fullmatch(base)), "use full hexadecimal Git commit IDs")
    require(git("rev-parse", "--verify", f"{head}^{{commit}}").strip().decode("ascii") == head,
            "head must be a commit ID")
    if base is None:
        commit_headers = git("cat-file", "commit", head).split(b"\n\n", 1)[0].splitlines()
        require(not any(line.startswith(b"parent ") for line in commit_headers),
                "a comparison base is required after the initial commit")
        previous_envelope, previous_key, previous_metadata = None, None, None
    else:
        require(git("rev-parse", "--verify", f"{base}^{{commit}}").strip().decode("ascii") == base,
                "base must be a commit ID")
        merge_base = git("merge-base", base, head).strip().decode("ascii")
        require(base != head and merge_base == base, "comparison base must be a strict ancestor of head")
        previous_envelope, previous_key, previous_metadata, _ = publication(base)

    envelope, key, metadata, version = publication(head)
    if previous_envelope is None:
        require(version == BASELINE, "the initial version metadata must be Bazaar 1.0(1)")
        if envelope is None:
            print("Policy repository bootstrap: no public key or signed envelope has been published.")
            return
        data = authenticate(envelope, key)
        require(release_version(data) == BASELINE and not data["updatesEnabled"],
                "the first publication must be a disabled Bazaar 1.0(1) policy")
        report(data, "first_publication", allow_historical=False)
        return

    require(envelope is not None, "published policy and key must not be removed")
    require(key == previous_key, "the published key changed; key rotation requires a separate trust migration")
    if envelope == previous_envelope:
        report(authenticate(envelope, key), "unchanged", allow_historical=True)
        return

    require(metadata == previous_metadata, "merge changes to Bazaar version metadata in a separate pull request")
    data = authenticate(envelope, key)
    previous = authenticate(previous_envelope, key)
    require(data["policyRevision"] > previous["policyRevision"], "a changed policy must have a strictly higher revision")
    require(release_version(data) == version, "changed policy version does not match approved Bazaar version metadata")
    require(not data["updatesEnabled"] or version[0] > BASELINE[0],
            "an optional update requires a version newer than the Bazaar baseline")
    report(data, "updated", allow_historical=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    file_check = sub.add_parser("verify", help="verify a local envelope or an exact copy of served bytes")
    file_check.add_argument("envelope", type=Path)
    file_check.add_argument("--public-key", type=Path, required=True)
    file_check.add_argument("--allow-historical", action="store_true", help="authenticate a file outside its usable window")
    commit_check = sub.add_parser("validate-commit", help="verify Git publication and revision continuity")
    commit_check.add_argument("--head", required=True)
    commit_check.add_argument("--base")
    args = parser.parse_args()
    try:
        if args.action == "verify":
            envelope = read_bounded(args.envelope, MAX_ENVELOPE)
            key = read_bounded(args.public_key, MAX_PUBLIC_KEY)
            report(authenticate(envelope, key), "file", allow_historical=args.allow_historical)
        else:
            validate_commit(args.head, args.base)
    except PolicyError as error:
        parser.exit(1, f"Policy validation failed: {error}.\n")
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError) as error:
        parser.exit(1, f"Policy validation failed ({type(error).__name__}).\n")


if __name__ == "__main__":
    main()

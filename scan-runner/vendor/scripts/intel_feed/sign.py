"""INT-02 part 5: sign a feed manifest in minisign's signature format (docs/intel-feed-format.md, section 5).

    python -m scripts.intel_feed.sign --key feed.seed out/manifest.json       # writes out/manifest.json.minisig
    python -m scripts.intel_feed.sign keygen --key-out feed.seed --pub-out feed.pub
    python -m scripts.intel_feed.sign verify --pub feed.pub out/manifest.json

The signature is minisign's prehashed `ED`: Ed25519 over the BLAKE2b-512 of the bytes of `manifest.json`, then a global
signature over that signature and the trusted comment `feed=secops-intel sequence=<n> kind=<k> created=<created_at>`.
Ed25519 is deterministic, so the same manifest, key and comments give the same file, byte for byte. The format is
minisign's documented one, so `minisign -S -H` with the same key and comments should write the same file and
`minisign -V` should accept this tool's; neither has been run against the real tool yet (README.md, "Tests").

The key is a raw Ed25519 **seed** (32 bytes), not a minisign secret key file: minisign's own format is a password-
encrypted scrypt container this tool does not read. The seed is a file (32 raw bytes, or 64 hex digits, or base64 of
the 32 bytes) or the text of an environment variable (`SECOPS_FEED_SIGNING_KEY`, a CI secret), never a file in the
repository. `keygen` makes a seed and the matching minisign-format public key file, from which the application's
`key_from_minisign_public_key()` makes its `TRUSTED_KEYS` entry. The key id is 8 bytes; minisign picks them at random,
here they are a BLAKE2b digest (8 bytes) of the public key unless `--key-id` names one, for a seed that belongs to a
public key with another id. The id goes into the signature in file order and is written for people the way minisign
prints it: the 8 bytes read as a little-endian integer, upper-case hex (`services/intel_feed_keys.key_id_hex`).
"""
import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

if __package__ in (None, ''):          # run as a file: python scripts/intel_feed/sign.py
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from scripts.intel_feed import common
from scripts.intel_feed.common import ProducerError, log

KEY_ENV = 'SECOPS_FEED_SIGNING_KEY'
KEY_ID_ENV = 'SECOPS_FEED_KEY_ID'
SEED_BYTES = 32
KEY_ID_BYTES = 8
#: minisign's own default, kept so a file written here equals `minisign -S -H`'s for the same key.
DEFAULT_UNTRUSTED_COMMENT = 'signature from minisign secret key'
_ALGORITHM = b'ED'
_PUBLIC_ALGORITHM = b'Ed'
_UNTRUSTED = 'untrusted comment: '
_TRUSTED = 'trusted comment: '
_SIGNATURE_BYTES = len(_ALGORITHM) + KEY_ID_BYTES + 64


def _raw(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------

def key_id_hex(raw: bytes) -> str:
    """A key id the way minisign prints it (and `FeedKey.key_id` holds it): 16 upper-case hex digits."""
    return f'{int.from_bytes(raw, "little"):016X}'


def key_id_from_hex(text) -> bytes:
    """The 8 file-order bytes of a key id written the way minisign prints it (leading zeros may be missing)."""
    text = str(text).strip()
    if not re.fullmatch(r'[0-9A-Fa-f]{1,16}', text):
        raise ProducerError('a key id is up to 16 hex digits, as minisign prints it')
    return int(text, 16).to_bytes(KEY_ID_BYTES, 'little')


def derive_key_id(public: bytes) -> bytes:
    return hashlib.blake2b(public, digest_size=KEY_ID_BYTES).digest()


def parse_seed(material: bytes, *, text_only=False) -> bytes:
    """A 32-byte Ed25519 seed from a key file or variable: the 32 raw bytes (files only), or text holding them as 64
    hex digits or as base64. Nothing of the material goes into an error."""
    if not text_only and len(material) == SEED_BYTES:
        return bytes(material)
    try:
        text = bytes(material).decode('ascii').strip()
    except UnicodeDecodeError:
        text = ''
    if re.fullmatch(r'[0-9A-Fa-f]{64}', text):
        return bytes.fromhex(text)
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raw = b''
    if len(raw) == SEED_BYTES:
        return raw
    raise ProducerError('the signing key is not an Ed25519 seed: expected 32 raw bytes, or 64 hex digits, or base64 '
                        'of 32 bytes')


def refuse_repository_path(path, what):
    """A private key never lives in the checkout it could be committed from."""
    resolved = Path(path).expanduser().resolve()
    root = common.repo_root()
    if resolved == root or root in resolved.parents:
        raise ProducerError(f'{what} must not be inside the repository ({root}): a private key there is one '
                            '`git add` from being published')


def load_seed(*, key_path=None, key_env=None, environ=None) -> bytes:
    """The seed, from a file or from the text of an environment variable (default `SECOPS_FEED_SIGNING_KEY`)."""
    environ = os.environ if environ is None else environ
    if key_path is not None:
        refuse_repository_path(key_path, 'the signing key file')
        path = Path(key_path).expanduser()
        try:
            material = path.read_bytes()
            mode = path.stat().st_mode
        except OSError as exc:
            raise ProducerError(f'cannot read the signing key file {key_path}: '
                                f'{exc.strerror or type(exc).__name__}') from None
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            log(f'warning: {key_path} is readable by others; chmod 600 it')
        return parse_seed(material)
    name = key_env or KEY_ENV
    value = environ.get(name)
    if not value or not value.strip():
        raise ProducerError(f'no signing key: give --key FILE, or set {name} to the key')
    return parse_seed(value.encode('utf-8'), text_only=True)


def public_key_text(public: bytes, key_id: bytes) -> str:
    """minisign's public key file: a comment with the key id (no leading zeros), then base64(`Ed` || key id || key)."""
    return (f'untrusted comment: minisign public key {int.from_bytes(key_id, "little"):X}\n'
            + _b64(_PUBLIC_ALGORITHM + key_id + public) + '\n')


def parse_public_key(text) -> tuple:
    """(key id bytes, public key bytes) of a minisign public key file."""
    lines = [line.strip() for line in str(text).replace('\r', '').split('\n') if line.strip()]
    if len(lines) != 2 or not lines[0].startswith(_UNTRUSTED):
        raise ProducerError('not a minisign public key file: expected a comment line and a key line')
    try:
        raw = base64.b64decode(lines[1], validate=True)
    except (binascii.Error, ValueError):
        raw = b''
    if len(raw) != len(_PUBLIC_ALGORITHM) + KEY_ID_BYTES + 32 or raw[:2] != _PUBLIC_ALGORITHM:
        raise ProducerError('not a minisign Ed25519 public key')
    return raw[2:2 + KEY_ID_BYTES], raw[2 + KEY_ID_BYTES:]


def _create_exclusive(path, data: bytes, mode):
    """Write a new file; never replace one (a key overwritten by accident cannot be got back)."""
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    except FileExistsError:
        raise ProducerError(f'{path} already exists; keygen does not replace a file') from None
    except OSError as exc:
        raise ProducerError(f'cannot create {path}: {exc.strerror or type(exc).__name__}') from None
    with os.fdopen(descriptor, 'wb') as out:
        out.write(data)


def generate_key(key_path, pub_path) -> dict:
    """A new feed key: the seed (base64 text, mode 0600) and the minisign-format public key file. Returns what
    `TRUSTED_KEYS` needs: the key id and the base64 public key."""
    refuse_repository_path(key_path, 'the signing key file')
    if Path(key_path).expanduser().exists() or Path(pub_path).expanduser().exists():
        raise ProducerError('keygen does not replace a file; name paths that do not exist')
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())
    public = _raw(key)
    key_id = derive_key_id(public)
    key_file, pub_file = Path(key_path).expanduser(), Path(pub_path).expanduser()
    _create_exclusive(pub_file, public_key_text(public, key_id).encode('ascii'), 0o644)
    try:
        _create_exclusive(key_file, (_b64(seed) + '\n').encode('ascii'), 0o600)
    except BaseException:
        pub_file.unlink(missing_ok=True)        # no half a pair is left behind
        raise
    return {'key_id': key_id_hex(key_id), 'public_key': _b64(public)}


# ---------------------------------------------------------------------------
# The signature file
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SignatureFile:
    algorithm: str
    key_id: bytes
    signature: bytes
    trusted_comment: str
    global_signature: bytes
    untrusted_comment: str


def parse_signature_file(data: bytes) -> SignatureFile:
    """Read a `.minisig`: four lines, `ED` and 74 + 64 bytes of base64. Structure only; the signature is not checked."""
    try:
        lines = bytes(data).decode('utf-8').replace('\r', '').split('\n')
    except UnicodeDecodeError:
        raise ProducerError('the signature file is not minisign\'s text format') from None
    if len(lines) < 4 or any(line.strip() for line in lines[4:]):
        raise ProducerError('the signature file is not minisign\'s four-line format')
    untrusted, signature_line, trusted, global_line = lines[:4]
    if not untrusted.startswith(_UNTRUSTED) or not trusted.startswith(_TRUSTED):
        raise ProducerError('the signature file is not minisign\'s four-line format')
    try:
        raw = base64.b64decode(signature_line.strip(), validate=True)
        global_signature = base64.b64decode(global_line.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise ProducerError('the signature file holds invalid base64') from None
    if len(raw) != _SIGNATURE_BYTES or len(global_signature) != 64:
        raise ProducerError('the signature file holds signatures of the wrong length')
    return SignatureFile(algorithm=raw[:2].decode('latin-1'), key_id=raw[2:2 + KEY_ID_BYTES],
                         signature=raw[2 + KEY_ID_BYTES:], trusted_comment=trusted[len(_TRUSTED):],
                         global_signature=global_signature, untrusted_comment=untrusted[len(_UNTRUSTED):])


def parse_manifest(manifest_bytes: bytes) -> dict:
    """The manifest's own fields the trusted comment restates; anything that is not a feed manifest is refused."""
    try:
        data = json.loads(bytes(manifest_bytes).decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        raise ProducerError('manifest.json is not JSON') from None
    if not isinstance(data, dict) or data.get('feed') != common.FEED_NAME:
        raise ProducerError(f'manifest.json is not a manifest of the {common.FEED_NAME} feed')
    sequence, kind, created = data.get('sequence'), data.get('kind'), data.get('created_at')
    if (isinstance(sequence, bool) or not isinstance(sequence, int) or kind not in ('snapshot', 'delta')
            or not isinstance(created, str) or not re.fullmatch(r'\S+', created)):
        raise ProducerError('manifest.json lacks a valid sequence, kind or created_at')
    return data


def trusted_comment(manifest: dict) -> str:
    return (f"feed={manifest['feed']} sequence={manifest['sequence']} kind={manifest['kind']} "
            f"created={manifest['created_at']}")


def sign_manifest(manifest_bytes: bytes, seed: bytes, *, key_id: bytes | None = None,
                  untrusted_comment=DEFAULT_UNTRUSTED_COMMENT) -> bytes:
    """The bytes of `manifest.json.minisig` for these manifest bytes. Checked against the public key before it is
    returned."""
    if '\n' in untrusted_comment or '\r' in untrusted_comment:
        raise ProducerError('the untrusted comment is one line')
    if key_id is not None and len(key_id) != KEY_ID_BYTES:
        raise ProducerError('a key id is 8 bytes')
    comment = trusted_comment(parse_manifest(manifest_bytes))
    key = Ed25519PrivateKey.from_private_bytes(seed)
    public = _raw(key)
    key_id = derive_key_id(public) if key_id is None else key_id
    signature = key.sign(hashlib.blake2b(manifest_bytes, digest_size=64).digest())
    global_signature = key.sign(signature + comment.encode('utf-8'))
    text = (f'{_UNTRUSTED}{untrusted_comment}\n' + _b64(_ALGORITHM + key_id + signature) + '\n'
            + f'{_TRUSTED}{comment}\n' + _b64(global_signature) + '\n').encode('utf-8')
    verify_signature(manifest_bytes, text, public_key_text(public, key_id))
    return text


def verify_signature(manifest_bytes: bytes, signature_bytes: bytes, public_text) -> SignatureFile:
    """Check a signature like `minisign -V` does, and that its trusted comment says what the manifest says."""
    signature = parse_signature_file(signature_bytes)
    key_id, public = parse_public_key(public_text)
    if signature.algorithm != _ALGORITHM.decode():
        raise ProducerError(f'the signature algorithm is {signature.algorithm!r}; the feed uses the prehashed "ED"')
    if signature.key_id != key_id:
        raise ProducerError(f'the signature was made with key {key_id_hex(signature.key_id)}, the public key file is '
                            f'key {key_id_hex(key_id)}')
    try:
        verifier = Ed25519PublicKey.from_public_bytes(public)
        verifier.verify(signature.signature, hashlib.blake2b(manifest_bytes, digest_size=64).digest())
        verifier.verify(signature.global_signature, signature.signature + signature.trusted_comment.encode('utf-8'))
    except (InvalidSignature, ValueError):
        raise ProducerError('the signature does not verify against the manifest and the public key') from None
    expected = trusted_comment(parse_manifest(manifest_bytes))
    if signature.trusted_comment != expected:
        raise ProducerError(f'the trusted comment ({signature.trusted_comment!r}) is not the manifest\'s '
                            f'({expected!r})')
    return signature


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def _parser():
    parser = argparse.ArgumentParser(
        prog='sign.py', allow_abbrev=False, description="Sign a feed manifest in minisign's format.",
        epilog='With no command, `sign` is assumed: sign.py --key feed.seed manifest.json (or set '
               f'{KEY_ENV} and leave --key out). `sign.py sign --help` lists its options.')
    commands = parser.add_subparsers(dest='command')

    sign = commands.add_parser('sign', allow_abbrev=False, help='write manifest.json.minisig')
    sign.add_argument('manifest', help='manifest.json')
    source = sign.add_mutually_exclusive_group()
    source.add_argument('--key', help='the seed file (32 raw bytes, 64 hex digits or base64), outside the repository')
    source.add_argument('--key-env', help=f'environment variable holding the seed as text (default {KEY_ENV})')
    sign.add_argument('--key-id', help=f'16 hex digits as minisign prints them (default {KEY_ID_ENV}, else derived)')
    sign.add_argument('-o', '--output', help='signature file (default: <manifest>.minisig)')
    sign.add_argument('--untrusted-comment', default=DEFAULT_UNTRUSTED_COMMENT)

    keygen = commands.add_parser('keygen', allow_abbrev=False, help='make a seed and its public key file')
    keygen.add_argument('--key-out', required=True, help='where to write the seed (mode 0600, outside the repository)')
    keygen.add_argument('--pub-out', required=True, help='where to write the minisign-format public key file')

    verify = commands.add_parser('verify', allow_abbrev=False, help='check a signature like minisign -V')
    verify.add_argument('manifest', help='manifest.json')
    verify.add_argument('--pub', required=True, help='the public key file')
    verify.add_argument('--sig', help='signature file (default: <manifest>.minisig)')
    return parser


def _read(path, what) -> bytes:
    try:
        return Path(path).read_bytes()
    except OSError as exc:
        raise ProducerError(f'cannot read {what} ({path}): {exc.strerror or type(exc).__name__}') from None


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in ('sign', 'keygen', 'verify', '-h', '--help'):
        argv.insert(0, 'sign')         # `sign.py --key K manifest.json` is the everyday form
    args = _parser().parse_args(argv)
    try:
        if args.command == 'keygen':
            made = generate_key(args.key_out, args.pub_out)
            print(json.dumps(made, indent=1, sort_keys=True))
            log(f'wrote {args.key_out} (keep it secret, outside the repository) and {args.pub_out}; add the public '
                'key to services/intel_feed_keys.TRUSTED_KEYS with key_from_minisign_public_key()')
        elif args.command == 'verify':
            manifest = _read(args.manifest, 'the manifest')
            signature = _read(args.sig or f'{args.manifest}.minisig', 'the signature file')
            public = _read(args.pub, 'the public key file').decode('utf-8', 'replace')
            checked = verify_signature(manifest, signature, public)
            print(f'Signature and comment signature verified (key {key_id_hex(checked.key_id)})')
            print(f'Trusted comment: {checked.trusted_comment}')
        else:
            seed = load_seed(key_path=args.key, key_env=args.key_env)
            manifest = _read(args.manifest, 'the manifest')
            key_id_text = args.key_id or os.environ.get(KEY_ID_ENV)
            key_id = key_id_from_hex(key_id_text) if key_id_text else None
            signature = sign_manifest(manifest, seed, key_id=key_id, untrusted_comment=args.untrusted_comment)
            output = Path(args.output) if args.output else Path(f'{args.manifest}.minisig')
            common.write_atomic(output, signature)
            used = parse_signature_file(signature)
            log(f'signed {args.manifest} with key {key_id_hex(used.key_id)}: {output}')
    except ProducerError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())

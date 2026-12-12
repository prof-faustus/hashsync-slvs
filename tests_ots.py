"""HashSync-OTS wire, independent-vector and adversarial input regressions.

Run with ``python tests_ots.py``. Deterministic seeds/nonces below are public
test material. They are never suitable signing keys for real use.
"""

from __future__ import annotations

import hashlib
import inspect
import struct
import time
import unittest
from unittest import mock

import hashsync_ots as ots


VECTOR_MESSAGE = b"HashSync OTS known vector\x00pay Alice 123\xff"
VECTOR_NONCE = bytes(range(32))
VECTORS = {
    4: {
        "pk": "e5a041fc4cbc668a804e6ac385ff30129d488f51f7c5e706aa233b3b381ae02a",
        "digest": "d416771b27a4daf4693b4909e7d5583fd2b256bff069beeeae5169466b84e4e6",
        "signature_sha256": "88c9a7df061d1590b4b01f83ce71545557683187a81875349da98f397cf630ce",
        "first_chain": "29dbe410b722564e113f80a9d91afd8954d9df95a13923a8609d3a2227f49bf4",
        "last_chain": "b34904de6d73b45d3a723fd8bc94ac2598b1dfc7dc052816219847754a2c2e27",
        "checksum": 454,
        "digits": (4, 13, 6, 1, 7, 7, 11, 1, 7, 2, 4, 10, 10, 13, 4, 15,
                   9, 6, 11, 3, 9, 4, 9, 0, 7, 14, 5, 13, 8, 5, 15, 3,
                   2, 13, 2, 11, 6, 5, 15, 11, 0, 15, 9, 6, 14, 11, 14,
                   14, 14, 10, 1, 5, 9, 6, 6, 4, 11, 6, 4, 8, 4, 14, 6,
                   14, 6, 12, 1),
    },
    9: {
        "pk": "47432b437c357ec40dadcdda061286a10d7a93c88e8af5822dff9e48e5f4d92e",
        "digest": "107e09f57577a30a8fc70dbd0a7ae38ca3b694644fac3d94923f914d66b89d83",
        "signature_sha256": "66c66c4651033664f1bdaa369a74dbe3d8a98fe3b8848af45057d6e61d86ad2d",
        "first_chain": "be4489a677caddb64261da0161a9c3092698c4990e2d0392fb61faf17564fe62",
        "last_chain": "0886ea0922c9fce8cdb888bc56df2ecf5a91b79a9be765a0f70b1a2b08b40b00",
        "checksum": 8438,
        "digits": (16, 191, 322, 190, 375, 283, 42, 286, 455, 134, 175,
                   321, 55, 103, 142, 365, 148, 434, 275, 437, 323, 148,
                   254, 290, 77, 51, 366, 115, 8, 246, 16),
    },
}


def reference_hash(block: bytes, count: int) -> bytes:
    for _ in range(count):
        block = hashlib.sha256(block).digest()
    return block


def reference_vector(b: int):
    """Separate oracle: bit-level decoding, struct encoding, no core helpers."""
    base = 2 ** b
    count = (256 + b - 1) // b
    maximum = count * (base - 1)
    check_count = 1
    while base ** check_count <= maximum:
        check_count += 1
    blocks = [
        hashlib.sha256(
            b"HashSync-OTS test secret\x00" + struct.pack("<BH", b, index)
        ).digest()
        for index in range(count + check_count)
    ]
    endpoints = b"".join(reference_hash(block, base) for block in blocks)
    pk = hashlib.sha256(
        b"HashSync-OTS-v1/K\x00" + struct.pack("<B", b) + endpoints
    ).digest()
    digest = hashlib.sha256(
        b"HashSync-OTS-v1/M\x00" + struct.pack("<B", b) + pk
        + VECTOR_NONCE + struct.pack("<Q", len(VECTOR_MESSAGE)) + VECTOR_MESSAGE
    ).digest()
    data = []
    for start in range(0, 256, b):
        value = sum(
            ((digest[(start + bit) // 8] >> ((start + bit) % 8)) & 1)
            * (2 ** bit)
            for bit in range(b) if start + bit < 256
        )
        data.append(value)
    checksum = maximum - sum(data)
    checks = [(checksum // (base ** i)) % base for i in range(check_count)]
    encoded = tuple(data + checks)
    sig = VECTOR_NONCE + b"".join(
        reference_hash(block, digit + 1) for block, digit in zip(blocks, encoded)
    )
    return b"".join(blocks), pk, digest, encoded, checksum, sig


class HashSyncOTSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = {b: reference_vector(b) for b in (4, 9)}

    def test_profile_sizes_and_integer_boundaries(self):
        for b, expected in ((4, (16, 64, 3, 67, 2144, 2176)),
                            (9, (512, 29, 2, 31, 992, 1024))):
            with self.subTest(b=b):
                p = ots.params(b)
                self.assertEqual((p.w, p.k, p.c, p.L, p.secret_bytes,
                                  p.signature_bytes), expected)
                self.assertEqual(p.k, (256 + b - 1) // b)
                self.assertGreater(p.w ** p.c, p.k * (p.w - 1))
                self.assertLessEqual(p.w ** (p.c - 1), p.k * (p.w - 1))
                self.assertEqual(ots.secret_bytes(b), p.secret_bytes)
                self.assertEqual(ots.signature_bytes(b), 32 + 32 * p.L)
        self.assertEqual(ots.params(), ots.params(4))
        for bad in (True, False, 0, 1, 3, 5, 8, 10, 256, 4.0, "4", None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ots.params(bad)
                self.assertFalse(ots.verify(bytes(32), b"", b"", bad))

    def test_independently_generated_known_vectors(self):
        for b in (4, 9):
            with self.subTest(b=b):
                secret, pk, digest, encoded, checksum, sig = self.vectors[b]
                fixed = VECTORS[b]
                self.assertEqual(pk.hex(), fixed["pk"])
                self.assertEqual(digest.hex(), fixed["digest"])
                self.assertEqual(encoded, fixed["digits"])
                self.assertEqual(checksum, fixed["checksum"])
                self.assertEqual(hashlib.sha256(sig).hexdigest(),
                                 fixed["signature_sha256"])
                self.assertEqual(sig[32:64].hex(), fixed["first_chain"])
                self.assertEqual(sig[-32:].hex(), fixed["last_chain"])
                self.assertEqual(ots.public_key(secret, b), pk)
                self.assertEqual(ots.message_digest(pk, VECTOR_MESSAGE,
                                                    VECTOR_NONCE, b), digest)
                self.assertEqual(ots.digits(digest, b), encoded)
                self.assertEqual(ots._sign_test_only(secret, VECTOR_MESSAGE,
                                                    VECTOR_NONCE, b), sig)
                self.assertTrue(ots.verify(pk, VECTOR_MESSAGE, sig, b))

    def test_canonical_digits_and_partial_last_digit(self):
        digests = [bytes(32), bytes([255]) * 32, bytes(range(32))]
        digests += [hashlib.sha256(struct.pack("<I", i)).digest()
                    for i in range(32)]
        for b in (4, 9):
            p = ots.params(b)
            for digest in digests:
                with self.subTest(b=b, digest=digest.hex()):
                    encoded = ots.digits(digest, b)
                    self.assertEqual(len(encoded), p.L)
                    self.assertTrue(all(0 <= digit < p.w for digit in encoded))
                    recovered = sum(digit * p.w ** i
                                    for i, digit in enumerate(encoded[:p.k]))
                    self.assertEqual(recovered.to_bytes(32, "little"), digest)
                    checksum = sum(digit * p.w ** i
                                   for i, digit in enumerate(encoded[p.k:]))
                    self.assertEqual(checksum, p.k * (p.w - 1)
                                     - sum(encoded[:p.k]))
                    self.assertLess(encoded[p.k - 1],
                                    2 ** (256 - b * (p.k - 1)))
        self.assertEqual(ots.digits(bytes([255]) * 32, 4)[-3:], (0, 0, 0))
        # b=9 has 28 full digits and one four-bit digit; the unused high bits
        # must not be invented, and its checksum therefore need not be zero.
        self.assertEqual(ots.digits(bytes([255]) * 32, 9)[28:], (15, 496, 0))

    def test_checksum_blocks_forward_only_digit_changes(self):
        for b in (4, 9):
            p = ots.params(b)
            source = ots.digits(bytes(32), b)
            for bit in range(256):
                target = ots.digits((1 << bit).to_bytes(32, "little"), b)
                self.assertTrue(all(new >= old for old, new
                                    in zip(source[:p.k], target[:p.k])))
                self.assertTrue(any(new < old for old, new
                                    in zip(source[p.k:], target[p.k:])))
                self.assertFalse(all(new >= old for old, new
                                     in zip(source, target)))

    def test_raw_chain_and_secret_offset(self):
        block = bytes(range(32))
        self.assertEqual(ots.chain(block, 0), block)
        self.assertEqual(ots.chain(block, 1), hashlib.sha256(block).digest())
        self.assertEqual(ots.chain(block, 3), reference_hash(block, 3))
        for b in (4, 9):
            secret, pk, _, encoded, _, sig = self.vectors[b]
            p = ots.params(b)
            endpoints = []
            for index, digit in enumerate(encoded):
                original = secret[index * 32:(index + 1) * 32]
                disclosed = sig[32 + index * 32:64 + index * 32]
                self.assertEqual(disclosed, reference_hash(original, digit + 1))
                endpoints.append(reference_hash(disclosed, p.w - 1 - digit))
                self.assertEqual(endpoints[-1], reference_hash(original, p.w))
            self.assertEqual(pk, hashlib.sha256(
                b"HashSync-OTS-v1/K\x00" + bytes([b]) + b"".join(endpoints)
            ).digest())
        # Equality with a raw seed is not ruled out mathematically; the exact
        # positive hash count, including the d=0 case, is the tested property.
        self.assertIn(0, self.vectors[4][3])

    def test_public_signature_can_be_copied_but_not_rebound(self):
        for b in (4, 9):
            _, pk, _, _, _, sig = self.vectors[b]
            copied = memoryview(sig).tobytes()
            self.assertTrue(ots.verify(pk, VECTOR_MESSAGE, copied, b))
            self.assertTrue(ots.verify(pk, VECTOR_MESSAGE, copied, b))
            for message in (b"", VECTOR_MESSAGE + b"!", VECTOR_MESSAGE[:-1]):
                self.assertFalse(ots.verify(pk, message, copied, b))
            self.assertFalse(ots.verify(bytes(32), VECTOR_MESSAGE, copied, b))

    def test_mutation_of_every_nonce_byte_and_chain(self):
        for b in (4, 9):
            _, pk, _, _, _, sig = self.vectors[b]
            p = ots.params(b)
            offsets = list(range(32))
            offsets += [32 + 32 * i + edge
                        for i in range(p.L) for edge in (0, 31)]
            for offset in offsets:
                with self.subTest(b=b, offset=offset):
                    mutated = bytearray(sig)
                    mutated[offset] ^= 1
                    self.assertFalse(ots.verify(pk, VECTOR_MESSAGE, mutated, b))
            # Advancing a published point is possible, but its prescribed
            # remaining count and the unchanged digest no longer reach pk.
            advanced = sig[:32] + hashlib.sha256(sig[32:64]).digest() + sig[64:]
            self.assertFalse(ots.verify(pk, VECTOR_MESSAGE, advanced, b))
            swapped = sig[:32] + sig[64:96] + sig[32:64] + sig[96:]
            self.assertFalse(ots.verify(pk, VECTOR_MESSAGE, swapped, b))

    def test_exact_wire_lengths_and_cross_profile_rejection(self):
        for b in (4, 9):
            secret, pk, _, _, _, sig = self.vectors[b]
            for length in (0, 1, 31, 32, len(sig) - 1, len(sig) + 1):
                malformed = (sig + bytes(length))[:length]
                self.assertFalse(ots.verify(pk, VECTOR_MESSAGE, malformed, b))
            for malformed in (b"", pk[:-1], pk + b"\x00"):
                self.assertFalse(ots.verify(malformed, VECTOR_MESSAGE, sig, b))
            for malformed in (b"", secret[:-1], secret + b"\x00"):
                with self.assertRaises(ValueError):
                    ots.public_key(malformed, b)
                with self.assertRaises(ValueError):
                    ots.sign(malformed, VECTOR_MESSAGE, b)
            other_b = 9 if b == 4 else 4
            self.assertFalse(ots.verify(pk, VECTOR_MESSAGE, sig, other_b))
            padded = (sig + bytes(ots.signature_bytes(other_b)))
            self.assertFalse(ots.verify(pk, VECTOR_MESSAGE,
                                        padded[:ots.signature_bytes(other_b)], other_b))
            with self.assertRaises(ValueError):
                ots.public_key(secret, other_b)

    def test_strict_input_types_and_released_memoryview(self):
        secret, pk, _, _, _, sig = self.vectors[4]

        class CustomBytes(bytes):
            pass

        for bad in (None, True, 32, 1.5, "message", [0] * 32,
                    tuple(range(32)), CustomBytes(b"message")):
            with self.subTest(type=type(bad).__name__):
                self.assertFalse(ots.verify(bad, VECTOR_MESSAGE, sig))
                self.assertFalse(ots.verify(pk, bad, sig))
                self.assertFalse(ots.verify(pk, VECTOR_MESSAGE, bad))
                with self.assertRaises(TypeError):
                    ots.public_key(bad)
                with self.assertRaises(TypeError):
                    ots.sign(secret, bad)
        released = memoryview(b"released")
        released.release()
        self.assertFalse(ots.verify(pk, released, sig))
        self.assertFalse(ots.verify(released, VECTOR_MESSAGE, sig))
        self.assertFalse(ots.verify(pk, VECTOR_MESSAGE, released))
        for wrap in (bytearray, memoryview):
            self.assertEqual(ots.public_key(wrap(secret)), pk)
            self.assertTrue(ots.verify(wrap(pk), wrap(VECTOR_MESSAGE), wrap(sig)))

    def test_helper_validation(self):
        _, pk, _, _, _, _ = self.vectors[4]
        for size in (0, 31, 33):
            with self.assertRaises(ValueError):
                ots.digits(bytes(size))
            with self.assertRaises(ValueError):
                ots.chain(bytes(size), 1)
            with self.assertRaises(ValueError):
                ots.message_digest(pk, b"", bytes(size))
            with self.assertRaises(ValueError):
                ots.message_digest(bytes(size), b"", VECTOR_NONCE)
        for steps in (-1, True, 1.0, "1", None):
            with self.assertRaises(ValueError):
                ots.chain(bytes(32), steps)

    def test_keygen_samples_each_chain_independently(self):
        for b in (4, 9):
            p = ots.params(b)
            samples = [hashlib.sha256(b"keygen sample" + bytes([b, i])).digest()
                       for i in range(p.L)]
            with mock.patch.object(ots.secrets, "token_bytes", side_effect=samples) as draw:
                secret, pk = ots.keygen(b)
            self.assertEqual(secret, b"".join(samples))
            self.assertEqual(draw.call_args_list, [mock.call(32)] * p.L)
            self.assertEqual(pk, ots.public_key(secret, b))

    def test_public_sign_fixes_inputs_before_nonce_generation(self):
        secret, pk = ots.keygen()
        mutable_secret = bytearray(secret)
        mutable_message = bytearray(b"fixed before entropy is requested")
        original_message = bytes(mutable_message)

        def draw_nonce(size):
            self.assertEqual(size, 32)
            mutable_secret[:] = bytes(len(mutable_secret))
            mutable_message[:] = bytes(len(mutable_message))
            return VECTOR_NONCE

        with mock.patch.object(ots.secrets, "token_bytes", side_effect=draw_nonce) as draw:
            sig = ots.sign(mutable_secret, mutable_message)
        self.assertEqual(draw.call_args_list, [mock.call(32)])
        self.assertEqual(sig[:32], VECTOR_NONCE)
        self.assertTrue(ots.verify(pk, original_message, sig))
        self.assertFalse(ots.verify(pk, mutable_message, sig))
        self.assertEqual(tuple(inspect.signature(ots.sign).parameters),
                         ("secret", "message", "b"))
        with self.assertRaises(TypeError):
            ots.sign(secret, original_message, nonce=VECTOR_NONCE)

    def test_public_roundtrips_at_message_boundaries(self):
        for b in (4, 9):
            for length in (0, 1, 31, 32, 55, 56, 63, 64, 255, 256):
                with self.subTest(b=b, length=length):
                    # Each public signing call gets an independently fresh key.
                    secret, pk = ots.keygen(b)
                    message = bytes((i * 17 + 3) % 256 for i in range(length))
                    sig = ots.sign(secret, message, b)
                    self.assertEqual(len(sig), ots.signature_bytes(b))
                    self.assertTrue(ots.verify(pk, message, sig, b))


if __name__ == "__main__":
    started = time.perf_counter()
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(HashSyncOTSTests)
    )
    print("HashSync-OTS tests: %.3f seconds" % (time.perf_counter() - started), flush=True)
    raise SystemExit(0 if result.wasSuccessful() else 1)

"""An executable thought experiment for the Reciprocal Workshop. Synthetic inputs only.

Run in a disposable environment with pyrage==1.4.0 and cryptography==50.0.0.
This reproduces the proposal's legacy age X25519 choice for comparison ONLY.
No real keys, paths, network, customer data or archive extraction. No production use.
No pledge, consent, owner identity or clock is inferred from the test signatures.
"""
import json
import unittest
from fractions import Fraction
from hashlib import sha256

import pyrage as age
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# Each pair is (repeat visits, eligible incidents). First easy, then difficult.
BEFORE = ((6, 60), (96, 240))
AFTER = ((23, 230), (28, 70))
PRIVATE = "SYNTHETIC-LOCAL-NOTES-DO-NOT-RELEASE"
TERMS = b"One synthetic reproduction. No redistribution. No release authority."
Identity = age.x25519.Identity


def encode(record):
    return json.dumps(record, separators=(",", ":"), sort_keys=True).encode()


def digest(data):
    return sha256(data).hexdigest()


def rate(rows):
    return Fraction(sum(x for x, n in rows), sum(n for x, n in rows))


def report(before, after):
    # This fixture assumes two predefined strata, each present at both times.
    total = sum(n for x, n in before)
    std = sum(Fraction(n, total) * Fraction(y, m)
              for (_, n), (y, m) in zip(before, after, strict=True))
    return {"before": str(rate(before)), "after": str(rate(after)),
            "after_at_baseline_mix": str(std),
            "same_within_each_group": all(Fraction(x, n) == Fraction(y, m)
                                         for (x, n), (y, m) in zip(before, after, strict=True))}


def seal(author, revision, rows, reader, terms=TERMS):
    # Directly encrypt a new immutable kit to one already verified recipient.
    blob = age.encrypt(encode(rows), [reader])
    descriptor = encode({"type": "synthetic.workshop.kit", "revision": revision,
                         "ciphertext": digest(blob), "terms": digest(terms),
                         "recipient": str(reader)})
    # Keep this identifying descriptor and signature off the public mirror.
    return blob, descriptor, author.sign(descriptor)


def receive(pinned_author, expected_revision, recipient, package, terms=TERMS):
    blob, descriptor, signature = package
    pinned_author.verify(signature, descriptor)  # original bytes, no reformatting
    expected = encode({"type": "synthetic.workshop.kit", "revision": expected_revision,
                       "ciphertext": digest(blob), "terms": digest(terms),
                       "recipient": str(recipient.to_public())})
    if descriptor != expected:
        raise ValueError("Delivery does not match the locally expected transaction")
    return json.loads(age.decrypt(blob, [recipient]))


class WorkshopTrial(unittest.TestCase):
    def setUp(self):
        self.author = Ed25519PrivateKey.generate()
        self.pinned = self.author.public_key()  # simulate separate verification
        self.b, self.c = Identity.generate(), Identity.generate()
        self.rows = {"before": BEFORE, "after": AFTER}
        self.v1 = seal(self.author, 1, self.rows, self.b.to_public())

    def test_offline_copy_and_result(self):
        mirror = bytes(bytearray(self.v1[0]))
        rows = receive(self.pinned, 1, self.b, (mirror, *self.v1[1:]))
        result = report(**rows)
        self.assertEqual(result, {"before": "17/50", "after": "17/100",
                                   "after_at_baseline_mix": "17/50",
                                   "same_within_each_group": True})

    def test_reviewer_sends_a_correction_back(self):
        reviewer = Ed25519PrivateKey.generate()
        owner_inbox = Identity.generate()
        kit = receive(self.pinned, 1, self.b, self.v1)
        proposal = {"parent": digest(self.v1[0]), "correction": report(**kit)}
        reply = seal(reviewer, 1, proposal, owner_inbox.to_public())
        received = receive(reviewer.public_key(), 1, owner_inbox, reply)
        self.assertEqual(received["parent"], digest(self.v1[0]))
        self.assertEqual(received["correction"]["after_at_baseline_mix"], "17/50")
        # A second revision needs a new review, even if the counts are unchanged.
        v2 = seal(self.author, 2, self.rows, self.b.to_public())
        self.assertNotEqual(received["parent"], digest(v2[0]))

    def test_uninvited_cannot_read_blob(self):
        with self.assertRaises(age.DecryptError):
            age.decrypt(self.v1[0], [self.c])

    def test_another_signing_key_is_not_the_author(self):
        with self.assertRaises(InvalidSignature):
            receive(Ed25519PrivateKey.generate().public_key(), 1, self.b, self.v1)

    def test_changed_package_or_terms_rejected(self):
        blob, desc, sig = self.v1
        with self.assertRaises(ValueError):
            receive(self.pinned, 1, self.b, (blob + b"!", desc, sig))
        with self.assertRaises(ValueError):
            receive(self.pinned, 1, self.b, self.v1, b"Publish freely")

    def test_prior_copy_survives_a_change_of_recipient(self):
        v2 = seal(self.author, 2, {"new": "follow-up"}, self.c.to_public())
        self.assertEqual(receive(self.pinned, 2, self.c, v2), {"new": "follow-up"})
        with self.assertRaises(age.DecryptError):
            age.decrypt(v2[0], [self.b])
        self.assertIn("before", receive(self.pinned, 1, self.b, self.v1))

    def test_rollback_only_detected_if_new_revision_known(self):
        with self.assertRaises(ValueError):
            receive(self.pinned, 2, self.b, self.v1)
        self.assertIn("after", receive(self.pinned, 1, self.b, self.v1))

    def test_release_the_original_key_releases_every_field(self):
        # Gemini's optional intermediate key, used only for this comparison.
        bundle_key = Identity.generate()
        bundle = age.encrypt(encode({**self.rows, "local_notes": PRIVATE}),
                             [bundle_key.to_public()])
        # Simulate the public receiving the key, without printing it.
        public_copy = Identity.from_str(str(bundle_key))
        self.assertEqual(json.loads(age.decrypt(bundle, [public_copy]))["local_notes"], PRIVATE)
        # An independently composed public export only contains approved fields.
        public = encode(report(**self.rows))
        self.assertNotIn(PRIVATE.encode(), public)
        self.assertNotIn(b"local_notes", public)


if __name__ == "__main__":
    unittest.main(verbosity=2)

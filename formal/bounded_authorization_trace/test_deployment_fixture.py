"""Role separation and corruption controls for the CI fixture."""

import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from deployment_fixture import verify


class DeploymentTests(unittest.TestCase):
    def test_both_pinned_roles_must_approve_same_bytes(self):
        release = Ed25519PrivateKey.generate()
        authority = Ed25519PrivateKey.generate()
        rp = release.public_key().public_bytes_raw()
        ap = authority.public_key().public_bytes_raw()
        payload = b"fixture"
        rs = release.sign(b"release/" + payload)
        auth = authority.sign(b"authority/" + payload)
        verify(payload, rp, ap, rs, auth)
        for args in (
            (payload + b"x", rp, ap, rs, auth),
            (payload, ap, rp, rs, auth),
            (payload, rp, ap, auth, rs),
            (payload, rp, ap, rs, release.sign(b"authority/" + payload)),
            (payload, rp, ap, release.sign(b"authority/" + payload), auth),
        ):
            with self.subTest(args=args), self.assertRaises(InvalidSignature):
                verify(*args)
        with self.assertRaises(ValueError):
            verify(payload, rp, rp, rs, release.sign(b"authority/" + payload))

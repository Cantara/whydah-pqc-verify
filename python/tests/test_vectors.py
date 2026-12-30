import json
import pathlib
import unittest
import warnings

from whydah_pqc_verify import InvalidToken, Verifier

VECTORS = pathlib.Path(__file__).resolve().parents[2] / "vectors"


class Vectors(unittest.TestCase):
    def test_all_cases(self):
        suite = json.loads((VECTORS / "cases.json").read_text())
        jwks = (VECTORS / "jwks.json").read_text()
        for case in suite["cases"]:
            with self.subTest(case["name"]), warnings.catch_warnings():
                warnings.simplefilter("ignore")
                verifier = Verifier(suite["issuer"], suite["clientId"], case["accept"],
                                    jwks=lambda: jwks, clock=lambda: suite["now"])
                if case["valid"]:
                    self.assertEqual("test-client", verifier.client_id)
                    verifier.verify(case["token"], case["nonce"])
                else:
                    with self.assertRaises(InvalidToken):
                        verifier.verify(case["token"], case["nonce"])


if __name__ == "__main__":
    unittest.main()

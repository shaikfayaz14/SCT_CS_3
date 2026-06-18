import unittest
import string
from password_checker import (
    calculate_entropy,
    has_repeating_chars,
    has_sequential_chars,
    analyze_password,
    generate_strong_password
)

class TestPasswordChecker(unittest.TestCase):

    def test_calculate_entropy(self):
        # Empty string
        self.assertEqual(calculate_entropy(""), 0.0)
        # All lowercase (26 character pool)
        # len 8 -> 8 * log2(26) = 8 * 4.7004 = 37.6 bits
        self.assertAlmostEqual(calculate_entropy("abcdefgh"), 37.6035177, places=4)
        # Digits only (10 character pool)
        # len 6 -> 6 * log2(10) = 6 * 3.3219 = 19.93 bits
        self.assertAlmostEqual(calculate_entropy("123456"), 19.9315685, places=4)

    def test_has_repeating_chars(self):
        self.assertTrue(has_repeating_chars("aaaaa"))
        self.assertTrue(has_repeating_chars("1111"))
        self.assertFalse(has_repeating_chars("aba"))
        self.assertFalse(has_repeating_chars("ab"))

    def test_has_sequential_chars(self):
        # Ascending sequential
        self.assertTrue(has_sequential_chars("1234"))
        self.assertTrue(has_sequential_chars("abcd"))
        self.assertTrue(has_sequential_chars("mysecret1234pass"))
        # Descending sequential
        self.assertTrue(has_sequential_chars("dcba"))
        self.assertTrue(has_sequential_chars("4321"))
        # No sequential
        self.assertFalse(has_sequential_chars("a1b2c3d4"))
        self.assertFalse(has_sequential_chars("abc")) # too short to flag (needs 4 sequential chars)

    def test_analyze_password_classifications(self):
        # Empty password
        self.assertEqual(analyze_password("")["classification"], "Empty")

        # Very common dictionary password
        common_res = analyze_password("password")
        self.assertEqual(common_res["classification"], "Compromised (Very Common Password)")

        # Repeating characters
        repeating_res = analyze_password("1111111111")
        self.assertEqual(repeating_res["classification"], "Very Weak (Repeating Pattern)")

        # Too short (length < 6)
        short_res = analyze_password("aB1!")
        self.assertEqual(short_res["classification"], "Very Weak (Too Short)")

        # Weak (length < 8 but otherwise correct variety)
        weak_len_res = analyze_password("aB1!abc")
        self.assertEqual(weak_len_res["classification"], "Weak (Short Length)")

        # Medium password (reasonable length, some variety)
        medium_res = analyze_password("MediumPwd99")
        self.assertEqual(medium_res["classification"], "Medium")

        # Strong password (length >= 10, high entropy)
        strong_res = analyze_password("P@ssw0rd_2026!")
        self.assertIn(strong_res["classification"], ["Strong", "Very Strong"])

    def test_generate_strong_password(self):
        pwd = generate_strong_password(16)
        self.assertEqual(len(pwd), 16)
        # Check that it contains uppercase, lowercase, digit, and symbol
        self.assertTrue(any(c.islower() for c in pwd))
        self.assertTrue(any(c.isupper() for c in pwd))
        self.assertTrue(any(c.isdigit() for c in pwd))
        
        special_chars = string.punctuation
        self.assertTrue(any(c in special_chars for c in pwd))

if __name__ == "__main__":
    unittest.main()

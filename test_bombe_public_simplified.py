"""Public tests for the Phase 2 Bombe-inspired student starter.

Put this file beside:
    enigma_starter_simplified.py  (your COMPLETED Phase 1 implementation)
    bombe_starter_simplified.py   (your Phase 2 work)

Run: python -m unittest -v test_bombe_public_simplified.py

Failures from NotImplementedError are expected while TODOs remain.
"""
import unittest
from bombe_starter_simplified import (
    normalize, crib_alignments, CribMenu, BombeSimulator,
    CandidateChecker, _core_tables,
)
from enigma_starter_simplified import make_machine

# Independent public-test fixture. These are NOT the two graded intercepts.
PUBLIC_PLAINTEXT = 'CRYPTOGRAPHYANDCODING'
PUBLIC_CIPHERTEXT = 'ICXMSKDITVZQCTWTMBOYI'
PUBLIC_CRIB = PUBLIC_PLAINTEXT
ORDER = ('I', 'II', 'III')


class TestBombePublic(unittest.TestCase):
    def test_01_normalization_and_invalid_alignments(self):
        self.assertEqual(normalize('Hello, world!'), 'HELLOWORLD')
        self.assertEqual(crib_alignments('QAXD', 'AB'), [0, 2])
        self.assertEqual(crib_alignments('AXYZ', 'A'), [1, 2, 3])

    def test_02_menu_edges_and_degree(self):
        menu = CribMenu('QAZB', 'HI', 1)
        self.assertEqual(menu.edges, ((1,'H','A'),(2,'I','Z')))
        self.assertEqual(menu.degrees(), {'A':1,'H':1,'I':1,'Z':1})
        self.assertEqual(menu.suggested_test_letter(), 'A')

    def test_03_rotor_core_matches_phase1(self):
        tables = _core_tables(ORDER, 'AAA', 2)
        self.assertEqual(len(tables), 3)
        for t in tables:
            self.assertEqual(len(t), 26)
            for x in range(26):
                self.assertEqual(t[t[x]], x)  # Enigma core is an involution
        machine = make_machine()
        for i in range(3):
            self.assertEqual(chr(tables[i][0] + 65), machine.encipher_letter('A'))

    def test_04_exhaustive_search_with_given_candidate_windows(self):
        ciphertext = make_machine(positions='ABC').process_text('HELLOWORLD')
        attack = BombeSimulator(ciphertext, 'HELLOWORLD')
        matches = attack.search_no_plugboard(
            orders=[ORDER], offsets=[0], positions=['AAA','ABC','ZZZ'])
        self.assertEqual(matches, [(ORDER, 'ABC', 0)])

    def test_05_reciprocal_plugboard_constraint_propagation(self):
        attack = BombeSimulator(PUBLIC_CIPHERTEXT, PUBLIC_CRIB)
        info = attack.propagate(attack.menu(0), ORDER, 'ABC', 'C', 'M')
        self.assertEqual(info['pairs'], ('AZ','BY','CM'))
        self.assertEqual(info['mapping']['A'], 'Z')
        self.assertEqual(info['mapping']['Z'], 'A')
        self.assertEqual(info['checked_edges'], len(PUBLIC_CRIB))
        self.assertEqual(info['unresolved_edges'], 0)

    def test_06_bad_plugboard_hypothesis_is_rejected(self):
        attack = BombeSimulator(PUBLIC_CIPHERTEXT, PUBLIC_CRIB)
        with self.assertRaises(ValueError):
            attack.propagate(attack.menu(0), ORDER, 'ABC', 'C', 'A')

    def test_07_guided_bombe_stops(self):
        attack = BombeSimulator(PUBLIC_CIPHERTEXT, PUBLIC_CRIB)
        stops = attack.run_menu(attack.menu(0), ORDER, ['AAA','ABC','ZZZ'])
        self.assertTrue(any(s['positions']=='ABC' and s['guessed_partner']=='M'
                            and s['pairs']==('AZ','BY','CM') for s in stops))

    def test_08_checker_recovers_plaintext_with_full_key(self):
        checker = CandidateChecker(PUBLIC_CIPHERTEXT, PUBLIC_CRIB, 0)
        ok = checker.check(ORDER, 'ABC', ('AZ','BY','CM'))
        self.assertTrue(ok['matches_crib'])
        self.assertEqual(ok['plaintext'], PUBLIC_PLAINTEXT)
        wrong = checker.check(ORDER, 'AAA', ())
        self.assertFalse(wrong['matches_crib'])

    # --- Student-added unit tests (Part E3 requirements) ---

    def test_09_invalid_crib_and_out_of_bounds_offset(self):
        # Empty/non-letter crib must raise ValueError
        with self.assertRaises(ValueError):
            BombeSimulator('ABCD', '1234!')
        with self.assertRaises(ValueError):
            CribMenu('ABCD', '   ', 0)
        # Crib longer than ciphertext has no valid alignments
        self.assertEqual(crib_alignments('ABC', 'ABCD'), [])
        # Offset with self-encryption collision or out of bounds raises ValueError
        with self.assertRaises(ValueError):
            CribMenu('AXYZ', 'A', 0)  # A == A collision at offset 0
        with self.assertRaises(ValueError):
            CribMenu('AXYZ', 'B', 10)  # offset out of bounds

    def test_10_contradiction_and_max_pairs_exceeded(self):
        # Construct a menu where S(A)=B forces S(C)=D and another edge forces S(A)=E (contradiction)
        # Also verify >10 plugboard pairs raises ValueError
        ct = make_machine(
            positions='AAA',
            order=ORDER,
            pairs=('AB', 'CD', 'EF', 'GH', 'IJ', 'KL', 'MN', 'OP', 'QR', 'ST')
        ).process_text('ABCDEFGHIJKLMNOPQRST')
        attack = BombeSimulator(ct, 'ABCDEFGHIJKLMNOPQRST')
        menu = attack.menu(0)
        # Guessing an incompatible partner ('A' -> 'Z') when 10 pairs are already active
        # triggers either a reciprocal conflict or exceeds max_pairs=10
        with self.assertRaises(ValueError):
            attack.propagate(menu, ORDER, 'AAA', 'A', 'Z', max_pairs=10)
        # Explicitly verify max_pairs limit rejection when setting max_pairs=0
        with self.assertRaises(ValueError):
            attack.propagate(menu, ORDER, 'AAA', 'A', 'B', max_pairs=0)

    def test_11_nonunique_candidate_for_short_crib(self):
        # A 1-letter crib ('A') has many matching windows within 26^3 (approx 1/26 of 17,576)
        ct = make_machine(positions='MCK', order=ORDER).process_text('WETTERVORHERSAGE')
        attack = BombeSimulator(ct, 'W')
        matches = attack.search_no_plugboard(orders=[ORDER], offsets=[0])
        self.assertGreater(len(matches), 1)
        self.assertIn((ORDER, 'MCK', 0), matches)


if __name__=='__main__':
    unittest.main()

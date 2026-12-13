"""Phase 2 STUDENT STARTER: simplified, Bombe-inspired Enigma cryptanalysis.

Uses the historical Enigma I rotor wirings and Phase 1's *simplified* model:
all rings fixed at A, three rotors I/II/III, Reflector B, correct double-stepping.

Important historical distinction: this is a SOFTWARE TEACHING MODEL, not an
accurate electrical/emulation model of a Turing-Welchman Bombe. In particular
its full-stepping rotor core and partial plugboard propagation are pedagogical
choices. A returned stop is a HYPOTHESIS, not a proven complete Enigma key.

Complete TODOs 1-7. This depends on your COMPLETED Phase 1 starter module.

Run public tests:
    python -m unittest -v test_bombe_public_simplified.py

Examples in docstrings describe expected results and may fail until TODOs
have been completed. Python 3.10+; standard library only.
"""
from __future__ import annotations

from collections import Counter
from itertools import permutations, product

from enigma_starter_simplified import (
    ALPHABET, ROTOR_SPECS, REFLECTOR_B,
    Rotor, Reflector, make_machine,
)


def normalize(text: str) -> str:
    """Uppercase and keep ASCII A-Z only.

    >>> normalize('Weather report: 06:30!')
    'WEATHERREPORT'
    """
    if not isinstance(text, str):
        raise ValueError('Expected text')
    return ''.join(c for c in text.upper() if c in ALPHABET)


def crib_alignments(ciphertext: str, crib: str) -> list[int]:
    """Return zero-based crib offsets without a same-letter collision.

    >>> crib_alignments('QAXD', 'AB')
    [0, 2]
    >>> crib_alignments('AXYZ', 'A')
    [1, 2, 3]
    """
    ct = normalize(ciphertext)
    cr = normalize(crib)
    if not cr or len(cr) > len(ct):
        return []
    valid_offsets: list[int] = []
    for offset in range(len(ct) - len(cr) + 1):
        if all(p != c for p, c in zip(cr, ct[offset:offset + len(cr)])):
            valid_offsets.append(offset)
    return valid_offsets


class CribMenu:
    """A crib aligned against intercepted ciphertext, stored as letter edges.

    Each edge is (absolute_message_index, plaintext_letter, ciphertext_letter).
    The graph links plaintext and ciphertext letters, but edge labels preserve
    message position because each position has a DIFFERENT rotor permutation.

    >>> m = CribMenu('QAZB', 'HI', 1)
    >>> m.edges
    ((1, 'H', 'A'), (2, 'I', 'Z'))
    """
    def __init__(self, ciphertext: str, crib: str, offset: int):
        self._ciphertext = normalize(ciphertext)
        self._crib = normalize(crib)
        if not self._crib:
            raise ValueError('Crib must contain letters')
        if not isinstance(offset, int) or isinstance(offset, bool) or offset not in crib_alignments(self._ciphertext, self._crib):
            raise ValueError('Offset out of bounds or self-encryption collision')
        self._offset = offset
        self._edges = tuple((offset+j, p, c)
                            for j, (p, c) in enumerate(zip(self._crib, self._ciphertext[offset:offset+len(self._crib)])))

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def edges(self) -> tuple[tuple[int, str, str], ...]:
        return self._edges

    @property
    def crib(self) -> str:
        return self._crib

    def degrees(self) -> dict[str, int]:
        """Count incident edges; a repeated letter may make a useful test letter."""
        counts: Counter[str] = Counter()
        for _, p, c in self._edges:
            counts[p] += 1
            counts[c] += 1
        return dict(sorted(counts.items()))

    def suggested_test_letter(self) -> str:
        """Choose a frequently occurring letter in the menu (ties alphabetical)."""
        deg = self.degrees()
        if not deg:
            raise ValueError('Menu has no edges')
        # Highest degree first; break ties alphabetically
        return min(deg.keys(), key=lambda ch: (-deg[ch], ch))


def _core_tables(order: tuple[str, str, str], positions: str, last_index: int) -> list[tuple[int, ...]]:
    """Compute electrical core permutation for *every* absolute message index.

    No plugboard. Rotor stepping occurs once BEFORE each table is sampled.
    It reuses Phase 1's public Rotor interface, not private machine fields.
    """
    if len(order) != 3:
        raise ValueError('Rotor order must have 3 rotors')
    pos_norm = normalize(positions)
    if len(pos_norm) != 3:
        raise ValueError('Positions must be 3 letters A-Z')
    if last_index < 0:
        return []

    left = Rotor(*ROTOR_SPECS[order[0]], pos_norm[0])
    middle = Rotor(*ROTOR_SPECS[order[1]], pos_norm[1])
    right = Rotor(*ROTOR_SPECS[order[2]], pos_norm[2])
    reflector = Reflector(REFLECTOR_B)

    tables: list[tuple[int, ...]] = []
    for _ in range(last_index + 1):
        # Check notches BEFORE stepping (double-stepping rule)
        middle_at_notch = middle.at_notch()
        right_at_notch = right.at_notch()
        if middle_at_notch:
            left.step()
            middle.step()
        elif right_at_notch:
            middle.step()
        right.step()

        row: list[int] = []
        for x in range(26):
            val = right.forward(x)
            val = middle.forward(val)
            val = left.forward(val)
            val = reflector.reflect(val)
            val = left.backward(val)
            val = middle.backward(val)
            val = right.backward(val)
            row.append(val)
        tables.append(tuple(row))

    return tables


def _assign(mapping: dict[str, str], a: str, b: str) -> bool:
    """Try to extend an involution with a <-> b; raise on contradiction."""
    if mapping.get(a, b) != b or mapping.get(b, a) != a:
        raise ValueError('Contradictory plugboard assignment')
    changed = (a not in mapping or b not in mapping)
    mapping[a] = b
    mapping[b] = a
    return changed


def _pair_count(mapping: dict[str, str]) -> int:
    return sum(a < b for a, b in mapping.items())


class BombeSimulator:
    """Search rotor settings and propagate crib-derived plugboard constraints.

    Core search is exhaustive only when the plugboard is disabled. The
    Bombe-inspired method tests ONE guessed plugboard partner for a letter in
    the menu and propagates deductions; it does NOT search every still-unknown
    plugboard connection. Therefore 'stops' are *partial* hypotheses.
    """
    def __init__(self, ciphertext: str, crib: str):
        self._ciphertext = normalize(ciphertext)
        self._crib = normalize(crib)
        if not self._crib:
            raise ValueError('Crib must contain at least one letter')

    @property
    def ciphertext(self) -> str:
        return self._ciphertext

    @property
    def crib(self) -> str:
        return self._crib

    def alignments(self) -> list[int]:
        return crib_alignments(self._ciphertext, self._crib)

    def menu(self, offset: int) -> CribMenu:
        return CribMenu(self._ciphertext, self._crib, offset)

    def search_no_plugboard(self, orders=None, offsets=None, positions=None) -> list[tuple[tuple[str, str, str], str, int]]:
        """Exhaustive exact search for a DISABLED plugboard.

        Returns ALL matches as (order, initial windows, crib offset), sorted
        in order of exploration. Candidates can be nonunique for short cribs.

        >>> c = make_machine(positions='ABC').process_text('HELLOWORLD')
        >>> ('I', 'II', 'III'), 'ABC', 0  # doctest: +SKIP
        """
        valid_offsets = self.alignments()
        if offsets is None:
            offsets_to_try = valid_offsets
        else:
            offsets_to_try = [o for o in offsets if o in valid_offsets]

        if not offsets_to_try:
            return []

        if orders is None:
            orders_to_try = list(permutations(ROTOR_SPECS.keys(), 3))
        else:
            orders_to_try = [tuple(o) for o in orders]

        if positions is None:
            positions_to_try = [''.join(p) for p in product(ALPHABET, repeat=3)]
        else:
            positions_to_try = [normalize(p) for p in positions]

        crib_len = len(self._crib)
        max_end = max(o + crib_len for o in offsets_to_try)
        prefix_cipher = self._ciphertext[:max_end]

        matches: list[tuple[tuple[str, str, str], str, int]] = []
        for order in orders_to_try:
            for win in positions_to_try:
                machine = make_machine(positions=win, order=order, pairs=())
                decoded_prefix = machine.process_text(prefix_cipher)
                for offset in offsets_to_try:
                    if decoded_prefix[offset:offset + crib_len] == self._crib:
                        matches.append((order, win, offset))
        return matches

    def propagate(self, menu: CribMenu, order: tuple[str, str, str], positions: str,
                  test_letter: str, guessed_partner: str, max_pairs: int = 10) -> dict:
        """Propagate one hypothesis S(test_letter)=guessed_partner across menu edges.

        At index i, S(C_i) = R_i(S(P_i)). A deduced S(x)=y *also* requires
        S(y)=x (reciprocal plugboard). Return partial mapping and checked-edge
        counts; raise ValueError for contradiction or too many pairs.

        An unvisited edge remains UNCHECKED; a success is a *possible* stop,
        not proof that a complete plugboard consistent with the crib exists.
        """
        t_letter = normalize(test_letter)
        g_partner = normalize(guessed_partner)
        if len(t_letter) != 1 or len(g_partner) != 1:
            raise ValueError('Test letter and guessed partner must be single A-Z letters')

        edges = menu.edges
        if not edges:
            raise ValueError('Menu has no edges')

        last_idx = max(idx for idx, _, _ in edges)
        tables = _core_tables(order, positions, last_idx)

        mapping: dict[str, str] = {}
        _assign(mapping, t_letter, g_partner)
        if _pair_count(mapping) > max_pairs:
            raise ValueError('Exceeded maximum plugboard pairs')

        changed = True
        while changed:
            changed = False
            for idx, p_char, c_char in edges:
                table = tables[idx]
                if p_char in mapping:
                    sp_idx = ALPHABET.index(mapping[p_char])
                    expected_sc = ALPHABET[table[sp_idx]]
                    if _assign(mapping, c_char, expected_sc):
                        changed = True
                    if _pair_count(mapping) > max_pairs:
                        raise ValueError('Exceeded maximum plugboard pairs')
                if c_char in mapping:
                    sc_idx = ALPHABET.index(mapping[c_char])
                    expected_sp = ALPHABET[table[sc_idx]]
                    if _assign(mapping, p_char, expected_sp):
                        changed = True
                    if _pair_count(mapping) > max_pairs:
                        raise ValueError('Exceeded maximum plugboard pairs')

        checked_edges = 0
        unresolved_edges = 0
        for idx, p_char, c_char in edges:
            if p_char in mapping and c_char in mapping:
                # Verify consistency explicitly
                sp_idx = ALPHABET.index(mapping[p_char])
                sc_idx = ALPHABET.index(mapping[c_char])
                if tables[idx][sp_idx] != sc_idx:
                    raise ValueError('Contradictory plugboard assignment on checked edge')
                checked_edges += 1
            else:
                unresolved_edges += 1

        pairs = tuple(sorted(f'{a}{b}' for a, b in mapping.items() if a < b))
        fixed = tuple(sorted(a for a, b in mapping.items() if a == b))

        return {
            'order': tuple(order),
            'positions': normalize(positions),
            'test_letter': t_letter,
            'guessed_partner': g_partner,
            'mapping': dict(sorted(mapping.items())),
            'pairs': pairs,
            'fixed': fixed,
            'checked_edges': checked_edges,
            'unresolved_edges': unresolved_edges,
        }

    def run_menu(self, menu: CribMenu, order: tuple[str, str, str],
                 positions_to_try, test_letter: str | None = None,
                 partners: str = ALPHABET, max_pairs: int = 10) -> list[dict]:
        """Generate partial Bombe-inspired stops for the supplied rotor candidates.

        Recommended initial exercise: supply 2-5 possible initial windows, NOT
        all 17,576. The optional partner list enables a classroom hypothesis.
        """
        chosen_test = menu.suggested_test_letter() if test_letter is None else normalize(test_letter)
        partner_chars = normalize(partners)
        stops: list[dict] = []

        for pos in positions_to_try:
            win = normalize(pos)
            for partner in partner_chars:
                try:
                    info = self.propagate(
                        menu=menu,
                        order=order,
                        positions=win,
                        test_letter=chosen_test,
                        guessed_partner=partner,
                        max_pairs=max_pairs,
                    )
                    stops.append(info)
                except ValueError:
                    continue
        return stops


class CandidateChecker:
    """Verify FULL candidate configurations using the completed Phase 1 Enigma.

    A Bombe stop usually has only PARTIAL plugboard wiring; this checker
    requires a full hypothesized set of pairs before a conclusive crib test.
    """
    def __init__(self, ciphertext: str, crib: str, offset: int):
        self.menu = CribMenu(ciphertext, crib, offset)
        self._ciphertext = normalize(ciphertext)

    def check(self, order: tuple[str, str, str], positions: str, pairs=()) -> dict:
        norm_pairs = tuple(sorted(''.join(sorted(normalize(p))) for p in pairs if normalize(p)))
        if len(norm_pairs) > 10:
            raise ValueError('Plugboard supports at most 10 pairs')
        machine = make_machine(positions=positions, order=order, pairs=norm_pairs)
        plaintext = machine.process_text(self._ciphertext)
        offset = self.menu.offset
        crib = self.menu.crib
        matches_crib = (plaintext[offset:offset + len(crib)] == crib)
        return {
            'order': tuple(order),
            'positions': normalize(positions),
            'pairs': norm_pairs,
            'offset': offset,
            'matches_crib': matches_crib,
            'plaintext': plaintext,
        }


def main():
    """Run the classroom exercise after completing the TODO methods."""
    ciphertext = 'CLLRHUOGSYSDBJNMEBPBEVSGHYBSB'
    attack = BombeSimulator(ciphertext, 'WETTERVORHERSAGE')
    print('Phase 2 classroom intercept (synthetic data)')
    print('Ciphertext:', ciphertext)
    print('Plausible alignments:', attack.alignments())
    print('Use search_no_plugboard to recover all matching rotor positions.')


if __name__ == '__main__':
    main()

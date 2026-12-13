"""Phase 1: Simplified Enigma I Simulator (rings fixed at A)."""
from __future__ import annotations

ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'

ROTOR_SPECS: dict[str, tuple[str, str]] = {
    'I': ('EKMFLGDQVZNTOWYHXUSPAIBRCJ', 'Q'),
    'II': ('AJDKSIRUXBLHWTMCQGZNPYFVOE', 'E'),
    'III': ('BDFHJLCPRTXVZNYEIWGAKMUSQO', 'V'),
}

REFLECTOR_B = 'YRUHQSLDPXNGOKMIEBFZCWVJAT'


class Rotor:
    """Historical Enigma I rotor with ring setting fixed at A (offset 0)."""

    def __init__(self, wiring: str, notch: str, position: str | int = 'A'):
        if len(wiring) != 26 or set(wiring) != set(ALPHABET):
            raise ValueError('Invalid rotor wiring')
        if notch not in ALPHABET:
            raise ValueError('Invalid notch letter')
        self.wiring = wiring
        self.notch = notch
        self.forward_map = [ALPHABET.index(c) for c in wiring]
        self.backward_map = [0] * 26
        for i, target in enumerate(self.forward_map):
            self.backward_map[target] = i
        if isinstance(position, str):
            pos_up = position.upper()
            if pos_up not in ALPHABET:
                raise ValueError('Invalid rotor position')
            self.position = ALPHABET.index(pos_up)
        elif isinstance(position, int):
            self.position = position % 26
        else:
            raise ValueError('Invalid rotor position type')

    @classmethod
    def from_name(cls, name: str, position: str | int = 'A') -> 'Rotor':
        if name not in ROTOR_SPECS:
            raise ValueError(f'Unknown rotor: {name}')
        wiring, notch = ROTOR_SPECS[name]
        return cls(wiring, notch, position)

    @property
    def window(self) -> str:
        return ALPHABET[self.position]

    def at_notch(self) -> bool:
        return ALPHABET[self.position] == self.notch

    def step(self) -> None:
        self.position = (self.position + 1) % 26

    def forward(self, index: int) -> int:
        shifted = (index + self.position) % 26
        mapped = self.forward_map[shifted]
        return (mapped - self.position) % 26

    def backward(self, index: int) -> int:
        shifted = (index + self.position) % 26
        mapped = self.backward_map[shifted]
        return (mapped - self.position) % 26


class Reflector:
    """Enigma reflector (reciprocal substitution)."""

    def __init__(self, wiring: str = REFLECTOR_B):
        if len(wiring) != 26 or set(wiring) != set(ALPHABET):
            raise ValueError('Invalid reflector wiring')
        self.wiring = wiring
        self.mapping = [ALPHABET.index(c) for c in wiring]

    def reflect(self, index: int) -> int:
        return self.mapping[index % 26]

    def forward(self, index: int) -> int:
        return self.reflect(index)


class Plugboard:
    """Reciprocal letter-swap plugboard."""

    def __init__(self, pairs: tuple[str, ...] | list[str] = ()):
        self.mapping = list(range(26))
        used: set[str] = set()
        for pair in pairs:
            pair = pair.strip().upper()
            if not pair:
                continue
            if len(pair) != 2 or pair[0] not in ALPHABET or pair[1] not in ALPHABET:
                raise ValueError(f'Invalid plugboard pair: {pair}')
            a, b = pair[0], pair[1]
            if a == b or a in used or b in used:
                raise ValueError(f'Duplicate or self-paired plugboard letter in {pair}')
            used.add(a)
            used.add(b)
            ia, ib = ALPHABET.index(a), ALPHABET.index(b)
            self.mapping[ia] = ib
            self.mapping[ib] = ia

    def swap(self, index: int) -> int:
        return self.mapping[index % 26]


class EnigmaMachine:
    """Three-rotor Enigma I machine with double-stepping and rings fixed at A."""

    def __init__(
        self,
        rotors: tuple[Rotor, Rotor, Rotor] | list[Rotor],
        reflector: Reflector | None = None,
        plugboard: Plugboard | None = None,
    ):
        if len(rotors) != 3:
            raise ValueError('EnigmaMachine requires exactly 3 rotors')
        self.left, self.middle, self.right = rotors
        self.reflector = reflector if reflector is not None else Reflector(REFLECTOR_B)
        self.plugboard = plugboard if plugboard is not None else Plugboard()

    def step_rotors(self) -> None:
        # Double-stepping mechanism:
        # Check notches BEFORE advancing
        middle_at_notch = self.middle.at_notch()
        right_at_notch = self.right.at_notch()

        if middle_at_notch:
            self.left.step()
            self.middle.step()
        elif right_at_notch:
            self.middle.step()

        self.right.step()

    def encipher_letter(self, ch: str) -> str:
        ch = ch.upper()
        if ch not in ALPHABET:
            raise ValueError(f'Expected A-Z letter, got {ch!r}')
        self.step_rotors()
        idx = ALPHABET.index(ch)
        idx = self.plugboard.swap(idx)
        idx = self.right.forward(idx)
        idx = self.middle.forward(idx)
        idx = self.left.forward(idx)
        idx = self.reflector.reflect(idx)
        idx = self.left.backward(idx)
        idx = self.middle.backward(idx)
        idx = self.right.backward(idx)
        idx = self.plugboard.swap(idx)
        return ALPHABET[idx]

    def process_text(self, text: str) -> str:
        cleaned = ''.join(c for c in text.upper() if c in ALPHABET)
        return ''.join(self.encipher_letter(c) for c in cleaned)


def make_machine(
    positions: str = 'AAA',
    order: tuple[str, str, str] | list[str] = ('I', 'II', 'III'),
    pairs: tuple[str, ...] | list[str] = (),
) -> EnigmaMachine:
    """Construct a configured EnigmaMachine (left, middle, right)."""
    if len(order) != 3:
        raise ValueError('Rotor order must specify 3 rotors')
    positions = positions.upper()
    if len(positions) != 3 or any(p not in ALPHABET for p in positions):
        raise ValueError('Positions must be 3 letters A-Z')
    rotors = (
        Rotor.from_name(order[0], positions[0]),
        Rotor.from_name(order[1], positions[1]),
        Rotor.from_name(order[2], positions[2]),
    )
    reflector = Reflector(REFLECTOR_B)
    plugboard = Plugboard(pairs)
    return EnigmaMachine(rotors=rotors, reflector=reflector, plugboard=plugboard)

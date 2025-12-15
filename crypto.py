import random
import sympy
import math
from typing import Tuple, Optional

class ElGamalHiddenChannel:
    def __init__(self, p: Optional[int] = None, g: Optional[int] = None, r: Optional[int] = None):
        # Generate p
        if p is None:
            self.p = sympy.randprime(2**127, 2**128)
            print(f"Generated prime p ({self.p.bit_length()} bit): {self.p}")
        else:
            self.p = p

        # Seek group generator
        if g is None:
            self.g = self._find_generator(self.p)
            print(f"Found group generator g:     {self.g}")
        else:
            self.g = g

        # Generate secret key
        if r is None:
            self.r = random.randint(2, self.p-2)
            print(f"Generated secret key r:      {self.r}")
        else:
            self.r = r

        # Generate public key
        self.K = pow(self.g, self.r, self.p)
        print(f"Public key K = g^r mod p:    {self.K}")

    @staticmethod
    def _find_generator(p: int) -> int:
        # Factorizing p-1
        factors = sympy.factorint(p-1)

        for g in range(2, p):
            is_generator = True
            for q in factors:
                if pow(g, (p-1)//q, p) == 1:
                    is_generator = False
                    break
            if is_generator:
                return g

        raise ValueError(f"Generator for p={p} wasn't found")

    @staticmethod
    def _egcd(a: int, b: int) -> Tuple[int, int, int]:
        # The extended Euclidean algorithm
        if a == 0:
            return b, 0, 1
        gcd, x1, y1 = ElGamalHiddenChannel._egcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        return gcd, x, y

    @staticmethod
    def mod_inv(a: int, m: int) -> int:
        # The inverse element modulo
        gcd, x, y = ElGamalHiddenChannel._egcd(a, m)
        if gcd != 1:
            raise ValueError(f"The reverse element does not exist: gcd({a}, {m}) = {gcd}")
        return x % m

    def create_signature(self, m_prime: int, m: int) -> Tuple[int, int]:
        print(f"\nSigning messages:")
        print(f"m'  (open): {m_prime}")
        print(f"m (secret): {m}")

        # Check conditions
        assert math.gcd(m, self.p) == 1, f"m={m} и p={self.p} not mutually prime"
        assert math.gcd(m_prime, self.p) == 1, f"m'={m_prime} и p={self.p} not mutually prime"
        assert math.gcd(m, self.p-1) == 1, f"m={m} и p-1={self.p-1} not mutually prime"
        print("All conditions are fulfilled")

        # 1. x = g^m mod p
        x = pow(self.g, m, self.p)
        print(f"1. x = g^m mod p = {self.g}^{m} mod {self.p} = {x}")

        # 2. m' = r*x + m*y mod (p-1)
        right_side = (m_prime - self.r * x) % (self.p - 1)
        print(f"Solving m' = r*x + m*y mod (p-1) for Y")
        print(f"2. m' - r*x mod (p-1) = {m_prime} - {self.r}*{x} mod {self.p-1} = {right_side}")

        # 3. m^(-1) mod (p-1)
        m_inv = self.mod_inv(m, self.p - 1)
        print(f"3. m^(-1) mod (p-1) = {m}^(-1) mod {self.p-1} = {m_inv}")

        # 4. y = (m' - r*x) * m^(-1) mod (p-1)
        y = (right_side * m_inv) % (self.p - 1)
        print(f"4. y = (m' - r*x) * m^(-1) mod (p-1) = {right_side} * {m_inv} mod {self.p-1} = {y}")

        # Check if y is reversible
        try:
            y_inv = self.mod_inv(y, self.p - 1)
            print(f"y^(-1) mod (p-1) exist: {y_inv}")
        except:
            print(f"y={y} has no inverse modulus {self.p-1}")
            print(f"gcd(y, p-1) = {math.gcd(y, self.p-1)}")

        return x, y

    def verify_signature(self, m_prime: int, x: int, y: int) -> bool:
        print(f"Verifying signature:")

        # k^x * x^y = g^M` mod p
        left = (pow(self.K, x, self.p) * pow(x, y, self.p)) % self.p
        print(f"K^x * x^y mod p = {self.K}^{x} * {x}^{y} mod {self.p} = ")
        print(f"= {pow(self.K, x, self.p)} * {pow(x, y, self.p)} mod {self.p} = ")
        print(f"= {left}")

        right = pow(self.g, m_prime, self.p)
        print(f"g^m' mod p = {self.g}^{m_prime} mod {self.p} = {right}")

        valid = left == right
        print(f"Result: {'The signature is valid' if valid else 'The signature is invalid'}")
        return valid

    def extract_message(self, m_prime: int, x: int, y: int) -> int:
        print(f"\nRetrieving the hidden message:")

        # Check signature first
        if not self.verify_signature(m_prime, x, y):
            raise ValueError("The signature is invalid")
        print()

        # Find y^(-1) mod (p-1)
        y_inv = self.mod_inv(y, self.p - 1)
        print(f"1. y^(-1) mod (p-1) = {y}^(-1) mod {self.p-1} = {y_inv}")

        # m
        right_side = (m_prime - self.r * x) % (self.p - 1)
        print(f"2. m' - r*x mod (p-1) = {m_prime} - {self.r}*{x} mod {self.p-1} = {right_side}")

        m = (right_side * y_inv) % (self.p - 1)
        print(f"3. m = y^(-1) * (m' - r*x) mod (p-1) =")
        print(f"   = {y_inv} * {right_side} mod {self.p-1} = ")
        print(f"   = {m}")

        return m

    def generate_suitable_messages(self) -> Tuple[int, int]:
        print(f"\nGenerating correct messages:")

        max_attempts = 100
        for attempt in range(max_attempts):
            m = random.randint(2, self.p-2)
            m_prime = random.randint(2, self.p-2)

            if math.gcd(m, self.p) == 1 and math.gcd(m_prime, self.p) == 1 and math.gcd(m, self.p - 1) == 1:
                # Additionally check if y will be invertible
                try:
                    x = pow(self.g, m, self.p)
                    right_side = (m_prime - self.r * x) % (self.p - 1)
                    m_inv = self.mod_inv(m, self.p - 1)
                    y = (right_side * m_inv) % (self.p - 1)

                    _ = self.mod_inv(y, self.p - 1)

                    print(f"Found on an attempt {attempt+1}:\nm'= {m_prime},\nm = {m}")
                    return m_prime, m
                except:
                    continue

        raise ValueError(f"Couldn't find the appropriate messages for {max_attempts} attempts")